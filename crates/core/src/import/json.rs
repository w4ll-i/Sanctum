//! JSON reading that keeps only the fields an importer asked for, within a
//! node budget, so that hostile nesting cannot exhaust memory. Strings are
//! moved out of the tree, not copied, and what remains is wiped.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::{Map, Number, Value};
use zeroize::Zeroize;

use crate::CoreError;

use super::{json_error, shorten, Builder, MAX_WARNINGS};

/// Most JSON values kept from one document.
const MAX_NODES: usize = 4_000_000;

/// What to keep of a value.
pub(super) enum Shape {
    /// A scalar.
    Text,
    /// Only the listed keys; any other one is reported as unknown.
    Object(&'static [(&'static str, Shape)]),
    /// At most that many elements; more is an error.
    List(&'static Shape, usize),
    /// Only whether there is something there.
    Flag,
    /// Metadata that is deliberately not imported.
    Skip,
}

#[derive(Default)]
struct State {
    nodes: usize,
    over_budget: bool,
    unknown: BTreeMap<String, usize>,
    duplicates: usize,
}

/// Parses `data`, keeping what `shape` describes.
pub(super) fn read(data: &[u8], shape: &Shape, vault: &mut Builder) -> Result<Value, CoreError> {
    let mut state = State::default();
    let mut deserializer = serde_json::Deserializer::from_slice(data);
    let result = Seed {
        shape,
        state: &mut state,
    }
    .deserialize(&mut deserializer)
    .and_then(|value| deserializer.end().map(|()| value));
    if state.over_budget {
        return Err(CoreError::Malformed(
            "import file holds too many JSON values".into(),
        ));
    }
    let value = result.map_err(|e| json_error(&e))?;
    for (name, count) in state.unknown {
        vault.tally(format!("unknown field {name:?} ignored"), count);
    }
    if state.duplicates > 0 {
        vault.tally(
            "repeated JSON keys, only the last value kept",
            state.duplicates,
        );
    }
    Ok(value)
}

struct Seed<'a> {
    shape: &'a Shape,
    state: &'a mut State,
}

impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        match self.shape {
            Shape::Flag | Shape::Skip => {
                Present::deserialize(deserializer).map(|p| Value::Bool(p.0))
            }
            _ => deserializer.deserialize_any(self),
        }
    }
}

/// A value of the wrong type, remembered only as such.
fn wrong_type(shape: &Shape) -> Value {
    match shape {
        Shape::Text => Value::Object(Map::new()),
        _ => Value::Bool(true),
    }
}

impl Seed<'_> {
    fn scalar(&self, value: Value) -> Value {
        match self.shape {
            Shape::Text => value,
            shape => wrong_type(shape),
        }
    }

    fn count<E: serde::de::Error>(&mut self) -> Result<(), E> {
        self.state.nodes += 1;
        if self.state.nodes > MAX_NODES {
            self.state.over_budget = true;
            return Err(E::custom("over budget"));
        }
        Ok(())
    }
}

impl<'de> Visitor<'de> for Seed<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(self.scalar(Value::Bool(v)))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(self.scalar(Value::Number(v.into())))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(self.scalar(Value::Number(v.into())))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(self.scalar(Number::from_f64(v).map_or(Value::Null, Value::Number)))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(self.scalar(Value::String(v.to_owned())))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(self.scalar(Value::String(v)))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<Value, A::Error> {
        let Shape::List(element, cap) = self.shape else {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            return Ok(wrong_type(self.shape));
        };
        let mut list = Vec::new();
        while let Some(value) = seq.next_element_seed(Seed {
            shape: element,
            state: &mut *self.state,
        })? {
            self.count()?;
            if list.len() >= *cap {
                self.state.over_budget = true;
                return Err(serde::de::Error::custom("over budget"));
            }
            list.push(value);
        }
        Ok(Value::Array(list))
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<Value, A::Error> {
        let Shape::Object(fields) = self.shape else {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            return Ok(wrong_type(self.shape));
        };
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            match fields.iter().find(|(name, _)| *name == key) {
                Some((_, Shape::Skip)) => {
                    map.next_value::<IgnoredAny>()?;
                }
                Some((_, shape)) => {
                    let value = map.next_value_seed(Seed {
                        shape,
                        state: &mut *self.state,
                    })?;
                    self.count()?;
                    if object.insert(key, value).is_some() {
                        self.state.duplicates += 1;
                    }
                }
                None => {
                    if map.next_value::<Present>()?.0 {
                        let name = shorten(&key);
                        let unknown = &mut self.state.unknown;
                        if unknown.len() < MAX_WARNINGS || unknown.contains_key(&name) {
                            *unknown.entry(name).or_default() += 1;
                        } else {
                            *unknown.entry("(others)".into()).or_default() += 1;
                        }
                    }
                }
            }
        }
        Ok(Value::Object(object))
    }
}

/// Whether a value holds anything, without keeping it.
struct Present(bool);

impl<'de> Deserialize<'de> for Present {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PresentVisitor;

        impl<'de> Visitor<'de> for PresentVisitor {
            type Value = Present;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Present, E> {
                Ok(Present(v))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Present, E> {
                Ok(Present(true))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Present, E> {
                Ok(Present(true))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Present, E> {
                Ok(Present(true))
            }
            fn visit_str<E>(self, v: &str) -> Result<Present, E> {
                Ok(Present(!v.is_empty()))
            }
            fn visit_unit<E>(self) -> Result<Present, E> {
                Ok(Present(false))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Present, A::Error> {
                let mut any = false;
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    any = true;
                }
                Ok(Present(any))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Present, A::Error> {
                let mut any = false;
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {
                    any = true;
                }
                Ok(Present(any))
            }
        }

        deserializer.deserialize_any(PresentVisitor)
    }
}

// ---------------------------------------------------------------------------
// Taking values out of the tree
// ---------------------------------------------------------------------------

const WRONG_TYPE: &str = "values of an unexpected type not imported";

/// Removes `key` and returns it as text; empty if absent.
pub(super) fn take_text(map: &mut Map<String, Value>, key: &str, vault: &mut Builder) -> String {
    match map.remove(key) {
        Some(Value::String(text)) => text,
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        None | Some(Value::Null) => String::new(),
        Some(mut other) => {
            wipe(&mut other);
            vault.tally(WRONG_TYPE, 1);
            String::new()
        }
    }
}

pub(super) fn take_object(
    map: &mut Map<String, Value>,
    key: &str,
    vault: &mut Builder,
) -> Map<String, Value> {
    match map.remove(key) {
        None | Some(Value::Null) => Map::new(),
        Some(value) => object(value, vault).unwrap_or_default(),
    }
}

/// `value` as an object, or a warning.
pub(super) fn object(value: Value, vault: &mut Builder) -> Option<Map<String, Value>> {
    match value {
        Value::Object(object) => Some(object),
        mut other => {
            wipe(&mut other);
            vault.tally(WRONG_TYPE, 1);
            None
        }
    }
}

pub(super) fn take_array(
    map: &mut Map<String, Value>,
    key: &str,
    vault: &mut Builder,
) -> Vec<Value> {
    match map.remove(key) {
        Some(Value::Array(array)) => array,
        None | Some(Value::Null) => Vec::new(),
        Some(mut other) => {
            wipe(&mut other);
            vault.tally(WRONG_TYPE, 1);
            Vec::new()
        }
    }
}

/// Zeroes every string left in `value`.
pub(super) fn wipe(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(array) => array.iter_mut().for_each(wipe),
        Value::Object(object) => object.values_mut().for_each(wipe),
        _ => {}
    }
}

fn holds_something(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(_) => true,
        Value::String(text) => !text.is_empty(),
        Value::Array(array) => array.iter().any(holds_something),
        Value::Object(object) => object.values().any(holds_something),
    }
}

/// Counts under `what` the values nobody took, then wipes them.
pub(super) fn leftovers(mut map: Map<String, Value>, what: &str, vault: &mut Builder) {
    for value in map.values_mut() {
        if holds_something(value) {
            vault.tally(what, 1);
        }
        wipe(value);
    }
}
