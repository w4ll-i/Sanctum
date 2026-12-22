//! What every value goes through on its way into or out of JavaScript: size and
//! shape checks, wiped copies, and errors with a `code`.

use js_sys::{Function, JsString, Number, Object, Reflect, Uint8Array};
use sanctum_core::CoreError;
use serde::de::DeserializeOwned;
use serde::Serialize;
use wasm_bindgen::{JsCast, JsValue};
use zeroize::Zeroizing;

/// Largest integer a JavaScript number holds exactly.
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// A JavaScript `Error` with a `code` property.
pub(crate) fn error(code: &str, message: &str) -> JsValue {
    let error = js_sys::Error::new(message);
    // Cannot fail on a freshly created Error object.
    let _ = Reflect::set(&error, &"code".into(), &code.into());
    error.into()
}

fn malformed(message: &str) -> JsValue {
    error("Malformed", message)
}

pub(crate) fn core_error(e: CoreError) -> JsValue {
    let code = match e {
        CoreError::WeakKdfParams => "WeakKdfParams",
        CoreError::WrongPassword => "WrongPassword",
        CoreError::UntrustedGeneration => "UntrustedGeneration",
        CoreError::Decrypt => "Decrypt",
        CoreError::Malformed(_) => "Malformed",
        CoreError::InvalidSignature => "InvalidSignature",
        CoreError::Unauthorized => "Unauthorized",
        CoreError::PairingExpired => "PairingExpired",
        CoreError::PairingMismatch => "PairingMismatch",
        CoreError::Import(_) => "Import",
    };
    // The core's messages never contain input values.
    error(code, &e.to_string())
}

/// The UTF-16 length is checked before anything is copied into WASM memory: it
/// never exceeds the UTF-8 length.
fn check_string(value: &JsString, max: usize, what: &str) -> Result<(), JsValue> {
    if !value.is_string() {
        return Err(malformed(&format!("{what} must be a string")));
    }
    if value.length() as usize > max {
        return Err(too_large(what));
    }
    Ok(())
}

fn too_large(what: &str) -> JsValue {
    malformed(&format!("{what} is too large"))
}

/// A copy of a JavaScript string of at most `max` bytes, wiped on drop.
pub(crate) fn text(value: &JsString, max: usize, what: &str) -> Result<Zeroizing<String>, JsValue> {
    check_string(value, max, what)?;
    let text = value
        .as_string()
        .map(Zeroizing::new)
        .ok_or_else(|| malformed(&format!("{what} must be a string")))?;
    if text.len() > max {
        return Err(too_large(what));
    }
    Ok(text)
}

/// Like [`text`], for passwords: read one UTF-16 unit at a time into a buffer
/// that is never reallocated, so that no unwiped partial copy is left (slower,
/// for short values). Lone surrogates become U+FFFD, as with `TextEncoder`.
pub(crate) fn secret(
    value: &JsString,
    max: usize,
    what: &str,
) -> Result<Zeroizing<String>, JsValue> {
    check_string(value, max, what)?;
    // A UTF-16 unit takes at most 3 bytes of UTF-8.
    let mut text = Zeroizing::new(String::with_capacity(value.length() as usize * 3));
    text.extend(
        char::decode_utf16(value.iter()).map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER)),
    );
    if text.len() > max {
        return Err(too_large(what));
    }
    Ok(text)
}

/// The length of a typed array, read with the getter of the language itself:
/// a subclass or an own property can make `data.length` say anything.
fn real_length(data: &Uint8Array) -> Option<u32> {
    let prototype = Object::get_prototype_of(&Uint8Array::new_with_length(0));
    let typed_array = Object::get_prototype_of(&prototype);
    let descriptor = Object::get_own_property_descriptor(&typed_array, &"length".into());
    let getter: Function = Reflect::get(&descriptor, &"get".into())
        .ok()?
        .dyn_into()
        .ok()?;
    // Throws, and so returns `None`, on anything that is not a typed array.
    let length = getter.call0(data).ok()?.as_f64()?;
    Some(length as u32)
}

/// A copy of a `Uint8Array` of at most `max` bytes, wiped on drop.
pub(crate) fn bytes(data: &Uint8Array, max: usize) -> Result<Zeroizing<Vec<u8>>, JsValue> {
    let not_bytes = || malformed("data must be a Uint8Array");
    if !data.is_instance_of::<Uint8Array>() {
        return Err(not_bytes());
    }
    let length = real_length(data).ok_or_else(not_bytes)?;
    if Reflect::get(data, &"length".into())
        .ok()
        .and_then(|v| v.as_f64())
        != Some(length.into())
    {
        return Err(malformed("data has an inconsistent length"));
    }
    if length as usize > max {
        return Err(too_large("data"));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(length as usize)
        .map_err(|_| too_large("data"))?;
    bytes.resize(length as usize, 0);
    // A detached buffer has length 0 and cannot be copied from.
    if length > 0 {
        // A plain array of our own: nothing on it is overridden. Copying from a
        // typed array reads its real content, whatever its properties say.
        let copy = Uint8Array::new(data);
        if copy.length() != length {
            return Err(malformed("data has an inconsistent length"));
        }
        copy.copy_to(&mut bytes);
        copy.fill(0, 0, length);
    }
    Ok(bytes)
}

/// Parses a JSON object of at most `max` bytes.
pub(crate) fn parse_json<T: DeserializeOwned>(
    value: &JsString,
    max: usize,
    what: &str,
) -> Result<T, JsValue> {
    // serde would also read a struct from an array.
    parse(value, max, what, '{', "object")
}

/// Parses a JSON array of at most `max` bytes.
pub(crate) fn parse_json_array<T: DeserializeOwned>(
    value: &JsString,
    max: usize,
    what: &str,
) -> Result<Vec<T>, JsValue> {
    parse(value, max, what, '[', "array")
}

fn parse<T: DeserializeOwned>(
    value: &JsString,
    max: usize,
    what: &str,
    opening: char,
    shape: &str,
) -> Result<T, JsValue> {
    let json = text(value, max, what)?;
    if !json.trim_start().starts_with(opening) {
        return Err(malformed(&format!("{what} must be a JSON {shape}")));
    }
    // Position and category only: serde_json's own message can quote the input.
    serde_json::from_str(&json).map_err(|e| {
        malformed(&format!(
            "invalid {what} ({:?} error at line {}, column {})",
            e.classify(),
            e.line(),
            e.column()
        ))
    })
}

/// `value` as JSON in a JavaScript string. The WASM buffer is allocated once, at
/// its final size, and wiped.
pub(crate) fn json_string<T: Serialize>(value: &T) -> Result<JsString, JsValue> {
    let failed = |_| malformed("value cannot be written as JSON");
    let mut size = ByteCount(0);
    serde_json::to_writer(&mut size, value).map_err(failed)?;
    let mut json = Zeroizing::new(Vec::new());
    json.try_reserve_exact(size.0)
        .map_err(|_| malformed("not enough memory"))?;
    serde_json::to_writer(&mut *json, value).map_err(failed)?;
    let json = std::str::from_utf8(&json).map_err(|_| malformed("value is not UTF-8"))?;
    Ok(JsString::from(json))
}

struct ByteCount(usize);

impl std::io::Write for ByteCount {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0 += data.len();
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A time in Unix-epoch milliseconds, from a JavaScript number. Nothing else is
/// converted to one (`null` is not 0).
pub(crate) fn millis(now_ms: &Number) -> Result<u64, JsValue> {
    let invalid = || malformed("time must be a whole number of milliseconds");
    let now_ms = now_ms.as_f64().ok_or_else(invalid)?;
    if now_ms.fract() == 0.0 && (0.0..=MAX_SAFE_INTEGER).contains(&now_ms) {
        Ok(now_ms as u64)
    } else {
        Err(invalid())
    }
}
