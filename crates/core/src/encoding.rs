//! serde helpers: binary fields as URL-safe base64 without padding.
//!
//! Used with `#[serde(with = "crate::encoding::<module>")]` so that every
//! binary field of a stored or synchronized JSON structure has the same
//! textual form. The alphabet is the URL-safe one and there is no `=` padding.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

fn encode_base64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decode_base64<E: serde::de::Error>(text: &str) -> Result<Vec<u8>, E> {
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| E::custom("invalid base64url (unpadded) string"))
}

/// `[u8; N]` as a base64url string; deserializing requires exactly `N` bytes.
pub(crate) mod base64_array {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer, const N: usize>(
        value: &[u8; N],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&super::encode_base64(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
        deserializer: D,
    ) -> Result<[u8; N], D::Error> {
        let bytes = super::decode_base64(&String::deserialize(deserializer)?)?;
        bytes
            .try_into()
            .map_err(|_| D::Error::custom(format!("expected exactly {N} bytes")))
    }
}

/// `Vec<u8>` as a base64url string.
pub(crate) mod base64_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&super::encode_base64(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        super::decode_base64(&String::deserialize(deserializer)?)
    }
}

/// `Option<Vec<u8>>` as `null` or a base64url string.
pub(crate) mod base64_option_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        value: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serializer.serialize_some(&super::encode_base64(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| super::decode_base64(&text))
            .transpose()
    }
}
