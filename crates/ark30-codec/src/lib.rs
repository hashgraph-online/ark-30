//! Strict deterministic CBOR subset for ARK-30 (`SPEC-ASSUMPTIONS.md`, A02/A08).
//!
//! Integer-key maps are ordered, all lengths and integers use shortest encoding,
//! and accepted objects consume the entire input. Limits apply before allocation.
#![forbid(unsafe_code)]

use std::fmt;

/// Maximum encoded object size.
pub const MAX_INPUT: usize = 256 * 1024;
/// Maximum byte-string length.
pub const MAX_BLOB: usize = 128 * 1024;
/// Maximum UTF-8 text length in bytes.
pub const MAX_TEXT: usize = 4096;
/// Maximum number of entries in a container.
pub const MAX_ITEMS: usize = 64;
/// Maximum nesting, counting the top-level value as depth zero.
pub const MAX_DEPTH: usize = 16;

/// Values permitted by the provisional wire profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Value {
    /// Unsigned integer.
    Unsigned(u64),
    /// Strictly negative integer within i64.
    Negative(i64),
    /// Byte string.
    Bytes(Vec<u8>),
    /// UTF-8 text.
    Text(String),
    /// Ordered array.
    Array(Vec<Value>),
    /// Strictly ascending unsigned-integer keys.
    Map(Vec<(u64, Value)>),
    /// Text-key map, admitted only by the explicitly versioned v2 codec.
    TextMap(Vec<(String, Value)>),
}

/// Structural errors deliberately contain no input data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// A declared or encoded resource exceeds a limit.
    Limit,
    /// Input ends within a value.
    Truncated,
    /// A value has a nonshortest representation or unordered/duplicate map key.
    NonCanonical,
    /// Type is forbidden or invalid for the profile.
    InvalidType,
    /// Text is not valid UTF-8.
    InvalidUtf8,
    /// Signed integer is outside i64.
    IntegerRange,
    /// Additional data follows the top-level object.
    TrailingData,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Limit => "CBOR resource limit exceeded",
            Self::Truncated => "truncated CBOR",
            Self::NonCanonical => "noncanonical CBOR",
            Self::InvalidType => "forbidden CBOR type",
            Self::InvalidUtf8 => "invalid CBOR UTF-8",
            Self::IntegerRange => "CBOR integer out of range",
            Self::TrailingData => "trailing CBOR data",
        })
    }
}

impl std::error::Error for Error {}

/// Construct the canonical integer value for a signed timestamp.
pub fn integer(value: i64) -> Value {
    if value < 0 {
        Value::Negative(value)
    } else {
        Value::Unsigned(value as u64)
    }
}

/// Encode a value within profile limits. Invalid map order is never repaired.
pub fn encode(value: &Value) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    write(value, 0, &mut bytes, false)?;
    Ok(bytes)
}

/// V2 canonical encoding admits homogeneous text-key maps. V1 remains strict.
pub fn encode_v2(value: &Value) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    write(value, 0, &mut bytes, true)?;
    Ok(bytes)
}

/// Decode exactly one canonical object with bounded allocations and recursion.
pub fn decode(bytes: &[u8]) -> Result<Value, Error> {
    decode_profile(bytes, false)
}

/// Decode the v2 CBOR subset, including bytewise-ordered text-key maps.
pub fn decode_v2(bytes: &[u8]) -> Result<Value, Error> {
    decode_profile(bytes, true)
}

fn decode_profile(bytes: &[u8], text_maps: bool) -> Result<Value, Error> {
    if bytes.len() > MAX_INPUT {
        return Err(Error::Limit);
    }
    let mut reader = Reader {
        bytes,
        position: 0,
        text_maps,
    };
    let value = reader.value(0)?;
    if reader.position != bytes.len() {
        return Err(Error::TrailingData);
    }
    // Defense in depth: signed objects cannot have alternative representations.
    if (if text_maps {
        encode_v2(&value)
    } else {
        encode(&value)
    })?
    .as_slice()
        != bytes
    {
        return Err(Error::NonCanonical);
    }
    Ok(value)
}

fn head(major: u8, value: u64, bytes: &mut Vec<u8>) {
    let prefix = major << 5;
    match value {
        0..=23 => bytes.push(prefix | value as u8),
        24..=255 => bytes.extend_from_slice(&[prefix | 24, value as u8]),
        256..=65535 => {
            bytes.push(prefix | 25);
            bytes.extend_from_slice(&(value as u16).to_be_bytes());
        }
        65536..=4294967295 => {
            bytes.push(prefix | 26);
            bytes.extend_from_slice(&(value as u32).to_be_bytes());
        }
        _ => {
            bytes.push(prefix | 27);
            bytes.extend_from_slice(&value.to_be_bytes());
        }
    }
}

fn write(value: &Value, depth: usize, bytes: &mut Vec<u8>, text_maps: bool) -> Result<(), Error> {
    if depth > MAX_DEPTH {
        return Err(Error::Limit);
    }
    match value {
        Value::Unsigned(value) => head(0, *value, bytes),
        Value::Negative(value) => {
            if *value >= 0 {
                return Err(Error::InvalidType);
            }
            head(1, (-1_i128 - i128::from(*value)) as u64, bytes);
        }
        Value::Bytes(value) => {
            if value.len() > MAX_BLOB {
                return Err(Error::Limit);
            }
            head(2, value.len() as u64, bytes);
            bytes.extend_from_slice(value);
        }
        Value::Text(value) => {
            if value.len() > MAX_TEXT {
                return Err(Error::Limit);
            }
            head(3, value.len() as u64, bytes);
            bytes.extend_from_slice(value.as_bytes());
        }
        Value::Array(values) => {
            if values.len() > MAX_ITEMS {
                return Err(Error::Limit);
            }
            head(4, values.len() as u64, bytes);
            for value in values {
                write(value, depth + 1, bytes, text_maps)?;
            }
        }
        Value::Map(values) => {
            if values.len() > MAX_ITEMS {
                return Err(Error::Limit);
            }
            if values.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
                return Err(Error::NonCanonical);
            }
            head(5, values.len() as u64, bytes);
            for (key, value) in values {
                head(0, *key, bytes);
                write(value, depth + 1, bytes, text_maps)?;
            }
        }
        Value::TextMap(values) => {
            if !text_maps {
                return Err(Error::InvalidType);
            }
            if values.len() > MAX_ITEMS {
                return Err(Error::Limit);
            }
            let keys = values
                .iter()
                .map(|(key, _)| encode_v2(&Value::Text(key.clone())))
                .collect::<Result<Vec<_>, _>>()?;
            if keys.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err(Error::NonCanonical);
            }
            head(5, values.len() as u64, bytes);
            for ((_, value), key) in values.iter().zip(keys) {
                bytes.extend_from_slice(&key);
                write(value, depth + 1, bytes, true)?;
            }
        }
    }
    if bytes.len() > MAX_INPUT {
        return Err(Error::Limit);
    }
    Ok(())
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
    text_maps: bool,
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        let end = self.position.checked_add(count).ok_or(Error::Limit)?;
        let value = self.bytes.get(self.position..end).ok_or(Error::Truncated)?;
        self.position = end;
        Ok(value)
    }

    fn header(&mut self) -> Result<(u8, u64), Error> {
        let byte = self.take(1)?[0];
        let major = byte >> 5;
        if major > 5 {
            return Err(Error::InvalidType);
        }
        let info = byte & 31;
        let (value, minimum) = match info {
            0..=23 => (u64::from(info), 0),
            24 => (u64::from(self.take(1)?[0]), 24),
            25 => {
                let b = self.take(2)?;
                (u64::from(u16::from_be_bytes([b[0], b[1]])), 256)
            }
            26 => {
                let b = self.take(4)?;
                (
                    u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]])),
                    65536,
                )
            }
            27 => {
                let b = self.take(8)?;
                (
                    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
                    4294967296,
                )
            }
            _ => return Err(Error::InvalidType),
        };
        if value < minimum {
            return Err(Error::NonCanonical);
        }
        Ok((major, value))
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::Limit);
        }
        let (major, value) = self.header()?;
        match major {
            0 => Ok(Value::Unsigned(value)),
            1 => {
                let magnitude = i64::try_from(value).map_err(|_| Error::IntegerRange)?;
                Ok(Value::Negative(-1 - magnitude))
            }
            2 | 3 => {
                let count = usize::try_from(value).map_err(|_| Error::Limit)?;
                if count > if major == 2 { MAX_BLOB } else { MAX_TEXT } {
                    return Err(Error::Limit);
                }
                let bytes = self.take(count)?;
                if major == 2 {
                    Ok(Value::Bytes(bytes.to_vec()))
                } else {
                    let text = std::str::from_utf8(bytes).map_err(|_| Error::InvalidUtf8)?;
                    Ok(Value::Text(text.to_owned()))
                }
            }
            4 | 5 => {
                let count = usize::try_from(value).map_err(|_| Error::Limit)?;
                if count > MAX_ITEMS {
                    return Err(Error::Limit);
                }
                if major == 4 {
                    let mut items = Vec::with_capacity(count);
                    for _ in 0..count {
                        items.push(self.value(depth + 1)?);
                    }
                    Ok(Value::Array(items))
                } else {
                    if self.text_maps
                        && count > 0
                        && self.bytes.get(self.position).is_some_and(|b| b >> 5 == 3)
                    {
                        let mut items = Vec::with_capacity(count);
                        let mut previous: Option<Vec<u8>> = None;
                        for _ in 0..count {
                            let start = self.position;
                            let Value::Text(key) = self.value(depth + 1)? else {
                                return Err(Error::InvalidType);
                            };
                            let encoded = self.bytes[start..self.position].to_vec();
                            if previous.as_ref().is_some_and(|last| last >= &encoded) {
                                return Err(Error::NonCanonical);
                            }
                            previous = Some(encoded);
                            items.push((key, self.value(depth + 1)?));
                        }
                        return Ok(Value::TextMap(items));
                    }
                    let mut items = Vec::with_capacity(count);
                    let mut previous = None;
                    for _ in 0..count {
                        let (key_type, key) = self.header()?;
                        if key_type != 0 {
                            return Err(Error::InvalidType);
                        }
                        if previous.is_some_and(|last| key <= last) {
                            return Err(Error::NonCanonical);
                        }
                        previous = Some(key);
                        items.push((key, self.value(depth + 1)?));
                    }
                    Ok(Value::Map(items))
                }
            }
            _ => Err(Error::InvalidType),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn v2_text_maps_keep_v1_strict_and_enforce_encoded_key_order() {
        let value = Value::TextMap(vec![
            ("z".into(), Value::Unsigned(1)),
            ("aa".into(), Value::Unsigned(2)),
        ]);
        let bytes = encode_v2(&value).unwrap();
        assert_eq!(bytes, vec![0xa2, 0x61, b'z', 1, 0x62, b'a', b'a', 2]);
        assert_eq!(decode_v2(&bytes).unwrap(), value);
        assert!(encode(&value).is_err());
        assert!(decode(&bytes).is_err());
        for bad in [
            vec![0xa2, 0x62, b'a', b'a', 2, 0x61, b'z', 1],
            vec![0xa2, 0x61, b'z', 1, 0x61, b'z', 2],
            vec![0xa2, 0x61, b'z', 1, 1, 2],
        ] {
            assert!(decode_v2(&bad).is_err());
        }
        let nested = Value::Map(vec![(0, value)]);
        let bytes = encode_v2(&nested).unwrap();
        assert!(decode(&bytes).is_err());
        assert_eq!(decode_v2(&bytes).unwrap(), nested);
    }

    #[test]
    fn rfc8949_integer_and_string_examples() {
        let cases = [
            (Value::Unsigned(0), vec![0]),
            (Value::Unsigned(23), vec![0x17]),
            (Value::Unsigned(24), vec![0x18, 0x18]),
            (Value::Unsigned(1000), vec![0x19, 3, 0xe8]),
            (Value::Unsigned(1_000_000), vec![0x1a, 0, 0x0f, 0x42, 0x40]),
            (
                Value::Unsigned(u64::MAX),
                vec![0x1b, 255, 255, 255, 255, 255, 255, 255, 255],
            ),
            (Value::Negative(-1), vec![0x20]),
            (Value::Negative(-1000), vec![0x39, 3, 0xe7]),
            (
                Value::Negative(i64::MIN),
                vec![0x3b, 0x7f, 255, 255, 255, 255, 255, 255, 255],
            ),
            (
                Value::Text("IETF".into()),
                vec![0x64, 0x49, 0x45, 0x54, 0x46],
            ),
            (Value::Bytes(vec![1, 2, 3, 4]), vec![0x44, 1, 2, 3, 4]),
        ];
        for (value, bytes) in cases {
            assert_eq!(encode(&value).unwrap(), bytes);
            assert_eq!(decode(&bytes).unwrap(), value);
        }
    }

    #[test]
    fn malformed_and_alternative_encodings_fail_closed() {
        for bytes in [
            vec![0x18, 0],                                       // nonshortest unsigned
            vec![0x38, 0],                                       // nonshortest negative
            vec![0x58, 0],                                       // nonshortest length
            vec![0xa2, 1, 0, 1, 0],                              // duplicate keys
            vec![0xa2, 2, 0, 1, 0],                              // wrong order
            vec![0xa1, 0x61, b'a', 0],                           // text key
            vec![0x9f, 0xff],                                    // indefinite
            vec![0xf9, 0, 0],                                    // float
            vec![0xf4],                                          // boolean
            vec![0xf6],                                          // null
            vec![0xc0, 0],                                       // tag
            vec![0x61, 0xff],                                    // invalid UTF-8
            vec![0, 0],                                          // trailing value
            vec![0x3b, 0xff, 255, 255, 255, 255, 255, 255, 255], // i64 underflow
        ] {
            assert!(
                decode(&bytes).is_err(),
                "accepted malformed input: {bytes:x?}"
            );
        }
    }

    #[test]
    fn hostile_lengths_and_nesting_are_bounded() {
        assert_eq!(
            decode(&[0x5b, 255, 255, 255, 255, 255, 255, 255, 255]),
            Err(Error::Limit)
        );
        assert_eq!(decode(&[0x98, 65]), Err(Error::Limit));
        let mut deep = vec![0x81; MAX_DEPTH + 1];
        deep.push(0);
        assert_eq!(decode(&deep), Err(Error::Limit));
        assert_eq!(
            encode(&Value::Bytes(vec![0; MAX_BLOB + 1])),
            Err(Error::Limit)
        );
        assert_eq!(encode(&Value::Negative(0)), Err(Error::InvalidType));
    }

    #[test]
    fn every_truncated_prefix_is_rejected() {
        let object = Value::Map(vec![(
            1,
            Value::Array(vec![Value::Text("ARK".into()), Value::Bytes(vec![0; 64])]),
        )]);
        let bytes = encode(&object).unwrap();
        for end in 0..bytes.len() {
            assert!(decode(&bytes[..end]).is_err());
        }
        assert_eq!(decode(&bytes).unwrap(), object);
    }
}
