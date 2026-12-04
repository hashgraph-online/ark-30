use crate::Error;
use ark30_crypto::random_array;
use std::{fmt, str::FromStr};

const PREFIX: &str = "ark30:v1:";
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// A public, key-independent ARK-30 v1 identity, containing 256 random bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ark30Id([u8; 32]);

impl Ark30Id {
    /// Issue an ID independently of any signing keys or enrollment.
    pub fn generate() -> Result<Self, Error> {
        Ok(Self(random_array()?))
    }
}

impl fmt::Display for Ark30Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut encoded = [0; 52];
        let mut bits = 0;
        let mut buffer = 0u16;
        let mut n = 0;
        for &byte in &self.0 {
            buffer = (buffer << 8) | u16::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                encoded[n] = ALPHABET[usize::from((buffer >> bits) & 31)];
                n += 1;
            }
        }
        encoded[n] = ALPHABET[usize::from((buffer << (5 - bits)) & 31)];
        write!(
            f,
            "{PREFIX}{}",
            std::str::from_utf8(&encoded).map_err(|_| fmt::Error)?
        )
    }
}

impl FromStr for Ark30Id {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Error> {
        let encoded = value.strip_prefix(PREFIX).unwrap_or_default();
        if encoded.len() != 52 {
            return Err(Error::InvalidIdentity);
        }
        let mut bytes = [0; 32];
        let mut buffer = 0u16;
        let mut bits = 0;
        let mut n = 0;
        for c in encoded.bytes() {
            let digit = match c {
                b'a'..=b'z' => c - b'a',
                b'2'..=b'7' => c - b'2' + 26,
                _ => return Err(Error::InvalidIdentity),
            };
            buffer = (buffer << 5) | u16::from(digit);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                bytes[n] = (buffer >> bits) as u8;
                n += 1;
            }
        }
        if buffer & 15 != 0 {
            return Err(Error::InvalidIdentity);
        }
        Ok(Self(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_id_preserves_all_256_bits() {
        let sample = "ark30:v1:gvbabehtxainodxfvoemmdrbjqypbp7jdgg5vwxjmsywtbrhsv7a";
        assert_eq!(sample.parse::<Ark30Id>().unwrap().to_string(), sample);
        let bytes = core::array::from_fn(|i| i as u8);
        let id = Ark30Id(bytes);
        assert_eq!(
            id.to_string(),
            "ark30:v1:aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq"
        );
        assert_eq!(id.to_string().parse::<Ark30Id>().unwrap(), id);
        for invalid in [
            sample.to_uppercase(),
            sample[..60].into(),
            format!("{sample}="),
            format!("{}b", &sample[..60]),
            sample.replace('7', "0"),
        ] {
            assert!(invalid.parse::<Ark30Id>().is_err());
        }
    }
}
