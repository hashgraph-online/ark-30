use crate::Error;
use zeroize::Zeroizing;

/// Maximum authenticated plaintext snapshot size.
pub const MAX_PLAINTEXT: usize = 120 * 1024;

/// Owned plaintext that zeroizes on drop and cannot be logged or cloned.
///
/// ```compile_fail
/// use ark30_keystore::SecretWriter;
/// let plaintext = SecretWriter::new().finish();
/// println!("{plaintext:?}"); // No accidental Debug exposure.
/// ```
pub struct SecretBytes(Zeroizing<Vec<u8>>);
impl SecretBytes {
    /// Take ownership of an already zeroizing plaintext allocation.
    pub fn new(bytes: Zeroizing<Vec<u8>>) -> Result<Self, Error> {
        if bytes.len() > MAX_PLAINTEXT {
            return Err(Error::Limit);
        }
        Ok(Self(bytes))
    }
    /// Deliberate scoped exposure to an authenticated encoder or decoder.
    pub fn with_bytes<T>(&self, operation: impl FnOnce(&[u8]) -> T) -> T {
        operation(&self.0)
    }
    /// Plaintext length, without exposing its contents.
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// Whether the plaintext is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Bounded private snapshot encoder, separate from Debug/Clone public CBOR values.
/// Its allocation never grows, so reallocations cannot abandon plaintext.
pub struct SecretWriter {
    bytes: Zeroizing<Vec<u8>>,
}
impl Default for SecretWriter {
    fn default() -> Self {
        Self::new()
    }
}
impl SecretWriter {
    /// Allocate one bounded plaintext buffer.
    pub fn new() -> Self {
        Self {
            bytes: Zeroizing::new(Vec::with_capacity(MAX_PLAINTEXT)),
        }
    }
    /// Append exact bytes without a length prefix.
    pub fn fixed(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() > MAX_PLAINTEXT.saturating_sub(self.bytes.len()) {
            return Err(Error::Limit);
        }
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
    /// Append a big-endian u64.
    pub fn u64(&mut self, value: u64) -> Result<(), Error> {
        self.fixed(&value.to_be_bytes())
    }
    /// Append a big-endian signed timestamp.
    pub fn i64(&mut self, value: i64) -> Result<(), Error> {
        self.fixed(&value.to_be_bytes())
    }
    /// Append a length-prefixed byte string; reject before modifying the buffer.
    pub fn blob(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len().checked_add(8).ok_or(Error::Limit)?
            > MAX_PLAINTEXT.saturating_sub(self.bytes.len())
        {
            return Err(Error::Limit);
        }
        self.u64(bytes.len() as u64)?;
        self.fixed(bytes)
    }
    /// Finish into a non-Debug zeroizing plaintext object.
    pub fn finish(self) -> SecretBytes {
        SecretBytes(self.bytes)
    }
}

/// Borrowing, bounded decoder for private snapshot fields.
pub struct SecretReader<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> SecretReader<'a> {
    /// Borrow an authenticated plaintext buffer; no copying or logging.
    pub fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_PLAINTEXT {
            return Err(Error::Limit);
        }
        Ok(Self { bytes, position: 0 })
    }
    /// Borrow the next exact number of bytes.
    pub fn fixed(&mut self, count: usize) -> Result<&'a [u8], Error> {
        let end = self.position.checked_add(count).ok_or(Error::Limit)?;
        let bytes = self
            .bytes
            .get(self.position..end)
            .ok_or(Error::InvalidFormat)?;
        self.position = end;
        Ok(bytes)
    }
    /// Read a big-endian u64.
    pub fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(
            self.fixed(8)?
                .try_into()
                .map_err(|_| Error::InvalidFormat)?,
        ))
    }
    /// Read a big-endian signed timestamp.
    pub fn i64(&mut self) -> Result<i64, Error> {
        Ok(i64::from_be_bytes(
            self.fixed(8)?
                .try_into()
                .map_err(|_| Error::InvalidFormat)?,
        ))
    }
    /// Borrow a byte string after enforcing the caller's field-specific bound.
    pub fn blob(&mut self, maximum: usize) -> Result<&'a [u8], Error> {
        let count = usize::try_from(self.u64()?).map_err(|_| Error::Limit)?;
        if count > maximum {
            return Err(Error::Limit);
        }
        self.fixed(count)
    }
    /// Require that the complete plaintext was consumed.
    pub fn finish(self) -> Result<(), Error> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::InvalidFormat)
        }
    }
}
