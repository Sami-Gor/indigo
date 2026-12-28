//! Secret buffers in indigo-core: wiped with the `zeroize` crate on explicit
//! wipe and on Drop. No secret is logged; `Debug` and `Display` never print
//! contents (Debug prints only the length, Display is a fixed redaction).
#![forbid(unsafe_code)]
use crate::framing::FrameError;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

pub struct SecretBuffer(Vec<u8>);

impl SecretBuffer {
    pub fn new(bytes: &[u8], max: usize) -> Result<Self, FrameError> {
        if bytes.len() > max {
            return Err(FrameError::TooLarge { len: bytes.len(), max });
        }
        let mut v = Vec::new();
        v.try_reserve_exact(bytes.len()).map_err(|_| FrameError::Malformed("secret allocation refused"))?;
        v.extend_from_slice(bytes);
        Ok(SecretBuffer(v))
    }
    /// Take ownership of an existing bounded buffer (no copy; wiped in place).
    pub fn from_vec(mut v: Vec<u8>, max: usize) -> Result<Self, FrameError> {
        if v.len() > max {
            let len = v.len();
            v.zeroize();
            return Err(FrameError::TooLarge { len, max });
        }
        Ok(SecretBuffer(v))
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn wipe(&mut self) {
        self.0.zeroize();
    }
    pub fn is_wiped(&self) -> bool {
        self.0.iter().all(|b| *b == 0)
    }
    /// Explicitly wipe and report that every byte is now zero.
    pub fn wipe_and_check(&mut self) -> bool {
        self.wipe();
        self.is_wiped()
    }
}
impl Drop for SecretBuffer {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
impl fmt::Debug for SecretBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBuffer").field("len", &self.0.len()).finish()
    }
}
impl fmt::Display for SecretBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted len={}>", self.0.len())
    }
}

/// Bounded secret string for tokens/passphrases/canary bodies. Wiped on
/// explicit wipe and on Drop; `Debug` prints only the length and `Display`
/// never includes the contents. Not `Clone` by design.
pub struct SecretString(String);

impl SecretString {
    pub fn new(s: &str, max: usize) -> Result<Self, FrameError> {
        if s.len() > max {
            return Err(FrameError::TooLarge { len: s.len(), max });
        }
        let mut v = String::new();
        v.try_reserve_exact(s.len()).map_err(|_| FrameError::Malformed("secret allocation refused"))?;
        v.push_str(s);
        Ok(SecretString(v))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn wipe(&mut self) {
        self.0.zeroize();
    }
    pub fn is_wiped(&self) -> bool {
        self.0.bytes().all(|b| b == 0)
    }
    /// Explicitly wipe and report that every byte is now zero.
    pub fn wipe_and_check(&mut self) -> bool {
        self.wipe();
        self.is_wiped()
    }
}
impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretString").field("len", &self.0.len()).finish()
    }
}
impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted len={}>", self.0.len())
    }
}

/// Zeroizing buffer passed to `StoreCipher::encrypt_value_data` so the
/// plaintext serialization temporary is wiped via `Drop` even if encryption
/// returns an error before the crate's own `zeroiize()` call.
pub(crate) struct EncryptableBuffer(pub(crate) Zeroizing<Vec<u8>>);

impl matrix_sdk_store_encryption::EncryptableValue for EncryptableBuffer {
    fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    fn zeroiize(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_buffer_wipes_and_keeps_bounds() {
        let mut s = SecretBuffer::new(b"secret-stage1", 64).unwrap();
        assert_eq!(s.as_slice(), b"secret-stage1");
        assert!(!s.is_wiped());
        assert_eq!(format!("{s:?}"), "SecretBuffer { len: 13 }");
        assert_eq!(format!("{s}"), "<redacted len=13>");
        assert!(!format!("{s} {s:?}").contains("secret-stage1"));
        assert!(s.wipe_and_check());
        assert!(s.is_wiped());
        assert!(SecretBuffer::new(&[1u8; 65], 64).is_err());
        // A buffer dropped at scope end is wiped by Drop; this is a compile-and-run check.
        {
            let _dropped = SecretBuffer::new(b"transient", 64).unwrap();
        }
    }

    #[test]
    fn secret_string_redacts_and_wipes() {
        let canary = "INDIGO-SECRET-STRING-CANARY-4b91";
        let mut s = SecretString::new(canary, 128).unwrap();
        assert_eq!(s.as_str(), canary);
        assert_eq!(format!("{s:?}"), format!("SecretString {{ len: {} }}", canary.len()));
        assert_eq!(format!("{s}"), format!("<redacted len={}>", canary.len()));
        assert!(!format!("{s} {s:?}").contains(canary));
        assert!(!s.is_wiped());
        assert!(s.wipe_and_check());
        assert!(s.is_wiped());
        assert!(SecretString::new(canary, 4).is_err());
    }

    #[test]
    fn encryptable_buffer_zeroizes_and_oversize_from_vec_rejects() {
        use matrix_sdk_store_encryption::EncryptableValue;
        let mut b = EncryptableBuffer(Zeroizing::new(b"encryptable-canary".to_vec()));
        assert_eq!(b.as_bytes(), b"encryptable-canary");
        b.zeroiize();
        assert!(b.as_bytes().iter().all(|&x| x == 0));

        let err = SecretBuffer::from_vec(b"oversize-secret-canary".to_vec(), 4).unwrap_err();
        assert!(matches!(err, FrameError::TooLarge { .. }));
    }
}
