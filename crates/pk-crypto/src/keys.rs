//! Strongly-typed secret key wrappers with automatic zeroization, redacted
//! `Debug` output, constant-time equality, and OS CSPRNG generation.

use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;

/// Length in bytes of symmetric 256-bit keys (`UserKey`, `WrappingKey`, `ItemDek`).
pub const KEY_LEN: usize = 32;

/// Length in bytes of a 192-bit XChaCha20-Poly1305 nonce.
pub const NONCE_LEN: usize = 24;

/// Fill `dest` with cryptographically secure random bytes from the OS CSPRNG.
pub fn fill_random(dest: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(dest).map_err(|_| CryptoError::RngFailed)
}

/// Fixed-size secret byte array that zeroizes on drop, omits `Clone` and
/// `Display`, redacts `Debug`, and compares in constant time.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes<const N: usize> {
    bytes: [u8; N],
}

impl<const N: usize> SecretBytes<N> {
    /// Wrap a fixed-size secret array.
    #[must_use]
    pub const fn from_array(bytes: [u8; N]) -> Self {
        Self { bytes }
    }

    /// Copy a secret from a byte slice, verifying exact length `N`.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        if slice.len() != N {
            return Err(CryptoError::InvalidLength {
                expected: N,
                actual: slice.len(),
            });
        }
        // Copy straight into the zeroizing wrapper; a temporary array would
        // leave an unwiped copy of the secret on the stack.
        let mut secret = Self { bytes: [0u8; N] };
        secret.bytes.copy_from_slice(slice);
        Ok(secret)
    }

    /// Generate `N` random secret bytes using the OS CSPRNG.
    pub fn random() -> Result<Self, CryptoError> {
        // Fill in place for the same reason as `try_from_slice`.
        let mut secret = Self { bytes: [0u8; N] };
        fill_random(&mut secret.bytes)?;
        Ok(secret)
    }

    /// Borrow the underlying secret bytes explicitly.
    #[must_use]
    pub const fn expose(&self) -> &[u8; N] {
        &self.bytes
    }

    /// Mutably borrow the underlying secret bytes explicitly.
    #[must_use]
    pub const fn expose_mut(&mut self) -> &mut [u8; N] {
        &mut self.bytes
    }
}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes([REDACTED])")
    }
}

impl<const N: usize> PartialEq for SecretBytes<N> {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.bytes.ct_eq(&other.bytes))
    }
}

impl<const N: usize> Eq for SecretBytes<N> {}

/// Heap-allocated variable-length secret buffer (e.g. decrypted plaintext or
/// password bytes) that zeroizes on drop, omits `Clone` and `Display`, and
/// redacts `Debug`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretVec {
    bytes: Vec<u8>,
}

impl SecretVec {
    /// Wrap an owned `Vec<u8>` as a zeroizing secret buffer.
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Copy bytes from a slice into a new zeroizing secret buffer.
    #[must_use]
    pub fn from_slice(slice: &[u8]) -> Self {
        Self {
            bytes: slice.to_vec(),
        }
    }

    /// Borrow the underlying secret bytes explicitly.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.bytes
    }

    /// Length of the secret buffer in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Allocated capacity, used by tests to prove a buffer never reallocated.
    #[cfg(test)]
    pub(crate) const fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    /// Returns `true` if the secret buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for SecretVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretVec([REDACTED])")
    }
}

impl PartialEq for SecretVec {
    fn eq(&self, other: &Self) -> bool {
        if self.bytes.len() != other.bytes.len() {
            return false;
        }
        bool::from(self.bytes.as_slice().ct_eq(other.bytes.as_slice()))
    }
}

impl Eq for SecretVec {}

macro_rules! define_key_type {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Zeroize, ZeroizeOnDrop)]
        pub struct $name {
            inner: SecretBytes<KEY_LEN>,
        }

        impl $name {
            /// Construct from a 32-byte key array.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
                Self {
                    inner: SecretBytes::from_array(bytes),
                }
            }

            /// Construct from a byte slice, verifying exact 32-byte length.
            pub fn try_from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
                Ok(Self {
                    inner: SecretBytes::try_from_slice(slice)?,
                })
            }

            /// Generate a fresh 256-bit key using the OS CSPRNG.
            pub fn random() -> Result<Self, CryptoError> {
                Ok(Self {
                    inner: SecretBytes::random()?,
                })
            }

            /// Borrow the underlying 32-byte key material explicitly.
            #[must_use]
            pub const fn expose(&self) -> &[u8; KEY_LEN] {
                self.inner.expose()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "([REDACTED])"))
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.inner == other.inner
            }
        }

        impl Eq for $name {}
    };
}

define_key_type!(
    /// Random 256-bit root vault key (`UserKey`).
    UserKey
);

define_key_type!(
    /// 256-bit key used to wrap per-item DEKs or `UserKey` envelopes
    /// (e.g. `ItemWrapKey`, `CollectionKey`, `AccountWrapKey`, `LocalUnlockKey`).
    WrappingKey
);

impl WrappingKey {
    /// Construct a [`WrappingKey`] directly from a zeroizing [`SecretBytes`]
    /// buffer without introducing an intermediate unwiped stack copy.
    #[must_use]
    pub(crate) const fn from_secret_bytes(inner: SecretBytes<KEY_LEN>) -> Self {
        Self { inner }
    }
}

define_key_type!(
    /// Random 256-bit per-item Data Encryption Key (`DEK`).
    ItemDek
);

/// Public 192-bit nonce for XChaCha20-Poly1305.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nonce24([u8; NONCE_LEN]);

impl Nonce24 {
    /// Wrap a 24-byte nonce array.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; NONCE_LEN]) -> Self {
        Self(bytes)
    }

    /// Copy a nonce from a byte slice, verifying exact 24-byte length.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; NONCE_LEN] = slice.try_into().map_err(|_| CryptoError::InvalidLength {
            expected: NONCE_LEN,
            actual: slice.len(),
        })?;
        Ok(Self(arr))
    }

    /// Generate a fresh 192-bit random nonce using the OS CSPRNG.
    pub fn random() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; NONCE_LEN];
        fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Borrow the 24-byte nonce.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; NONCE_LEN] {
        &self.0
    }
}
