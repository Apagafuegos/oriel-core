//! OS memory-locked key arena with observable degradation status.

mod os;

use core::fmt;

use zeroize::ZeroizeOnDrop;

use crate::error::CryptoError;

/// Observable outcome of requesting OS memory locking (`mlock` / `VirtualLock`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryLockStatus {
    /// Memory pages are locked in RAM and excluded from swap (and core dumps on
    /// Linux/Android where `MADV_DONTDUMP` is supported).
    Locked,
    /// The OS refused to lock pages (for example, `RLIMIT_MEMLOCK` exceeded or
    /// insufficient privileges). The arena remains usable and still zeroizes on
    /// drop; callers should surface telemetry/warning.
    Degraded {
        /// Platform OS error code (`errno` on Unix, `GetLastError` on Windows)
        /// when available.
        os_error: Option<i32>,
    },
    /// The current target platform does not support OS memory locking (such as
    /// `wasm32-unknown-unknown`).
    Unsupported,
}

/// Contiguous secret memory arena backed by dedicated OS pages when available.
///
/// - Requests `mlock` (Unix) or `VirtualLock` (Windows) and degrades gracefully
///   with an observable [`MemoryLockStatus`] if the OS refuses.
/// - On `wasm32` (and other targets without OS page locking), compiles cleanly
///   and reports [`MemoryLockStatus::Unsupported`].
/// - Always zeroizes its entire buffer on drop (and on [`KeyArena::zeroize_now`]).
/// - Never implements `Clone` or `Display`, and redacts secret bytes in `Debug`.
pub struct KeyArena {
    inner: os::OsBuffer,
}

impl KeyArena {
    /// Allocate a zero-initialized secret arena of `len` bytes and request OS
    /// page locking.
    pub fn new(len: usize) -> Result<Self, CryptoError> {
        if len == 0 {
            return Err(CryptoError::InvalidLength {
                expected: 1,
                actual: 0,
            });
        }
        let inner = os::OsBuffer::allocate(len)?;
        Ok(Self { inner })
    }

    /// Allocate a secret arena and copy `secret` bytes into it.
    pub fn from_slice(secret: &[u8]) -> Result<Self, CryptoError> {
        let mut arena = Self::new(secret.len())?;
        arena.as_bytes_mut().copy_from_slice(secret);
        Ok(arena)
    }

    /// Observable OS memory-locking status for this arena.
    #[must_use]
    pub fn lock_status(&self) -> MemoryLockStatus {
        self.inner.lock_status()
    }

    /// Returns `true` if the underlying OS pages are actively locked in RAM.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.lock_status() == MemoryLockStatus::Locked
    }

    /// Usable byte length of the arena.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.as_bytes().len()
    }

    /// Returns `true` if the arena length is zero (always `false` for valid arenas).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Borrow the secret bytes stored in the arena.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }

    /// Mutably borrow the secret bytes stored in the arena.
    #[must_use]
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        self.inner.as_bytes_mut()
    }

    /// Overwrite all bytes in the live arena with zeros immediately.
    pub fn zeroize_now(&mut self) {
        self.inner.zeroize_all();
    }
}

impl ZeroizeOnDrop for KeyArena {}

impl fmt::Debug for KeyArena {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyArena")
            .field("len", &self.len())
            .field("lock_status", &self.lock_status())
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn unix_mlock_error_maps_to_degraded_status() {
        let err = std::io::Error::from_raw_os_error(libc::ENOMEM);
        assert_eq!(
            os::lock_status_from_unix_rc(-1, err),
            MemoryLockStatus::Degraded {
                os_error: Some(libc::ENOMEM),
            }
        );
        let ok = std::io::Error::from_raw_os_error(0);
        assert_eq!(
            os::lock_status_from_unix_rc(0, ok),
            MemoryLockStatus::Locked
        );
    }
}
