//! Isolated OS memory allocation and page-locking primitives for [`super::KeyArena`].
//!
//! This is the only module in `oriel-core` permitted to contain `unsafe` code.
//! Every `unsafe` block carries an explicit `SAFETY` justification.
//!
//! On Unix and Windows, each arena allocates dedicated whole OS pages (`mmap` /
//! `VirtualAlloc`) so `munlock` / `VirtualUnlock` on drop can never unlock a
//! neighboring heap allocation sharing the same page.

#![allow(unsafe_code)]

use zeroize::Zeroize;

use crate::arena::MemoryLockStatus;
use crate::error::CryptoError;

#[cfg(unix)]
pub(super) struct OsBuffer {
    ptr: *mut u8,
    mapped_len: usize,
    user_len: usize,
    lock_status: MemoryLockStatus,
}

#[cfg(unix)]
// SAFETY: `OsBuffer` uniquely owns its anonymous `mmap` region (analogous to
// `Box<[u8]>`), with no shared interior mutability or thread-local state.
unsafe impl Send for OsBuffer {}

#[cfg(unix)]
// SAFETY: Shared references `&OsBuffer` only expose `&[u8]` (read-only access),
// with no interior mutability.
unsafe impl Sync for OsBuffer {}

#[cfg(unix)]
impl OsBuffer {
    pub(super) fn allocate(user_len: usize) -> Result<Self, CryptoError> {
        let page_size = os_page_size();
        let mapped_len = user_len
            .checked_next_multiple_of(page_size)
            .ok_or(CryptoError::AllocationFailed)?;

        // SAFETY: `mmap` with `MAP_PRIVATE | MAP_ANONYMOUS`, fd `-1`, offset `0`
        // and non-zero `mapped_len` allocates fresh, zero-initialized, page-aligned
        // read/write memory owned solely by this process.
        let raw = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                mapped_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };

        if raw == libc::MAP_FAILED || raw.is_null() {
            return Err(CryptoError::AllocationFailed);
        }

        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: `raw` is a valid, page-aligned mapping of `mapped_len` bytes
            // returned by `mmap` above. `MADV_DONTDUMP` is a best-effort advisory
            // hint excluding key pages from core dumps.
            let _ = unsafe { libc::madvise(raw, mapped_len, libc::MADV_DONTDUMP) };
        }

        // SAFETY: `raw` is a valid, page-aligned mapping of `mapped_len` bytes
        // owned by this struct.
        let mlock_rc = unsafe { libc::mlock(raw, mapped_len) };
        let lock_status = lock_status_from_unix_rc(mlock_rc, std::io::Error::last_os_error());

        Ok(Self {
            ptr: raw.cast::<u8>(),
            mapped_len,
            user_len,
            lock_status,
        })
    }

    pub(super) fn lock_status(&self) -> MemoryLockStatus {
        self.lock_status
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        // SAFETY: `self.ptr` points to a live, page-aligned allocation of
        // `self.mapped_len >= self.user_len` initialized bytes for the lifetime
        // of `&self`.
        unsafe { core::slice::from_raw_parts(self.ptr, self.user_len) }
    }

    pub(super) fn as_bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: `self.ptr` points to a live, uniquely owned, page-aligned
        // allocation of `self.mapped_len >= self.user_len` initialized bytes
        // for the lifetime of `&mut self`.
        unsafe { core::slice::from_raw_parts_mut(self.ptr, self.user_len) }
    }

    pub(super) fn zeroize_all(&mut self) {
        // SAFETY: `self.ptr` points to a live, uniquely owned allocation of
        // `self.mapped_len` writable bytes.
        let full = unsafe { core::slice::from_raw_parts_mut(self.ptr, self.mapped_len) };
        full.zeroize();
    }
}

#[cfg(unix)]
impl Drop for OsBuffer {
    fn drop(&mut self) {
        self.zeroize_all();

        if self.lock_status == MemoryLockStatus::Locked {
            // SAFETY: `self.ptr` and `self.mapped_len` match the exact dedicated
            // page-aligned region locked by `libc::mlock` in `allocate`.
            let _ = unsafe { libc::munlock(self.ptr.cast::<libc::c_void>(), self.mapped_len) };
        }

        // SAFETY: `self.ptr` and `self.mapped_len` match the exact mapping
        // created by `libc::mmap` in `allocate`, and `self.ptr` is never used
        // after `drop`.
        let _ = unsafe { libc::munmap(self.ptr.cast::<libc::c_void>(), self.mapped_len) };
    }
}

#[cfg(unix)]
fn os_page_size() -> usize {
    // SAFETY: `sysconf(_SC_PAGESIZE)` is a standard POSIX query with no pointer
    // arguments or memory side effects.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size)
        .ok()
        .filter(|&v| v > 0)
        .unwrap_or(4096)
}

#[cfg(unix)]
pub(super) fn lock_status_from_unix_rc(rc: libc::c_int, err: std::io::Error) -> MemoryLockStatus {
    if rc == 0 {
        MemoryLockStatus::Locked
    } else {
        MemoryLockStatus::Degraded {
            os_error: err.raw_os_error(),
        }
    }
}

#[cfg(windows)]
pub(super) struct OsBuffer {
    ptr: *mut u8,
    mapped_len: usize,
    user_len: usize,
    lock_status: MemoryLockStatus,
}

#[cfg(windows)]
// SAFETY: `OsBuffer` uniquely owns its `VirtualAlloc` region (analogous to
// `Box<[u8]>`), with no shared interior mutability or thread-local state.
unsafe impl Send for OsBuffer {}

#[cfg(windows)]
// SAFETY: Shared references `&OsBuffer` only expose `&[u8]` (read-only access),
// with no interior mutability.
unsafe impl Sync for OsBuffer {}

#[cfg(windows)]
impl OsBuffer {
    pub(super) fn allocate(user_len: usize) -> Result<Self, CryptoError> {
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualLock,
        };

        // SAFETY: `VirtualAlloc` with null base address reserves and commits
        // fresh zero-initialized page-aligned read/write memory.
        let raw = unsafe {
            VirtualAlloc(
                core::ptr::null(),
                user_len,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if raw.is_null() {
            return Err(CryptoError::AllocationFailed);
        }

        // SAFETY: `raw` is a live `VirtualAlloc` allocation of at least `user_len` bytes.
        let locked = unsafe { VirtualLock(raw, user_len) };
        let lock_status = if locked != 0 {
            MemoryLockStatus::Locked
        } else {
            MemoryLockStatus::Degraded {
                os_error: std::io::Error::last_os_error().raw_os_error(),
            }
        };

        Ok(Self {
            ptr: raw.cast::<u8>(),
            mapped_len: user_len,
            user_len,
            lock_status,
        })
    }

    pub(super) fn lock_status(&self) -> MemoryLockStatus {
        self.lock_status
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        // SAFETY: `self.ptr` points to a live allocation of `self.user_len`
        // initialized bytes for the lifetime of `&self`.
        unsafe { core::slice::from_raw_parts(self.ptr, self.user_len) }
    }

    pub(super) fn as_bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: `self.ptr` points to a live, uniquely owned allocation of
        // `self.user_len` initialized bytes for the lifetime of `&mut self`.
        unsafe { core::slice::from_raw_parts_mut(self.ptr, self.user_len) }
    }

    pub(super) fn zeroize_all(&mut self) {
        // SAFETY: `self.ptr` points to a live, uniquely owned allocation of
        // `self.mapped_len` writable bytes.
        let full = unsafe { core::slice::from_raw_parts_mut(self.ptr, self.mapped_len) };
        full.zeroize();
    }
}

#[cfg(windows)]
impl Drop for OsBuffer {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree, VirtualUnlock};

        self.zeroize_all();

        if self.lock_status == MemoryLockStatus::Locked {
            // SAFETY: `self.ptr` and `self.mapped_len` match the exact region
            // locked by `VirtualLock` in `allocate`.
            let _ = unsafe { VirtualUnlock(self.ptr.cast::<core::ffi::c_void>(), self.mapped_len) };
        }

        // SAFETY: `self.ptr` was returned by `VirtualAlloc`, `dwSize` is `0` as
        // required for `MEM_RELEASE`, and `self.ptr` is never used after `drop`.
        let _ = unsafe { VirtualFree(self.ptr.cast::<core::ffi::c_void>(), 0, MEM_RELEASE) };
    }
}

#[cfg(not(any(unix, windows)))]
pub(super) struct OsBuffer {
    buf: Box<[u8]>,
}

#[cfg(not(any(unix, windows)))]
impl OsBuffer {
    pub(super) fn allocate(user_len: usize) -> Result<Self, CryptoError> {
        Ok(Self {
            buf: vec![0u8; user_len].into_boxed_slice(),
        })
    }

    pub(super) fn lock_status(&self) -> MemoryLockStatus {
        MemoryLockStatus::Unsupported
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub(super) fn as_bytes_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }

    pub(super) fn zeroize_all(&mut self) {
        self.buf.zeroize();
    }
}

#[cfg(not(any(unix, windows)))]
impl Drop for OsBuffer {
    fn drop(&mut self) {
        self.zeroize_all();
    }
}
