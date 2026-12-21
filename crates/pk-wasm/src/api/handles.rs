//! Tables of secrets that JavaScript knows only by number.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};

/// Shared by all tables, so that a handle of one kind never fits another.
static NEXT_HANDLE: AtomicU32 = AtomicU32::new(1);

pub(super) struct Handles<T>(RefCell<HashMap<u32, T>>);

impl<T> Handles<T> {
    pub(super) fn new() -> Self {
        Self(RefCell::new(HashMap::new()))
    }

    pub(super) fn insert(&self, value: T) -> u32 {
        let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
        self.0.borrow_mut().insert(handle, value);
        handle
    }

    /// Removes the value, so that nothing can use it a second time.
    pub(super) fn take(&self, handle: u32) -> Option<T> {
        self.0.borrow_mut().remove(&handle)
    }

    pub(super) fn read<R>(&self, handle: u32, run: impl FnOnce(&T) -> R) -> Option<R> {
        self.0.borrow().get(&handle).map(run)
    }

    pub(super) fn change<R>(&self, handle: u32, run: impl FnOnce(&mut T) -> R) -> Option<R> {
        self.0.borrow_mut().get_mut(&handle).map(run)
    }
}
