//! Admission for native package state and host-side component executions.
//! Count limits supplement the isolated worker's OS memory limit; they are not
//! an allocator quota for trusted in-process Wasmtime or custom host providers.
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) struct Budget {
    used: AtomicUsize,
    capacity: usize,
    error: &'static str,
}
impl Budget {
    const fn new(capacity: usize, error: &'static str) -> Self {
        Self {
            used: AtomicUsize::new(0),
            capacity,
            error,
        }
    }
    pub(crate) fn acquire(&'static self) -> Result<Permit, String> {
        let mut used = self.used.load(Ordering::Acquire);
        loop {
            if used >= self.capacity {
                return Err(self.error.into());
            }
            match self.used.compare_exchange_weak(
                used,
                used + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(Permit(self)),
                Err(current) => used = current,
            }
        }
    }
}
pub(crate) struct Permit(&'static Budget);
impl Permit {
    /// Unconfirmed cleanup must not make room for another native owner.
    #[cfg(unix)]
    pub(crate) fn retire(self) {
        std::mem::forget(self);
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.used.fetch_sub(1, Ordering::Release);
    }
}
pub(crate) static PACKAGES: Budget = Budget::new(32, "native_package_capacity");
pub(crate) static EXECUTIONS: Budget = Budget::new(16, "native_execution_capacity");
#[cfg(unix)]
pub(crate) static WORKERS: Budget = Budget::new(16, "native_worker_capacity");
