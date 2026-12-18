//! Opt-in diagnostics for engine/perf. Keep the platform allocator and forward
//! zeroed allocations and reallocations directly to preserve its behavior.
use std::alloc::{GlobalAlloc, Layout};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[cfg(windows)]
use mimalloc::MiMalloc as Platform;
#[cfg(not(windows))]
use std::alloc::System as Platform;

#[global_allocator]
static GLOBAL: Counting = Counting;

struct Counting;
static REQUESTS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
static REALLOCS: AtomicU64 = AtomicU64::new(0);
static DEALLOCS: AtomicU64 = AtomicU64::new(0);
static REALLOC_OLD_BYTES: AtomicU64 = AtomicU64::new(0);
static DEALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

// Requested payload only. A successful realloc replaces its old layout;
// the allocator's internal scratch space and committed pages are not visible here.
static LIVE: AtomicU64 = AtomicU64::new(0);
static PEAK: AtomicU64 = AtomicU64::new(0);

fn record(ptr: *mut u8, size: usize, old: usize) -> *mut u8 {
    if !ptr.is_null() {
        if size > old {
            let delta = (size - old) as u64;
            let live = LIVE.fetch_add(delta, Relaxed).wrapping_add(delta);
            PEAK.fetch_max(live, Relaxed);
        } else {
            LIVE.fetch_sub((old - size) as u64, Relaxed);
        }
        REQUESTS.fetch_add(1, Relaxed);
        BYTES.fetch_add(size as u64, Relaxed);
    }
    ptr
}

// SAFETY: each operation forwards the caller's pointer and layout unchanged to
// the same allocator. The counters never allocate or access the returned memory.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(unsafe { Platform.alloc(layout) }, layout.size(), 0)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(unsafe { Platform.alloc_zeroed(layout) }, layout.size(), 0)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        DEALLOCS.fetch_add(1, Relaxed);
        DEALLOC_BYTES.fetch_add(layout.size() as u64, Relaxed);
        LIVE.fetch_sub(layout.size() as u64, Relaxed);
        unsafe { Platform.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let result = unsafe { Platform.realloc(ptr, layout, size) };
        if !result.is_null() {
            REALLOCS.fetch_add(1, Relaxed);
            REALLOC_OLD_BYTES.fetch_add(layout.size() as u64, Relaxed);
        }
        record(result, size, layout.size())
    }
}

pub(super) struct Report;

impl Drop for Report {
    fn drop(&mut self) {
        use std::io::Write;
        let requests = REQUESTS.load(Relaxed);
        let bytes = BYTES.load(Relaxed);
        let reallocs = REALLOCS.load(Relaxed);
        let deallocs = DEALLOCS.load(Relaxed);
        let old_bytes = REALLOC_OLD_BYTES.load(Relaxed);
        let freed = DEALLOC_BYTES.load(Relaxed);
        let live = LIVE.load(Relaxed);
        let peak = PEAK.load(Relaxed);
        let report = serde_json::json!({
            "live_bytes": live, "peak_live_bytes": peak,
            "requests": requests, "requested_bytes": bytes, "reallocs": reallocs,
            "deallocs": deallocs, "realloc_old_bytes": old_bytes, "dealloc_bytes": freed,
            "regions": synsema_core::native_tier::diagnostics::regions(),
            "copies": synsema_core::native_tier::diagnostics::copies(),
            "sites": synsema_core::native_tier::diagnostics::sites(),
            "jit": synsema_core::native_tier::diagnostics::snapshot(),
        });
        let _ = writeln!(std::io::stderr(), "SYNSEMA_PERF {report}");
    }
}
