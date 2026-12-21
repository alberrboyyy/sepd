//! Clean stop of the daemon (`docs/sepd_serve.md` §11). Between the ACK of a xART SAVE and the end of its switch
//! (`Daemon::commit`) the SEP is ahead of the store, so SIGTERM, SIGINT and SIGHUP (terminal closed) must not end the process there.
//!
//! They are blocked before any thread exists (threads inherit the mask) and one thread waits for them with
//! `sigwait`. The work that must not be cut holds `section()`; the stop, and every normal exit, first takes
//! `closing()`, which waits for the sections in progress and lets no new one start. SIGKILL and a power cut are out of
//! reach: `Epoch::open` handles what they leave.
use std::os::unix::process::CommandExt;
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

pub const SIGHUP: i32 = 1;
pub const SIGINT: i32 = 2;
pub const SIGTERM: i32 = 15;
pub const STOPS: [i32; 3] = [SIGTERM, SIGINT, SIGHUP];

static WORK: RwLock<()> = RwLock::new(());

/// Held around work that a stop must not cut. Several threads may hold one at once; never nest two in one thread.
pub fn section() -> RwLockReadGuard<'static, ()> {
    WORK.read().unwrap_or_else(PoisonError::into_inner)
}

/// Taken just before leaving the process and kept until the end. Never call it while holding a `section()`.
pub fn closing() -> RwLockWriteGuard<'static, ()> {
    WORK.write().unwrap_or_else(PoisonError::into_inner)
}

/// `sigset_t` of Linux (glibc and musl, 64 bits): 1024 bits.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SigSet([u64; 16]);

const SIG_BLOCK: i32 = 0;
const SIG_UNBLOCK: i32 = 1;
const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;

extern "C" {
    fn sigemptyset(set: *mut SigSet) -> i32;
    fn sigaddset(set: *mut SigSet, sig: i32) -> i32;
    fn pthread_sigmask(how: i32, set: *const SigSet, old: *mut SigSet) -> i32;
    fn sigwait(set: *const SigSet, sig: *mut i32) -> i32;
    fn signal(sig: i32, handler: usize) -> usize;
}

fn set_of(sigs: &[i32]) -> SigSet {
    let mut s = SigSet([0; 16]);
    // SAFETY: `s` is a valid, writable sigset_t for both calls.
    unsafe {
        sigemptyset(&mut s);
        for &n in sigs {
            sigaddset(&mut s, n);
        }
    }
    s
}

/// Blocks the signals of `STOPS` in the calling thread. To call BEFORE any other thread is created. A signal ignored by
/// the parent (`sepd &` in a script: SIGINT, `nohup`: SIGHUP) stays ignored: `sigwait` would otherwise receive it.
pub fn block() -> SigSet {
    let mut sigs = Vec::new();
    for n in STOPS {
        // SAFETY: only the two predefined dispositions are installed, no handler function.
        if unsafe { signal(n, SIG_DFL) } == SIG_IGN {
            // SAFETY: as above.
            unsafe { signal(n, SIG_IGN) };
        } else {
            sigs.push(n);
        }
    }
    let s = set_of(&sigs);
    // SAFETY: `s` is a valid sigset_t; a null `old` is allowed.
    unsafe { pthread_sigmask(SIG_BLOCK, &s, std::ptr::null_mut()) };
    s
}

/// Starts the thread that waits for the signals of `set` (returned by `block`) and hands the first one to `on_signal`.
pub fn watch(set: SigSet, on_signal: impl FnOnce(i32) + Send + 'static) {
    std::thread::spawn(move || {
        let mut n = 0;
        // SAFETY: `set` and `n` are valid for the duration of the call.
        while unsafe { sigwait(&set, &mut n) } != 0 {}
        on_signal(n)
    });
}

/// The child gets the signals of `STOPS` unblocked (the mask survives fork and exec: it could not be stopped otherwise).
pub fn unblock_in_child(c: &mut std::process::Command) {
    let s = set_of(&STOPS);
    // SAFETY: the closure only calls pthread_sigmask, allowed between fork and exec, on data prepared before the fork.
    unsafe {
        c.pre_exec(move || match pthread_sigmask(SIG_UNBLOCK, &s, std::ptr::null_mut()) {
            0 => Ok(()),
            e => Err(std::io::Error::from_raw_os_error(e)),
        });
    }
}
