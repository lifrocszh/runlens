//! Forwards signals sent to RunLens to the wrapped program.

use std::io::Write;
use std::os::raw::c_int;
use std::process::exit;
use std::sync::atomic::{AtomicU32, Ordering};

const SIGNALS_TO_FORWARD: [c_int; 4] = [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM];

/// Added to a signal's bit position when the kernel's terminal driver sent it.
const TERMINAL_SHIFT: c_int = 16;

/// One bit per pending signal and origin, so that no signal hides another.
static PENDING_SIGNALS: AtomicU32 = AtomicU32::new(0);

pub(crate) fn install_handlers() {
    let handler = record_signal as extern "C" fn(c_int, *mut libc::siginfo_t, *mut libc::c_void);
    for signal in SIGNALS_TO_FORWARD {
        unsafe {
            let mut action = std::mem::zeroed::<libc::sigaction>();
            action.sa_sigaction = handler as libc::sighandler_t;
            action.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(signal, &action, std::ptr::null_mut());
        }
    }
}

extern "C" fn record_signal(
    signal: c_int,
    info: *mut libc::siginfo_t,
    _context: *mut libc::c_void,
) {
    let position = if from_terminal(info) {
        signal + TERMINAL_SHIFT
    } else {
        signal
    };
    PENDING_SIGNALS.fetch_or(1 << position, Ordering::Relaxed);
}

#[cfg(target_os = "linux")]
fn from_terminal(info: *mut libc::siginfo_t) -> bool {
    // `kill` and friends use SI_USER, SI_TKILL or SI_QUEUE.
    !info.is_null() && unsafe { (*info).si_code } == libc::SI_KERNEL
}

/// macOS leaves `si_code` at zero and does not reliably set `si_pid`, so a
/// terminal signal cannot be told apart from `kill`. Forward everything: the
/// program may see Ctrl-C twice, but no signal is lost.
#[cfg(not(target_os = "linux"))]
fn from_terminal(_info: *mut libc::siginfo_t) -> bool {
    false
}

/// Must only be called while the child has not been reaped.
pub(crate) fn forward_pending(child_pid: u32) {
    let pending = PENDING_SIGNALS.swap(0, Ordering::Relaxed);
    if pending == 0 {
        return;
    }
    let Ok(child_pid) = libc::pid_t::try_from(child_pid) else {
        return;
    };

    for signal in SIGNALS_TO_FORWARD {
        let sent_to_runlens = pending & (1 << signal) != 0;
        let sent_by_terminal = pending & (1 << (signal + TERMINAL_SHIFT)) != 0;
        if sent_to_runlens || (sent_by_terminal && !terminal_reaches_child(signal, child_pid)) {
            unsafe { libc::kill(child_pid, signal) };
        }
    }
}

/// Whether a signal the terminal sent to RunLens also went to the child.
fn terminal_reaches_child(signal: c_int, child_pid: libc::pid_t) -> bool {
    let (same_group, session_leader) = unsafe {
        (
            libc::getpgid(child_pid) == libc::getpgrp(),
            libc::getsid(0) == libc::getpid(),
        )
    };
    // The terminal signals its whole foreground process group, except that a
    // hangup goes to the session leader alone.
    same_group && !(signal == libc::SIGHUP && session_leader)
}

pub(crate) fn terminate_with(signal: c_int) -> ! {
    let _ = std::io::stderr().flush();
    unsafe {
        libc::signal(signal, libc::SIG_DFL);
        libc::kill(libc::getpid(), signal);
    }
    exit(128 + signal);
}
