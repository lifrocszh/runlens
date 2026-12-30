//! Forwards signals sent to RunLens to the wrapped program.

use std::io::Write;
use std::os::raw::c_int;
use std::process::exit;
#[cfg(target_os = "macos")]
use std::sync::atomic::AtomicI32;
use std::sync::atomic::{AtomicU64, Ordering};

const SIGNALS_TO_FORWARD: [c_int; 6] = [
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGTERM,
    libc::SIGUSR1,
    libc::SIGUSR2,
];

/// Added to a signal's bit position when the kernel's terminal driver sent it.
const TERMINAL_SHIFT: c_int = 32;

/// One bit per pending signal and origin, so that no signal hides another.
static PENDING_SIGNALS: AtomicU64 = AtomicU64::new(0);

/// Handles the signals to forward, except those RunLens was started with ignored,
/// as under `nohup`. The wrapped program then inherits them ignored as well.
pub(crate) fn install_handlers() {
    // If inherited as ignored, the kernel would discard the program's exit status.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };
    let handler = record_signal as extern "C" fn(c_int, *mut libc::siginfo_t, *mut libc::c_void);
    for signal in SIGNALS_TO_FORWARD {
        unsafe {
            let mut action = std::mem::zeroed::<libc::sigaction>();
            libc::sigaction(signal, std::ptr::null(), &mut action);
            if action.sa_sigaction == libc::SIG_IGN {
                continue;
            }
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
    PENDING_SIGNALS.fetch_or(1_u64 << position, Ordering::Relaxed);
}

#[cfg(target_os = "linux")]
fn from_terminal(info: *mut libc::siginfo_t) -> bool {
    // `kill` and friends use SI_USER, SI_TKILL or SI_QUEUE.
    !info.is_null() && unsafe { (*info).si_code } == libc::SI_KERNEL
}

/// macOS leaves `si_code` at zero, but names the process that typed the key in
/// `si_pid`. Keep it so that `forward_pending` can look at that process.
#[cfg(target_os = "macos")]
static SENDERS: [AtomicI32; TERMINAL_SHIFT as usize] =
    [const { AtomicI32::new(0) }; TERMINAL_SHIFT as usize];

#[cfg(target_os = "macos")]
fn from_terminal(info: *mut libc::siginfo_t) -> bool {
    if let Some(info) = unsafe { info.as_ref() } {
        SENDERS[info.si_signo as usize].store(info.si_pid, Ordering::Relaxed);
    }
    false
}

#[cfg(target_os = "linux")]
fn typed_on_terminal(_signal: c_int) -> bool {
    false // `from_terminal` has already told them apart.
}

/// Whether Ctrl-C or Ctrl-\ most likely caused this signal: RunLens is in the
/// foreground and the sender holds a terminal's master side. A direct parent may
/// both own the terminal and signal RunLens alone, so its signals always count as
/// sent to RunLens. When unsure this says no: a duplicate is better than a loss.
#[cfg(target_os = "macos")]
fn typed_on_terminal(signal: c_int) -> bool {
    if !matches!(signal, libc::SIGINT | libc::SIGQUIT) {
        return false;
    }
    let sender = SENDERS[signal as usize].load(Ordering::Relaxed);
    sender > 0
        && sender != unsafe { libc::getppid() }
        && in_foreground()
        && crate::platform::holds_terminal_master(sender)
}

#[cfg(target_os = "macos")]
fn in_foreground() -> bool {
    use std::os::fd::AsRawFd;
    std::fs::File::open("/dev/tty")
        .is_ok_and(|terminal| unsafe { libc::tcgetpgrp(terminal.as_raw_fd()) == libc::getpgrp() })
}

/// Call once the wrapped program has started. A Ctrl-C from before that reached
/// RunLens alone, so it has to be forwarded.
pub(crate) fn program_started() {
    #[cfg(target_os = "macos")]
    for sender in &SENDERS {
        sender.store(0, Ordering::Relaxed);
    }
    let pending = PENDING_SIGNALS.swap(0, Ordering::Relaxed);
    PENDING_SIGNALS.fetch_or(sent_to_runlens(pending), Ordering::Relaxed);
}

/// Treats signals from the terminal as sent to RunLens alone.
fn sent_to_runlens(pending: u64) -> u64 {
    (pending | pending >> TERMINAL_SHIFT) & u64::from(u32::MAX)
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
        let mut sent_to_runlens = pending & (1_u64 << signal) != 0;
        let mut sent_by_terminal = pending & (1_u64 << (signal + TERMINAL_SHIFT)) != 0;
        if sent_to_runlens && typed_on_terminal(signal) {
            sent_to_runlens = false;
            sent_by_terminal = true;
        }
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

/// Ends RunLens with the signal that ended the wrapped program.
pub(crate) fn terminate_with(signal: c_int) -> ! {
    let _ = std::io::stderr().flush();
    unsafe {
        // A second core dump would replace the program's own.
        let no_core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &no_core);
        #[cfg(target_os = "linux")]
        libc::prctl(libc::PR_SET_DUMPABLE, 0); // Handlers behind a pipe ignore the limit.
        libc::signal(signal, libc::SIG_DFL);
        libc::kill(libc::getpid(), signal);
    }
    exit(128 + signal);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwards_terminal_signals_from_before_the_program_started() {
        let terminal_interrupt = 1 << (libc::SIGINT + TERMINAL_SHIFT);
        assert_eq!(sent_to_runlens(terminal_interrupt), 1 << libc::SIGINT);
        assert_eq!(sent_to_runlens(1 << libc::SIGTERM), 1 << libc::SIGTERM);
    }
}
