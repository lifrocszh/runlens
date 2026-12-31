/// Writes a line to standard error. Unlike `eprintln!`, a closed pipe or full disk
/// does not panic, which would replace the wrapped program's exit status.
macro_rules! print_line {
    ($($argument:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($argument)*);
    }};
}

mod child;
mod filesystem;
mod formatting;
mod network;
mod observation;
mod platform;
mod report;
mod signals;

use std::env;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, exit};
use std::time::{Duration, Instant};

use formatting::format_command;
use observation::{ObservationBoundary, ProcessObservation};
use platform::new_observation_boundary;
use report::ExecutionReport;

const OBSERVATION_INTERVAL: Duration = Duration::from_millis(50);

fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let Some(program) = args.first() else {
        print_line!("usage: runlens <executable> [args...]");
        exit(2);
    };

    signals::install_handlers();
    let boundary = new_observation_boundary();
    let own_descriptors = boundary
        .file_descriptors(std::process::id())
        .map(|snapshot| snapshot.descriptors)
        .unwrap_or_default();
    let started = Instant::now();
    let child_pid = match Command::new(program).args(&args[1..]).spawn() {
        Ok(child) => child.id(),
        Err(error) => {
            print_line!(
                "runlens: failed to launch {:?}: {error} (launch failure; report not produced)",
                program
            );
            exit(1);
        }
    };
    signals::program_started();
    let own_peak_memory_kib = child::own_peak_memory_kib();
    let mut observation =
        ProcessObservation::new(child_pid, &args, env::current_dir().ok(), own_descriptors);
    observation.observe(&boundary, true);

    let exit_watch = child::ExitWatch::new(child_pid);
    let (status, usage) = loop {
        exit_watch.wait(OBSERVATION_INTERVAL);
        match child::try_wait(child_pid) {
            Ok(Some(result)) => break result,
            Ok(None) => {
                signals::forward_pending(child_pid);
                observation.observe(&boundary, true);
                reap_orphans(&mut observation);
            }
            Err(error) => {
                print_line!("runlens: failed to wait for {:?}: {error}", program);
                exit(1);
            }
        }
    };
    let duration = started.elapsed();
    observation.observe(&boundary, false);
    reap_orphans(&mut observation);
    observation.record_kernel_usage(usage, own_peak_memory_kib);

    let command = format_command(&args);
    let termination_signal = status.signal();
    let report = ExecutionReport::new(
        command,
        duration,
        status.code(),
        termination_signal,
        observation,
    );
    report.render();

    if let Some(signal) = termination_signal {
        signals::terminate_with(signal);
    }
    exit(status.code().unwrap_or(1));
}

/// Reaps descendants that RunLens adopted and that have exited since.
fn reap_orphans(observation: &mut ProcessObservation) {
    for pid in observation.exited_orphans() {
        if let Ok(Some((_, usage))) = child::try_wait(pid) {
            observation.record_orphan_usage(pid, usage);
        }
    }
}
