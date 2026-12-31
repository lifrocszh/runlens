# RunLens

Put `runlens` in front of a command to see what it really did: its CPU time and peak memory, the processes it started and left running, and the files and connections it had open. It needs no root, no configuration and no change to the command, and runs on Linux and macOS.

```console
$ runlens sh -c 'sleep 30 & exec 3>>build.log; echo built >&3; sleep 0.3; exit 3'

RunLens report
Duration and resources:
  Duration: 303 ms
  Exit status: 3
  Resource usage:
    Aggregate user CPU: 3 ms
    Aggregate system CPU: 0 ms
    Peak aggregate resident memory: 5300 KiB
Processes:
  Process tree:
  - PID 27989 (parent PID 27988): sh -c sleep 30 & exec 3>>build.log; echo built >&3; sleep 0.3; exit 3
    - PID 27990 (parent PID 27989): sleep 30
    - PID 27991 (parent PID 27989): sleep 0.3
  Surviving descendants: 1
    - PID 27990 (parent PID 27989): sleep 30
Filesystem:
    Write bytes: 4096 bytes
    Write paths:
      - /home/me/demo/build.log
Network:
  Network connections: none observed
Notable findings:
  - surviving descendant PID 27990 (sleep 30) remains alive; inspect or stop it after confirming it is not needed
  - command exited with status 3; inspect command output and the findings above
```

(Shortened, with the directory renamed.) Use it to find the process a test suite leaks, or the server a build script connects to.

## Quick start

With a stable [Rust toolchain](https://rustup.rs):

```sh
cargo install --git https://github.com/lifrocszh/runlens
runlens sh -c 'echo building; sleep 1'
```

Version 0.1.0 on crates.io is older than this source and supports Linux only.

RunLens takes no options: everything after `runlens` is the command. It does not interpret shell syntax, so use `sh -c '...'` for pipes. The command keeps its own input, output and exit status; the report goes to standard error once it ends. If the command cannot be started, RunLens says so and exits with status 1.

## How it works

```mermaid
flowchart TD
    A["runlens command args"] --> B[Start the command]
    B --> C{"Wait for its exit,<br/>50 ms at most"}
    C -- still running --> D[Forward signals sent to RunLens]
    D --> E["Sample the process tree,<br/>open files, sockets, memory"]
    E --> F[Collect totals of exited orphans]
    F --> C
    C -- exited --> G["wait4: exact totals<br/>from the kernel"]
    G --> H[Sample what is still running]
    H --> I[Report on standard error]
    I --> J[Exit with the command's status]
```

RunLens combines two sources:

- **Kernel accounting** gives exact totals. When a process is waited for, the kernel hands over the CPU time and peak memory of that process and of the children it waited for, including those that lived for a millisecond.
- **Sampling** shows the detail: `/proc` on Linux, `libproc` on macOS, every 50 ms.

| Code | Role |
| --- | --- |
| `src/main.rs` | Runs the loop above |
| `src/child.rs`, `src/signals.rs` | Waiting, resource totals, signal forwarding |
| `src/platform.rs`, `src/platform/macos.rs` | Read the operating system |
| `src/observation.rs`, `src/filesystem.rs`, `src/network.rs` | Combine samples into totals and findings |
| `src/report.rs`, `src/formatting.rs` | Print the report |

## Design trade-offs

- **Sampling instead of tracing.** RunLens does not stop the command at each system call, as `ptrace` tools do, and needs no privileges, as eBPF tools do. In return, a file or connection that is open for less than 50 ms can be missed.
- **Adopting orphans on Linux.** RunLens makes itself the parent of processes whose own parent exits, so daemons and leaked processes are found and counted. In return, `getppid()` in such a process returns RunLens's PID instead of 1 until RunLens exits.
- **Saying what it could not see.** A value that cannot be read is reported as unavailable or limited, never as zero.
- **Observing only.** Surviving processes are listed, not stopped. Nothing is uploaded or stored, and network payloads are never read.

## Overhead

On two Linux virtual machines, wrapping a short command added 3 to 7 ms, and running 1,000 short-lived processes took 0.6 to 1.4% longer. While the command runs, RunLens uses 3 to 6% of one CPU, and 11 to 19% with 500 more processes on the machine, because every sample looks at each one. On a macOS virtual machine it added about 4 ms and used under 1% of one CPU, however many processes there were. See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for the method and all numbers.

## Limitations

Both systems:

- Files and connections are what was open at a sample. An open file does not prove that it was read or written.
- Byte totals are storage I/O for the whole command, not per file. Reads served from the page cache count as zero.
- Peak memory is the larger of the highest sampled total and the highest peak of any single process, so a brief peak across several processes can be understated. Memory shared between processes counts once for each.
- CPU time of children can be too low if their parent ignores `SIGCHLD`. For survivors, it is what they had used at the last sample.
- Commands are printed with their arguments, including any secrets in them. Control characters are escaped.
- "Outside" means outside the directory in which RunLens was started.

macOS only:

- A process whose parent exits before the next sample is missed.
- System permissions can hide details of some processes, which the report then says.
- Terminal signals carry no label, so RunLens recognises them by their sender. When it is unsure it forwards the signal, and the command may receive it twice.

Ctrl-C and other terminal signals reach the command once. HUP, INT, QUIT, TERM, USR1 and USR2 sent to RunLens alone are forwarded; sent to its whole process group, they arrive twice.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

CI runs these on Linux and macOS. Many tests in `tests/cli.rs` apply to one system only, so a change should pass on both.

## License

[MIT](LICENSE)
