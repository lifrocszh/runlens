# Benchmarks

What RunLens itself costs. Run it on your own machine; it takes about two minutes:

```sh
cargo build --release
python3 docs/benchmark.py target/release/runlens
```

## Method

[`benchmark.py`](benchmark.py) runs each command bare and wrapped in turn, so that changes in machine load affect both alike. Values are medians, with the first and third quartile in brackets.

- **Shell loop** counts to 1,000,000 in one shell process.
- **1,000 short-lived processes** starts `/bin/sh -c :` 1,000 times, one after the other.
- **RunLens CPU** is measured while it wraps `sleep 3`: the CPU time `wait4` reports for the wrapped run, less what `sleep` uses alone, per second. 10 ms per second is 1% of one CPU. The second row adds 500 idle `sleep` processes.
- **RunLens memory** is its resident size while it wraps `sleep 1`.

A difference smaller than the quartile range is noise. The shell loop shows no clear slowdown on any machine.

## Results

Measured on 31 December 2026. All are virtual machines, so absolute times vary between runs.

### Linux, cloud container

- Processor: Intel(R) Xeon(R) Processor @ 2.60GHz, 4 logical CPUs
- System: Linux 6.18.44-fc-v5796 x86_64
- Processes on the machine: 85

| Command | Runs | Bare, ms | Wrapped, ms | Added (medians) |
| --- | --- | --- | --- | --- |
| `/bin/sh -c :` | 200 | 1.2 (1.2–1.2) | 4.1 (4.1–4.2) | +2.9 ms (+240.6%) |
| Shell loop, one process | 10 | 1198.6 (1152.6–1224.8) | 1198.5 (1150.9–1229.9) | -0.1 ms (-0.0%) |
| 1,000 short-lived processes | 10 | 1124.2 (1116.6–1138.8) | 1130.4 (1119.0–1144.5) | +6.2 ms (+0.6%) |

| Processes on the machine | Runs | RunLens CPU, ms per second | RunLens memory, KiB |
| --- | --- | --- | --- |
| 84 | 5 | 32.5 (32.5–32.8) | 2804 |
| 584 | 5 | 112.9 (111.4–113.7) | 2916 |

### Linux, GitHub Actions `ubuntu-latest`

- Processor: AMD EPYC 9V74 80-Core Processor, 4 logical CPUs
- System: Linux 7.0.0-1024-azure x86_64
- Processes on the machine: 167

| Command | Runs | Bare, ms | Wrapped, ms | Added (medians) |
| --- | --- | --- | --- | --- |
| `/bin/sh -c :` | 200 | 0.6 (0.6–0.7) | 7.8 (7.7–8.0) | +7.2 ms (+1140.6%) |
| Shell loop, one process | 10 | 992.1 (981.4–999.4) | 998.0 (984.0–1008.9) | +5.9 ms (+0.6%) |
| 1,000 short-lived processes | 10 | 509.6 (503.3–514.2) | 516.9 (509.8–526.0) | +7.3 ms (+1.4%) |

| Processes on the machine | Runs | RunLens CPU, ms per second | RunLens memory, KiB |
| --- | --- | --- | --- |
| 167 | 5 | 60.4 (59.5–61.8) | 2792 |
| 660 | 5 | 193.4 (189.0–193.9) | 2740 |

### macOS, GitHub Actions `macos-latest`

- Processor: Apple M1 (Virtual), 3 logical CPUs
- System: Darwin 25.6.0 arm64
- Processes on the machine: 471

| Command | Runs | Bare, ms | Wrapped, ms | Added (medians) |
| --- | --- | --- | --- | --- |
| `/bin/sh -c :` | 200 | 7.1 (5.5–9.5) | 11.0 (8.9–13.2) | +3.9 ms (+55.4%) |
| Shell loop, one process | 10 | 5165.7 (4942.9–5407.8) | 5154.1 (4866.7–5290.3) | -11.6 ms (-0.2%) |
| 1,000 short-lived processes | 10 | 4771.7 (4308.4–5349.6) | 4492.7 (4250.1–5450.3) | -279.0 ms (-5.8%) |

| Processes on the machine | Runs | RunLens CPU, ms per second | RunLens memory, KiB |
| --- | --- | --- | --- |
| 521 | 5 | 6.9 (5.4–7.8) | 1712 |
| 1025 | 5 | 6.3 (5.6–8.7) | 1712 |

This machine is noisy: both loops vary by far more between runs than RunLens could add. CPU use does not grow with the number of processes, because macOS can list the children of one process, while on Linux RunLens has to look at every process to find them.
