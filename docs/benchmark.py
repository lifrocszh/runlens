#!/usr/bin/env python3
"""Measures what wrapping a command in RunLens costs.

Usage: cargo build --release && python3 docs/benchmark.py target/release/runlens

Every command runs bare and wrapped in turn, so that slow changes in machine
load affect both alike. Prints the Markdown for docs/BENCHMARKS.md.
"""

import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time

RUNLENS = os.path.abspath(sys.argv[1])
MAC = sys.platform == "darwin"
CPU_LOOP = "i=0; while [ $i -lt 1000000 ]; do i=$((i+1)); done"
SPAWN_LOOP = "i=0; while [ $i -lt 1000 ]; do /bin/sh -c :; i=$((i+1)); done"


def run(command):
    """Returns wall and CPU milliseconds."""
    start = time.perf_counter()
    process = subprocess.Popen(
        command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    _, status, usage = os.wait4(process.pid, 0)
    wall = time.perf_counter() - start
    process.returncode = status
    assert status == 0, f"{command} failed: {status}"
    return wall * 1000, (usage.ru_utime + usage.ru_stime) * 1000


def compare(command, runs):
    bare, wrapped = [], []
    run([RUNLENS, *command])  # Warm the caches.
    for _ in range(runs):
        bare.append(run(command))
        wrapped.append(run([RUNLENS, *command]))
    return bare, wrapped


def spread(values):
    low, middle, high = statistics.quantiles(values, n=4)
    return f"{middle:.1f} ({low:.1f}–{high:.1f})"


def column(samples, index):
    return [sample[index] for sample in samples]


def process_count():
    command = ["ps", "-A", "-o", "pid="]
    output = subprocess.run(command, capture_output=True, text=True, check=True)
    return len(output.stdout.split()) - 1  # Without ps itself.


def memory_in_use():
    # Not ru_maxrss: Linux carries this script's own peak over to its children.
    process = subprocess.Popen([RUNLENS, "/bin/sleep", "1"], stderr=subprocess.DEVNULL)
    time.sleep(0.7)
    command = ["ps", "-o", "rss=", "-p", str(process.pid)]
    output = subprocess.run(command, capture_output=True, text=True, check=True)
    process.wait()
    return int(output.stdout)


def processor():
    if MAC:
        command = ["sysctl", "-n", "machdep.cpu.brand_string"]
        return subprocess.run(command, capture_output=True, text=True).stdout.strip()
    with open("/proc/cpuinfo") as info:
        return next(line.split(":")[1].strip() for line in info if "model name" in line)


def main():
    os.chdir(tempfile.mkdtemp())
    print(f"- Processor: {processor()}, {os.cpu_count()} logical CPUs")
    print(f"- System: {platform.system()} {platform.release()} {platform.machine()}")
    print(f"- Processes on the machine: {process_count()}\n")

    print("| Command | Runs | Bare, ms | Wrapped, ms | Added (medians) |")
    print("| --- | --- | --- | --- | --- |")
    for name, command, runs in [
        ("`/bin/sh -c :`", ["/bin/sh", "-c", ":"], 200),
        ("Shell loop, one process", ["/bin/sh", "-c", CPU_LOOP], 10),
        ("1,000 short-lived processes", ["/bin/sh", "-c", SPAWN_LOOP], 10),
    ]:
        bare, wrapped = (column(samples, 0) for samples in compare(command, runs))
        before, after = statistics.median(bare), statistics.median(wrapped)
        added = f"{after - before:+.1f} ms ({(after / before - 1) * 100:+.1f}%)"
        print(f"| {name} | {runs} | {spread(bare)} | {spread(wrapped)} | {added} |")

    print("\n| Processes on the machine | Runs | RunLens CPU, ms per second | RunLens memory, KiB |")
    print("| --- | --- | --- | --- |")
    seconds = 3
    for extra in (0, 500):
        idle = [subprocess.Popen(["/bin/sleep", "600"]) for _ in range(extra)]
        time.sleep(1)
        count = process_count()
        bare, wrapped = compare(["/bin/sleep", str(seconds)], 5)
        memory = memory_in_use()
        for process in idle:
            process.kill()
            process.wait()
        # wait4 also counts the wrapped command, so take off what it uses alone.
        alone = statistics.median(column(bare, 1))
        own = [(cpu - alone) / seconds for cpu in column(wrapped, 1)]
        print(f"| {count} | 5 | {spread(own)} | {memory} |")


main()
