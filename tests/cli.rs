use std::fs;
#[cfg(target_os = "linux")]
use std::fs::{File, OpenOptions};
#[cfg(target_os = "linux")]
use std::io::Read;
#[cfg(unix)]
use std::io::Write;
#[cfg(target_os = "linux")]
use std::net::SocketAddr;
#[cfg(unix)]
use std::net::{TcpListener, TcpStream, UdpSocket};
#[cfg(unix)]
use std::os::raw::c_int;
#[cfg(target_os = "linux")]
use std::os::raw::c_ulong;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Stdio;
use std::process::{Command, Output};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn prctl(option: c_int, arg2: c_ulong, arg3: c_ulong, arg4: c_ulong, arg5: c_ulong) -> c_int;
}

#[cfg(target_os = "linux")]
const PR_SET_DUMPABLE: c_int = 4;

fn runlens(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_runlens"))
        .args(args)
        .output()
        .expect("runlens should start")
}

fn runlens_in(directory: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_runlens"))
        .current_dir(directory)
        .args(args)
        .output()
        .expect("runlens should start")
}

#[cfg(unix)]
fn runlens_with_env(args: &[String], environment: &[(&str, &str)]) -> Output {
    runlens_in_with_env(Path::new("."), args, environment)
}

#[cfg(unix)]
fn runlens_in_with_env(directory: &Path, args: &[String], environment: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_runlens"));
    command.current_dir(directory);
    command.args(args);
    for (name, value) in environment {
        command.env(name, value);
    }
    command.output().expect("runlens should start")
}

struct TestDirectory {
    path: PathBuf,
}

impl TestDirectory {
    fn new(label: &str) -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time should be after Unix epoch")
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("runlens-{label}-{}-{unique}", std::process::id()));
        fs::create_dir_all(&path).expect("test directory should be created");
        Self { path }
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct SurvivorCleanup {
    marker: PathBuf,
    pid: Option<u32>,
}

impl SurvivorCleanup {
    fn new(marker: PathBuf) -> Self {
        let _ = fs::remove_file(&marker);
        Self { marker, pid: None }
    }
}

impl Drop for SurvivorCleanup {
    fn drop(&mut self) {
        let pid = self
            .pid
            .or_else(|| fs::read_to_string(&self.marker).ok()?.trim().parse().ok());
        if let Some(pid) = pid.filter(|pid| process_is_alive(*pid)) {
            let _ = Command::new("kill")
                .arg("-TERM")
                .arg(pid.to_string())
                .status();
            for _ in 0..50 {
                if !process_is_alive(pid) {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
        let _ = fs::remove_file(&self.marker);
    }
}

#[cfg(unix)]
struct LoopbackListener {
    address: String,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl LoopbackListener {
    fn new() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("loopback listener should bind");
        let address = listener
            .local_addr()
            .expect("loopback listener should have an address")
            .to_string();
        Self::from_listener(listener, address)
    }

    #[cfg(target_os = "linux")]
    fn non_loopback() -> Option<Self> {
        let route = UdpSocket::bind(("0.0.0.0", 0)).ok()?;
        route.connect(("198.51.100.1", 9)).ok()?;
        let address = route.local_addr().ok()?.ip();
        if address.is_loopback() || address.is_unspecified() {
            return None;
        }

        let listener = TcpListener::bind(("0.0.0.0", 0)).ok()?;
        let port = listener.local_addr().ok()?.port();
        Some(Self::from_listener(
            listener,
            SocketAddr::new(address, port).to_string(),
        ))
    }

    fn from_listener(listener: TcpListener, address: String) -> Self {
        listener
            .set_nonblocking(true)
            .expect("fixture listener should become nonblocking");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let thread_stop = std::sync::Arc::clone(&stop);
        let thread = thread::spawn(move || {
            while !thread_stop.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        while !thread_stop.load(std::sync::atomic::Ordering::Relaxed) {
                            thread::sleep(Duration::from_millis(5));
                        }
                        drop(stream);
                        return;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => return,
                }
            }
        });

        Self {
            address,
            stop,
            thread: Some(thread),
        }
    }
}

#[cfg(unix)]
impl Drop for LoopbackListener {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(target_os = "linux")]
fn process_is_alive(pid: u32) -> bool {
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some(command_end) = stat.rfind(") ") else {
        return false;
    };
    !matches!(stat[command_end + 2..].chars().next(), Some('Z' | 'X'))
}

#[cfg(target_os = "macos")]
fn process_is_alive(pid: u32) -> bool {
    let Ok(output) = Command::new("ps")
        .args(["-o", "stat=", "-p"])
        .arg(pid.to_string())
        .output()
    else {
        return false;
    };
    let state = String::from_utf8_lossy(&output.stdout);
    output.status.success() && !state.trim().is_empty() && !state.trim_start().starts_with('Z')
}

fn resource_value(report: &str, label: &str, unit: &str) -> Option<u64> {
    let line = report
        .lines()
        .map(str::trim_start)
        .find(|line| line.starts_with(label))
        .unwrap_or_else(|| panic!("missing {label} in report:\n{report}"));
    let value = line
        .strip_prefix(label)
        .expect("resource label should match")
        .trim();
    if value == "unavailable" {
        return None;
    }
    Some(
        value
            .strip_suffix(unit)
            .unwrap_or_else(|| panic!("missing {unit} in {line:?}"))
            .trim()
            .parse()
            .unwrap_or_else(|error| panic!("invalid resource value in {line:?}: {error}")),
    )
}

#[cfg(unix)]
#[test]
fn network_fixture() {
    let Ok(address) = std::env::var("RUNLENS_NETWORK_FIXTURE_ADDR") else {
        return;
    };

    let mut stream = TcpStream::connect(address).expect("network fixture should connect");
    stream
        .write_all(b"runlens-network-payload-must-not-appear")
        .expect("network fixture should write payload");
    if let Ok(marker) = std::env::var("RUNLENS_NETWORK_FIXTURE_PID_FILE") {
        fs::write(marker, std::process::id().to_string())
            .expect("network fixture should record its PID");
    }
    let hold_millis = std::env::var("RUNLENS_NETWORK_FIXTURE_HOLD_MILLIS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(250);
    thread::sleep(Duration::from_millis(hold_millis));
}

#[cfg(target_os = "macos")]
#[test]
fn udp_network_fixture() {
    let Ok(address) = std::env::var("RUNLENS_UDP_FIXTURE_ADDR") else {
        return;
    };

    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("UDP fixture should bind");
    socket.connect(address).expect("UDP fixture should connect");
    socket
        .send(b"runlens-udp-payload-must-not-appear")
        .expect("UDP fixture should send");
    thread::sleep(Duration::from_millis(1_000));
}

#[cfg(target_os = "linux")]
#[test]
fn complete_fixture() {
    let Ok(scan_directory) = std::env::var("RUNLENS_COMPLETE_SCAN_DIRECTORY") else {
        return;
    };
    let Ok(outside_sensitive_path) = std::env::var("RUNLENS_COMPLETE_SENSITIVE_PATH") else {
        return;
    };
    let Ok(network_address) = std::env::var("RUNLENS_COMPLETE_NETWORK_ADDRESS") else {
        return;
    };
    let Ok(survivor_marker) = std::env::var("RUNLENS_COMPLETE_SURVIVOR_MARKER") else {
        return;
    };

    let mut open_files = Vec::new();
    let mut entries = fs::read_dir(&scan_directory)
        .expect("complete fixture scan directory should be readable")
        .collect::<Result<Vec<_>, _>>()
        .expect("complete fixture scan entries should be readable");
    entries.sort_by_key(|entry| entry.path());
    for entry in entries {
        let mut file = File::open(entry.path()).expect("complete fixture file should open");
        let mut contents = [0_u8; 1];
        file.read_exact(&mut contents)
            .expect("complete fixture file should be read");
        open_files.push(file);
    }
    open_files.push(File::open(&scan_directory).expect("scan directory should open"));

    let mut sensitive_file =
        File::open(outside_sensitive_path).expect("complete fixture sensitive path should open");
    let mut contents = [0_u8; 1];
    sensitive_file
        .read_exact(&mut contents)
        .expect("complete fixture sensitive path should be read");
    open_files.push(sensitive_file);

    let writable_path = PathBuf::from(&std::env::var("RUNLENS_COMPLETE_WRITABLE_PATH").unwrap());
    let mut writable_file = OpenOptions::new()
        .write(true)
        .open(writable_path)
        .expect("complete fixture output should open");
    writable_file
        .write_all(b"fixture-write")
        .expect("complete fixture output should be written");
    open_files.push(writable_file);

    let mut stream = TcpStream::connect(network_address)
        .expect("complete fixture network listener should accept connections");
    stream
        .write_all(b"runlens-complete-fixture-payload-must-not-appear")
        .expect("complete fixture network payload should be written");

    let survivor = Command::new("sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("complete fixture survivor should start");
    fs::write(survivor_marker, survivor.id().to_string())
        .expect("complete fixture survivor marker should be written");
    std::mem::forget(survivor);

    thread::sleep(Duration::from_millis(1_000));
    drop(stream);
    drop(open_files);
}

#[cfg(target_os = "linux")]
#[test]
fn partial_observation_fixture() {
    let Ok(marker) = std::env::var("RUNLENS_PARTIAL_OBSERVATION_MARKER") else {
        return;
    };

    let result = unsafe { prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) };
    assert_eq!(result, 0, "fixture should restrict /proc observation");
    fs::write(marker, "ready").expect("partial observation fixture should write marker");
    thread::sleep(Duration::from_millis(500));
}

#[test]
fn passes_arguments_unchanged() {
    let output = runlens(&[
        "/bin/sh",
        "-c",
        "printf '<%s><%s>' \"$1\" \"$2\"",
        "fixture",
        "a b",
        "x;y",
    ]);

    assert!(output.status.success());
    assert_eq!(output.stdout, b"<a b><x;y>");
}

#[test]
fn preserves_stdout_and_stderr() {
    let output = runlens(&["/bin/sh", "-c", "printf stdout; printf stderr >&2"]);

    assert_eq!(output.stdout, b"stdout");
    assert!(output.stderr.starts_with(b"stderr\nRunLens report"));
}

#[test]
fn reports_success_with_command_duration_and_exit_status() {
    let output = runlens(&["/bin/sh", "-c", "printf command-output"]);

    assert!(output.status.success());
    assert_eq!(output.stdout, b"command-output");

    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("RunLens report"));
    assert!(report.contains("Command: /bin/sh -c 'printf command-output'"));
    assert!(report.contains("Duration: "));
    assert!(report.contains("Exit status: 0"));
}

#[test]
fn report_keeps_argument_boundaries_visible() {
    let output = runlens(&["/bin/sh", "-c", "exit 0", "fixture", "two words"]);

    assert!(output.status.success());
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("Command: /bin/sh -c 'exit 0' fixture 'two words'"));
}

#[test]
fn preserves_failed_exit_status_and_reports_failure() {
    let output = runlens(&["/bin/sh", "-c", "printf failed >&2; exit 7"]);

    assert_eq!(output.status.code(), Some(7));
    assert!(output.stdout.is_empty());

    let stderr = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(stderr.starts_with("failed"));
    assert!(stderr.contains("Exit status: 7"));
    assert!(stderr.contains("command exited with status 7"));
}

#[test]
fn distinguishes_launch_failure_from_wrapped_failure() {
    let output = runlens(&["/definitely/not/a/real/runlens-command"]);

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());

    let stderr = String::from_utf8(output.stderr).expect("diagnostic should be UTF-8");
    assert!(stderr.contains("runlens: failed to launch"));
    assert!(stderr.contains("report not produced"));
    assert!(!stderr.contains("RunLens report"));
    assert!(!stderr.contains("Exit status:"));
}

#[cfg(unix)]
#[test]
fn forwards_signal_and_preserves_signal_termination() {
    let sandbox = TestDirectory::new("signal");
    let marker_path = sandbox.path.join("child.pid");
    let mut cleanup = SurvivorCleanup::new(marker_path.clone());
    let marker = marker_path.to_string_lossy().into_owned();
    let runlens = Command::new(env!("CARGO_BIN_EXE_runlens"))
        .args([
            "/bin/sh",
            "-c",
            "printf '%s' $$ > \"$1\"; exec >/dev/null 2>/dev/null; exec sleep 30",
            "signal-fixture",
        ])
        .arg(&marker)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("runlens should start signal fixture");

    // The file exists before the shell writes to it, so wait for its content.
    let child_pid = (0..500)
        .find_map(|_| {
            thread::sleep(Duration::from_millis(10));
            fs::read_to_string(&marker_path).ok()?.parse::<u32>().ok()
        })
        .expect("signal fixture should write its PID");
    cleanup.pid = Some(child_pid);

    let kill_status = Command::new("kill")
        .arg("-TERM")
        .arg(runlens.id().to_string())
        .status()
        .expect("kill should start");
    assert!(kill_status.success());
    let output = runlens
        .wait_with_output()
        .expect("runlens should finish after signal");

    assert_eq!(output.status.signal(), Some(15));
    assert!(
        !process_is_alive(child_pid),
        "child should receive forwarded signal"
    );
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(
        report.contains("Exit status: terminated by signal SIGTERM (15)"),
        "{report}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn reports_partial_observation_without_false_zeroes() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: root can read restricted processes");
        return;
    }
    let sandbox = TestDirectory::new("partial-observation");
    let marker = sandbox.path.join("ready");
    let fixture = std::env::current_exe()
        .expect("test executable should be available")
        .to_string_lossy()
        .into_owned();
    let args = vec![
        fixture,
        "--exact".to_owned(),
        "partial_observation_fixture".to_owned(),
        "--nocapture".to_owned(),
    ];
    let marker = marker.to_string_lossy().into_owned();
    let output = runlens_with_env(
        &args,
        &[("RUNLENS_PARTIAL_OBSERVATION_MARKER", marker.as_str())],
    );

    assert!(output.status.success());
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(
        Path::new(&marker).exists(),
        "the restricted fixture should have run"
    );
    assert!(
        report.contains("  - filesystem descriptors or I/O counters were unavailable"),
        "{report}"
    );
    assert!(
        report.contains("  - network metadata was unavailable or restricted"),
        "{report}"
    );
    // The kernel's totals do not depend on what could be read from /proc.
    assert!(
        resource_value(&report, "Read bytes: ", "bytes").is_some(),
        "{report}"
    );
}

#[test]
fn reports_descendant_count_and_parent_relationships() {
    let output = runlens(&["/bin/sh", "-c", "sleep 0.2; exit 0"]);

    assert!(output.status.success());

    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("Process count: 1"), "{report}");
    assert!(report.contains("Process tree:"), "{report}");
    assert!(report.contains("parent PID"), "{report}");
    let process_tree = report
        .split("Process tree:")
        .nth(1)
        .and_then(|section| section.split("Filesystem:").next())
        .expect("process tree should exist");
    #[cfg(target_os = "linux")]
    assert!(process_tree.contains("sleep 0.2"), "{report}");
    #[cfg(target_os = "macos")]
    assert!(process_tree.contains("sleep"), "{report}");
}

#[test]
fn reports_aggregate_cpu_and_peak_resident_memory() {
    let output = runlens(&[
        "/bin/sh",
        "-c",
        "awk 'BEGIN { for (i = 0; i < 20000000; i++) total += i }'; sleep 0.05",
    ]);

    assert!(output.status.success());

    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("Resource usage:"), "{report}");
    let process_tree = report
        .split("Process tree:")
        .nth(1)
        .and_then(|section| section.split("Filesystem:").next())
        .expect("process tree should exist");
    #[cfg(target_os = "linux")]
    assert!(
        process_tree.contains("awk BEGIN"),
        "fixture descendant missing:\n{report}"
    );
    #[cfg(target_os = "macos")]
    assert!(
        process_tree.contains("awk"),
        "fixture descendant missing:\n{report}"
    );

    let user_cpu = resource_value(&report, "Aggregate user CPU: ", "ms");
    let system_cpu = resource_value(&report, "Aggregate system CPU: ", "ms");
    let peak_memory = resource_value(&report, "Peak aggregate resident memory: ", "KiB");

    assert!(
        user_cpu.is_some(),
        "user CPU should be available:\n{report}"
    );
    assert!(
        system_cpu.is_some(),
        "system CPU should be available:\n{report}"
    );
    assert!(
        peak_memory.is_some_and(|value| value > 0),
        "peak memory should be positive:\n{report}"
    );
}

#[test]
fn reports_filesystem_reads_and_separates_outside_paths() {
    let sandbox = TestDirectory::new("filesystem-read");
    let workdir = sandbox.path.join("workdir");
    fs::create_dir(&workdir).expect("working directory should be created");
    let inside = workdir.join("inside-input.txt");
    let outside = sandbox.path.join("outside-input.txt");
    fs::write(&inside, "inside filesystem input\n").expect("inside input should be written");
    fs::write(&outside, "outside filesystem input\n").expect("outside input should be written");

    let output = runlens_in(
        &workdir,
        &[
            "/bin/sh",
            "-c",
            "exec 3< \"$1\"; exec 4< \"$2\"; cat <&3 >/dev/null; cat <&4 >/dev/null; sleep 0.2",
            "filesystem-read-fixture",
            "inside-input.txt",
            outside.to_str().expect("outside path should be UTF-8"),
        ],
    );

    assert!(output.status.success());
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("Filesystem activity:"), "{report}");
    assert!(report.contains("Inside working directory:"), "{report}");
    assert!(report.contains("Outside working directory:"), "{report}");
    assert!(report.contains("Read-capable files: 1"), "{report}");
    let inside_section = report
        .split("Inside working directory:")
        .nth(1)
        .and_then(|section| section.split("Outside working directory:").next())
        .expect("inside filesystem section should exist");
    let outside_section = report
        .split("Outside working directory:")
        .nth(1)
        .expect("outside filesystem section should exist");
    assert!(inside_section.contains(&inside.to_string_lossy().into_owned()));
    assert!(!inside_section.contains(&outside.to_string_lossy().into_owned()));
    assert!(outside_section.contains(&outside.to_string_lossy().into_owned()));
    assert!(!outside_section.contains(&inside.to_string_lossy().into_owned()));
    // Zero is correct here: the input is still in the page cache.
    assert!(
        resource_value(&report, "Read bytes: ", "bytes").is_some(),
        "{report}"
    );
    assert!(
        !report.lines().any(|line| line.contains("Filesystem event")),
        "filesystem report should contain summaries, not raw events:\n{report}"
    );
}

#[test]
fn reports_filesystem_writes_and_byte_totals() {
    let sandbox = TestDirectory::new("filesystem-write");
    let workdir = sandbox.path.join("workdir");
    fs::create_dir(&workdir).expect("working directory should be created");
    let inside = workdir.join("inside-output.txt");
    let outside = sandbox.path.join("outside-output.txt");

    let output = runlens_in(
        &workdir,
        &[
            "/bin/sh",
            "-c",
            "exec 3> \"$1\"; exec 4> \"$2\"; printf inside-write >&3; printf outside-write >&4; sleep 0.2",
            "filesystem-write-fixture",
            "inside-output.txt",
            outside.to_str().expect("outside path should be UTF-8"),
        ],
    );

    assert!(output.status.success());
    assert_eq!(
        fs::read_to_string(&inside).expect("inside output should exist"),
        "inside-write"
    );
    assert_eq!(
        fs::read_to_string(&outside).expect("outside output should exist"),
        "outside-write"
    );

    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("Inside working directory:"), "{report}");
    assert!(report.contains("Outside working directory:"), "{report}");
    assert!(report.contains("Write-capable files: 1"), "{report}");
    let inside_section = report
        .split("Inside working directory:")
        .nth(1)
        .and_then(|section| section.split("Outside working directory:").next())
        .expect("inside filesystem section should exist");
    let outside_section = report
        .split("Outside working directory:")
        .nth(1)
        .expect("outside filesystem section should exist");
    assert!(inside_section.contains(&inside.to_string_lossy().into_owned()));
    assert!(!inside_section.contains(&outside.to_string_lossy().into_owned()));
    assert!(outside_section.contains(&outside.to_string_lossy().into_owned()));
    assert!(!outside_section.contains(&inside.to_string_lossy().into_owned()));
    assert!(
        report.contains("Filesystem observation limits:"),
        "{report}"
    );
    assert!(
        resource_value(&report, "Write bytes: ", "bytes").is_some(),
        "{report}"
    );
}

#[test]
fn reports_survivor_and_preserves_primary_exit_without_killing_it() {
    let marker = std::env::temp_dir().join(format!("runlens-survivor-{}.pid", std::process::id()));
    let mut cleanup = SurvivorCleanup::new(marker.clone());
    let marker = marker.to_string_lossy().into_owned();
    let output = runlens(&[
        "/bin/sh",
        "-c",
        "sleep 30 >/dev/null 2>&1 & survivor=$!; printf '%s' \"$survivor\" > \"$1\"; sleep 0.1; exit 7",
        "runlens-survivor",
        &marker,
    ]);

    let pid = fs::read_to_string(&marker)
        .expect("survivor fixture should write its PID")
        .trim()
        .parse::<u32>()
        .expect("survivor PID should be numeric");
    cleanup.pid = Some(pid);

    assert_eq!(output.status.code(), Some(7));
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("Surviving descendants: 1"), "{report}");
    assert!(report.contains(&format!("PID {pid}")), "{report}");
    assert!(process_is_alive(pid), "survivor should remain alive");
}

#[cfg(unix)]
#[test]
fn reports_loopback_network_connection_without_payload_or_public_network() {
    let listener = LoopbackListener::new();
    let fixture = std::env::current_exe()
        .expect("test executable should be available")
        .to_string_lossy()
        .into_owned();
    let args = vec![
        fixture,
        "--exact".to_owned(),
        "network_fixture".to_owned(),
        "--nocapture".to_owned(),
    ];
    let output = runlens_with_env(
        &args,
        &[
            ("RUNLENS_NETWORK_FIXTURE_ADDR", listener.address.as_str()),
            ("RUNLENS_NETWORK_FIXTURE_HOLD_MILLIS", "1000"),
        ],
    );

    assert!(output.status.success());
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("Network connections:"), "{report}");
    assert!(report.contains("Local connections: 1"), "{report}");
    assert!(report.contains("Remote connections: 0"), "{report}");
    assert!(report.contains("127.0.0.1:"), "{report}");
    assert!(report.contains(&listener.address), "{report}");
    assert!(
        !report.contains("runlens-network-payload-must-not-appear"),
        "network payload leaked into report:\n{report}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn reports_loopback_udp_connection_without_payload() {
    let receiver = UdpSocket::bind(("127.0.0.1", 0)).expect("loopback UDP receiver should bind");
    let address = receiver
        .local_addr()
        .expect("loopback UDP receiver should have an address")
        .to_string();
    let fixture = std::env::current_exe()
        .expect("test executable should be available")
        .to_string_lossy()
        .into_owned();
    let args = vec![
        fixture,
        "--exact".to_owned(),
        "udp_network_fixture".to_owned(),
        "--nocapture".to_owned(),
    ];
    let output = runlens_with_env(&args, &[("RUNLENS_UDP_FIXTURE_ADDR", &address)]);

    assert!(output.status.success());
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("Network connections:"), "{report}");
    assert!(report.contains("Local connections: 1"), "{report}");
    assert!(report.contains("Remote connections: 0"), "{report}");
    assert!(report.contains("UDP local 127.0.0.1:"), "{report}");
    assert!(report.contains(&address), "{report}");
    assert!(
        !report.contains("runlens-udp-payload-must-not-appear"),
        "network payload leaked into report:\n{report}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn reports_remote_network_activity_as_a_notable_finding() {
    let Some(listener) = LoopbackListener::non_loopback() else {
        eprintln!("skipped: this machine has no address besides loopback");
        return;
    };
    let fixture = std::env::current_exe()
        .expect("test executable should be available")
        .to_string_lossy()
        .into_owned();
    let args = vec![
        fixture,
        "--exact".to_owned(),
        "network_fixture".to_owned(),
        "--nocapture".to_owned(),
    ];
    let output = runlens_with_env(
        &args,
        &[
            ("RUNLENS_NETWORK_FIXTURE_ADDR", listener.address.as_str()),
            ("RUNLENS_NETWORK_FIXTURE_HOLD_MILLIS", "1000"),
        ],
    );

    assert!(output.status.success());
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("Remote connections: 1"), "{report}");
    assert!(
        report.contains("remote/unexpected network activity"),
        "{report}"
    );
    assert!(report.contains(&listener.address), "{report}");
}

#[cfg(unix)]
#[test]
fn reports_network_connection_for_surviving_process() {
    let listener = LoopbackListener::new();
    let marker = std::env::temp_dir().join(format!(
        "runlens-network-survivor-{}.pid",
        std::process::id()
    ));
    let mut cleanup = SurvivorCleanup::new(marker.clone());
    let fixture = std::env::current_exe()
        .expect("test executable should be available")
        .to_string_lossy()
        .into_owned();
    let marker = marker.to_string_lossy().into_owned();
    let args = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        "\"$1\" --exact network_fixture --nocapture >/dev/null 2>&1 & sleep 0.5".to_owned(),
        "network-survivor".to_owned(),
        fixture,
    ];
    let output = runlens_with_env(
        &args,
        &[
            ("RUNLENS_NETWORK_FIXTURE_ADDR", listener.address.as_str()),
            ("RUNLENS_NETWORK_FIXTURE_PID_FILE", marker.as_str()),
            ("RUNLENS_NETWORK_FIXTURE_HOLD_MILLIS", "3000"),
        ],
    );

    let pid = fs::read_to_string(&marker)
        .expect("network survivor should write its PID")
        .trim()
        .parse::<u32>()
        .expect("network survivor PID should be numeric");
    cleanup.pid = Some(pid);

    assert!(output.status.success());
    assert!(
        process_is_alive(pid),
        "network survivor should remain alive"
    );
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("Network connections:"), "{report}");
    assert!(report.contains(&listener.address), "{report}");
    assert!(report.contains(&format!("PID {pid}")), "{report}");
    let network_section = report
        .split("Network connections:")
        .nth(1)
        .and_then(|section| section.split("Process count:").next())
        .expect("network section should exist");
    assert!(
        network_section.contains(&format!("PID {pid} (surviving)")),
        "{network_section}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn reports_stable_sections_and_actionable_findings_for_complete_fixture() {
    let sandbox = TestDirectory::new("complete-report");
    let workdir = sandbox.path.join("workdir");
    let scan_directory = workdir.join("scan");
    let outside_directory = sandbox.path.join("outside");
    let sensitive_directory = outside_directory.join(".ssh");
    fs::create_dir_all(&scan_directory).expect("scan directory should be created");
    fs::create_dir_all(&sensitive_directory).expect("sensitive directory should be created");

    for index in 0..40 {
        fs::write(
            scan_directory.join(format!("input-{index:02}.txt")),
            b"scan fixture",
        )
        .expect("scan fixture input should be written");
    }
    let sensitive_path = sensitive_directory.join("credentials");
    fs::write(&sensitive_path, b"not-a-real-credential").expect("sensitive fixture should exist");
    let writable_path = workdir.join("fixture-output.txt");
    fs::write(&writable_path, b"output").expect("writable fixture should exist");

    let listener = LoopbackListener::new();
    let marker = sandbox.path.join("survivor.pid");
    let cleanup = SurvivorCleanup::new(marker.clone());
    let fixture = std::env::current_exe()
        .expect("test executable should be available")
        .to_string_lossy()
        .into_owned();
    let args = vec![
        fixture,
        "--exact".to_owned(),
        "complete_fixture".to_owned(),
        "--nocapture".to_owned(),
    ];
    let scan_directory = scan_directory.to_string_lossy().into_owned();
    let sensitive_path = sensitive_path.to_string_lossy().into_owned();
    let writable_path = writable_path.to_string_lossy().into_owned();
    let marker_path = marker.to_string_lossy().into_owned();
    let output = runlens_in_with_env(
        &workdir,
        &args,
        &[
            ("RUNLENS_COMPLETE_SCAN_DIRECTORY", scan_directory.as_str()),
            ("RUNLENS_COMPLETE_SENSITIVE_PATH", sensitive_path.as_str()),
            ("RUNLENS_COMPLETE_WRITABLE_PATH", writable_path.as_str()),
            (
                "RUNLENS_COMPLETE_NETWORK_ADDRESS",
                listener.address.as_str(),
            ),
            ("RUNLENS_COMPLETE_SURVIVOR_MARKER", marker_path.as_str()),
        ],
    );
    drop(cleanup);

    assert!(output.status.success());
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    for section in [
        "Command:",
        "Duration and resources:",
        "Processes:",
        "Filesystem:",
        "Network:",
        "Notable findings:",
    ] {
        assert!(report.contains(section), "missing {section} in:\n{report}");
    }
    assert!(report.contains("surviving descendant"), "{report}");
    assert!(report.contains("file/directory scanning"), "{report}");
    assert!(report.contains("outside working directory"), "{report}");
    assert!(report.contains("sensitive path"), "{report}");
    assert!(report.contains(".ssh/credentials"), "{report}");
    assert!(
        !report.contains("runlens-complete-fixture-payload-must-not-appear"),
        "network payload leaked into report:\n{report}"
    );
    assert!(
        !report.lines().any(|line| line.contains("Filesystem event")),
        "report should contain semantic summaries, not raw events:\n{report}"
    );
}

#[cfg(unix)]
fn fixture_args(name: &str) -> Vec<String> {
    let fixture = std::env::current_exe()
        .expect("test executable should be available")
        .to_string_lossy()
        .into_owned();
    vec![
        fixture,
        "--exact".to_owned(),
        name.to_owned(),
        "--nocapture".to_owned(),
    ]
}

/// Runs a command directly and returns what the kernel charged to it and the
/// descendants it waited for.
#[cfg(unix)]
fn kernel_usage(args: &[&str]) -> libc::rusage {
    let pid = Command::new(args[0])
        .args(&args[1..])
        .spawn()
        .expect("usage fixture should start")
        .id() as libc::pid_t;
    let mut status = 0;
    let mut usage = unsafe { std::mem::zeroed::<libc::rusage>() };
    assert_eq!(
        unsafe { libc::wait4(pid, &mut status, 0, &mut usage) },
        pid,
        "usage fixture should be waited for"
    );
    assert_eq!(status, 0, "usage fixture should succeed");
    usage
}

/// CPU milliseconds from `kernel_usage`.
#[cfg(unix)]
fn kernel_cpu_millis(args: &[&str]) -> u64 {
    let usage = kernel_usage(args);
    let millis = |time: libc::timeval| time.tv_sec as u64 * 1_000 + time.tv_usec as u64 / 1_000;
    millis(usage.ru_utime) + millis(usage.ru_stime)
}

#[cfg(unix)]
fn reported_cpu_millis(report: &str) -> u64 {
    resource_value(report, "Aggregate user CPU: ", "ms").expect("user CPU should be available")
        + resource_value(report, "Aggregate system CPU: ", "ms")
            .expect("system CPU should be available")
}

#[cfg(unix)]
const BURN: &str = "awk 'BEGIN { for (i = 0; i < 4000000; i++) total += i }'";

#[cfg(unix)]
#[test]
fn counts_cpu_of_short_lived_children() {
    // Each child is far shorter than the 50 ms sampling interval.
    let script = "i=0; while [ $i -lt 40 ]; do \
                  awk 'BEGIN { for (i = 0; i < 150000; i++) total += i }'; \
                  i=$((i + 1)); done";
    let expected = kernel_cpu_millis(&["/bin/sh", "-c", script]);
    let output = runlens(&["/bin/sh", "-c", script]);

    assert!(output.status.success());
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    let reported = reported_cpu_millis(&report);
    assert!(
        reported * 2 >= expected,
        "reported {reported} ms of about {expected} ms:\n{report}"
    );
}

#[cfg(unix)]
#[test]
fn does_not_count_waited_children_twice() {
    // Long enough to be sampled as well as included in the kernel's total.
    let expected = kernel_cpu_millis(&["/bin/sh", "-c", &format!("{BURN}; true")]);
    let output = runlens(&["/bin/sh", "-c", &format!("{BURN}; true")]);

    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    let reported = reported_cpu_millis(&report);
    assert!(
        reported * 2 >= expected && reported * 2 <= expected * 3,
        "reported {reported} ms of about {expected} ms:\n{report}"
    );
}

#[cfg(unix)]
#[test]
fn counts_cpu_of_surviving_descendants() {
    // The survivor is never waited for, so the root's kernel total excludes both
    // it and the children it reaped. The short-lived children can only be seen in
    // the survivor's own reaped-children counters.
    let sandbox = TestDirectory::new("survivor-cpu");
    let marker = sandbox.path.join("survivor.pid");
    let done = sandbox.path.join("done");
    let _cleanup = SurvivorCleanup::new(marker.clone());
    let burn = "i=0; while [ $i -lt 40 ]; do \
                awk 'BEGIN { for (i = 0; i < 150000; i++) total += i }'; \
                i=$((i + 1)); done";
    let expected = kernel_cpu_millis(&["/bin/sh", "-c", burn]);
    let script = format!(
        "/bin/sh -c '{}; : > \"$1\"; exec sleep 30' survivor \"$2\" >/dev/null 2>&1 & \
         printf '%s' $! > \"$1\"; while [ ! -e \"$2\" ]; do sleep 0.05; done; sleep 0.1",
        burn.replace('\'', "'\\''")
    );
    let output = runlens(&[
        "/bin/sh",
        "-c",
        &script,
        "survivor-cpu",
        &marker.to_string_lossy(),
        &done.to_string_lossy(),
    ]);

    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("Surviving descendants: 1"), "{report}");
    let reported = reported_cpu_millis(&report);
    assert!(
        reported * 2 >= expected,
        "reported {reported} ms of about {expected} ms:\n{report}"
    );
}

#[cfg(unix)]
#[test]
fn memory_fixture() {
    if std::env::var_os("RUNLENS_MEMORY_FIXTURE").is_none() {
        return;
    }
    let mut block = vec![0_u8; 96 * 1024 * 1024];
    for page in block.chunks_mut(4096) {
        page[0] = 1;
    }
    std::hint::black_box(&block);
}

#[cfg(unix)]
#[test]
fn reports_peak_memory_reached_between_samples() {
    let args = fixture_args("memory_fixture");
    let output = runlens_with_env(&args, &[("RUNLENS_MEMORY_FIXTURE", "1")]);

    assert!(output.status.success());
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    let peak = resource_value(&report, "Peak aggregate resident memory: ", "KiB")
        .expect("peak memory should be available");
    assert!(peak >= 96 * 1024, "peak was {peak} KiB:\n{report}");
}

#[cfg(unix)]
static FIXTURE_SIGNALS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg(unix)]
extern "C" fn count_fixture_signal(_signal: c_int) {
    FIXTURE_SIGNALS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Counts deliveries of one signal, then writes the count to a file.
#[cfg(unix)]
#[test]
fn signal_count_fixture() {
    let Ok(directory) = std::env::var("RUNLENS_SIGNAL_FIXTURE_DIRECTORY") else {
        return;
    };
    let directory = PathBuf::from(directory);
    let signal = std::env::var("RUNLENS_SIGNAL_FIXTURE_SIGNAL")
        .expect("signal fixture should know its signal")
        .parse::<c_int>()
        .expect("signal fixture signal should be numeric");
    if std::env::var_os("RUNLENS_SIGNAL_FIXTURE_OWN_GROUP").is_some() {
        assert_eq!(unsafe { libc::setpgid(0, 0) }, 0);
    }
    let handler = count_fixture_signal as extern "C" fn(c_int);
    unsafe { libc::signal(signal, handler as libc::sighandler_t) };
    fs::write(directory.join("ready"), "").expect("signal fixture should report readiness");

    let count = || FIXTURE_SIGNALS.load(std::sync::atomic::Ordering::Relaxed);
    for _ in 0..500 {
        if count() > 0 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    // Leave time for a duplicate, which RunLens would send within one interval.
    for _ in 0..50 {
        thread::sleep(Duration::from_millis(10));
    }
    fs::write(directory.join("count"), count().to_string())
        .expect("signal fixture should record its count");
}

#[cfg(unix)]
enum SignalSource {
    /// Type this character on the controlling terminal.
    Key(u8),
    /// Close the terminal.
    Hangup,
    /// Send the signal to the RunLens process only.
    Kill,
}

/// Runs the counting fixture under RunLens on its own terminal and returns how
/// many times the fixture received `signal`. With `through_shell`, a shell starts
/// RunLens as it would in a terminal window, so that the test is not its parent.
#[cfg(unix)]
fn signals_received_on_terminal(
    signal: c_int,
    source: SignalSource,
    own_group: bool,
    through_shell: bool,
) -> u32 {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;

    let sandbox = TestDirectory::new("terminal-signal");
    let (mut master, mut slave) = (-1, -1);
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        0,
        "pseudo-terminal should open"
    );
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    // Nobody reads the echoed keys, and macOS would wait for that on exit.
    unsafe {
        let mut settings = std::mem::zeroed::<libc::termios>();
        assert_eq!(libc::tcgetattr(slave.as_raw_fd(), &mut settings), 0);
        settings.c_lflag &= !libc::ECHO;
        assert_eq!(
            libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &settings),
            0
        );
    }
    // Only the test may hold the master, or closing it would not hang up.
    unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };

    let binary = env!("CARGO_BIN_EXE_runlens");
    let mut command = if through_shell {
        let mut shell = Command::new("/bin/sh");
        // The shell must outlive the signal and must not replace itself.
        shell.args(["-c", "trap : INT QUIT; \"$@\"; exit 0", "shell", binary]);
        shell
    } else {
        Command::new(binary)
    };
    command
        .args(fixture_args("signal_count_fixture"))
        .env("RUNLENS_SIGNAL_FIXTURE_DIRECTORY", &sandbox.path)
        .env("RUNLENS_SIGNAL_FIXTURE_SIGNAL", signal.to_string())
        .stdin(Stdio::from(slave))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if own_group {
        command.env("RUNLENS_SIGNAL_FIXTURE_OWN_GROUP", "1");
    }
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as libc::c_ulong, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut runlens = command.spawn().expect("runlens should start on a terminal");
    drop(command);

    let ready = sandbox.path.join("ready");
    for _ in 0..500 {
        if ready.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(ready.exists(), "signal fixture should become ready");

    let mut master = Some(fs::File::from(master));
    match source {
        SignalSource::Key(key) => master
            .as_mut()
            .expect("terminal should be open")
            .write_all(&[key])
            .expect("key should be typed"),
        SignalSource::Hangup => master = None,
        SignalSource::Kill => {
            assert_eq!(
                unsafe { libc::kill(runlens.id() as libc::pid_t, signal) },
                0
            );
        }
    }
    runlens.wait().expect("runlens should finish");
    drop(master);
    fs::read_to_string(sandbox.path.join("count"))
        .expect("signal fixture should record its count")
        .parse()
        .expect("signal count should be numeric")
}

#[cfg(unix)]
#[test]
fn delivers_terminal_interrupt_once() {
    let count = signals_received_on_terminal(libc::SIGINT, SignalSource::Key(0x03), false, true);
    assert_eq!(count, 1, "Ctrl-C should reach the program once");
}

#[cfg(unix)]
#[test]
fn delivers_terminal_quit_once() {
    let count = signals_received_on_terminal(libc::SIGQUIT, SignalSource::Key(0x1c), false, true);
    assert_eq!(count, 1, "Ctrl-\\ should reach the program once");
}

#[cfg(unix)]
#[test]
fn forwards_terminal_interrupt_to_program_in_another_process_group() {
    // The terminal signals only RunLens's group, so RunLens has to pass it on.
    let count = signals_received_on_terminal(libc::SIGINT, SignalSource::Key(0x03), true, true);
    assert_eq!(count, 1);
}

#[cfg(unix)]
#[test]
fn forwards_interrupt_sent_only_to_runlens() {
    let count = signals_received_on_terminal(libc::SIGINT, SignalSource::Kill, false, false);
    assert_eq!(count, 1);
}

#[cfg(unix)]
#[test]
fn forwards_hangup_when_leading_the_terminal_session() {
    // A hangup is first sent to the session leader alone, which here is RunLens.
    let count = signals_received_on_terminal(libc::SIGHUP, SignalSource::Hangup, false, false);
    assert_eq!(count, 1);
}

#[cfg(unix)]
#[test]
fn escapes_control_characters_from_the_wrapped_program() {
    let sandbox = TestDirectory::new("escape");
    let file = sandbox.path.join("name\u{1b}[2J\u{7}.txt");
    fs::write(&file, "x").expect("fixture file should be written");
    let output = runlens(&[
        "/bin/sh",
        "-c",
        "exec 3< \"$1\"; sleep 0.3; exit 0",
        "escape\u{1b}]0;title\u{7}\u{9b}31m\u{7f}",
        &file.to_string_lossy(),
    ]);

    assert!(output.status.success());
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(
        !report
            .chars()
            .any(|character| character.is_control() && character != '\n'),
        "control character in report:\n{report:?}"
    );
    // Command line, process tree and file paths each show the escaped form.
    assert!(report.contains(r"escape\x1b]0;title\x07\u009b31m\x7f"));
    assert!(report.contains(r"name\x1b[2J\x07.txt"), "{report}");
}

#[cfg(target_os = "linux")]
#[test]
fn treats_ipv4_mapped_loopback_as_local() {
    let listener = LoopbackListener::new();
    let port = listener
        .address
        .rsplit(':')
        .next()
        .expect("listener address should have a port");
    let address = format!("[::ffff:127.0.0.1]:{port}");
    if std::net::TcpListener::bind("[::]:0").is_err() {
        eprintln!("skipped: IPv6 is disabled; unit tests cover the classification");
        return;
    }
    let output = runlens_with_env(
        &fixture_args("network_fixture"),
        &[("RUNLENS_NETWORK_FIXTURE_ADDR", address.as_str())],
    );

    assert!(output.status.success());
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("::ffff:127.0.0.1"), "{report}");
    assert!(report.contains("Local connections: 1"), "{report}");
    assert!(report.contains("Remote connections: 0"), "{report}");
}

#[cfg(unix)]
#[test]
fn keeps_observing_descendants_whose_parent_exited() {
    // The inner shell lives long enough to be sampled, then exits, so another
    // process adopts its worker before that opens the file and the connection.
    let sandbox = TestDirectory::new("orphan");
    let listener = LoopbackListener::new();
    let fixture = std::env::current_exe().expect("test executable should be available");
    let script = "/bin/sh -c '(sleep 0.6; exec 3> \"$1\"; \"$2\" --exact network_fixture) \
                  >/dev/null 2>&1 & sleep 0.3' orphan \"$1\" \"$2\"; sleep 1.8";
    let file = sandbox.path.join("orphan-output.txt");
    let output = runlens_with_env(
        &[
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            script.to_owned(),
            "orphan".to_owned(),
            file.to_string_lossy().into_owned(),
            fixture.to_string_lossy().into_owned(),
        ],
        &[
            ("RUNLENS_NETWORK_FIXTURE_ADDR", listener.address.as_str()),
            ("RUNLENS_NETWORK_FIXTURE_HOLD_MILLIS", "500"),
        ],
    );

    assert!(output.status.success());
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    let filesystem = report
        .split("Filesystem:")
        .nth(1)
        .and_then(|section| section.split("Network:").next())
        .expect("filesystem section should exist");
    assert!(filesystem.contains("orphan-output.txt"), "{report}");
    assert!(report.contains("Local connections: 1"), "{report}");
}

#[cfg(target_os = "linux")]
#[test]
fn counts_storage_writes_of_children_exactly_once() {
    // The first write happens before the child can be sampled. The later ones keep
    // it alive to be sampled, and its parent is sampled again after reaping it.
    let sandbox = TestDirectory::new("write-bytes");
    let file = sandbox.path.join("output").to_string_lossy().into_owned();
    let write = "dd if=/dev/zero bs=1M count=8 2>/dev/null";
    let script =
        format!("(({write}; sleep 0.2; {write}; sleep 0.2) > \"$1\"; sleep 0.2); sleep 0.2");
    let args = ["/bin/sh", "-c", &script, "write-bytes", &file];
    let expected = kernel_usage(&args).ru_oublock as u64 * 512;
    if expected == 0 {
        eprintln!("skipped: the temporary directory is not on storage");
        return;
    }
    let output = runlens(&args);

    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    let reported =
        resource_value(&report, "Write bytes: ", "bytes").expect("write bytes should be available");
    assert!(
        reported.abs_diff(expected) < expected / 10,
        "reported {reported} of {expected} bytes:\n{report}"
    );
}

/// Runs RunLens with the given signals ignored on entry, as `nohup` does.
#[cfg(unix)]
fn runlens_ignoring(signals: &'static [c_int], args: &[&str]) -> Output {
    use std::os::unix::process::CommandExt;

    let mut command = Command::new(env!("CARGO_BIN_EXE_runlens"));
    command.args(args);
    unsafe {
        command.pre_exec(move || {
            for signal in signals {
                libc::signal(*signal, libc::SIG_IGN);
            }
            Ok(())
        });
    }
    command.output().expect("runlens should start")
}

#[cfg(unix)]
#[test]
fn keeps_ignored_signals_ignored_in_the_wrapped_program() {
    // A shell cannot reset signals ignored on entry, so it survives all three.
    let output = runlens_ignoring(
        &[libc::SIGHUP, libc::SIGINT, libc::SIGQUIT],
        &[
            "/bin/sh",
            "-c",
            "kill -HUP $$; kill -INT $$; kill -QUIT $$; printf survived",
        ],
    );
    assert_eq!(output.stdout, b"survived");
    assert_eq!(output.status.code(), Some(0));
}

#[cfg(unix)]
#[test]
fn reports_exit_status_when_started_with_sigchld_ignored() {
    let output = runlens_ignoring(&[libc::SIGCHLD], &["/bin/sh", "-c", "exit 3"]);
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Exit status: 3"));
}

#[cfg(unix)]
#[test]
fn preserves_exit_status_when_the_report_cannot_be_written() {
    let (reader, writer) = std::io::pipe().expect("pipe should open");
    drop(reader);
    let status = Command::new(env!("CARGO_BIN_EXE_runlens"))
        .args(["/bin/sh", "-c", "exit 3"])
        .stderr(writer)
        .status()
        .expect("runlens should start");
    assert_eq!(status.code(), Some(3));
}

/// Fills 48 MiB in two children at once while other children exit around them.
#[cfg(target_os = "linux")]
#[test]
fn concurrent_memory_fixture() {
    let Ok(role) = std::env::var("RUNLENS_CONCURRENT_MEMORY_FIXTURE") else {
        return;
    };
    if role == "worker" {
        let block = std::hint::black_box(vec![1_u8; 48 * 1024 * 1024]);
        thread::sleep(Duration::from_millis(700));
        drop(block);
        return;
    }
    let mut zombie = Command::new("true").spawn().expect("child should start");
    let mut workers = (0..2)
        .map(|_| {
            Command::new(std::env::current_exe().expect("fixture should have a path"))
                .args(["--exact", "concurrent_memory_fixture"])
                .env("RUNLENS_CONCURRENT_MEMORY_FIXTURE", "worker")
                .stdout(Stdio::null())
                .spawn()
                .expect("worker should start")
        })
        .collect::<Vec<_>>();
    while workers
        .iter_mut()
        .any(|worker| worker.try_wait().expect("worker should be ours").is_none())
    {
        Command::new("true").status().expect("child should run");
    }
    zombie.wait().expect("zombie should be ours");
}

#[cfg(target_os = "linux")]
#[test]
fn sums_memory_of_concurrent_processes_despite_exiting_ones() {
    let output = runlens_with_env(
        &fixture_args("concurrent_memory_fixture"),
        &[("RUNLENS_CONCURRENT_MEMORY_FIXTURE", "parent")],
    );

    assert!(output.status.success());
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    let peak = resource_value(&report, "Peak aggregate resident memory: ", "KiB")
        .expect("peak memory should be available");
    assert!(peak >= 96 * 1024, "peak was {peak} KiB:\n{report}");
    assert!(!report.contains("CPU or memory counters"), "{report}");
}

#[cfg(target_os = "linux")]
#[test]
fn reports_no_limitations_for_ordinary_activity() {
    // Files keep closing and processes keep exiting while RunLens reads them,
    // inside the wrapped command and, thanks to the other tests, outside it.
    let sandbox = TestDirectory::new("ordinary");
    let output = runlens_in(
        &sandbox.path,
        &[
            "/bin/sh",
            "-c",
            "i=0; while [ $i -lt 400 ]; do \
             (exec 3> a 4> b 5> c) ; : > d; : > e; : > f; /bin/true; i=$((i + 1)); done",
        ],
    );

    assert!(output.status.success());
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("Observation limitations: none"), "{report}");
}

#[cfg(unix)]
#[test]
fn busy_fixture() {
    if std::env::var_os("RUNLENS_BUSY_FIXTURE").is_none() {
        return;
    }
    // Not a sleep, which macOS can end tens of milliseconds late.
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_millis(20) {
        std::hint::spin_loop();
    }
}

#[cfg(unix)]
#[test]
fn does_not_round_the_duration_up_to_the_next_sample() {
    // The median, because other tests compete for the processor.
    let mut durations = (0..21)
        .map(|_| {
            let output = runlens_with_env(
                &fixture_args("busy_fixture"),
                &[("RUNLENS_BUSY_FIXTURE", "1")],
            );
            let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
            resource_value(&report, "Duration: ", "ms").expect("duration should be available")
        })
        .collect::<Vec<_>>();
    durations.sort_unstable();
    assert!((20..45).contains(&durations[10]), "{durations:?}");
}

#[cfg(unix)]
#[test]
fn leaves_the_core_dump_to_the_wrapped_program() {
    use std::os::unix::process::CommandExt;

    let sandbox = TestDirectory::new("core");
    let mut command = Command::new(env!("CARGO_BIN_EXE_runlens"));
    command
        .current_dir(&sandbox.path)
        .args(["/bin/sh", "-c", "kill -ABRT $$"]);
    unsafe {
        command.pre_exec(|| {
            let mut limit = std::mem::zeroed::<libc::rlimit>();
            libc::getrlimit(libc::RLIMIT_CORE, &mut limit);
            limit.rlim_cur = limit.rlim_max;
            libc::setrlimit(libc::RLIMIT_CORE, &limit);
            Ok(())
        });
    }
    let status = command.output().expect("runlens should start").status;
    assert_eq!(status.signal(), Some(libc::SIGABRT));
    assert!(!status.core_dumped(), "RunLens should not dump core itself");
}

#[cfg(unix)]
#[test]
fn forwards_user_signals() {
    let count = signals_received_on_terminal(libc::SIGUSR1, SignalSource::Kill, false, false);
    assert_eq!(count, 1);
}

#[cfg(target_os = "linux")]
#[test]
fn finds_survivors_that_were_never_seen_with_their_parent() {
    // The first is left behind at once. The second is a daemon, whose parent exits
    // before the sampler can link it to the wrapped command.
    for script in [
        "sleep 30 >/dev/null 2>&1 & printf '%s' $! > \"$1\"",
        "(sleep 30 >/dev/null 2>&1 & printf '%s' $! > \"$1\"); sleep 0.3",
    ] {
        let sandbox = TestDirectory::new("leak");
        let marker = sandbox.path.join("survivor.pid");
        let _cleanup = SurvivorCleanup::new(marker.clone());
        let output = runlens(&["/bin/sh", "-c", script, "leak", &marker.to_string_lossy()]);

        let pid = fs::read_to_string(&marker).expect("survivor should write its PID");
        let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
        assert!(report.contains("Surviving descendants: 1"), "{report}");
        assert!(
            report.contains(&format!("surviving descendant PID {pid} (sleep 30)")),
            "{report}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn counts_cpu_of_orphans_that_exited() {
    // Nobody in the wrapped command waits for the busy process.
    let expected = kernel_cpu_millis(&["/bin/sh", "-c", BURN]);
    let script = format!("({BURN} &); sleep 1");
    let output = runlens(&["/bin/sh", "-c", &script]);

    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    let reported = reported_cpu_millis(&report);
    assert!(
        reported * 3 >= expected * 2 && reported * 2 <= expected * 3,
        "reported {reported} ms of about {expected} ms:\n{report}"
    );
    assert!(report.contains("Surviving descendants: 0"), "{report}");
}

#[cfg(unix)]
#[test]
fn does_not_attribute_redirected_output_to_the_wrapped_program() {
    let sandbox = TestDirectory::new("redirect");
    let workdir = sandbox.path.join("workdir");
    fs::create_dir(&workdir).expect("working directory should be created");
    let open = |name: &str| fs::File::create(sandbox.path.join(name)).expect("file should open");
    let status = Command::new(env!("CARGO_BIN_EXE_runlens"))
        .current_dir(&workdir)
        .args(["/bin/sh", "-c", "exec 3> ../opened; sleep 0.3"])
        .stdout(open("redirected-output"))
        .stderr(open("redirected-report"))
        .status()
        .expect("runlens should start");

    assert!(status.success());
    let report = fs::read_to_string(sandbox.path.join("redirected-report"))
        .expect("report should be readable");
    assert!(!report.contains("redirected-"), "{report}");
    assert!(
        report.contains("activity outside working directory: 1 path(s)"),
        "{report}"
    );
}

#[cfg(unix)]
#[test]
fn does_not_report_output_files_as_scanning() {
    let sandbox = TestDirectory::new("outputs");
    // Shells only promise single-digit descriptors, so use several of them.
    let script = "n=0; while [ $n -lt 5 ]; do (exec 3>a$n 4>b$n 5>c$n 6>d$n 7>e$n 8>f$n; \
                  sleep 0.4) & n=$((n + 1)); done; wait";
    let output = runlens_in(&sandbox.path, &["/bin/sh", "-c", script]);

    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("Write-capable files: 30"), "{report}");
    assert!(!report.contains("scanning"), "{report}");
}

#[cfg(target_os = "linux")]
#[test]
fn unusual_descriptors_fixture() {
    use std::os::unix::fs::OpenOptionsExt;

    let Ok(directory) = std::env::var("RUNLENS_UNUSUAL_FIXTURE_DIRECTORY") else {
        return;
    };
    let directory = PathBuf::from(directory);
    let removed = File::create(directory.join("removed")).expect("file should open");
    fs::remove_file(directory.join("removed")).expect("file should be removed");
    let named = File::create(directory.join("named (deleted)")).expect("file should open");
    fs::write(directory.join("path-only"), "").expect("file should be written");
    let path_only = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(directory.join("path-only"))
        .expect("path should open");
    let memory = unsafe { libc::memfd_create(c"in-memory".as_ptr(), 0) };
    assert!(memory >= 0);
    thread::sleep(Duration::from_millis(400));
    drop((removed, named, path_only));
}

#[cfg(target_os = "linux")]
#[test]
fn reports_descriptor_paths_accurately() {
    let sandbox = TestDirectory::new("unusual");
    let output = runlens_with_env(
        &fixture_args("unusual_descriptors_fixture"),
        &[(
            "RUNLENS_UNUSUAL_FIXTURE_DIRECTORY",
            &sandbox.path.to_string_lossy(),
        )],
    );

    assert!(output.status.success());
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("/removed\n"), "{report}");
    assert!(report.contains("/named (deleted)\n"), "{report}");
    assert!(!report.contains("path-only"), "{report}");
    assert!(!report.contains("in-memory"), "{report}");
}

#[cfg(unix)]
#[test]
fn listening_fixture() {
    if std::env::var_os("RUNLENS_LISTENING_FIXTURE").is_none() {
        return;
    }
    let listeners = (0..9)
        .map(|_| TcpListener::bind(("0.0.0.0", 0)).expect("fixture should listen"))
        .collect::<Vec<_>>();
    let udp = UdpSocket::bind(("127.0.0.1", 0)).expect("UDP fixture should bind");
    thread::sleep(Duration::from_millis(400));
    drop((listeners, udp));
}

#[cfg(unix)]
#[test]
fn does_not_count_listening_sockets_as_connections() {
    let output = runlens_with_env(
        &fixture_args("listening_fixture"),
        &[("RUNLENS_LISTENING_FIXTURE", "1")],
    );

    assert!(output.status.success());
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("Connection count: 0"), "{report}");
    assert!(
        report.contains("Listening or unconnected sockets: 10"),
        "{report}"
    );
    assert!(report.contains("    - ... 2 more"), "{report}");
}

#[cfg(unix)]
#[test]
fn does_not_report_devices_as_files() {
    let sandbox = TestDirectory::new("device");
    let script = "exec 3< /dev/null; sleep 0.3";
    let output = runlens_in(&sandbox.path, &["/bin/sh", "-c", script]);

    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    let filesystem = report
        .split("Filesystem:")
        .nth(1)
        .expect("filesystem section should exist");
    assert!(!filesystem.contains("/dev/null"), "{report}");
}

#[cfg(unix)]
#[test]
fn observes_programs_that_exit_at_once() {
    for _ in 0..10 {
        let output = runlens(&["/bin/sh", "-c", "exit 0"]);
        let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
        assert!(report.contains("Process count: 0"), "{report}");
        assert!(report.contains("Surviving descendants: 0"), "{report}");
        assert!(!report.contains("primary process unavailable"), "{report}");
    }
}

#[cfg(unix)]
#[test]
fn reports_no_limitations_for_a_program_without_open_files() {
    let script = "exec 0<&- 1>&- 2>&-; /bin/sleep 0.3";
    let output = runlens(&["/bin/sh", "-c", script]);

    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("Observation limitations: none"), "{report}");
}

#[cfg(unix)]
#[test]
fn reports_no_limitations_for_a_program_seen_while_exiting() {
    // Several runs, because a sample has to fall into a short moment.
    for _ in 0..40 {
        let output = runlens(&["/bin/sleep", "0.02"]);
        let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
        assert!(report.contains("Observation limitations: none"), "{report}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn first_thread_exits_fixture() {
    let Ok(path) = std::env::var("RUNLENS_THREAD_FIXTURE_FILE") else {
        return;
    };
    // This runs in a test thread; the forked child starts with it as first thread.
    let child = unsafe { libc::fork() };
    if child == 0 {
        thread::spawn(move || {
            let file = File::open(path).expect("file should open");
            thread::sleep(Duration::from_millis(400));
            drop(file);
            unsafe { libc::_exit(0) };
        });
        unsafe { libc::syscall(libc::SYS_exit, 0) };
    }
    assert!(child > 0);
    let mut status = 0;
    unsafe { libc::waitpid(child, &mut status, 0) };
}

#[cfg(target_os = "linux")]
#[test]
fn observes_programs_whose_first_thread_exited() {
    let sandbox = TestDirectory::new("thread");
    let input = sandbox.path.join("input");
    fs::write(&input, "x").expect("input should be written");
    let output = runlens_with_env(
        &fixture_args("first_thread_exits_fixture"),
        &[("RUNLENS_THREAD_FIXTURE_FILE", &input.to_string_lossy())],
    );

    assert!(output.status.success());
    let report = String::from_utf8(output.stderr).expect("report should be UTF-8");
    assert!(report.contains("/input\n"), "{report}");
    assert!(report.contains("Observation limitations: none"), "{report}");
}
