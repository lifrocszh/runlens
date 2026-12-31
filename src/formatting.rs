use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(crate) const MAX_DETAIL_ITEMS: usize = 8;

pub(crate) fn print_path_samples(label: &str, paths: &[&PathBuf]) {
    print_line!("{label}:");
    for path in paths.iter().take(MAX_DETAIL_ITEMS) {
        print_line!("      - {}", sanitize_process_text(&path.to_string_lossy()));
    }
    if paths.len() > MAX_DETAIL_ITEMS {
        print_line!("      - ... {} more", paths.len() - MAX_DETAIL_ITEMS);
    }
}

pub(crate) fn format_path_examples(paths: &[PathBuf]) -> String {
    let examples = paths
        .iter()
        .take(MAX_DETAIL_ITEMS)
        .map(|path| sanitize_process_text(&path.to_string_lossy()))
        .collect::<Vec<_>>();
    format_examples(&examples, paths.len())
}

pub(crate) fn format_examples(examples: &[String], total: usize) -> String {
    let mut result = examples.join(", ");
    if examples.len() < total {
        if !result.is_empty() {
            result.push_str(", ");
        }
        result.push_str(&format!("... {} more", total - examples.len()));
    }
    result
}

/// Whether the path looks like it holds credentials. Directories above the working
/// directory are not considered when the path is inside it, because a project's own
/// location says nothing about its files.
pub(crate) fn is_sensitive_path(path: &Path, working_directory: Option<&Path>) -> bool {
    const DIRECTORIES: [&str; 5] = [".aws", ".config", ".gnupg", ".kube", ".ssh"];
    const FILES: [&str; 11] = [
        ".env",
        ".git-credentials",
        ".netrc",
        ".npmrc",
        ".pgpass",
        ".pypirc",
        "gshadow",
        "id_ecdsa",
        "id_ed25519",
        "id_rsa",
        "shadow",
    ];
    const WORDS: [&str; 10] = [
        "credential",
        "credentials",
        "passwd",
        "password",
        "passwords",
        "secret",
        "secrets",
        "sudoers",
        "token",
        "tokens",
    ];

    let relative = working_directory.and_then(|directory| path.strip_prefix(directory).ok());
    relative.unwrap_or(path).components().any(|component| {
        let name = component.as_os_str().to_string_lossy().to_ascii_lowercase();
        DIRECTORIES.contains(&name.as_str())
            || FILES.contains(&name.as_str())
            || name.starts_with(".env.")
            || name.ends_with(".pem")
            || name.ends_with(".key")
            || name.contains("private_key")
            || name
                .split(|character: char| !character.is_ascii_alphanumeric())
                .any(|word| WORDS.contains(&word))
    })
}

pub(crate) fn pluralize<'a>(count: usize, singular: &'a str, plural: &'a str) -> &'a str {
    if count == 1 { singular } else { plural }
}

pub(crate) fn format_duration(duration: Duration) -> String {
    let milliseconds = duration.as_millis();
    if milliseconds < 1_000 {
        return format!("{milliseconds} ms");
    }

    let seconds = duration.as_secs();
    if seconds < 60 {
        return format!("{:.1} s", duration.as_secs_f64());
    }

    let minutes = seconds / 60;
    let seconds = seconds % 60;
    format!("{minutes} min {seconds} s")
}

pub(crate) fn format_command(arguments: &[impl AsRef<OsStr>]) -> String {
    arguments
        .iter()
        .map(|argument| format_argument(argument.as_ref()))
        .collect::<Vec<_>>()
        .join(" ")
}

fn format_argument(argument: &OsStr) -> String {
    let text = argument.to_string_lossy();
    if !text.is_empty()
        && text
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "._/:=+-".contains(character))
    {
        return text.into_owned();
    }

    if text.chars().any(needs_escape) {
        // ANSI-C quoting keeps the command unambiguous and safe to paste.
        let quoted = text.replace('\\', "\\\\").replace('\'', "\\'");
        return format!("$'{}'", escape_control_characters(&quoted));
    }

    format!("'{}'", text.replace('\'', "'\\''"))
}

/// Control characters, and characters that hide or reorder text or break lines.
fn needs_escape(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{ad}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

/// Makes such characters visible so that they cannot forge report text or drive
/// the terminal.
fn escape_control_characters(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            character if character.is_ascii_control() => {
                escaped.push_str(&format!("\\x{:02x}", u32::from(character)));
            }
            character if needs_escape(character) => {
                let code = u32::from(character);
                escaped.push_str(&if code > 0xffff {
                    format!("\\U{code:08x}")
                } else {
                    format!("\\u{code:04x}")
                });
            }
            character => escaped.push(character),
        }
    }
    escaped
}

/// The signal's name and number. Numbers differ between Linux and macOS.
pub(crate) fn format_signal(signal: i32) -> String {
    let name = match signal {
        libc::SIGHUP => "SIGHUP",
        libc::SIGINT => "SIGINT",
        libc::SIGQUIT => "SIGQUIT",
        libc::SIGILL => "SIGILL",
        libc::SIGTRAP => "SIGTRAP",
        libc::SIGABRT => "SIGABRT",
        libc::SIGBUS => "SIGBUS",
        libc::SIGFPE => "SIGFPE",
        libc::SIGKILL => "SIGKILL",
        libc::SIGUSR1 => "SIGUSR1",
        libc::SIGSEGV => "SIGSEGV",
        libc::SIGUSR2 => "SIGUSR2",
        libc::SIGPIPE => "SIGPIPE",
        libc::SIGALRM => "SIGALRM",
        libc::SIGTERM => "SIGTERM",
        libc::SIGXCPU => "SIGXCPU",
        libc::SIGXFSZ => "SIGXFSZ",
        libc::SIGSYS => "SIGSYS",
        _ => return signal.to_string(),
    };
    format!("{name} ({signal})")
}

/// Shortens a process command, which can be megabytes long.
pub(crate) fn truncate(text: &str) -> String {
    const MAX_CHARACTERS: usize = 200;
    match text.char_indices().nth(MAX_CHARACTERS) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_owned(),
    }
}

/// Joins a process's arguments for display, or `None` if there are none.
pub(crate) fn format_process_command<'a>(
    arguments: impl Iterator<Item = &'a [u8]>,
) -> Option<String> {
    let command = arguments
        .filter(|argument| !argument.is_empty())
        .map(|argument| sanitize_process_text(&String::from_utf8_lossy(argument)))
        .collect::<Vec<_>>()
        .join(" ");
    (!command.is_empty()).then_some(command)
}

/// Cleans text from the wrapped program for a one-line report entry: line breaks
/// and tabs become spaces, other control characters are escaped.
pub(crate) fn sanitize_process_text(text: &str) -> String {
    escape_control_characters(&text.replace(['\n', '\r', '\t'], " "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_every_control_character() {
        let controls = (0..=0x9f_u32)
            .filter_map(char::from_u32)
            .filter(|character| character.is_control())
            .collect::<String>();
        for output in [
            sanitize_process_text(&controls),
            format_command(&[controls.as_str()]),
        ] {
            assert!(!output.chars().any(char::is_control), "{output:?}");
        }
        assert_eq!(sanitize_process_text("a\nb\x1b[31m é"), r"a b\x1b[31m é");
    }

    #[test]
    fn escapes_characters_that_hide_or_reorder_text() {
        let text = "a\u{202e}b\u{2028}c\u{200b}d\u{e0041}";
        assert_eq!(
            sanitize_process_text(text),
            r"a\u202eb\u2028c\u200bd\U000e0041"
        );
        assert_eq!(
            format_command(&[text]),
            r"$'a\u202eb\u2028c\u200bd\U000e0041'"
        );
        assert_eq!(sanitize_process_text("日本語 café 🎉"), "日本語 café 🎉");
    }

    #[test]
    fn recognises_sensitive_paths() {
        let project = Path::new("/root/token-service");
        for path in [
            "/etc/shadow",
            "/etc/sudoers.d/admin",
            "/home/a/.ssh/config",
            "/home/a/.netrc",
            "/backup/id_rsa",
            "/root/token-service/.env",
            "/root/token-service/config/api_token.txt",
            "/srv/tls/server.key",
        ] {
            assert!(is_sensitive_path(Path::new(path), Some(project)), "{path}");
        }
        for path in [
            "/etc/ld.so.cache",
            "/usr/share/tokenizer.json",
            "/home/a/secretary.txt",
            "/root/token-service/src/main.rs",
        ] {
            assert!(!is_sensitive_path(Path::new(path), Some(project)), "{path}");
        }
    }

    #[test]
    fn names_signals() {
        assert_eq!(format_signal(libc::SIGKILL), "SIGKILL (9)");
        assert_eq!(format_signal(64), "64");
    }

    #[test]
    fn quotes_arguments_with_control_characters_for_the_shell() {
        assert_eq!(
            format_command(&["printf", "it's \\ \x1b[0m\n", "it's"]),
            r"printf $'it\'s \\ \x1b[0m\n' 'it'\''s'"
        );
    }
}
