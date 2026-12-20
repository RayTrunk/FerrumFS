use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Default local path where the GPU-accelerated FAROTERM binary resides.
#[cfg(windows)]
const DEFAULT_FAROTERM_PATH: &str = r"E:\gemmini\FAROTERM\target\release\faroterm.exe";

/// Target location for the "Open FerrumTerm Here" action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalTarget {
    Local {
        path: String,
    },
    RemoteSsh {
        host: String,
        port: u16,
        username: String,
        remote_path: String,
    },
}

/// Locate the GPU-accelerated FerrumTerm/FAROTERM executable in priority order:
/// 1. `FERRUMTERM_PATH` or `FAROTERM_PATH` environment variable
/// 2. Sibling `ferrumterm[.exe]` or `faroterm[.exe]` next to `ferrumfs` (portable bundle)
/// 3. Known Windows path `E:\gemmini\FAROTERM\faroterm.exe`
/// 4. `ferrumterm` / `faroterm` on `PATH`
pub fn find_ferrumterm_binary() -> Option<PathBuf> {
    for var in ["FERRUMTERM_PATH", "FAROTERM_PATH"] {
        if let Some(env_path) = std::env::var_os(var) {
            let p = PathBuf::from(env_path);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    let names: &[&str] = if cfg!(windows) {
        &["ferrumterm.exe", "faroterm.exe"]
    } else {
        &["ferrumterm", "faroterm"]
    };

    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        for name in names {
            let sibling = dir.join(name);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }

    #[cfg(windows)]
    {
        let default = Path::new(DEFAULT_FAROTERM_PATH);
        if default.is_file() {
            return Some(default.to_path_buf());
        }
    }

    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    None
}

/// Human-readable label for the active terminal backend.
pub fn terminal_backend_name() -> &'static str {
    if find_ferrumterm_binary().is_some() {
        "FerrumTerm"
    } else if cfg!(windows) {
        "PowerShell"
    } else if cfg!(target_os = "macos") {
        "Terminal.app"
    } else {
        "Terminal"
    }
}

/// Validate SSH host/username to prevent option-injection (`-oProxyCommand=...`) and control chars.
pub fn validate_ssh_target(host: &str, username: &str) -> Result<(), String> {
    let bad_char = |c: char| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, ';' | '&' | '|' | '`' | '$' | '"' | '\'' | '<' | '>')
    };
    if host.is_empty() || host.starts_with('-') || host.chars().any(bad_char) {
        return Err("Ungültiger SSH-Hostname".into());
    }
    if username.starts_with('-') || username.chars().any(bad_char) {
        return Err("Ungültiger SSH-Benutzername".into());
    }
    Ok(())
}

/// Build the SSH argument list for direct execution via `faroterm -e ssh ...`.
pub fn build_ssh_args(host: &str, port: u16, username: &str, remote_path: &str) -> Vec<String> {
    let user_host = if username.is_empty() {
        host.to_string()
    } else {
        format!("{username}@{host}")
    };
    let mut args = vec!["ssh".to_string()];
    if port != 22 && port != 0 {
        args.push("-p".to_string());
        args.push(port.to_string());
    }
    let clean_path: String = remote_path.chars().filter(|c| !c.is_control()).collect();
    let escaped_path = clean_path.replace('\'', "'\\''");
    args.push("-t".to_string());
    args.push("--".to_string());
    args.push(user_host);
    args.push(format!("cd '{escaped_path}' && exec $SHELL -l"));
    args
}

/// Build the SSH command string used by shell-based OS fallback terminals.
pub fn build_ssh_command(host: &str, port: u16, username: &str, remote_path: &str) -> String {
    let mut args = build_ssh_args(host, port, username, remote_path);
    if let Some(last) = args.last_mut() {
        *last = format!("\"{last}\"");
    }
    args.join(" ")
}

/// Build CLI arguments for launching GPU-accelerated FAROTERM branded as **FerrumTerm**.
/// - `-qq` suppresses config warning banners and console noise.
/// - `-o window.dynamic_title=false` keeps our clean `FerrumTerm — <path>` title intact.
pub fn build_ferrumterm_args(target: &TerminalTarget) -> Vec<String> {
    match target {
        TerminalTarget::Local { path } => vec![
            "-qq".to_string(),
            "-o".to_string(),
            "window.dynamic_title=false".to_string(),
            "--title".to_string(),
            format!("FerrumTerm — {path}"),
            "--working-directory".to_string(),
            path.clone(),
        ],
        TerminalTarget::RemoteSsh {
            host,
            port,
            username,
            remote_path,
        } => {
            let label = if username.is_empty() {
                host.clone()
            } else {
                format!("{username}@{host}")
            };
            let mut args = vec![
                "-qq".to_string(),
                "-o".to_string(),
                "window.dynamic_title=false".to_string(),
                "--title".to_string(),
                format!("FerrumTerm SSH — {label}"),
                "--hold".to_string(),
                "-e".to_string(),
            ];
            args.extend(build_ssh_args(host, *port, username, remote_path));
            args
        }
    }
}

/// Launch GPU-accelerated FerrumTerm/FAROTERM (or fall back to the native OS terminal).
pub fn open_terminal(target: &TerminalTarget) -> Result<String, String> {
    if let TerminalTarget::RemoteSsh { host, username, .. } = target {
        validate_ssh_target(host, username)?;
    }

    if let Some(bin) = find_ferrumterm_binary() {
        let args = build_ferrumterm_args(target);
        let mut cmd = Command::new(&bin);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            cmd.creation_flags(DETACHED_PROCESS);
        }
        cmd.spawn()
            .map_err(|e| format!("FerrumTerm konnte nicht gestartet werden: {e}"))?;
        return Ok("FerrumTerm geöffnet (GPU)".into());
    }

    match target {
        TerminalTarget::Local { path } => spawn_local_terminal(path),
        TerminalTarget::RemoteSsh {
            host,
            port,
            username,
            remote_path,
        } => {
            let ssh_cmd = build_ssh_command(host, *port, username, remote_path);
            spawn_ssh_terminal(&ssh_cmd)
        }
    }
}

#[cfg(windows)]
fn spawn_local_terminal(path: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
    let escaped = path.replace('\'', "''");
    Command::new("powershell.exe")
        .args([
            "-NoExit",
            "-Command",
            &format!("Set-Location -LiteralPath '{escaped}'"),
        ])
        .creation_flags(CREATE_NEW_CONSOLE)
        .spawn()
        .map(|_| "PowerShell geöffnet".into())
        .map_err(|e| format!("Failed to open terminal: {e}"))
}

#[cfg(windows)]
fn spawn_ssh_terminal(ssh_cmd: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
    Command::new("powershell.exe")
        .args(["-NoExit", "-Command", ssh_cmd])
        .creation_flags(CREATE_NEW_CONSOLE)
        .spawn()
        .map(|_| "SSH-Terminal geöffnet".into())
        .map_err(|e| format!("Failed to open SSH terminal: {e}"))
}

#[cfg(target_os = "macos")]
fn spawn_local_terminal(path: &str) -> Result<String, String> {
    Command::new("open")
        .args(["-a", "Terminal", path])
        .spawn()
        .map(|_| "Terminal.app geöffnet".into())
        .map_err(|e| format!("Failed to open Terminal.app: {e}"))
}

#[cfg(target_os = "macos")]
fn spawn_ssh_terminal(ssh_cmd: &str) -> Result<String, String> {
    let script = format!(
        "tell application \"Terminal\" to do script \"{}\"",
        ssh_cmd.replace('\\', "\\\\").replace('"', "\\\"")
    );
    Command::new("osascript")
        .args(["-e", &script])
        .spawn()
        .map(|_| "SSH-Terminal geöffnet".into())
        .map_err(|e| format!("Failed to open SSH in Terminal.app: {e}"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn spawn_local_terminal(path: &str) -> Result<String, String> {
    for term in [
        "x-terminal-emulator",
        "gnome-terminal",
        "konsole",
        "xfce4-terminal",
        "xterm",
    ] {
        if Command::new(term).current_dir(path).spawn().is_ok() {
            return Ok(format!("{term} geöffnet"));
        }
    }
    Err("No supported Linux terminal emulator found".into())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn spawn_ssh_terminal(ssh_cmd: &str) -> Result<String, String> {
    for (term, flag) in [
        ("x-terminal-emulator", "-e"),
        ("gnome-terminal", "--"),
        ("konsole", "-e"),
        ("xterm", "-e"),
    ] {
        if Command::new(term)
            .args([flag, "sh", "-c", ssh_cmd])
            .spawn()
            .is_ok()
        {
            return Ok(format!("{term} geöffnet"));
        }
    }
    Err("No supported Linux terminal emulator found".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_ssh_command() {
        assert_eq!(
            build_ssh_command("prod.example.com", 22, "deploy", "/var/www"),
            "ssh -t -- deploy@prod.example.com \"cd '/var/www' && exec $SHELL -l\""
        );
        assert_eq!(
            build_ssh_command("host.local", 2222, "root", "/srv/app"),
            "ssh -p 2222 -t -- root@host.local \"cd '/srv/app' && exec $SHELL -l\""
        );
    }

    #[test]
    fn test_validate_ssh_target_blocks_option_and_shell_injection() {
        assert!(validate_ssh_target("prod.example.com", "deploy").is_ok());
        assert!(validate_ssh_target("-oProxyCommand=id", "deploy").is_err());
        assert!(validate_ssh_target("host.local", "-bad").is_err());
        assert!(validate_ssh_target("host;id", "deploy").is_err());
        assert!(validate_ssh_target("host.local", "user$(whoami)").is_err());
    }

    #[test]
    fn test_build_ferrumterm_args_local_and_ssh() {
        let local = build_ferrumterm_args(&TerminalTarget::Local {
            path: r"E:\gemini\FerrumFS".into(),
        });
        assert_eq!(
            local,
            vec![
                "-qq",
                "-o",
                "window.dynamic_title=false",
                "--title",
                r"FerrumTerm — E:\gemini\FerrumFS",
                "--working-directory",
                r"E:\gemini\FerrumFS",
            ]
        );

        let ssh = build_ferrumterm_args(&TerminalTarget::RemoteSsh {
            host: "prod.example.com".into(),
            port: 2222,
            username: "deploy".into(),
            remote_path: "/var/www".into(),
        });
        assert_eq!(
            ssh,
            vec![
                "-qq",
                "-o",
                "window.dynamic_title=false",
                "--title",
                "FerrumTerm SSH — deploy@prod.example.com",
                "--hold",
                "-e",
                "ssh",
                "-p",
                "2222",
                "-t",
                "--",
                "deploy@prod.example.com",
                "cd '/var/www' && exec $SHELL -l",
            ]
        );
    }

    #[cfg(windows)]
    #[test]
    fn test_finds_local_ferrumterm_binary_if_present() {
        if Path::new(DEFAULT_FAROTERM_PATH).is_file() {
            assert_eq!(
                find_ferrumterm_binary().as_deref(),
                Some(Path::new(DEFAULT_FAROTERM_PATH))
            );
            assert_eq!(terminal_backend_name(), "FerrumTerm");
        }
    }
}
