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
    let escaped_path = remote_path.replace('\'', "'\\''");
    args.push("-t".to_string());
    args.push(user_host);
    args.push(format!("cd '{escaped_path}' && exec $SHELL -l"));
    args
}

/// Build the SSH command string used by shell-based OS fallback terminals.
pub fn build_ssh_command(host: &str, port: u16, username: &str, remote_path: &str) -> String {
    let user_host = if username.is_empty() {
        host.to_string()
    } else {
        format!("{username}@{host}")
    };
    let port_arg = if port != 22 && port != 0 {
        format!(" -p {port}")
    } else {
        String::new()
    };
    let escaped_path = remote_path.replace('\'', "'\\''");
    format!("ssh{port_arg} -t {user_host} \"cd '{escaped_path}' && exec $SHELL -l\"")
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
    Command::new("cmd")
        .args(["/C", "start", "powershell", "-NoExit", "-Command"])
        .arg(format!(
            "Set-Location -LiteralPath '{}'",
            path.replace('\'', "''")
        ))
        .spawn()
        .map(|_| "PowerShell geöffnet".into())
        .map_err(|e| format!("Failed to open terminal: {e}"))
}

#[cfg(windows)]
fn spawn_ssh_terminal(ssh_cmd: &str) -> Result<String, String> {
    Command::new("cmd")
        .args(["/C", "start", "powershell", "-NoExit", "-Command", ssh_cmd])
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
            "ssh -t deploy@prod.example.com \"cd '/var/www' && exec $SHELL -l\""
        );
        assert_eq!(
            build_ssh_command("host.local", 2222, "root", "/srv/app"),
            "ssh -p 2222 -t root@host.local \"cd '/srv/app' && exec $SHELL -l\""
        );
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
