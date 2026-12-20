use std::process::Command;

/// Target location for the "Open Terminal Here" action.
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

/// Build the SSH command string used when opening a remote directory in the native OS terminal.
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

/// Launch the native OS terminal at the given local path or remote SSH session.
pub fn open_terminal(target: &TerminalTarget) -> Result<(), String> {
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
fn spawn_local_terminal(path: &str) -> Result<(), String> {
    let res = Command::new("cmd")
        .args(["/C", "start", "powershell", "-NoExit", "-Command"])
        .arg(format!(
            "Set-Location -LiteralPath '{}'",
            path.replace('\'', "''")
        ))
        .spawn();
    res.map(|_| ())
        .map_err(|e| format!("Failed to open terminal: {e}"))
}

#[cfg(windows)]
fn spawn_ssh_terminal(ssh_cmd: &str) -> Result<(), String> {
    Command::new("cmd")
        .args(["/C", "start", "powershell", "-NoExit", "-Command", ssh_cmd])
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Failed to open SSH terminal: {e}"))
}

#[cfg(target_os = "macos")]
fn spawn_local_terminal(path: &str) -> Result<(), String> {
    Command::new("open")
        .args(["-a", "Terminal", path])
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Failed to open Terminal.app: {e}"))
}

#[cfg(target_os = "macos")]
fn spawn_ssh_terminal(ssh_cmd: &str) -> Result<(), String> {
    let script = format!(
        "tell application \"Terminal\" to do script \"{}\"",
        ssh_cmd.replace('\\', "\\\\").replace('"', "\\\"")
    );
    Command::new("osascript")
        .args(["-e", &script])
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Failed to open SSH in Terminal.app: {e}"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn spawn_local_terminal(path: &str) -> Result<(), String> {
    for term in [
        "x-terminal-emulator",
        "gnome-terminal",
        "konsole",
        "xfce4-terminal",
        "xterm",
    ] {
        if Command::new(term).current_dir(path).spawn().is_ok() {
            return Ok(());
        }
    }
    Err("No supported Linux terminal emulator found".into())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn spawn_ssh_terminal(ssh_cmd: &str) -> Result<(), String> {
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
            return Ok(());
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
}
