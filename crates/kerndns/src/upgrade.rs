//! SIGUSR2: replace the running binary without dropping a query, like
//! caddy's `Upgrade` (`upgrade.go`). The process starts its own
//! executable again (`os.Args[0]`, so a binary replaced on disk is the one
//! that runs) with the same arguments and `CADDY__UPGRADE=1`, and hands it
//! every listening socket. The new process gets the running Corefile on
//! standard input (it does not read the file again, as caddy), listens on
//! the inherited sockets instead of binding, starts, and reports success
//! on a pipe; the old process then stops its servers and exits. If the
//! new process fails to start, the old one keeps serving.
//!
//! caddy passes the success pipe as fd 3 and the sockets from fd 4 on
//! (Go's `ExtraFiles`); here they keep the numbers they have in the old
//! process, and standard input says which they are:
//!
//! ```text
//! path <Corefile path>
//! success <fd>
//! listener <fd> <udp|tcp> <listener label>
//! KERNDNS_COREFILE <length>
//! <Corefile>
//! ```

use std::io::{BufRead, Read, Write};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;

use kerndns_server::{InheritedSocket, Instance, SocketKind};

/// Set for the new process (caddy's `CADDY__UPGRADE`).
const ENV: &str = "CADDY__UPGRADE";

/// Whether this process was started by an upgrade (caddy's `IsUpgrade`).
pub fn is_upgrade() -> bool {
    std::env::var(ENV).as_deref() == Ok("1")
}

/// What the old process hands over.
pub struct Transfer {
    pub path: String,
    pub corefile: String,
    /// Where to report a successful start.
    pub success: OwnedFd,
    pub sockets: Vec<InheritedSocket>,
}

/// Start the new process and wait until it is serving or has failed.
/// `Ok` means the caller should stop its servers and exit.
pub async fn upgrade(inst: &Instance, path: &str, corefile: &str) -> Result<(), String> {
    kerndns_core::info!("Upgrading");
    // copies of the sockets that survive until the new process has them
    let mut sockets = Vec::new();
    for (label, kind, fd) in inst.sockets() {
        sockets.push((label.to_string(), kind, dup(fd).map_err(|e| e.to_string())?));
    }
    let (path, corefile) = (path.to_string(), corefile.to_string());
    tokio::task::spawn_blocking(move || spawn_child(&path, &corefile, sockets))
        .await
        .map_err(|e| e.to_string())??;
    kerndns_core::info!("Upgrade finished");
    Ok(())
}

fn spawn_child(path: &str, corefile: &str, sockets: Vec<(String, SocketKind, OwnedFd)>) -> Result<(), String> {
    let err = |e: std::io::Error| e.to_string();
    let mut args = std::env::args_os();
    let argv0 = args.next().unwrap_or_default();
    let (stdin_r, mut stdin_w) = std::io::pipe().map_err(err)?;
    // the new process writes to this pipe once it serves
    let (mut sig_r, pipe_w) = std::io::pipe().map_err(err)?;
    let sig_w = dup(std::os::fd::AsFd::as_fd(&pipe_w)).map_err(err)?;
    drop(pipe_w);

    let mut payload = format!("path {path}\nsuccess {}\n", sig_w.as_raw_fd());
    for (label, kind, fd) in &sockets {
        payload.push_str(&format!("listener {} {} {label}\n", fd.as_raw_fd(), kind.as_str()));
    }
    payload.push_str(&format!("{}{}\n{corefile}", crate::FRAME_HEADER, corefile.len()));

    // the fds the new process keeps: everything else is close-on-exec
    let keep: Vec<RawFd> = std::iter::once(sig_w.as_raw_fd())
        .chain(sockets.iter().map(|(_, _, fd)| fd.as_raw_fd()))
        .collect();
    let mut cmd = std::process::Command::new(&argv0);
    cmd.args(args).env(ENV, "1").stdin(stdin_r);
    // SAFETY: fcntl is async-signal-safe and only touches fds this
    // process owns until the exec
    unsafe {
        cmd.pre_exec(move || {
            for &fd in &keep {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let spawned = cmd.spawn();
    // our copies of what the child inherited
    drop(cmd);
    drop(sig_w);
    drop(sockets);
    let mut child = spawned.map_err(|e| spawn_error(&argv0.to_string_lossy(), e))?;

    // feed the Corefile to the child
    if let Err(e) = stdin_w.write_all(payload.as_bytes()) {
        // reap it whenever it exits
        std::thread::spawn(move || child.wait());
        // os.Pipe's write end is named "|1"
        return Err(format!("write |1: {}", errno_text(&e)));
    }
    drop(stdin_w);

    // did it start?
    let mut answer = Vec::new();
    let read_err = sig_r.read_to_end(&mut answer).err();
    if answer.is_empty() {
        let status = match child.wait() {
            Ok(st) => go_exit_status(st),
            Err(e) => e.to_string(),
        };
        let mut e = format!("child failed to initialize: {status}");
        if let Some(r) = read_err {
            e.push_str(&format!(" - additionally, error communicating with child process: {r}"));
        }
        return Err(e);
    }
    Ok(())
}

/// Read what the old process handed over from standard input.
pub fn receive() -> Result<Transfer, String> {
    receive_from(&mut std::io::stdin().lock())
}

fn receive_from(r: &mut impl BufRead) -> Result<Transfer, String> {
    let bad = |line: &str| format!("upgrade: bad line from parent process: {line:?}");
    let mut path = None;
    let mut success = None;
    let mut sockets = Vec::new();
    loop {
        let mut line = String::new();
        if r.read_line(&mut line)
            .map_err(|e| format!("upgrade: reading from parent process: {e}"))?
            == 0
        {
            return Err("upgrade: no Corefile from parent process".into());
        }
        let line = line.trim_end_matches('\n');
        if line.starts_with(crate::FRAME_HEADER) {
            let corefile = crate::read_frame_body(line, r)?;
            return Ok(Transfer {
                path: path.ok_or_else(|| bad(line))?,
                corefile,
                success: success.ok_or_else(|| bad(line))?,
                sockets,
            });
        }
        let (key, rest) = line.split_once(' ').ok_or_else(|| bad(line))?;
        match key {
            "path" => path = Some(rest.to_string()),
            "success" => success = Some(adopt(rest).ok_or_else(|| bad(line))?),
            "listener" => {
                let mut f = rest.splitn(3, ' ');
                let (Some(fd), Some(kind), Some(label)) = (f.next(), f.next(), f.next()) else {
                    return Err(bad(line));
                };
                sockets.push(InheritedSocket {
                    label: label.to_string(),
                    kind: SocketKind::parse(kind).ok_or_else(|| bad(line))?,
                    fd: adopt(fd).ok_or_else(|| bad(line))?,
                });
            }
            _ => return Err(bad(line)),
        }
    }
}

/// Tell the old process that this one serves (caddy's
/// `signalSuccessToParent`).
pub fn signal_parent(fd: OwnedFd) {
    let mut f = std::fs::File::from(fd);
    if let Err(e) = f.write_all(b"success") {
        kerndns_core::error!("Communicating successful init to parent: {e}");
    }
}

/// Take ownership of inherited fd `s`, close-on-exec from now on.
fn adopt(s: &str) -> Option<OwnedFd> {
    let fd: RawFd = s.parse().ok().filter(|fd| *fd > 2)?;
    // SAFETY: fcntl on a number; the fd is only owned if it is open
    unsafe {
        if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
            return None;
        }
        Some(OwnedFd::from_raw_fd(fd))
    }
}

/// A close-on-exec copy of `fd` numbered 3 or above, so that setting up
/// the child's standard streams can't replace it.
fn dup(fd: BorrowedFd<'_>) -> std::io::Result<OwnedFd> {
    // SAFETY: the result is a new fd that nothing else owns
    unsafe {
        let n = libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3);
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(n))
    }
}

/// `exec.Cmd.Start`'s error, as Go words it.
fn spawn_error(argv0: &str, e: std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::NotFound && !argv0.contains('/') {
        return format!("exec: {argv0:?}: executable file not found in $PATH");
    }
    format!("fork/exec {argv0}: {}", errno_text(&e))
}

/// An OS error as Go's `syscall.Errno` prints it: the C library's text,
/// lowercase, without Rust's ` (os error N)`.
fn errno_text(e: &std::io::Error) -> String {
    let s = e.to_string();
    let s = s.split(" (os error").next().unwrap_or(&s);
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().chain(c).collect(),
        None => String::new(),
    }
}

/// `exec.ExitError`'s text: `exit status 1`, `signal: killed`.
fn go_exit_status(st: std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    if let Some(code) = st.code() {
        return format!("exit status {code}");
    }
    let sig = st.signal().unwrap_or(0);
    let name = match sig {
        libc::SIGHUP => "hangup".to_string(),
        libc::SIGINT => "interrupt".to_string(),
        libc::SIGQUIT => "quit".to_string(),
        libc::SIGILL => "illegal instruction".to_string(),
        libc::SIGABRT => "aborted".to_string(),
        libc::SIGBUS => "bus error".to_string(),
        libc::SIGFPE => "floating point exception".to_string(),
        libc::SIGKILL => "killed".to_string(),
        libc::SIGSEGV => "segmentation fault".to_string(),
        libc::SIGPIPE => "broken pipe".to_string(),
        libc::SIGTERM => "terminated".to_string(),
        n => format!("signal {n}"),
    };
    format!("signal: {name}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{AsFd, IntoRawFd};

    #[test]
    fn transfer_round_trip() {
        let (_r, w) = std::io::pipe().unwrap();
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (wfd, sfd) = (dup(w.as_fd()).unwrap(), dup(sock.as_fd()).unwrap());
        let corefile = ".:53 {\n whoami\n}\n";
        let payload = format!(
            "path /etc/Corefile\nsuccess {}\nlistener {} udp dns://:53\n{}{}\n{corefile}",
            wfd.as_raw_fd(),
            sfd.as_raw_fd(),
            crate::FRAME_HEADER,
            corefile.len()
        );
        // receive takes ownership of both
        let (wfd, sfd) = (wfd.into_raw_fd(), sfd.into_raw_fd());
        let t = receive_from(&mut std::io::Cursor::new(payload)).unwrap();
        assert_eq!(t.path, "/etc/Corefile");
        assert_eq!(t.corefile, corefile);
        assert_eq!(t.success.as_raw_fd(), wfd);
        assert_eq!(t.sockets.len(), 1);
        assert_eq!(t.sockets[0].label, "dns://:53");
        assert_eq!(t.sockets[0].kind, SocketKind::Udp);
        assert_eq!(t.sockets[0].fd.as_raw_fd(), sfd);

        assert!(receive_from(&mut std::io::Cursor::new("path x\nbogus 1\n")).is_err());
        assert!(receive_from(&mut std::io::Cursor::new("path x\n")).is_err());
        // not an open fd
        assert!(receive_from(&mut std::io::Cursor::new("success 99999\n")).is_err());
    }

    #[test]
    fn go_error_texts() {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            go_exit_status(std::process::ExitStatus::from_raw(1 << 8)),
            "exit status 1"
        );
        assert_eq!(go_exit_status(std::process::ExitStatus::from_raw(9)), "signal: killed");
        let nf = std::io::Error::from_raw_os_error(libc::ENOENT);
        assert_eq!(
            spawn_error("/x/kerndns", nf),
            "fork/exec /x/kerndns: no such file or directory"
        );
        let nf = std::io::Error::from_raw_os_error(libc::ENOENT);
        assert_eq!(
            spawn_error("kerndns", nf),
            "exec: \"kerndns\": executable file not found in $PATH"
        );
    }
}
