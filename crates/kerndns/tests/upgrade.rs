//! SIGUSR2: caddy's in-place binary upgrade. A new process with the same
//! arguments takes over the listening sockets and the pidfile, then the
//! old one stops gracefully and exits; queries are answered throughout,
//! including those the old process was still answering (for up to 5s). The new process gets
//! the running Corefile from the old one, not from disk. If it fails to
//! start, the old process keeps serving. Runs the binary (a copy, which
//! the test replaces with a broken one).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// `example.org.`, which `whoami` answers.
const EXAMPLE: &[u8] = b"\x07example\x03org\x00";

/// A whoami query for `example.org.` with id `id`.
fn query(id: u16) -> Vec<u8> {
    query_for(id, EXAMPLE)
}

/// An A query for the wire name `name` with id `id`.
fn query_for(id: u16, name: &[u8]) -> Vec<u8> {
    let mut q = vec![(id >> 8) as u8, id as u8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(name);
    q.extend_from_slice(b"\x00\x01\x00\x01");
    q
}

/// A query for `slow.`, which `erratic` answers after 4.5s: while the old
/// process waits for it, if the new one took less than ~4s to start
/// (usually a tenth of that), and before its 5s are up.
const SLOW: &[u8] = b"\x04slow\x00";
/// A query for `stuck.`, which `erratic` answers after 30s: longer than
/// the old process waits.
const STUCK: &[u8] = b"\x05stuck\x00";

/// Whether `buf` is a NOERROR answer with id `id`.
fn answers(buf: &[u8], id: u16) -> bool {
    buf.len() > 4 && buf[..2] == id.to_be_bytes() && buf[3] & 0x0f == 0
}

/// A TCP connection with a query of `name` written to it.
fn tcp_send(port: u16, id: u16, name: &[u8]) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let q = query_for(id, name);
    let mut msg = (q.len() as u16).to_be_bytes().to_vec();
    msg.extend_from_slice(&q);
    s.write_all(&msg).unwrap();
    s
}

/// The next length-framed message on `s`, `None` at EOF or on a timeout.
fn tcp_recv(s: &mut TcpStream, timeout: Duration) -> Option<Vec<u8>> {
    s.set_read_timeout(Some(timeout)).unwrap();
    let mut len = [0u8; 2];
    s.read_exact(&mut len).ok()?;
    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut buf).ok()?;
    Some(buf)
}

/// How long to wait for a process to start or stop, or for a probe to
/// pass: generous for a loaded machine, as success doesn't wait for it.
const PATIENCE: Duration = Duration::from_secs(30);

/// How long a query of the loop may take before it counts as lost: far
/// beyond any scheduling delay, so a late answer isn't taken for a loss.
const LOST_AFTER: Duration = Duration::from_secs(10);

/// A UDP query, sent once, answered with NOERROR within `timeout`.
fn udp_query(port: u16, id: u16, timeout: Duration) -> Result<(), String> {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(timeout)).unwrap();
    s.send_to(&query(id), SocketAddr::from(([127, 0, 0, 1], port)))
        .map_err(|e| e.to_string())?;
    let mut buf = [0u8; 512];
    match s.recv(&mut buf) {
        Ok(n) if answers(&buf[..n], id) => Ok(()),
        Ok(n) => Err(format!("wrong answer {:?}", &buf[..n])),
        Err(_) => Err(format!("no answer within {timeout:?}")),
    }
}

/// A TCP query on a new connection, answered with NOERROR within
/// `timeout`.
fn tcp_query(port: u16, id: u16, timeout: Duration) -> Result<(), String> {
    let mut s =
        TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), timeout).map_err(|e| e.to_string())?;
    let q = query(id);
    let mut msg = (q.len() as u16).to_be_bytes().to_vec();
    msg.extend_from_slice(&q);
    s.write_all(&msg).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(timeout)).unwrap();
    let mut len = [0u8; 2];
    match s.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err("connection closed without an answer".into());
        }
        Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
            return Err(format!("no answer within {timeout:?}"));
        }
        Err(e) => return Err(e.to_string()),
    }
    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut buf).map_err(|e| e.to_string())?;
    if answers(&buf, id) {
        Ok(())
    } else {
        Err(format!("wrong answer {buf:?}"))
    }
}

/// Whether the server answers a UDP query with NOERROR (one try).
fn udp_ok(port: u16, id: u16) -> bool {
    udp_query(port, id, Duration::from_secs(2)).is_ok()
}

/// Whether the server answers a TCP query with NOERROR (one try).
fn tcp_ok(port: u16, id: u16) -> bool {
    tcp_query(port, id, Duration::from_secs(2)).is_ok()
}

/// Whether `/health` says 200 (one try).
fn health_ok(port: u16) -> bool {
    let Ok(mut s) = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_secs(2))
    else {
        return false;
    };
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let _ = s.write_all(b"GET /health HTTP/1.0\r\n\r\n");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out.starts_with("HTTP/1.") && out.contains(" 200 ")
}

/// The inodes of the sockets process `pid` has open.
fn sockets(pid: u32) -> std::collections::HashSet<String> {
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .map(|d| {
            d.filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
                .map(|l| l.display().to_string())
                .filter(|l| l.starts_with("socket:"))
                .collect()
        })
        .unwrap_or_default()
}

fn alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

fn signal(pid: u32, sig: &str) {
    assert!(
        Command::new("kill")
            .args([sig, &pid.to_string()])
            .status()
            .unwrap()
            .success()
    );
}

/// Kills whatever process the pidfile names when the test ends: the
/// upgraded process isn't our child.
struct Cleanup(PathBuf, Vec<u32>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let from_file = std::fs::read_to_string(&self.0)
            .ok()
            .and_then(|s| s.trim().parse().ok());
        for pid in self.1.iter().copied().chain(from_file) {
            let _ = Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn read_pid(pidfile: &Path) -> Option<u32> {
    std::fs::read_to_string(pidfile).ok()?.trim().parse().ok()
}

/// Wait up to [`PATIENCE`] for `f`, trying again and again: a probe that
/// fails once on a loaded machine passes on a later try.
fn wait_for(what: &str, log: &Path, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(
            start.elapsed() < PATIENCE,
            "timed out waiting for {what}:\n{}",
            std::fs::read_to_string(log).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn sigusr2_upgrade() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("upgrade-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let bin = dir.join("kerndns");
    std::fs::copy(env!("CARGO_BIN_EXE_kerndns"), &bin).unwrap();
    let tls = concat!(env!("CARGO_MANIFEST_DIR"), "/../../bench/shared/tls");
    let corefile = dir.join("Corefile");
    let log = dir.join("out.log");
    let pidfile = dir.join("pid");
    // on fresh ports while one was taken
    let ((mut old, mut cleanup), [dns, dot, health]) = kerndns_testutil::retry(|[dns, dot, health]| {
        std::fs::write(
            &corefile,
            format!(
                // a lameduck that the upgrade must not wait for: caddy runs no
                // shutdown callbacks then
                ".:{dns} {{\n bind 127.0.0.1\n health 127.0.0.1:{health} {{\n  lameduck 8s\n }}\n whoami\n}}\n\
                 slow.:{dns} {{\n bind 127.0.0.1\n erratic {{\n  delay 1 4500ms\n }}\n}}\n\
                 stuck.:{dns} {{\n bind 127.0.0.1\n erratic {{\n  delay 1 30s\n }}\n}}\n\
                 tls://.:{dot} {{\n bind 127.0.0.1\n tls {tls}/cert.pem {tls}/key.pem\n whoami\n}}\n"
            ),
        )
        .unwrap();
        let out = std::fs::File::create(&log).unwrap();
        let mut old = Command::new(&bin)
            .arg("-conf")
            .arg(&corefile)
            .arg("-pidfile")
            .arg(&pidfile)
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let cleanup = Cleanup(pidfile.clone(), vec![old.id()]);
        let mut exited = false;
        wait_for("startup", &log, || {
            exited = old.try_wait().unwrap().is_some();
            exited || (read_pid(&pidfile) == Some(old.id()) && udp_ok(dns, 1))
        });
        if exited {
            return Err(std::fs::read_to_string(&log).unwrap_or_default());
        }
        Ok((old, cleanup))
    });
    wait_for("TCP and health", &log, || tcp_ok(dns, 2) && health_ok(health));

    // queries all along, over UDP and TCP, each sent once: a query counts
    // as lost only if it is unanswered for far longer than a loaded
    // machine delays it
    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicUsize::new(0));
    let lost = Arc::new(Mutex::new(Vec::new()));
    let begin = Instant::now();
    let looper = {
        let (stop, sent, lost) = (stop.clone(), sent.clone(), lost.clone());
        std::thread::spawn(move || {
            let mut id = 100u16;
            while !stop.load(Ordering::SeqCst) {
                id = id.wrapping_add(1);
                let at = begin.elapsed();
                let (proto, r) = if id.is_multiple_of(4) {
                    ("TCP", tcp_query(dns, id, LOST_AFTER))
                } else {
                    ("UDP", udp_query(dns, id, LOST_AFTER))
                };
                sent.fetch_add(1, Ordering::SeqCst);
                if let Err(e) = r {
                    lost.lock()
                        .unwrap()
                        .push(format!("{proto} query {id} sent at {at:?}: {e}"));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        })
    };
    std::thread::sleep(Duration::from_millis(200));

    // queries the old process is still answering when the new one takes
    // over: over UDP, and over TCP on a connection that then reads no more;
    // an idle connection; and a query that takes longer than it waits
    let slow_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    slow_udp.send_to(&query_for(7, SLOW), ("127.0.0.1", dns)).unwrap();
    let stuck_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    stuck_udp.send_to(&query_for(8, STUCK), ("127.0.0.1", dns)).unwrap();
    // connections that the old process has answered on are its own
    let mut slow_tcp = tcp_send(dns, 11, EXAMPLE);
    let mut idle_tcp = tcp_send(dns, 12, EXAMPLE);
    for (s, id) in [(&mut slow_tcp, 11), (&mut idle_tcp, 12)] {
        let answer = tcp_recv(s, PATIENCE).expect("TCP query unanswered");
        assert!(answers(&answer, id));
    }
    let q = query_for(9, SLOW);
    let mut msg = (q.len() as u16).to_be_bytes().to_vec();
    msg.extend_from_slice(&q);
    slow_tcp.write_all(&msg).unwrap();
    // the old process has read them before the new one shares the sockets
    std::thread::sleep(Duration::from_millis(300));

    let old_sockets = sockets(old.id());
    // the new process runs the Corefile the old one serves, not this one
    std::fs::write(&corefile, "this is { not a Corefile\n").unwrap();
    // before the signal: the server may act on it before `kill` returns
    let start = Instant::now();
    signal(old.id(), "-USR2");
    let (stopped_tx, stopped_rx) = std::sync::mpsc::channel();
    let slow = {
        let log = log.clone();
        std::thread::spawn(move || {
            slow_udp.set_read_timeout(Some(PATIENCE)).unwrap();
            let mut buf = [0u8; 512];
            let n = slow_udp.recv(&mut buf).unwrap_or(0);
            assert!(answers(&buf[..n], 7), "slow UDP query unanswered");
            let tcp = tcp_recv(&mut slow_tcp, PATIENCE).expect("slow TCP query unanswered");
            assert!(answers(&tcp, 9));
            // answered by the old process after the new one took over
            let text = std::fs::read_to_string(&log).unwrap();
            assert!(
                text.contains("[INFO] Upgrade finished\n"),
                "slow query answered {:?} after SIGUSR2, before the upgrade finished:\n{text}",
                start.elapsed()
            );
            // the connection is closed after the query in flight, not read
            // further: a query written once the old process stopped reading
            // (it closed the idle connection) gets no answer
            stopped_rx.recv().unwrap();
            let q = query_for(10, EXAMPLE);
            let mut msg = (q.len() as u16).to_be_bytes().to_vec();
            msg.extend_from_slice(&q);
            let _ = slow_tcp.write_all(&msg);
            assert!(tcp_recv(&mut slow_tcp, PATIENCE).is_none());
        })
    };
    // the idle connection is closed once the new process serves
    let mut b = [0u8; 2];
    idle_tcp.set_read_timeout(Some(PATIENCE)).unwrap();
    assert!(matches!(idle_tcp.read(&mut b), Ok(0)), "idle TCP connection still open");
    let stopping = start.elapsed();
    let _ = stopped_tx.send(());
    let status = loop {
        if let Some(st) = old.try_wait().unwrap() {
            break st;
        }
        assert!(
            start.elapsed() < PATIENCE,
            "old process still running:\n{}",
            std::fs::read_to_string(&log).unwrap()
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let exited = start.elapsed();
    let text = std::fs::read_to_string(&log).unwrap();
    assert_eq!(status.code(), Some(0), "{text}");
    slow.join().unwrap();
    // the stuck query is given 5s, not more: logged as CoreDNS does, and
    // unanswered; the lameduck didn't run
    assert!(exited >= Duration::from_secs(5), "old process exited after {exited:?}");
    assert!(
        exited - stopping < Duration::from_secs(10),
        "old process exited {exited:?} after SIGUSR2, though it stopped reading after {stopping:?}"
    );
    assert!(
        text.contains(&format!(
            "[ERROR] Stopping dns://127.0.0.1:{dns}: context deadline exceeded\n"
        )),
        "{text}"
    );
    assert!(!text.contains("lameduck"), "{text}");
    stuck_udp.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    assert!(stuck_udp.recv(&mut [0u8; 512]).is_err(), "stuck query answered");
    let new = read_pid(&pidfile).expect("pidfile");
    assert_ne!(new, old.id(), "{text}");
    cleanup.1.push(new);
    assert!(alive(new), "{text}");
    assert!(text.contains("[INFO] SIGUSR2: Upgrading\n[INFO] Upgrading\n"), "{text}");
    assert!(text.contains("[INFO] Upgrade finished\n"), "{text}");
    // it listens on the old process's sockets: UDP, TCP and DoT at least
    let kept = sockets(new).intersection(&old_sockets).count();
    assert!(kept >= 3, "{kept} sockets inherited");

    // the new process alone, a while longer
    std::thread::sleep(Duration::from_millis(300));
    stop.store(true, Ordering::SeqCst);
    looper.join().unwrap();
    let sent = sent.load(Ordering::SeqCst);
    let lost = lost.lock().unwrap();
    assert!(sent > 20, "only {sent} queries");
    assert!(
        lost.is_empty(),
        "{} of {sent} queries unanswered (SIGUSR2 at {:?}):\n{}\n{text}",
        lost.len(),
        start - begin,
        lost.join("\n")
    );
    wait_for("queries to the new process", &log, || udp_ok(dns, 3) && tcp_ok(dns, 4));
    wait_for("health after the upgrade", &log, || health_ok(health));
    assert!(TcpStream::connect(("127.0.0.1", dot)).is_ok(), "DoT after the upgrade");

    // a binary that fails to start: the running process stays
    std::fs::remove_file(&bin).unwrap();
    std::fs::write(&bin, "#!/bin/sh\ncat >/dev/null\nexit 3\n").unwrap();
    let mut perm = std::fs::metadata(&bin).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perm, 0o755);
    std::fs::set_permissions(&bin, perm).unwrap();
    signal(new, "-USR2");
    let failed_line = "[ERROR] SIGUSR2: upgrading: child failed to initialize: exit status 3\n";
    wait_for("the failed upgrade", &log, || {
        std::fs::read_to_string(&log).unwrap_or_default().contains(failed_line)
    });
    assert!(alive(new));
    assert_eq!(read_pid(&pidfile), Some(new));
    wait_for("queries after the failed upgrade", &log, || {
        udp_ok(dns, 5) && tcp_ok(dns, 6)
    });

    // the new process shuts down as any other
    signal(new, "-TERM");
    wait_for("the new process to remove its pidfile", &log, || !pidfile.exists());
    drop(cleanup);
    let _ = std::fs::remove_dir_all(&dir);
}
