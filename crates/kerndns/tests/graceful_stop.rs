//! Graceful stops other than an upgrade (`upgrade.rs`), as caddy and
//! CoreDNS's `Server.Stop` do them: on SIGTERM the shutdown callbacks run
//! (`health` lameduck) while the servers serve, then the servers stop
//! taking queries and answer those in flight for up to 5s; on SIGINT
//! caddy exits after the callbacks without stopping them. A reload that
//! removes a listener stops it the same way before it completes. Runs the
//! binary, as that is what CoreDNS users see.

use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// The tests run one at a time: the client sockets of one would take
/// ports the other picked for its server.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// An A query for the wire name `name` with id `id`.
fn query_for(id: u16, name: &[u8]) -> Vec<u8> {
    let mut q = vec![(id >> 8) as u8, id as u8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(name);
    q.extend_from_slice(b"\x00\x01\x00\x01");
    q
}

const EXAMPLE: &[u8] = b"\x07example\x03org\x00";
/// A query for `slow.`, which `erratic` answers after 3s.
const SLOW: &[u8] = b"\x04slow\x00";
/// A query for `stuck.`, which `erratic` answers after 30s: longer than
/// a graceful stop waits.
const STUCK: &[u8] = b"\x05stuck\x00";

/// Whether `buf` is a NOERROR answer with id `id`.
fn answers(buf: &[u8], id: u16) -> bool {
    buf.len() > 4 && buf[..2] == id.to_be_bytes() && buf[3] & 0x0f == 0
}

/// A UDP socket with a query of `name` sent from it.
fn udp_send(port: u16, id: u16, name: &[u8]) -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.send_to(&query_for(id, name), ("127.0.0.1", port)).unwrap();
    s
}

/// Whether `s` gets an answer to query `id` within `timeout`.
fn udp_answered(s: &UdpSocket, id: u16, timeout: Duration) -> bool {
    s.set_read_timeout(Some(timeout)).unwrap();
    let mut buf = [0u8; 512];
    matches!(s.recv(&mut buf), Ok(n) if answers(&buf[..n], id))
}

/// Whether the server answers a UDP query for `example.org.`.
fn udp_ok(port: u16, id: u16) -> bool {
    udp_answered(&udp_send(port, id, EXAMPLE), id, Duration::from_secs(2))
}

/// A TCP connection with a query of `name` written to it.
fn tcp_send(port: u16, id: u16, name: &[u8]) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp_write(&mut s, id, name);
    s
}

/// Write a query of `name` to `s`.
fn tcp_write(s: &mut TcpStream, id: u16, name: &[u8]) {
    let q = query_for(id, name);
    let mut msg = (q.len() as u16).to_be_bytes().to_vec();
    msg.extend_from_slice(&q);
    s.write_all(&msg).unwrap();
}

/// A TCP connection that has had a query answered, and is now idle.
fn tcp_idle(port: u16, id: u16) -> TcpStream {
    let mut s = tcp_send(port, id, EXAMPLE);
    assert!(
        tcp_recv(&mut s, Duration::from_secs(10)).is_some(),
        "query {id} unanswered"
    );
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

/// Whether `s` is closed by the server within `timeout`.
fn closed(s: &mut TcpStream, timeout: Duration) -> bool {
    s.set_read_timeout(Some(timeout)).unwrap();
    matches!(s.read(&mut [0u8; 2]), Ok(0))
}

struct Server {
    child: Child,
    log: PathBuf,
    corefile: PathBuf,
}

impl Server {
    /// Start the binary on two fresh ports, again on new ones while one
    /// was taken: `corefile` makes the Corefile of them and names the
    /// port whose startup line to wait for.
    fn start(dir: &Path, corefile: impl Fn(u16, u16) -> (String, u16)) -> (Self, u16, u16) {
        let (s, [a, b]) = kerndns_testutil::retry(|[a, b]| {
            let (text, port) = corefile(a, b);
            Self::try_start(dir, &text, port)
        });
        (s, a, b)
    }

    /// Start the binary, `Err` with its log if it exits first.
    fn try_start(dir: &Path, corefile: &str, port: u16) -> Result<Self, String> {
        let path = dir.join("Corefile");
        std::fs::write(&path, corefile).unwrap();
        let log = dir.join("out.log");
        let out = std::fs::File::create(&log).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_kerndns"))
            .arg("-conf")
            .arg(&path)
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let mut s = Server {
            child,
            log,
            corefile: path,
        };
        let start = Instant::now();
        while !s.log().contains(&format!(":{port} on 127.0.0.1")) {
            if let Ok(Some(st)) = s.child.try_wait() {
                return Err(format!("exited ({st}) waiting for startup:\n{}", s.log()));
            }
            // generous for a loaded machine: success doesn't wait for it
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "timed out waiting for startup:\n{}",
                s.log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(s)
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn signal(&self, sig: &str) {
        let ok = Command::new("kill")
            .args([sig, &self.child.id().to_string()])
            .status()
            .unwrap()
            .success();
        assert!(ok);
    }

    fn wait_for(&mut self, what: &str, secs: u64, mut f: impl FnMut(&Self) -> bool) {
        let start = Instant::now();
        while !f(self) {
            if let Ok(Some(st)) = self.child.try_wait() {
                panic!("exited ({st}) waiting for {what}:\n{}", self.log());
            }
            assert!(
                start.elapsed() < Duration::from_secs(secs),
                "timed out waiting for {what}:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Wait up to `secs` for the process to exit.
    fn exit(&mut self, secs: u64) -> ExitStatus {
        let start = Instant::now();
        loop {
            if let Some(st) = self.child.try_wait().unwrap() {
                return st;
            }
            assert!(
                start.elapsed() < Duration::from_secs(secs),
                "still running after {secs}s:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn case_dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("graceful-stop-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Server blocks on `port` answering `example.org.` at once, `slow.` after
/// 3s and `stuck.` after 30s, with a `health` lameduck of 1s. TCP
/// connections wait 10s for their first query.
fn corefile(port: u16, health: u16) -> String {
    format!(
        ".:{port} {{\n bind 127.0.0.1\n timeouts {{\n  read 10s\n }}\n health 127.0.0.1:{health} {{\n  lameduck 1s\n }}\n whoami\n}}\n\
         slow.:{port} {{\n bind 127.0.0.1\n erratic {{\n  delay 1 3s\n }}\n}}\n\
         stuck.:{port} {{\n bind 127.0.0.1\n erratic {{\n  delay 1 30s\n }}\n}}\n"
    )
}

#[test]
fn sigterm_answers_queries_in_flight() {
    let _serial = serial();
    let dir = case_dir("term");
    let (mut s, dns, _) = Server::start(&dir, |dns, health| (corefile(dns, health), dns));
    assert!(udp_ok(dns, 1));

    let slow_udp = udp_send(dns, 7, SLOW);
    let stuck_udp = udp_send(dns, 8, STUCK);
    let mut slow_tcp = tcp_send(dns, 9, SLOW);
    let mut idle_tcp = tcp_idle(dns, 10);
    std::thread::sleep(Duration::from_millis(300));
    // before the signal: the server may act on it before `kill` returns
    let start = Instant::now();
    s.signal("-TERM");

    // the lameduck: the servers still answer, open connections stay open
    s.wait_for("lameduck", 5, |s| s.log().contains("Going into lameduck mode"));
    assert!(udp_ok(dns, 2), "not served during lameduck:\n{}", s.log());
    // accepted now, its first query sent once the servers stopped
    let mut fresh_tcp = TcpStream::connect(("127.0.0.1", dns)).unwrap();
    assert!(
        !closed(&mut idle_tcp, Duration::from_millis(300)),
        "closed during lameduck"
    );

    // then the servers stop: the idle connection closes, new ones are
    // refused, the queries in flight are answered
    assert!(closed(&mut idle_tcp, Duration::from_secs(5)), "idle connection open");
    // the accept loop closes the listener once it runs, which on a loaded
    // machine can be a moment after the connection tasks
    s.wait_for("the TCP listener to close", 5, |_| {
        TcpStream::connect(("127.0.0.1", dns)).is_err()
    });
    // a connection the server accepted gets its first query answered, then
    // closes
    tcp_write(&mut fresh_tcp, 11, EXAMPLE);
    let first = tcp_recv(&mut fresh_tcp, Duration::from_secs(5)).expect("first query unanswered");
    assert!(answers(&first, 11));
    assert!(
        closed(&mut fresh_tcp, Duration::from_secs(5)),
        "connection open after its first query"
    );
    assert!(
        udp_answered(&slow_udp, 7, Duration::from_secs(5)),
        "slow UDP query unanswered"
    );
    let tcp = tcp_recv(&mut slow_tcp, Duration::from_secs(5)).expect("slow TCP query unanswered");
    assert!(answers(&tcp, 9));
    // answered after the lameduck, when the servers were stopping
    assert!(start.elapsed() > Duration::from_secs(1));
    assert!(
        tcp_recv(&mut slow_tcp, Duration::from_secs(5)).is_none(),
        "connection open"
    );

    // the stuck query is given 5s after the lameduck, logged as CoreDNS does
    let st = s.exit(15);
    let took = start.elapsed();
    let log = s.log();
    assert_eq!(st.code(), Some(0), "{log}");
    assert!(took >= Duration::from_secs(6), "exited after {took:?}:\n{log}");
    assert!(took < Duration::from_secs(12), "exited after {took:?}:\n{log}");
    let term = log.find("[INFO] SIGTERM: Shutting down servers then terminating\n");
    let lameduck = log.find("[INFO] plugin/health: Going into lameduck mode for 1s\n");
    let stopping = log.find(&format!(
        "[ERROR] Stopping dns://127.0.0.1:{dns}: context deadline exceeded\n"
    ));
    assert!(term.is_some() && lameduck.is_some() && stopping.is_some(), "{log}");
    assert!(term < lameduck && lameduck < stopping, "{log}");
    assert!(
        !udp_answered(&stuck_udp, 8, Duration::from_millis(100)),
        "stuck query answered"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sigint_does_not_wait_for_queries_in_flight() {
    let _serial = serial();
    // caddy exits after the shutdown callbacks on SIGINT, without
    // stopping the servers
    let dir = case_dir("int");
    let (mut s, dns, _) = Server::start(&dir, |dns, health| (corefile(dns, health), dns));
    let stuck = udp_send(dns, 8, STUCK);
    std::thread::sleep(Duration::from_millis(300));
    s.signal("-INT");
    let start = Instant::now();
    let st = s.exit(10);
    let log = s.log();
    assert_eq!(st.code(), Some(0), "{log}");
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "{:?}:\n{log}",
        start.elapsed()
    );
    assert!(log.contains("[INFO] SIGINT: Shutting down\n"), "{log}");
    assert!(log.contains("lameduck"), "{log}");
    assert!(!log.contains("context deadline exceeded"), "{log}");
    assert!(!udp_answered(&stuck, 8, Duration::from_millis(100)));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sigint_during_sigterm_stop_exits() {
    let _serial = serial();
    // a SIGINT once the SIGTERM callbacks ran: caddy's SIGINT handler
    // finds them done and exits 0 at once, without the rest of the stop
    let dir = case_dir("term-int");
    let (mut s, dns, _) = Server::start(&dir, |dns, health| (corefile(dns, health), dns));
    let _stuck = udp_send(dns, 8, STUCK);
    std::thread::sleep(Duration::from_millis(300));
    s.signal("-TERM");
    let start = Instant::now();
    // the lameduck is over and the servers are stopping once an idle
    // connection (answered during the lameduck) closes
    let mut idle = tcp_idle(dns, 10);
    assert!(closed(&mut idle, Duration::from_secs(5)), "{}", s.log());
    s.signal("-INT");
    let st = s.exit(10);
    let log = s.log();
    assert_eq!(st.code(), Some(0), "{log}");
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "{:?}:\n{log}",
        start.elapsed()
    );
    assert!(log.contains("[INFO] SIGINT: Shutting down\n"), "{log}");
    assert!(!log.contains("Force quit"), "{log}");
    assert!(!log.contains("context deadline exceeded"), "{log}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reload_stops_removed_listener_gracefully() {
    let _serial = serial();
    let dir = case_dir("reload");
    let kept = |dns: u16| format!(".:{dns} {{\n bind 127.0.0.1\n whoami\n}}\n");
    let (mut s, dns, gone) = Server::start(&dir, |dns, gone| {
        let removed = format!(
            "slow.:{gone} {{\n bind 127.0.0.1\n erratic {{\n  delay 1 3s\n }}\n}}\n\
             stuck.:{gone} {{\n bind 127.0.0.1\n erratic {{\n  delay 1 30s\n }}\n}}\n"
        );
        (format!("{}{removed}", kept(dns)), gone)
    });
    let kept = kept(dns);
    assert!(udp_ok(dns, 1));

    let slow_udp = udp_send(gone, 7, SLOW);
    let stuck_udp = udp_send(gone, 8, STUCK);
    let mut slow_tcp = tcp_send(gone, 9, SLOW);
    // answered (REFUSED: no zone for it there), then idle
    let mut idle_tcp = tcp_idle(gone, 10);
    std::thread::sleep(Duration::from_millis(300));
    std::fs::write(&s.corefile, &kept).unwrap();
    // before the signal: the server may act on it before `kill` returns
    let start = Instant::now();
    s.signal("-USR1");

    // the removed listener stops taking connections and queries at once
    assert!(closed(&mut idle_tcp, Duration::from_secs(5)), "idle connection open");
    s.wait_for("the TCP listener to close", 5, |_| {
        TcpStream::connect(("127.0.0.1", gone)).is_err()
    });
    assert!(!s.log().contains("Reloading complete"), "{}", s.log());
    // the kept one serves the new configuration throughout
    assert!(udp_ok(dns, 2));
    // the queries in flight are answered
    assert!(
        udp_answered(&slow_udp, 7, Duration::from_secs(5)),
        "slow UDP query unanswered"
    );
    let tcp = tcp_recv(&mut slow_tcp, Duration::from_secs(5)).expect("slow TCP query unanswered");
    assert!(answers(&tcp, 9));
    assert!(
        tcp_recv(&mut slow_tcp, Duration::from_secs(5)).is_none(),
        "connection open"
    );

    // the stuck one is given 5s, then the reload completes
    s.wait_for("the reload", 10, |s| s.log().contains("[INFO] Reloading complete\n"));
    let took = start.elapsed();
    assert!(took >= Duration::from_secs(5), "reloaded after {took:?}");
    let log = s.log();
    let stopping = log.find(&format!(
        "[ERROR] Stopping dns://127.0.0.1:{gone}: context deadline exceeded\n"
    ));
    let complete = log.find("[INFO] Reloading complete\n");
    assert!(stopping.is_some() && stopping < complete, "{log}");
    assert!(!log.contains(&format!("Stopping dns://127.0.0.1:{dns}")), "{log}");
    assert!(
        !udp_answered(&stuck_udp, 8, Duration::from_millis(100)),
        "stuck query answered"
    );
    assert!(!udp_ok(gone, 3), "removed listener still answers");
    assert!(udp_ok(dns, 4));
    let _ = std::fs::remove_dir_all(&dir);
}
