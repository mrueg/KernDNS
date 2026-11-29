//! Signals, as caddy traps them for CoreDNS (`sigtrap.go`,
//! `sigtrap_posix.go`): SIGHUP is ignored, SIGQUIT quits at once with
//! status 0, SIGTERM and SIGINT shut down (lameduck included) with status
//! 0, a second SIGINT force quits with status 2; the pidfile is removed.
//! SIGUSR2 upgrades the binary: a new process takes over and writes the
//! pidfile, the old one exits with status 0 (`upgrade.rs` has more). Runs
//! the binary, as that is what CoreDNS users see.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// How long to wait for a process to start or exit: generous for a
/// loaded machine, as success doesn't wait for it.
const PATIENCE: u64 = 30;

struct Server {
    child: Child,
    log: PathBuf,
    pidfile: PathBuf,
}

impl Server {
    /// Start `bin` on fresh ports, again while one was taken.
    fn start(bin: &str, dir: &Path) -> Self {
        kerndns_testutil::retry(|[dns, health]| Self::try_start(bin, dir, dns, health)).0
    }

    /// Start `bin`, `Err` with its log if it exits first.
    fn try_start(bin: &str, dir: &Path, dns: u16, health: u16) -> Result<Self, String> {
        let corefile = dir.join("Corefile");
        std::fs::write(
            &corefile,
            format!(".:{dns} {{\n bind 127.0.0.1\n health 127.0.0.1:{health} {{\n  lameduck 2s\n }}\n whoami\n}}\n"),
        )
        .unwrap();
        let log = dir.join("out.log");
        let pidfile = dir.join("pid");
        let out = std::fs::File::create(&log).unwrap();
        let child = Command::new(bin)
            .arg("-conf")
            .arg(&corefile)
            .arg("-pidfile")
            .arg(&pidfile)
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let mut s = Server { child, log, pidfile };
        let start = Instant::now();
        while !s.pidfile.exists() || !s.log().contains(&format!(":{dns} on 127.0.0.1")) {
            if let Ok(Some(st)) = s.child.try_wait() {
                return Err(format!("exited ({st}):\n{}", s.log()));
            }
            assert!(
                start.elapsed() < Duration::from_secs(PATIENCE),
                "not started:\n{}",
                s.log()
            );
            std::thread::sleep(Duration::from_millis(50));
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

    /// The exit status within `secs`, `None` if still running.
    fn exit(&mut self, secs: u64) -> Option<ExitStatus> {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(secs) {
            if let Some(st) = self.child.try_wait().unwrap() {
                return Some(st);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }
}

/// Kills a process that isn't our child.
struct KillOnDrop(Option<u32>);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            let _ = Command::new("kill").args(["-KILL", &pid.to_string()]).status();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn signals() {
    run(env!("CARGO_BIN_EXE_kerndns"), false);
}

/// The same against CoreDNS (`target/coredns-ref`, from
/// `cargo xtask difftest`, or `$COREDNS_REF`).
#[test]
#[ignore = "needs a CoreDNS binary"]
fn against_coredns() {
    let bin = std::env::var("COREDNS_REF")
        .unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/coredns-ref").to_string());
    run(&bin, true);
}

fn run(bin: &str, coredns: bool) {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("signals-{}-{coredns}", std::process::id()));
    let case = |name: &str| {
        let d = root.join(name);
        std::fs::create_dir_all(&d).unwrap();
        d
    };

    // SIGHUP: ignored
    let mut s = Server::start(bin, &case("hup"));
    s.signal("-HUP");
    assert_eq!(s.exit(1), None, "SIGHUP killed it:\n{}", s.log());
    drop(s);

    // SIGQUIT: right away, without lameduck
    let mut s = Server::start(bin, &case("quit"));
    s.signal("-QUIT");
    assert_eq!(s.exit(PATIENCE).and_then(|st| st.code()), Some(0), "{}", s.log());
    let log = s.log();
    assert!(log.contains("[INFO] SIGQUIT: Quitting process immediately\n"), "{log}");
    assert!(!log.contains("lameduck"), "{log}");
    assert!(!s.pidfile.exists());

    // SIGTERM: shut down, lameduck included
    let mut s = Server::start(bin, &case("term"));
    s.signal("-TERM");
    assert_eq!(s.exit(PATIENCE).and_then(|st| st.code()), Some(0), "{}", s.log());
    let log = s.log();
    assert!(
        log.contains("[INFO] SIGTERM: Shutting down servers then terminating\n"),
        "{log}"
    );
    assert!(
        log.contains("[INFO] plugin/health: Going into lameduck mode for 2s\n"),
        "{log}"
    );
    assert!(!s.pidfile.exists());

    // SIGINT: the same, with caddy's message
    let mut s = Server::start(bin, &case("int"));
    s.signal("-INT");
    assert_eq!(s.exit(PATIENCE).and_then(|st| st.code()), Some(0), "{}", s.log());
    let log = s.log();
    assert!(log.contains("[INFO] SIGINT: Shutting down\n"), "{log}");
    assert!(
        log.contains("[INFO] plugin/health: Going into lameduck mode for 2s\n"),
        "{log}"
    );
    assert!(!s.pidfile.exists());

    // a second SIGINT during lameduck force quits
    let mut s = Server::start(bin, &case("int-int"));
    s.signal("-INT");
    let start = Instant::now();
    while !s.log().contains("lameduck") {
        assert!(start.elapsed() < Duration::from_secs(PATIENCE), "{}", s.log());
        std::thread::sleep(Duration::from_millis(20));
    }
    s.signal("-INT");
    assert_eq!(s.exit(PATIENCE).and_then(|st| st.code()), Some(2), "{}", s.log());
    let log = s.log();
    assert!(log.contains("[INFO] SIGINT: Force quit\n"), "{log}");
    assert!(!s.pidfile.exists());

    // SIGUSR2: a new process takes over, without lameduck in the old one
    let mut s = Server::start(bin, &case("usr2"));
    let old = s.child.id();
    s.signal("-USR2");
    let st = s.exit(PATIENCE);
    let pid = std::fs::read_to_string(&s.pidfile).unwrap_or_default();
    let new: Option<u32> = pid.trim().parse().ok();
    // the new process isn't our child: stop it whatever happens next
    let _kill = KillOnDrop(new);
    assert_eq!(st.and_then(|st| st.code()), Some(0), "{}", s.log());
    assert!(new.is_some_and(|p| p != old), "pidfile {pid:?}:\n{}", s.log());
    let log = s.log();
    assert!(log.contains("[INFO] SIGUSR2: Upgrading\n"), "{log}");
    assert!(log.contains("[INFO] Upgrade finished\n"), "{log}");
    assert!(!log.contains("lameduck"), "{log}");
    let _ = std::fs::remove_dir_all(&root);
}
