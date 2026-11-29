//! The `kerndns` binary. Flags follow CoreDNS (`-conf`, `-dns.port`, ...);
//! both `-flag` and `--flag`, and `-flag value` and `-flag=value`, work.

use std::io::{BufRead, Read};
use std::process::ExitCode;

use kerndns_plugins::pluginmetrics as pm;
use kerndns_server::{Instance, Options};

mod upgrade;

const USAGE: &str = "Usage of kerndns:
  -bridge string
        Go bridge library with CoreDNS plugins (default $KERNDNS_BRIDGE)
  -bridge.prefer string
        Comma-separated plugins to run in Go even if a Rust port exists
        (default $KERNDNS_BRIDGE_PREFER)
  -bridge.sync string
        Comma-separated Go plugins to run on the calling thread (faster; for
        plugins that don't wait on the network)
  -conf string
        Corefile to load (default \"Corefile\"), \"stdin\" reads it from standard input
  -dns.port string
        Default port (default \"53\")
  -log-format string
        Log format (text or json) (default \"text\")
  -pidfile string
        Path to write pid file
  -plugins
        List installed plugins
  -quiet
        Quiet mode (no initialization output)
  -version
        Show version
  -report-listeners
        Print one 'KERNDNS_LISTENER <label> udp=<addr> tcp=<addr>' line per server (an
        address is empty if the listener has no such socket) and
        'KERNDNS_READY' on stdout once serving, plus 'KERNDNS_METRICS <addr>' per metrics
        endpoint (used by the CoreDNS compatibility tests)
  -control
        Read Corefiles from standard input, each one preceded by a line
        'KERNDNS_COREFILE <bytes>': the first is the configuration to start
        with, every later one is loaded in place like a reload. With
        -report-listeners, a reload reports the listener lines and
        'KERNDNS_READY' again, or 'KERNDNS_RELOAD_FAILED <error>' (used by the
        CoreDNS compatibility tests for caddy's Instance.Restart)";

#[derive(Debug, Default)]
struct Flags {
    bridge: Option<String>,
    bridge_prefer: Vec<String>,
    bridge_sync: Vec<String>,
    conf: Option<String>,
    dns_port: Option<String>,
    log_format: Option<String>,
    pidfile: Option<String>,
    plugins: bool,
    quiet: bool,
    version: bool,
    report_listeners: bool,
    control: bool,
    /// Arguments after the flags, which CoreDNS refuses after setting up
    /// logging.
    extra: Vec<String>,
}

fn parse_flags(args: impl IntoIterator<Item = String>) -> Result<Flags, String> {
    let mut f = Flags::default();
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        // like Go's flag package: flags end at the first non-flag or `--`
        if arg == "--" {
            f.extra.extend(it);
            break;
        }
        let Some(stripped) = arg
            .strip_prefix("--")
            .or_else(|| arg.strip_prefix('-'))
            .filter(|s| !s.is_empty())
        else {
            f.extra.push(arg);
            f.extra.extend(it);
            break;
        };
        let (name, inline) = match stripped.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (stripped, None),
        };
        let mut value = |name: &str| -> Result<String, String> {
            match inline.clone() {
                Some(v) => Ok(v),
                None => it.next().ok_or_else(|| format!("flag needs an argument: -{name}")),
            }
        };
        let boolean = |v: &Option<String>| v.as_deref().map(|s| s == "true" || s == "1").unwrap_or(true);
        match name {
            "conf" => f.conf = Some(value(name)?),
            "bridge" => f.bridge = Some(value(name)?),
            "bridge.sync" => {
                f.bridge_sync = value(name)?
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            }
            "bridge.prefer" => {
                f.bridge_prefer = value(name)?
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            }
            "dns.port" => f.dns_port = Some(value(name)?),
            "log-format" => f.log_format = Some(value(name)?),
            "pidfile" => f.pidfile = Some(value(name)?),
            "plugins" => f.plugins = boolean(&inline),
            "quiet" => f.quiet = boolean(&inline),
            "version" => f.version = boolean(&inline),
            "report-listeners" => f.report_listeners = boolean(&inline),
            "control" => f.control = boolean(&inline),
            "h" | "help" => return Err(String::new()),
            other => return Err(format!("flag provided but not defined: -{other}")),
        }
    }
    Ok(f)
}

fn version_string() -> String {
    format!(
        "KernDNS-{}\n{}/{}, hickory-dns 0.26",
        kerndns_core::VERSION,
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

/// Header of a Corefile frame on standard input with `-control`.
pub(crate) const FRAME_HEADER: &str = "KERNDNS_COREFILE ";

/// The next `-control` Corefile from `r`, or `None` at end of input.
fn read_frame(r: &mut impl BufRead) -> Result<Option<String>, String> {
    let mut header = String::new();
    if r.read_line(&mut header)
        .map_err(|e| format!("reading Corefile from stdin: {e}"))?
        == 0
    {
        return Ok(None);
    }
    read_frame_body(header.trim_end(), r).map(Some)
}

/// The Corefile after the frame header `header`.
pub(crate) fn read_frame_body(header: &str, r: &mut impl Read) -> Result<String, String> {
    let len: usize = header
        .strip_prefix(FRAME_HEADER)
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| format!("bad Corefile header on stdin: {header:?}"))?;
    let mut buf = vec![0; len];
    r.read_exact(&mut buf)
        .map_err(|e| format!("reading Corefile from stdin: {e}"))?;
    String::from_utf8(buf).map_err(|_| "Corefile on stdin is not UTF-8".to_string())
}

fn read_corefile(flags: &Flags, port: &str) -> Result<(String, String), String> {
    if flags.control {
        return match read_frame(&mut std::io::stdin().lock())? {
            Some(s) => Ok((s, "stdin".into())),
            None => Err("no Corefile on stdin".into()),
        };
    }
    match flags.conf.as_deref() {
        Some("stdin") => {
            let mut s = String::new();
            std::io::stdin()
                .read_to_string(&mut s)
                .map_err(|e| format!("reading Corefile from stdin: {e}"))?;
            Ok((s, "stdin".into()))
        }
        Some(path) => std::fs::read_to_string(path)
            .map(|s| (s, path.to_string()))
            .map_err(|e| format!("unable to read Corefile {path}: {e}")),
        None => match std::fs::read_to_string("Corefile") {
            Ok(s) => Ok((s, "Corefile".into())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok((kerndns_server::config::default_corefile(port), "Corefile".into()))
            }
            Err(e) => Err(format!("unable to read Corefile: {e}")),
        },
    }
}

fn main() -> ExitCode {
    let flags = match parse_flags(std::env::args().skip(1)) {
        Ok(f) => f,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("{e}");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    // like coremain.Run: logging is set up first, so later startup errors
    // are JSON records too
    if let Some(format) = &flags.log_format
        && let Err(e) = kerndns_core::log::set_format(format)
    {
        eprintln!("{e}");
        return ExitCode::FAILURE;
    }
    if !flags.extra.is_empty() {
        kerndns_core::log::fatal(&format!("extra command line arguments: [{}]", flags.extra.join(" ")));
        return ExitCode::FAILURE;
    }

    if flags.version {
        println!("{}", version_string());
        return ExitCode::SUCCESS;
    }
    let mut registry = kerndns_plugins::registry();
    registry.register(kerndns_kubernetes::Setup);
    registry.register(kerndns_kubernetes::external::Setup);
    if let Some(path) = flags
        .bridge
        .clone()
        .or_else(|| std::env::var("KERNDNS_BRIDGE").ok().filter(|s| !s.is_empty()))
    {
        match kerndns_go_bridge::Bridge::load(std::path::Path::new(&path)) {
            Ok(b) => {
                kerndns_go_bridge::set_sync(flags.bridge_sync.clone());
                let prefer = if flags.bridge_prefer.is_empty() {
                    std::env::var("KERNDNS_BRIDGE_PREFER")
                        .unwrap_or_default()
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                } else {
                    flags.bridge_prefer.clone()
                };
                b.register(&mut registry, &prefer);
            }
            Err(e) => {
                kerndns_core::log::fatal(&e);
                return ExitCode::FAILURE;
            }
        }
    }
    if flags.plugins {
        println!("Server types:\n  dns\n\nCaddyfile loaders:\n  flag\n  default\n\nOther plugins:");
        let mut names = registry.names();
        names.sort();
        for n in names {
            println!("  dns.{n}");
        }
        return ExitCode::SUCCESS;
    }

    let port = flags.dns_port.clone().unwrap_or_else(|| "53".into());
    // an upgrade gets the running Corefile and the listening sockets from
    // the process it replaces (caddy's `LoadCaddyfile` with `IsUpgrade()`)
    let mut parent = None;
    let read = if upgrade::is_upgrade() {
        // the user who started the old process may be gone: fatal errors
        // go to the process log, like `mustLogFatal`
        kerndns_core::log::set_fatal_stdout(true);
        upgrade::receive().map(|t| {
            kerndns_server::inherit(t.sockets);
            parent = Some(t.success);
            (t.corefile, t.path)
        })
    } else {
        read_corefile(&flags, &port)
    };
    let (corefile, path) = match read {
        Ok(c) => c,
        Err(e) => {
            kerndns_core::log::fatal(&e);
            return ExitCode::FAILURE;
        }
    };

    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            kerndns_core::log::fatal(&format!("failed to start runtime: {e}"));
            return ExitCode::FAILURE;
        }
    };
    rt.block_on(run(flags, corefile, path, port, registry, parent))
}

async fn run(
    flags: Flags,
    corefile: String,
    path: String,
    port: String,
    registry: kerndns_core::Registry,
    parent: Option<std::os::fd::OwnedFd>,
) -> ExitCode {
    // like caddy.TrapSignals, before anything starts
    let mut sig = Signals::new(flags.pidfile.clone());
    let opts = Options { dns_port: port };
    let plan = match kerndns_server::load(&corefile, &path, &registry, &opts) {
        Ok(p) => p,
        Err(e) => {
            kerndns_core::log::fatal(&e.to_string());
            return ExitCode::FAILURE;
        }
    };
    // the hash of what this instance parsed, not of a second read of its
    // imports (CoreDNS #8642, after v1.15.0)
    let hash = blocks_hash(&plan.blocks, &path);
    // a signal to stop while starting (e.g. kubernetes waiting for its
    // API) exits right away: there is no instance to shut down yet
    let started = tokio::select! {
        r = Instance::start_plan(plan) => r,
        stop = sig.stop() => sig.exit_while_starting(stop),
    };
    let mut inst = match started {
        Ok(i) => i,
        Err(e) => {
            kerndns_core::log::fatal(&e.to_string());
            return ExitCode::FAILURE;
        }
    };
    kerndns_server::drop_inherited();
    if let Some(fd) = parent {
        upgrade::signal_parent(fd);
    }

    if let Some(pidfile) = &flags.pidfile
        && let Err(e) = std::fs::write(pidfile, format!("{}\n", std::process::id()))
    {
        let msg = format!("failed to write pidfile {pidfile}: {e}");
        if kerndns_core::log::is_json() {
            kerndns_core::log::print(format_args!("[ERROR] {msg}"));
        } else {
            eprintln!("{msg}");
        }
    }

    if !flags.quiet {
        print_startup(&inst);
    }
    if flags.report_listeners {
        report_listeners(&inst);
    }

    // -control: every later Corefile on stdin is a reload
    let control = flags.control.then(|| {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        std::thread::spawn(move || {
            let mut stdin = std::io::stdin().lock();
            loop {
                let frame = read_frame(&mut stdin);
                let last = !matches!(frame, Ok(Some(_)));
                if tx.send(frame).is_err() || last {
                    return;
                }
            }
        });
        rx
    });

    let report = flags.report_listeners;
    let stop = serve_until_shutdown(
        &mut inst, &mut sig, hash, &path, corefile, &opts, &registry, control, report,
    )
    .await;
    if stop == Stop::Upgraded {
        // caddy's `Stop`: the servers only, gracefully (the queries in
        // flight are answered, for up to 5s), no shutdown callbacks (no
        // `health` lameduck) and no OnProcessExit; the pidfile is the new
        // process's now
        inst.stop_servers_gracefully(kerndns_server::GRACE_TIMEOUT).await;
        return ExitCode::SUCCESS;
    }
    if stop == Stop::Quit {
        // only caddy's OnProcessExit, no shutdown callbacks
        sig.process_exit();
        std::process::exit(0);
    }
    // signals while the servers shut down: a second SIGINT force quits
    let (callbacks_done, done) = tokio::sync::watch::channel(false);
    tokio::spawn(sig.while_stopping(stop, done));
    // caddy's ShutdownEvent comes before the shutdown callbacks
    inst.emit(kerndns_core::Event::Shutdown).await;
    // the shutdown callbacks (the `health` lameduck), while the servers
    // still serve
    inst.shutdown_callbacks().await;
    let _ = callbacks_done.send(true);
    // OnProcessExit (on SIGINT also before the callbacks)
    if let Some(pidfile) = &flags.pidfile {
        let _ = std::fs::remove_file(pidfile);
    }
    if stop == Stop::Term {
        // caddy's `Stop`: the servers stop gracefully, answering the
        // queries in flight for up to 5s. On SIGINT caddy exits without
        // stopping them: the queries in flight are dropped.
        inst.stop_servers_gracefully(kerndns_server::GRACE_TIMEOUT).await;
    }
    ExitCode::SUCCESS
}

/// The startup output: the zones each listener serves, like
/// `startUpZones`, then the version. In JSON mode each listener's lines
/// are one INFO record and the version another, like CoreDNS's
/// `printStartup` and `coremain.Run`.
fn print_startup(inst: &Instance) {
    let json = kerndns_core::log::is_json();
    for l in inst.listeners() {
        let (scheme, addr) = l.label.split_once("://").unwrap_or(("dns", &l.label));
        // a listener on a specific address (`bind`) says so, like `startUpZones`
        let host = addr.rsplit_once(':').map_or("", |(h, _)| h);
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let on = if host.is_empty() {
            String::new()
        } else {
            format!(" on {host}")
        };
        let prefix = if scheme == "dns" {
            String::new()
        } else {
            format!("{scheme}://")
        };
        let zones: Vec<String> = l
            .zones
            .iter()
            .map(|z| format!("{prefix}{z}:{}{on}", l.port()))
            .collect();
        if json {
            if !zones.is_empty() {
                kerndns_core::info!("{}", zones.join("\n"));
            }
        } else {
            for z in zones {
                println!("{z}");
            }
        }
    }
    if json {
        kerndns_core::info!("{}", version_string());
    } else {
        println!("{}", version_string());
    }
}

/// The `-report-listeners` lines for the running configuration.
fn report_listeners(inst: &Instance) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    for l in inst.listeners() {
        // one line per server, like CoreDNS's i.Servers() with multisocket
        let addr = |a: Option<std::net::SocketAddr>| a.map(|a| a.to_string()).unwrap_or_default();
        for _ in 0..l.servers {
            let _ = writeln!(
                out,
                "KERNDNS_LISTENER {} udp={} tcp={}",
                l.label,
                addr(l.udp),
                addr(l.tcp)
            );
        }
    }
    for addr in kerndns_core::metrics::listen_addrs() {
        let _ = writeln!(out, "KERNDNS_METRICS {addr}");
    }
    let _ = writeln!(out, "KERNDNS_READY");
    let _ = out.flush();
}

/// Why a reload failed, as caddy's `Instance.Restart` reports it.
struct ReloadError {
    /// The error as `Restart` logs it (`Restart failed: ...`): its
    /// deferred log sees the error before it is wrapped.
    bare: String,
    /// The error `Restart` returns: starting the new configuration fails
    /// with `starting with listener file descriptors: ...`, a restart hook
    /// of the running one with its error.
    returned: String,
}

/// Load `text` and switch `inst` to it; on failure the running
/// configuration stays. Also returns the hash of the server blocks it
/// loaded, if it could parse them.
async fn reload(
    inst: &mut Instance,
    text: &str,
    path: &str,
    opts: &Options,
    registry: &kerndns_core::Registry,
) -> (Option<String>, Result<(), ReloadError>) {
    let starting = |e: String| ReloadError {
        returned: format!("starting with listener file descriptors: {e}"),
        bare: e,
    };
    match kerndns_server::load(text, path, registry, opts) {
        Ok(plan) => {
            let hash = blocks_hash(&plan.blocks, path);
            let res = inst.reload(plan).await.map_err(|e| match e {
                kerndns_server::StartError::Restart(e) => ReloadError {
                    bare: e.clone(),
                    returned: e,
                },
                e => starting(e.to_string()),
            });
            (hash, res)
        }
        Err(e) => (None, Err(starting(e.to_string()))),
    }
}

/// SHA-512 of the parsed Corefile, so comment and whitespace changes don't
/// trigger a reload. Like the `reload` plugin it hashes Go's
/// `json.Marshal` of caddy's server blocks (`[{"Keys":[...],"Tokens":
/// {"directive":[{"File":...,"Line":...,"Text":...}]}}]`), so the logged
/// hash and `coredns_reload_version_info` match CoreDNS's for the same
/// Corefile.
fn config_hash(corefile: &str, path: &str) -> Option<String> {
    blocks_hash(&kerndns_core::corefile::parse(corefile, path).ok()?, path)
}

/// [`config_hash`] of server blocks already parsed.
fn blocks_hash(blocks: &[kerndns_core::corefile::ServerBlock], path: &str) -> Option<String> {
    use sha2::{Digest, Sha512};
    let json = caddy_json(blocks, path);
    Some(
        Sha512::digest(json.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// `json.Marshal([]caddyfile.ServerBlock)` of the parsed Corefile `path`.
fn caddy_json(blocks: &[kerndns_core::corefile::ServerBlock], path: &str) -> String {
    use std::collections::BTreeMap;
    // the file caddy records for a token: none for the Corefile itself
    // (its lexer doesn't set one), the absolute path for imported files,
    // and for snippet tokens that of the file the snippet is in
    let file_of = |label: &str| -> String {
        let f = label.split(" (snippet ").next().unwrap_or(label);
        if f == path {
            String::new()
        } else {
            std::path::absolute(f).map_or_else(|_| f.to_string(), |p| p.display().to_string())
        }
    };
    let mut out = String::from("[");
    for (i, b) in blocks.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"Keys\":[");
        for (j, k) in b.keys.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            go_json_string(&mut out, k);
        }
        out.push_str("],\"Tokens\":{");
        let mut by_dir: BTreeMap<&str, Vec<&kerndns_core::corefile::Token>> = BTreeMap::new();
        for d in &b.directives {
            by_dir.entry(d.name.as_str()).or_default().extend(d.tokens.iter());
        }
        for (j, (name, toks)) in by_dir.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            go_json_string(&mut out, name);
            out.push_str(":[");
            for (n, t) in toks.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                out.push_str("{\"File\":");
                go_json_string(&mut out, &file_of(&t.file));
                out.push_str(&format!(",\"Line\":{},\"Text\":", t.line));
                go_json_string(&mut out, &t.text);
                out.push('}');
            }
            out.push(']');
        }
        out.push_str("}}");
    }
    out.push(']');
    out
}

/// A JSON string the way Go's `encoding/json` writes it (HTML characters
/// and U+2028/U+2029 escaped).
fn go_json_string(out: &mut String, s: &str) {
    use std::fmt::Write as _;
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// The signals caddy traps (`TrapSignals`, `sigtrap.go` and
/// `sigtrap_posix.go`): SIGTERM and SIGINT shut down, SIGQUIT quits at
/// once, SIGUSR1 reloads, SIGHUP is ignored, SIGUSR2 upgrades the binary
/// (see [`upgrade`]).
struct Signals {
    term: tokio::signal::unix::Signal,
    int: tokio::signal::unix::Signal,
    quit: tokio::signal::unix::Signal,
    hup: tokio::signal::unix::Signal,
    usr1: tokio::signal::unix::Signal,
    usr2: tokio::signal::unix::Signal,
    pidfile: Option<String>,
}

/// What stopped the server.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stop {
    Term,
    Int,
    Quit,
    /// A new process took over (SIGUSR2).
    Upgraded,
}

/// A signal for the running server.
enum Sig {
    Stop(Stop),
    /// SIGUSR1
    Reload,
    /// SIGUSR2
    Upgrade,
}

impl Signals {
    fn new(pidfile: Option<String>) -> Self {
        use tokio::signal::unix::{SignalKind, signal};
        let on = |k: SignalKind| signal(k).expect("signal handler");
        Self {
            term: on(SignalKind::terminate()),
            int: on(SignalKind::interrupt()),
            quit: on(SignalKind::quit()),
            hup: on(SignalKind::hangup()),
            usr1: on(SignalKind::user_defined1()),
            usr2: on(SignalKind::user_defined2()),
            pidfile,
        }
    }

    /// caddy's `OnProcessExit`: remove the pidfile.
    fn process_exit(&self) {
        if let Some(p) = &self.pidfile {
            let _ = std::fs::remove_file(p);
        }
    }

    /// The next signal for the running server, logged as caddy does if it
    /// stops the process; SIGUSR1 and SIGUSR2 only if `running`, SIGHUP is
    /// dealt with on the way.
    async fn next(&mut self, running: bool) -> Sig {
        loop {
            tokio::select! {
                _ = self.term.recv() => {
                    kerndns_core::info!("SIGTERM: Shutting down servers then terminating");
                    return Sig::Stop(Stop::Term);
                }
                _ = self.int.recv() => {
                    kerndns_core::info!("SIGINT: Shutting down");
                    // caddy runs OnProcessExit before the shutdown callbacks on SIGINT
                    self.process_exit();
                    return Sig::Stop(Stop::Int);
                }
                _ = self.quit.recv() => {
                    kerndns_core::info!("SIGQUIT: Quitting process immediately");
                    return Sig::Stop(Stop::Quit);
                }
                _ = self.usr1.recv(), if running => return Sig::Reload,
                _ = self.usr2.recv() => {
                    if running {
                        return Sig::Upgrade;
                    }
                    // caddy's getCurrentCaddyfile before the first instance runs
                    kerndns_core::info!("SIGUSR2: Upgrading");
                    kerndns_core::error!("SIGUSR2: upgrading: no server instances are fully running");
                }
                _ = self.hup.recv() => {}
            }
        }
    }

    /// The next signal that stops the process, while it starts.
    async fn stop(&mut self) -> Stop {
        loop {
            if let Sig::Stop(stop) = self.next(false).await {
                return stop;
            }
        }
    }

    /// A stop signal arrived before the servers started: no shutdown
    /// callbacks to run, so caddy exits with status 0.
    fn exit_while_starting(&self, _: Stop) -> ! {
        self.process_exit();
        std::process::exit(0)
    }

    /// Handle signals while the servers shut down after SIGTERM or
    /// SIGINT: SIGQUIT exits at once, a second SIGINT force quits (status
    /// 2). A first SIGINT after SIGTERM exits with status 0 once the
    /// shutdown callbacks are done (`callbacks_done`), cutting the
    /// graceful stop short, as caddy's SIGINT handler does when it finds
    /// the callbacks already run. Others are logged as caddy does but
    /// don't hurry the shutdown.
    async fn while_stopping(mut self, stop: Stop, callbacks_done: tokio::sync::watch::Receiver<bool>) {
        let mut ints = u32::from(stop == Stop::Int);
        loop {
            tokio::select! {
                _ = self.int.recv() => {
                    if ints > 0 {
                        kerndns_core::info!("SIGINT: Force quit");
                        self.process_exit();
                        std::process::exit(2);
                    }
                    ints += 1;
                    kerndns_core::info!("SIGINT: Shutting down");
                    self.process_exit();
                    let mut done = callbacks_done.clone();
                    tokio::spawn(async move {
                        let _ = done.wait_for(|d| *d).await;
                        std::process::exit(0);
                    });
                }
                _ = self.term.recv() => {
                    kerndns_core::info!("SIGTERM: Shutting down servers then terminating");
                }
                _ = self.quit.recv() => {
                    kerndns_core::info!("SIGQUIT: Quitting process immediately");
                    self.process_exit();
                    std::process::exit(0);
                }
                // registered, so ignored rather than fatal
                _ = self.hup.recv() => {}
                _ = self.usr1.recv() => {}
                _ = self.usr2.recv() => {}
            }
        }
    }
}

/// Serve until a signal stops the process, reloading on SIGUSR1 and, with
/// the `reload` plugin, when the Corefile's content changes.
#[allow(clippy::too_many_arguments)]
async fn serve_until_shutdown(
    inst: &mut Instance,
    sig: &mut Signals,
    mut hash: Option<String>,
    path: &str,
    // the running configuration's Corefile, for an upgrade
    mut current: String,
    opts: &Options,
    registry: &kerndns_core::Registry,
    mut control: Option<tokio::sync::mpsc::UnboundedReceiver<Result<Option<String>, String>>>,
    report: bool,
) -> Stop {
    let reloadable = path != "stdin";
    if kerndns_core::reload::interval().is_some()
        && let Some(h) = &hash
    {
        kerndns_core::info!(plugin = "reload", "Running configuration SHA512 = {h}");
    }

    // the `reload` check runs on a ticker, like the plugin's: other
    // events don't move it, a successful reload starts a new one
    let mut ticker: Option<(std::time::Duration, tokio::time::Instant)> = None;
    loop {
        let interval = kerndns_core::reload::interval().filter(|_| reloadable);
        ticker = match (interval, ticker) {
            (Some(d), Some((t, at))) if t == d => Some((d, at)),
            (Some(d), _) => Some((d, tokio::time::Instant::now() + d)),
            (None, _) => None,
        };
        let tick = async {
            match ticker {
                Some((_, at)) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
        };
        let next_control = async {
            match control.as_mut() {
                Some(rx) => rx.recv().await,
                None => std::future::pending().await,
            }
        };
        let force = tokio::select! {
            s = sig.next(true) => match s {
                Sig::Stop(stop) => return stop,
                Sig::Reload => {
                    kerndns_core::info!("SIGUSR1: Reloading");
                    true
                }
                Sig::Upgrade => {
                    kerndns_core::info!("SIGUSR2: Upgrading");
                    match upgrade::upgrade(inst, path, &current).await {
                        Ok(()) => return Stop::Upgraded,
                        Err(e) => kerndns_core::error!("SIGUSR2: upgrading: {e}"),
                    }
                    continue;
                }
            },
            _ = tick => {
                if let Some((d, at)) = &mut ticker {
                    // a slow check drops the ticks it missed, like time.Ticker
                    *at = (*at + *d).max(tokio::time::Instant::now());
                }
                false
            }
            frame = next_control => {
                match frame {
                    Some(Ok(Some(text))) => {
                        // like caddy's Instance.Restart: always load, even if unchanged
                        kerndns_core::info!("Reloading");
                        match reload(inst, &text, path, opts, registry).await.1 {
                            Ok(()) => {
                                current = text;
                                kerndns_core::info!("Reloading complete");
                                if report {
                                    report_listeners(inst);
                                }
                            }
                            Err(e) => {
                                kerndns_core::error!("Restart failed: {}", e.bare);
                                if report {
                                    println!("KERNDNS_RELOAD_FAILED {}", e.returned.replace('\n', " "));
                                }
                            }
                        }
                    }
                    Some(Err(e)) => {
                        kerndns_core::error!("{e}");
                        control = None;
                    }
                    Some(Ok(None)) | None => control = None,
                }
                continue;
            }
        };
        if !reloadable {
            kerndns_core::warning!("cannot reload a Corefile read from stdin");
            continue;
        }
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                // the reload plugin skips a Corefile it can't load
                if force {
                    kerndns_core::error!("SIGUSR1: loading updated Caddyfile: unable to read Corefile {path}: {e}");
                }
                continue;
            }
        };
        let new_hash = config_hash(&text, path);
        if !force && (new_hash.is_none() || new_hash == hash) {
            if new_hash.is_none() {
                kerndns_core::warning!(plugin = "reload", "Corefile parse failed");
            }
            continue;
        }
        // like the reload plugin: don't retry the same file, even if it fails
        let changed = !force && new_hash != hash;
        if changed {
            if let Some(old) = &hash {
                let _ = pm::RELOAD_INFO.remove_label_values(&["sha512", old]);
            }
            hash = new_hash.clone();
        }
        // caddy's Instance.Restart logs this
        kerndns_core::info!("Reloading");
        let (loaded, res) = reload(inst, &text, path, opts, registry).await;
        // what was loaded, if an import changed since the check read it
        if changed && loaded.is_some() {
            hash = loaded.clone();
        }
        if changed && let Some(h) = &hash {
            pm::RELOAD_INFO.with_label_values(&["sha512", h]).set(1.0);
        }
        match res {
            Ok(()) => {
                current = text;
                if force {
                    hash = loaded.or(new_hash);
                }
                // the new instance's reload check starts its own ticker
                ticker = None;
                // the new instance's startup logs its hash, then caddy says it's done
                if let Some(h) = &hash
                    && kerndns_core::reload::interval().is_some()
                {
                    kerndns_core::info!(plugin = "reload", "Running configuration SHA512 = {h}");
                }
                kerndns_core::info!("Reloading complete");
            }
            Err(e) => {
                // the old configuration still serves (Instance.Restart logs
                // this after its restart-failed hooks), then the caller
                kerndns_core::error!("Restart failed: {}", e.bare);
                let e = e.returned;
                if force {
                    kerndns_core::error!("SIGUSR1: {e}");
                } else {
                    pm::RELOAD_FAILED.inc();
                    kerndns_core::error!(plugin = "reload", "Corefile changed but reload failed: {e}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Flags, String> {
        parse_flags(args.iter().map(|s| s.to_string()))
    }

    /// The JSON CoreDNS's `reload` hashes, as Go's `json.Marshal` of
    /// caddy's server blocks writes it for the same Corefile (checked with
    /// caddy v1.1.4): no file for the Corefile's own tokens and snippets
    /// defined in it, the absolute path for imported files, directives
    /// sorted by name, HTML characters escaped.
    #[test]
    fn reload_hash_input_matches_caddy() {
        let dir = std::env::temp_dir().join(format!("kerndns-hash-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("extra.conf"), "whoami\n").unwrap();
        let corefile = "(snip) {\n    log\n}\nexample.org:1053 example.net:1053 {\n    reload 2s\n    import snip\n    whoami\n    template IN TXT example.org {\n        answer \"{{ .Name }} 60 IN TXT \\\"a<b>&c\\\"\"\n    }\n    errors\n}\n.:1053 {\n    import extra.conf\n    reload\n}\n";
        let path = dir.join("Corefile").display().to_string();
        let blocks = kerndns_core::corefile::parse(corefile, &path).unwrap();
        let extra = dir.join("extra.conf").display().to_string();
        let want = format!(
            r#"[{{"Keys":["example.org:1053","example.net:1053"],"Tokens":{{"errors":[{{"File":"","Line":11,"Text":"errors"}}],"log":[{{"File":"","Line":2,"Text":"log"}}],"reload":[{{"File":"","Line":5,"Text":"reload"}},{{"File":"","Line":5,"Text":"2s"}}],"template":[{{"File":"","Line":8,"Text":"template"}},{{"File":"","Line":8,"Text":"IN"}},{{"File":"","Line":8,"Text":"TXT"}},{{"File":"","Line":8,"Text":"example.org"}},{{"File":"","Line":8,"Text":"{{"}},{{"File":"","Line":9,"Text":"answer"}},{{"File":"","Line":9,"Text":"{{{{ .Name }}}} 60 IN TXT \"a\u003cb\u003e\u0026c\""}},{{"File":"","Line":10,"Text":"}}"}}],"whoami":[{{"File":"","Line":7,"Text":"whoami"}}]}}}},{{"Keys":[".:1053"],"Tokens":{{"reload":[{{"File":"","Line":15,"Text":"reload"}}],"whoami":[{{"File":"{extra}","Line":1,"Text":"whoami"}}]}}}}]"#
        );
        assert_eq!(caddy_json(&blocks, &path), want);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The hash of a loaded plan is that of its Corefile with the imports
    /// as they were read when it loaded, not as they are now.
    #[test]
    fn plan_hash_is_what_was_loaded() {
        let dir = std::env::temp_dir().join(format!("kerndns-planhash-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("extra.conf"), "whoami\n").unwrap();
        let path = dir.join("Corefile").display().to_string();
        let corefile = ".:1053 {\n    import extra.conf\n    reload\n}\n";
        let registry = kerndns_plugins::registry();
        let plan = kerndns_server::load(corefile, &path, &registry, &Options::default()).unwrap();
        let loaded = blocks_hash(&plan.blocks, &path);
        assert!(loaded.is_some());
        assert_eq!(loaded, config_hash(corefile, &path));
        std::fs::write(dir.join("extra.conf"), "log\nwhoami\n").unwrap();
        assert_ne!(loaded, config_hash(corefile, &path));
        assert_eq!(blocks_hash(&plan.blocks, &path), loaded);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn flags() {
        let f = p(&["-conf", "x", "--dns.port=1053", "-quiet"]).unwrap();
        assert_eq!(f.conf.as_deref(), Some("x"));
        assert_eq!(f.dns_port.as_deref(), Some("1053"));
        assert!(f.quiet);
        assert!(p(&["-nope"]).is_err());
        assert!(p(&["-conf"]).is_err());
        assert!(!p(&["-quiet=false"]).unwrap().quiet);
        assert!(p(&["-control"]).unwrap().control);
        assert_eq!(p(&["-log-format=json"]).unwrap().log_format.as_deref(), Some("json"));
        assert_eq!(
            p(&["--log-format", "text"]).unwrap().log_format.as_deref(),
            Some("text")
        );
        // flags end at the first non-flag or `--`, like Go's flag package
        let f = p(&["-quiet", "a", "-version"]).unwrap();
        assert!(f.quiet && !f.version);
        assert_eq!(f.extra, ["a", "-version"]);
        assert_eq!(p(&["--", "-x"]).unwrap().extra, ["-x"]);
        assert_eq!(p(&["-"]).unwrap().extra, ["-"]);
    }

    #[test]
    fn frames() {
        let mut r = std::io::Cursor::new(b"KERNDNS_COREFILE 5\n.:53\nKERNDNS_COREFILE 0\n".to_vec());
        assert_eq!(read_frame(&mut r).unwrap().as_deref(), Some(".:53\n"));
        assert_eq!(read_frame(&mut r).unwrap().as_deref(), Some(""));
        assert_eq!(read_frame(&mut r).unwrap(), None);
        let mut bad = std::io::Cursor::new(b"hello\n".to_vec());
        assert!(read_frame(&mut bad).is_err());
        let mut short = std::io::Cursor::new(b"KERNDNS_COREFILE 9\nabc".to_vec());
        assert!(read_frame(&mut short).is_err());
    }
}
