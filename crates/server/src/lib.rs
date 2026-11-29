//! The KernDNS server: loads a Corefile into plugin chains and serves them
//! over UDP, TCP, DoT, DoH, DoH3, DoQ and gRPC.

pub mod config;
pub mod dispatch;
pub mod doh;
pub mod doh3;
pub mod drain;
pub mod grpc;
pub mod proxyproto;
pub mod quic;
pub mod tcp;
pub mod udp;
pub mod unpack;

use std::net::SocketAddr;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::{Arc, Mutex};

use kerndns_core::{Registry, Transport};
use tokio::net::{TcpListener, UdpSocket};

pub use config::{LoadError, Options, Plan, load};
pub use dispatch::{Dispatcher, DispatcherHandle};

/// Addresses a listener is bound to.
#[derive(Debug, Clone)]
pub struct ListenerInfo {
    /// e.g. `dns://:53`.
    pub label: String,
    pub zones: Vec<String>,
    /// The UDP socket (plain DNS, DoQ, DoH3), if any.
    pub udp: Option<SocketAddr>,
    /// The TCP socket (plain DNS, DoT, DoH, gRPC), if any.
    pub tcp: Option<SocketAddr>,
    /// Servers on this address (`multisocket`, 1 without it).
    pub servers: usize,
}

impl ListenerInfo {
    /// The listener's port.
    pub fn port(&self) -> u16 {
        self.tcp.or(self.udp).map_or(0, |a| a.port())
    }
}

type ShutdownHook = Box<dyn FnOnce() + Send>;

/// A listening socket's kind, as caddy's upgrade names its file
/// descriptors (`"udp"+addr`, `"tcp"+addr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketKind {
    Udp,
    Tcp,
}

impl SocketKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SocketKind::Udp => "udp",
            SocketKind::Tcp => "tcp",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "udp" => Some(SocketKind::Udp),
            "tcp" => Some(SocketKind::Tcp),
            _ => None,
        }
    }
}

/// A listening socket handed to this process by the one it upgrades.
pub struct InheritedSocket {
    /// The listener's label, e.g. `dns://:53`.
    pub label: String,
    pub kind: SocketKind,
    pub fd: OwnedFd,
}

/// Sockets inherited from the parent of an upgrade, taken by the
/// listeners with their labels instead of binding.
static INHERITED: Mutex<Vec<InheritedSocket>> = Mutex::new(Vec::new());

/// Listen on `sockets` instead of binding new ones (caddy's
/// `startServers` with `IsUpgrade()`): each listener of the next start
/// takes those with its label.
pub fn inherit(sockets: Vec<InheritedSocket>) {
    *INHERITED.lock().unwrap() = sockets;
}

/// Close the inherited sockets no listener took.
pub fn drop_inherited() {
    INHERITED.lock().unwrap().clear();
}

fn take_inherited(label: &str, kind: SocketKind) -> Vec<OwnedFd> {
    let mut all = INHERITED.lock().unwrap();
    let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut *all)
        .into_iter()
        .partition(|s| s.label == label && s.kind == kind);
    *all = rest;
    mine.into_iter().map(|s| s.fd).collect()
}

/// A QUIC listener's endpoint (DoQ, DoH3): it owns the socket and is
/// closed, with its connections, when the listener is.
struct QuicListener {
    ep: quic::CloseOnDrop,
    /// A copy of the endpoint's socket, for an upgrade to hand over.
    fd: OwnedFd,
    /// The socket under the endpoint that reads PROXY headers, if the
    /// listener started with `proxyproto`.
    proxy: Option<Arc<proxyproto::QuicSocket>>,
}

struct Running {
    info: ListenerInfo,
    dispatcher: Dispatcher,
    handle: DispatcherHandle,
    any_local: SocketAddr,
    /// The plain DNS UDP sockets.
    udp: Vec<Arc<UdpSocket>>,
    /// The TCP listeners (plain DNS, DoT, DoH, gRPC).
    tcp: Vec<Arc<TcpListener>>,
    quic: Option<QuicListener>,
    /// The PROXY protocol settings in force, and the UDP sockets' header
    /// reader with its sessions (kept while the settings don't change).
    proxy: Option<Arc<kerndns_core::proxyproto::ProxyProtoConfig>>,
    udp_proxy: Option<Arc<proxyproto::UdpProxy>>,
    transport: Transport,
    /// For a graceful stop; shared by the loops of every configuration
    /// the listener serves.
    drain: drain::Drain,
    /// The loops serving the sockets with the configuration's settings
    /// (certificates, limits, timeouts, PROXY protocol, `shed`).
    /// Connections they accepted run on tasks of their own and finish
    /// with the settings they started with.
    tasks: tokio::task::JoinSet<()>,
}

/// What a kept listener needs to serve a new configuration, made before
/// the reload commits so that a failure leaves the old settings in force.
struct Rearm {
    /// Sockets `multisocket` adds.
    udp: Vec<UdpSocket>,
    tcp: Vec<TcpListener>,
    /// The new QUIC server config (certificate, streams, idle timeout).
    quic: Option<quinn::ServerConfig>,
}

impl Running {
    async fn shutdown(&mut self) {
        self.tasks.abort_all();
    }

    /// Serve the sockets with `l`'s settings. A QUIC endpoint must already
    /// have `l`'s server config.
    fn serve(&self, l: &config::ListenerPlan) -> tokio::task::JoinSet<()> {
        let (d, local) = (&self.dispatcher, self.any_local);
        let conn = tcp::Limits::from(&l.conn);
        let tls = |alpn: &[&[u8]]| {
            let mut cfg = (**l.tls.as_ref().expect("checked")).clone();
            cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
            tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
        };
        let mut tasks = match (l.transport, &self.quic) {
            (Transport::Dns, _) => udp::serve(
                self.udp.clone(),
                d.clone(),
                local,
                l.udp_decorator.clone(),
                self.udp_proxy.clone(),
                self.drain.clone(),
            ),
            (Transport::Quic, Some(q)) => quic::serve(
                q.ep.0.clone(),
                d.clone(),
                local,
                quic::Settings::new(&l.limits, &conn),
                q.proxy.clone(),
            ),
            (Transport::Https3, Some(q)) => doh3::serve(
                q.ep.0.clone(),
                d.clone(),
                local,
                doh3::Settings::new(&l.limits, &conn),
                q.proxy.clone(),
            ),
            _ => tokio::task::JoinSet::new(),
        };
        let (proxy, drain) = (&l.proxy_proto, &self.drain);
        for t in &self.tcp {
            let (t, d) = (t.clone(), d.clone());
            let set = match l.transport {
                Transport::Dns => tcp::serve(t, d, local, None, conn, proxy.clone(), drain.clone()),
                Transport::Tls => tcp::serve(t, d, local, Some(tls(&[b"dot"])), conn, proxy.clone(), drain.clone()),
                Transport::Https => doh::serve(
                    t,
                    d,
                    local,
                    tls(&[b"h2", b"http/1.1"]),
                    doh::Settings::new(&l.limits, &conn),
                    proxy.clone(),
                    drain.clone(),
                ),
                Transport::Grpc => {
                    let acc = l.tls.as_ref().map(|_| tls(&[b"h2"]));
                    grpc::serve(
                        t,
                        d,
                        local,
                        acc,
                        grpc::Settings::new(&l.limits),
                        proxy.clone(),
                        drain.clone(),
                    )
                }
                Transport::Quic | Transport::Https3 => unreachable!("no TCP listener"),
            };
            tasks = merge(tasks, set);
        }
        tasks
    }

    /// Prepare to serve `l` on this listener's sockets: bind the sockets
    /// a larger `multisocket` adds and build the QUIC server config.
    async fn prepare(&self, l: &config::ListenerPlan) -> Result<Rearm, StartError> {
        let (udp_count, tcp_count) = socket_counts(l);
        let local = self.any_local;
        let bind_err = |source| StartError::Bind {
            addr: local.to_string(),
            source,
        };
        let mut rearm = Rearm {
            udp: Vec::new(),
            tcp: Vec::new(),
            quic: None,
        };
        if self.quic.is_some() {
            rearm.quic = Some(quic_config(l)?);
            return Ok(rearm);
        }
        if udp_count > self.udp.len() {
            rearm.udp = udp::bind_reuseport(local, udp_count - self.udp.len()).map_err(bind_err)?;
        }
        if tcp_count > self.tcp.len() {
            rearm.tcp = tcp::bind_reuseport(local, tcp_count - self.tcp.len())
                .await
                .map_err(bind_err)?;
        }
        Ok(rearm)
    }

    /// Serve `l` from now on, like caddy handing the sockets to the new
    /// instance's servers: new connections (and UDP queries) get `l`'s
    /// certificates, limits, timeouts and PROXY settings; connections
    /// already open finish with the old ones.
    fn rearm(&mut self, l: &config::ListenerPlan, rearm: Rearm) {
        if l.proxy_proto != self.proxy {
            match &self.quic {
                Some(QuicListener { proxy: None, .. }) => {
                    kerndns_core::warning!(
                        "{}: adding proxyproto to a QUIC listener takes effect after a restart, not on reload",
                        self.info.label
                    );
                }
                Some(QuicListener { proxy: Some(s), .. }) => {
                    s.set_config(l.proxy_proto.clone());
                    self.proxy = l.proxy_proto.clone();
                }
                None => {
                    self.udp_proxy = l.proxy_proto.clone().map(|p| Arc::new(proxyproto::UdpProxy::new(p)));
                    self.proxy = l.proxy_proto.clone();
                }
            }
        }
        if let (Some(q), Some(cfg)) = (&self.quic, rearm.quic) {
            q.ep.0.set_server_config(Some(cfg));
        }
        if self.quic.is_none() {
            let (udp_count, tcp_count) = socket_counts(l);
            self.udp.truncate(udp_count);
            self.udp.extend(rearm.udp.into_iter().map(Arc::new));
            self.tcp.truncate(tcp_count);
            self.tcp.extend(rearm.tcp.into_iter().map(Arc::new));
            self.info.servers = self.tcp.len().max(1);
        }
        let tasks = self.serve(l);
        // the new loops run before the old ones stop, so the sockets are
        // read throughout
        std::mem::replace(&mut self.tasks, tasks).abort_all();
    }

    /// Begin a graceful stop, as miekg/dns's `ShutdownContext`: take no
    /// more work and close the listening sockets (this process's copies),
    /// so new connections are refused rather than left in the backlog.
    /// DoQ and DoH3 endpoints close at once, connections included.
    async fn begin_stop(&mut self) {
        self.drain.stop();
        if matches!(self.transport, Transport::Quic | Transport::Https3) {
            self.shutdown().await;
        }
        // the loops drop their references as they stop; tasks answering a
        // UDP query keep theirs until the answer is sent
        self.udp.clear();
        self.tcp.clear();
        self.quic = None;
    }

    /// Wait until `deadline` for the work in flight, then stop. A DNS or
    /// DoT listener whose queries outlast it is logged as CoreDNS's
    /// `Server.Stop` error is by caddy.
    async fn finish_stop(&mut self, deadline: tokio::time::Instant) {
        if !self.drain.wait_until(deadline).await && matches!(self.transport, Transport::Dns | Transport::Tls) {
            kerndns_core::error!("Stopping {}: context deadline exceeded", self.info.label);
        }
        self.shutdown().await;
    }
}

/// How long a graceful stop waits for the queries in flight (CoreDNS's
/// `graceTimeout`).
pub const GRACE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// A running server: every listener of one Corefile.
pub struct Instance {
    running: Vec<Running>,
    listeners: Vec<ListenerInfo>,
    shutdown_hooks: Vec<(&'static str, ShutdownHook)>,
    /// Hooks for the final shutdown only (not run on reload).
    final_hooks: Vec<(&'static str, ShutdownHook)>,
    /// Event hooks of the running configuration (`on`).
    event_hooks: Vec<(String, kerndns_core::EventHook)>,
    /// Run when a reload starts (`OnRestart`), and when it failed
    /// (`OnRestartFailed`).
    restart_hooks: Vec<(&'static str, kerndns_core::RestartHook)>,
    restart_failed_hooks: Vec<(&'static str, kerndns_core::RestartHook)>,
}

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error(transparent)]
    Load(#[from] LoadError),
    #[error("listen {addr}: {source}")]
    Bind { addr: String, source: std::io::Error },
    /// A restart hook of the running configuration failed (the reload
    /// stopped before the new configuration started).
    #[error("{0}")]
    Restart(String),
    #[error("{0}")]
    Other(String),
}

impl Instance {
    /// Load `corefile` and start serving it.
    pub async fn start(corefile: &str, path: &str, registry: &Registry, opts: &Options) -> Result<Self, StartError> {
        let plan = load(corefile, path, registry, opts)?;
        Self::start_plan(plan).await
    }

    /// Bind every listener of `plan`, run the startup hooks, then serve.
    /// Queries that arrive before the hooks are done wait for them, as
    /// CoreDNS starts its servers only after the `OnStartup` hooks.
    pub async fn start_plan(plan: Plan) -> Result<Self, StartError> {
        check_transports(&plan.listeners)?;
        let mut running = Vec::new();
        for l in &plan.listeners {
            match start_listener(l).await {
                Ok(r) => running.push(r),
                Err(e) => {
                    for mut r in running {
                        r.shutdown().await;
                    }
                    return Err(e);
                }
            }
        }
        let mut inst = Instance {
            listeners: running.iter().map(|r| r.info.clone()).collect(),
            running,
            shutdown_hooks: Vec::new(),
            final_hooks: plan.hooks.final_shutdown,
            event_hooks: plan.hooks.events,
            restart_hooks: plan.hooks.restart,
            restart_failed_hooks: plan.hooks.restart_failed,
        };
        inst.shutdown_hooks = plan.hooks.shutdown;
        // caddy returns a startup hook's error as is; hooks that want a
        // `plugin/NAME: ` prefix add it themselves, as in CoreDNS
        for (_, hook) in plan.hooks.startup {
            if let Err(e) = hook() {
                inst.stop().await;
                return Err(StartError::Other(e));
            }
        }
        for r in &inst.running {
            r.handle.open();
        }
        inst.emit(kerndns_core::Event::Startup).await;
        Ok(inst)
    }

    /// Switch to a new configuration, like caddy's `Instance.Restart`:
    ///
    /// 1. the running configuration's restart hooks (`OnRestart`);
    /// 2. the new configuration's startup hooks (`OnStartup`), then its
    ///    new listeners are bound; listeners with the same address keep
    ///    their sockets and prepare for the new settings;
    /// 3. on success, kept listeners serve the new plugin chains and
    ///    settings (certificates, limits, timeouts, PROXY protocol,
    ///    `shed`, `multisocket`) from the next connection on, listeners
    ///    no longer configured stop gracefully (the queries in flight are
    ///    answered, for up to 5s), then the old configuration's shutdown
    ///    hooks run (`OnShutdown`); its final-shutdown hooks never do.
    ///
    /// If a restart hook, a startup hook or a bind fails, the old
    /// configuration keeps serving: the new one's shutdown hooks run (to
    /// release what its startup took), the old one's global state
    /// (readiness checks, `reload` interval) is put back, the old
    /// configuration's restart-failed hooks run (`OnRestartFailed`), and
    /// the error is returned. The old listeners answer throughout.
    pub async fn reload(&mut self, plan: Plan) -> Result<(), StartError> {
        let Plan {
            listeners,
            hooks,
            previous,
            ..
        } = plan;
        let kerndns_core::Hooks {
            startup,
            shutdown,
            final_shutdown,
            restart,
            restart_failed,
            events,
            ..
        } = hooks;

        let mut started = false;
        let res = async {
            for (_, hook) in &self.restart_hooks {
                let hook = hook.clone();
                match tokio::task::spawn_blocking(move || hook()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Err(StartError::Restart(e)),
                    Err(e) => return Err(StartError::Restart(e.to_string())),
                }
            }
            check_transports(&listeners)?;
            started = true;
            for (_, hook) in startup {
                hook().map_err(StartError::Other)?;
            }
            // bind what's new; kept listeners already have their sockets
            // and prepare for their new settings
            let mut fresh: Vec<Running> = Vec::new();
            let mut rearm: Vec<(String, Rearm)> = Vec::new();
            for l in &listeners {
                let label = l.label();
                let res = match self.running.iter().find(|r| r.info.label == label) {
                    Some(r) => r.prepare(l).await.map(|p| rearm.push((label, p))),
                    None => start_listener(l).await.map(|r| fresh.push(r)),
                };
                if let Err(e) = res {
                    for mut r in fresh {
                        r.shutdown().await;
                    }
                    return Err(e);
                }
            }
            Ok((fresh, rearm))
        }
        .await;

        let (fresh, rearm) = match res {
            Ok(fresh) => fresh,
            Err(e) => {
                if started {
                    for (_, hook) in shutdown {
                        let _ = tokio::task::spawn_blocking(hook).await;
                    }
                }
                if let Some(p) = previous {
                    p.restore();
                }
                for (_, hook) in &self.restart_failed_hooks {
                    let hook = hook.clone();
                    let err = match tokio::task::spawn_blocking(move || hook()).await {
                        Ok(r) => r.err(),
                        Err(e) => Some(e.to_string()),
                    };
                    if let Some(e) = err {
                        kerndns_core::error!("Restart failed callback returned error: {e}");
                    }
                }
                return Err(e);
            }
        };
        self.switch(&listeners, fresh, rearm).await;

        // the old configuration is done: its shutdown hooks run once the
        // new chains serve, its final-shutdown hooks never
        for (_, hook) in std::mem::replace(&mut self.shutdown_hooks, shutdown) {
            let _ = tokio::task::spawn_blocking(hook).await;
        }
        self.final_hooks = final_shutdown;
        self.restart_hooks = restart;
        self.restart_failed_hooks = restart_failed;
        self.event_hooks = events;
        self.emit(kerndns_core::Event::Startup).await;
        Ok(())
    }

    /// Serve `plan`'s listeners: kept ones get the new chains and
    /// settings (`rearm`), `fresh` ones join, the rest stop gracefully
    /// (see [`Self::stop_servers_gracefully`]).
    async fn switch(
        &mut self,
        plan: &[config::ListenerPlan],
        mut fresh: Vec<Running>,
        mut rearm: Vec<(String, Rearm)>,
    ) {
        let old = std::mem::take(&mut self.running);
        let mut keep: Vec<Running> = Vec::new();
        let mut gone: Vec<Running> = Vec::new();
        for mut r in old {
            match plan.iter().find(|l| l.label() == r.info.label) {
                Some(l) => {
                    r.handle.update(&l.zones, l.class_chaos);
                    if let Some(i) = rearm.iter().position(|(label, _)| *label == r.info.label) {
                        let (_, p) = rearm.swap_remove(i);
                        r.rearm(l, p);
                    }
                    r.info.zones = l.zones.iter().map(|(z, _)| z.clone()).collect();
                    keep.push(r);
                }
                None => gone.push(r),
            }
        }
        // keep Corefile order
        let mut next: Vec<Running> = Vec::new();
        for l in plan {
            let label = l.label();
            if let Some(i) = keep.iter().position(|r| r.info.label == label) {
                next.push(keep.swap_remove(i));
            } else if let Some(i) = fresh.iter().position(|r| r.info.label == label) {
                next.push(fresh.swap_remove(i));
            }
        }
        self.running = next;
        self.listeners = self.running.iter().map(|r| r.info.clone()).collect();
        // new listeners were held until the new startup hooks ran; kept
        // ones were never held
        for r in &self.running {
            r.handle.open();
        }
        // caddy's `Restart` then stops the old instance's servers
        // gracefully, before the old shutdown hooks run; for a listener no
        // longer configured that is the end of it
        stop_gracefully(&mut gone, GRACE_TIMEOUT).await;
    }

    /// Run the event hooks for `event`, like caddy's `EmitEvent`: one
    /// after the other, errors logged. They may block (`on` runs
    /// commands), so they run on the blocking pool.
    pub async fn emit(&self, event: kerndns_core::Event) {
        for (name, hook) in &self.event_hooks {
            let (name, hook) = (name.clone(), hook.clone());
            let res = tokio::task::spawn_blocking(move || hook(event)).await;
            if let Ok(Err(e)) = res {
                // caddy's EmitEvent logs through Go's standard logger
                kerndns_core::log::print(format_args!("error on '{name}' hook: {e}"));
            }
        }
    }

    pub fn listeners(&self) -> &[ListenerInfo] {
        &self.listeners
    }

    /// Every listening socket with its listener's label, for a binary
    /// upgrade to pass to the new process (caddy's `Upgrade`).
    pub fn sockets(&self) -> Vec<(&str, SocketKind, std::os::fd::BorrowedFd<'_>)> {
        let mut out = Vec::new();
        for r in &self.running {
            let label = r.info.label.as_str();
            out.extend(r.udp.iter().map(|s| (label, SocketKind::Udp, s.as_fd())));
            out.extend(r.quic.iter().map(|q| (label, SocketKind::Udp, q.fd.as_fd())));
            out.extend(r.tcp.iter().map(|s| (label, SocketKind::Tcp, s.as_fd())));
        }
        out
    }

    /// Stop all listeners gracefully without the shutdown hooks: caddy's
    /// `Instance.Stop`, which runs CoreDNS's `Server.Stop` for each. After
    /// an upgrade the new process serves from here on; on SIGTERM the
    /// shutdown hooks ran before (see [`Self::shutdown_callbacks`]). The
    /// listeners stop reading from their sockets (closing only this
    /// process's copies), and the queries in flight are answered, for up
    /// to `limit`; open TCP and DoT connections read no further queries,
    /// DoH and gRPC connections shut down gracefully. DoQ and DoH3
    /// endpoints close at once, as CoreDNS's DoQ `Stop` closes its
    /// listener: after an upgrade the new process reads the same UDP
    /// socket, so the old connections' packets wouldn't reliably arrive.
    /// A DNS or DoT listener whose queries outlast `limit` is logged as
    /// CoreDNS does (`Stopping dns://:53: context deadline exceeded`).
    pub async fn stop_servers_gracefully(&mut self, limit: std::time::Duration) {
        stop_gracefully(&mut self.running, limit).await;
    }

    /// Run the shutdown hooks, as caddy's `executeShutdownCallbacks` on
    /// SIGTERM and SIGINT, while the listeners keep serving (`health`'s
    /// lameduck period). They may block, so they run on the blocking pool.
    /// The final-shutdown hooks run first, so that `forward` still has its
    /// upstreams during the lameduck period.
    pub async fn shutdown_callbacks(&mut self) {
        for (_, hook) in self.final_hooks.drain(..).chain(self.shutdown_hooks.drain(..)) {
            let _ = tokio::task::spawn_blocking(hook).await;
        }
    }

    /// Run the shutdown hooks, then stop all listeners at once, dropping
    /// the queries in flight: SIGINT, where caddy exits after the
    /// shutdown callbacks without stopping the servers.
    pub async fn stop(&mut self) {
        self.shutdown_callbacks().await;
        for r in &mut self.running {
            r.shutdown().await;
        }
        self.running.clear();
    }
}

/// Stop `running` gracefully: see [`Instance::stop_servers_gracefully`].
async fn stop_gracefully(running: &mut Vec<Running>, limit: std::time::Duration) {
    // all at once, so that none keeps reading while another drains
    for r in running.iter_mut() {
        r.begin_stop().await;
    }
    let deadline = tokio::time::Instant::now() + limit;
    for r in running.iter_mut() {
        r.finish_stop(deadline).await;
    }
    running.clear();
}

fn check_transports(listeners: &[config::ListenerPlan]) -> Result<(), StartError> {
    for l in listeners {
        match l.transport {
            Transport::Dns => {}
            // gRPC serves cleartext HTTP/2 without TLS, like CoreDNS
            Transport::Grpc => {}
            Transport::Https3 => {
                if l.tls.is_none() {
                    return Err(StartError::Other(format!(
                        "{}: DoH3 requires TLS, no TLS config found",
                        l.label()
                    )));
                }
            }
            Transport::Tls | Transport::Https | Transport::Quic => {
                if l.tls.is_none() {
                    return Err(StartError::Other(format!(
                        "{}: no TLS configuration (use the tls plugin)",
                        l.label()
                    )));
                }
            }
        }
    }
    Ok(())
}

/// UDP sockets per listener: one per available CPU, at most 16.
fn udp_sockets() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(16)
}

/// UDP sockets and TCP listeners for `l`: `multisocket` (num_sockets > 0)
/// gives that many of each, each a server of its own; without it one TCP
/// listener and one UDP socket per CPU. QUIC listeners use one UDP socket.
fn socket_counts(l: &config::ListenerPlan) -> (usize, usize) {
    let n = l.num_sockets;
    match l.transport {
        Transport::Dns => (if n > 0 { n } else { udp_sockets() }, n.max(1)),
        Transport::Tls | Transport::Https | Transport::Grpc => (0, n.max(1)),
        Transport::Quic | Transport::Https3 => (1, 0),
    }
}

/// The QUIC server config of a DoQ or DoH3 listener.
fn quic_config(l: &config::ListenerPlan) -> Result<quinn::ServerConfig, StartError> {
    let conn = tcp::Limits::from(&l.conn);
    let tls = l.tls.as_ref().expect("checked");
    match l.transport {
        Transport::Quic => {
            let s = quic::Settings::new(&l.limits, &conn);
            quic::server_config(tls, &[b"doq"], Some(s.max_streams), s.idle_timeout)
        }
        _ => doh3::server_config(tls, &doh3::Settings::new(&l.limits, &conn)),
    }
    .map_err(|e| StartError::Other(format!("{}: {e}", l.label())))
}

async fn start_listener(l: &config::ListenerPlan) -> Result<Running, StartError> {
    let (udp_count, tcp_count) = socket_counts(l);
    let label = l.label();
    let (udp, tcp) = adopt_or_bind(&label, &l.host, &l.port, udp_count, tcp_count).await?;
    let local_err = |e: std::io::Error| StartError::Other(e.to_string());
    let tcp_local = tcp.first().map(|t| t.local_addr()).transpose().map_err(local_err)?;
    let udp_local = udp.first().map(|u| u.local_addr()).transpose().map_err(local_err)?;
    let any_local = tcp_local.or(udp_local).expect("bound at least one socket");
    let dispatcher = Dispatcher::new(
        label.clone(),
        &l.zones,
        l.class_chaos,
        udp_local.unwrap_or(any_local),
        tcp_local.unwrap_or(any_local),
    );
    // serving starts once the startup hooks have run
    dispatcher.hold();
    let handle = dispatcher.handle();
    let (udp, quic) = match l.transport {
        Transport::Quic | Transport::Https3 => {
            let sock = udp
                .into_iter()
                .next()
                .expect("one socket")
                .into_std()
                .map_err(local_err)?;
            let fd = sock.as_fd().try_clone_to_owned().map_err(local_err)?;
            let idle = tcp::Limits::from(&l.conn).idle;
            let (ep, proxy) = quic::endpoint(sock, quic_config(l)?, idle, l.proxy_proto.clone())
                .map_err(|e| StartError::Other(format!("{label}: {e}")))?;
            let q = QuicListener {
                ep: quic::CloseOnDrop(ep),
                fd,
                proxy,
            };
            (Vec::new(), Some(q))
        }
        _ => (udp.into_iter().map(Arc::new).collect(), None),
    };
    let info = ListenerInfo {
        label,
        zones: l.zones.iter().map(|(z, _)| z.clone()).collect(),
        udp: udp_local,
        tcp: tcp_local,
        servers: tcp.len().max(1),
    };
    let mut r = Running {
        info,
        dispatcher,
        handle,
        any_local,
        udp,
        tcp: tcp.into_iter().map(Arc::new).collect(),
        quic,
        proxy: l.proxy_proto.clone(),
        udp_proxy: l.proxy_proto.clone().map(|p| Arc::new(proxyproto::UdpProxy::new(p))),
        transport: l.transport,
        drain: drain::Drain::default(),
        tasks: tokio::task::JoinSet::new(),
    };
    r.tasks = r.serve(l);
    Ok(r)
}

/// The listener's sockets: those inherited for `label` (an upgrade), up
/// to the counts wanted, the rest bound next to them with
/// `SO_REUSEPORT`; without inherited ones all are bound.
async fn adopt_or_bind(
    label: &str,
    host: &str,
    port: &str,
    udp_count: usize,
    tcp_count: usize,
) -> Result<(Vec<UdpSocket>, Vec<TcpListener>), StartError> {
    let other = |e: std::io::Error| StartError::Other(format!("{label}: inherited socket: {e}"));
    let mut udp = Vec::new();
    for fd in take_inherited(label, SocketKind::Udp).into_iter().take(udp_count) {
        let s = std::net::UdpSocket::from(fd);
        s.set_nonblocking(true).map_err(other)?;
        udp.push(UdpSocket::from_std(s).map_err(other)?);
    }
    let mut tcp = Vec::new();
    for fd in take_inherited(label, SocketKind::Tcp).into_iter().take(tcp_count) {
        let s = std::net::TcpListener::from(fd);
        s.set_nonblocking(true).map_err(other)?;
        tcp.push(TcpListener::from_std(s).map_err(other)?);
    }
    if udp.is_empty() && tcp.is_empty() {
        return bind(host, port, udp_count, tcp_count).await;
    }
    // where the inherited sockets listen, for any more we need
    let local = match (udp.first(), tcp.first()) {
        (Some(u), _) => u.local_addr(),
        (None, Some(t)) => t.local_addr(),
        (None, None) => unreachable!(),
    }
    .map_err(other)?;
    let bind_err = |source| StartError::Bind {
        addr: local.to_string(),
        source,
    };
    if udp.len() < udp_count {
        udp.extend(udp::bind_reuseport(local, udp_count - udp.len()).map_err(bind_err)?);
    }
    if tcp.len() < tcp_count {
        tcp.extend(
            tcp::bind_reuseport(local, tcp_count - tcp.len())
                .await
                .map_err(bind_err)?,
        );
    }
    Ok((udp, tcp))
}

fn merge(mut a: tokio::task::JoinSet<()>, b: tokio::task::JoinSet<()>) -> tokio::task::JoinSet<()> {
    // JoinSets can't be merged; keep b's tasks alive by awaiting them in a
    // task owned by a (aborting a aborts that task, which drops b).
    a.spawn(async move {
        let mut b = b;
        while b.join_next().await.is_some() {}
    });
    a
}

/// Bind `udp_count` UDP sockets and `tcp_count` TCP listeners on
/// `host:port`, all with `SO_REUSEPORT`. An empty host means all
/// interfaces: `[::]` (dual stack), falling back to `0.0.0.0` without IPv6.
/// Parse a listen address, `[fe80::1%eth0]:53` included: `bind` gives
/// IPv6 link-local addresses of an interface with the interface as zone,
/// which becomes the socket's scope id.
fn socket_addr(addr: &str) -> Result<std::net::SocketAddr, String> {
    if let Some((host, port)) = addr.strip_prefix('[').and_then(|a| a.rsplit_once("]:"))
        && let Some((ip, zone)) = host.split_once('%')
    {
        let ip: std::net::Ipv6Addr = ip.parse().map_err(|e| format!("{e}"))?;
        let port: u16 = port.parse().map_err(|e| format!("invalid port {port:?}: {e}"))?;
        let scope = match zone.parse::<u32>() {
            Ok(n) => n,
            Err(_) => if_addrs::get_if_addrs()
                .map_err(|e| e.to_string())?
                .into_iter()
                .find(|i| i.name == zone)
                .and_then(|i| i.index)
                .ok_or_else(|| format!("unknown interface {zone:?}"))?,
        };
        return Ok(std::net::SocketAddrV6::new(ip, port, 0, scope).into());
    }
    addr.parse().map_err(|e| format!("{e}"))
}

async fn bind(
    host: &str,
    port: &str,
    udp_count: usize,
    tcp_count: usize,
) -> Result<(Vec<UdpSocket>, Vec<TcpListener>), StartError> {
    let candidates: Vec<String> = if host.is_empty() {
        vec![format!("[::]:{port}"), format!("0.0.0.0:{port}")]
    } else if host.contains(':') {
        vec![format!("[{host}]:{port}")]
    } else {
        vec![format!("{host}:{port}")]
    };
    let mut last_err = None;
    for addr in &candidates {
        let sa = match socket_addr(addr) {
            Ok(a) => a,
            Err(e) => {
                last_err = Some((addr.clone(), std::io::Error::new(std::io::ErrorKind::InvalidInput, e)));
                continue;
            }
        };
        if sa.port() == 0 && udp_count > 0 && tcp_count > 0 {
            match bind_any_port(sa, udp_count, tcp_count).await {
                Ok(socks) => return Ok(socks),
                Err(e) => {
                    last_err = Some((addr.clone(), e));
                    continue;
                }
            }
        }
        let udp = match if udp_count > 0 {
            udp::bind_reuseport(sa, udp_count)
        } else {
            Ok(Vec::new())
        } {
            Ok(s) => s,
            // the port is taken: don't retry on 0.0.0.0, report it
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                return Err(StartError::Bind {
                    addr: addr.clone(),
                    source: e,
                });
            }
            Err(e) => {
                last_err = Some((addr.clone(), e));
                continue;
            }
        };
        if tcp_count == 0 {
            return Ok((udp, Vec::new()));
        }
        match tcp::bind_reuseport(sa, tcp_count).await {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(e) => last_err = Some((addr.clone(), e)),
        }
    }
    let (addr, source) = last_err.expect("at least one candidate");
    Err(StartError::Bind { addr, source })
}

/// Bind port 0 (any port) for both UDP and TCP: one port for both where
/// possible, unlike CoreDNS, whose `Listen` and `ListenPacket` each pick
/// their own. TCP picks it (Linux takes ports for `bind` from the half of
/// the range that outgoing connections don't use), and UDP joins it, or
/// TCP tries another. A second server can then share both listeners by
/// binding the UDP port this one reports, as CoreDNS's tests do; a port
/// picked by UDP alone may have an outgoing TCP connection on it, or its
/// TIME_WAIT, which makes a TCP listener's bind fail.
async fn bind_any_port(
    sa: std::net::SocketAddr,
    udp_count: usize,
    tcp_count: usize,
) -> std::io::Result<(Vec<UdpSocket>, Vec<TcpListener>)> {
    for _ in 0..16 {
        let tcp = tcp::bind_reuseport(sa, tcp_count).await?;
        let mut at = sa;
        at.set_port(tcp[0].local_addr()?.port());
        match udp::bind_reuseport(at, udp_count) {
            Ok(udp) => return Ok((udp, tcp)),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(e) => return Err(e),
        }
    }
    // a port each, like CoreDNS
    let udp = udp::bind_reuseport(sa, udp_count)?;
    Ok((udp, tcp::bind_reuseport(sa, tcp_count).await?))
}

#[cfg(test)]
mod tests {
    use super::socket_addr;

    #[test]
    fn listen_address_with_zone() {
        assert_eq!(socket_addr("127.0.0.1:53").unwrap().to_string(), "127.0.0.1:53");
        assert_eq!(socket_addr("[::1]:53").unwrap().to_string(), "[::1]:53");
        let std::net::SocketAddr::V6(v6) = socket_addr("[fe80::1%7]:1053").unwrap() else {
            panic!("not IPv6")
        };
        assert_eq!((v6.scope_id(), v6.port()), (7, 1053));
        if let Some(lo) = if_addrs::get_if_addrs().unwrap().into_iter().find(|i| i.name == "lo") {
            let std::net::SocketAddr::V6(v6) = socket_addr("[fe80::1%lo]:53").unwrap() else {
                panic!("not IPv6")
            };
            assert_eq!(Some(v6.scope_id()), lo.index);
        }
        assert!(
            socket_addr("[fe80::1%nosuchif0]:53")
                .unwrap_err()
                .contains("unknown interface")
        );
    }
}
