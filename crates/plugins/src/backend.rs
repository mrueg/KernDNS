//! Answer generation for plugins that store "services" rather than zone
//! data (`kubernetes`, `etcd`, `k8s_external`), a port of CoreDNS's
//! `plugin/backend.go`, `plugin/backend_lookup.go` and `plugin/etcd/msg`.
//!
//! A backend returns [`Service`]s for a name; the functions here turn them
//! into A, AAAA, SRV, MX, CNAME, TXT, PTR, NS and SOA records with the same
//! CNAME chasing, deduplication and SRV weighting as CoreDNS.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering;

use kerndns_core::proto::op::{Message, Query, ResponseCode};
use kerndns_core::proto::rr::rdata::{A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT};
use kerndns_core::proto::rr::{DNSClass, Name, RData, Record, RecordType};
use kerndns_core::zones::is_subdomain;
use kerndns_core::{Context, PluginError, Request, ResponseWriter, async_trait};

const MAX_CNAME_CHAIN: usize = 10;
const HOSTMASTER: &str = "hostmaster";

/// A backend record, like `msg.Service`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Service {
    pub host: String,
    pub port: i32,
    pub priority: i32,
    pub weight: i32,
    pub text: String,
    /// Be an MX record; priority becomes the preference.
    pub mail: bool,
    pub ttl: u32,
    pub target_strip: usize,
    pub group: String,
    /// `/c/local/cluster/svc/ns/name[/endpoint]`: the record's own name, reversed.
    pub key: String,
}

/// What `Service::host_type` found in `host`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostType {
    Cname,
    Txt,
    A(std::net::Ipv4Addr),
    Aaaa(std::net::Ipv6Addr),
}

/// Parse an IP like Go's `net.ParseIP`; IPv4-mapped IPv6 counts as IPv4.
pub fn parse_ip(s: &str) -> Option<IpAddr> {
    match s.parse::<IpAddr>().ok()? {
        IpAddr::V6(v6) => Some(v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6))),
        ip => Some(ip),
    }
}

fn fqdn(s: &str) -> String {
    if s.ends_with('.') {
        s.to_string()
    } else {
        format!("{s}.")
    }
}

/// `dnsutil.Join`: labels joined and fully qualified.
pub fn join(parts: &[&str]) -> String {
    let parts: Vec<&str> = parts
        .iter()
        .map(|p| p.trim_end_matches('.'))
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() {
        ".".into()
    } else {
        format!("{}.", parts.join("."))
    }
}

fn name(s: &str) -> Name {
    Name::from_ascii(fqdn(s)).unwrap_or_else(|_| Name::root())
}

fn rr(owner: &str, ttl: u32, data: RData) -> Record {
    let mut r = Record::from_rdata(name(owner), ttl, data);
    r.dns_class = DNSClass::IN;
    r
}

/// Skip the first `n` labels of a target, like `targetStrip`.
fn target_strip(host: &str, n: usize) -> String {
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    if n >= labels.len() {
        return host.to_string();
    }
    fqdn(&labels[n..].join("."))
}

impl Service {
    pub fn host_type(&self) -> HostType {
        match parse_ip(&self.host) {
            None if self.text.is_empty() => HostType::Cname,
            None => HostType::Txt,
            Some(IpAddr::V4(v4)) => HostType::A(v4),
            Some(IpAddr::V6(v6)) => HostType::Aaaa(v6),
        }
    }

    fn target(&self) -> String {
        let host = fqdn(&self.host);
        if self.target_strip > 0 {
            target_strip(&host, self.target_strip)
        } else {
            host
        }
    }

    pub fn new_srv(&self, owner: &str, weight: u16) -> Record {
        let srv = SRV::new(self.priority as u16, weight, self.port as u16, name(&self.target()));
        rr(owner, self.ttl, RData::SRV(srv))
    }

    pub fn new_mx(&self, owner: &str) -> Record {
        rr(
            owner,
            self.ttl,
            RData::MX(MX::new(self.priority as u16, name(&self.target()))),
        )
    }

    pub fn new_a(&self, owner: &str, ip: std::net::Ipv4Addr) -> Record {
        rr(owner, self.ttl, RData::A(A(ip)))
    }

    pub fn new_aaaa(&self, owner: &str, ip: std::net::Ipv6Addr) -> Record {
        rr(owner, self.ttl, RData::AAAA(AAAA(ip)))
    }

    pub fn new_cname(&self, owner: &str, target: &str) -> Record {
        rr(owner, self.ttl, RData::CNAME(CNAME(name(target))))
    }

    pub fn new_txt(&self, owner: &str) -> Record {
        rr(
            owner,
            self.ttl,
            RData::TXT(TXT::try_new(split255(&self.text).into_iter()).expect("chunks of at most 255 bytes")),
        )
    }

    pub fn new_ptr(&self, owner: &str, target: &str) -> Record {
        rr(owner, self.ttl, RData::PTR(PTR(name(target))))
    }

    pub fn new_ns(&self, owner: &str) -> Record {
        rr(owner, self.ttl, RData::NS(NS(name(&self.target()))))
    }
}

/// `split255`: TXT strings of at most 255 bytes. Like CoreDNS, a text whose
/// length is a non-zero multiple of 255 gets an empty string at the end.
pub fn split255(s: &str) -> Vec<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() < 255 {
        return vec![b.to_vec()];
    }
    let mut v: Vec<Vec<u8>> = b.chunks(255).map(<[u8]>::to_vec).collect();
    if b.len().is_multiple_of(255) {
        v.push(Vec::new());
    }
    v
}

/// `msg.Path`: `/prefix/` + the labels of `s` in reverse order.
pub fn path(s: &str, prefix: &str) -> String {
    let mut labels: Vec<&str> = s.trim_end_matches('.').split('.').filter(|l| !l.is_empty()).collect();
    labels.reverse();
    let mut p = format!("/{prefix}");
    for l in labels {
        p.push('/');
        p.push_str(l);
    }
    p
}

/// `msg.Domain`: the name a key stands for.
pub fn domain(key: &str) -> String {
    let mut l: Vec<&str> = key.split('/').collect();
    if l.last() == Some(&"") {
        l.pop();
    }
    if l.len() < 2 {
        return ".".into();
    }
    // drop the leading "" and the prefix, reverse the rest
    let mut labels: Vec<&str> = l[2..].to_vec();
    labels.reverse();
    join(&labels)
}

/// `Name.Matches`: `child` is `n` or below it (case-insensitive).
fn name_matches(n: &str, child: &str) -> bool {
    is_subdomain(&n.to_ascii_lowercase(), &child.to_ascii_lowercase())
}

/// Errors from a backend; name errors become NXDOMAIN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendError {
    /// No such name (`errNoItems`, `errNsNotExposed`, `errInvalidRequest`, ...).
    NameError(&'static str),
    Other(String),
}

impl std::fmt::Display for BackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BackendError::NameError(s) => f.write_str(s),
            BackendError::Other(s) => f.write_str(s),
        }
    }
}

/// The request as a backend sees it: possibly with a rewritten question,
/// and the matched zone in the query's case (`request.Request` + `Zone`).
#[derive(Clone)]
pub struct State {
    pub req: Request,
    pub zone: String,
    qname: String,
    name: String,
}

impl State {
    pub fn new(req: Request, zone: String) -> Self {
        let qname = req.qname().to_ascii();
        let name = req.name();
        Self { req, zone, qname, name }
    }

    /// The query name as sent.
    pub fn qname(&self) -> String {
        self.qname.clone()
    }

    /// The query name, lowercase.
    pub fn name(&self) -> String {
        self.name.clone()
    }

    pub fn name_ref(&self) -> &str {
        &self.name
    }

    pub fn qtype(&self) -> RecordType {
        self.req.qtype()
    }

    /// `NewWithQuestion`: the same request asking `name`/`qtype` (class IN).
    pub fn with_question(&self, qname: &str, qtype: RecordType) -> State {
        let mut req = self.req.clone();
        req.msg.queries = vec![Query::query(name(qname), qtype)];
        State::new(req, self.zone.clone())
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    pub no_apex_fallback: bool,
}

pub type BackendResult<T> = Result<T, BackendError>;

/// `plugin.ServiceBackend`.
#[async_trait]
pub trait ServiceBackend: Send + Sync {
    async fn services(&self, ctx: &Context, st: &State, exact: bool, opt: Options) -> BackendResult<Vec<Service>>;
    async fn reverse(&self, ctx: &Context, st: &State, exact: bool, opt: Options) -> BackendResult<Vec<Service>>;
    /// Resolve a name outside the backend (through the server).
    async fn lookup(&self, ctx: &Context, st: &State, name: &str, qtype: RecordType) -> Option<Message>;
    async fn records(&self, ctx: &Context, st: &State, exact: bool) -> BackendResult<Vec<Service>>;
    fn serial(&self, st: &State) -> u32;
    fn min_ttl(&self, st: &State) -> u32;
}

type Fut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

fn is_duplicate_cname(r: &Record, previous: &[Record]) -> bool {
    let RData::CNAME(c) = &r.data else { return false };
    previous
        .iter()
        .any(|p| matches!(&p.data, RData::CNAME(pc) if pc.0 == c.0))
}

/// `checkForApex`: at the zone apex, ask for `apex.dns.<zone>` first.
async fn check_for_apex(
    b: &dyn ServiceBackend,
    ctx: &Context,
    zone: &str,
    st: &State,
    opt: Options,
) -> BackendResult<Vec<Service>> {
    if st.name() != zone.to_ascii_lowercase() {
        return b.services(ctx, st, false, opt).await;
    }
    let apex = st.with_question(&join(&["apex.dns", zone]), st.qtype());
    match b.services(ctx, &apex, false, opt).await {
        Err(BackendError::NameError(_)) if !opt.no_apex_fallback => b.services(ctx, st, false, opt).await,
        other => other,
    }
}

/// Cross-zone CNAME lookups one client query may make (`maxCnameLookups`).
/// Each re-enters the server, where another backend zone can fan out
/// again; past this the query gets SERVFAIL.
pub const MAX_CNAME_LOOKUPS: u32 = 32;

/// The error a chase returns once [`MAX_CNAME_LOOKUPS`] is used up.
pub const ERR_MAX_CNAME_LOOKUPS: &str = "maximum CNAME lookups exceeded";

impl BackendError {
    fn max_cname_lookups() -> Self {
        BackendError::Other(ERR_MAX_CNAME_LOOKUPS.into())
    }

    pub fn is_max_cname_lookups(&self) -> bool {
        matches!(self, BackendError::Other(s) if s == ERR_MAX_CNAME_LOOKUPS)
    }
}

/// What [`chase`] answers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Want {
    A,
    Aaaa,
    Txt,
}

/// A, AAAA or TXT records with CNAME chasing, like `plugin.A`,
/// `plugin.AAAA` and `plugin.TXT`. Each target is chased once per backend
/// lookup (`cnames`, shared by the in-zone recursion); a target that is
/// already being chased by an outer lookup (an ancestor) is skipped, and
/// cross-zone lookups count against [`MAX_CNAME_LOOKUPS`] for the query.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::collapsible_match)] // dedup inserts read better outside the match guard
fn chase<'a>(
    b: &'a dyn ServiceBackend,
    ctx: &'a Context,
    zone: &'a str,
    st: &'a State,
    previous: Vec<Record>,
    opt: Options,
    want: Want,
    cnames: &'a mut HashSet<String>,
) -> Fut<'a, BackendResult<(Vec<Record>, bool)>> {
    Box::pin(async move {
        let services = if want == Want::Txt {
            b.services(ctx, st, false, opt).await?
        } else {
            check_for_apex(b, ctx, zone, st, opt).await?
        };
        let mut records = Vec::new();
        let mut truncated = false;
        let mut dup: HashSet<String> = HashSet::new();
        // `ctx` with a new lookup count for the query, if it came without
        let mut counted: Option<Context> = None;
        for serv in services {
            match serv.host_type() {
                HostType::Cname => {
                    let host = fqdn(&serv.host);
                    if name_matches(&st.name(), &host) {
                        continue;
                    }
                    let new = serv.new_cname(&st.qname(), &serv.host);
                    if previous.len() > MAX_CNAME_CHAIN || is_duplicate_cname(&new, &previous) {
                        continue;
                    }
                    let target = host.to_ascii_lowercase();
                    if ctx.cname_chase.is_ancestor(&target) {
                        continue;
                    }
                    if counted.is_none() && ctx.cname_chase.lookups.is_none() {
                        let mut c = ctx.clone();
                        c.cname_chase.lookups = Some(Default::default());
                        counted = Some(c);
                    }
                    let cctx = counted.as_ref().unwrap_or(ctx);
                    if !cnames.insert(target.clone()) {
                        continue;
                    }
                    if is_subdomain(&zone.to_ascii_lowercase(), &target) {
                        let st1 = st.with_question(&serv.host, st.qtype());
                        let mut prev = previous.clone();
                        prev.push(new.clone());
                        match chase(b, cctx, zone, &st1, prev, opt, want, cnames).await {
                            Err(e) if e.is_max_cname_lookups() => return Err(e),
                            Ok((next, tc)) => {
                                if !next.is_empty() {
                                    records.push(new);
                                    records.extend(next);
                                }
                                truncated |= tc;
                            }
                            Err(_) => {}
                        }
                        continue;
                    }
                    let lookups = cctx.cname_chase.lookups.clone().unwrap_or_default();
                    if lookups.fetch_add(1, Ordering::Relaxed) >= MAX_CNAME_LOOKUPS {
                        return Err(BackendError::max_cname_lookups());
                    }
                    let mut lctx = cctx.clone();
                    lctx.cname_chase = cctx.cname_chase.with_ancestor(st.name());
                    let m1 = b.lookup(&lctx, st, &host, st.qtype()).await;
                    // a nested lookup used up the rest
                    if lookups.load(Ordering::Relaxed) > MAX_CNAME_LOOKUPS {
                        return Err(BackendError::max_cname_lookups());
                    }
                    let Some(m1) = m1 else {
                        continue;
                    };
                    if want != Want::Txt {
                        truncated |= m1.metadata.truncation;
                    }
                    records.push(new);
                    records.extend(m1.answers);
                }
                HostType::A(ip) if want == Want::A => {
                    if dup.insert(serv.host.clone()) {
                        records.push(serv.new_a(&st.qname(), ip));
                    }
                }
                HostType::Aaaa(ip) if want == Want::Aaaa => {
                    if dup.insert(serv.host.clone()) {
                        records.push(serv.new_aaaa(&st.qname(), ip));
                    }
                }
                HostType::Txt if want == Want::Txt => {
                    if dup.insert(serv.text.clone()) {
                        records.push(serv.new_txt(&st.qname()));
                    }
                }
                _ => {}
            }
        }
        Ok((records, truncated))
    })
}

/// A or AAAA records (with CNAME chasing), like `plugin.A` / `plugin.AAAA`.
pub async fn address(
    b: &dyn ServiceBackend,
    ctx: &Context,
    zone: &str,
    st: &State,
    previous: Vec<Record>,
    opt: Options,
    v6: bool,
) -> BackendResult<(Vec<Record>, bool)> {
    let want = if v6 { Want::Aaaa } else { Want::A };
    chase(b, ctx, zone, st, previous, opt, want, &mut HashSet::new()).await
}

pub async fn a(
    b: &dyn ServiceBackend,
    ctx: &Context,
    zone: &str,
    st: &State,
    opt: Options,
) -> BackendResult<(Vec<Record>, bool)> {
    address(b, ctx, zone, st, Vec::new(), opt, false).await
}

pub async fn aaaa(
    b: &dyn ServiceBackend,
    ctx: &Context,
    zone: &str,
    st: &State,
    opt: Options,
) -> BackendResult<(Vec<Record>, bool)> {
    address(b, ctx, zone, st, Vec::new(), opt, true).await
}

fn new_address(s: &Service, owner: &str, ip: HostType) -> Option<Record> {
    match ip {
        HostType::A(v4) => Some(s.new_a(owner, v4)),
        HostType::Aaaa(v6) => Some(s.new_aaaa(owner, v6)),
        _ => None,
    }
}

/// Addresses of an out-of-zone target, CNAMEs dropped from the AAAA part.
async fn external_addresses(b: &dyn ServiceBackend, ctx: &Context, st: &State, target: &str) -> Vec<Record> {
    let mut extra = Vec::new();
    if let Some(m) = b.lookup(ctx, st, target, RecordType::A).await {
        extra.extend(m.answers);
    }
    if let Some(m) = b.lookup(ctx, st, target, RecordType::AAAA).await {
        extra.extend(m.answers.into_iter().filter(|r| r.record_type() != RecordType::CNAME));
    }
    extra
}

/// SRV records with weights spread per priority, like `plugin.SRV`.
pub async fn srv(
    b: &dyn ServiceBackend,
    ctx: &Context,
    zone: &str,
    st: &State,
    opt: Options,
) -> BackendResult<(Vec<Record>, Vec<Record>)> {
    let services = b.services(ctx, st, false, opt).await?;
    let mut w: HashMap<i32, i32> = HashMap::new();
    for s in &services {
        let weight = if s.weight != 0 { s.weight } else { 100 };
        *w.entry(s.priority).or_insert(0) += weight;
    }
    let (mut records, mut extra) = (Vec::new(), Vec::new());
    let mut dup: HashSet<(String, u16, String)> = HashSet::new();
    let mut lookup: HashSet<String> = HashSet::new();
    for mut s in services {
        if s.port == -1 {
            continue;
        }
        let mut w1 = 100.0 / w[&s.priority] as f64;
        w1 *= if s.weight == 0 { 100.0 } else { s.weight as f64 };
        let weight = (w1.floor() as u16).max(1);
        match s.host_type() {
            HostType::Cname => {
                let r = s.new_srv(&st.qname(), weight);
                let target = match &r.data {
                    RData::SRV(x) => x.target.to_ascii(),
                    _ => unreachable!(),
                };
                records.push(r);
                if !lookup.insert(target.clone()) {
                    continue;
                }
                if !is_subdomain(&zone.to_ascii_lowercase(), &target.to_ascii_lowercase()) {
                    extra.extend(external_addresses(b, ctx, st, &target).await);
                    continue;
                }
                let st1 = st.with_question(&target, RecordType::A);
                if let Ok((addr, _)) = a(b, ctx, zone, &st1, opt).await {
                    extra.extend(addr);
                }
            }
            ht @ (HostType::A(_) | HostType::Aaaa(_)) => {
                let addr = s.host.clone();
                s.host = domain(&s.key);
                let r = s.new_srv(&st.qname(), weight);
                let target = s.target();
                if dup.insert((target.clone(), s.port as u16, String::new())) {
                    records.push(r);
                }
                if dup.insert((target.clone(), 0, addr))
                    && let Some(x) = new_address(&s, &target, ht)
                {
                    extra.push(x);
                }
            }
            HostType::Txt => {}
        }
    }
    Ok((records, extra))
}

/// MX records, like `plugin.MX`.
pub async fn mx(
    b: &dyn ServiceBackend,
    ctx: &Context,
    zone: &str,
    st: &State,
    opt: Options,
) -> BackendResult<(Vec<Record>, Vec<Record>)> {
    let services = b.services(ctx, st, false, opt).await?;
    let (mut records, mut extra) = (Vec::new(), Vec::new());
    let mut dup: HashSet<(String, u16, String)> = HashSet::new();
    let mut lookup: HashSet<String> = HashSet::new();
    for mut s in services {
        if !s.mail {
            continue;
        }
        match s.host_type() {
            HostType::Cname => {
                let r = s.new_mx(&st.qname());
                let target = match &r.data {
                    RData::MX(x) => x.exchange.to_ascii(),
                    _ => unreachable!(),
                };
                records.push(r);
                if !lookup.insert(target.clone()) {
                    continue;
                }
                if !is_subdomain(&zone.to_ascii_lowercase(), &target.to_ascii_lowercase()) {
                    extra.extend(external_addresses(b, ctx, st, &target).await);
                    continue;
                }
                let st1 = st.with_question(&target, RecordType::A);
                if let Ok((addr, _)) = a(b, ctx, zone, &st1, opt).await {
                    extra.extend(addr);
                }
            }
            ht @ (HostType::A(_) | HostType::Aaaa(_)) => {
                let addr = s.host.clone();
                s.host = domain(&s.key);
                let r = s.new_mx(&st.qname());
                let (target, host) = (s.target(), fqdn(&s.host));
                if dup.insert((target.clone(), s.priority as u16, String::new())) {
                    records.push(r);
                }
                if dup.insert((host.clone(), 0, addr))
                    && let Some(x) = new_address(&s, &host, ht)
                {
                    extra.push(x);
                }
            }
            HostType::Txt => {}
        }
    }
    Ok((records, extra))
}

/// A CNAME for the first non-IP service, like `plugin.CNAME`.
pub async fn cname(b: &dyn ServiceBackend, ctx: &Context, st: &State, opt: Options) -> BackendResult<Vec<Record>> {
    let services = b.services(ctx, st, true, opt).await?;
    Ok(match services.first() {
        Some(s) if parse_ip(&s.host).is_none() => vec![s.new_cname(&st.qname(), &s.host)],
        _ => Vec::new(),
    })
}

/// TXT records (with CNAME chasing), like `plugin.TXT`.
pub async fn txt(
    b: &dyn ServiceBackend,
    ctx: &Context,
    zone: &str,
    st: &State,
    previous: Vec<Record>,
    opt: Options,
) -> BackendResult<(Vec<Record>, bool)> {
    chase(b, ctx, zone, st, previous, opt, Want::Txt, &mut HashSet::new()).await
}

/// PTR records, like `plugin.PTR`.
pub async fn ptr(b: &dyn ServiceBackend, ctx: &Context, st: &State, opt: Options) -> BackendResult<Vec<Record>> {
    let services = b.reverse(ctx, st, true, opt).await?;
    let mut dup: HashSet<String> = HashSet::new();
    let mut records = Vec::new();
    for s in services {
        if parse_ip(&s.host).is_none() && dup.insert(s.host.clone()) {
            records.push(s.new_ptr(&st.qname(), &s.host));
        }
    }
    Ok(records)
}

/// NS records for the zone from `ns.dns.<zone>`, like `plugin.NS`.
pub async fn ns(
    b: &dyn ServiceBackend,
    ctx: &Context,
    zone: &str,
    st: &State,
    opt: Options,
) -> BackendResult<(Vec<Record>, Vec<Record>)> {
    let st1 = st.with_question(&join(&["ns.dns.", zone]), st.qtype());
    let services = b.services(ctx, &st1, false, opt).await?;
    let (mut records, mut extra) = (Vec::new(), Vec::new());
    let mut seen: HashSet<String> = HashSet::new();
    for mut s in services {
        match s.host_type() {
            HostType::Cname => {
                return Err(BackendError::Other(format!(
                    "NS record must be an IP address: {}",
                    s.host
                )));
            }
            ht @ (HostType::A(_) | HostType::Aaaa(_)) => {
                s.host = domain(&s.key);
                let r = s.new_ns(&st.qname());
                let target = match &r.data {
                    RData::NS(x) => x.0.to_ascii(),
                    _ => unreachable!(),
                };
                if let Some(x) = new_address(&s, &target, ht) {
                    extra.push(x);
                }
                if seen.insert(target) {
                    records.push(r);
                }
            }
            HostType::Txt => {}
        }
    }
    Ok((records, extra))
}

/// The synthesized SOA, like `plugin.SOA`.
pub fn soa(b: &dyn ServiceBackend, zone: &str, st: &State) -> Vec<Record> {
    let min_ttl = b.min_ttl(st);
    let ttl = min_ttl.min(300);
    let soa = SOA::new(
        name(&join(&["ns.dns", zone])),
        name(&join(&[HOSTMASTER, zone])),
        b.serial(st),
        7200,
        1800,
        86400,
        min_ttl,
    );
    vec![rr(zone, ttl, RData::SOA(soa))]
}

/// Answer with `rcode` and the SOA, like `plugin.BackendError`.
pub async fn backend_error(
    b: &dyn ServiceBackend,
    zone: &str,
    rcode: ResponseCode,
    st: &State,
    w: &mut dyn ResponseWriter,
    plugin: &str,
) -> Result<ResponseCode, PluginError> {
    let mut m = st.req.error_reply(rcode);
    m.metadata.authoritative = true;
    m.authorities = soa(b, zone, st);
    w.write_msg(m)
        .await
        .map_err(|e| PluginError::servfail(plugin, e.to_string()))?;
    Ok(ResponseCode::NoError)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(
            path("svc1.testns.svc.cluster.local.", "c"),
            "/c/local/cluster/svc/testns/svc1"
        );
        assert_eq!(
            domain("/c/local/cluster/svc/testns/svc1/ep-1"),
            "ep-1.svc1.testns.svc.cluster.local."
        );
        assert_eq!(join(&["ns.dns.", "cluster.local."]), "ns.dns.cluster.local.");
        assert_eq!(target_strip("a.b.example.org.", 1), "b.example.org.");
    }

    #[test]
    fn host_types() {
        let s = |h: &str, t: &str| Service {
            host: h.into(),
            text: t.into(),
            ..Default::default()
        };
        assert_eq!(s("10.0.0.1", "").host_type(), HostType::A("10.0.0.1".parse().unwrap()));
        assert_eq!(
            s("::ffff:10.0.0.1", "").host_type(),
            HostType::A("10.0.0.1".parse().unwrap())
        );
        assert!(matches!(s("1234:abcd::1", "").host_type(), HostType::Aaaa(_)));
        assert_eq!(s("example.org", "").host_type(), HostType::Cname);
        assert_eq!(s("", "hello").host_type(), HostType::Txt);
    }

    /// CNAME chasing, like CoreDNS's `backend_lookup_test.go` cases for
    /// repeated, converging and cyclic targets and the lookup budget.
    mod chase {
        use std::sync::Mutex;

        use kerndns_core::Protocol;
        use kerndns_core::proto::op::{MessageType, OpCode};

        use super::*;

        type ServicesFn = fn(&str, RecordType) -> BackendResult<Vec<Service>>;
        type LookupFn = for<'a> fn(&'a Mock, &'a Context, &'a str, RecordType) -> Fut<'a, Option<Message>>;

        struct Mock {
            services: ServicesFn,
            lookup: LookupFn,
            /// `services` calls per name
            backend_calls: Mutex<HashMap<String, usize>>,
            /// `lookup` calls per name
            lookups: Mutex<HashMap<String, usize>>,
            cache: Mutex<HashMap<String, Message>>,
        }

        fn mock(services: ServicesFn, lookup: LookupFn) -> Mock {
            Mock {
                services,
                lookup,
                backend_calls: Default::default(),
                lookups: Default::default(),
                cache: Default::default(),
            }
        }

        fn count(m: &Mutex<HashMap<String, usize>>, name: &str) -> usize {
            m.lock().unwrap().get(name).copied().unwrap_or(0)
        }

        #[async_trait]
        impl ServiceBackend for Mock {
            async fn services(&self, _: &Context, st: &State, _: bool, _: Options) -> BackendResult<Vec<Service>> {
                *self.backend_calls.lock().unwrap().entry(st.name()).or_default() += 1;
                (self.services)(&st.name(), st.qtype())
            }
            async fn reverse(&self, _: &Context, _: &State, _: bool, _: Options) -> BackendResult<Vec<Service>> {
                Ok(Vec::new())
            }
            async fn lookup(&self, ctx: &Context, _: &State, name: &str, qtype: RecordType) -> Option<Message> {
                *self.lookups.lock().unwrap().entry(name.to_string()).or_default() += 1;
                (self.lookup)(self, ctx, name, qtype).await
            }
            async fn records(&self, _: &Context, _: &State, _: bool) -> BackendResult<Vec<Service>> {
                Ok(Vec::new())
            }
            fn serial(&self, _: &State) -> u32 {
                0
            }
            fn min_ttl(&self, _: &State) -> u32 {
                30
            }
        }

        fn state(qname: &str, qtype: RecordType, zone: &str) -> State {
            let mut m = Message::new(1, MessageType::Query, OpCode::Query);
            m.add_query(Query::query(name(qname), qtype));
            let req = Request::new(
                m,
                "127.0.0.1:53".parse().unwrap(),
                "127.0.0.1:4000".parse().unwrap(),
                Protocol::Udp,
            );
            State::new(req, zone.into())
        }

        /// `A`, `AAAA` or `TXT` for `qname` in `zone`.
        async fn resolve(
            b: &dyn ServiceBackend,
            ctx: &Context,
            zone: &str,
            qname: &str,
            qtype: RecordType,
        ) -> BackendResult<Vec<Record>> {
            let st = state(qname, qtype, zone);
            let r = match qtype {
                RecordType::A => a(b, ctx, zone, &st, Options::default()).await,
                RecordType::AAAA => aaaa(b, ctx, zone, &st, Options::default()).await,
                _ => txt(b, ctx, zone, &st, Vec::new(), Options::default()).await,
            };
            r.map(|(records, _)| records)
        }

        fn reply(name: &str, qtype: RecordType, answers: Vec<Record>) -> Message {
            let mut m = Message::new(1, MessageType::Response, OpCode::Query);
            m.add_query(Query::query(self::name(name), qtype));
            m.answers = answers;
            m
        }

        fn host(h: &str) -> Service {
            Service {
                host: h.into(),
                ..Default::default()
            }
        }

        /// The data of the last name in a chain.
        fn leaf(qtype: RecordType) -> Vec<Service> {
            match qtype {
                RecordType::A => vec![host("10.0.0.1")],
                RecordType::AAAA => vec![host("2001:db8::1")],
                _ => vec![Service {
                    text: "hello".into(),
                    ..Default::default()
                }],
            }
        }

        fn not_found() -> BackendResult<Vec<Service>> {
            Err(BackendError::NameError("not found"))
        }

        fn lookup_empty<'a>(_: &'a Mock, _: &'a Context, name: &'a str, qtype: RecordType) -> Fut<'a, Option<Message>> {
            Box::pin(async move { Some(reply(name, qtype, Vec::new())) })
        }

        fn lookup_fails<'a>(_: &'a Mock, _: &'a Context, _: &'a str, _: RecordType) -> Fut<'a, Option<Message>> {
            Box::pin(async { None })
        }

        const QTYPES: [RecordType; 3] = [RecordType::A, RecordType::AAAA, RecordType::TXT];

        /// TestCNAMETargetsChasedOnce: a target listed many times (once per
        /// endpoint address, say) is chased once, in the zone and outside.
        #[tokio::test]
        async fn targets_chased_once() {
            fn services(name: &str, qtype: RecordType) -> BackendResult<Vec<Service>> {
                match name {
                    "a.example.org." => Ok((0..50)
                        .flat_map(|_| [host("b.example.org"), host("ext.example.com")])
                        .collect()),
                    "b.example.org." if qtype == RecordType::TXT => Ok(leaf(qtype)),
                    "b.example.org." => Ok(vec![host("10.0.0.1"), host("2001:db8::1")]),
                    _ => not_found(),
                }
            }
            for qtype in QTYPES {
                let b = mock(services, lookup_empty);
                let ctx = Context::new(".", "dns://:53");
                let records = resolve(&b, &ctx, "example.org.", "a.example.org.", qtype)
                    .await
                    .unwrap();
                assert_eq!(count(&b.lookups, "ext.example.com."), 1, "{qtype}");
                assert_eq!(count(&b.backend_calls, "b.example.org."), 1, "{qtype}");
                let cnames = records.iter().filter(|r| r.record_type() == RecordType::CNAME).count();
                // one to b (and its data), one to ext (an empty answer here)
                assert_eq!(cnames, 2, "{qtype}: {records:?}");
            }
        }

        /// TestCNAMETargetsChasedOnceAcrossRecursion: converging in-zone
        /// paths chase the shared target once.
        #[tokio::test]
        async fn targets_chased_once_across_recursion() {
            fn services(name: &str, qtype: RecordType) -> BackendResult<Vec<Service>> {
                match name {
                    "a.example.org." => Ok(vec![host("b.example.org"), host("c.example.org")]),
                    "b.example.org." | "c.example.org." => Ok(vec![host("d.example.org")]),
                    "d.example.org." => Ok(leaf(qtype)),
                    _ => not_found(),
                }
            }
            for qtype in QTYPES {
                let b = mock(services, lookup_fails);
                let ctx = Context::new(".", "dns://:53");
                resolve(&b, &ctx, "example.org.", "a.example.org.", qtype)
                    .await
                    .unwrap();
                assert_eq!(count(&b.backend_calls, "d.example.org."), 1, "{qtype}");
                assert!(b.lookups.lock().unwrap().is_empty(), "{qtype}");
            }
        }

        /// The backend in a server (with a cache): a lookup resolves the
        /// name in its zone, `example.org.` or `example.net.`.
        fn lookup_cached<'a>(
            b: &'a Mock,
            ctx: &'a Context,
            name: &'a str,
            qtype: RecordType,
        ) -> Fut<'a, Option<Message>> {
            Box::pin(async move {
                if let Some(m) = b.cache.lock().unwrap().get(name) {
                    return Some(m.clone());
                }
                let zone = if name.ends_with(".example.net.") {
                    "example.net."
                } else {
                    "example.org."
                };
                let records = resolve(b, ctx, zone, name, qtype).await.ok()?;
                let m = reply(name, qtype, records);
                b.cache.lock().unwrap().insert(name.to_string(), m.clone());
                Some(m)
            })
        }

        /// A wildcard whose services share CNAME targets (the etcd
        /// difftest's `*.other.test.` and `*.cname.test.`): each target is
        /// chased once, so no record is repeated and a path converging on
        /// a chased target is left out. CoreDNS v1.15.0 repeated the
        /// CNAME and its data for every service; CoreDNS master answers as
        /// here.
        #[tokio::test]
        async fn wildcard_answer_has_no_repeats() {
            fn services(name: &str, qtype: RecordType) -> BackendResult<Vec<Service>> {
                match name {
                    "*.other.test." => Ok(vec![
                        host("www.example.org"),
                        host("www.example.org"),
                        host("c1.other.test"),
                        host("c1.other.test"),
                        host("c2.other.test"),
                    ]),
                    "c1.other.test." => Ok(vec![host("c2.other.test")]),
                    "c2.other.test." | "www.example.org." => Ok(leaf(qtype)),
                    _ => not_found(),
                }
            }
            for qtype in QTYPES {
                let b = mock(services, lookup_cached);
                let ctx = Context::new(".", "dns://:53");
                let records = resolve(&b, &ctx, "other.test.", "*.other.test.", qtype).await.unwrap();
                let got: Vec<(String, RecordType)> =
                    records.iter().map(|r| (r.name.to_string(), r.record_type())).collect();
                let want = [
                    ("*.other.test.", RecordType::CNAME),
                    ("www.example.org.", qtype),
                    ("*.other.test.", RecordType::CNAME),
                    ("c1.other.test.", RecordType::CNAME),
                    ("c2.other.test.", qtype),
                ]
                .map(|(n, t)| (n.to_string(), t));
                assert_eq!(got, want, "{qtype}: {records:?}");
                let mut seen = HashSet::new();
                assert!(
                    records.iter().all(|r| seen.insert(r.to_string())),
                    "{qtype}: {records:?}"
                );
                assert_eq!(count(&b.lookups, "www.example.org."), 1, "{qtype}");
                assert_eq!(count(&b.backend_calls, "c2.other.test."), 1, "{qtype}");
            }
        }

        /// TestCNAMETargetsAreScopedToBackendEntry: the targets chased so far
        /// don't carry into a lookup, so each answer there is complete (and
        /// fit for a cache).
        #[tokio::test]
        async fn targets_are_scoped_to_backend_entry() {
            fn services(name: &str, qtype: RecordType) -> BackendResult<Vec<Service>> {
                match name {
                    "a.example.org." => Ok(vec![host("b.example.net"), host("c.example.net")]),
                    "b.example.net." | "c.example.net." => Ok(vec![host("d.example.org")]),
                    "d.example.org." => Ok(leaf(qtype)),
                    _ => not_found(),
                }
            }
            for qtype in QTYPES {
                let b = mock(services, lookup_cached);
                let ctx = Context::new(".", "dns://:53");
                let records = resolve(&b, &ctx, "example.org.", "a.example.org.", qtype)
                    .await
                    .unwrap();
                assert_eq!(records.len(), 6, "{qtype}: both branches: {records:?}");
                assert_eq!(count(&b.lookups, "d.example.org."), 2, "{qtype}");
                let cache = b.cache.lock().unwrap();
                let c = &cache["c.example.net."].answers;
                assert_eq!(c.len(), 2, "{qtype}: {c:?}");
                assert_eq!(c[0].record_type(), RecordType::CNAME, "{qtype}");
                assert_eq!(c[1].record_type(), qtype, "{qtype}");
            }
        }

        /// A target that leads back to a name being chased by an outer
        /// lookup is not looked up again.
        #[tokio::test]
        async fn ancestors_are_skipped() {
            fn services(name: &str, _: RecordType) -> BackendResult<Vec<Service>> {
                match name {
                    "a.example.org." => Ok(vec![host("b.example.net")]),
                    "b.example.net." => Ok(vec![host("A.example.org")]),
                    _ => not_found(),
                }
            }
            for qtype in QTYPES {
                let b = mock(services, lookup_cached);
                let ctx = Context::new(".", "dns://:53");
                let records = resolve(&b, &ctx, "example.org.", "a.example.org.", qtype)
                    .await
                    .unwrap();
                assert_eq!(count(&b.lookups, "b.example.net."), 1, "{qtype}");
                assert_eq!(count(&b.lookups, "A.example.org."), 0, "{qtype}");
                assert_eq!(records.len(), 1, "{qtype}: {records:?}");
            }
        }

        fn targets(zone: &str, from: u32, n: u32) -> Vec<Service> {
            (from..from + n).map(|i| host(&format!("target{i}.{zone}"))).collect()
        }

        fn total(b: &Mock) -> usize {
            b.lookups.lock().unwrap().values().sum()
        }

        /// TestCNAMECrossZoneLookupBudget
        #[tokio::test]
        async fn cross_zone_lookup_budget() {
            fn services(_: &str, _: RecordType) -> BackendResult<Vec<Service>> {
                Ok(targets("example.net", 0, MAX_CNAME_LOOKUPS + 1))
            }
            for qtype in QTYPES {
                let b = mock(services, lookup_empty);
                let ctx = Context::new(".", "dns://:53");
                let err = resolve(&b, &ctx, "example.org.", "a.example.org.", qtype)
                    .await
                    .unwrap_err();
                assert!(err.is_max_cname_lookups(), "{qtype}: {err}");
                assert_eq!(total(&b), MAX_CNAME_LOOKUPS as usize, "{qtype}");
            }
        }

        /// TestCNAMECrossZoneNestedLookupBudget: a lookup that uses up the
        /// rest fails the outer query too.
        #[tokio::test]
        async fn cross_zone_nested_lookup_budget() {
            fn services(name: &str, _: RecordType) -> BackendResult<Vec<Service>> {
                if name == "a.example.org." {
                    return Ok(vec![host("nested.example.net")]);
                }
                Ok(targets("example.com", 0, MAX_CNAME_LOOKUPS))
            }
            fn lookup<'a>(b: &'a Mock, ctx: &'a Context, name: &'a str, qtype: RecordType) -> Fut<'a, Option<Message>> {
                Box::pin(async move {
                    if name != "nested.example.net." {
                        return Some(reply(name, qtype, Vec::new()));
                    }
                    match resolve(b, ctx, "example.net.", name, qtype).await {
                        Err(e) if e.is_max_cname_lookups() => {
                            let mut m = reply(name, qtype, Vec::new());
                            m.metadata.response_code = ResponseCode::ServFail;
                            Some(m)
                        }
                        r => Some(reply(name, qtype, r.ok()?)),
                    }
                })
            }
            for qtype in QTYPES {
                let b = mock(services, lookup);
                let ctx = Context::new(".", "dns://:53");
                let err = resolve(&b, &ctx, "example.org.", "a.example.org.", qtype)
                    .await
                    .unwrap_err();
                assert!(err.is_max_cname_lookups(), "{qtype}: {err}");
            }
        }

        /// TestCNAMECrossZoneLookupBudgetAcrossInZoneRecursion
        #[tokio::test]
        async fn cross_zone_lookup_budget_across_in_zone_recursion() {
            fn services(name: &str, _: RecordType) -> BackendResult<Vec<Service>> {
                let half = MAX_CNAME_LOOKUPS / 2;
                match name {
                    "a.example.org." => Ok(vec![host("b.example.org"), host("c.example.org")]),
                    "b.example.org." => Ok(targets("example.net", 0, half)),
                    "c.example.org." => Ok(targets("example.net", half, half + 1)),
                    _ => not_found(),
                }
            }
            for qtype in QTYPES {
                let b = mock(services, lookup_empty);
                let ctx = Context::new(".", "dns://:53");
                let err = resolve(&b, &ctx, "example.org.", "a.example.org.", qtype)
                    .await
                    .unwrap_err();
                assert!(err.is_max_cname_lookups(), "{qtype}: {err}");
                assert_eq!(total(&b), MAX_CNAME_LOOKUPS as usize, "{qtype}");
            }
        }
    }
}
