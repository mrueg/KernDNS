//! CNAME targets that lead back to themselves: `kubernetes` ExternalName
//! Services within a zone and across the plugin's zones (CoreDNS's
//! `externalname_loop_test.go`) and `k8s_external` targets (its
//! `external_test.go`). Each cycle is answered after a bounded number of
//! entries into the plugin chain, and a target is chased once.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use kerndns_core::proto::op::{Message, MessageType, OpCode, Query};
use kerndns_core::proto::rr::{Name, RecordType};
use kerndns_core::upstream::Upstream;
use kerndns_core::{CaptureWriter, Context, Handler, PluginError, Protocol, Request, async_trait};
use kerndns_kubernetes::controller::DnsController;
use kerndns_kubernetes::external::External;
use kerndns_kubernetes::object::{Endpoints, Pod, Service, ServicePort};
use kerndns_kubernetes::{Kubernetes, KubernetesHandler};

struct Fake {
    services: HashMap<String, Vec<Arc<Service>>>,
}

impl DnsController for Fake {
    fn svc_index(&self, idx: &str) -> Vec<Arc<Service>> {
        self.services.get(idx).cloned().unwrap_or_default()
    }
    fn svc_index_reverse(&self, _: &str) -> Vec<Arc<Service>> {
        Vec::new()
    }
    fn svc_ext_index_reverse(&self, _: &str) -> Vec<Arc<Service>> {
        Vec::new()
    }
    fn pod_index(&self, _: &str) -> Vec<Arc<Pod>> {
        Vec::new()
    }
    fn ep_index(&self, _: &str) -> Vec<Arc<Endpoints>> {
        Vec::new()
    }
    fn ep_index_reverse(&self, _: &str) -> Vec<Arc<Endpoints>> {
        Vec::new()
    }
    fn namespace_exists(&self, _: &str) -> bool {
        true
    }
    fn has_synced(&self) -> bool {
        true
    }
    fn modified(&self) -> i64 {
        1
    }
    fn service_list(&self) -> Vec<Arc<Service>> {
        self.services.values().flatten().cloned().collect()
    }
    fn endpoints_list(&self) -> Vec<Arc<Endpoints>> {
        Vec::new()
    }
}

/// The server: every lookup re-enters the plugin chain with the context a
/// nested request gets, and is counted.
struct Server {
    chain: Arc<dyn Handler>,
    calls: AtomicUsize,
}

impl Server {
    fn new(chain: Arc<dyn Handler>) -> Arc<Self> {
        Arc::new(Server {
            chain,
            calls: AtomicUsize::new(0),
        })
    }

    async fn serve(&self, ctx: &mut Context, req: &Request) -> Option<Message> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let mut w = CaptureWriter::new();
        let _ = self.chain.serve_dns(ctx, &mut w, req).await;
        w.msg().cloned()
    }

    /// A client query: the response and how often it entered the chain.
    async fn query(self: &Arc<Self>, qname: &str, qtype: RecordType) -> (Message, usize) {
        self.calls.store(0, Ordering::Relaxed);
        let mut m = Message::new(1, MessageType::Query, OpCode::Query);
        m.add_query(Query::query(Name::from_ascii(qname).unwrap(), qtype));
        let req = Request::new(
            m,
            "127.0.0.1:53".parse().unwrap(),
            "10.240.0.1:40212".parse().unwrap(),
            Protocol::Udp,
        );
        let mut ctx = Context::new(".", "dns://:53");
        ctx.upstream = Some(self.clone());
        let resp = self.serve(&mut ctx, &req).await;
        let resp = resp.unwrap_or_else(|| panic!("{qname} {qtype}: no response written"));
        (resp, self.calls.load(Ordering::Relaxed))
    }
}

#[async_trait]
impl Upstream for Server {
    async fn lookup(
        &self,
        ctx: &Context,
        req: &Request,
        name: &Name,
        qtype: RecordType,
    ) -> Result<Option<Message>, PluginError> {
        let mut r = req.clone();
        r.msg.queries = vec![Query::query(name.clone(), qtype)];
        let mut c = Context::new(".", "dns://:53");
        c.upstream = ctx.upstream.clone();
        c.nest_in(ctx);
        Ok(self.serve(&mut c, &r).await)
    }
}

fn external_name(name: &str, namespace: &str, target: &str) -> (String, Vec<Arc<Service>>) {
    let s = Service {
        name: name.into(),
        namespace: namespace.into(),
        index: format!("{name}.{namespace}"),
        type_: "ExternalName".into(),
        external_name: target.into(),
        ..Default::default()
    };
    (s.index.clone(), vec![Arc::new(s)])
}

#[tokio::test]
async fn external_name_loops_are_bounded() {
    let services = HashMap::from([
        // two-cycle across zones
        external_name("a", "ns1", "b.ns2.svc.other.local."),
        external_name("b", "ns2", "a.ns1.svc.cluster.local."),
        // direct self-reference and a reference to a name below itself
        external_name("c", "ns1", "c.ns1.svc.cluster.local."),
        external_name("d", "ns1", "sub.d.ns1.svc.cluster.local."),
        // three-cycle alternating between the zones
        external_name("e", "ns1", "f.ns2.svc.other.local."),
        external_name("f", "ns2", "g.ns1.svc.cluster.local."),
        external_name("g", "ns1", "e.ns1.svc.cluster.local."),
        // two-cycle inside one zone (in-zone recursion, no lookup)
        external_name("h", "ns1", "i.ns1.svc.cluster.local."),
        external_name("i", "ns1", "h.ns1.svc.cluster.local."),
    ]);
    let k = Kubernetes::new(vec!["cluster.local.".into(), "other.local.".into()]);
    k.set_api(Arc::new(Fake { services }));
    let server = Server::new(Arc::new(KubernetesHandler {
        k: Arc::new(k),
        next: None,
    }));

    let cases = [
        // a -> b (lookup) -> a: a is an ancestor, no second lookup
        ("a.ns1.svc.cluster.local.", 2),
        ("b.ns2.svc.other.local.", 2),
        // x CNAME x and x CNAME y.x never leave the first call
        ("c.ns1.svc.cluster.local.", 1),
        ("d.ns1.svc.cluster.local.", 1),
        // e -> f (lookup) -> g (lookup) -> e: e is an ancestor
        ("e.ns1.svc.cluster.local.", 3),
        // h <-> i stays inside the zone and never re-enters the server
        ("h.ns1.svc.cluster.local.", 1),
    ];
    // TXT is answered only for dns-version.<zone>, never with a target
    for qtype in [RecordType::A, RecordType::AAAA] {
        for (qname, want_calls) in cases {
            let (resp, calls) = server.query(qname, qtype).await;
            assert_eq!(calls, want_calls, "{qname} {qtype}: entries into the plugin chain");
            // a cycle yields at most one CNAME per distinct name in it
            assert!(resp.answers.len() <= 3, "{qname} {qtype}: {:?}", resp.answers);
            assert!(
                resp.answers.iter().all(|r| r.record_type() == RecordType::CNAME),
                "{qname} {qtype}: {:?}",
                resp.answers
            );
        }
    }
}

/// `k8s_external` for `example.com.`, answering from Services (in
/// `testns`) whose external IPs are 50 copies of a name.
fn external(services: &[(&str, &str)]) -> Arc<External> {
    let services = services
        .iter()
        .map(|(name, ip)| {
            let s = Service {
                name: name.to_string(),
                namespace: "testns".into(),
                index: format!("{name}.testns"),
                type_: "ClusterIP".into(),
                cluster_ips: vec!["10.0.0.1".into()],
                external_ips: vec![ip.to_string(); 50],
                ports: vec![ServicePort {
                    name: "http".into(),
                    protocol: "TCP".into(),
                    port: 80,
                }],
                ..Default::default()
            };
            (s.index.clone(), vec![Arc::new(s)])
        })
        .collect();
    let k = Kubernetes::new(vec!["cluster.local.".into()]);
    k.set_api(Arc::new(Fake { services }));
    Arc::new(External::new(vec!["example.com.".into()], true, Arc::new(k), None))
}

/// TestExternalCNAMETargetsChasedOnce: a target listed many times is
/// looked up once.
#[tokio::test]
async fn external_cname_targets_chased_once() {
    let server = Server::new(external(&[("svc", "target.example.org")]));
    for qtype in [RecordType::A, RecordType::AAAA] {
        let (resp, calls) = server.query("svc.testns.example.com.", qtype).await;
        // the query and one lookup of the target (which nobody answers)
        assert_eq!(calls, 2, "{qtype}");
        assert_eq!(resp.answers.len(), 1, "{qtype}: {:?}", resp.answers);
    }
}

/// TestExternalCNAMESelfLookupIsBounded: x CNAME x is not looked up.
#[tokio::test]
async fn external_cname_self_lookup_is_bounded() {
    let server = Server::new(external(&[("svc", "svc.testns.example.com")]));
    let (_, calls) = server.query("svc.testns.example.com.", RecordType::A).await;
    assert_eq!(calls, 1);
}

/// TestExternalCNAMEIndirectLoopIsBounded: x -> y -> x stops at the
/// lookup depth limit.
#[tokio::test]
async fn external_cname_indirect_loop_is_bounded() {
    let server = Server::new(external(&[
        ("svc", "other.testns.example.com"),
        ("other", "svc.testns.example.com"),
    ]));
    let (_, calls) = server.query("svc.testns.example.com.", RecordType::A).await;
    // the client query plus MAX_DEPTH nested lookups
    assert_eq!(calls, usize::from(kerndns_core::upstream::MAX_DEPTH) + 1);
}
