//! Resolving a name through the server itself, like CoreDNS's
//! `plugin/pkg/upstream`: `file` uses it for CNAME targets outside its zone.

use std::sync::Arc;
use std::sync::atomic::AtomicU32;

use async_trait::async_trait;
use hickory_proto::op::Message;
use hickory_proto::rr::{Name, RecordType};

use crate::handler::{Context, PluginError};
use crate::request::Request;

/// Plugins chain lookups deeper than this get SERVFAIL (CoreDNS's loop limit).
pub const MAX_LOOP: u8 = 8;

/// Nested internal lookups one client query may cause. Each lookup
/// re-enters the plugin chain, and a plugin that answers with another
/// CNAME re-enters it again; data that leads back to itself (two zones
/// whose CNAMEs point at each other) stops here instead of growing the
/// stack. A deeper lookup fails (SERVFAIL), like CoreDNS's `maxDepth`.
pub const MAX_DEPTH: u8 = 10;

#[async_trait]
pub trait Upstream: Send + Sync {
    /// Ask the server that received `req` for `name`/`qtype` (class IN).
    /// `Ok(None)` means the server wrote no response.
    async fn lookup(
        &self,
        ctx: &Context,
        req: &Request,
        name: &Name,
        qtype: RecordType,
    ) -> Result<Option<Message>, PluginError>;
}

/// Resolve through `ctx.upstream`, or fail if the request didn't come
/// through a server (e.g. in unit tests) or is nested [`MAX_DEPTH`]
/// lookups deep already.
pub async fn lookup(
    ctx: &Context,
    req: &Request,
    name: &Name,
    qtype: RecordType,
) -> Result<Option<Message>, PluginError> {
    if ctx.lookup_depth >= MAX_DEPTH {
        return Err(PluginError::servfail("upstream", "upstream lookup depth exceeded"));
    }
    match &ctx.upstream {
        Some(u) => u.lookup(ctx, req, name, qtype).await,
        None => Err(PluginError::servfail("upstream", "no full server is running")),
    }
}

/// What a backend's CNAME chasing carries across the internal lookups of
/// one client query: the names whose chase led to the lookup and the
/// shared count of cross-zone lookups (see `kerndns_plugins::backend`).
#[derive(Clone, Default)]
pub struct CnameChase {
    pub ancestors: Option<Arc<CnameAncestor>>,
    pub lookups: Option<Arc<AtomicU32>>,
}

/// A name whose CNAME target is being looked up, and the one before it.
pub struct CnameAncestor {
    pub name: String,
    pub parent: Option<Arc<CnameAncestor>>,
}

impl CnameChase {
    /// True if `name` (lowercase, fully qualified) is being chased already.
    pub fn is_ancestor(&self, name: &str) -> bool {
        let mut a = self.ancestors.as_deref();
        while let Some(x) = a {
            if x.name == name {
                return true;
            }
            a = x.parent.as_deref();
        }
        false
    }

    /// This chase with `name` (lowercase, fully qualified) added.
    pub fn with_ancestor(&self, name: String) -> CnameChase {
        CnameChase {
            ancestors: Some(Arc::new(CnameAncestor {
                name,
                parent: self.ancestors.clone(),
            })),
            lookups: self.lookups.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};

    use hickory_proto::op::{MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::rdata::CNAME;
    use hickory_proto::rr::{RData, Record};

    use super::*;
    use crate::handler::{Handler, HandlerResult};
    use crate::request::Protocol;
    use crate::response::{CaptureWriter, ResponseWriter};

    /// Answers every query with a CNAME to the query name itself and asks
    /// the upstream for that target, the way a backend does for a target
    /// that leads back to it (CoreDNS's `upstream_test.go`).
    struct SelfReferencing {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl Handler for SelfReferencing {
        fn name(&self) -> &'static str {
            "selfref"
        }
        async fn serve_dns(&self, ctx: &mut Context, w: &mut dyn ResponseWriter, req: &Request) -> HandlerResult {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let qname = req.qname().clone();
            let mut m = req.reply();
            m.answers = vec![Record::from_rdata(qname.clone(), 5, RData::CNAME(CNAME(qname.clone())))];
            if let Ok(Some(resp)) = lookup(ctx, req, &qname, req.qtype()).await {
                m.answers.extend(resp.answers);
            }
            w.write_msg(m)
                .await
                .map_err(|e| PluginError::servfail("selfref", e.to_string()))?;
            Ok(ResponseCode::NoError)
        }
    }

    /// The server: a lookup re-enters the chain as a nested request.
    struct Server {
        chain: OnceLock<Arc<dyn Handler>>,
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
            let mut w = CaptureWriter::new();
            self.chain.get().unwrap().serve_dns(&mut c, &mut w, &r).await?;
            Ok(w.msg().cloned())
        }
    }

    fn request() -> Request {
        let mut m = Message::new(1, MessageType::Query, OpCode::Query);
        m.add_query(Query::query(Name::from_ascii("x.example.org.").unwrap(), RecordType::A));
        Request::new(
            m,
            "127.0.0.1:53".parse().unwrap(),
            "127.0.0.1:4000".parse().unwrap(),
            Protocol::Udp,
        )
    }

    fn server() -> (Arc<SelfReferencing>, Context) {
        let h = Arc::new(SelfReferencing {
            calls: AtomicUsize::new(0),
        });
        let s = Arc::new(Server { chain: OnceLock::new() });
        let _ = s.chain.set(h.clone());
        let mut ctx = Context::new(".", "dns://:53");
        ctx.upstream = Some(s);
        (h, ctx)
    }

    #[tokio::test]
    async fn lookup_depth_is_bounded() {
        let (h, mut ctx) = server();
        let mut w = CaptureWriter::new();
        h.serve_dns(&mut ctx, &mut w, &request()).await.unwrap();
        // the client query plus MAX_DEPTH nested lookups
        assert_eq!(h.calls.load(Ordering::Relaxed), usize::from(MAX_DEPTH) + 1);
        assert_eq!(w.msg().unwrap().answers.len(), usize::from(MAX_DEPTH) + 1);
    }

    #[tokio::test]
    async fn lookup_fails_at_max_depth() {
        let (h, mut ctx) = server();
        ctx.lookup_depth = MAX_DEPTH;
        let name = Name::from_ascii("y.example.org.").unwrap();
        let err = lookup(&ctx, &request(), &name, RecordType::A).await.unwrap_err();
        assert_eq!(err.rcode, ResponseCode::ServFail);
        assert_eq!(h.calls.load(Ordering::Relaxed), 0);
    }

    /// The depth is not the loop count that `file` and `rewrite` keep.
    #[tokio::test]
    async fn lookup_does_not_use_loop_count() {
        let (h, mut ctx) = server();
        ctx.loop_count = MAX_LOOP + 1;
        let name = Name::from_ascii("y.example.org.").unwrap();
        lookup(&ctx, &request(), &name, RecordType::A).await.unwrap();
        assert_eq!(h.calls.load(Ordering::Relaxed), usize::from(MAX_DEPTH));
    }

    #[tokio::test]
    async fn lookup_without_server() {
        let ctx = Context::new(".", "dns://:53");
        let name = Name::from_ascii("y.example.org.").unwrap();
        assert!(lookup(&ctx, &request(), &name, RecordType::A).await.is_err());
    }
}
