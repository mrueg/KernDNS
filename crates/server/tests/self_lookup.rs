//! Internal lookups that re-enter the server (`upstream`): a CNAME cycle
//! across zones must be answered, not recursed into until the stack
//! overflows.

use std::net::SocketAddr;
use std::time::Duration;

use kerndns_core::proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use kerndns_core::proto::rr::{Name, RecordType};
use kerndns_core::upstream::MAX_DEPTH;
use kerndns_server::{Instance, Options};
use tokio::net::UdpSocket;

async fn start(corefile: &str) -> Instance {
    Instance::start(corefile, "Corefile", &kerndns_plugins::registry(), &Options::default())
        .await
        .unwrap_or_else(|e| panic!("start: {e}\n{corefile}"))
}

async fn exchange(inst: &Instance, name: &str, qtype: RecordType) -> Message {
    let port = inst.listeners()[0].udp.unwrap().port();
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    let mut m = Message::new(4242, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(&m.to_vec().unwrap(), server).await.unwrap();
    let mut buf = vec![0u8; 65535];
    let n = tokio::time::timeout(Duration::from_secs(6), s.recv(&mut buf))
        .await
        .expect("answer")
        .unwrap();
    Message::from_vec(&buf[..n]).unwrap()
}

/// Two `template` zones whose CNAMEs point at each other: every answer
/// re-resolves the target through the server. The nested lookups stop at
/// the depth limit, like CoreDNS's `upstream.Lookup`; `template` ignores
/// the failed lookup and answers with the CNAMEs it has.
#[tokio::test]
async fn template_cname_cycle_across_zones() {
    let inst = start(
        ".:0 {\n template IN A example.org {\n  answer \"{{ .Name }} 60 IN CNAME b.example.net.\"\n }\n template IN A example.net {\n  answer \"{{ .Name }} 60 IN CNAME a.example.org.\"\n }\n}",
    )
    .await;
    for _ in 0..2 {
        let m = exchange(&inst, "a.example.org.", RecordType::A).await;
        assert_eq!(m.metadata.response_code, ResponseCode::NoError);
        // the client query plus MAX_DEPTH nested lookups, one CNAME each
        assert_eq!(m.answers.len(), usize::from(MAX_DEPTH) + 1, "{:?}", m.answers);
        assert!(m.answers.iter().all(|r| r.record_type() == RecordType::CNAME));
    }
}
