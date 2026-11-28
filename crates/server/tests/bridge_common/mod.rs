//! A Go plugin inside KernDNS's chain (the bridge, with the `golookup`
//! test plugin from go/bridge/testplugins): its `upstream.Lookup` resolves
//! through the Rust server, and its metadata reaches Rust plugins. Shared
//! by `bridge.rs` (asynchronous mode) and `bridge_sync.rs`
//! (`-bridge.sync`).
//!
//! The bridge is built with `go build` (needs Go with cgo); without Go
//! the tests are skipped. `KERNDNS_TEST_BRIDGE` names a library built
//! already.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

use kerndns_core::proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use kerndns_core::proto::rr::{Name, RData, RecordType};
use kerndns_core::upstream::MAX_DEPTH;
use kerndns_server::{Instance, Options};
use tokio::net::UdpSocket;

const PLUGIN: &str = "github.com/kerndns/kerndns/go/bridge/testplugins/golookup";

/// The bridge library with `golookup`, built once per test binary
/// (`name`); `None` without Go.
fn library(name: &str) -> Option<PathBuf> {
    static BUILT: Mutex<Option<Option<PathBuf>>> = Mutex::new(None);
    let mut built = BUILT.lock().unwrap();
    if let Some(b) = &*built {
        return b.clone();
    }
    let lib = match std::env::var_os("KERNDNS_TEST_BRIDGE") {
        Some(p) => Some(PathBuf::from(p)),
        None => build(name),
    };
    *built = Some(lib.clone());
    lib
}

fn build(name: &str) -> Option<PathBuf> {
    if Command::new("go").arg("version").output().is_err() {
        eprintln!("skipped: no Go to build the bridge with");
        return None;
    }
    let bridge = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../go/bridge");
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&out).unwrap();
    // swap in our plugin list (as `cargo xtask build-bridge` would write
    // it) without touching go/bridge/plugins_gen.go
    let generated = out.join("plugins_gen.go");
    std::fs::write(&generated, format!("package main\n\nimport _ \"{PLUGIN}\"\n")).unwrap();
    let overlay = out.join("overlay.json");
    let json = serde_json::json!({
        "Replace": { bridge.join("plugins_gen.go").to_string_lossy(): generated.to_string_lossy() }
    });
    std::fs::write(&overlay, json.to_string()).unwrap();
    let lib = out.join("libkerndns_bridge.so");
    let st = Command::new("go")
        .current_dir(&bridge)
        .env("GOFLAGS", "-mod=mod")
        .args(["build", "-buildmode=c-shared", "-overlay"])
        .arg(&overlay)
        .arg("-o")
        .arg(&lib)
        .arg(".")
        .status()
        .unwrap();
    assert!(st.success(), "building the Go bridge failed");
    Some(lib)
}

/// The test Corefile: Go `golookup` zones whose CNAME targets are in
/// Rust `template` zones, in their own zone and in a Rust zone leading
/// back to Go.
const COREFILE: &str = r#".:0 {
    bind 127.0.0.1
    metadata
    golookup go.test rust.test
    golookup self.test self.test
    golookup x.test y.test
    log
    template IN A rust.test {
        answer "{{ .Name }} 60 IN A 192.0.2.1"
    }
    template IN A y.test {
        answer "{{ .Name }} 60 IN CNAME a.x.test."
    }
    template IN TXT meta.test {
        answer "{{ .Name }} 60 IN TXT {{ .Meta \"golookup/qname\" }} {{ .Meta \"golookup/client\" }}"
    }
}
"#;

/// A server running [`COREFILE`] with `golookup` from the bridge, or
/// `None` without Go.
pub async fn start(name: &str) -> Option<Instance> {
    let lib = library(name)?;
    let bridge = kerndns_go_bridge::Bridge::load(&lib).unwrap();
    let mut registry = kerndns_plugins::registry();
    bridge.register(&mut registry, &[]);
    let inst = Instance::start(COREFILE, "Corefile", &registry, &Options::default())
        .await
        .unwrap_or_else(|e| panic!("start: {e}"));
    Some(inst)
}

pub async fn exchange(inst: &Instance, name: &str, qtype: RecordType) -> Message {
    let port = inst.listeners()[0].udp.unwrap().port();
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    let mut m = Message::new(4242, MessageType::Query, OpCode::Query);
    m.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(&m.to_vec().unwrap(), server).await.unwrap();
    let mut buf = vec![0u8; 65535];
    let n = tokio::time::timeout(Duration::from_secs(10), s.recv(&mut buf))
        .await
        .expect("answer")
        .unwrap();
    Message::from_vec(&buf[..n]).unwrap()
}

/// The TXT records of `section`, their strings joined with spaces.
fn txt(section: &[kerndns_core::proto::rr::Record]) -> Vec<String> {
    section
        .iter()
        .filter_map(|r| match &r.data {
            RData::TXT(t) => Some(
                t.txt_data
                    .iter()
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            _ => None,
        })
        .collect()
}

/// etcd's case: a CNAME target outside the Go plugin's zones gets its
/// address from a Rust zone through the server.
pub async fn out_of_zone_target(inst: &Instance) {
    let m = exchange(inst, "a.go.test.", RecordType::A).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    let got: Vec<String> = m.answers.iter().map(|r| r.to_string()).collect();
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(got[0].contains("CNAME") && got[0].contains("a.rust.test."), "{got:?}");
    assert!(
        got[1].starts_with("a.rust.test.") && got[1].contains("192.0.2.1"),
        "{got:?}"
    );
}

/// Metadata a Go plugin sets while serving and as a provider reaches the
/// Rust plugins after it; metadata a Rust plugin sets there reaches the
/// Go plugin when its call to next returns.
pub async fn metadata(inst: &Instance) {
    let m = exchange(inst, "meta.test.", RecordType::TXT).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    assert_eq!(txt(&m.answers), vec!["meta.test. 127.0.0.1"]);

    let m = exchange(inst, "b.rust.test.", RecordType::A).await;
    assert_eq!(m.answers.len(), 1, "{:?}", m.answers);
    // log (Rust, after golookup) sets log/type when it sees the response
    assert_eq!(txt(&m.additionals), vec!["NOERROR"]);
}

/// Lookups that lead back to where they started, within Go
/// (Go -> Rust server -> the same Go plugin) and across both languages
/// (Go -> Rust `template` -> Go): the nesting limit stops them, and the
/// client gets the CNAMEs found so far.
pub async fn loops(inst: &Instance) {
    for name in ["a.self.test.", "a.x.test."] {
        for _ in 0..2 {
            let m = exchange(inst, name, RecordType::A).await;
            assert_eq!(m.metadata.response_code, ResponseCode::NoError, "{name}");
            // the client query plus MAX_DEPTH nested lookups, one CNAME each
            assert_eq!(m.answers.len(), usize::from(MAX_DEPTH) + 1, "{name}: {:?}", m.answers);
            assert!(m.answers.iter().all(|r| r.record_type() == RecordType::CNAME));
        }
    }
}

/// The above at once, so lookups of many requests interleave.
pub async fn concurrent(inst: &Instance) {
    let mut set = Vec::new();
    for i in 0..8 {
        let name = ["a.go.test.", "a.self.test.", "a.x.test.", "meta.test."][i % 4];
        let qtype = if name == "meta.test." {
            RecordType::TXT
        } else {
            RecordType::A
        };
        set.push(exchange(inst, name, qtype));
    }
    for m in futures_util::future::join_all(set).await {
        assert_eq!(m.metadata.response_code, ResponseCode::NoError);
        assert!(!m.answers.is_empty());
    }
}
