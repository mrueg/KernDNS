//! A plugin that panics: the server recovers, answers SERVFAIL and logs
//! `[ERROR] Recovered from panic in server: "dns://:PORT" MSG`, followed
//! by the stack with `errors { stacktrace }` (`Server.ServeDNS`).
//!
//! The log goes to stdout, so each case runs this test binary again with
//! `KERNDNS_PANIC_CHILD` set and reads its output.

use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use kerndns_core::proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use kerndns_core::proto::rr::{Name, RecordType};
use kerndns_core::{
    Context, Controller, Handler, HandlerResult, PluginFactory, Request, ResponseWriter, SetupError, async_trait,
};
use kerndns_server::{Instance, Options};

/// Registered as `whoami`, so it has a place in the plugin order.
struct Panics;

struct PanicHandler;

#[inline(never)]
fn panicking_plugin_serve() -> ! {
    panic!("plugin went wrong");
}

#[async_trait]
impl Handler for PanicHandler {
    fn name(&self) -> &'static str {
        "whoami"
    }

    async fn serve_dns(&self, _: &mut Context, _: &mut dyn ResponseWriter, _: &Request) -> HandlerResult {
        panicking_plugin_serve()
    }
}

impl PluginFactory for Panics {
    fn name(&self) -> &'static str {
        "whoami"
    }

    fn setup(&self, c: &mut Controller<'_>) -> Result<(), SetupError> {
        while c.next() {}
        c.add_plugin(|_| Arc::new(PanicHandler));
        Ok(())
    }
}

async fn child(corefile: &str) {
    let mut registry = kerndns_plugins::registry();
    registry.register(Panics);
    let inst = Instance::start(corefile, "Corefile", &registry, &Options::default())
        .await
        .unwrap_or_else(|e| panic!("start: {e}"));
    let port = inst.listeners()[0].udp.unwrap().port();
    let mut m = Message::new(4242, MessageType::Query, OpCode::Query);
    m.add_query(Query::query(Name::from_ascii("example.org.").unwrap(), RecordType::A));
    let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(&m.to_vec().unwrap(), SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), s.recv(&mut buf))
        .await
        .expect("answer")
        .unwrap();
    let rcode = Message::from_vec(&buf[..n]).unwrap().metadata.response_code;
    assert_eq!(rcode, ResponseCode::ServFail);
    println!("CHILD DONE");
}

/// Run `case` in a child process with `corefile`; its stdout.
fn run_child(case: &str, corefile: &str) -> String {
    let out = Command::new(std::env::current_exe().unwrap())
        .args([case, "--exact", "--nocapture", "--test-threads=1"])
        .env("KERNDNS_PANIC_CHILD", corefile)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success() && stdout.contains("CHILD DONE"),
        "child failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
}

/// The `Recovered from panic` line and the lines after it.
fn recovered(stdout: &str) -> (String, String) {
    let i = stdout.find("[ERROR] Recovered from panic").expect("recovered line");
    let rest = &stdout[i..];
    let (line, after) = rest.split_once('\n').unwrap();
    (line.to_string(), after.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovered_panic_without_stacktrace() {
    if let Ok(corefile) = std::env::var("KERNDNS_PANIC_CHILD") {
        return child(&corefile).await;
    }
    let out = run_child("recovered_panic_without_stacktrace", ".:0 {\n errors\n whoami\n}\n");
    let (line, after) = recovered(&out);
    assert!(
        line.starts_with("[ERROR] Recovered from panic in server: \"dns://:") && line.ends_with("\" plugin went wrong"),
        "{line}"
    );
    assert!(!after.contains("panicking_plugin_serve"), "{out}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovered_panic_with_stacktrace() {
    if let Ok(corefile) = std::env::var("KERNDNS_PANIC_CHILD") {
        return child(&corefile).await;
    }
    let out = run_child(
        "recovered_panic_with_stacktrace",
        ".:0 {\n errors {\n  stacktrace\n }\n whoami\n}\n",
    );
    let (line, after) = recovered(&out);
    assert!(line.ends_with("\" plugin went wrong"), "{line}");
    let trace = after.split("CHILD DONE").next().unwrap();
    assert!(trace.contains("panicking_plugin_serve"), "{out}");
}
