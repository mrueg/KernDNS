//! `coredns_plugin_enabled` follows the running configuration, like
//! CoreDNS's prometheus setup: set on startup with the block's view name,
//! reset when a reload starts (so plugins the new configuration drops
//! disappear) and set again when the reload failed. Its own test binary,
//! as the metric is process-wide.

use std::collections::BTreeSet;

use kerndns_core::metrics::PLUGIN_ENABLED;
use kerndns_server::{Instance, Options, load};
use prometheus::core::Collector;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// `server zone view name` of every `coredns_plugin_enabled` series.
fn enabled() -> BTreeSet<String> {
    PLUGIN_ENABLED
        .collect()
        .iter()
        .flat_map(|f| f.get_metric())
        .map(|m| {
            let get = |n: &str| {
                m.get_label()
                    .iter()
                    .find(|l| l.name() == n)
                    .map(|l| l.value().to_string())
                    .unwrap_or_default()
            };
            format!("{} {} {} {}", get("server"), get("zone"), get("view"), get("name"))
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plugin_enabled_follows_reloads() {
    let registry = kerndns_plugins::registry();
    let opts = Options::default();
    let (dns, prom) = (free_port(), free_port());

    let first = format!(
        "example.org:{dns} {{\n bind 127.0.0.1\n view v1 {{\n  expr type() == 'A'\n }}\n prometheus 127.0.0.1:{prom}\n log\n whoami\n}}\n"
    );
    let mut inst = Instance::start_plan(load(&first, "Corefile", &registry, &opts).unwrap())
        .await
        .unwrap();
    let server = format!("dns://127.0.0.1:{dns}");
    let want = |names: &[&str], view: &str| -> BTreeSet<String> {
        names
            .iter()
            .map(|n| format!("{server} example.org. {view} {n}"))
            .collect()
    };
    assert_eq!(enabled(), want(&["log", "prometheus", "view", "whoami"], "v1"));

    // a reload drops `log` and the view
    let second = format!("example.org:{dns} {{\n bind 127.0.0.1\n prometheus 127.0.0.1:{prom}\n whoami\n}}\n");
    inst.reload(load(&second, "Corefile", &registry, &opts).unwrap())
        .await
        .unwrap();
    assert_eq!(enabled(), want(&["prometheus", "whoami"], ""));

    // a failed reload (pprof can't bind) leaves the running set
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let busy_port = busy.local_addr().unwrap().port();
    let failing = format!(
        "example.org:{dns} {{\n bind 127.0.0.1\n prometheus 127.0.0.1:{prom}\n pprof 127.0.0.1:{busy_port}\n log\n whoami\n}}\n"
    );
    inst.reload(load(&failing, "Corefile", &registry, &opts).unwrap())
        .await
        .unwrap_err();
    assert_eq!(enabled(), want(&["prometheus", "whoami"], ""));
    inst.stop().await;
}
