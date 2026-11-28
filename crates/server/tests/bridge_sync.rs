//! The Go bridge's upstream lookups and metadata in synchronous mode
//! (`-bridge.sync`): a lookup re-enters the Rust server, and from there Go
//! again, on the same thread (see `bridge_common`).

mod bridge_common;

use bridge_common::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn go_upstream_and_metadata_sync() {
    kerndns_go_bridge::set_sync(vec!["golookup".into()]);
    let Some(inst) = start("bridge-sync").await else {
        return;
    };
    out_of_zone_target(&inst).await;
    metadata(&inst).await;
    loops(&inst).await;
    concurrent(&inst).await;
}
