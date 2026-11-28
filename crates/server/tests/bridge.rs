//! The Go bridge's upstream lookups and metadata, asynchronous mode (see
//! `bridge_common`).

mod bridge_common;

use bridge_common::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn go_upstream_and_metadata() {
    let Some(inst) = start("bridge-async").await else {
        return;
    };
    out_of_zone_target(&inst).await;
    metadata(&inst).await;
    loops(&inst).await;
    concurrent(&inst).await;
}
