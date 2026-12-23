//! #640: the metrics accept loop must stop when its shutdown sender is
//! dropped (instead of spinning a CPU core) and must react to shutdown even
//! while every connection slot is held by a slow client.
#![cfg(feature = "metrics")]

use std::{net::SocketAddr, time::Duration};

use tokio::{net::TcpStream, sync::watch, time::Instant};

/// More than the server's connection limit (64).
const MORE_THAN_MAX_CONNECTIONS: usize = 80;

/// Whether the listener on `addr` is closed (connections refused) within
/// `within`. A connection that succeeds is dropped straight away.
async fn listener_closes(addr: SocketAddr, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    loop {
        match tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr)).await {
            Ok(Err(_)) => return true,
            Ok(Ok(_)) | Err(_) => {}
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn healthz(addr: SocketAddr) -> reqwest::StatusCode {
    reqwest::get(format!("http://{addr}/healthz"))
        .await
        .expect("GET /healthz")
        .status()
}

#[tokio::test]
async fn dropped_shutdown_sender_stops_the_server() {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let addr = txwatch_poller::serve_metrics("127.0.0.1:0".parse().unwrap(), shutdown_rx)
        .await
        .expect("start metrics endpoint");
    assert_eq!(healthz(addr).await, reqwest::StatusCode::OK);

    drop(shutdown_tx);

    assert!(
        listener_closes(addr, Duration::from_secs(5)).await,
        "metrics listener kept running after its shutdown sender was dropped"
    );
}

#[tokio::test]
async fn shutdown_is_prompt_at_the_connection_limit() {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let addr = txwatch_poller::serve_metrics("127.0.0.1:0".parse().unwrap(), shutdown_rx)
        .await
        .expect("start metrics endpoint");

    // Slow clients that connect and never send a request hold every slot
    // until the 10 s header-read timeout.
    let mut idle = Vec::new();
    for _ in 0..MORE_THAN_MAX_CONNECTIONS {
        idle.push(TcpStream::connect(addr).await.expect("connect"));
    }
    // Let the accept loop hand out every permit and wait for another.
    tokio::time::sleep(Duration::from_millis(300)).await;

    shutdown_tx.send(true).unwrap();

    // Well under the header-read timeout the old loop waited for.
    assert!(
        listener_closes(addr, Duration::from_secs(5)).await,
        "metrics listener ignored shutdown while all connection slots were busy"
    );
    drop(idle);
}

#[tokio::test]
async fn server_keeps_running_while_the_sender_is_alive() {
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let addr = txwatch_poller::serve_metrics("127.0.0.1:0".parse().unwrap(), shutdown_rx)
        .await
        .expect("start metrics endpoint");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(healthz(addr).await, reqwest::StatusCode::OK);
}
