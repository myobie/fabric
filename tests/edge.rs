//! `fabric edge` end to end: HTTP into one node's edge comes out of another
//! node's exposed service, streamed, and only for the right secret.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::Result;
use fabric::{
    config::{FabricConfig, FabricHome, PeerBook},
    daemon::FabricNode,
    edge::{EdgeRoute, new_secret},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

/// An HTTP/1.1 server that answers with the path it was asked for, or, under
/// `/stream`, with two server-sent events a second apart.
async fn run_upstream() -> Result<(SocketAddr, Arc<AtomicUsize>)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let counter = counter.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if socket.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                }
                counter.fetch_add(1, Ordering::SeqCst);
                let head = String::from_utf8_lossy(&head).to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("?").to_string();
                if path.starts_with("/stream") {
                    let _ = socket
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n")
                        .await;
                    for event in ["data: one\n\n", "data: two\n\n"] {
                        let chunk = format!("{:x}\r\n{event}\r\n", event.len());
                        let _ = socket.write_all(chunk.as_bytes()).await;
                        let _ = socket.flush().await;
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    let _ = socket.write_all(b"0\r\n\r\n").await;
                } else {
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{path}",
                        path.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                }
            });
        }
    });
    Ok((addr, hits))
}

async fn get(edge: SocketAddr, path: &str) -> Result<String> {
    let mut socket = TcpStream::connect(edge).await?;
    socket
        .write_all(
            format!("GET {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    let mut response = String::new();
    tokio::time::timeout(
        Duration::from_secs(40),
        socket.read_to_string(&mut response),
    )
    .await??;
    Ok(response)
}

fn free_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_edge_forwards_http_to_a_peers_service_streamed_and_only_with_the_secret() -> Result<()>
{
    let _ = tracing_subscriber::fmt()
        .with_env_filter(std::env::var("EDGE_LOG").unwrap_or_else(|_| "off".into()))
        .try_init();
    let (upstream, hits) = run_upstream().await?;
    let service_dir = TempDir::new()?;
    let edge_dir = TempDir::new()?;
    let service_home = FabricHome::new(service_dir.path());
    let edge_home = FabricHome::new(edge_dir.path());
    service_home.prepare()?;
    edge_home.prepare()?;

    let edge_addr: SocketAddr = (Ipv4Addr::LOCALHOST, free_port()).into();
    let secret = new_secret();
    let mut config = FabricConfig::load(&edge_home)?;
    config.edge_mut().listen = Some(edge_addr);
    config.edge_mut().routes = vec![EdgeRoute {
        name: "web".into(),
        peer: "service".into(),
        service: "web".into(),
        secret: secret.clone(),
    }];
    config.save(&edge_home)?;

    let service = FabricNode::start(service_home.clone()).await?;
    let edge = FabricNode::start(edge_home.clone()).await?;
    service.expose_tcp("web", upstream.to_string()).await?;

    let mut book = PeerBook::load(&service_home)?;
    book.add_with_allow(
        edge.id(),
        Some("edge".into()),
        Some(edge.addr()),
        Some(vec!["dial:web".into()]),
    );
    book.save(&service_home)?;
    service.state().reload_peers().await?;
    let mut book = PeerBook::load(&edge_home)?;
    book.add_with_allow(
        service.id(),
        Some("service".into()),
        Some(service.addr()),
        Some(vec![]),
    );
    book.save(&edge_home)?;
    edge.state().reload_peers().await?;

    let route = format!("/s/{secret}/web");
    let response = get(edge_addr, &format!("{route}/hello?x=1")).await?;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response.ends_with("/hello?x=1"),
        "the path after the route was not forwarded: {response}"
    );

    // The first event arrives before the upstream sends the second one.
    let started = Instant::now();
    let mut socket = TcpStream::connect(edge_addr).await?;
    socket
        .write_all(format!("GET {route}/stream HTTP/1.1\r\nhost: localhost\r\n\r\n").as_bytes())
        .await?;
    let mut seen = String::new();
    let mut buffer = [0u8; 1024];
    while !seen.contains("data: one") {
        let read =
            tokio::time::timeout(Duration::from_secs(10), socket.read(&mut buffer)).await??;
        assert!(read > 0, "stream closed early: {seen}");
        seen.push_str(&String::from_utf8_lossy(&buffer[..read]));
    }
    assert!(!seen.contains("data: two"), "the edge buffered the stream");
    assert!(
        started.elapsed() < Duration::from_millis(900),
        "first event took {:?}",
        started.elapsed()
    );
    drop(socket);

    // A wrong secret, a wrong route, or no route at all reach nothing.
    let before = hits.load(Ordering::SeqCst);
    for path in [
        format!("/s/{}/web/hello", new_secret()),
        format!("/s/{secret}/nope/hello"),
        "/hello".to_string(),
    ] {
        let response = get(edge_addr, &path).await?;
        assert!(response.starts_with("HTTP/1.1 404"), "{path}: {response}");
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        before,
        "a rejected request reached the service"
    );

    // Without the grant, the peer refuses and the edge says so.
    let mut book = PeerBook::load(&service_home)?;
    book.add_with_allow(
        edge.id(),
        Some("edge".into()),
        Some(edge.addr()),
        Some(vec![]),
    );
    book.save(&service_home)?;
    service.state().reload_peers().await?;
    let response = get(edge_addr, &format!("{route}/hello")).await?;
    assert!(
        response.starts_with("HTTP/1.1 503") || response.starts_with("HTTP/1.1 502"),
        "{response}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), before);

    edge.shutdown().await?;
    service.shutdown().await?;
    Ok(())
}
