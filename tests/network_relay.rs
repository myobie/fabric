//! A daemon reaches a relay the way a cloud sandbox has to: a custom relay,
//! through an HTTP CONNECT proxy, trusting a certificate authority the web's
//! roots do not include. See src/network.rs.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::Result;
use fabric::{
    config::{FabricConfig, FabricHome},
    daemon::FabricNode,
    network::Proxy,
};
use iroh_relay::server::{CertConfig, QuicConfig, RelayConfig, Server, ServerConfig, TlsConfig};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

/// A minimal HTTP CONNECT proxy that records every target it tunnels to.
async fn run_connect_proxy() -> Result<(SocketAddr, Arc<Mutex<Vec<String>>>)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let record = record.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                    if client.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head).to_string();
                let Some(target) = head
                    .lines()
                    .next()
                    .and_then(|line| line.strip_prefix("CONNECT "))
                    .and_then(|rest| rest.split_whitespace().next())
                    .map(str::to_string)
                else {
                    let _ = client
                        .write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                        .await;
                    return;
                };
                record.lock().unwrap().push(target.clone());
                let Ok(mut upstream) = TcpStream::connect(&target).await else {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_ok()
                {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    });
    Ok((addr, seen))
}

fn pem(der: &[u8]) -> String {
    let body = data_encoding::BASE64.encode(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).unwrap())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_daemon_reaches_a_custom_relay_through_a_proxy_with_an_extra_ca_root() -> Result<()> {
    let (certs, server_config) = iroh_relay::server::testing::self_signed_tls_certs_and_config();
    let mut relay = RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
    relay.tls = Some(TlsConfig::new(
        (Ipv4Addr::LOCALHOST, 0),
        CertConfig::Manual { server_config },
    ));
    let mut config = ServerConfig::default();
    config.relay = Some(relay);
    config.quic = Some(QuicConfig::new((Ipv4Addr::LOCALHOST, 0)));
    let server = Server::spawn(config).await?;
    let relay_addr = server.https_addr().expect("relay has an https address");
    let relay_url = format!("https://localhost:{}", relay_addr.port());

    let (proxy_addr, tunnels) = run_connect_proxy().await?;

    let dir = TempDir::new()?;
    let ca = dir.path().join("relay-ca.pem");
    std::fs::write(&ca, pem(&certs[0]))?;
    let home = FabricHome::new(dir.path().join("home"));
    home.prepare()?;
    let mut fabric_config = FabricConfig::load(&home)?;
    let network = fabric_config.network_mut();
    network.relays = vec![relay_url.clone()];
    network.proxy = Proxy::Url(format!("http://{proxy_addr}").parse()?);
    network.extra_ca_roots = vec![ca];
    fabric_config.save(&home)?;

    let node = FabricNode::start(home.clone()).await?;
    let mut home_relay = None;
    for _ in 0..100 {
        home_relay = node.addr().relay_urls().next().map(|url| url.to_string());
        if home_relay.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        home_relay.as_deref().map(|url| url.trim_end_matches('/')),
        Some(relay_url.as_str()),
        "the daemon did not connect to the configured relay"
    );
    let seen = tunnels.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|target| target == &format!("localhost:{}", relay_addr.port())),
        "the relay connection did not go through the proxy; proxy saw {seen:?}"
    );

    node.shutdown().await?;
    drop(server);
    Ok(())
}
