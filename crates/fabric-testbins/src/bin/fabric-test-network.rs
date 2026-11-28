//! Hermetic networking for multi-daemon tests that live outside this
//! repository: an iroh relay and a pkarr discovery relay on loopback, the
//! same pair `tests/support/mesh.rs` runs inside fabric's own test process.
//!
//! ```sh
//! fabric-test-network --dir /tmp/stXXXX
//! ```
//!
//! writes the relay's self-signed CA to `DIR/relay-ca.pem`, prints one JSON
//! line,
//!
//! ```json
//! {"network":"[network]\nrelays = [...]\n...","relay":"https://127.0.0.1:P","discovery":"http://127.0.0.1:Q/pkarr"}
//! ```
//!
//! and serves until its stdin ends, so a test that holds the pipe and dies
//! takes it down too. Append `network` to each node's `config.toml`. Nothing
//! reaches n0 or the internet.
//!
//! `GET <discovery>/published/<node id>` answers 200 once that node has
//! published its address and 404 before, so a test can wait for a daemon to
//! be findable instead of sleeping.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    str::FromStr,
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use iroh_relay::server::{CertConfig, QuicConfig, RelayConfig, Server, ServerConfig, TlsConfig};
use tokio::{io::AsyncReadExt, net::TcpListener};

#[derive(Clone, Default)]
struct Pkarr {
    packets: Arc<Mutex<HashMap<String, Bytes>>>,
}

impl Pkarr {
    async fn serve(self) -> Result<SocketAddr> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let pkarr = self.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request| {
                        let pkarr = pkarr.clone();
                        async move { pkarr.handle(request).await }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(socket), service)
                        .await;
                });
            }
        });
        Ok(addr)
    }

    async fn handle(&self, request: Request<Incoming>) -> Result<Response<Full<Bytes>>> {
        let path = request.uri().path().to_string();
        let key = path.rsplit('/').next().unwrap_or_default().to_string();
        let response = |status: StatusCode, body: Bytes| {
            let mut response = Response::new(Full::new(body));
            *response.status_mut() = status;
            response
        };
        if path.contains("/published/") {
            let published = iroh_base::EndpointId::from_str(&key)
                .map(|id| self.packets.lock().unwrap().contains_key(&id.to_z32()))
                .unwrap_or(false);
            let status = if published {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            };
            return Ok(response(status, Bytes::new()));
        }
        match *request.method() {
            Method::PUT => {
                let body = request.into_body().collect().await?.to_bytes();
                self.packets.lock().unwrap().insert(key, body);
                Ok(response(StatusCode::NO_CONTENT, Bytes::new()))
            }
            Method::GET => match self.packets.lock().unwrap().get(&key).cloned() {
                Some(packet) => Ok(response(StatusCode::OK, packet)),
                None => Ok(response(StatusCode::NOT_FOUND, Bytes::new())),
            },
            _ => Ok(response(StatusCode::METHOD_NOT_ALLOWED, Bytes::new())),
        }
    }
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

fn dir_arg() -> Result<PathBuf> {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next(), args.next()) {
        (Some("--dir"), Some(dir), None) => Ok(PathBuf::from(dir)),
        _ => bail!("usage: fabric-test-network --dir DIR"),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let dir = dir_arg()?;
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;

    let (certs, server_config) = iroh_relay::server::testing::self_signed_tls_certs_and_config();
    let mut relay = RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
    relay.tls = Some(TlsConfig::new(
        (Ipv4Addr::LOCALHOST, 0),
        CertConfig::Manual { server_config },
    ));
    let mut config = ServerConfig::default();
    config.relay = Some(relay);
    config.quic = Some(QuicConfig::new((Ipv4Addr::LOCALHOST, 0)));
    let relay = Server::spawn(config).await?;
    let relay_url = format!(
        "https://127.0.0.1:{}",
        relay
            .https_addr()
            .context("relay has no https address")?
            .port()
    );
    let ca = dir.join("relay-ca.pem");
    std::fs::write(&ca, pem(&certs[0]))?;

    let pkarr_addr = Pkarr::default().serve().await?;
    let discovery = format!("http://{pkarr_addr}/pkarr");
    let network = format!(
        "[network]\nrelays = [{relay_url:?}]\nproxy = \"none\"\nextra_ca_roots = [{:?}]\ndiscovery = {discovery:?}\n",
        ca.display().to_string()
    );
    println!(
        "{}",
        serde_json::json!({"network": network, "relay": relay_url, "discovery": discovery})
    );

    // Serve until the caller closes our stdin (or goes away).
    let mut stdin = tokio::io::stdin();
    let mut sink = [0u8; 1024];
    while stdin.read(&mut sink).await.unwrap_or(0) > 0 {}
    drop(relay);
    Ok(())
}
