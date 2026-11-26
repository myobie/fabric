#[doc(hidden)]
pub mod audit;
use anyhow::Result;
use iroh::{
    Endpoint, EndpointAddr,
    endpoint::{Connection, presets},
    protocol::{AcceptError, ProtocolHandler, Router},
};

mod admission;
pub mod ca;
mod child_ledger;
pub mod config;
pub mod control;
pub mod daemon;
mod dial_queue;
pub mod doctor;
pub mod edge;
/// Stable error codes (docs/errors.md), shared with the sync companion.
pub use fabric_config::error;
pub mod identity;
pub mod join;
pub mod macos_app;
pub mod mux;
pub mod network;
pub mod pathwatch;
pub mod runtime_peers;
pub mod service;
pub mod services;
pub mod stall;
/// What the daemon shares with the sync companion, re-exported where it used
/// to live so every `fabric::sync` path still resolves.
pub use fabric_config::sync;
pub mod telemetry;
pub mod trust;
mod tunnel;
pub mod update;

const SPIKE_ALPN: &[u8] = b"fabric/spike/echo/0";

/// The build this binary reports, the same string its sync companion reports.
pub fn version_string() -> String {
    fabric_config::version_string()
}

pub async fn iroh_spike_round_trip(payload: &[u8]) -> Result<Vec<u8>> {
    let router = start_spike_accept_side().await?;
    router.endpoint().online().await;

    let response = spike_connect_side(router.endpoint().addr(), payload).await?;

    router.shutdown().await?;
    Ok(response)
}

async fn start_spike_accept_side() -> Result<Router> {
    let endpoint = Endpoint::bind(presets::N0).await?;
    Ok(Router::builder(endpoint)
        .accept(SPIKE_ALPN, SpikeEcho)
        .spawn())
}

async fn spike_connect_side(addr: EndpointAddr, payload: &[u8]) -> Result<Vec<u8>> {
    let endpoint = Endpoint::bind(presets::N0).await?;
    let conn = endpoint.connect(addr, SPIKE_ALPN).await?;
    let (mut send, mut recv) = conn.open_bi().await?;

    send.write_all(payload).await?;
    send.finish()?;

    let response = recv.read_to_end(payload.len() + 1024).await?;
    conn.close(0u32.into(), b"done");
    endpoint.close().await;
    Ok(response)
}

#[derive(Debug, Clone)]
struct SpikeEcho;

impl ProtocolHandler for SpikeEcho {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let (mut send, mut recv) = connection.accept_bi().await?;
        tokio::io::copy(&mut recv, &mut send).await?;
        send.finish()?;
        connection.closed().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn spike_round_trips_bytes_over_iroh() -> Result<()> {
        let payload = b"fabric proves iroh moves bytes";
        let response = iroh_spike_round_trip(payload).await?;
        assert_eq!(response, payload);
        Ok(())
    }
}

pub mod presence;
