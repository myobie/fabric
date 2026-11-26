//! The running side of `fabric edge`: accept HTTP on loopback, match a route,
//! and forward the request over a fabric stream to the peer's service. See
//! `crate::edge` for the configuration and route matching.
//!
//! Requests and responses stream in both directions without buffering, so
//! server-sent events and long requests (MCP uses both) work. The request
//! path, which holds the route's secret, is never logged.
//!
//! The configuration is live. `fabric edge add | rm | listen`, and `fabric edge
//! reload` after a hand edit, hand the daemon a new `EdgeConfig`: each request
//! is matched against the routes in force when it arrives, so a removed route
//! answers 404 at once, and a changed listen address is rebound.

use std::{
    collections::HashMap,
    convert::Infallible,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, atomic::AtomicU64},
};

use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Mutex,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use super::DaemonState;
use crate::{
    config::{DialOptions, validate_protocol},
    edge::{EdgeConfig, EdgeRoute},
};

/// What a route dials: changing any of it is a different dial.
type RouteKey = (String, String, String);

fn route_key(route: &EdgeRoute) -> RouteKey {
    (
        route.name.clone(),
        route.peer.clone(),
        route.service.clone(),
    )
}

/// One private dial listener per route, made on first use and never saved to
/// config: the same tunnel client `fabric dial` uses, so reconnects and
/// backpressure behave the same. A route that is removed or changed has its
/// listener stopped.
#[derive(Default)]
struct Dials {
    by_route: Mutex<HashMap<RouteKey, (SocketAddr, CancellationToken)>>,
}

impl Dials {
    /// Stop the listeners of routes `config` no longer has.
    async fn retain(&self, config: &EdgeConfig) {
        let keep: Vec<RouteKey> = config.routes.iter().map(route_key).collect();
        self.by_route.lock().await.retain(|key, (_, cancel)| {
            let kept = keep.contains(key);
            if !kept {
                cancel.cancel();
            }
            kept
        });
    }

    async fn local_addr(&self, route: &EdgeRoute, state: &Arc<DaemonState>) -> Result<SocketAddr> {
        let mut dials = self.by_route.lock().await;
        if let Some((addr, _)) = dials.get(&route_key(route)) {
            return Ok(*addr);
        }
        let peer = state.peer_book.read().await.resolve(&route.peer)?;
        let alpn = validate_protocol(&route.service)?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let cancel = state.cancel.child_token();
        tokio::spawn(super::run_dial_tcp_listener(
            listener,
            state.endpoint_rx(),
            state.home.clone(),
            peer.id.to_string(),
            alpn,
            cancel.clone(),
            state.tunnel_drop_rx(),
            state.dial_failures.clone(),
            state.dial_slots.clone(),
            state.peer_connections.clone(),
            state.client_attaches.clone(),
            state.connection_recorder(),
            Arc::new(AtomicU64::new(DialOptions::default().queue_timeout_ms)),
        ));
        dials.insert(route_key(route), (addr, cancel));
        Ok(addr)
    }
}

type Body = BoxBody<Bytes, hyper::Error>;

fn plain(status: StatusCode, json: &'static str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(
            Full::new(Bytes::from_static(json.as_bytes()))
                .map_err(|never| match never {})
                .boxed(),
        )
        .expect("static response")
}

/// Run the edge until the daemon stops, following its configuration: a new
/// listen address is bound (the old listener closed), no address stops
/// listening, and routes take effect on the next request.
pub(super) async fn run(state: Arc<DaemonState>) {
    let mut updates = state.edge_config.subscribe();
    let dials = Arc::new(Dials::default());
    let mut bound: Option<(SocketAddr, CancellationToken)> = None;
    loop {
        let config = updates.borrow_and_update().clone();
        dials.retain(&config).await;
        let wanted = config.listen;
        if bound.as_ref().map(|(addr, _)| *addr) != wanted {
            if let Some((_, cancel)) = bound.take() {
                cancel.cancel();
            }
            if let Some(listen) = wanted {
                match bind(&config).await {
                    Ok(Some(listener)) => {
                        let cancel = state.cancel.child_token();
                        tokio::spawn(serve(
                            listener,
                            state.clone(),
                            dials.clone(),
                            cancel.clone(),
                        ));
                        bound = Some((listen, cancel));
                    }
                    Ok(None) => {}
                    // A busy port or a bad route must not keep the mesh down.
                    Err(error) => warn!(%error, "fabric edge is not running"),
                }
            }
        }
        tokio::select! {
            _ = state.cancel.cancelled() => return,
            changed = updates.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
    }
}

async fn bind(config: &EdgeConfig) -> Result<Option<TcpListener>> {
    let Some(listen) = config.listen else {
        return Ok(None);
    };
    config.validate()?;
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("fabric edge could not listen on {listen}"))?;
    info!(addr = %listener.local_addr()?, routes = config.routes.len(), "fabric edge listening");
    Ok(Some(listener))
}

async fn serve(
    listener: TcpListener,
    state: Arc<DaemonState>,
    dials: Arc<Dials>,
    stop: CancellationToken,
) {
    loop {
        let accepted = tokio::select! {
            _ = stop.cancelled() => return,
            accepted = listener.accept() => accepted,
        };
        let (stream, remote) = match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                warn!(%error, "fabric edge accept failed");
                continue;
            }
        };
        let (state, dials) = (state.clone(), dials.clone());
        tokio::spawn(async move {
            let service = service_fn(move |request| {
                let (state, dials) = (state.clone(), dials.clone());
                async move {
                    // The routes in force now, not when the connection opened.
                    let config = state.edge_config.borrow().clone();
                    Ok::<_, Infallible>(handle(request, &config, &state, &dials, remote).await)
                }
            });
            if let Err(error) = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                debug!(%error, "fabric edge connection ended with an error");
            }
        });
    }
}

async fn handle(
    mut request: Request<Incoming>,
    config: &EdgeConfig,
    state: &Arc<DaemonState>,
    dials: &Dials,
    remote: SocketAddr,
) -> Response<Body> {
    let path_and_query = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let Some((route, forwarded)) = config.route_for(&path_and_query) else {
        debug!(%remote, "fabric edge: no route");
        return plain(StatusCode::NOT_FOUND, r#"{"error":"not found"}"#);
    };
    let Ok(uri) = forwarded.parse() else {
        return plain(StatusCode::BAD_REQUEST, r#"{"error":"bad path"}"#);
    };
    *request.uri_mut() = uri;

    let local = match dials.local_addr(route, state).await {
        Ok(addr) => addr,
        Err(error) => {
            warn!(route = %route.name, %error, "fabric edge: route cannot be dialled");
            return plain(
                StatusCode::BAD_GATEWAY,
                r#"{"error":"route misconfigured"}"#,
            );
        }
    };
    let stream = match TcpStream::connect(local).await {
        Ok(stream) => stream,
        Err(error) => {
            info!(route = %route.name, %error, "fabric edge: local dial unavailable");
            return plain(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"the machine behind this route is not reachable right now"}"#,
            );
        }
    };
    let (mut sender, connection) =
        match hyper::client::conn::http1::handshake(TokioIo::new(stream)).await {
            Ok(pair) => pair,
            Err(error) => {
                info!(route = %route.name, %error, "fabric edge: upstream handshake failed");
                return plain(StatusCode::BAD_GATEWAY, r#"{"error":"upstream failed"}"#);
            }
        };
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            debug!(%error, "fabric edge upstream connection ended with an error");
        }
    });
    match sender.send_request(request).await {
        Ok(response) => response.map(BodyExt::boxed),
        Err(error) => {
            info!(route = %route.name, %error, "fabric edge: upstream request failed");
            plain(StatusCode::BAD_GATEWAY, r#"{"error":"upstream failed"}"#)
        }
    }
}
