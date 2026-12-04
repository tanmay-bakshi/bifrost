use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures_util::{SinkExt, StreamExt};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::upgrade::{OnUpgrade, Upgraded};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::server::create_response;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Error as WebSocketError, Message};
use tokio_util::sync::CancellationToken;
use url::form_urlencoded;

use crate::{DEFAULT_CONNECT_PATH, DEFAULT_HEALTH_PATH};

/// HTTP upgrade response header indicating whether a connecting peer is waiting for or paired with
/// its counterpart at a broker.
pub const RENDEZVOUS_STATE_HEADER: &str = "x-bifrost-rendezvous";
pub const RENDEZVOUS_STATE_WAITING: &str = "waiting";
pub const RENDEZVOUS_STATE_PAIRED: &str = "paired";

const BROKER_MAX_MESSAGE_BYTES: usize = 1024 * 1024;
const BROKER_BUFFER_BYTES: usize = 64 * 1024;
const BROKER_MAX_WRITE_BUFFER_BYTES: usize = 256 * 1024;
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const KEEPALIVE_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

type BrokerWebSocket = WebSocketStream<TokioIo<Upgraded>>;

#[derive(Clone, Copy)]
struct BrokerLimits {
    header_timeout: Duration,
    upgrade_timeout: Duration,
    keepalive_interval: Duration,
    max_early_bytes: usize,
    max_early_frames: usize,
}

impl Default for BrokerLimits {
    fn default() -> Self {
        Self {
            header_timeout: Duration::from_secs(10),
            upgrade_timeout: Duration::from_secs(30),
            keepalive_interval: Duration::from_secs(20),
            max_early_bytes: BROKER_BUFFER_BYTES,
            max_early_frames: 16,
        }
    }
}

fn broker_websocket_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(BROKER_BUFFER_BYTES)
        .write_buffer_size(BROKER_BUFFER_BYTES)
        .max_write_buffer_size(BROKER_MAX_WRITE_BUFFER_BYTES)
        .max_message_size(Some(BROKER_MAX_MESSAGE_BYTES))
        .max_frame_size(Some(BROKER_MAX_MESSAGE_BYTES))
}

/// Transparent WebSocket rendezvous broker that pairs connecting peers by shared join token.
///
/// The broker does not inspect, limit, or enforce peer roles, capabilities, or session
/// configurations. Any number of peer pairs may be brokered concurrently.
pub struct Broker {
    address: SocketAddr,
    listener: TcpListener,
    limits: BrokerLimits,
}

impl Broker {
    pub async fn bind(address: SocketAddr) -> Result<Self> {
        Self::bind_with_limits(address, BrokerLimits::default()).await
    }

    async fn bind_with_limits(address: SocketAddr, limits: BrokerLimits) -> Result<Self> {
        if limits.header_timeout.is_zero()
            || limits.upgrade_timeout.is_zero()
            || limits.keepalive_interval.is_zero()
        {
            bail!("broker timeouts must not be zero");
        }
        let listener = TcpListener::bind(address)
            .await
            .with_context(|| format!("failed to bind broker to {address}"))?;
        let address = listener
            .local_addr()
            .context("failed to read bound broker address")?;
        Ok(Self {
            address,
            listener,
            limits,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    pub async fn run(self, shutdown: CancellationToken) -> Result<()> {
        run_broker_listener(self.listener, self.limits, shutdown).await
    }
}

pub async fn run_broker(address: SocketAddr, shutdown: CancellationToken) -> Result<()> {
    Broker::bind(address).await?.run(shutdown).await
}

struct PeerArrival {
    socket: BrokerWebSocket,
    early_messages: Vec<Message>,
}

struct WaitingSlot {
    id: u64,
    pair_tx: oneshot::Sender<PeerArrival>,
}

#[derive(Default)]
struct BrokerState {
    next_waiter_id: AtomicU64,
    waiting: Mutex<HashMap<String, WaitingSlot>>,
    active_bridges: AtomicUsize,
}

impl BrokerState {
    fn reserve_or_claim(&self, token: &str) -> Reservation {
        let mut waiting = self.waiting.lock().expect("broker waiting mutex poisoned");
        if let Some(slot) = waiting.remove(token) {
            return Reservation::Pair(slot.pair_tx);
        }
        let id = self.next_waiter_id.fetch_add(1, Ordering::Relaxed);
        let (pair_tx, pair_rx) = oneshot::channel();
        waiting.insert(token.to_string(), WaitingSlot { id, pair_tx });
        Reservation::Wait { id, pair_rx }
    }

    fn remove_waiter(&self, token: &str, id: u64) {
        let mut waiting = self.waiting.lock().expect("broker waiting mutex poisoned");
        if waiting.get(token).is_some_and(|slot| slot.id == id) {
            waiting.remove(token);
        }
    }

    fn waiting_count(&self) -> usize {
        self.waiting
            .lock()
            .expect("broker waiting mutex poisoned")
            .len()
    }

    fn active_count(&self) -> usize {
        self.active_bridges.load(Ordering::Relaxed)
    }
}

struct ActiveBridgeGuard {
    state: Arc<BrokerState>,
}

impl ActiveBridgeGuard {
    fn enter(state: Arc<BrokerState>) -> Self {
        state.active_bridges.fetch_add(1, Ordering::Relaxed);
        Self { state }
    }
}

impl Drop for ActiveBridgeGuard {
    fn drop(&mut self) {
        self.state.active_bridges.fetch_sub(1, Ordering::Relaxed);
    }
}

enum Reservation {
    Wait {
        id: u64,
        pair_rx: oneshot::Receiver<PeerArrival>,
    },
    Pair(oneshot::Sender<PeerArrival>),
}

struct UpgradeJob {
    token: String,
    upgrade: OnUpgrade,
    reservation: Reservation,
}

async fn run_broker_listener(
    listener: TcpListener,
    limits: BrokerLimits,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout)
        .max_headers(64)
        .max_buf_size(16 * 1024);
    let state = Arc::new(BrokerState::default());
    let (upgrades_tx, mut upgrades_rx) = mpsc::unbounded_channel::<UpgradeJob>();
    let mut http_connections = JoinSet::new();
    let mut sessions = JoinSet::new();

    let result = loop {
        reap_tasks(&mut http_connections);
        reap_tasks(&mut sessions);

        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break Ok(()),
            accepted = listener.accept() => {
                let (socket, _peer) = match accepted {
                    Ok(value) => value,
                    Err(error) => {
                        crate::debug::debug_log(format!("broker accept error: {error:#}"));
                        continue;
                    }
                };
                if socket.set_nodelay(true).is_err() {
                    continue;
                }
                let state = Arc::clone(&state);
                let upgrades = upgrades_tx.clone();
                let builder = builder.clone();
                http_connections.spawn(async move {
                    let service = service_fn(move |request| {
                        std::future::ready(handle_request(request, &state, &upgrades))
                    });
                    if let Err(error) = builder
                        .serve_connection(TokioIo::new(socket), service)
                        .with_upgrades()
                        .await
                    {
                        crate::debug::debug_log(format!("broker HTTP connection ended: {error:#}"));
                    }
                });
            }
            job = upgrades_rx.recv() => {
                let Some(job) = job else {
                    break Ok(());
                };
                let state = Arc::clone(&state);
                let session_shutdown = shutdown.clone();
                sessions.spawn(async move {
                    run_upgrade_job(job, state, limits, session_shutdown).await;
                });
            }
            Some(_) = http_connections.join_next(), if !http_connections.is_empty() => {}
            Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
        }
    };

    drop(upgrades_tx);
    http_connections.abort_all();
    while http_connections.join_next().await.is_some() {}
    while sessions.join_next().await.is_some() {}
    result
}

fn reap_tasks(tasks: &mut JoinSet<()>) {
    while let Some(result) = tasks.try_join_next() {
        if let Err(error) = result
            && !error.is_cancelled()
        {
            crate::debug::debug_log(format!("broker task panicked: {error:#}"));
        }
    }
}

fn handle_request(
    mut request: Request<Incoming>,
    state: &Arc<BrokerState>,
    upgrades: &mpsc::UnboundedSender<UpgradeJob>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let response = match (request.method(), request.uri().path()) {
        (&Method::GET, "/") => plain_response(StatusCode::OK, "Bifrost broker\n"),
        (&Method::GET, DEFAULT_HEALTH_PATH) => {
            let body = serde_json::json!({
                "status": "ok",
                "waiting": state.waiting_count(),
                "active": state.active_count(),
            })
            .to_string();
            Response::builder()
                .header("content-type", "application/json")
                .body(Full::from(Bytes::from(body)))
                .expect("valid health response")
        }
        (&Method::GET, DEFAULT_CONNECT_PATH) => upgrade_response(&mut request, state, upgrades),
        _ => plain_response(StatusCode::NOT_FOUND, "not found"),
    };
    Ok(response)
}

fn upgrade_response(
    request: &mut Request<Incoming>,
    state: &Arc<BrokerState>,
    upgrades: &mpsc::UnboundedSender<UpgradeJob>,
) -> Response<Full<Bytes>> {
    let Some(token) = extract_join_token(request) else {
        return plain_response(StatusCode::BAD_REQUEST, "missing join token");
    };
    let handshake = Request::builder()
        .method(request.method())
        .uri(request.uri())
        .version(request.version());
    let mut handshake = handshake.body(()).expect("valid request parts");
    *handshake.headers_mut() = request.headers().clone();
    let mut response = match create_response(&handshake) {
        Ok(response) => response,
        Err(_) => return plain_response(StatusCode::BAD_REQUEST, "invalid WebSocket upgrade"),
    };
    let reservation = state.reserve_or_claim(&token);
    let rendezvous_state = match &reservation {
        Reservation::Wait { .. } => RENDEZVOUS_STATE_WAITING,
        Reservation::Pair(_) => RENDEZVOUS_STATE_PAIRED,
    };
    response.headers_mut().insert(
        HeaderName::from_static(RENDEZVOUS_STATE_HEADER),
        HeaderValue::from_static(rendezvous_state),
    );
    let job = UpgradeJob {
        token: token.clone(),
        upgrade: hyper::upgrade::on(request),
        reservation,
    };
    if let Err(error) = upgrades.send(job) {
        if let Reservation::Wait { id, .. } = error.0.reservation {
            state.remove_waiter(&token, id);
        }
        return plain_response(StatusCode::SERVICE_UNAVAILABLE, "broker is shutting down");
    }
    response.map(|_| Full::new(Bytes::new()))
}

fn extract_join_token<B>(request: &Request<B>) -> Option<String> {
    let query = request.uri().query()?;
    let mut found = None;
    for (name, value) in form_urlencoded::parse(query.as_bytes()) {
        if name != "token" {
            continue;
        }
        if value.is_empty() || found.is_some() {
            return None;
        }
        found = Some(value.into_owned());
    }
    found
}

fn plain_response(status: StatusCode, body: impl Into<String>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::from(Bytes::from(body.into())))
        .expect("valid plain response")
}

async fn run_upgrade_job(
    job: UpgradeJob,
    state: Arc<BrokerState>,
    limits: BrokerLimits,
    shutdown: CancellationToken,
) {
    let upgraded = match tokio::select! {
        biased;
        _ = shutdown.cancelled() => Err(anyhow::anyhow!("broker shutting down")),
        result = tokio::time::timeout(limits.upgrade_timeout, job.upgrade) => {
            result
                .context("WebSocket upgrade timed out")
                .and_then(|inner| inner.context("WebSocket upgrade failed"))
        }
    } {
        Ok(upgraded) => upgraded,
        Err(error) => {
            if let Reservation::Wait { id, .. } = job.reservation {
                state.remove_waiter(&job.token, id);
            }
            crate::debug::debug_log(format!("broker upgrade aborted: {error:#}"));
            return;
        }
    };

    let socket = WebSocketStream::from_raw_socket(
        TokioIo::new(upgraded),
        Role::Server,
        Some(broker_websocket_config()),
    )
    .await;
    let arrival = PeerArrival {
        socket,
        early_messages: Vec::new(),
    };
    let mut reservation = job.reservation;
    let mut arrival = arrival;

    loop {
        match reservation {
            Reservation::Pair(pair_tx) => match pair_tx.send(arrival) {
                Ok(()) => return,
                Err(returned) => {
                    // The waiting peer disconnected before we finished upgrading.
                    arrival = returned;
                    reservation = state.reserve_or_claim(&job.token);
                }
            },
            Reservation::Wait { id, pair_rx } => {
                match wait_for_partner(
                    &job.token,
                    id,
                    &mut arrival,
                    pair_rx,
                    &state,
                    limits,
                    &shutdown,
                )
                .await
                {
                    WaitOutcome::Paired(partner) => {
                        let _guard = ActiveBridgeGuard::enter(Arc::clone(&state));
                        bridge_peers(arrival, *partner, shutdown).await;
                        return;
                    }
                    WaitOutcome::PartnerUpgradeFailed => {
                        reservation = state.reserve_or_claim(&job.token);
                    }
                    WaitOutcome::Ended => {
                        state.remove_waiter(&job.token, id);
                        let _ = close_socket(&mut arrival.socket, None).await;
                        return;
                    }
                }
            }
        }
    }
}

enum WaitOutcome {
    Paired(Box<PeerArrival>),
    PartnerUpgradeFailed,
    Ended,
}

async fn wait_for_partner(
    token: &str,
    waiter_id: u64,
    arrival: &mut PeerArrival,
    mut pair_rx: oneshot::Receiver<PeerArrival>,
    state: &BrokerState,
    limits: BrokerLimits,
    shutdown: &CancellationToken,
) -> WaitOutcome {
    let mut early_bytes: usize = arrival
        .early_messages
        .iter()
        .map(|message| message.len())
        .sum();
    let mut keepalive = tokio::time::interval(limits.keepalive_interval);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await;

    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                state.remove_waiter(token, waiter_id);
                return WaitOutcome::Ended;
            }
            partner = &mut pair_rx => {
                return match partner {
                    Ok(partner) => WaitOutcome::Paired(Box::new(partner)),
                    Err(_) => WaitOutcome::PartnerUpgradeFailed,
                };
            }
            _ = keepalive.tick() => {
                let ping = tokio::time::timeout(
                    KEEPALIVE_WRITE_TIMEOUT,
                    arrival.socket.send(Message::Ping(Bytes::new())),
                )
                .await;
                if !matches!(ping, Ok(Ok(()))) {
                    state.remove_waiter(token, waiter_id);
                    return WaitOutcome::Ended;
                }
            }
            frame = arrival.socket.next() => {
                match frame {
                    Some(Ok(message @ (Message::Binary(_) | Message::Text(_)))) => {
                        let len = message.len();
                        if arrival.early_messages.len() >= limits.max_early_frames
                            || early_bytes.saturating_add(len) > limits.max_early_bytes
                        {
                            state.remove_waiter(token, waiter_id);
                            let _ = close_socket(
                                &mut arrival.socket,
                                Some(CloseFrame {
                                    code: CloseCode::Policy,
                                    reason: "early message buffer exceeded while waiting for peer"
                                        .into(),
                                }),
                            )
                            .await;
                            return WaitOutcome::Ended;
                        }
                        early_bytes += len;
                        arrival.early_messages.push(message);
                    }
                    Some(Ok(Message::Ping(_))) => {
                        let flush = tokio::time::timeout(
                            KEEPALIVE_WRITE_TIMEOUT,
                            arrival.socket.flush(),
                        )
                        .await;
                        if !matches!(flush, Ok(Ok(()))) {
                            state.remove_waiter(token, waiter_id);
                            return WaitOutcome::Ended;
                        }
                    }
                    Some(Ok(Message::Pong(_) | Message::Frame(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                        state.remove_waiter(token, waiter_id);
                        return WaitOutcome::Ended;
                    }
                }
            }
        }
    }
}

async fn bridge_peers(mut a: PeerArrival, mut b: PeerArrival, shutdown: CancellationToken) {
    let flush_early = tokio::select! {
        biased;
        _ = shutdown.cancelled() => Err(WebSocketError::AlreadyClosed),
        result = async {
            tokio::try_join!(
                flush_messages(&mut b.socket, &mut a.early_messages),
                flush_messages(&mut a.socket, &mut b.early_messages),
            )
        } => result.map(|_| ()),
    };
    if flush_early.is_err() {
        let _ = tokio::join!(
            close_socket(&mut a.socket, None),
            close_socket(&mut b.socket, None),
        );
        return;
    }

    let (mut a_sink, a_stream) = a.socket.split();
    let (mut b_sink, b_stream) = b.socket.split();
    let flush_a = Arc::new(Notify::new());
    let flush_b = Arc::new(Notify::new());

    let a_to_b = forward_direction(
        a_stream,
        &mut b_sink,
        Arc::clone(&flush_a),
        Arc::clone(&flush_b),
        &shutdown,
    );
    let b_to_a = forward_direction(
        b_stream,
        &mut a_sink,
        Arc::clone(&flush_b),
        Arc::clone(&flush_a),
        &shutdown,
    );

    let close_frame = tokio::select! {
        frame = a_to_b => frame,
        frame = b_to_a => frame,
    };

    let _ = tokio::join!(
        tokio::time::timeout(
            CLOSE_TIMEOUT,
            a_sink.send(Message::Close(close_frame.clone()))
        ),
        tokio::time::timeout(CLOSE_TIMEOUT, b_sink.send(Message::Close(close_frame))),
    );
}

async fn flush_messages(
    socket: &mut BrokerWebSocket,
    messages: &mut Vec<Message>,
) -> std::result::Result<(), WebSocketError> {
    for message in messages.drain(..) {
        socket.send(message).await?;
    }
    Ok(())
}

async fn forward_direction(
    mut reader: futures_util::stream::SplitStream<BrokerWebSocket>,
    writer: &mut futures_util::stream::SplitSink<BrokerWebSocket, Message>,
    notify_reader_sink_flush: Arc<Notify>,
    writer_flush_signal: Arc<Notify>,
    shutdown: &CancellationToken,
) -> Option<CloseFrame> {
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => return None,
            _ = writer_flush_signal.notified() => {
                if writer.flush().await.is_err() {
                    return None;
                }
            }
            frame = reader.next() => {
                match frame {
                    Some(Ok(message @ (Message::Binary(_) | Message::Text(_)))) => {
                        if writer.send(message).await.is_err() {
                            return None;
                        }
                    }
                    Some(Ok(Message::Ping(_))) => {
                        notify_reader_sink_flush.notify_one();
                    }
                    Some(Ok(Message::Pong(_) | Message::Frame(_))) => {}
                    Some(Ok(Message::Close(frame))) => {
                        let _ = tokio::time::timeout(
                            CLOSE_TIMEOUT,
                            writer.send(Message::Close(frame.clone())),
                        )
                        .await;
                        return frame;
                    }
                    Some(Err(_)) | None => return None,
                }
            }
        }
    }
}

async fn close_socket(socket: &mut BrokerWebSocket, frame: Option<CloseFrame>) {
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, socket.send(Message::Close(frame))).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio_tungstenite::{connect_async, tungstenite::Error};

    async fn start_broker(
        limits: BrokerLimits,
    ) -> (
        SocketAddr,
        CancellationToken,
        tokio::task::JoinHandle<Result<()>>,
    ) {
        let broker = Broker::bind_with_limits("127.0.0.1:0".parse().unwrap(), limits)
            .await
            .unwrap();
        let address = broker.local_addr();
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(broker.run(shutdown.clone()));
        (address, shutdown, task)
    }

    async fn http_get(address: SocketAddr, path: &str) -> String {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    }

    #[tokio::test]
    async fn pairs_arbitrary_concurrent_rooms_and_preserves_literal_tokens() {
        let (address, shutdown, task) = start_broker(BrokerLimits::default()).await;
        let tokens = ["  room+one&雪  ", "room-two", "room-three", "room-four"];

        let mut pairs = Vec::new();
        for token in tokens {
            let url = crate::websocket_endpoint(address, token);
            let (first, first_response) = connect_async(&url).await.unwrap();
            assert_eq!(
                first_response
                    .headers()
                    .get(RENDEZVOUS_STATE_HEADER)
                    .and_then(|value| value.to_str().ok()),
                Some(RENDEZVOUS_STATE_WAITING)
            );
            let (second, second_response) = connect_async(&url).await.unwrap();
            assert_eq!(
                second_response
                    .headers()
                    .get(RENDEZVOUS_STATE_HEADER)
                    .and_then(|value| value.to_str().ok()),
                Some(RENDEZVOUS_STATE_PAIRED)
            );
            pairs.push((token, first, second));
        }

        // Verify all pairs run concurrently and stay isolated from one another.
        for (index, (token, first, second)) in pairs.iter_mut().enumerate() {
            let outbound = format!("hello-from-a-{index}-{token}");
            let reply = format!("reply-from-b-{index}-{token}");
            first
                .send(Message::Binary(Bytes::from(outbound.clone())))
                .await
                .unwrap();
            assert_eq!(
                second.next().await.unwrap().unwrap().into_data(),
                outbound.as_bytes()
            );
            second
                .send(Message::Text(reply.clone().into()))
                .await
                .unwrap();
            assert_eq!(
                first.next().await.unwrap().unwrap().into_text().unwrap(),
                reply
            );
        }

        let health = http_get(address, DEFAULT_HEALTH_PATH).await;
        assert!(health.contains("200 OK"), "{health}");
        assert!(health.contains("\"active\":4"), "{health}");
        assert!(health.contains("\"waiting\":0"), "{health}");

        shutdown.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn forwards_early_messages_sent_while_waiting_and_cleans_up_dead_waiters() {
        let (address, shutdown, task) = start_broker(BrokerLimits::default()).await;
        let url = crate::websocket_endpoint(address, "room-early");

        // First waiter disconnects before anyone joins; the next peer must become the new waiter.
        let (mut abandoned, response) = connect_async(&url).await.unwrap();
        assert_eq!(
            response
                .headers()
                .get(RENDEZVOUS_STATE_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some(RENDEZVOUS_STATE_WAITING)
        );
        abandoned.close(None).await.unwrap();
        drop(abandoned);

        // Poll health until eviction is observed.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let health = http_get(address, DEFAULT_HEALTH_PATH).await;
                if health.contains("\"waiting\":0") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        let (mut first, first_response) = connect_async(&url).await.unwrap();
        assert_eq!(
            first_response
                .headers()
                .get(RENDEZVOUS_STATE_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some(RENDEZVOUS_STATE_WAITING)
        );
        first
            .send(Message::Binary(Bytes::from_static(b"early-hello")))
            .await
            .unwrap();
        // Give the waiter loop a moment to buffer the early message.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let (mut second, second_response) = connect_async(&url).await.unwrap();
        assert_eq!(
            second_response
                .headers()
                .get(RENDEZVOUS_STATE_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some(RENDEZVOUS_STATE_PAIRED)
        );
        assert_eq!(
            second.next().await.unwrap().unwrap().into_data(),
            b"early-hello"[..]
        );

        // Closing one side closes the bridged partner cleanly.
        first.close(None).await.unwrap();
        let closing = tokio::time::timeout(Duration::from_secs(5), second.next())
            .await
            .unwrap();
        assert!(matches!(closing, Some(Ok(Message::Close(_))) | None));

        shutdown.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn rejects_missing_empty_and_duplicate_join_tokens() {
        let (address, shutdown, task) = start_broker(BrokerLimits::default()).await;
        for bad_url in [
            format!("ws://{address}{DEFAULT_CONNECT_PATH}"),
            format!("ws://{address}{DEFAULT_CONNECT_PATH}?token="),
            format!("ws://{address}{DEFAULT_CONNECT_PATH}?token=a&token=b"),
        ] {
            let Error::Http(response) = connect_async(&bad_url).await.unwrap_err() else {
                panic!("expected HTTP rejection for {bad_url}");
            };
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }

        shutdown.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn answers_pings_on_idle_bridged_connections_and_reuses_token_for_multiple_pairs() {
        let (address, shutdown, task) = start_broker(BrokerLimits::default()).await;
        let url = crate::websocket_endpoint(address, "shared-room");

        let (mut a1, _) = connect_async(&url).await.unwrap();
        let (mut b1, _) = connect_async(&url).await.unwrap();
        // A second independent pair can also use the same token concurrently (or for reconnection).
        let (mut a2, _) = connect_async(&url).await.unwrap();
        let (mut b2, _) = connect_async(&url).await.unwrap();

        a1.send(Message::Ping(Bytes::from_static(b"keepalive")))
            .await
            .unwrap();
        let pong = tokio::time::timeout(Duration::from_secs(5), a1.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(pong, Message::Pong(Bytes::from_static(b"keepalive")));

        a1.send(Message::Binary(Bytes::from_static(b"pair-1")))
            .await
            .unwrap();
        a2.send(Message::Binary(Bytes::from_static(b"pair-2")))
            .await
            .unwrap();
        assert_eq!(b1.next().await.unwrap().unwrap().into_data(), b"pair-1"[..]);
        assert_eq!(b2.next().await.unwrap().unwrap().into_data(), b"pair-2"[..]);

        shutdown.cancel();
        task.await.unwrap().unwrap();
    }
}
