use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tower_http::cors::CorsLayer;
use tracing::{debug, error, warn};

use crate::config::Config;
use crate::nostr::{
    verify_nip42_auth, ClientMessage, Event, Filter, RelayMessage, KIND_GIFT_WRAP,
};
use crate::policy::{
    EventStore, PolicyReject, RelayPolicy, ReqScope, SaveOutcome, WotChecker, WotStats,
};

const BROADCAST_CAPACITY: usize = 2048;
const SUPPORTED_NIPS: [u16; 5] = [1, 11, 17, 42, 59];

/// Shared application state for the HTTP and WebSocket relay server.
#[derive(Clone)]
pub struct RelayState {
    pub config: Arc<Config>,
    pub policy: Arc<RelayPolicy>,
    pub store: Arc<dyn EventStore>,
    pub wot: Arc<dyn WotChecker>,
    pub broadcast_tx: broadcast::Sender<Arc<Event>>,
    shutdown_tx: watch::Sender<bool>,
}

impl RelayState {
    /// Construct a new `RelayState` from config, event store, and WoT checker.
    pub fn new(
        config: Arc<Config>,
        store: Arc<dyn EventStore>,
        wot: Arc<dyn WotChecker>,
    ) -> Self {
        let policy = Arc::new(RelayPolicy::new(config.policy.clone()));
        let (broadcast_tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            config,
            policy,
            store,
            wot,
            broadcast_tx,
            shutdown_tx,
        }
    }
}

#[derive(Debug, Serialize)]
struct Nip11Document<'a> {
    name: &'a str,
    description: &'a str,
    pubkey: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    contact: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    icon: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    banner: Option<&'a str>,
    supported_nips: [u16; 5],
    software: &'static str,
    version: &'static str,
    limitation: Nip11Limitation,
}

#[derive(Debug, Serialize)]
struct Nip11Limitation {
    max_message_length: usize,
    max_subscriptions: usize,
    max_filters: usize,
    max_limit: usize,
    auth_required: bool,
    restricted_writes: bool,
    payment_required: bool,
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    wot: WotStats,
}

struct ActiveSubscription {
    filters: Vec<Filter>,
    scope: ReqScope,
}

/// Build the Axum HTTP/WebSocket router for the relay.
pub fn build_router(state: RelayState) -> Router {
    Router::new()
        .route("/", get(root_handler))
        .route("/health", get(health_handler))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

/// Serve the relay on `listener` until `shutdown` resolves.
pub async fn serve(
    listener: TcpListener,
    state: RelayState,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let shutdown_tx = state.shutdown_tx.clone();
    let app = build_router(state);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown.await;
            let _ = shutdown_tx.send(true);
        })
        .await
        .map_err(anyhow::Error::from)
}

async fn root_handler(
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    headers: HeaderMap,
    State(state): State<RelayState>,
) -> Response {
    if let Ok(ws) = ws {
        // Allow slightly larger transport frames than `max_event_bytes` so we can
        // reply cleanly with a NIP-01 NOTICE before rejecting oversized payloads,
        // while still capping memory usage against abusive frames.
        let transport_cap = state
            .config
            .policy
            .max_event_bytes
            .saturating_mul(2)
            .max(1024 * 1024);
        return ws
            .max_message_size(transport_cap)
            .max_frame_size(transport_cap)
            .on_upgrade(move |socket| handle_socket(socket, state));
    }

    if wants_nip11(&headers) {
        let doc = Nip11Document {
            name: &state.config.info.name,
            description: &state.config.info.description,
            pubkey: &state.config.operator_pubkey,
            contact: state.config.info.contact.as_deref(),
            icon: state.config.info.icon.as_deref(),
            banner: state.config.info.banner.as_deref(),
            supported_nips: SUPPORTED_NIPS,
            software: "https://github.com/barrydeen/nip17-relay",
            version: env!("CARGO_PKG_VERSION"),
            limitation: Nip11Limitation {
                max_message_length: state.config.policy.max_event_bytes,
                max_subscriptions: state.config.policy.max_subscriptions_per_conn,
                max_filters: state.config.policy.max_filters_per_req,
                max_limit: state.config.policy.max_limit,
                auth_required: true,
                restricted_writes: true,
                payment_required: false,
            },
        };

        let body = match serde_json::to_string(&doc) {
            Ok(json) => json,
            Err(err) => {
                error!(error = %err, "failed to serialize NIP-11 document");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal serialization error",
                )
                    .into_response();
            }
        };

        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/nostr+json")],
            body,
        )
            .into_response();
    }

    let summary = format!(
        "{}\n{}\n\nThis is a NIP-17 Web-of-Trust Nostr relay (NIP-01, NIP-11, NIP-17, NIP-42, NIP-59).\nConnect with a Nostr client over WebSocket or request `Accept: application/nostr+json` for NIP-11 metadata.\n",
        state.config.info.name, state.config.info.description
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        summary,
    )
        .into_response()
}

async fn health_handler(State(state): State<RelayState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        wot: state.wot.stats(),
    })
}

fn wants_nip11(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|val| {
            val.split(',')
                .any(|part| part.trim().to_ascii_lowercase().starts_with("application/nostr+json"))
        })
}

fn generate_challenge() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn current_unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn send_relay_message(socket: &mut WebSocket, msg: &RelayMessage) -> Result<(), axum::Error> {
    let json = msg
        .to_json()
        .expect("RelayMessage serialization should never fail");
    socket.send(Message::Text(json.into())).await
}

async fn handle_socket(mut socket: WebSocket, state: RelayState) {
    let challenge = generate_challenge();
    if send_relay_message(&mut socket, &RelayMessage::auth(&challenge))
        .await
        .is_err()
    {
        return;
    }

    let mut broadcast_rx = state.broadcast_tx.subscribe();
    let mut shutdown_rx = state.shutdown_tx.subscribe();
    let mut authed_pubkey: Option<String> = None;
    let mut subscriptions: HashMap<String, ActiveSubscription> = HashMap::new();

    loop {
        tokio::select! {
            ws_item = socket.recv() => {
                match ws_item {
                    Some(Ok(msg)) => {
                        if !handle_ws_message(
                            msg,
                            &mut socket,
                            &state,
                            &challenge,
                            &mut authed_pubkey,
                            &mut subscriptions,
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Some(Err(err)) => {
                        debug!(error = %err, "websocket receive error");
                        break;
                    }
                    None => {
                        debug!("websocket connection closed by peer");
                        break;
                    }
                }
            }
            broadcast_res = broadcast_rx.recv() => {
                match broadcast_res {
                    Ok(event) => {
                        if !deliver_live_event(
                            &event,
                            &mut socket,
                            &state,
                            authed_pubkey.as_deref(),
                            &subscriptions,
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        warn!(skipped, "live event broadcast lagged; dropped messages for slow subscriber");
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        break;
                    }
                }
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    let _ = socket.send(Message::Close(None)).await;
                    break;
                }
            }
        }
    }
}

/// Handle a single incoming WebSocket frame. Returns `false` if the connection should close.
async fn handle_ws_message(
    msg: Message,
    socket: &mut WebSocket,
    state: &RelayState,
    challenge: &str,
    authed_pubkey: &mut Option<String>,
    subscriptions: &mut HashMap<String, ActiveSubscription>,
) -> bool {
    match msg {
        Message::Text(text) => {
            if text.len() > state.config.policy.max_event_bytes {
                let notice = RelayMessage::notice(format!(
                    "message too large: {} bytes exceeds maximum {}",
                    text.len(),
                    state.config.policy.max_event_bytes
                ));
                return send_relay_message(socket, &notice).await.is_ok();
            }

            let client_msg = match serde_json::from_str::<ClientMessage>(text.as_str()) {
                Ok(parsed) => parsed,
                Err(err) => {
                    let notice = RelayMessage::notice(format!("invalid message: {err}"));
                    return send_relay_message(socket, &notice).await.is_ok();
                }
            };

            match client_msg {
                ClientMessage::Auth(event) => {
                    handle_auth(event, socket, state, challenge, authed_pubkey, subscriptions).await
                }
                ClientMessage::Event(event) => {
                    handle_event(event, socket, state, challenge, authed_pubkey.as_deref()).await
                }
                ClientMessage::Req {
                    subscription_id,
                    filters,
                } => {
                    handle_req(
                        subscription_id,
                        filters,
                        socket,
                        state,
                        challenge,
                        authed_pubkey.as_deref(),
                        subscriptions,
                    )
                    .await
                }
                ClientMessage::Close(sub_id) => {
                    subscriptions.remove(&sub_id);
                    true
                }
            }
        }
        Message::Ping(payload) => socket.send(Message::Pong(payload)).await.is_ok(),
        Message::Pong(_) => true,
        Message::Close(_) => false,
        Message::Binary(_) => {
            let notice = RelayMessage::notice("binary frames are not supported");
            send_relay_message(socket, &notice).await.is_ok()
        }
    }
}

async fn handle_auth(
    event: Event,
    socket: &mut WebSocket,
    state: &RelayState,
    challenge: &str,
    authed_pubkey: &mut Option<String>,
    subscriptions: &mut HashMap<String, ActiveSubscription>,
) -> bool {
    let now_secs = current_unix_timestamp();
    match verify_nip42_auth(
        &event,
        challenge,
        &state.config.relay_url,
        now_secs,
        state.config.policy.auth_time_tolerance_secs,
    ) {
        Ok(pk) => {
            *authed_pubkey = Some(pk.clone());

            let pruned: Vec<String> = subscriptions
                .iter()
                .filter_map(|(sub_id, sub)| match sub.scope.gift_wrap_recipient_only.as_deref() {
                    Some(scoped_pk) if scoped_pk != pk => Some(sub_id.clone()),
                    _ => None,
                })
                .collect();

            for sub_id in pruned {
                subscriptions.remove(&sub_id);
                let closed = RelayMessage::closed(
                    sub_id,
                    "restricted: subscription closed after authenticated identity changed",
                );
                if send_relay_message(socket, &closed).await.is_err() {
                    return false;
                }
            }

            let ok = RelayMessage::ok(event.id, true, "");
            send_relay_message(socket, &ok).await.is_ok()
        }
        Err(err) => {
            let ok = RelayMessage::ok(event.id, false, format!("invalid: {err}"));
            send_relay_message(socket, &ok).await.is_ok()
        }
    }
}

async fn handle_event(
    event: Event,
    socket: &mut WebSocket,
    state: &RelayState,
    challenge: &str,
    authed_pubkey: Option<&str>,
) -> bool {
    if let Err(reject) =
        state
            .policy
            .authorize_publish(&event, authed_pubkey, state.wot.as_ref())
    {
        if matches!(reject, PolicyReject::AuthRequired(_))
            && send_relay_message(socket, &RelayMessage::auth(challenge))
                .await
                .is_err()
        {
            return false;
        }
        let ok = RelayMessage::ok(event.id, false, reject.to_relay_message());
        return send_relay_message(socket, &ok).await.is_ok();
    }

    match state.store.save_event(&event).await {
        Ok(SaveOutcome::Saved) | Ok(SaveOutcome::Replaced) => {
            let _ = state.broadcast_tx.send(Arc::new(event.clone()));
            let ok = RelayMessage::ok(event.id, true, "");
            send_relay_message(socket, &ok).await.is_ok()
        }
        Ok(SaveOutcome::Duplicate) => {
            let ok = RelayMessage::ok(event.id, true, "duplicate: already have this event");
            send_relay_message(socket, &ok).await.is_ok()
        }
        Err(err) => {
            error!(event_id = %event.id, error = %err, "failed to persist event");
            let ok = RelayMessage::ok(event.id, false, "error: internal storage error");
            send_relay_message(socket, &ok).await.is_ok()
        }
    }
}

async fn handle_req(
    sub_id: String,
    filters: Vec<Filter>,
    socket: &mut WebSocket,
    state: &RelayState,
    challenge: &str,
    authed_pubkey: Option<&str>,
    subscriptions: &mut HashMap<String, ActiveSubscription>,
) -> bool {
    if sub_id.is_empty() {
        let closed = RelayMessage::closed(sub_id, "invalid: subscription id cannot be empty");
        return send_relay_message(socket, &closed).await.is_ok();
    }

    let is_existing = subscriptions.contains_key(&sub_id);
    if !is_existing && subscriptions.len() >= state.config.policy.max_subscriptions_per_conn {
        let closed = RelayMessage::closed(
            sub_id,
            format!(
                "restricted: maximum concurrent subscriptions ({}) reached",
                state.config.policy.max_subscriptions_per_conn
            ),
        );
        return send_relay_message(socket, &closed).await.is_ok();
    }

    let scope = match state
        .policy
        .authorize_req(&filters, authed_pubkey, state.wot.as_ref())
    {
        Ok(scope) => scope,
        Err(reject) => {
            subscriptions.remove(&sub_id);
            if matches!(reject, PolicyReject::AuthRequired(_))
                && send_relay_message(socket, &RelayMessage::auth(challenge))
                    .await
                    .is_err()
            {
                return false;
            }
            let closed = RelayMessage::closed(sub_id, reject.to_relay_message());
            return send_relay_message(socket, &closed).await.is_ok();
        }
    };

    let events = match state
        .store
        .query_events(
            &filters,
            state.config.policy.max_limit,
            scope.gift_wrap_recipient_only.as_deref(),
        )
        .await
    {
        Ok(events) => events,
        Err(err) => {
            subscriptions.remove(&sub_id);
            error!(sub_id = %sub_id, error = %err, "failed to query events");
            let closed = RelayMessage::closed(sub_id, "error: internal storage error");
            return send_relay_message(socket, &closed).await.is_ok();
        }
    };

    for event in events {
        // Defense-in-depth: never emit kind 1059 unless scoped to an explicit p-tagged recipient.
        if event.kind == KIND_GIFT_WRAP {
            let Some(scoped_recipient) = scope.gift_wrap_recipient_only.as_deref() else {
                continue;
            };
            if !event.p_tags().contains(&scoped_recipient) {
                continue;
            }
        }
        let msg = RelayMessage::event(&sub_id, event);
        if send_relay_message(socket, &msg).await.is_err() {
            return false;
        }
    }

    if send_relay_message(socket, &RelayMessage::eose(&sub_id))
        .await
        .is_err()
    {
        return false;
    }

    subscriptions.insert(sub_id, ActiveSubscription { filters, scope });
    true
}

async fn deliver_live_event(
    event: &Event,
    socket: &mut WebSocket,
    state: &RelayState,
    authed_pubkey: Option<&str>,
    subscriptions: &HashMap<String, ActiveSubscription>,
) -> bool {
    if !state
        .policy
        .can_deliver_live(event, authed_pubkey, state.wot.as_ref())
    {
        return true;
    }

    for (sub_id, sub) in subscriptions {
        // Defense-in-depth: verify subscription scope also explicitly matches the gift wrap recipient.
        if event.kind == KIND_GIFT_WRAP {
            let Some(scoped_recipient) = sub.scope.gift_wrap_recipient_only.as_deref() else {
                continue;
            };
            if !event.p_tags().contains(&scoped_recipient) {
                continue;
            }
        }

        if sub.filters.iter().any(|f| f.matches(event)) {
            let msg = RelayMessage::event(sub_id, event.clone());
            if send_relay_message(socket, &msg).await.is_err() {
                return false;
            }
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashSet};
    use std::sync::Mutex;
    use std::time::Duration;

    use async_trait::async_trait;
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;
    use tokio_tungstenite::tungstenite::Message as WsMsg;

    use super::*;
    use crate::nostr::{generate_keypair, sign_event, KIND_AUTH, KIND_DM_RELAY_LIST};
    use crate::policy::{StoreError, WotCacheSnapshot};

    struct MockWot {
        allowed: HashSet<String>,
        stats: WotStats,
    }

    impl MockWot {
        fn new(pubkeys: impl IntoIterator<Item = String>) -> Self {
            let allowed: HashSet<String> = pubkeys.into_iter().collect();
            let total = allowed.len();
            Self {
                allowed,
                stats: WotStats {
                    total_pubkeys: total,
                    hop0_count: 1,
                    hop1_count: total.saturating_sub(1),
                    hop2_count: 0,
                    last_refreshed_unix: Some(1_700_000_000),
                },
            }
        }
    }

    impl WotChecker for MockWot {
        fn is_allowed(&self, pubkey_hex: &str) -> bool {
            self.allowed.contains(pubkey_hex)
        }

        fn stats(&self) -> WotStats {
            self.stats.clone()
        }
    }

    #[derive(Default)]
    struct MockStore {
        events: Mutex<Vec<Event>>,
    }

    #[async_trait]
    impl EventStore for MockStore {
        async fn save_event(&self, event: &Event) -> Result<SaveOutcome, StoreError> {
            let mut guard = self.events.lock().unwrap();
            if guard.iter().any(|e| e.id == event.id) {
                return Ok(SaveOutcome::Duplicate);
            }
            if event.kind == KIND_DM_RELAY_LIST {
                let prev_len = guard.len();
                guard.retain(|e| !(e.kind == KIND_DM_RELAY_LIST && e.pubkey == event.pubkey));
                guard.push(event.clone());
                return if guard.len() == prev_len {
                    Ok(SaveOutcome::Replaced)
                } else {
                    Ok(SaveOutcome::Saved)
                };
            }
            guard.push(event.clone());
            Ok(SaveOutcome::Saved)
        }

        async fn query_events(
            &self,
            filters: &[Filter],
            max_limit: usize,
            gift_wrap_recipient_only: Option<&str>,
        ) -> Result<Vec<Event>, StoreError> {
            let guard = self.events.lock().unwrap();
            let mut matched = Vec::new();
            let mut seen = HashSet::new();

            for event in guard.iter() {
                if event.kind == KIND_GIFT_WRAP {
                    match gift_wrap_recipient_only {
                        Some(pk) if event.p_tags().contains(&pk) => {}
                        _ => continue,
                    }
                }
                if filters.iter().any(|f| f.matches(event)) && seen.insert(event.id.clone()) {
                    matched.push(event.clone());
                }
            }

            matched.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.id.cmp(&b.id)));
            matched.truncate(max_limit);
            Ok(matched)
        }

        async fn load_wot_cache(&self) -> Result<Option<WotCacheSnapshot>, StoreError> {
            Ok(None)
        }

        async fn save_wot_cache(&self, _snapshot: &WotCacheSnapshot) -> Result<(), StoreError> {
            Ok(())
        }
    }

    struct TestServer {
        addr: std::net::SocketAddr,
        relay_url: String,
        shutdown_tx: Option<oneshot::Sender<()>>,
        handle: tokio::task::JoinHandle<()>,
    }

    impl TestServer {
        async fn start(config: Config, store: Arc<dyn EventStore>, wot: Arc<dyn WotChecker>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let relay_url = format!("ws://{addr}");
            let mut config = config;
            config.relay_url = relay_url.clone();
            config.listen_addr = addr.to_string();

            let state = RelayState::new(Arc::new(config), store, wot);
            let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
            let handle = tokio::spawn(async move {
                let _ = serve(listener, state, async move {
                    let _ = shutdown_rx.await;
                })
                .await;
            });

            Self {
                addr,
                relay_url,
                shutdown_tx: Some(shutdown_tx),
                handle,
            }
        }

        async fn stop(mut self) {
            if let Some(tx) = self.shutdown_tx.take() {
                let _ = tx.send(());
            }
            let _ = tokio::time::timeout(Duration::from_secs(3), self.handle).await;
        }
    }

    async fn http_get(addr: std::net::SocketAddr, path: &str, accept: Option<&str>) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
        if let Some(accept) = accept {
            req.push_str(&format!("Accept: {accept}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        resp
    }

    async fn ws_send(
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        msg: &ClientMessage,
    ) {
        let text = serde_json::to_string(msg).unwrap();
        ws.send(WsMsg::Text(text.into())).await.unwrap();
    }

    async fn ws_recv(
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    ) -> RelayMessage {
        let frame = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .expect("timed out waiting for WS frame")
            .expect("WS stream ended unexpectedly")
            .expect("WS error");
        match frame {
            WsMsg::Text(t) => serde_json::from_str(&t).unwrap(),
            other => panic!("expected text frame, got {other:?}"),
        }
    }

    async fn ws_authenticate(
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        signing_key: &k256::schnorr::SigningKey,
        challenge: &str,
        relay_url: &str,
    ) {
        let auth_event = sign_event(
            signing_key,
            current_unix_timestamp(),
            KIND_AUTH,
            vec![
                vec!["relay".into(), relay_url.into()],
                vec!["challenge".into(), challenge.into()],
            ],
            "",
        )
        .unwrap();
        let expected_id = auth_event.id.clone();
        ws_send(ws, &ClientMessage::Auth(auth_event)).await;
        let reply = ws_recv(ws).await;
        assert_eq!(reply, RelayMessage::ok(expected_id, true, ""));
    }

    fn base_config(operator_pk: &str) -> Config {
        let mut cfg = Config {
            operator_pubkey: operator_pk.to_string(),
            ..Default::default()
        };
        cfg.info.contact = Some("mailto:op@example.com".into());
        cfg
    }

    #[tokio::test]
    async fn nip11_info_text_and_health_endpoints() {
        let (_op_sk, op_pk) = generate_keypair();
        let (_alice_sk, alice_pk) = generate_keypair();
        let store = Arc::new(MockStore::default());
        let wot = Arc::new(MockWot::new([op_pk.clone(), alice_pk]));
        let server = TestServer::start(base_config(&op_pk), store, wot).await;

        // NIP-11 JSON document
        let nip11_resp = http_get(server.addr, "/", Some("application/nostr+json")).await;
        assert!(nip11_resp.starts_with("HTTP/1.1 200 OK"));
        let lower = nip11_resp.to_ascii_lowercase();
        assert!(lower.contains("content-type: application/nostr+json"));
        assert!(lower.contains("access-control-allow-origin: *"));
        let (_, body) = nip11_resp.split_once("\r\n\r\n").unwrap();
        let doc: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(doc["pubkey"], op_pk);
        assert_eq!(doc["contact"], "mailto:op@example.com");
        assert_eq!(doc["supported_nips"], serde_json::json!([1, 11, 17, 42, 59]));
        assert_eq!(doc["software"], "https://github.com/barrydeen/nip17-relay");
        assert_eq!(doc["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(doc["limitation"]["auth_required"], true);
        assert_eq!(doc["limitation"]["restricted_writes"], true);
        assert_eq!(doc["limitation"]["payment_required"], false);

        // Plain HTTP description
        let text_resp = http_get(server.addr, "/", Some("text/html")).await;
        assert!(text_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(text_resp.contains("NIP-17 Web-of-Trust Nostr relay"));

        // Health endpoint
        let health_resp = http_get(server.addr, "/health", None).await;
        assert!(health_resp.starts_with("HTTP/1.1 200 OK"));
        let (_, health_body) = health_resp.split_once("\r\n\r\n").unwrap();
        let health: serde_json::Value = serde_json::from_str(health_body).unwrap();
        assert_eq!(health["status"], "ok");
        assert_eq!(health["wot"]["total_pubkeys"], 2);
        assert_eq!(health["wot"]["hop0_count"], 1);
        assert_eq!(health["wot"]["hop1_count"], 1);

        server.stop().await;
    }

    #[tokio::test]
    async fn nip42_auth_and_oversized_frame_rejection() {
        let (alice_sk, alice_pk) = generate_keypair();
        let store = Arc::new(MockStore::default());
        let wot = Arc::new(MockWot::new([alice_pk.clone()]));
        let mut cfg = base_config(&alice_pk);
        cfg.policy.max_event_bytes = 1024;
        let server = TestServer::start(cfg, store, wot).await;

        let (mut ws, _) = tokio_tungstenite::connect_async(&server.relay_url)
            .await
            .unwrap();

        // Immediate AUTH challenge on connect
        let challenge = match ws_recv(&mut ws).await {
            RelayMessage::Auth(c) => {
                assert_eq!(c.len(), 64);
                c
            }
            other => panic!("expected AUTH challenge, got {other:?}"),
        };

        // Oversized text frame rejected cleanly with NOTICE
        let huge = "x".repeat(1200);
        ws.send(WsMsg::Text(huge.into())).await.unwrap();
        match ws_recv(&mut ws).await {
            RelayMessage::Notice(msg) => assert!(msg.contains("too large")),
            other => panic!("expected NOTICE for oversized frame, got {other:?}"),
        }

        // Wrong challenge -> OK false
        let bad_auth = sign_event(
            &alice_sk,
            current_unix_timestamp(),
            KIND_AUTH,
            vec![
                vec!["relay".into(), server.relay_url.clone()],
                vec!["challenge".into(), "wrong-challenge".into()],
            ],
            "",
        )
        .unwrap();
        ws_send(&mut ws, &ClientMessage::Auth(bad_auth.clone())).await;
        match ws_recv(&mut ws).await {
            RelayMessage::Ok {
                event_id,
                accepted,
                message,
            } => {
                assert_eq!(event_id, bad_auth.id);
                assert!(!accepted);
                assert!(message.starts_with("invalid:"));
            }
            other => panic!("expected OK false, got {other:?}"),
        }

        // Valid auth -> OK true
        ws_authenticate(&mut ws, &alice_sk, &challenge, &server.relay_url).await;

        let _ = ws.close(None).await;
        server.stop().await;
    }

    #[tokio::test]
    async fn gift_wrap_publish_subscribe_privacy_and_live_delivery() {
        let (alice_sk, alice_pk) = generate_keypair();
        let (bob_sk, bob_pk) = generate_keypair();
        let (outsider_sk, _outsider_pk) = generate_keypair();
        let (ephemeral_sk, _) = generate_keypair();

        let store = Arc::new(MockStore::default());
        let wot = Arc::new(MockWot::new([alice_pk.clone(), bob_pk.clone()]));
        let server = TestServer::start(base_config(&alice_pk), store, wot).await;

        // Connect Alice, Bob, and Outsider
        let (mut alice_ws, _) = tokio_tungstenite::connect_async(&server.relay_url)
            .await
            .unwrap();
        let alice_challenge = match ws_recv(&mut alice_ws).await {
            RelayMessage::Auth(c) => c,
            other => panic!("expected AUTH, got {other:?}"),
        };

        let (mut bob_ws, _) = tokio_tungstenite::connect_async(&server.relay_url)
            .await
            .unwrap();
        let bob_challenge = match ws_recv(&mut bob_ws).await {
            RelayMessage::Auth(c) => c,
            other => panic!("expected AUTH, got {other:?}"),
        };

        let (mut outsider_ws, _) = tokio_tungstenite::connect_async(&server.relay_url)
            .await
            .unwrap();
        let outsider_challenge = match ws_recv(&mut outsider_ws).await {
            RelayMessage::Auth(c) => c,
            other => panic!("expected AUTH, got {other:?}"),
        };

        // Gift wrap from ephemeral key addressed to Bob
        let gift_wrap_to_bob = sign_event(
            &ephemeral_sk,
            1_700_000_010,
            KIND_GIFT_WRAP,
            vec![vec!["p".into(), bob_pk.clone()]],
            "encrypted-for-bob",
        )
        .unwrap();

        // Unauthenticated publish -> AUTH resend + OK false (auth-required)
        ws_send(&mut alice_ws, &ClientMessage::Event(gift_wrap_to_bob.clone())).await;
        assert_eq!(ws_recv(&mut alice_ws).await, RelayMessage::Auth(alice_challenge.clone()));
        match ws_recv(&mut alice_ws).await {
            RelayMessage::Ok {
                event_id,
                accepted,
                message,
            } => {
                assert_eq!(event_id, gift_wrap_to_bob.id);
                assert!(!accepted);
                assert!(message.starts_with("auth-required:"));
            }
            other => panic!("expected OK false auth-required, got {other:?}"),
        }

        // Authenticate all three clients
        ws_authenticate(&mut alice_ws, &alice_sk, &alice_challenge, &server.relay_url).await;
        ws_authenticate(&mut bob_ws, &bob_sk, &bob_challenge, &server.relay_url).await;
        ws_authenticate(
            &mut outsider_ws,
            &outsider_sk,
            &outsider_challenge,
            &server.relay_url,
        )
        .await;

        // Outsider cannot publish or subscribe to kind 1059
        ws_send(
            &mut outsider_ws,
            &ClientMessage::Event(gift_wrap_to_bob.clone()),
        )
        .await;
        match ws_recv(&mut outsider_ws).await {
            RelayMessage::Ok {
                accepted, message, ..
            } => {
                assert!(!accepted);
                assert!(message.starts_with("restricted:"));
            }
            other => panic!("expected restricted OK, got {other:?}"),
        }

        ws_send(
            &mut outsider_ws,
            &ClientMessage::Req {
                subscription_id: "outsider-sub".into(),
                filters: vec![Filter {
                    kinds: Some(vec![KIND_GIFT_WRAP]),
                    ..Default::default()
                }],
            },
        )
        .await;
        match ws_recv(&mut outsider_ws).await {
            RelayMessage::Closed {
                subscription_id,
                message,
            } => {
                assert_eq!(subscription_id, "outsider-sub");
                assert!(message.starts_with("restricted:"));
            }
            other => panic!("expected CLOSED restricted, got {other:?}"),
        }

        // Both Alice and Bob subscribe to ALL kind 1059 events (including Bob's #p for Alice to test privacy!)
        let mut bob_p_tags = BTreeMap::new();
        bob_p_tags.insert("#p".into(), vec![bob_pk.clone()]);
        ws_send(
            &mut alice_ws,
            &ClientMessage::Req {
                subscription_id: "alice-snoop".into(),
                filters: vec![Filter {
                    kinds: Some(vec![KIND_GIFT_WRAP]),
                    tags: bob_p_tags.clone(),
                    ..Default::default()
                }],
            },
        )
        .await;
        assert_eq!(ws_recv(&mut alice_ws).await, RelayMessage::eose("alice-snoop"));

        ws_send(
            &mut bob_ws,
            &ClientMessage::Req {
                subscription_id: "bob-inbox".into(),
                filters: vec![Filter {
                    kinds: Some(vec![KIND_GIFT_WRAP]),
                    tags: bob_p_tags,
                    ..Default::default()
                }],
            },
        )
        .await;
        assert_eq!(ws_recv(&mut bob_ws).await, RelayMessage::eose("bob-inbox"));

        // Alice publishes gift wrap to Bob -> accepted
        ws_send(&mut alice_ws, &ClientMessage::Event(gift_wrap_to_bob.clone())).await;
        assert_eq!(
            ws_recv(&mut alice_ws).await,
            RelayMessage::ok(gift_wrap_to_bob.id.clone(), true, "")
        );

        // Bob receives live delivery on "bob-inbox"
        assert_eq!(
            ws_recv(&mut bob_ws).await,
            RelayMessage::event("bob-inbox", gift_wrap_to_bob.clone())
        );

        // Alice MUST NOT receive Bob's gift wrap live even though her filter requested #p = bob
        let alice_live = tokio::time::timeout(Duration::from_millis(150), alice_ws.next()).await;
        assert!(
            alice_live.is_err(),
            "Alice must never receive a gift wrap addressed to Bob"
        );

        // Duplicate publish returns OK true with duplicate prefix
        ws_send(&mut alice_ws, &ClientMessage::Event(gift_wrap_to_bob.clone())).await;
        match ws_recv(&mut alice_ws).await {
            RelayMessage::Ok {
                event_id,
                accepted,
                message,
            } => {
                assert_eq!(event_id, gift_wrap_to_bob.id);
                assert!(accepted);
                assert!(message.starts_with("duplicate:"));
            }
            other => panic!("expected duplicate OK, got {other:?}"),
        }

        // Historical REQ by Alice for Bob's gift wraps returns 0 events (only EOSE)
        ws_send(
            &mut alice_ws,
            &ClientMessage::Req {
                subscription_id: "alice-hist".into(),
                filters: vec![Filter {
                    kinds: Some(vec![KIND_GIFT_WRAP]),
                    ..Default::default()
                }],
            },
        )
        .await;
        assert_eq!(ws_recv(&mut alice_ws).await, RelayMessage::eose("alice-hist"));

        // Historical REQ by Bob returns his gift wrap + EOSE
        ws_send(
            &mut bob_ws,
            &ClientMessage::Req {
                subscription_id: "bob-hist".into(),
                filters: vec![Filter {
                    kinds: Some(vec![KIND_GIFT_WRAP]),
                    ..Default::default()
                }],
            },
        )
        .await;
        assert_eq!(
            ws_recv(&mut bob_ws).await,
            RelayMessage::event("bob-hist", gift_wrap_to_bob.clone())
        );
        assert_eq!(ws_recv(&mut bob_ws).await, RelayMessage::eose("bob-hist"));

        // CLOSE removes subscription so subsequent live events are no longer delivered
        ws_send(&mut bob_ws, &ClientMessage::Close("bob-inbox".into())).await;
        ws_send(&mut bob_ws, &ClientMessage::Close("bob-hist".into())).await;
        // Synchronize Bob's connection via Ping/Pong so the server has processed both CLOSE frames
        bob_ws.send(WsMsg::Ping(vec![1, 2, 3].into())).await.unwrap();
        let pong = tokio::time::timeout(Duration::from_secs(3), bob_ws.next())
            .await
            .expect("timed out waiting for Pong")
            .expect("WS closed")
            .expect("WS error");
        assert!(matches!(pong, WsMsg::Pong(_)));

        let second_gw = sign_event(
            &ephemeral_sk,
            1_700_000_011,
            KIND_GIFT_WRAP,
            vec![vec!["p".into(), bob_pk.clone()]],
            "second-encrypted-for-bob",
        )
        .unwrap();
        ws_send(&mut alice_ws, &ClientMessage::Event(second_gw.clone())).await;
        assert_eq!(
            ws_recv(&mut alice_ws).await,
            RelayMessage::ok(second_gw.id, true, "")
        );
        let bob_after_close = tokio::time::timeout(Duration::from_millis(150), bob_ws.next()).await;
        assert!(
            bob_after_close.is_err(),
            "Bob should not receive live events after CLOSE"
        );

        let _ = alice_ws.close(None).await;
        let _ = bob_ws.close(None).await;
        let _ = outsider_ws.close(None).await;
        server.stop().await;
    }

    #[tokio::test]
    async fn reauth_prunes_mismatched_gift_wrap_subscriptions_and_public_dm_relay_list_works() {
        let (alice_sk, alice_pk) = generate_keypair();
        let (bob_sk, bob_pk) = generate_keypair();
        let store = Arc::new(MockStore::default());
        let wot = Arc::new(MockWot::new([alice_pk.clone(), bob_pk.clone()]));
        let server = TestServer::start(base_config(&alice_pk), store, wot).await;

        let (mut ws, _) = tokio_tungstenite::connect_async(&server.relay_url)
            .await
            .unwrap();
        let challenge = match ws_recv(&mut ws).await {
            RelayMessage::Auth(c) => c,
            other => panic!("expected AUTH, got {other:?}"),
        };

        // Unauthenticated client can query kind 10050 when public_read_dm_relay_list = true
        ws_send(
            &mut ws,
            &ClientMessage::Req {
                subscription_id: "dm-list".into(),
                filters: vec![Filter {
                    kinds: Some(vec![KIND_DM_RELAY_LIST]),
                    ..Default::default()
                }],
            },
        )
        .await;
        assert_eq!(ws_recv(&mut ws).await, RelayMessage::eose("dm-list"));

        // Authenticate as Alice and open a kind 1059 subscription
        ws_authenticate(&mut ws, &alice_sk, &challenge, &server.relay_url).await;
        ws_send(
            &mut ws,
            &ClientMessage::Req {
                subscription_id: "gw-sub".into(),
                filters: vec![Filter {
                    kinds: Some(vec![KIND_GIFT_WRAP]),
                    ..Default::default()
                }],
            },
        )
        .await;
        assert_eq!(ws_recv(&mut ws).await, RelayMessage::eose("gw-sub"));

        // Re-authenticate on the same connection as Bob -> gw-sub is pruned with CLOSED, then OK
        let bob_auth = sign_event(
            &bob_sk,
            current_unix_timestamp(),
            KIND_AUTH,
            vec![
                vec!["relay".into(), server.relay_url.clone()],
                vec!["challenge".into(), challenge.clone()],
            ],
            "",
        )
        .unwrap();
        ws_send(&mut ws, &ClientMessage::Auth(bob_auth.clone())).await;

        match ws_recv(&mut ws).await {
            RelayMessage::Closed {
                subscription_id,
                message,
            } => {
                assert_eq!(subscription_id, "gw-sub");
                assert!(message.starts_with("restricted:"));
            }
            other => panic!("expected CLOSED for pruned gw-sub, got {other:?}"),
        }
        assert_eq!(
            ws_recv(&mut ws).await,
            RelayMessage::ok(bob_auth.id, true, "")
        );

        // Publish Alice's kind 10050 from a separate Alice connection; existing "dm-list" sub on `ws` still receives it
        let (mut alice_ws, _) = tokio_tungstenite::connect_async(&server.relay_url)
            .await
            .unwrap();
        let alice_challenge = match ws_recv(&mut alice_ws).await {
            RelayMessage::Auth(c) => c,
            other => panic!("expected AUTH, got {other:?}"),
        };
        ws_authenticate(&mut alice_ws, &alice_sk, &alice_challenge, &server.relay_url).await;

        let dm_list = sign_event(
            &alice_sk,
            1_700_000_020,
            KIND_DM_RELAY_LIST,
            vec![vec!["relay".into(), server.relay_url.clone()]],
            "",
        )
        .unwrap();
        ws_send(&mut alice_ws, &ClientMessage::Event(dm_list.clone())).await;
        assert_eq!(
            ws_recv(&mut alice_ws).await,
            RelayMessage::ok(dm_list.id.clone(), true, "")
        );
        assert_eq!(
            ws_recv(&mut ws).await,
            RelayMessage::event("dm-list", dm_list)
        );

        let _ = alice_ws.close(None).await;
        let _ = ws.close(None).await;
        server.stop().await;
    }

    #[tokio::test]
    async fn enforces_max_subscriptions_and_allows_updating_existing_sub() {
        let (_alice_sk, alice_pk) = generate_keypair();
        let store = Arc::new(MockStore::default());
        let wot = Arc::new(MockWot::new([alice_pk.clone()]));
        let mut cfg = base_config(&alice_pk);
        cfg.policy.max_subscriptions_per_conn = 1;
        let server = TestServer::start(cfg, store, wot).await;

        let (mut ws, _) = tokio_tungstenite::connect_async(&server.relay_url)
            .await
            .unwrap();
        let _ = ws_recv(&mut ws).await; // initial AUTH

        let dm_filter = Filter {
            kinds: Some(vec![KIND_DM_RELAY_LIST]),
            ..Default::default()
        };

        // First sub succeeds
        ws_send(
            &mut ws,
            &ClientMessage::Req {
                subscription_id: "sub-1".into(),
                filters: vec![dm_filter.clone()],
            },
        )
        .await;
        assert_eq!(ws_recv(&mut ws).await, RelayMessage::eose("sub-1"));

        // Second distinct sub exceeds max_subscriptions_per_conn = 1
        ws_send(
            &mut ws,
            &ClientMessage::Req {
                subscription_id: "sub-2".into(),
                filters: vec![dm_filter.clone()],
            },
        )
        .await;
        match ws_recv(&mut ws).await {
            RelayMessage::Closed {
                subscription_id,
                message,
            } => {
                assert_eq!(subscription_id, "sub-2");
                assert!(message.starts_with("restricted:"));
            }
            other => panic!("expected CLOSED for max subscriptions, got {other:?}"),
        }

        // Updating existing sub-1 still succeeds
        ws_send(
            &mut ws,
            &ClientMessage::Req {
                subscription_id: "sub-1".into(),
                filters: vec![dm_filter],
            },
        )
        .await;
        assert_eq!(ws_recv(&mut ws).await, RelayMessage::eose("sub-1"));

        let _ = ws.close(None).await;
        server.stop().await;
    }

    #[tokio::test]
    async fn rejected_req_reusing_existing_sub_id_removes_subscription() {
        let (alice_sk, alice_pk) = generate_keypair();
        let store = Arc::new(MockStore::default());
        let wot = Arc::new(MockWot::new([alice_pk.clone()]));
        let server = TestServer::start(base_config(&alice_pk), store, wot).await;

        let (mut unauth_ws, _) = tokio_tungstenite::connect_async(&server.relay_url)
            .await
            .unwrap();
        let challenge = match ws_recv(&mut unauth_ws).await {
            RelayMessage::Auth(c) => c,
            other => panic!("expected AUTH, got {other:?}"),
        };

        // Open a valid public kind 10050 subscription on "sub-reuse"
        ws_send(
            &mut unauth_ws,
            &ClientMessage::Req {
                subscription_id: "sub-reuse".into(),
                filters: vec![Filter {
                    kinds: Some(vec![KIND_DM_RELAY_LIST]),
                    ..Default::default()
                }],
            },
        )
        .await;
        assert_eq!(ws_recv(&mut unauth_ws).await, RelayMessage::eose("sub-reuse"));

        // Reuse "sub-reuse" with an unauthorized kind 1059 filter -> AUTH resend + CLOSED
        ws_send(
            &mut unauth_ws,
            &ClientMessage::Req {
                subscription_id: "sub-reuse".into(),
                filters: vec![Filter {
                    kinds: Some(vec![KIND_GIFT_WRAP]),
                    ..Default::default()
                }],
            },
        )
        .await;
        assert_eq!(ws_recv(&mut unauth_ws).await, RelayMessage::Auth(challenge));
        match ws_recv(&mut unauth_ws).await {
            RelayMessage::Closed {
                subscription_id,
                message,
            } => {
                assert_eq!(subscription_id, "sub-reuse");
                assert!(message.starts_with("auth-required:"));
            }
            other => panic!("expected CLOSED auth-required, got {other:?}"),
        }

        // Now Alice publishes a kind 10050 event; "sub-reuse" was CLOSED and must NOT receive it
        let (mut alice_ws, _) = tokio_tungstenite::connect_async(&server.relay_url)
            .await
            .unwrap();
        let alice_challenge = match ws_recv(&mut alice_ws).await {
            RelayMessage::Auth(c) => c,
            other => panic!("expected AUTH, got {other:?}"),
        };
        ws_authenticate(&mut alice_ws, &alice_sk, &alice_challenge, &server.relay_url).await;

        let dm_list = sign_event(
            &alice_sk,
            1_700_000_030,
            KIND_DM_RELAY_LIST,
            vec![vec!["relay".into(), server.relay_url.clone()]],
            "",
        )
        .unwrap();
        ws_send(&mut alice_ws, &ClientMessage::Event(dm_list.clone())).await;
        assert_eq!(
            ws_recv(&mut alice_ws).await,
            RelayMessage::ok(dm_list.id, true, "")
        );

        let after_closed = tokio::time::timeout(Duration::from_millis(150), unauth_ws.next()).await;
        assert!(
            after_closed.is_err(),
            "CLOSED subscription must not continue receiving live events"
        );

        let _ = alice_ws.close(None).await;
        let _ = unauth_ws.close(None).await;
        server.stop().await;
    }
}
