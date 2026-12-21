use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use k256::schnorr::SigningKey;
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use nip17_relay::config::{Config, PolicyConfig, RelayInfoConfig, WotConfig};
use nip17_relay::nostr::{
    generate_keypair, sign_event, ClientMessage, Event, Filter, RelayMessage, KIND_AUTH,
    KIND_CONTACTS, KIND_DM_RELAY_LIST, KIND_GIFT_WRAP,
};
use nip17_relay::policy::{EventStore, WotChecker};
use nip17_relay::server::{self, RelayState};
use nip17_relay::storage::SqliteStore;
use nip17_relay::wot::WotManager;

type WsClient = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn make_contact_list(sk: &SigningKey, created_at: i64, follows: &[&str]) -> Event {
    let tags = follows
        .iter()
        .map(|pk| vec!["p".to_string(), (*pk).to_string()])
        .collect();
    sign_event(sk, created_at, KIND_CONTACTS, tags, "").unwrap()
}

/// Spawn a local mock upstream Nostr relay serving `events` (kind 3 contact lists).
async fn spawn_mock_upstream_relay(events: Vec<Event>) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("ws://{addr}");
    let events = Arc::new(events);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let events = Arc::clone(&events);
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    match msg {
                        WsMsg::Text(text) => {
                            let Ok(client_msg) = serde_json::from_str::<ClientMessage>(&text)
                            else {
                                continue;
                            };
                            match client_msg {
                                ClientMessage::Req {
                                    subscription_id,
                                    filters,
                                } => {
                                    for ev in events.iter() {
                                        if filters.iter().any(|f| f.matches(ev)) {
                                            let relay_msg =
                                                RelayMessage::event(&subscription_id, ev.clone())
                                                    .to_json()
                                                    .unwrap();
                                            if ws.send(WsMsg::Text(relay_msg.into())).await.is_err()
                                            {
                                                return;
                                            }
                                        }
                                    }
                                    let eose =
                                        RelayMessage::eose(&subscription_id).to_json().unwrap();
                                    let _ = ws.send(WsMsg::Text(eose.into())).await;
                                }
                                ClientMessage::Close(_) => {
                                    let _ = ws.close(None).await;
                                    return;
                                }
                                _ => {}
                            }
                        }
                        WsMsg::Close(_) => return,
                        _ => {}
                    }
                }
            });
        }
    });

    (url, handle)
}

struct RunningRelay {
    addr: SocketAddr,
    relay_url: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: JoinHandle<()>,
}

impl RunningRelay {
    async fn start(
        mut config: Config,
        store: Arc<dyn EventStore>,
        wot: Arc<dyn WotChecker>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let relay_url = format!("ws://{addr}");
        config.listen_addr = addr.to_string();
        config.relay_url = relay_url.clone();

        let state = RelayState::new(Arc::new(config), store, wot);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            server::serve(listener, state, async move {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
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
        tokio::time::timeout(Duration::from_secs(5), self.handle)
            .await
            .expect("relay did not shut down in time")
            .unwrap();
    }
}

async fn http_get_raw(addr: SocketAddr, path: &str, accept: Option<&str>) -> (String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(accept) = accept {
        req.push_str(&format!("Accept: {accept}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    let (headers, body) = resp
        .split_once("\r\n\r\n")
        .expect("invalid HTTP response without header/body separator");
    (headers.to_string(), body.to_string())
}

async fn ws_connect_and_get_challenge(url: &str) -> (WsClient, String) {
    let (mut ws, _) = tokio_tungstenite::connect_async(url)
        .await
        .expect("failed to connect WebSocket");
    let first = ws_recv(&mut ws).await;
    match first {
        RelayMessage::Auth(challenge) => {
            assert_eq!(challenge.len(), 64, "NIP-42 challenge must be 64-char hex");
            (ws, challenge)
        }
        other => panic!("expected initial AUTH challenge, got {other:?}"),
    }
}

async fn ws_send(ws: &mut WsClient, msg: &ClientMessage) {
    let text = serde_json::to_string(msg).unwrap();
    ws.send(WsMsg::Text(text.into())).await.unwrap();
}

async fn ws_recv(ws: &mut WsClient) -> RelayMessage {
    let frame = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("timed out waiting for relay message")
        .expect("WebSocket stream closed unexpectedly")
        .expect("WebSocket receive error");
    match frame {
        WsMsg::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected text WS frame, got {other:?}"),
    }
}

async fn ws_expect_no_message(ws: &mut WsClient, wait: Duration) {
    let res = tokio::time::timeout(wait, ws.next()).await;
    assert!(
        res.is_err(),
        "expected no message within {wait:?}, but received: {res:?}"
    );
}

async fn ws_auth(ws: &mut WsClient, sk: &SigningKey, challenge: &str, relay_url: &str) {
    let auth_ev = sign_event(
        sk,
        now_unix(),
        KIND_AUTH,
        vec![
            vec!["relay".into(), relay_url.into()],
            vec!["challenge".into(), challenge.into()],
        ],
        "",
    )
    .unwrap();
    let auth_id = auth_ev.id.clone();
    ws_send(ws, &ClientMessage::Auth(auth_ev)).await;
    let resp = ws_recv(ws).await;
    assert_eq!(
        resp,
        RelayMessage::Ok {
            event_id: auth_id,
            accepted: true,
            message: String::new(),
        }
    );
}

/// Receive events until `EOSE` for `expected_sub`, returning all received events.
async fn ws_collect_until_eose(ws: &mut WsClient, expected_sub: &str) -> Vec<Event> {
    let mut events = Vec::new();
    loop {
        match ws_recv(ws).await {
            RelayMessage::Event {
                subscription_id,
                event,
            } => {
                assert_eq!(subscription_id, expected_sub);
                events.push(event);
            }
            RelayMessage::Eose(sub_id) => {
                assert_eq!(sub_id, expected_sub);
                return events;
            }
            other => panic!("unexpected relay message while collecting EOSE: {other:?}"),
        }
    }
}

/// Collect `AUTH` + `OK` or `OK` + `AUTH` when an unauthenticated `EVENT` is rejected.
async fn ws_recv_auth_required_ok(ws: &mut WsClient, expected_event_id: &str) -> String {
    let m1 = ws_recv(ws).await;
    let m2 = ws_recv(ws).await;
    let ok_msg = match (m1, m2) {
        (
            RelayMessage::Auth(_),
            RelayMessage::Ok {
                event_id,
                accepted,
                message,
            },
        )
        | (
            RelayMessage::Ok {
                event_id,
                accepted,
                message,
            },
            RelayMessage::Auth(_),
        ) => {
            assert_eq!(event_id, expected_event_id);
            assert!(!accepted);
            message
        }
        other => panic!("expected AUTH + rejected OK, got {other:?}"),
    };
    assert!(
        ok_msg.starts_with("auth-required:"),
        "expected auth-required prefix, got: {ok_msg}"
    );
    ok_msg
}

/// Collect `AUTH` + `CLOSED` when an unauthenticated `REQ` is rejected.
async fn ws_recv_auth_required_closed(ws: &mut WsClient, expected_sub_id: &str) -> String {
    let m1 = ws_recv(ws).await;
    let m2 = ws_recv(ws).await;
    let closed_msg = match (m1, m2) {
        (
            RelayMessage::Auth(_),
            RelayMessage::Closed {
                subscription_id,
                message,
            },
        )
        | (
            RelayMessage::Closed {
                subscription_id,
                message,
            },
            RelayMessage::Auth(_),
        ) => {
            assert_eq!(subscription_id, expected_sub_id);
            message
        }
        other => panic!("expected AUTH + CLOSED, got {other:?}"),
    };
    assert!(
        closed_msg.starts_with("auth-required:"),
        "expected auth-required prefix, got: {closed_msg}"
    );
    closed_msg
}

#[tokio::test]
async fn end_to_end_nip17_wot_relay_full_lifecycle() {
    // 1. Keypairs: Operator (hop 0) -> Alice (hop 1) -> Bob (hop 2) -> Charlie (hop 3), plus Stranger.
    let (op_sk, op_pk) = generate_keypair();
    let (alice_sk, alice_pk) = generate_keypair();
    let (bob_sk, bob_pk) = generate_keypair();
    let (charlie_sk, charlie_pk) = generate_keypair();
    let (stranger_sk, stranger_pk) = generate_keypair();

    // Include an older kind 3 for Operator (following Stranger) and a forged kind 3 for Operator
    // to prove the WoT crawler selects newest valid kind 3 and rejects forged contact lists.
    let op_old_contacts = make_contact_list(&op_sk, 1_700_000_000, &[&stranger_pk]);
    let op_new_contacts = make_contact_list(&op_sk, 1_700_000_100, &[&alice_pk]);
    let mut op_forged_contacts = make_contact_list(&op_sk, 1_700_000_999, &[&stranger_pk]);
    op_forged_contacts.content = "tampered-sig".into();

    let alice_contacts = make_contact_list(&alice_sk, 1_700_000_101, &[&bob_pk]);
    let bob_contacts = make_contact_list(&bob_sk, 1_700_000_102, &[&charlie_pk]);

    let (upstream_url, upstream_handle) = spawn_mock_upstream_relay(vec![
        op_old_contacts,
        op_new_contacts,
        op_forged_contacts,
        alice_contacts,
        bob_contacts,
    ])
    .await;

    // 2. Wire up REAL SqliteStore (tempdir), REAL WotManager crawling upstream, and REAL server::serve.
    let tmp_dir = TempDir::new().unwrap();
    let db_path = tmp_dir.path().join("nip17-integration.db");
    let store = Arc::new(SqliteStore::open(&db_path).unwrap());

    let wot_config = WotConfig {
        bootstrap_relays: vec![upstream_url],
        max_hops: 2,
        refresh_interval_secs: 3600,
        relay_timeout_secs: 5,
        batch_size: 50,
        max_wot_size: 1000,
        extra_allowed_pubkeys: vec![],
        blocked_pubkeys: vec![],
    };

    let wot = Arc::new(WotManager::new(
        op_pk.clone(),
        wot_config.clone(),
        store.clone(),
    ));
    let wot_stats = wot.refresh_once().await.unwrap();
    assert_eq!(wot_stats.total_pubkeys, 3);
    assert_eq!(wot_stats.hop0_count, 1);
    assert_eq!(wot_stats.hop1_count, 1);
    assert_eq!(wot_stats.hop2_count, 1);
    assert!(wot.is_allowed(&op_pk));
    assert!(wot.is_allowed(&alice_pk));
    assert!(wot.is_allowed(&bob_pk));
    assert!(!wot.is_allowed(&charlie_pk));
    assert!(!wot.is_allowed(&stranger_pk));

    let relay_config = Config {
        listen_addr: "127.0.0.1:0".into(),
        relay_url: "ws://127.0.0.1:0".into(),
        operator_pubkey: op_pk.clone(),
        database_path: db_path.to_string_lossy().into_owned(),
        wot: wot_config.clone(),
        policy: PolicyConfig::default(),
        info: RelayInfoConfig {
            name: "Integration Test NIP-17 Relay".into(),
            description: "E2E test relay".into(),
            contact: Some("mailto:op@example.com".into()),
            icon: None,
            banner: None,
        },
    };

    let relay = RunningRelay::start(relay_config.clone(), store.clone(), wot.clone()).await;

    // -------------------------------------------------------------------------
    // Scenario 1: NIP-11 relay info document + CORS + /health WoT stats
    // -------------------------------------------------------------------------
    let (nip11_headers, nip11_body) =
        http_get_raw(relay.addr, "/", Some("application/nostr+json")).await;
    assert!(nip11_headers.starts_with("HTTP/1.1 200 OK"));
    assert!(
        nip11_headers
            .to_ascii_lowercase()
            .contains("content-type: application/nostr+json"),
        "missing NIP-11 content-type: {nip11_headers}"
    );
    assert!(
        nip11_headers
            .to_ascii_lowercase()
            .contains("access-control-allow-origin: *"),
        "missing CORS header: {nip11_headers}"
    );
    let nip11: Value = serde_json::from_str(&nip11_body).unwrap();
    assert_eq!(nip11["name"], "Integration Test NIP-17 Relay");
    assert_eq!(nip11["pubkey"], op_pk);
    assert_eq!(nip11["contact"], "mailto:op@example.com");
    assert_eq!(nip11["supported_nips"], serde_json::json!([1, 11, 17, 42, 59]));
    assert_eq!(nip11["limitation"]["auth_required"], true);
    assert_eq!(nip11["limitation"]["restricted_writes"], true);
    assert_eq!(nip11["limitation"]["payment_required"], false);

    let (health_headers, health_body) = http_get_raw(relay.addr, "/health", None).await;
    assert!(health_headers.starts_with("HTTP/1.1 200 OK"));
    assert!(health_headers
        .to_ascii_lowercase()
        .contains("access-control-allow-origin: *"));
    let health: Value = serde_json::from_str(&health_body).unwrap();
    assert_eq!(health["status"], "ok");
    assert_eq!(health["wot"]["total_pubkeys"], 3);
    assert_eq!(health["wot"]["hop0_count"], 1);
    assert_eq!(health["wot"]["hop1_count"], 1);
    assert_eq!(health["wot"]["hop2_count"], 1);
    assert!(health["wot"]["last_refreshed_unix"].is_i64());

    // -------------------------------------------------------------------------
    // Scenario 2: Unauthenticated client rejected with `auth-required:` on EVENT & REQ
    // -------------------------------------------------------------------------
    let (mut unauth_ws, _) = ws_connect_and_get_challenge(&relay.relay_url).await;
    let (ephem_unauth, _) = generate_keypair();
    let unauth_gw = sign_event(
        &ephem_unauth,
        now_unix(),
        KIND_GIFT_WRAP,
        vec![vec!["p".into(), bob_pk.clone()]],
        "ciphertext-unauth",
    )
    .unwrap();
    ws_send(&mut unauth_ws, &ClientMessage::Event(unauth_gw.clone())).await;
    ws_recv_auth_required_ok(&mut unauth_ws, &unauth_gw.id).await;

    ws_send(
        &mut unauth_ws,
        &ClientMessage::Req {
            subscription_id: "unauth-gw".into(),
            filters: vec![Filter {
                kinds: Some(vec![KIND_GIFT_WRAP]),
                ..Default::default()
            }],
        },
    )
    .await;
    ws_recv_auth_required_closed(&mut unauth_ws, "unauth-gw").await;

    ws_send(
        &mut unauth_ws,
        &ClientMessage::Req {
            subscription_id: "unauth-wildcard".into(),
            filters: vec![Filter::default()],
        },
    )
    .await;
    ws_recv_auth_required_closed(&mut unauth_ws, "unauth-wildcard").await;

    // -------------------------------------------------------------------------
    // Scenario 3: Hop-3 Charlie & unconnected Stranger authenticate via NIP-42,
    // then get rejected with `restricted:` on publishing & querying kind 1059
    // -------------------------------------------------------------------------
    for (label, outsider_sk) in [("charlie-hop3", &charlie_sk), ("stranger", &stranger_sk)] {
        let (mut ws, challenge) = ws_connect_and_get_challenge(&relay.relay_url).await;
        // Also exercise URL normalization (uppercase scheme + trailing slash)
        let noisy_relay_url = format!("{}/", relay.relay_url.replacen("ws://", "WS://", 1));
        ws_auth(&mut ws, outsider_sk, &challenge, &noisy_relay_url).await;

        let (ephem, _) = generate_keypair();
        let gw = sign_event(
            &ephem,
            now_unix(),
            KIND_GIFT_WRAP,
            vec![vec!["p".into(), bob_pk.clone()]],
            format!("from-{label}"),
        )
        .unwrap();
        let gw_id = gw.id.clone();
        ws_send(&mut ws, &ClientMessage::Event(gw)).await;
        match ws_recv(&mut ws).await {
            RelayMessage::Ok {
                event_id,
                accepted,
                message,
            } => {
                assert_eq!(event_id, gw_id);
                assert!(!accepted);
                assert!(
                    message.starts_with("restricted:"),
                    "{label} publish expected restricted:, got: {message}"
                );
            }
            other => panic!("expected rejected OK for {label}, got {other:?}"),
        }

        ws_send(
            &mut ws,
            &ClientMessage::Req {
                subscription_id: format!("{label}-sub"),
                filters: vec![Filter {
                    kinds: Some(vec![KIND_GIFT_WRAP]),
                    ..Default::default()
                }],
            },
        )
        .await;
        match ws_recv(&mut ws).await {
            RelayMessage::Closed {
                subscription_id,
                message,
            } => {
                assert_eq!(subscription_id, format!("{label}-sub"));
                assert!(
                    message.starts_with("restricted:"),
                    "{label} REQ expected restricted:, got: {message}"
                );
            }
            other => panic!("expected CLOSED for {label}, got {other:?}"),
        }
    }

    // -------------------------------------------------------------------------
    // Scenario 4: Alice (hop 1) authenticates & sends ephemeral-signed kind 1059 to Bob (hop 2)
    // -------------------------------------------------------------------------
    let (mut alice_ws, alice_challenge) = ws_connect_and_get_challenge(&relay.relay_url).await;
    ws_auth(&mut alice_ws, &alice_sk, &alice_challenge, &relay.relay_url).await;

    let (ephem_alice_to_bob, ephem_pk) = generate_keypair();
    assert_ne!(ephem_pk, alice_pk);
    assert!(!wot.is_allowed(&ephem_pk));

    let gw_alice_to_bob = sign_event(
        &ephem_alice_to_bob,
        now_unix(),
        KIND_GIFT_WRAP,
        vec![vec!["p".into(), bob_pk.clone()]],
        "encrypted-nip44-payload-from-alice-to-bob",
    )
    .unwrap();
    ws_send(
        &mut alice_ws,
        &ClientMessage::Event(gw_alice_to_bob.clone()),
    )
    .await;
    assert_eq!(
        ws_recv(&mut alice_ws).await,
        RelayMessage::Ok {
            event_id: gw_alice_to_bob.id.clone(),
            accepted: true,
            message: String::new(),
        }
    );

    // Duplicate gift wrap submission -> OK true with duplicate notice
    ws_send(
        &mut alice_ws,
        &ClientMessage::Event(gw_alice_to_bob.clone()),
    )
    .await;
    match ws_recv(&mut alice_ws).await {
        RelayMessage::Ok {
            event_id,
            accepted,
            message,
        } => {
            assert_eq!(event_id, gw_alice_to_bob.id);
            assert!(accepted);
            assert!(message.starts_with("duplicate:"));
        }
        other => panic!("expected duplicate OK, got {other:?}"),
    }

    // -------------------------------------------------------------------------
    // Scenario 5: Alice tries invalid / out-of-WoT recipient gift wraps
    // -------------------------------------------------------------------------
    // 5a. Addressed to Charlie (hop 3, outside WoT) -> restricted:
    let (ephem_to_charlie, _) = generate_keypair();
    let gw_to_charlie = sign_event(
        &ephem_to_charlie,
        now_unix(),
        KIND_GIFT_WRAP,
        vec![vec!["p".into(), charlie_pk.clone()]],
        "to-charlie",
    )
    .unwrap();
    ws_send(&mut alice_ws, &ClientMessage::Event(gw_to_charlie.clone())).await;
    match ws_recv(&mut alice_ws).await {
        RelayMessage::Ok {
            event_id,
            accepted,
            message,
        } => {
            assert_eq!(event_id, gw_to_charlie.id);
            assert!(!accepted);
            assert!(message.starts_with("restricted:"), "got: {message}");
        }
        other => panic!("expected restricted OK, got {other:?}"),
    }

    // 5b. Multiple p tags: one in WoT (Bob), one outside WoT (Charlie) -> restricted:
    let (ephem_multi, _) = generate_keypair();
    let gw_multi_mixed = sign_event(
        &ephem_multi,
        now_unix(),
        KIND_GIFT_WRAP,
        vec![
            vec!["p".into(), bob_pk.clone()],
            vec!["p".into(), charlie_pk.clone()],
        ],
        "mixed-recipients",
    )
    .unwrap();
    ws_send(&mut alice_ws, &ClientMessage::Event(gw_multi_mixed.clone())).await;
    match ws_recv(&mut alice_ws).await {
        RelayMessage::Ok {
            event_id,
            accepted,
            message,
        } => {
            assert_eq!(event_id, gw_multi_mixed.id);
            assert!(!accepted);
            assert!(message.starts_with("restricted:"), "got: {message}");
        }
        other => panic!("expected restricted OK for mixed p tags, got {other:?}"),
    }

    // 5c. Zero p tags -> invalid:
    let (ephem_nop, _) = generate_keypair();
    let gw_no_p = sign_event(&ephem_nop, now_unix(), KIND_GIFT_WRAP, vec![], "no-p").unwrap();
    ws_send(&mut alice_ws, &ClientMessage::Event(gw_no_p.clone())).await;
    match ws_recv(&mut alice_ws).await {
        RelayMessage::Ok {
            event_id,
            accepted,
            message,
        } => {
            assert_eq!(event_id, gw_no_p.id);
            assert!(!accepted);
            assert!(message.starts_with("invalid:"), "got: {message}");
        }
        other => panic!("expected invalid OK for zero p tags, got {other:?}"),
    }

    // 5d. Malformed/non-hex p tag only -> invalid:
    let (ephem_badp, _) = generate_keypair();
    let gw_bad_p = sign_event(
        &ephem_badp,
        now_unix(),
        KIND_GIFT_WRAP,
        vec![vec!["p".into(), "not-a-valid-64-char-hex-pubkey".into()]],
        "bad-p",
    )
    .unwrap();
    ws_send(&mut alice_ws, &ClientMessage::Event(gw_bad_p.clone())).await;
    match ws_recv(&mut alice_ws).await {
        RelayMessage::Ok {
            event_id,
            accepted,
            message,
        } => {
            assert_eq!(event_id, gw_bad_p.id);
            assert!(!accepted);
            assert!(message.starts_with("invalid:"), "got: {message}");
        }
        other => panic!("expected invalid OK for malformed p tag, got {other:?}"),
    }

    // -------------------------------------------------------------------------
    // Scenario 6: Bob (hop 2) authenticates, subscribes to kind 1059, receives Alice's gift wrap + EOSE
    // -------------------------------------------------------------------------
    let (mut bob_ws, bob_challenge) = ws_connect_and_get_challenge(&relay.relay_url).await;
    ws_auth(&mut bob_ws, &bob_sk, &bob_challenge, &relay.relay_url).await;

    ws_send(
        &mut bob_ws,
        &ClientMessage::Req {
            subscription_id: "bob-inbox".into(),
            filters: vec![Filter {
                kinds: Some(vec![KIND_GIFT_WRAP]),
                ..Default::default()
            }],
        },
    )
    .await;
    let bob_initial = ws_collect_until_eose(&mut bob_ws, "bob-inbox").await;
    assert_eq!(bob_initial, vec![gw_alice_to_bob.clone()]);

    // -------------------------------------------------------------------------
    // Scenario 7: Strict recipient isolation — Alice queries for Bob's gift wrap 4 ways -> ZERO events
    // -------------------------------------------------------------------------
    // 7a. #p: [bob]
    let mut p_bob_tags = BTreeMap::new();
    p_bob_tags.insert("#p".into(), vec![bob_pk.clone()]);
    ws_send(
        &mut alice_ws,
        &ClientMessage::Req {
            subscription_id: "alice-snoop-p-bob".into(),
            filters: vec![Filter {
                kinds: Some(vec![KIND_GIFT_WRAP]),
                tags: p_bob_tags,
                ..Default::default()
            }],
        },
    )
    .await;
    assert!(ws_collect_until_eose(&mut alice_ws, "alice-snoop-p-bob")
        .await
        .is_empty());

    // 7b. Unfiltered kind 1059
    ws_send(
        &mut alice_ws,
        &ClientMessage::Req {
            subscription_id: "alice-inbox".into(),
            filters: vec![Filter {
                kinds: Some(vec![KIND_GIFT_WRAP]),
                ..Default::default()
            }],
        },
    )
    .await;
    assert!(ws_collect_until_eose(&mut alice_ws, "alice-inbox")
        .await
        .is_empty());

    // 7c. By exact event id of Bob's gift wrap
    ws_send(
        &mut alice_ws,
        &ClientMessage::Req {
            subscription_id: "alice-snoop-id".into(),
            filters: vec![Filter {
                ids: Some(vec![gw_alice_to_bob.id.clone()]),
                ..Default::default()
            }],
        },
    )
    .await;
    assert!(ws_collect_until_eose(&mut alice_ws, "alice-snoop-id")
        .await
        .is_empty());

    // 7d. Wildcard filter `{}`
    ws_send(
        &mut alice_ws,
        &ClientMessage::Req {
            subscription_id: "alice-snoop-wild".into(),
            filters: vec![Filter::default()],
        },
    )
    .await;
    let alice_wild = ws_collect_until_eose(&mut alice_ws, "alice-snoop-wild").await;
    assert!(
        alice_wild.iter().all(|e| e.kind != KIND_GIFT_WRAP),
        "Alice received kind 1059 via wildcard filter: {alice_wild:?}"
    );

    // -------------------------------------------------------------------------
    // Scenario 8: Live delivery — Operator sends new ephemeral gift wrap to Bob;
    // Bob receives immediately; Alice (also subscribed) does NOT receive it.
    // -------------------------------------------------------------------------
    let (mut op_ws, op_challenge) = ws_connect_and_get_challenge(&relay.relay_url).await;
    ws_auth(&mut op_ws, &op_sk, &op_challenge, &relay.relay_url).await;

    let (ephem_op_to_bob, _) = generate_keypair();
    let gw_op_to_bob = sign_event(
        &ephem_op_to_bob,
        now_unix() + 1,
        KIND_GIFT_WRAP,
        vec![vec!["p".into(), bob_pk.clone()]],
        "live-gift-wrap-from-operator-to-bob",
    )
    .unwrap();
    ws_send(&mut op_ws, &ClientMessage::Event(gw_op_to_bob.clone())).await;
    assert_eq!(
        ws_recv(&mut op_ws).await,
        RelayMessage::Ok {
            event_id: gw_op_to_bob.id.clone(),
            accepted: true,
            message: String::new(),
        }
    );

    // Bob receives live event immediately
    assert_eq!(
        ws_recv(&mut bob_ws).await,
        RelayMessage::Event {
            subscription_id: "bob-inbox".into(),
            event: gw_op_to_bob.clone(),
        }
    );

    // Alice (who has active subscriptions alice-snoop-p-bob, alice-inbox, alice-snoop-id, alice-snoop-wild)
    // must NOT receive Bob's gift wrap!
    ws_expect_no_message(&mut alice_ws, Duration::from_millis(250)).await;

    // -------------------------------------------------------------------------
    // Scenario 9: Kind 10050 (DM relay list) publish, impersonation reject,
    // bad sig reject, replaceable semantics, and public unauthenticated read
    // -------------------------------------------------------------------------
    let bob_dm_list_v1 = sign_event(
        &bob_sk,
        1_700_000_500,
        KIND_DM_RELAY_LIST,
        vec![vec!["relay".into(), "wss://old.dm.example".into()]],
        "",
    )
    .unwrap();
    ws_send(&mut bob_ws, &ClientMessage::Event(bob_dm_list_v1.clone())).await;
    assert_eq!(
        ws_recv(&mut bob_ws).await,
        RelayMessage::Ok {
            event_id: bob_dm_list_v1.id.clone(),
            accepted: true,
            message: String::new(),
        }
    );

    // Alice tries to publish a kind 10050 signed by Bob (pubkey != authed Alice) -> restricted:
    let bob_dm_list_impersonated = sign_event(
        &bob_sk,
        1_700_000_550,
        KIND_DM_RELAY_LIST,
        vec![vec!["relay".into(), "wss://hijack.example".into()]],
        "",
    )
    .unwrap();
    ws_send(
        &mut alice_ws,
        &ClientMessage::Event(bob_dm_list_impersonated.clone()),
    )
    .await;
    // Drain Bob's v1 DM relay list if Alice's wildcard sub received it live, then check OK
    let mut alice_impersonate_ok = None;
    for _ in 0..3 {
        match ws_recv(&mut alice_ws).await {
            RelayMessage::Event { event, .. } if event.kind == KIND_DM_RELAY_LIST => continue,
            RelayMessage::Ok {
                event_id,
                accepted,
                message,
            } => {
                alice_impersonate_ok = Some((event_id, accepted, message));
                break;
            }
            other => panic!("unexpected message for Alice: {other:?}"),
        }
    }
    let (imp_id, imp_acc, imp_msg) = alice_impersonate_ok.expect("expected OK for Alice");
    assert_eq!(imp_id, bob_dm_list_impersonated.id);
    assert!(!imp_acc);
    assert!(imp_msg.starts_with("restricted:"), "got: {imp_msg}");

    // Bob tries to publish a kind 10050 with invalid signature -> invalid:
    let mut bad_sig_dm_list = sign_event(
        &bob_sk,
        1_700_000_560,
        KIND_DM_RELAY_LIST,
        vec![vec!["relay".into(), "wss://bad.example".into()]],
        "",
    )
    .unwrap();
    bad_sig_dm_list.content = "tampered".into();
    ws_send(&mut bob_ws, &ClientMessage::Event(bad_sig_dm_list.clone())).await;
    match ws_recv(&mut bob_ws).await {
        RelayMessage::Ok {
            event_id,
            accepted,
            message,
        } => {
            assert_eq!(event_id, bad_sig_dm_list.id);
            assert!(!accepted);
            assert!(message.starts_with("invalid:"), "got: {message}");
        }
        other => panic!("expected invalid OK for tampered sig, got {other:?}"),
    }

    // Bob publishes a newer kind 10050 -> replaces v1
    let bob_dm_list_v2 = sign_event(
        &bob_sk,
        1_700_000_600,
        KIND_DM_RELAY_LIST,
        vec![vec!["relay".into(), relay.relay_url.clone()]],
        "",
    )
    .unwrap();
    ws_send(&mut bob_ws, &ClientMessage::Event(bob_dm_list_v2.clone())).await;
    assert_eq!(
        ws_recv(&mut bob_ws).await,
        RelayMessage::Ok {
            event_id: bob_dm_list_v2.id.clone(),
            accepted: true,
            message: String::new(),
        }
    );

    // Unauthenticated client queries kind 10050 -> receives ONLY Bob's latest v2 (and zero kind 1059s!)
    ws_send(
        &mut unauth_ws,
        &ClientMessage::Req {
            subscription_id: "public-dm-lists".into(),
            filters: vec![Filter {
                kinds: Some(vec![KIND_DM_RELAY_LIST]),
                ..Default::default()
            }],
        },
    )
    .await;
    let public_events = ws_collect_until_eose(&mut unauth_ws, "public-dm-lists").await;
    assert_eq!(public_events, vec![bob_dm_list_v2.clone()]);

    // -------------------------------------------------------------------------
    // Scenario 10: Non-NIP-17 kind (kind 1 text note) from authenticated WoT user -> rejected `invalid:`
    // -------------------------------------------------------------------------
    let text_note = sign_event(&bob_sk, now_unix(), 1, vec![], "hello world").unwrap();
    ws_send(&mut bob_ws, &ClientMessage::Event(text_note.clone())).await;
    match ws_recv(&mut bob_ws).await {
        RelayMessage::Ok {
            event_id,
            accepted,
            message,
        } => {
            assert_eq!(event_id, text_note.id);
            assert!(!accepted);
            assert!(message.starts_with("invalid:"), "got: {message}");
        }
        other => panic!("expected invalid OK for kind 1 note, got {other:?}"),
    }

    // Also test re-authentication on Bob's connection to Alice: Bob's `bob-inbox` subscription
    // must be pruned with CLOSED, and a subsequent gift wrap to Bob must NOT arrive on that socket.
    let reauth_ev = sign_event(
        &alice_sk,
        now_unix(),
        KIND_AUTH,
        vec![
            vec!["relay".into(), relay.relay_url.clone()],
            vec!["challenge".into(), bob_challenge.clone()],
        ],
        "",
    )
    .unwrap();
    let reauth_id = reauth_ev.id.clone();
    ws_send(&mut bob_ws, &ClientMessage::Auth(reauth_ev)).await;
    assert_eq!(
        ws_recv(&mut bob_ws).await,
        RelayMessage::Closed {
            subscription_id: "bob-inbox".into(),
            message: "restricted: subscription closed after authenticated identity changed".into(),
        }
    );
    assert_eq!(
        ws_recv(&mut bob_ws).await,
        RelayMessage::Ok {
            event_id: reauth_id,
            accepted: true,
            message: String::new(),
        }
    );

    let (ephem_after_reauth, _) = generate_keypair();
    let gw_after_reauth = sign_event(
        &ephem_after_reauth,
        now_unix() + 2,
        KIND_GIFT_WRAP,
        vec![vec!["p".into(), bob_pk.clone()]],
        "must-not-leak-after-reauth",
    )
    .unwrap();
    ws_send(&mut op_ws, &ClientMessage::Event(gw_after_reauth.clone())).await;
    assert_eq!(
        ws_recv(&mut op_ws).await,
        RelayMessage::Ok {
            event_id: gw_after_reauth.id.clone(),
            accepted: true,
            message: String::new(),
        }
    );
    ws_expect_no_message(&mut bob_ws, Duration::from_millis(200)).await;

    // -------------------------------------------------------------------------
    // Scenario 11: Restart persistence — stop server & upstream relay, reopen SQLite
    // + WotManager::load_cached, verify cached WoT and stored events survive restart
    // -------------------------------------------------------------------------
    relay.stop().await;
    upstream_handle.abort();
    drop(store);
    drop(wot);

    let store_restarted = Arc::new(SqliteStore::open(&db_path).unwrap());
    let wot_restarted = Arc::new(WotManager::new(
        op_pk.clone(),
        WotConfig {
            // Unreachable bootstrap relay to prove cached WoT alone serves immediately
            bootstrap_relays: vec!["ws://127.0.0.1:1".into()],
            max_hops: 2,
            ..wot_config.clone()
        },
        store_restarted.clone(),
    ));
    assert!(wot_restarted.load_cached().await.unwrap());
    let cached_stats = wot_restarted.stats();
    assert_eq!(cached_stats.total_pubkeys, 3);
    assert_eq!(cached_stats.hop0_count, 1);
    assert_eq!(cached_stats.hop1_count, 1);
    assert_eq!(cached_stats.hop2_count, 1);

    let relay2 = RunningRelay::start(
        relay_config,
        store_restarted.clone(),
        wot_restarted.clone(),
    )
    .await;

    // Verify Bob still has WoT access and retrieves all 3 stored gift wraps
    let (mut bob_ws2, bob_challenge2) = ws_connect_and_get_challenge(&relay2.relay_url).await;
    ws_auth(&mut bob_ws2, &bob_sk, &bob_challenge2, &relay2.relay_url).await;
    ws_send(
        &mut bob_ws2,
        &ClientMessage::Req {
            subscription_id: "bob-after-restart".into(),
            filters: vec![Filter {
                kinds: Some(vec![KIND_GIFT_WRAP]),
                ..Default::default()
            }],
        },
    )
    .await;
    let bob_persisted = ws_collect_until_eose(&mut bob_ws2, "bob-after-restart").await;
    assert_eq!(bob_persisted.len(), 3);
    assert_eq!(
        bob_persisted,
        vec![gw_after_reauth, gw_op_to_bob, gw_alice_to_bob]
    );

    // Verify Bob's latest kind 10050 persisted across restart
    ws_send(
        &mut bob_ws2,
        &ClientMessage::Req {
            subscription_id: "dm-list-after-restart".into(),
            filters: vec![Filter {
                kinds: Some(vec![KIND_DM_RELAY_LIST]),
                ..Default::default()
            }],
        },
    )
    .await;
    let dm_persisted = ws_collect_until_eose(&mut bob_ws2, "dm-list-after-restart").await;
    assert_eq!(dm_persisted, vec![bob_dm_list_v2]);

    // Verify Charlie (hop 3) is still rejected after restart
    let (mut charlie_ws2, charlie_challenge2) =
        ws_connect_and_get_challenge(&relay2.relay_url).await;
    ws_auth(
        &mut charlie_ws2,
        &charlie_sk,
        &charlie_challenge2,
        &relay2.relay_url,
    )
    .await;
    ws_send(
        &mut charlie_ws2,
        &ClientMessage::Req {
            subscription_id: "charlie-after-restart".into(),
            filters: vec![Filter {
                kinds: Some(vec![KIND_GIFT_WRAP]),
                ..Default::default()
            }],
        },
    )
    .await;
    match ws_recv(&mut charlie_ws2).await {
        RelayMessage::Closed {
            subscription_id,
            message,
        } => {
            assert_eq!(subscription_id, "charlie-after-restart");
            assert!(message.starts_with("restricted:"));
        }
        other => panic!("expected restricted CLOSED for Charlie after restart, got {other:?}"),
    }

    relay2.stop().await;

    // Verify lowering max_hops (2 -> 1) on restart immediately excludes cached hop-2 Bob
    // while preserving hop-0 Operator and hop-1 Alice.
    let wot_hop1 = Arc::new(WotManager::new(
        op_pk.clone(),
        WotConfig {
            bootstrap_relays: vec!["ws://127.0.0.1:1".into()],
            max_hops: 1,
            ..wot_config
        },
        store_restarted,
    ));
    assert!(wot_hop1.load_cached().await.unwrap());
    let hop1_stats = wot_hop1.stats();
    assert_eq!(hop1_stats.total_pubkeys, 2);
    assert_eq!(hop1_stats.hop0_count, 1);
    assert_eq!(hop1_stats.hop1_count, 1);
    assert_eq!(hop1_stats.hop2_count, 0);
    assert!(wot_hop1.is_allowed(&op_pk));
    assert!(wot_hop1.is_allowed(&alice_pk));
    assert!(!wot_hop1.is_allowed(&bob_pk));
}

#[tokio::test]
async fn compiled_binary_starts_serves_health_and_nip11_and_exits_cleanly() {
    let tmp_dir = TempDir::new().unwrap();
    let db_path = tmp_dir.path().join("bin-smoke.db");
    let cfg_path = tmp_dir.path().join("config.toml");

    // Reserve a free port briefly to pass to the binary
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let (_, op_pk) = generate_keypair();
    let example = include_str!("../config.example.toml");
    let patched = example
        .replace(
            r#"listen_addr = "0.0.0.0:8080""#,
            &format!(r#"listen_addr = "127.0.0.1:{port}""#),
        )
        .replace(
            r#"relay_url = "wss://dm.example.com""#,
            &format!(r#"relay_url = "ws://127.0.0.1:{port}""#),
        )
        .replace(
            r#"operator_pubkey = "npub1...""#,
            &format!(r#"operator_pubkey = "{op_pk}""#),
        )
        .replace(
            r#"database_path = "nip17-relay.db""#,
            &format!(r#"database_path = "{}""#, db_path.display()),
        )
        .replace("max_hops = 2", "max_hops = 0");
    std::fs::write(&cfg_path, patched).unwrap();

    // Ensure patched config parses cleanly via Config::from_file
    let parsed_cfg = Config::from_file(&cfg_path).unwrap();
    assert_eq!(parsed_cfg.operator_pubkey, op_pk);

    let bin_path = env!("CARGO_BIN_EXE_nip17-relay");
    let mut child = tokio::process::Command::new(bin_path)
        .arg("--config")
        .arg(&cfg_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("failed to spawn nip17-relay binary");

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    // Poll until server is listening
    let mut started = false;
    for _ in 0..50 {
        if TcpStream::connect(addr).await.is_ok() {
            started = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(started, "nip17-relay binary failed to listen on {addr}");

    let (health_headers, health_body) = http_get_raw(addr, "/health", None).await;
    assert!(health_headers.starts_with("HTTP/1.1 200 OK"));
    let health: Value = serde_json::from_str(&health_body).unwrap();
    assert_eq!(health["status"], "ok");
    assert_eq!(health["wot"]["total_pubkeys"], 1);
    assert_eq!(health["wot"]["hop0_count"], 1);

    let (nip11_headers, nip11_body) = http_get_raw(addr, "/", Some("application/nostr+json")).await;
    assert!(nip11_headers.starts_with("HTTP/1.1 200 OK"));
    let nip11: Value = serde_json::from_str(&nip11_body).unwrap();
    assert_eq!(nip11["pubkey"], op_pk);
    assert_eq!(nip11["supported_nips"], serde_json::json!([1, 11, 17, 42, 59]));

    // Send SIGINT (on Unix) or kill cleanly
    #[cfg(unix)]
    {
        let pid = child.id().expect("child pid missing");
        let status = tokio::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .await
            .unwrap();
        assert!(status.success(), "failed to send SIGTERM to relay binary");
    }

    let exit_status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("nip17-relay binary did not exit after SIGTERM")
        .unwrap();
    assert!(
        exit_status.success(),
        "expected clean exit code 0, got {exit_status}"
    );
    assert!(db_path.exists(), "SQLite DB file should have been created");
}
