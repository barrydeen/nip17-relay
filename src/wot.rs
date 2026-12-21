use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::{watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, warn};

use crate::config::WotConfig;
use crate::nostr::{
    parse_pubkey_hex, ClientMessage, Event, Filter, RelayMessage, KIND_CONTACTS,
};
use crate::policy::{EventStore, WotCacheSnapshot, WotChecker, WotStats};

/// Maximum number of concurrent upstream relay batch queries.
const MAX_CONCURRENT_REQUESTS: usize = 6;

#[derive(Debug, Default)]
struct WotState {
    pubkeys_by_hop: HashMap<String, u8>,
    last_refreshed_unix: Option<i64>,
}

impl WotState {
    fn stats(&self) -> WotStats {
        let mut hop0_count = 0usize;
        let mut hop1_count = 0usize;
        let mut hop2_count = 0usize;

        for &hop in self.pubkeys_by_hop.values() {
            match hop {
                0 => hop0_count += 1,
                1 => hop1_count += 1,
                2 => hop2_count += 1,
                _ => {}
            }
        }

        WotStats {
            total_pubkeys: self.pubkeys_by_hop.len(),
            hop0_count,
            hop1_count,
            hop2_count,
            last_refreshed_unix: self.last_refreshed_unix,
        }
    }
}

/// Web of Trust crawler, cache loader, and O(1) membership checker.
pub struct WotManager {
    operator_pubkey: String,
    config: WotConfig,
    extra_allowed: HashSet<String>,
    blocked: HashSet<String>,
    store: Arc<dyn EventStore>,
    state: RwLock<WotState>,
}

impl WotManager {
    /// Create a new `WotManager` initialized immediately with hop 0 (`operator_pubkey`)
    /// and `config.extra_allowed_pubkeys` (excluding `config.blocked_pubkeys`, though
    /// `operator_pubkey` is always allowed).
    pub fn new(operator_pubkey: String, config: WotConfig, store: Arc<dyn EventStore>) -> Self {
        let operator_pubkey = normalize_pubkey(&operator_pubkey);

        let mut blocked: HashSet<String> = config
            .blocked_pubkeys
            .iter()
            .map(|pk| normalize_pubkey(pk))
            .collect();
        // Operator is always allowed even if accidentally listed in blocked_pubkeys.
        blocked.remove(&operator_pubkey);

        let extra_allowed: HashSet<String> = config
            .extra_allowed_pubkeys
            .iter()
            .map(|pk| normalize_pubkey(pk))
            .filter(|pk| !blocked.contains(pk))
            .collect();

        let mut initial_map = HashMap::new();
        initial_map.insert(operator_pubkey.clone(), 0u8);
        for pk in &extra_allowed {
            initial_map.entry(pk.clone()).or_insert(0u8);
        }

        Self {
            operator_pubkey,
            config,
            extra_allowed,
            blocked,
            store,
            state: RwLock::new(WotState {
                pubkeys_by_hop: initial_map,
                last_refreshed_unix: None,
            }),
        }
    }

    /// Load a previously cached WoT snapshot from storage and apply operator,
    /// `extra_allowed_pubkeys`, and `blocked_pubkeys` overrides.
    ///
    /// Returns `Ok(true)` if a cached snapshot was found and applied, `Ok(false)` otherwise.
    pub async fn load_cached(&self) -> Result<bool, anyhow::Error> {
        let cached = self
            .store
            .load_wot_cache()
            .await
            .context("failed to load WoT cache from storage")?;

        match cached {
            Some(snapshot) => {
                self.apply_snapshot(snapshot);
                let stats = self.stats();
                info!(
                    total_pubkeys = stats.total_pubkeys,
                    hop0 = stats.hop0_count,
                    hop1 = stats.hop1_count,
                    hop2 = stats.hop2_count,
                    last_refreshed_unix = ?stats.last_refreshed_unix,
                    "loaded cached Web of Trust snapshot"
                );
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Replace the in-memory WoT state from a `WotCacheSnapshot`, enforcing
    /// `config.max_hops`, operator (hop 0), `extra_allowed_pubkeys`, and
    /// `blocked_pubkeys` overrides.
    pub fn apply_snapshot(&self, snapshot: WotCacheSnapshot) {
        let mut pubkeys_by_hop = HashMap::with_capacity(snapshot.pubkeys_by_hop.len() + 1);
        for (pk, hop) in snapshot.pubkeys_by_hop {
            if hop > self.config.max_hops {
                continue;
            }
            let normalized = normalize_pubkey(&pk);
            if !self.blocked.contains(&normalized) {
                pubkeys_by_hop
                    .entry(normalized)
                    .and_modify(|existing| {
                        if hop < *existing {
                            *existing = hop;
                        }
                    })
                    .or_insert(hop);
            }
        }
        self.apply_overrides(&mut pubkeys_by_hop);

        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.pubkeys_by_hop = pubkeys_by_hop;
        guard.last_refreshed_unix = Some(snapshot.refreshed_at_unix);
    }

    /// Crawl NIP-02 kind-3 contact lists from `config.bootstrap_relays` up to `config.max_hops`,
    /// atomically update in-memory state, persist a `WotCacheSnapshot`, and return updated stats.
    ///
    /// If `max_hops >= 1` and hop 1 fails to reach any bootstrap relay (all relays errored or
    /// timed out AND zero valid kind-3 events were fetched for the operator), this returns an
    /// error and preserves the existing in-memory and persisted WoT state.
    pub async fn refresh_once(&self) -> Result<WotStats, anyhow::Error> {
        let mut pubkeys_by_hop: HashMap<String, u8> = HashMap::new();
        pubkeys_by_hop.insert(self.operator_pubkey.clone(), 0);

        if self.config.max_hops >= 1 && self.config.bootstrap_relays.is_empty() {
            bail!("no bootstrap relays configured for WoT refresh");
        }

        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));
        let batch_size = self.config.batch_size.max(1);
        let timeout = Duration::from_secs(self.config.relay_timeout_secs.max(1));

        let mut frontier: Vec<String> = vec![self.operator_pubkey.clone()];

        for hop in 1..=self.config.max_hops {
            if frontier.is_empty() {
                break;
            }
            if pubkeys_by_hop.len() >= self.config.max_wot_size {
                warn!(
                    max_wot_size = self.config.max_wot_size,
                    hop, "WoT already at max_wot_size cap; stopping crawl"
                );
                break;
            }

            let (hop_events, any_relay_succeeded) = self
                .fetch_hop_contacts(hop, &frontier, batch_size, timeout, &semaphore)
                .await;

            if hop == 1 && !any_relay_succeeded && hop_events.is_empty() {
                bail!(
                    "failed to reach any of {} bootstrap relay(s) during hop-1 WoT crawl; preserving prior WoT state",
                    self.config.bootstrap_relays.len()
                );
            }

            let mut next_frontier = Vec::new();
            'frontier_loop: for author in &frontier {
                let Some(event) = hop_events.get(author) else {
                    continue;
                };
                for p in event.p_tags() {
                    if pubkeys_by_hop.len() >= self.config.max_wot_size {
                        warn!(
                            max_wot_size = self.config.max_wot_size,
                            hop, "WoT reached max_wot_size cap; truncating further discovery"
                        );
                        break 'frontier_loop;
                    }
                    if self.blocked.contains(p) || pubkeys_by_hop.contains_key(p) {
                        continue;
                    }
                    pubkeys_by_hop.insert(p.to_string(), hop);
                    next_frontier.push(p.to_string());
                }
            }

            debug!(
                hop,
                queried_authors = frontier.len(),
                events_found = hop_events.len(),
                discovered = next_frontier.len(),
                total_so_far = pubkeys_by_hop.len(),
                "completed WoT crawl hop"
            );

            frontier = next_frontier;
        }

        self.apply_overrides(&mut pubkeys_by_hop);

        let now_unix = current_unix_timestamp();
        let snapshot = WotCacheSnapshot {
            pubkeys_by_hop: pubkeys_by_hop.clone(),
            refreshed_at_unix: now_unix,
        };

        let stats = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            guard.pubkeys_by_hop = pubkeys_by_hop;
            guard.last_refreshed_unix = Some(now_unix);
            guard.stats()
        };

        self.store
            .save_wot_cache(&snapshot)
            .await
            .context("failed to persist WoT cache snapshot")?;

        info!(
            total_pubkeys = stats.total_pubkeys,
            hop0 = stats.hop0_count,
            hop1 = stats.hop1_count,
            hop2 = stats.hop2_count,
            "refreshed Web of Trust"
        );

        Ok(stats)
    }

    /// Spawn a background task that runs an initial `refresh_once()` and then refreshes
    /// periodically every `config.refresh_interval_secs` until `shutdown` signals `true`.
    pub fn spawn_refresh_loop(
        self: Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            if *shutdown.borrow() {
                return;
            }

            // Initial refresh (cancellable on shutdown).
            tokio::select! {
                res = self.refresh_once() => {
                    match res {
                        Ok(stats) => {
                            info!(
                                total_pubkeys = stats.total_pubkeys,
                                "initial WoT refresh succeeded"
                            );
                        }
                        Err(err) => {
                            warn!(error = %err, "initial WoT refresh failed; continuing with existing WoT state");
                        }
                    }
                }
                _ = wait_for_shutdown(&mut shutdown) => {
                    info!("WoT refresh loop shutting down during initial refresh");
                    return;
                }
            }

            let interval = Duration::from_secs(self.config.refresh_interval_secs.max(1));

            loop {
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = wait_for_shutdown(&mut shutdown) => {
                        info!("WoT refresh loop shutting down");
                        return;
                    }
                }

                tokio::select! {
                    res = self.refresh_once() => {
                        match res {
                            Ok(stats) => {
                                info!(
                                    total_pubkeys = stats.total_pubkeys,
                                    "periodic WoT refresh succeeded"
                                );
                            }
                            Err(err) => {
                                warn!(error = %err, "periodic WoT refresh failed; preserving existing WoT state");
                            }
                        }
                    }
                    _ = wait_for_shutdown(&mut shutdown) => {
                        info!("WoT refresh loop shutting down during refresh");
                        return;
                    }
                }
            }
        })
    }

    fn apply_overrides(&self, pubkeys_by_hop: &mut HashMap<String, u8>) {
        for blocked_pk in &self.blocked {
            pubkeys_by_hop.remove(blocked_pk);
        }
        for extra_pk in &self.extra_allowed {
            pubkeys_by_hop.entry(extra_pk.clone()).or_insert(0);
        }
        pubkeys_by_hop.insert(self.operator_pubkey.clone(), 0);
    }

    async fn fetch_hop_contacts(
        &self,
        hop: u8,
        authors: &[String],
        batch_size: usize,
        timeout: Duration,
        semaphore: &Arc<Semaphore>,
    ) -> (HashMap<String, Event>, bool) {
        let mut join_set = JoinSet::new();

        for (batch_idx, chunk) in authors.chunks(batch_size).enumerate() {
            let batch_authors: Arc<Vec<String>> = Arc::new(chunk.to_vec());
            let author_set: Arc<HashSet<String>> = Arc::new(chunk.iter().cloned().collect());

            for (relay_idx, relay_url) in self.config.bootstrap_relays.iter().enumerate() {
                let relay_url = relay_url.clone();
                let batch_authors = Arc::clone(&batch_authors);
                let author_set = Arc::clone(&author_set);
                let semaphore = Arc::clone(semaphore);
                let sub_id = format!("wot-h{hop}-b{batch_idx}-r{relay_idx}");

                join_set.spawn(async move {
                    let _permit = match semaphore.acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => {
                            return BatchFetchResult {
                                events: HashMap::new(),
                                completed: false,
                            };
                        }
                    };
                    fetch_contacts_batch_from_relay(
                        &relay_url,
                        &sub_id,
                        &batch_authors,
                        &author_set,
                        timeout,
                    )
                    .await
                });
            }
        }

        let mut merged: HashMap<String, Event> = HashMap::new();
        let mut any_completed = false;

        while let Some(res) = join_set.join_next().await {
            match res {
                Ok(batch_res) => {
                    if batch_res.completed {
                        any_completed = true;
                    }
                    for (pubkey, event) in batch_res.events {
                        merge_newest_event(&mut merged, pubkey, event);
                    }
                }
                Err(join_err) => {
                    warn!(error = %join_err, hop, "WoT relay fetch task panicked or cancelled");
                }
            }
        }

        (merged, any_completed)
    }
}

impl WotChecker for WotManager {
    fn is_allowed(&self, pubkey_hex: &str) -> bool {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.pubkeys_by_hop.contains_key(pubkey_hex)
    }

    fn stats(&self) -> WotStats {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.stats()
    }
}

struct BatchFetchResult {
    events: HashMap<String, Event>,
    completed: bool,
}

async fn fetch_contacts_batch_from_relay(
    relay_url: &str,
    sub_id: &str,
    authors: &[String],
    author_set: &HashSet<String>,
    timeout: Duration,
) -> BatchFetchResult {
    let mut events = HashMap::new();

    let fut = fetch_contacts_batch_inner(relay_url, sub_id, authors, author_set, &mut events);
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(())) => BatchFetchResult {
            events,
            completed: true,
        },
        Ok(Err(err)) => {
            warn!(
                relay = relay_url,
                error = %err,
                collected = events.len(),
                "error fetching kind-3 contacts from bootstrap relay"
            );
            BatchFetchResult {
                events,
                completed: false,
            }
        }
        Err(_) => {
            warn!(
                relay = relay_url,
                timeout_secs = timeout.as_secs(),
                collected = events.len(),
                "timed out fetching kind-3 contacts from bootstrap relay"
            );
            BatchFetchResult {
                events,
                completed: false,
            }
        }
    }
}

async fn fetch_contacts_batch_inner(
    relay_url: &str,
    sub_id: &str,
    authors: &[String],
    author_set: &HashSet<String>,
    events: &mut HashMap<String, Event>,
) -> Result<(), anyhow::Error> {
    let (mut ws_stream, _response) = tokio_tungstenite::connect_async(relay_url)
        .await
        .with_context(|| format!("failed to connect to {relay_url}"))?;

    let req = ClientMessage::Req {
        subscription_id: sub_id.to_string(),
        filters: vec![Filter {
            authors: Some(authors.to_vec()),
            kinds: Some(vec![KIND_CONTACTS]),
            ..Default::default()
        }],
    };
    let req_json = serde_json::to_string(&req).context("failed to serialize REQ")?;
    ws_stream
        .send(Message::Text(req_json.into()))
        .await
        .with_context(|| format!("failed to send REQ to {relay_url}"))?;

    let mut received_eose = false;

    while let Some(frame_res) = ws_stream.next().await {
        let frame = frame_res.with_context(|| format!("websocket read error from {relay_url}"))?;
        match frame {
            Message::Text(text) => {
                let parsed: RelayMessage = match serde_json::from_str(&text) {
                    Ok(msg) => msg,
                    Err(err) => {
                        debug!(
                            relay = relay_url,
                            error = %err,
                            "ignoring unparseable message from bootstrap relay"
                        );
                        continue;
                    }
                };

                match parsed {
                    RelayMessage::Event {
                        subscription_id,
                        event,
                    } => {
                        if subscription_id != sub_id {
                            continue;
                        }
                        if event.kind != KIND_CONTACTS {
                            debug!(
                                relay = relay_url,
                                kind = event.kind,
                                "ignoring non-kind-3 event from bootstrap relay"
                            );
                            continue;
                        }
                        if !author_set.contains(&event.pubkey) {
                            debug!(
                                relay = relay_url,
                                pubkey = %event.pubkey,
                                "ignoring kind-3 event for unrequested author"
                            );
                            continue;
                        }
                        if let Err(err) = event.verify() {
                            warn!(
                                relay = relay_url,
                                event_id = %event.id,
                                pubkey = %event.pubkey,
                                error = %err,
                                "rejecting invalid/forged kind-3 event from bootstrap relay"
                            );
                            continue;
                        }
                        let pk = event.pubkey.clone();
                        merge_newest_event(events, pk, event);
                    }
                    RelayMessage::Eose(sid) if sid == sub_id => {
                        received_eose = true;
                        let close_msg = ClientMessage::Close(sub_id.to_string());
                        if let Ok(close_json) = serde_json::to_string(&close_msg) {
                            let _ = ws_stream.send(Message::Text(close_json.into())).await;
                        }
                        let _ = ws_stream.close(None).await;
                        break;
                    }
                    RelayMessage::Closed {
                        subscription_id,
                        message,
                    } if subscription_id == sub_id => {
                        bail!("relay closed subscription {sub_id}: {message}");
                    }
                    RelayMessage::Notice(msg) => {
                        debug!(relay = relay_url, notice = %msg, "bootstrap relay notice");
                    }
                    RelayMessage::Auth(_)
                    | RelayMessage::Ok { .. }
                    | RelayMessage::Eose(_)
                    | RelayMessage::Closed { .. } => {}
                }
            }
            Message::Ping(payload) => {
                let _ = ws_stream.send(Message::Pong(payload)).await;
            }
            Message::Close(_) => {
                break;
            }
            Message::Binary(_) | Message::Pong(_) | Message::Frame(_) => {}
        }
    }

    if !received_eose {
        bail!("connection to {relay_url} closed before EOSE");
    }

    Ok(())
}

/// Returns true if `candidate` should replace `existing` per NIP-01 replaceable event rules:
/// higher `created_at` wins; on equal `created_at`, lowest lexicographical `id` wins.
fn is_newer_contact_list(candidate: &Event, existing: &Event) -> bool {
    candidate.created_at > existing.created_at
        || (candidate.created_at == existing.created_at && candidate.id < existing.id)
}

fn merge_newest_event(map: &mut HashMap<String, Event>, pubkey: String, candidate: Event) {
    match map.get(&pubkey) {
        Some(existing) if !is_newer_contact_list(&candidate, existing) => {}
        _ => {
            map.insert(pubkey, candidate);
        }
    }
}

fn normalize_pubkey(pk: &str) -> String {
    parse_pubkey_hex(pk).unwrap_or_else(|_| pk.trim().to_ascii_lowercase())
}

fn current_unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow() {
            return;
        }
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use k256::schnorr::SigningKey;
    use tokio::net::TcpListener;

    use super::*;
    use crate::nostr::{generate_keypair, sign_event};
    use crate::policy::{SaveOutcome, StoreError};

    #[derive(Default)]
    struct MockStore {
        wot_cache: Mutex<Option<WotCacheSnapshot>>,
        save_calls: Mutex<usize>,
    }

    impl MockStore {
        fn with_snapshot(snapshot: WotCacheSnapshot) -> Self {
            Self {
                wot_cache: Mutex::new(Some(snapshot)),
                save_calls: Mutex::new(0),
            }
        }

        fn save_count(&self) -> usize {
            *self.save_calls.lock().unwrap()
        }

        fn current_snapshot(&self) -> Option<WotCacheSnapshot> {
            self.wot_cache.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl EventStore for MockStore {
        async fn save_event(&self, _event: &Event) -> Result<SaveOutcome, StoreError> {
            Ok(SaveOutcome::Saved)
        }

        async fn query_events(
            &self,
            _filters: &[Filter],
            _max_limit: usize,
            _gift_wrap_recipient_only: Option<&str>,
        ) -> Result<Vec<Event>, StoreError> {
            Ok(Vec::new())
        }

        async fn load_wot_cache(&self) -> Result<Option<WotCacheSnapshot>, StoreError> {
            Ok(self.wot_cache.lock().unwrap().clone())
        }

        async fn save_wot_cache(&self, snapshot: &WotCacheSnapshot) -> Result<(), StoreError> {
            *self.save_calls.lock().unwrap() += 1;
            *self.wot_cache.lock().unwrap() = Some(snapshot.clone());
            Ok(())
        }
    }

    fn make_contact_list(sk: &SigningKey, created_at: i64, follows: &[&str]) -> Event {
        let tags = follows
            .iter()
            .map(|pk| vec!["p".to_string(), (*pk).to_string()])
            .collect();
        sign_event(sk, created_at, KIND_CONTACTS, tags, "").unwrap()
    }

    /// Spawn a local mock WebSocket Nostr relay serving `events`.
    /// If `send_all_unfiltered` is true, it sends every event regardless of filter (used to
    /// test client-side validation of kind, author batch membership, and signature).
    async fn spawn_mock_relay(
        events: Vec<Event>,
        send_all_unfiltered: bool,
    ) -> (String, JoinHandle<()>) {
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
                            Message::Text(text) => {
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
                                            let should_send = send_all_unfiltered
                                                || filters.iter().any(|f| f.matches(ev));
                                            if should_send {
                                                let msg =
                                                    RelayMessage::event(&subscription_id, ev.clone());
                                                let json = msg.to_json().unwrap();
                                                if ws.send(Message::Text(json.into())).await.is_err()
                                                {
                                                    return;
                                                }
                                            }
                                        }
                                        let eose =
                                            RelayMessage::eose(&subscription_id).to_json().unwrap();
                                        let _ = ws.send(Message::Text(eose.into())).await;
                                    }
                                    ClientMessage::Close(_) => {
                                        let _ = ws.close(None).await;
                                        return;
                                    }
                                    _ => {}
                                }
                            }
                            Message::Close(_) => return,
                            _ => {}
                        }
                    }
                });
            }
        });

        (url, handle)
    }

    #[tokio::test]
    async fn crawl_two_hops_allows_operator_alice_bob_rejects_charlie() {
        let (op_sk, op_pk) = generate_keypair();
        let (alice_sk, alice_pk) = generate_keypair();
        let (bob_sk, bob_pk) = generate_keypair();
        let (_charlie_sk, charlie_pk) = generate_keypair();

        // Operator -> Alice -> Bob -> Charlie
        let events = vec![
            make_contact_list(&op_sk, 1_700_000_001, &[&alice_pk]),
            make_contact_list(&alice_sk, 1_700_000_002, &[&bob_pk]),
            make_contact_list(&bob_sk, 1_700_000_003, &[&charlie_pk]),
        ];

        let (relay_url, relay_handle) = spawn_mock_relay(events, false).await;
        let store = Arc::new(MockStore::default());
        let config = WotConfig {
            bootstrap_relays: vec![relay_url],
            max_hops: 2,
            relay_timeout_secs: 5,
            batch_size: 10,
            ..Default::default()
        };

        let wot = WotManager::new(op_pk.clone(), config, store.clone());

        // Initially only operator is allowed
        assert!(wot.is_allowed(&op_pk));
        assert!(!wot.is_allowed(&alice_pk));

        let stats = wot.refresh_once().await.unwrap();
        assert_eq!(stats.total_pubkeys, 3);
        assert_eq!(stats.hop0_count, 1);
        assert_eq!(stats.hop1_count, 1);
        assert_eq!(stats.hop2_count, 1);
        assert!(stats.last_refreshed_unix.is_some());

        assert!(wot.is_allowed(&op_pk));
        assert!(wot.is_allowed(&alice_pk));
        assert!(wot.is_allowed(&bob_pk));
        assert!(!wot.is_allowed(&charlie_pk));
        assert_eq!(store.save_count(), 1);

        relay_handle.abort();
    }

    #[tokio::test]
    async fn newer_kind3_wins_across_relays_tiebreaks_and_rejects_forged() {
        let (op_sk, op_pk) = generate_keypair();
        let (alice_sk, alice_pk) = generate_keypair();
        let (_old_friend_sk, old_friend_pk) = generate_keypair();
        let (_attacker_sk, attacker_pk) = generate_keypair();
        let (unrequested_sk, _unrequested_pk) = generate_keypair();
        let (_sneaky_sk, sneaky_pk) = generate_keypair();
        let (_tie_a_sk, tie_a_pk) = generate_keypair();
        let (_tie_b_sk, tie_b_pk) = generate_keypair();

        // Older valid contact list for operator -> old_friend
        let op_older = make_contact_list(&op_sk, 1_700_000_100, &[&old_friend_pk]);
        // Newer valid contact list for operator -> alice
        let op_newer = make_contact_list(&op_sk, 1_700_000_200, &[&alice_pk]);

        // Forged contact list for operator with even newer timestamp -> attacker (invalid sig!)
        let mut op_forged = make_contact_list(&op_sk, 1_700_000_999, &[&attacker_pk]);
        op_forged.content = "tampered".to_string(); // invalidates id & sig

        // Valid kind-3 for an unrequested author -> sneaky
        let unrequested_ev = make_contact_list(&unrequested_sk, 1_700_000_500, &[&sneaky_pk]);

        // Valid kind-1 note from operator with p tag to attacker (wrong kind)
        let wrong_kind = sign_event(
            &op_sk,
            1_700_000_999,
            1,
            vec![vec!["p".into(), attacker_pk.clone()]],
            "note",
        )
        .unwrap();

        // Two valid contact lists for Alice with the SAME created_at: lowest lexicographical id must win
        let alice_tie_1 = make_contact_list(&alice_sk, 1_700_000_300, &[&tie_a_pk]);
        let alice_tie_2 = make_contact_list(&alice_sk, 1_700_000_300, &[&tie_b_pk]);
        let (expected_tie_winner_pk, expected_tie_loser_pk) = if alice_tie_1.id < alice_tie_2.id {
            (tie_a_pk.clone(), tie_b_pk.clone())
        } else {
            (tie_b_pk.clone(), tie_a_pk.clone())
        };

        // Relay 1 sends older, forged, unrequested, wrong-kind, and alice_tie_1 unfiltered
        let (relay1_url, h1) = spawn_mock_relay(
            vec![op_older, op_forged, unrequested_ev, wrong_kind, alice_tie_1],
            true,
        )
        .await;
        // Relay 2 sends newer valid operator contact list and alice_tie_2
        let (relay2_url, h2) = spawn_mock_relay(vec![op_newer, alice_tie_2], false).await;

        let store = Arc::new(MockStore::default());
        let config = WotConfig {
            bootstrap_relays: vec![relay1_url, relay2_url],
            max_hops: 2,
            relay_timeout_secs: 5,
            ..Default::default()
        };

        let wot = WotManager::new(op_pk.clone(), config, store);
        wot.refresh_once().await.unwrap();

        assert!(wot.is_allowed(&op_pk));
        assert!(wot.is_allowed(&alice_pk));
        assert!(!wot.is_allowed(&old_friend_pk));
        assert!(!wot.is_allowed(&attacker_pk));
        assert!(!wot.is_allowed(&sneaky_pk));
        assert!(wot.is_allowed(&expected_tie_winner_pk));
        assert!(!wot.is_allowed(&expected_tie_loser_pk));

        h1.abort();
        h2.abort();
    }

    #[tokio::test]
    async fn extra_allowed_and_blocked_overrides_enforced() {
        let (op_sk, op_pk) = generate_keypair();
        let (alice_sk, alice_pk) = generate_keypair();
        let (blocked_h1_sk, blocked_h1_pk) = generate_keypair();
        let (_behind_blocked_sk, behind_blocked_pk) = generate_keypair();
        let (_bob_sk, bob_pk) = generate_keypair();
        let (_blocked_h2_sk, blocked_h2_pk) = generate_keypair();
        let (_extra_sk, extra_pk) = generate_keypair();
        let (_extra_and_blocked_sk, extra_and_blocked_pk) = generate_keypair();

        let events = vec![
            make_contact_list(&op_sk, 1_700_000_001, &[&alice_pk, &blocked_h1_pk]),
            make_contact_list(&alice_sk, 1_700_000_002, &[&bob_pk, &blocked_h2_pk]),
            make_contact_list(&blocked_h1_sk, 1_700_000_003, &[&behind_blocked_pk]),
        ];

        let (relay_url, handle) = spawn_mock_relay(events, false).await;
        let store = Arc::new(MockStore::default());
        let config = WotConfig {
            bootstrap_relays: vec![relay_url],
            max_hops: 2,
            relay_timeout_secs: 5,
            extra_allowed_pubkeys: vec![extra_pk.clone(), extra_and_blocked_pk.clone()],
            // Even if operator is accidentally in blocked_pubkeys, operator remains allowed.
            blocked_pubkeys: vec![
                op_pk.clone(),
                blocked_h1_pk.clone(),
                blocked_h2_pk.clone(),
                extra_and_blocked_pk.clone(),
            ],
            ..Default::default()
        };

        let wot = WotManager::new(op_pk.clone(), config, store);

        // Immediately after new(): operator and non-blocked extra are allowed
        assert!(wot.is_allowed(&op_pk));
        assert!(wot.is_allowed(&extra_pk));
        assert!(!wot.is_allowed(&extra_and_blocked_pk));

        wot.refresh_once().await.unwrap();

        assert!(wot.is_allowed(&op_pk));
        assert!(wot.is_allowed(&extra_pk));
        assert!(wot.is_allowed(&alice_pk));
        assert!(wot.is_allowed(&bob_pk));
        // Blocked pubkeys and follows behind a blocked hop-1 pubkey are rejected
        assert!(!wot.is_allowed(&blocked_h1_pk));
        assert!(!wot.is_allowed(&behind_blocked_pk));
        assert!(!wot.is_allowed(&blocked_h2_pk));
        assert!(!wot.is_allowed(&extra_and_blocked_pk));

        handle.abort();
    }

    #[tokio::test]
    async fn cache_persistence_and_unreachable_relay_preserves_state() {
        let (op_sk, op_pk) = generate_keypair();
        let (alice_sk, alice_pk) = generate_keypair();
        let (_bob_sk, bob_pk) = generate_keypair();
        let (_blocked_sk, blocked_pk) = generate_keypair();

        let events = vec![
            make_contact_list(&op_sk, 1_700_000_010, &[&alice_pk]),
            make_contact_list(&alice_sk, 1_700_000_020, &[&bob_pk]),
        ];

        let (relay_url, handle) = spawn_mock_relay(events, false).await;
        let store = Arc::new(MockStore::default());

        // 1. Populate & persist via live refresh
        let wot1 = WotManager::new(
            op_pk.clone(),
            WotConfig {
                bootstrap_relays: vec![relay_url],
                max_hops: 2,
                relay_timeout_secs: 5,
                ..Default::default()
            },
            store.clone(),
        );
        assert!(!wot1.load_cached().await.unwrap());
        wot1.refresh_once().await.unwrap();
        assert_eq!(store.save_count(), 1);
        handle.abort();

        // Obtain a guaranteed-unreachable local port by binding and dropping a listener
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        let dead_relay_url = format!("ws://{dead_addr}");

        // 2. New WotManager loads from cache, then attempts refresh against unreachable relay
        let wot2 = WotManager::new(
            op_pk.clone(),
            WotConfig {
                bootstrap_relays: vec![dead_relay_url],
                max_hops: 2,
                relay_timeout_secs: 2,
                blocked_pubkeys: vec![blocked_pk.clone()],
                ..Default::default()
            },
            store.clone(),
        );
        assert!(wot2.load_cached().await.unwrap());
        assert!(wot2.is_allowed(&op_pk));
        assert!(wot2.is_allowed(&alice_pk));
        assert!(wot2.is_allowed(&bob_pk));
        let stats_before = wot2.stats();

        // Refresh fails because all relays are unreachable -> must NOT wipe existing WoT!
        let err = wot2.refresh_once().await.unwrap_err();
        assert!(err.to_string().contains("preserving prior WoT state"));

        assert!(wot2.is_allowed(&op_pk));
        assert!(wot2.is_allowed(&alice_pk));
        assert!(wot2.is_allowed(&bob_pk));
        assert_eq!(wot2.stats(), stats_before);
        // Persisted cache was not overwritten
        assert_eq!(store.save_count(), 1);
        assert!(store.current_snapshot().is_some());
    }

    #[tokio::test]
    async fn batching_max_wot_size_apply_snapshot_and_refresh_loop_shutdown() {
        let (op_sk, op_pk) = generate_keypair();
        let (a1_sk, a1_pk) = generate_keypair();
        let (a2_sk, a2_pk) = generate_keypair();
        let (_b1_sk, b1_pk) = generate_keypair();
        let (_b2_sk, b2_pk) = generate_keypair();
        let (_b3_sk, b3_pk) = generate_keypair();

        let events = vec![
            make_contact_list(&op_sk, 1_700_000_001, &[&a1_pk, &a2_pk]),
            make_contact_list(&a1_sk, 1_700_000_002, &[&b1_pk, &b2_pk]),
            make_contact_list(&a2_sk, 1_700_000_003, &[&b3_pk]),
        ];

        let (relay_url, relay_handle) = spawn_mock_relay(events, false).await;

        // Test batch_size = 1 and max_wot_size = 4 (op + a1 + a2 + 1 hop-2 pubkey)
        let store = Arc::new(MockStore::default());
        let wot = Arc::new(WotManager::new(
            op_pk.clone(),
            WotConfig {
                bootstrap_relays: vec![relay_url],
                max_hops: 2,
                batch_size: 1,
                max_wot_size: 4,
                refresh_interval_secs: 3600,
                relay_timeout_secs: 5,
                ..Default::default()
            },
            store.clone(),
        ));

        // Test apply_snapshot helper directly
        let mut manual_map = HashMap::new();
        manual_map.insert(b3_pk.clone(), 2);
        wot.apply_snapshot(WotCacheSnapshot {
            pubkeys_by_hop: manual_map,
            refreshed_at_unix: 1_600_000_000,
        });
        assert!(wot.is_allowed(&op_pk));
        assert!(wot.is_allowed(&b3_pk));
        assert_eq!(wot.stats().last_refreshed_unix, Some(1_600_000_000));

        // Run background refresh loop, wait for initial refresh to persist, then shut down
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let loop_handle = Arc::clone(&wot).spawn_refresh_loop(shutdown_rx);

        // Wait up to 3s for initial refresh to complete
        for _ in 0..60 {
            if store.save_count() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(store.save_count(), 1);
        assert_eq!(wot.stats().total_pubkeys, 4);
        assert!(wot.is_allowed(&op_pk));
        assert!(wot.is_allowed(&a1_pk));
        assert!(wot.is_allowed(&a2_pk));
        assert!(wot.is_allowed(&b1_pk));
        assert!(!wot.is_allowed(&b2_pk));
        assert!(!wot.is_allowed(&b3_pk));

        // Signal shutdown and ensure loop exits promptly
        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), loop_handle)
            .await
            .expect("refresh loop did not exit on shutdown")
            .unwrap();

        // Also test MockStore::with_snapshot load_cached enforces blocked_pubkeys
        let mut snap_map = HashMap::new();
        snap_map.insert(a1_pk.clone(), 1);
        let store2 = Arc::new(MockStore::with_snapshot(WotCacheSnapshot {
            pubkeys_by_hop: snap_map,
            refreshed_at_unix: 1_700_000_500,
        }));
        let wot_blocked = WotManager::new(
            op_pk.clone(),
            WotConfig {
                blocked_pubkeys: vec![a1_pk.clone()],
                ..Default::default()
            },
            store2,
        );
        assert!(wot_blocked.load_cached().await.unwrap());
        assert!(wot_blocked.is_allowed(&op_pk));
        assert!(!wot_blocked.is_allowed(&a1_pk));

        relay_handle.abort();
    }

    #[tokio::test]
    async fn stalling_relay_timeout_resilience_and_zero_hops() {
        let (_op_sk, op_pk) = generate_keypair();
        let (_alice_sk, alice_pk) = generate_keypair();

        // Spawn a relay that accepts TCP/WS connections and reads REQ, but never replies (stalls).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stall_url = format!("ws://{addr}");
        let stall_handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await {
                        while let Some(Ok(_)) = ws.next().await {
                            // Intentionally never respond with EOSE
                        }
                    }
                });
            }
        });

        let mut prev_map = HashMap::new();
        prev_map.insert(op_pk.clone(), 0);
        prev_map.insert(alice_pk.clone(), 1);
        let store = Arc::new(MockStore::with_snapshot(WotCacheSnapshot {
            pubkeys_by_hop: prev_map,
            refreshed_at_unix: 1_700_000_000,
        }));

        let wot = WotManager::new(
            op_pk.clone(),
            WotConfig {
                bootstrap_relays: vec![stall_url],
                max_hops: 1,
                relay_timeout_secs: 1,
                ..Default::default()
            },
            store.clone(),
        );
        assert!(wot.load_cached().await.unwrap());
        assert!(wot.is_allowed(&alice_pk));

        // Stalling relay times out -> error returned and prior WoT state preserved!
        assert!(wot.refresh_once().await.is_err());
        assert!(wot.is_allowed(&op_pk));
        assert!(wot.is_allowed(&alice_pk));
        assert_eq!(store.save_count(), 0);

        stall_handle.abort();

        // max_hops = 0 works even with empty bootstrap_relays
        let store_zero = Arc::new(MockStore::default());
        let wot_zero = WotManager::new(
            op_pk.clone(),
            WotConfig {
                bootstrap_relays: vec![],
                max_hops: 0,
                ..Default::default()
            },
            store_zero.clone(),
        );
        let stats = wot_zero.refresh_once().await.unwrap();
        assert_eq!(stats.total_pubkeys, 1);
        assert_eq!(stats.hop0_count, 1);
        assert_eq!(stats.hop1_count, 0);
        assert_eq!(stats.hop2_count, 0);
        assert_eq!(store_zero.save_count(), 1);
    }

    #[tokio::test]
    async fn load_cached_filters_entries_exceeding_max_hops() {
        let (_op_sk, op_pk) = generate_keypair();
        let (_alice_sk, alice_pk) = generate_keypair();
        let (_bob_sk, bob_pk) = generate_keypair();
        let (_extra_sk, extra_pk) = generate_keypair();

        // Snapshot cached when max_hops was 2 (includes hop 0, hop 1, hop 2).
        let mut cached_map = HashMap::new();
        cached_map.insert(op_pk.clone(), 0);
        cached_map.insert(alice_pk.clone(), 1);
        cached_map.insert(bob_pk.clone(), 2);
        let store = Arc::new(MockStore::with_snapshot(WotCacheSnapshot {
            pubkeys_by_hop: cached_map,
            refreshed_at_unix: 1_700_000_000,
        }));

        // Restart with max_hops lowered to 1 and an extra_allowed pubkey.
        let wot = WotManager::new(
            op_pk.clone(),
            WotConfig {
                max_hops: 1,
                extra_allowed_pubkeys: vec![extra_pk.clone()],
                ..Default::default()
            },
            store,
        );
        assert!(wot.load_cached().await.unwrap());

        assert!(wot.is_allowed(&op_pk));
        assert!(wot.is_allowed(&alice_pk));
        assert!(wot.is_allowed(&extra_pk));
        // Previously cached hop-2 pubkey must be filtered out under max_hops = 1.
        assert!(!wot.is_allowed(&bob_pk));

        let stats = wot.stats();
        assert_eq!(stats.total_pubkeys, 3);
        assert_eq!(stats.hop0_count, 2);
        assert_eq!(stats.hop1_count, 1);
        assert_eq!(stats.hop2_count, 0);
    }
}
