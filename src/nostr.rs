use std::collections::BTreeMap;

use bech32::{Bech32, Hrp};
use k256::schnorr::{Signature, SigningKey, VerifyingKey};
use rand::RngCore;
use serde::de::{self, SeqAccess, Visitor};
use serde::ser::SerializeSeq;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

/// NIP-02 contact list (follows).
pub const KIND_CONTACTS: u16 = 3;
/// NIP-17 DM relay list (replaceable).
pub const KIND_DM_RELAY_LIST: u16 = 10050;
/// NIP-59 / NIP-17 Gift Wrap.
pub const KIND_GIFT_WRAP: u16 = 1059;
/// NIP-42 Client Authentication.
pub const KIND_AUTH: u16 = 22242;

#[derive(Debug, Error)]
pub enum NostrError {
    #[error("invalid public key: {0}")]
    InvalidPubkey(String),
    #[error("invalid event id: {0}")]
    InvalidEventId(String),
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    #[error("invalid message: {0}")]
    InvalidMessage(String),
    #[error("json serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("bech32 error: {0}")]
    Bech32(String),
}

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("invalid auth event kind {0}: expected {KIND_AUTH}")]
    WrongKind(u16),
    #[error("invalid auth event: {0}")]
    InvalidEvent(#[from] NostrError),
    #[error("missing challenge tag")]
    MissingChallenge,
    #[error("challenge mismatch")]
    ChallengeMismatch,
    #[error("missing relay tag")]
    MissingRelay,
    #[error("invalid relay url: {0}")]
    InvalidRelayUrl(String),
    #[error("relay url mismatch: expected {expected}, got {actual}")]
    RelayMismatch { expected: String, actual: String },
    #[error("auth timestamp {created_at} outside tolerance +/-{tolerance}s of {now}")]
    TimestampOutOfRange {
        created_at: i64,
        now: i64,
        tolerance: i64,
    },
}

/// Returns true if `s` is a valid 64-character lowercase hex string.
pub fn is_valid_lowercase_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns true if `s` is a valid 128-character lowercase hex string.
pub fn is_valid_lowercase_hex_128(s: &str) -> bool {
    s.len() == 128 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parse a Nostr public key given as either 64-char hex (case-insensitive) or
/// `npub1...` Bech32, returning the normalized lowercase 64-char hex string.
pub fn parse_pubkey_hex(input: &str) -> Result<String, NostrError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(NostrError::InvalidPubkey("empty pubkey".into()));
    }

    if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("npub1") {
        let (hrp, bytes) =
            bech32::decode(trimmed).map_err(|e| NostrError::Bech32(e.to_string()))?;
        if !hrp.as_str().eq_ignore_ascii_case("npub") {
            return Err(NostrError::InvalidPubkey(format!(
                "unexpected bech32 hrp '{}', expected 'npub'",
                hrp
            )));
        }
        if bytes.len() != 32 {
            return Err(NostrError::InvalidPubkey(format!(
                "npub payload must be 32 bytes, got {}",
                bytes.len()
            )));
        }
        return Ok(hex::encode(bytes));
    }

    if trimmed.len() != 64 {
        return Err(NostrError::InvalidPubkey(format!(
            "hex pubkey must be 64 characters, got {}",
            trimmed.len()
        )));
    }

    let bytes = hex::decode(trimmed)
        .map_err(|e| NostrError::InvalidPubkey(format!("invalid hex pubkey: {e}")))?;
    if bytes.len() != 32 {
        return Err(NostrError::InvalidPubkey(format!(
            "hex pubkey must decode to 32 bytes, got {}",
            bytes.len()
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Encode a 64-char hex public key as an `npub1...` Bech32 string.
pub fn encode_npub(pubkey_hex: &str) -> Result<String, NostrError> {
    let normalized = parse_pubkey_hex(pubkey_hex)?;
    let bytes = hex::decode(&normalized)
        .map_err(|e| NostrError::InvalidPubkey(format!("invalid hex pubkey: {e}")))?;
    let hrp = Hrp::parse("npub").map_err(|e| NostrError::Bech32(e.to_string()))?;
    bech32::encode::<Bech32>(hrp, &bytes).map_err(|e| NostrError::Bech32(e.to_string()))
}

/// Normalize a WebSocket relay URL for NIP-42 comparison:
/// - validates `ws` or `wss` scheme (lowercased)
/// - lowercases host
/// - strips default ports (80 for `ws`, 443 for `wss`)
/// - strips trailing slashes from path
pub fn normalize_relay_url(raw: &str) -> Result<String, AuthError> {
    let trimmed = raw.trim();
    let url = Url::parse(trimmed).map_err(|e| AuthError::InvalidRelayUrl(e.to_string()))?;

    let scheme = url.scheme();
    let default_port = match scheme {
        "ws" => 80,
        "wss" => 443,
        other => {
            return Err(AuthError::InvalidRelayUrl(format!(
                "unsupported relay scheme '{other}': expected 'ws' or 'wss'"
            )));
        }
    };

    let host = url
        .host_str()
        .ok_or_else(|| AuthError::InvalidRelayUrl("relay url missing host".into()))?;

    let port_part = match url.port() {
        Some(p) if p != default_port => format!(":{p}"),
        _ => String::new(),
    };

    let path = url.path().trim_end_matches('/');
    let query = url
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();

    Ok(format!("{scheme}://{host}{port_part}{path}{query}"))
}

/// A NIP-01 Nostr event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub pubkey: String,
    pub created_at: i64,
    pub kind: u16,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: String,
}

impl Event {
    /// Compute the canonical NIP-01 SHA-256 event ID (lowercase 64-char hex).
    pub fn compute_id(&self) -> Result<String, NostrError> {
        let serialized = serde_json::to_string(&(
            0u8,
            &self.pubkey,
            self.created_at,
            self.kind,
            &self.tags,
            &self.content,
        ))?;
        let digest = Sha256::digest(serialized.as_bytes());
        Ok(hex::encode(digest))
    }

    /// Verify the event's pubkey format, canonical NIP-01 ID, and BIP-340 Schnorr signature.
    pub fn verify(&self) -> Result<(), NostrError> {
        if !is_valid_lowercase_hex_64(&self.pubkey) {
            return Err(NostrError::InvalidPubkey(
                "event pubkey must be 64-char lowercase hex".into(),
            ));
        }
        if !is_valid_lowercase_hex_64(&self.id) {
            return Err(NostrError::InvalidEventId(
                "event id must be 64-char lowercase hex".into(),
            ));
        }
        if !is_valid_lowercase_hex_128(&self.sig) {
            return Err(NostrError::InvalidSignature(
                "event sig must be 128-char lowercase hex".into(),
            ));
        }

        let computed = self.compute_id()?;
        if computed != self.id {
            return Err(NostrError::InvalidEventId(format!(
                "event id mismatch: expected {computed}, got {}",
                self.id
            )));
        }

        let id_bytes = hex::decode(&self.id)
            .map_err(|e| NostrError::InvalidEventId(format!("invalid id hex: {e}")))?;
        let pubkey_bytes = hex::decode(&self.pubkey)
            .map_err(|e| NostrError::InvalidPubkey(format!("invalid pubkey hex: {e}")))?;
        let sig_bytes = hex::decode(&self.sig)
            .map_err(|e| NostrError::InvalidSignature(format!("invalid sig hex: {e}")))?;

        let verifying_key = VerifyingKey::from_bytes(&pubkey_bytes)
            .map_err(|e| NostrError::InvalidPubkey(format!("invalid secp256k1 x-only key: {e}")))?;
        let signature = Signature::try_from(sig_bytes.as_slice())
            .map_err(|e| NostrError::InvalidSignature(format!("malformed schnorr sig: {e}")))?;

        verifying_key
            .verify_raw(&id_bytes, &signature)
            .map_err(|e| NostrError::InvalidSignature(format!("schnorr verification failed: {e}")))?;

        Ok(())
    }

    /// Returns all valid 64-char lowercase hex pubkeys referenced in `p` tags.
    pub fn p_tags(&self) -> Vec<&str> {
        self.tags
            .iter()
            .filter_map(|tag| {
                if tag.len() >= 2 && tag[0] == "p" && is_valid_lowercase_hex_64(&tag[1]) {
                    Some(tag[1].as_str())
                } else {
                    None
                }
            })
            .collect()
    }

    /// Returns the value (second element) of the first tag matching `tag_name`.
    pub fn tag_value(&self, tag_name: &str) -> Option<&str> {
        self.tags.iter().find_map(|tag| {
            if tag.len() >= 2 && tag[0] == tag_name {
                Some(tag[1].as_str())
            } else {
                None
            }
        })
    }

    /// Returns all values (second elements) of tags matching `tag_name`.
    pub fn tag_values(&self, tag_name: &str) -> Vec<&str> {
        self.tags
            .iter()
            .filter_map(|tag| {
                if tag.len() >= 2 && tag[0] == tag_name {
                    Some(tag[1].as_str())
                } else {
                    None
                }
            })
            .collect()
    }
}

/// Generate a fresh random secp256k1 Schnorr keypair and return `(SigningKey, pubkey_hex)`.
pub fn generate_keypair() -> (SigningKey, String) {
    let signing_key = SigningKey::random(&mut rand::thread_rng());
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    (signing_key, pubkey_hex)
}

/// Construct and sign a NIP-01 event with the provided BIP-340 `SigningKey`.
pub fn sign_event(
    signing_key: &SigningKey,
    created_at: i64,
    kind: u16,
    tags: Vec<Vec<String>>,
    content: impl Into<String>,
) -> Result<Event, NostrError> {
    let pubkey = hex::encode(signing_key.verifying_key().to_bytes());
    let mut event = Event {
        id: String::new(),
        pubkey,
        created_at,
        kind,
        tags,
        content: content.into(),
        sig: String::new(),
    };
    let id = event.compute_id()?;
    let id_bytes = hex::decode(&id)
        .map_err(|e| NostrError::InvalidEventId(format!("failed to decode computed id: {e}")))?;

    let mut aux_rand = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut aux_rand);
    let signature = signing_key
        .sign_raw(&id_bytes, &aux_rand)
        .map_err(|e| NostrError::InvalidSignature(format!("signing failed: {e}")))?;

    event.id = id;
    event.sig = hex::encode(signature.to_bytes());
    Ok(event)
}

/// Verify a NIP-42 authentication event (kind 22242).
///
/// Validates:
/// - `event.kind == 22242`
/// - canonical event ID and BIP-340 Schnorr signature
/// - `created_at` within `now_secs +/- tolerance_secs`
/// - `challenge` tag matches `expected_challenge`
/// - normalized `relay` tag URL matches normalized `expected_relay_url`
///
/// Returns the authenticated lowercase 64-char hex pubkey on success.
pub fn verify_nip42_auth(
    event: &Event,
    expected_challenge: &str,
    expected_relay_url: &str,
    now_secs: i64,
    tolerance_secs: i64,
) -> Result<String, AuthError> {
    if event.kind != KIND_AUTH {
        return Err(AuthError::WrongKind(event.kind));
    }

    event.verify()?;

    let tolerance = tolerance_secs.max(0) as u64;
    if event.created_at.abs_diff(now_secs) > tolerance {
        return Err(AuthError::TimestampOutOfRange {
            created_at: event.created_at,
            now: now_secs,
            tolerance: tolerance_secs,
        });
    }

    let challenge = event
        .tag_value("challenge")
        .ok_or(AuthError::MissingChallenge)?;
    if challenge != expected_challenge {
        return Err(AuthError::ChallengeMismatch);
    }

    let relay_tag = event.tag_value("relay").ok_or(AuthError::MissingRelay)?;
    let expected_norm = normalize_relay_url(expected_relay_url)?;
    let actual_norm = normalize_relay_url(relay_tag)?;
    if expected_norm != actual_norm {
        return Err(AuthError::RelayMismatch {
            expected: expected_norm,
            actual: actual_norm,
        });
    }

    Ok(event.pubkey.clone())
}

/// A NIP-01 subscription filter.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Filter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ids: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kinds: Option<Vec<u16>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// Arbitrary `#<single-letter>` tag filters (e.g., `"#p": ["..."]`).
    #[serde(flatten)]
    pub tags: BTreeMap<String, Vec<String>>,
}

impl Filter {
    /// Returns an iterator over valid single-letter `#<a-zA-Z>` tag filters,
    /// yielding `(tag_name_without_hash, values)`.
    pub fn tag_filters(&self) -> impl Iterator<Item = (&str, &[String])> {
        self.tags.iter().filter_map(|(key, values)| {
            let bytes = key.as_bytes();
            if bytes.len() == 2 && bytes[0] == b'#' && bytes[1].is_ascii_alphabetic() {
                Some((&key[1..], values.as_slice()))
            } else {
                None
            }
        })
    }

    /// Returns true if `event` satisfies all conditions of this filter.
    pub fn matches(&self, event: &Event) -> bool {
        if let Some(ids) = &self.ids {
            if !ids.iter().any(|id| id == &event.id) {
                return false;
            }
        }
        if let Some(authors) = &self.authors {
            if !authors.iter().any(|a| a == &event.pubkey) {
                return false;
            }
        }
        if let Some(kinds) = &self.kinds {
            if !kinds.contains(&event.kind) {
                return false;
            }
        }
        if let Some(since) = self.since {
            if event.created_at < since {
                return false;
            }
        }
        if let Some(until) = self.until {
            if event.created_at > until {
                return false;
            }
        }
        for (tag_name, wanted_values) in self.tag_filters() {
            let matched = event.tags.iter().any(|tag| {
                tag.len() >= 2
                    && tag[0] == tag_name
                    && wanted_values.iter().any(|v| v == &tag[1])
            });
            if !matched {
                return false;
            }
        }
        true
    }

    /// Returns true if this filter could match events of `kind` (either `kinds`
    /// is unspecified or contains `kind`).
    pub fn may_match_kind(&self, kind: u16) -> bool {
        match &self.kinds {
            Some(kinds) => kinds.contains(&kind),
            None => true,
        }
    }
}

/// Client-to-relay NIP-01 / NIP-42 JSON array messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientMessage {
    Event(Event),
    Req {
        subscription_id: String,
        filters: Vec<Filter>,
    },
    Close(String),
    Auth(Event),
}

impl Serialize for ClientMessage {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            ClientMessage::Event(event) => {
                let mut seq = serializer.serialize_seq(Some(2))?;
                seq.serialize_element("EVENT")?;
                seq.serialize_element(event)?;
                seq.end()
            }
            ClientMessage::Req {
                subscription_id,
                filters,
            } => {
                let mut seq = serializer.serialize_seq(Some(2 + filters.len()))?;
                seq.serialize_element("REQ")?;
                seq.serialize_element(subscription_id)?;
                for filter in filters {
                    seq.serialize_element(filter)?;
                }
                seq.end()
            }
            ClientMessage::Close(sub_id) => {
                let mut seq = serializer.serialize_seq(Some(2))?;
                seq.serialize_element("CLOSE")?;
                seq.serialize_element(sub_id)?;
                seq.end()
            }
            ClientMessage::Auth(event) => {
                let mut seq = serializer.serialize_seq(Some(2))?;
                seq.serialize_element("AUTH")?;
                seq.serialize_element(event)?;
                seq.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for ClientMessage {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ClientMessageVisitor;

        impl<'de> Visitor<'de> for ClientMessageVisitor {
            type Value = ClientMessage;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a Nostr client JSON array message (EVENT, REQ, CLOSE, AUTH)")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let tag: String = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;

                match tag.as_str() {
                    "EVENT" => {
                        let event: Event = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(1, &"EVENT with event"))?;
                        if seq.next_element::<serde_json::Value>()?.is_some() {
                            return Err(de::Error::custom("EVENT message has extra elements"));
                        }
                        Ok(ClientMessage::Event(event))
                    }
                    "REQ" => {
                        let subscription_id: String = seq.next_element()?.ok_or_else(|| {
                            de::Error::invalid_length(1, &"REQ with subscription_id")
                        })?;
                        if subscription_id.is_empty() {
                            return Err(de::Error::custom("REQ subscription_id cannot be empty"));
                        }
                        let mut filters = Vec::new();
                        while let Some(filter) = seq.next_element::<Filter>()? {
                            filters.push(filter);
                        }
                        if filters.is_empty() {
                            return Err(de::Error::custom(
                                "REQ message must include at least one filter",
                            ));
                        }
                        Ok(ClientMessage::Req {
                            subscription_id,
                            filters,
                        })
                    }
                    "CLOSE" => {
                        let subscription_id: String = seq.next_element()?.ok_or_else(|| {
                            de::Error::invalid_length(1, &"CLOSE with subscription_id")
                        })?;
                        if seq.next_element::<serde_json::Value>()?.is_some() {
                            return Err(de::Error::custom("CLOSE message has extra elements"));
                        }
                        Ok(ClientMessage::Close(subscription_id))
                    }
                    "AUTH" => {
                        let event: Event = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(1, &"AUTH with event"))?;
                        if seq.next_element::<serde_json::Value>()?.is_some() {
                            return Err(de::Error::custom("AUTH message has extra elements"));
                        }
                        Ok(ClientMessage::Auth(event))
                    }
                    other => Err(de::Error::custom(format!(
                        "unknown client message type '{other}'"
                    ))),
                }
            }
        }

        deserializer.deserialize_seq(ClientMessageVisitor)
    }
}

/// Relay-to-client NIP-01 / NIP-42 JSON array messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayMessage {
    Event {
        subscription_id: String,
        event: Event,
    },
    Ok {
        event_id: String,
        accepted: bool,
        message: String,
    },
    Eose(String),
    Closed {
        subscription_id: String,
        message: String,
    },
    Notice(String),
    Auth(String),
}

impl RelayMessage {
    pub fn event(subscription_id: impl Into<String>, event: Event) -> Self {
        Self::Event {
            subscription_id: subscription_id.into(),
            event,
        }
    }

    pub fn ok(event_id: impl Into<String>, accepted: bool, message: impl Into<String>) -> Self {
        Self::Ok {
            event_id: event_id.into(),
            accepted,
            message: message.into(),
        }
    }

    pub fn eose(subscription_id: impl Into<String>) -> Self {
        Self::Eose(subscription_id.into())
    }

    pub fn closed(subscription_id: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Closed {
            subscription_id: subscription_id.into(),
            message: message.into(),
        }
    }

    pub fn notice(message: impl Into<String>) -> Self {
        Self::Notice(message.into())
    }

    pub fn auth(challenge: impl Into<String>) -> Self {
        Self::Auth(challenge.into())
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

impl Serialize for RelayMessage {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            RelayMessage::Event {
                subscription_id,
                event,
            } => {
                let mut seq = serializer.serialize_seq(Some(3))?;
                seq.serialize_element("EVENT")?;
                seq.serialize_element(subscription_id)?;
                seq.serialize_element(event)?;
                seq.end()
            }
            RelayMessage::Ok {
                event_id,
                accepted,
                message,
            } => {
                let mut seq = serializer.serialize_seq(Some(4))?;
                seq.serialize_element("OK")?;
                seq.serialize_element(event_id)?;
                seq.serialize_element(accepted)?;
                seq.serialize_element(message)?;
                seq.end()
            }
            RelayMessage::Eose(sub_id) => {
                let mut seq = serializer.serialize_seq(Some(2))?;
                seq.serialize_element("EOSE")?;
                seq.serialize_element(sub_id)?;
                seq.end()
            }
            RelayMessage::Closed {
                subscription_id,
                message,
            } => {
                let mut seq = serializer.serialize_seq(Some(3))?;
                seq.serialize_element("CLOSED")?;
                seq.serialize_element(subscription_id)?;
                seq.serialize_element(message)?;
                seq.end()
            }
            RelayMessage::Notice(msg) => {
                let mut seq = serializer.serialize_seq(Some(2))?;
                seq.serialize_element("NOTICE")?;
                seq.serialize_element(msg)?;
                seq.end()
            }
            RelayMessage::Auth(challenge) => {
                let mut seq = serializer.serialize_seq(Some(2))?;
                seq.serialize_element("AUTH")?;
                seq.serialize_element(challenge)?;
                seq.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for RelayMessage {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RelayMessageVisitor;

        impl<'de> Visitor<'de> for RelayMessageVisitor {
            type Value = RelayMessage;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a Nostr relay JSON array message (EVENT, OK, EOSE, CLOSED, NOTICE, AUTH)")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let tag: String = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;

                match tag.as_str() {
                    "EVENT" => {
                        let subscription_id: String = seq.next_element()?.ok_or_else(|| {
                            de::Error::invalid_length(1, &"EVENT with subscription_id")
                        })?;
                        let event: Event = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(2, &"EVENT with event"))?;
                        Ok(RelayMessage::Event {
                            subscription_id,
                            event,
                        })
                    }
                    "OK" => {
                        let event_id: String = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(1, &"OK with event_id"))?;
                        let accepted: bool = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(2, &"OK with accepted"))?;
                        let message: String = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(3, &"OK with message"))?;
                        Ok(RelayMessage::Ok {
                            event_id,
                            accepted,
                            message,
                        })
                    }
                    "EOSE" => {
                        let subscription_id: String = seq.next_element()?.ok_or_else(|| {
                            de::Error::invalid_length(1, &"EOSE with subscription_id")
                        })?;
                        Ok(RelayMessage::Eose(subscription_id))
                    }
                    "CLOSED" => {
                        let subscription_id: String = seq.next_element()?.ok_or_else(|| {
                            de::Error::invalid_length(1, &"CLOSED with subscription_id")
                        })?;
                        let message: String = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(2, &"CLOSED with message"))?;
                        Ok(RelayMessage::Closed {
                            subscription_id,
                            message,
                        })
                    }
                    "NOTICE" => {
                        let message: String = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(1, &"NOTICE with message"))?;
                        Ok(RelayMessage::Notice(message))
                    }
                    "AUTH" => {
                        let challenge: String = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(1, &"AUTH with challenge"))?;
                        Ok(RelayMessage::Auth(challenge))
                    }
                    other => Err(de::Error::custom(format!(
                        "unknown relay message type '{other}'"
                    ))),
                }
            }
        }

        deserializer.deserialize_seq(RelayMessageVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pubkey_hex_and_npub_roundtrip() {
        let raw_hex = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d";
        let npub = "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6";

        assert_eq!(parse_pubkey_hex(raw_hex).unwrap(), raw_hex);
        assert_eq!(
            parse_pubkey_hex(&raw_hex.to_ascii_uppercase()).unwrap(),
            raw_hex
        );
        assert_eq!(parse_pubkey_hex(npub).unwrap(), raw_hex);
        assert_eq!(encode_npub(raw_hex).unwrap(), npub);

        assert!(parse_pubkey_hex("").is_err());
        assert!(parse_pubkey_hex("deadbeef").is_err());
        assert!(parse_pubkey_hex("npub1invalidchecksum").is_err());
        // Valid bech32 with wrong HRP (note1...)
        let note_hrp = Hrp::parse("note").unwrap();
        let bytes = hex::decode(raw_hex).unwrap();
        let note = bech32::encode::<Bech32>(note_hrp, &bytes).unwrap();
        assert!(parse_pubkey_hex(&note).is_err());
    }

    #[test]
    fn sign_and_verify_event() {
        let (sk, pk) = generate_keypair();
        let event = sign_event(
            &sk,
            1_700_000_000,
            KIND_GIFT_WRAP,
            vec![vec!["p".into(), pk.clone()]],
            "encrypted-payload\nwith\"quotes\"\\and\\slashes",
        )
        .unwrap();

        assert_eq!(event.pubkey, pk);
        assert!(event.verify().is_ok());

        // Tampering with content breaks ID verification
        let mut bad_content = event.clone();
        bad_content.content.push('!');
        assert!(matches!(
            bad_content.verify(),
            Err(NostrError::InvalidEventId(_))
        ));

        // Recomputing ID with tampered content breaks Schnorr signature verification
        bad_content.id = bad_content.compute_id().unwrap();
        assert!(matches!(
            bad_content.verify(),
            Err(NostrError::InvalidSignature(_))
        ));

        // Uppercase ID is rejected per NIP-01
        let mut upper = event.clone();
        upper.id = upper.id.to_ascii_uppercase();
        assert!(matches!(upper.verify(), Err(NostrError::InvalidEventId(_))));
    }

    #[test]
    fn verify_known_nip01_vector() {
        // Real NIP-01 event vector signed with BIP-340 Schnorr
        let json = r#"{
            "id": "4376c65d2f232afbe9b882a35baa4f6fe8667c4e684749af565f981833ed6a65",
            "pubkey": "6e468422dfb74a5738702a8823b9b28168abab8655faacb6853cd0ee15deee93",
            "created_at": 1673347337,
            "kind": 1,
            "tags": [
                ["e", "3da979448d9ba263864c4d6f14984c423a3838364ec255f03c7904b1ae77f206"],
                ["p", "bf2376e17ba4ec269d10fcc996a4746b451152be9031fa48e74553dde5526bce"]
            ],
            "content": "Walled gardens became prisons, and nostr is the first step towards tearing down the prison walls.",
            "sig": "908a15e46fb4d8675bab026fc230a0e3542bfade63da02d542fb78b2a8513fcd0092619a2c8c1221e581946e0191f2af505dfdf8657a414dbca329186f009262"
        }"#;
        let event: Event = serde_json::from_str(json).unwrap();
        assert_eq!(event.compute_id().unwrap(), event.id);
        assert!(event.verify().is_ok());
    }

    #[test]
    fn p_tags_and_tag_value() {
        let (_, pk1) = generate_keypair();
        let (_, pk2) = generate_keypair();
        let event = Event {
            id: "0".repeat(64),
            pubkey: pk1.clone(),
            created_at: 100,
            kind: KIND_GIFT_WRAP,
            tags: vec![
                vec!["p".into(), pk1.clone(), "wss://relay.example.com".into()],
                vec!["p".into(), "not-a-valid-pubkey".into()],
                vec!["p".into(), pk2.to_ascii_uppercase()], // uppercase not valid lowercase hex
                vec!["p".into(), pk2.clone()],
                vec!["challenge".into(), "abc123".into()],
                vec!["empty_tag".into()],
            ],
            content: String::new(),
            sig: "0".repeat(128),
        };

        assert_eq!(event.p_tags(), vec![pk1.as_str(), pk2.as_str()]);
        assert_eq!(event.tag_value("challenge"), Some("abc123"));
        assert_eq!(event.tag_value("empty_tag"), None);
        assert_eq!(event.tag_value("missing"), None);
    }

    #[test]
    fn filter_matching_and_may_match_kind() {
        let (sk, pk) = generate_keypair();
        let (_, recipient) = generate_keypair();
        let event = sign_event(
            &sk,
            1_700_000_500,
            KIND_GIFT_WRAP,
            vec![
                vec!["p".into(), recipient.clone()],
                vec!["d".into(), "topic".into()],
            ],
            "cipher",
        )
        .unwrap();

        let f: Filter = serde_json::from_str(&format!(
            r##"{{"kinds":[1059],"since":1700000000,"until":1700001000,"#p":["{recipient}"]}}"##
        ))
        .unwrap();
        assert!(f.matches(&event));
        assert!(f.may_match_kind(KIND_GIFT_WRAP));
        assert!(!f.may_match_kind(KIND_DM_RELAY_LIST));

        // Wildcard filter matches all kinds
        let empty = Filter::default();
        assert!(empty.matches(&event));
        assert!(empty.may_match_kind(KIND_GIFT_WRAP));
        assert!(empty.may_match_kind(KIND_DM_RELAY_LIST));

        // Mismatched #p fails
        let wrong_p: Filter = serde_json::from_str(&format!(r##"{{"#p":["{pk}"]}}"##)).unwrap();
        assert!(!wrong_p.matches(&event));

        // Multiple tag filters are ANDed
        let both_tags: Filter = serde_json::from_str(&format!(
            r##"{{"#p":["{recipient}"],"#d":["topic"]}}"##
        ))
        .unwrap();
        assert!(both_tags.matches(&event));

        let mismatched_second_tag: Filter = serde_json::from_str(&format!(
            r##"{{"#p":["{recipient}"],"#d":["other"]}}"##
        ))
        .unwrap();
        assert!(!mismatched_second_tag.matches(&event));

        // since / until boundaries are inclusive
        let exact_time = Filter {
            since: Some(1_700_000_500),
            until: Some(1_700_000_500),
            ..Default::default()
        };
        assert!(exact_time.matches(&event));
    }

    #[test]
    fn client_and_relay_message_serde() {
        let (sk, _) = generate_keypair();
        let ev = sign_event(&sk, 1000, KIND_DM_RELAY_LIST, vec![], "").unwrap();

        // ClientMessage::Event
        let cm = ClientMessage::Event(ev.clone());
        let s = serde_json::to_string(&cm).unwrap();
        assert_eq!(serde_json::from_str::<ClientMessage>(&s).unwrap(), cm);

        // ClientMessage::Req with multiple filters
        let req_json = r##"["REQ","sub1",{"kinds":[10050],"limit":10},{"#p":["abcd"]}]"##;
        let parsed: ClientMessage = serde_json::from_str(req_json).unwrap();
        match &parsed {
            ClientMessage::Req {
                subscription_id,
                filters,
            } => {
                assert_eq!(subscription_id, "sub1");
                assert_eq!(filters.len(), 2);
                assert_eq!(filters[0].kinds, Some(vec![10050]));
                assert_eq!(filters[1].tags.get("#p"), Some(&vec!["abcd".to_string()]));
            }
            _ => panic!("expected Req"),
        }
        let roundtrip = serde_json::to_string(&parsed).unwrap();
        assert_eq!(
            serde_json::from_str::<ClientMessage>(&roundtrip).unwrap(),
            parsed
        );

        // ClientMessage::Close
        let close: ClientMessage = serde_json::from_str(r#"["CLOSE","sub1"]"#).unwrap();
        assert_eq!(close, ClientMessage::Close("sub1".into()));

        // ClientMessage::Auth
        let auth_cm = ClientMessage::Auth(ev.clone());
        let auth_s = serde_json::to_string(&auth_cm).unwrap();
        assert_eq!(
            serde_json::from_str::<ClientMessage>(&auth_s).unwrap(),
            auth_cm
        );

        // Invalid ClientMessages
        assert!(serde_json::from_str::<ClientMessage>(r#"["REQ","sub1"]"#).is_err());
        assert!(serde_json::from_str::<ClientMessage>(r#"["UNKNOWN","x"]"#).is_err());

        // RelayMessage variants
        let msgs = vec![
            RelayMessage::event("sub1", ev),
            RelayMessage::ok("abc", true, ""),
            RelayMessage::eose("sub1"),
            RelayMessage::closed("sub1", "auth-required: please auth"),
            RelayMessage::notice("hello"),
            RelayMessage::auth("challenge-xyz"),
        ];
        for msg in msgs {
            let encoded = msg.to_json().unwrap();
            let decoded: RelayMessage = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, msg);
        }
    }

    #[test]
    fn normalize_relay_url_cases() {
        assert_eq!(
            normalize_relay_url("WSS://DM.Example.COM:443/").unwrap(),
            "wss://dm.example.com"
        );
        assert_eq!(
            normalize_relay_url("ws://127.0.0.1:80///").unwrap(),
            "ws://127.0.0.1"
        );
        assert_eq!(
            normalize_relay_url("ws://127.0.0.1:8080/nostr/").unwrap(),
            "ws://127.0.0.1:8080/nostr"
        );
        assert_eq!(
            normalize_relay_url("wss://relay.example.com:8443/").unwrap(),
            "wss://relay.example.com:8443"
        );
        assert!(normalize_relay_url("https://relay.example.com").is_err());
        assert!(normalize_relay_url("not a url").is_err());
    }

    #[test]
    fn verify_nip42_auth_valid_and_invalid() {
        let (sk, pk) = generate_keypair();
        let now = 1_700_000_000;
        let challenge = "random-challenge-token";

        let valid_auth = sign_event(
            &sk,
            now - 30,
            KIND_AUTH,
            vec![
                vec!["relay".into(), "WSS://DM.Example.COM:443/".into()],
                vec!["challenge".into(), challenge.into()],
            ],
            "",
        )
        .unwrap();

        let authed = verify_nip42_auth(
            &valid_auth,
            challenge,
            "wss://dm.example.com",
            now,
            600,
        )
        .unwrap();
        assert_eq!(authed, pk);

        // Wrong kind
        let wrong_kind = sign_event(
            &sk,
            now,
            1,
            vec![
                vec!["relay".into(), "wss://dm.example.com".into()],
                vec!["challenge".into(), challenge.into()],
            ],
            "",
        )
        .unwrap();
        assert!(matches!(
            verify_nip42_auth(&wrong_kind, challenge, "wss://dm.example.com", now, 600),
            Err(AuthError::WrongKind(1))
        ));

        // Wrong challenge
        assert!(matches!(
            verify_nip42_auth(&valid_auth, "other-challenge", "wss://dm.example.com", now, 600),
            Err(AuthError::ChallengeMismatch)
        ));

        // Wrong relay URL
        assert!(matches!(
            verify_nip42_auth(&valid_auth, challenge, "wss://other.example.com", now, 600),
            Err(AuthError::RelayMismatch { .. })
        ));

        // Timestamp out of range
        assert!(matches!(
            verify_nip42_auth(&valid_auth, challenge, "wss://dm.example.com", now + 1000, 600),
            Err(AuthError::TimestampOutOfRange { .. })
        ));

        // Missing challenge tag
        let no_challenge = sign_event(
            &sk,
            now,
            KIND_AUTH,
            vec![vec!["relay".into(), "wss://dm.example.com".into()]],
            "",
        )
        .unwrap();
        assert!(matches!(
            verify_nip42_auth(&no_challenge, challenge, "wss://dm.example.com", now, 600),
            Err(AuthError::MissingChallenge)
        ));
    }
}
