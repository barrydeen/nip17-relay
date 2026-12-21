# nip17-relay

[![CI](https://github.com/barrydeen/nip17-relay/actions/workflows/ci.yml/badge.svg)](https://github.com/barrydeen/nip17-relay/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021-orange.svg)](https://www.rust-lang.org)
[![Nostr NIPs](https://img.shields.io/badge/Nostr-NIP--01%20%7C%2011%20%7C%2017%20%7C%2042%20%7C%2059-purple.svg)](https://github.com/nostr-protocol/nips)

A fast, lightweight, single-binary [NIP-17](https://github.com/nostr-protocol/nips/blob/master/17.md) private direct message Nostr relay written in Rust, protected by [NIP-42](https://github.com/nostr-protocol/nips/blob/master/42.md) client authentication and a 2-hop Web of Trust (WoT).

`nip17-relay` uses pure-Rust TLS (`rustls` + `webpki-roots`) and bundled SQLite (`rusqlite`) with WAL mode, requiring no external database server or system OpenSSL/SQLite libraries.

## Overview

`nip17-relay` is purpose-built for private direct messaging and accepts **only** the two event kinds required by NIP-17:

- **Kind `1059` (NIP-59 Gift Wrap):** Encrypted private direct messages signed by random single-use ephemeral keypairs and addressed to a recipient via a `p` tag.
- **Kind `10050` (NIP-17 DM Relay List):** Replaceable events advertising the inbox relays where a user receives NIP-17 direct messages.

All other event kinds are rejected.

## How It Works

```text
  Sender (Alice, Hop 1)                 nip17-relay                    Recipient (Bob, Hop 2)
  ─────────────────────                 ───────────                    ──────────────────────
            │                                │                                    │
            │◄──── ["AUTH", challenge] ──────┤────── ["AUTH", challenge] ────────►│
            ├──── ["AUTH", kind 22242] ─────►│◄───── ["AUTH", kind 22242] ────────┤
            │      verify sig + relay URL    │       verify sig + relay URL       │
            │      check Alice ∈ 2-hop WoT   │       check Bob ∈ 2-hop WoT        │
            │◄──── ["OK", auth_id, true] ────┤────── ["OK", auth_id, true] ──────►│
            │                                │                                    │
            │  EVENT kind 1059               │                                    │
            │  pubkey = random ephemeral key │                                    │
            │  tags   = [["p", bob_pk]]      │                                    │
            ├───────────────────────────────►│                                    │
            │         1. Verify BIP-340 sig  │                                    │
            │         2. Alice ∈ WoT         │                                    │
            │         3. Bob (p-tag) ∈ WoT   │                                    │
            │         4. Store in SQLite     │                                    │
            │◄──── ["OK", id, true, ""] ─────┤                                    │
            │                                │     REQ {"kinds":[1059]}           │
            │                                │◄───────────────────────────────────┤
            │                                │  Scoped strictly to p == bob_pk    │
            │                                │  (Alice/others NEVER see Bob's DMs)│
            │                                ├───── ["EVENT", sub, gift_wrap] ───►│
            │                                ├───── ["EOSE", sub] ───────────────►│

  Background WoT Crawler (SQLite-cached, refreshed every refresh_interval_secs):
  Operator (Hop 0) ──kind 3──► Follows (Hop 1) ──kind 3──► Follows-of-Follows (Hop 2)
  [Hop 3+ & Strangers: rejected]   [+ extra_allowed_pubkeys]   [- blocked_pubkeys]
```

### Key Design Points

1. **Why NIP-42 `AUTH` is required:**
   Under NIP-59 / NIP-17, every kind `1059` gift wrap is signed by a throwaway ephemeral keypair to hide the sender's identity from relays and observers. Because `event.pubkey` is a random ephemeral key, checking `event.pubkey` against the Web of Trust would not work. Instead, `nip17-relay` sends a cryptographically random 32-byte NIP-42 challenge on every WebSocket connection and verifies the client's signed kind `22242` `AUTH` event to establish the connecting client's real pubkey.
2. **2-Hop Web of Trust (`max_hops = 2` by default):**
   Starting from `operator_pubkey` (hop 0), the WoT engine crawls NIP-02 contact lists (kind `3`) from configured bootstrap relays to compute:
   - **Hop 0:** The relay operator (`operator_pubkey`)
   - **Hop 1:** Accounts followed by the operator
   - **Hop 2:** Accounts followed by hop-1 accounts (follows-of-follows)
   - Plus optional `extra_allowed_pubkeys` and minus `blocked_pubkeys` (the operator is always allowed).
   The WoT graph is persisted in SQLite so restarts immediately enforce membership even before the next refresh finishes, and unreachable bootstrap relays never wipe an existing cache.
3. **Strict Recipient-Scoped Privacy:**
   - **Publishing kind `1059`:** Requires NIP-42 auth by a WoT member, at least one valid `p` tag, and (when `require_recipient_in_wot = true`, the default) every `p`-tagged recipient in the WoT. `event.pubkey` may differ from the authenticated pubkey (ephemeral keys).
   - **Publishing kind `10050`:** Requires NIP-42 auth by a WoT member and `event.pubkey == authenticated_pubkey`.
   - **Reading & Live Delivery of kind `1059`:** Strictly requires NIP-42 auth by a WoT member and is scoped to the authenticated pubkey at every layer (policy, SQLite query, and live broadcast) so clients can **only** retrieve gift wraps `p`-tagged to themselves.
   - **Reading kind `10050`:** Readable without authentication by default (`public_read_dm_relay_list = true`) so senders can discover DM inbox relays.

## Supported NIPs

| NIP | Description |
| --- | --- |
| **NIP-01** | Basic protocol flow (`EVENT`, `REQ`, `CLOSE`, `OK`, `EOSE`, `CLOSED`, `NOTICE`, replaceable event semantics) |
| **NIP-11** | Relay Information Document (`GET /` with `Accept: application/nostr+json` + permissive CORS) |
| **NIP-17** | Private Direct Messages (kind `10050` DM relay lists & kind `1059` gift wraps) |
| **NIP-42** | Client Authentication (`AUTH` challenge and kind `22242` verification) |
| **NIP-59** | Gift Wrap event handling & strict recipient isolation |

## Quick Start

```bash
git clone https://github.com/barrydeen/nip17-relay.git
cd nip17-relay
cp config.example.toml config.toml
```

Edit `config.toml` and set your `operator_pubkey` (`npub1...` or 64-char hex) and public `relay_url`, then run:

```bash
cargo run --release -- --config config.toml
```

Or run directly with CLI flags / environment variables (no config file needed):

```bash
NIP17_OPERATOR_PUBKEY="npub1..." \
NIP17_RELAY_URL="wss://relay.example.com" \
NIP17_LISTEN_ADDR="0.0.0.0:8080" \
cargo run --release
```

Set `RUST_LOG=info,nip17_relay=debug` to adjust log verbosity.

## Configuration

See [config.example.toml](config.example.toml) for a complete annotated configuration file. CLI flags and `NIP17_*` environment variables override values loaded from TOML:

| TOML Key | CLI Flag | Environment Variable | Default |
| --- | --- | --- | --- |
| *(config file)* | `-c, --config` | `NIP17_CONFIG` | *(none)* |
| `listen_addr` | `--listen-addr` | `NIP17_LISTEN_ADDR` | `0.0.0.0:8080` |
| `relay_url` | `--relay-url` | `NIP17_RELAY_URL` | `ws://127.0.0.1:8080` |
| `operator_pubkey` | `--operator-pubkey` | `NIP17_OPERATOR_PUBKEY` | *(required)* |
| `database_path` | `--database-path` | `NIP17_DATABASE_PATH` | `nip17-relay.db` |
| `wot.max_hops` | `--max-hops` | `NIP17_MAX_HOPS` | `2` |
| `wot.refresh_interval_secs` | `--refresh-interval-secs` | `NIP17_REFRESH_INTERVAL_SECS` | `3600` |
| `wot.bootstrap_relays` | `--bootstrap-relay` | `NIP17_BOOTSTRAP_RELAYS` | 4 public relays |
| `policy.require_recipient_in_wot` | `--require-recipient-in-wot` | `NIP17_REQUIRE_RECIPIENT_IN_WOT` | `true` |
| `policy.public_read_dm_relay_list` | `--public-read-dm-relay-list` | `NIP17_PUBLIC_READ_DM_RELAY_LIST` | `true` |

Additional TOML settings (see [config.example.toml](config.example.toml)):

- **`[wot]`:** `relay_timeout_secs` (`15`), `batch_size` (`150`), `max_wot_size` (`500000`), `extra_allowed_pubkeys` (`[]`), `blocked_pubkeys` (`[]`).
- **`[policy]`:** `auth_time_tolerance_secs` (`600`), `max_event_bytes` (`65536`), `max_subscriptions_per_conn` (`20`), `max_filters_per_req` (`10`), `max_limit` (`500`).
- **`[info]`:** NIP-11 metadata fields `name`, `description`, `contact`, `icon`, `banner`.

## HTTP Endpoints

| Method & Path | Behavior |
| --- | --- |
| `GET /` (WebSocket upgrade) | Nostr WebSocket relay endpoint. Immediately emits `["AUTH", "<64-char-hex-challenge>"]`. |
| `GET /` (`Accept: application/nostr+json`) | Returns NIP-11 Relay Information Document (`Content-Type: application/nostr+json` + CORS). |
| `GET /` (standard HTTP) | Returns a concise HTTP `200 OK` plain-text description of the relay. |
| `GET /health` | Returns HTTP `200 OK` JSON `{ "status": "ok", "wot": { ... } }` with WoT counts and `last_refreshed_unix`. |

## Deployment

### Option 1: Linux + systemd

1. Build the release binary and install it:

   ```bash
   cargo build --release
   sudo install -m 0755 target/release/nip17-relay /usr/local/bin/nip17-relay
   ```

2. Create a dedicated system user, configuration directory, and data directory:

   ```bash
   sudo useradd --system --home-dir /var/lib/nip17-relay --shell /usr/sbin/nologin nip17-relay
   sudo install -d -o root -g nip17-relay -m 0750 /etc/nip17-relay
   sudo install -d -o nip17-relay -g nip17-relay -m 0750 /var/lib/nip17-relay
   ```

3. Install and edit `/etc/nip17-relay/config.toml`:

   ```bash
   sudo install -o root -g nip17-relay -m 0640 config.example.toml /etc/nip17-relay/config.toml
   sudo $EDITOR /etc/nip17-relay/config.toml
   ```

   Recommended production values in `/etc/nip17-relay/config.toml`:

   ```toml
   listen_addr = "127.0.0.1:8080"
   relay_url = "wss://relay.example.com"
   operator_pubkey = "npub1..."
   database_path = "/var/lib/nip17-relay/nip17-relay.db"
   ```

4. Install and start the hardened systemd unit from [deploy/nip17-relay.service](deploy/nip17-relay.service):

   ```bash
   sudo cp deploy/nip17-relay.service /etc/systemd/system/nip17-relay.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now nip17-relay
   sudo journalctl -u nip17-relay -f
   ```

### Option 2: Docker

Build the multi-stage image using [Dockerfile](Dockerfile):

```bash
docker build -t nip17-relay .
```

Prepare a `config.toml` with `listen_addr = "0.0.0.0:8080"`, `relay_url = "wss://relay.example.com"`, `operator_pubkey = "npub1..."`, and `database_path = "/data/nip17-relay.db"`, then run with a mounted config and persistent `/data` volume:

```bash
docker run -d \
  --name nip17-relay \
  --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -v "$(pwd)/config.toml:/etc/nip17-relay/config.toml:ro" \
  -v nip17-relay-data:/data \
  nip17-relay --config /etc/nip17-relay/config.toml
```

### TLS / Reverse Proxy (`wss://`)

> **Important (NIP-42 `relay_url` matching):** Nostr clients sign NIP-42 `AUTH` events with the exact public URL they connect to (e.g. `wss://relay.example.com`). Make sure `relay_url` in `config.toml` matches that public `wss://` URL—not `ws://127.0.0.1:8080`—otherwise NIP-42 authentication will fail with a relay URL mismatch.

#### Caddy (Automatic HTTPS)

Caddy automatically provisions TLS certificates and proxies WebSockets out of the box. Copy and adapt [deploy/Caddyfile.example](deploy/Caddyfile.example):

```caddyfile
relay.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

#### Nginx

For Nginx (e.g. with Certbot / Let's Encrypt), forward WebSocket `Upgrade` and `Connection` headers and raise the read timeout so idle Nostr subscriptions stay open:

```nginx
server {
    listen 443 ssl http2;
    server_name relay.example.com;

    ssl_certificate     /etc/letsencrypt/live/relay.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/relay.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

### Verification & Operations

- **Check NIP-11 Relay Information Document:**

  ```bash
  curl -sS -H "Accept: application/nostr+json" https://relay.example.com | jq .
  ```

- **Check Health & Web of Trust Stats:**

  ```bash
  curl -sS https://relay.example.com/health | jq .
  ```

  Example response:

  ```json
  {
    "status": "ok",
    "wot": {
      "total_pubkeys": 4120,
      "hop0_count": 1,
      "hop1_count": 148,
      "hop2_count": 3971,
      "last_refreshed_unix": 1735689600
    }
  }
  ```

- **Firewall & Ports:** Keep `nip17-relay` bound to `127.0.0.1:8080` behind Caddy or Nginx and only expose ports `80/tcp` (ACME/HTTP redirect) and `443/tcp` (HTTPS/WSS) to the internet. Outbound `443/tcp` is required for the WoT crawler to reach upstream `wss://` bootstrap relays.
- **Online SQLite Backups:** Because the database runs in WAL mode, use SQLite's online backup command rather than raw `cp` while the relay is running:

  ```bash
  sqlite3 /var/lib/nip17-relay/nip17-relay.db ".backup '/var/backups/nip17-relay-$(date +%F).db'"
  ```

## Security Model

- **Cryptographic verification:** Every published event, NIP-42 `AUTH` event, and upstream kind `3` contact list fetched during WoT crawls has its canonical NIP-01 SHA-256 ID and BIP-340 Schnorr signature verified before acceptance.
- **Defense-in-depth kind `1059` isolation:** Even if a client sends a wildcard filter, queries by another event's `id`, or specifies another user's `#p` tag, kind `1059` access is restricted to the authenticated pubkey in `RelayPolicy`, enforced in SQLite queries (`EXISTS` on indexed `p` tags plus Rust verification), and re-verified on live broadcast delivery. Re-authenticating a WebSocket connection under a different pubkey immediately prunes mismatched gift-wrap subscriptions with `CLOSED`.
- **Challenge & URL binding:** Each WebSocket connection receives an independent 32-byte `OsRng` NIP-42 challenge bound to the normalized `relay_url` and validated against `auth_time_tolerance_secs`.
- **Resource bounds:** Enforces `max_event_bytes`, `max_subscriptions_per_conn`, `max_filters_per_req`, `max_limit`, and `max_wot_size`.
- **WoT outage resilience:** If all bootstrap relays are unreachable during a refresh, the relay retains its previously cached WoT snapshot rather than clearing it.

## License

Licensed under the [MIT License](LICENSE).
