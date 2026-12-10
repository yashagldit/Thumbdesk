# Thumbdesk protocol: pairing, sessions and sealed signaling

This document describes how a phone running the Thumbdesk app and a machine running the Thumbdesk host agent establish trust and open connections, and what each party can and cannot do along the way. It matches host agent 2.1.0 and the 2.1 apps; sections 11 and 12 cover what 2.1.0 added. The host-side implementation of everything here is published in [`../crates/host-core/src/`](../crates/host-core/src/) (`pairing_proof.rs`, `signaling_crypto.rs`, `pq.rs`, `dc_seal.rs`, `tls.rs`, `api.rs`, `transport.rs`, `models.rs`, `auth.rs`); where this document and that code disagree, the code is right and the document has a bug.

Conventions: byte strings are base64 (standard alphabet, padded) unless stated; timestamps are Unix seconds except where an ISO-8601 string is shown; signatures are Ed25519 over the UTF-8 bytes of the string shown; `|` is a literal pipe in a joined string. Every signed string starts with a domain tag so a signature made for one purpose cannot be presented for another. The tags keep their original `pocketshell-` names because they are shared with apps already installed; tags added in 2.1.0 start with `thumbdesk-`, and every earlier tag and string stays byte-identical.

| Tag | Signed by | Purpose |
|---|---|---|
| `pocketshell-pair-v1` | pairing secret (HMAC) | the phone proves it scanned the QR |
| `pocketshell-pair-attest-v1` | host key | the host proves it holds the key it registers |
| `pocketshell-reauth-v1` | host key | the host re-authenticates to the backend without a refresh token |
| `pocketshell-ws-v1` | device key | every phone-originated signaling message that acts on the host |
| `pocketshell-session-open-v1` | device key | the request to open a terminal session |
| `pocketshell-sdp-v1` | host key | the host's WebRTC answers and offers |
| `pocketshell-x25519-v1` | host key | the host's half of the sealed-signaling key exchange |
| `pocketshell-host-caps-v1` | host key | the capabilities the host advertises in that exchange |
| `pocketshell-host-transfer-v1` | device key | the phone's attestation for a host-to-host transfer |
| `pocketshell-files-v1` | (HKDF info) | key derivation for sealed signaling |
| `thumbdesk-session-open-v2` | device key | a session open that also asks for sealed relay terminal frames (section 11.3) |
| `thumbdesk-hybrid-kex-v1` | host key | the host's half of the hybrid relay key exchange (section 11.2) |
| `thumbdesk-sdp-v2` | host key | the host's hybrid WebRTC answers (section 11.4) |
| `thumbdesk-sdp-offer-v2` | host key | a source host's hybrid offer in a host-to-host transfer (section 11.5) |
| `thumbdesk-desk-grant-v1` | device key | the phone admits one browser to Web Desk (section 12) |
| `thumbdesk-relay-v1` | (HKDF info) | key derivation for a hybrid relay scope |
| `thumbdesk-dc-v1` | (HKDF info) | key derivation for a sealed data channel |

## 1. Parties and keys

**Host.** Generates an Ed25519 key pair the first time `thumbdesk pair` runs. The private key lives in the OS keychain (an owner-only file where there is none). The backend assigns a `host_id`. The host keeps its own list of trusted phones, with each phone's public key and permissions.

**Phone.** Holds an Ed25519 device key pair in the platform secure store and a `mobile_device_id` (a UUID). It keeps a pinned public key per host, with a record of where the key came from.

**Backend.** Holds accounts, host and device records, public keys, and the signaling relay. It never holds a private key. Both other parties reach it over TLS only.

The design goal is that the backend is needed to introduce the two devices and to relay their handshake, but cannot impersonate either of them to the other. Sections 2 and 5 are where that is enforced.

## 2. Pairing

Pairing happens over a QR code shown on the host's screen. There are two modes: `new_host` (first phone) and `device_add` (another phone for a host that is already paired). The steps are the same; the differences are noted.

### 2.1 The host asks for a claim

```
POST /api/v1/pairing/host-initiated
{ "hostname", "platform", "public_key", "app_version",
  "pair_attestation": { "sig", "nonce", "ts" } }
```

`pair_attestation.sig` signs `pocketshell-pair-attest-v1|host-initiated-create|<public_key>|<nonce>|<ts>` with the host's private key. A public key is not a secret, so this is what lets the backend reattach an existing host record to a reinstalled agent that recovered its key from the keychain. If the key already belongs to a host and the attestation is missing or does not verify, the request is refused; a new record is created only for a key no host has. The response is `{ "claim_token", "expires_at" }`. The claim lives five minutes, is single-use, and only its SHA-256 is stored.

For `device_add` the host is already authenticated and calls `POST /api/v1/pairing/host-initiated/device-add` with `{ "existing_host_id" }` instead.

### 2.2 The host shows the QR

```json
{ "v": 1, "mode": "host_init", "token": "<claim_token>", "pubkey": "<host public key>",
  "hostname": "...", "platform": "...", "bu": "<backend base URL>", "ps": "<pairing secret>" }
```

`ps` is 32 fresh random bytes (base64url, unpadded) that exist only in the memory of this one `pair` command. They are never sent to the backend, logged or written to disk. `pubkey` is how the phone learns the host's key: from something displayed on the machine, not from the backend. A `device_add` QR has the same fields plus `"host_id"`, which is how the phone knows to use the `device_add` transcript mode below.

### 2.3 The phone claims it

The phone scans the QR and computes a proof that it did:

```
transcript = len("pocketshell-pair-v1") "pocketshell-pair-v1"
           | len(mode)               mode               # "new_host" or "device_add"
           | len(claim_token)        claim_token
           | len(mobile_device_id)   mobile_device_id   # ASCII-lowercased
           | len(device_public_key)  device_public_key
           | len(host_public_key)    host_public_key
device_proof = base64url_nopad( HMAC-SHA256(ps, transcript) )
```

Each `len` is a 4-byte big-endian length. Then, with its own account's bearer token:

```
POST /api/v1/pairing/host-initiated/claim
{ "claim_token", "mobile_device_id", "device_public_key", "device_proof",
  "device_name"?, "platform"? }
```

The backend checks the claim is unexpired and unused and that a `device_add` claim comes from the account that owns the host. For `new_host` it creates the host record and issues the host's tokens; in both modes it records the trusted device and stores `device_proof` verbatim. It cannot check the proof: it never had `ps`. Once the claim succeeds, the phone stores the host's public key from the QR with source `qr`.

### 2.4 The host verifies and pins

The host polls `POST /api/v1/pairing/host-initiated/status { "claim_token" }` every two seconds until it is `claimed`. The response carries `mode`, `mobile_device_id`, `device_public_key` and `device_proof`; for `new_host` it also carries the host record, `access_token` and `refresh_token`.

Before saving anything, the host recomputes the HMAC over the exact `mobile_device_id` and `device_public_key` it is about to pin, together with the `claim_token` and `host_public_key` it printed, and compares in constant time.

- **Match**: the host saves its identity and tokens and pins the device key. If a daemon was running it is stopped first, so a dying daemon cannot overwrite the new identity.
- **Mismatch**: nothing is saved and `pair` fails. A backend that substituted a device id or key gets exactly this.
- **Absent**: accepted, for apps that predate the proof. This is a deliberate compatibility choice in 2.0.0 (`ACCEPT_PAIRING_WITHOUT_PROOF` in the agent); a mismatching proof is never accepted.

Result: the phone pins the host's key from the QR, and the host pins the phone's key from a value the phone bound to the QR's secret. Neither pin came from the backend alone.

## 3. The host and the backend

**Tokens.** Hosts get a 15-minute access token and a 365-day refresh token. Refresh rotates: each refresh token's id is marked used atomically when redeemed, and presenting a used one is detected as reuse. The refresh token lives in the keychain; the access token in `state.json` (owner-only). Because the daemon and short-lived CLI commands share these, refresh is serialised with a file lock (`auth.rs`).

**Re-authentication.** If the refresh token is lost, the host can prove its identity with its signing key:

```
POST /api/v1/auth/host/reauth { "host_id", "issued_at", "signature" }
signature = Ed25519( "pocketshell-reauth-v1\n" + host_id + "\n" + issued_at )
```

`issued_at` is an ISO-8601 timestamp. The backend accepts it within 30 seconds of its clock and remembers each `(host_id, issued_at)` for 60 seconds, so a captured request cannot be replayed.

**Signaling socket.** The daemon connects to `wss://<backend>/ws/host` with `Authorization: Bearer <access token>` and keeps it open. Every signaling message is a JSON envelope:

```json
{ "type": "...", "session_id": "...", "payload": { ... }, "state": "...",
  "host_id": "...", "mobile_device_id": "...", "target_mobile_device_id": "..." }
```

**Presence.** A heartbeat every 20 seconds carries the active session count, the number of devices awaiting approval, the agent version and a capability list (which coding-agent CLIs are installed, whether screen capture is available, what the OS supports). Summary metrics go as separate messages on the same socket; what they contain is listed in the README.

**Trusted devices.** The host refreshes its copy of the trusted-device list from `GET /api/v1/hosts/{host_id}/trusted-devices` every 300 seconds (`THUMBDESK_TRUSTED_DEVICES_SECS`). Every authorization decision below is made against that local copy: a device must be approved and not revoked, and must hold the permission the operation needs. `permissions_json` keys are `shell` (older records say `terminal`, which is honoured as an alias), `stats`, and `sessions` (utility sessions on the host, and the backend's check for `host_control`); a record with no permissions object at all, as minted by early apps, grants everything. After a revocation the backend relay stops forwarding for that device within 30 seconds (it caches a trust decision per connection for that long), and an already-open direct channel is closed at the host's next sync.

## 4. Signed signaling messages

Any message from a phone that makes the host do something carries a `ws_auth` block the host verifies against the phone's pinned key before acting:

```json
"ws_auth": { "v": 1, "nonce": "<16 random bytes>", "ts": <unix seconds>,
             "payload_hash": "<base64 SHA-256 of canonical payload>", "signature": "..." }
signature = Ed25519( "pocketshell-ws-v1|host_id|mobile_device_id|type|session_id|state|nonce|ts|payload_hash" )
```

Canonical JSON has object keys sorted and no whitespace. The host rejects a message if the device is not trusted, `ts` is more than 60 seconds from its clock, the payload hash does not match the payload it received, `host_id` names another host, the signature fails, or the nonce was seen from that device in the last 120 seconds.

The types that require it, and the permission each needs:

| Permission | Types |
|---|---|
| `stats` | `stats_offer`, `stats_ice_candidate` |
| `shell` | `session_offer`, `ice_candidate`, `signal`, `session_join`, `session_event`, `files_offer`, `files_ice_candidate`, `screen_offer`, `screen_ice_candidate`, `agent_offer`, `agent_ice_candidate`, `agent_init`, `agent_input`, `agent_close`, `agent_alive_probe`, `x25519_public_key`, `encrypted_file_payload`, `host_transfer_request`, `host_transfer_cancel` |

Because the payload hash covers the SDP inside an offer, and an SDP contains the `a=fingerprint` of the DTLS certificate the phone will present, the phone's WebRTC identity is bound to its pinned Ed25519 key by this signature.

Messages the backend itself sends to the host are not signed by a device, so what each can do is bounded in other ways. `session_request` is gated on the device's trust and permission and, when it carries `open_auth`, on the device's signature (section 5). `host_control` (close all sessions, restart) is checked by the backend for trust and the `sessions` permission and by the host for trust; it cannot trigger a self-update, which the host accepts only over an authenticated channel from a paired phone. `daemon_kill` (sent when the owner uninstalls or stops the agent from the app) and `alert_preferences_sync` act on the account's word alone. So a compromised backend could stop the agent or change alert thresholds, which is why those are the only things it can do without a device signature.

## 5. Opening a terminal session

```
Phone                          Backend                         Host
  |  POST /api/v1/sessions         |                              |
  |  {host_id, purpose,            |                              |
  |   attach_target?, open_auth}   |                              |
  |------------------------------->|  session_request             |
  |                                |----------------------------->|  trusted? shell? open_auth ok?
  |                                |  session_ack {accepted}      |  spawn or attach PTY
  |<-------------------------------|<-----------------------------|
  |  session_offer {sdp} + ws_auth |                              |
  |------------------------------->|----------------------------->|  ws_auth ok?
  |                                |  session_answer {sdp,        |  sign answer
  |  verify sdp_sig with QR pin    |   sdp_sig, _nonce, _ts}      |
  |<-------------------------------|<-----------------------------|
  |  ice_candidate (+ ws_auth)  <----- both directions ----->     |
  |                                                               |
  |=============== DTLS handshake, direct or via TURN ============|
  |  \0PSAU auth_challenge {nonce}                                |
  |<--------------------------------------------------------------|
  |  \0PSAU auth_response {signature}                             |
  |-------------------------------------------------------------->|  verify, check permission
  |  \0PSAU auth_result {ok}                                      |
  |<--------------------------------------------------------------|
  |  terminal bytes                                               |
```

1. **Open request.** `open_auth` is `{ "v": 1, "nonce", "ts", "signature" }` where the signature covers `pocketshell-session-open-v1|host_id|mobile_device_id|purpose|<hash of attach_target>|nonce|ts`. The backend relays it inside `session_request`, so a backend that altered the purpose or the attach target after the phone signed fails verification at the host, which also applies the 60-second window and the nonce cache. The host answers `session_ack` with `accepted`, and a `reason` when refused, such as `permission_denied`, `open_auth_invalid` or `pty_failed`. Current apps always send `open_auth`. If a request arrives without it, the host treats it as the backend's word rather than the device's: it starts or attaches the terminal but releases no output until the device sends a signed message for that session, so a backend that drops the block gets a process started and nothing read or typed.
2. **Offer.** The phone sends `session_offer` with `payload.sdp`, signed as in section 4.
3. **Answer.** The host replies `session_answer` with `payload = { "sdp", "type": "answer", "sdp_sig", "sdp_sig_nonce", "sdp_sig_ts" }`, where `sdp_sig` signs `pocketshell-sdp-v1|answer|<nonce>|<ts>|<sdp>` with the host key. The phone verifies it against the key it pinned from the QR, within 60 seconds. If the host's key did not come from a QR, the phone refuses to open a terminal, stats, files or screen channel at all: keys reported by the backend are not accepted as WebRTC identity.
4. **ICE.** Candidates travel both ways through the relay; the phone's are signed.
5. **DTLS.** WebRTC's own handshake, whose certificates match the fingerprints inside the two signed SDPs. Through TURN, the relay forwards this ciphertext.
6. **Channel authentication.** Before a data channel is used, the host sends a challenge framed with the sentinel `\0PSAU`: `{ "type": "auth_challenge", "nonce": "<32 random bytes>" }`. The phone replies `{ "type": "auth_response", "signature" }`, signing the raw nonce bytes followed by a channel key and its `mobile_device_id`. The channel key depends on the kind: the terminal signs the `session_id`; stats and the control channel sign `<kind>:<mobile_device_id>`; screen, files and dev-server forwarding sign a per-instance key the challenge names in `channel_key` (`screen:<device>:<n>`, `fs2:<device>:<n>`); agent channels sign `agent:<host_id>:<device>`. The host verifies with the pinned key, checks the permission for that kind (`stats` for stats, `shell` for everything else), and answers `auth_result`. Only an authenticated channel carries bytes. Opening a new channel of the same kind supersedes the old one's authentication.

Stats, screen and files channels follow the same offer, answer, ICE and `\0PSAU` steps with their own `*_offer` types. A revoked device's channels are closed at the host's next trusted-device sync.

**Relay mode.** While WebRTC is connecting or cannot connect, keystrokes travel as `signal` messages (`payload.channel = "terminal"`), each signed per section 4, and output returns over the same socket. These frames are protected by TLS to and from the backend but are readable by it in transit; the app shows a SIGNALING badge while this is the path. From host agent 2.1.0 with a 2.1 app they are sealed end to end instead (section 11.3). Screen sharing never uses the relay.

## 6. Sealed signaling

File operations that go through the relay, and agent chat, are encrypted end to end on top of TLS, so the backend forwards ciphertext. The key comes from an exchange the host signs:

1. Phone → host: `x25519_public_key { "session_id", "public_key" }` (32-byte X25519 key, signed per section 4).
2. Host → phone:
   ```json
   { "session_id", "public_key": "<host X25519 key>", "salt": "<32 random bytes>",
     "sig", "sig_nonce", "sig_ts",
     "caps": ["..."], "caps_sig", "caps_nonce", "caps_ts" }
   ```
   `sig` covers `pocketshell-x25519-v1|host_id|mobile_device_id|session_id|<phone key>|<host key>|<salt>|<nonce>|<ts>`; `caps_sig` covers `pocketshell-host-caps-v1|host_id|mobile_device_id|session_id|<host key>|<caps joined by ","> |<nonce>|<ts>`. Both are Ed25519 by the host's long-term key; the phone verifies them against its QR pin within 60 seconds. The capability list currently advertises the agent-chat wire version, so a relay cannot downgrade the phone to an older, unsealed agent protocol by editing it.
3. Both sides derive the same 32-byte key:
   ```
   key = HKDF-SHA256( ikm = X25519(my private, their public), salt = salt,
                      info = "pocketshell-files-v1" || phone key || host key || session_id )
   ```
4. Each sealed message is `encrypted_file_payload { "session_id", "nonce", "ciphertext" }`, ChaCha20-Poly1305 under that key. The 12-byte nonce is a 4-byte direction (`0` phone to host, `1` host to phone) followed by an 8-byte counter. The receiver rejects a nonce in the wrong direction and any counter lower than the next one it expects, so a frame cannot be replayed or reordered within a session. Agent-chat frames use the same cipher with the same rule, sealed in send order at the single socket writer.

If the exchange fails, the app can fall back to TLS-only frames for small file operations, and the app labels the connection accordingly. Large transfers need a WebRTC channel regardless.

From 2.1.0 the key comes from a hybrid post-quantum exchange when both sides support it (section 11.2); the cipher, nonces and replay rule above stay the same.

## 7. Host-to-host transfers

A file can move directly between two hosts the same account has paired. Neither host has pinned the other's key, so the phone, which both trust, introduces them with an attestation:

```json
{ "v": 2, "mobile_device_id", "transfer_id", "src_host_id", "src_host_public_key",
  "dst_host_id", "dst_host_public_key", "expires_at", "nonce": "<16 bytes>", "sig",
  "src_path", "dst_path", "size" }
sig = Ed25519( "pocketshell-host-transfer-v1|v|mobile_device_id|transfer_id|src_host_id|src_host_public_key|dst_host_id|dst_host_public_key|expires_at|nonce|<json src_path>|<json dst_path>|size" )
```

Each host verifies the signature with the phone key it pinned at pairing, requires `expires_at` to be in the future and at most five minutes away, and checks that its own `host_id` and public key appear in the attested slot it is playing. The WebRTC offer and answer between the hosts are then signed with the host keys named in the attestation (`sdp_sig`, as in section 5), so the backend can relay the handshake but cannot substitute a peer. Version 1 attestations omit the paths and size. Version 3 appends `|dst_pq` (`0` or `1`), which decides whether the transfer uses the hybrid exchange (section 11.5).

## 8. Windows and replay protection, in one place

| Check | Where | Window |
|---|---|---|
| Pairing claim | backend | 5 minutes, single use |
| Host re-authentication | backend | 30 seconds, `(host_id, issued_at)` remembered for 60 |
| Signed signaling message (`ws_auth`) | host | 60 seconds, nonce remembered 120 seconds per device |
| Session open request (`open_auth`) | host | 60 seconds, nonce remembered |
| Host's signed SDP, key exchange, capabilities | phone | 60 seconds |
| Host-to-host attestation | both hosts | at most 5 minutes ahead |
| Sealed frame | receiver | strictly increasing counter per direction |
| Data-channel challenge | host | one fresh 32-byte nonce per channel |
| Sealed data-channel message | receiver | implicit counter per direction; a gap or reorder fails the tag |
| Web Desk grant | host | issued at most 60 seconds ahead, used by `expires_at` + 30 seconds, window at most 300 seconds |

## 9. What the backend can and cannot do

It can: see who is talking to whom and when; refuse to relay, or delay a revocation by up to 30 seconds; read terminal frames that pass through the relay path in section 5 when the app or the agent predates 2.1 (section 11.3); read unsealed file operations if the exchange in section 6 fails; stop the agent or change its alert thresholds (section 4); start a terminal process that nothing can read from or type into (section 5).

It cannot: pair a phone of its own choosing to a host, except by dropping the proof entirely, which 2.0.0 still accepts for older apps (section 2.4); make a phone accept a key for a host other than the one on the QR (sections 2.3 and 5); read from or type into a session, open a channel, or start a share as a trusted phone (sections 4 and 5); read sealed file operations or agent chat (section 6); read anything that crosses a direct or TURN WebRTC path; admit a browser to Web Desk (section 12); force two 2.1 peers back to the classical exchange (section 11); or trigger a self-update of the agent (section 4).

## 10. Test vectors

The pairing proof has a known-answer vector asserted by both the host (`pairing_proof.rs`, `known_answer_vector_matches_mobile`) and the app:

```
secret            = bytes 0x00 … 0x1f
ps (QR field)     = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8
claim_token       = kat-claim-token-0123456789abcdef
mobile_device_id  = 3f2b8c1e-5d4a-4f6b-9a7c-0e1d2c3b4a59
device_public_key = ZGV2aWNlLXB1YmxpYy1rZXktMzItYnl0ZXMtISEhISE=
host_public_key   = aG9zdC1wdWJsaWMta2V5LTMyLWJ5dGVzLSEhISEhISE=
proof, new_host   = MicXH0bU0ABYNPq_lHTNbyLuqgylhLF7WsiNSuu5ob8
proof, device_add = o2NFwP82sB9xfwfFrVWXntL8KA6VdeSgxprRyaRFMaI
```

The reauth payload is pinned by `build_reauth_payload_format_is_stable` in `api.rs`: `pocketshell-reauth-v1\nh-123\n2026-05-04T03:40:00+00:00`.

The post-quantum layer has its vectors in [`pq-test-vectors.json`](pq-test-vectors.json), generated from fixed seeds, scalars and salt by `writes_the_pq_test_vectors` in `pq/tests.rs`, which fails if the committed file differs. The app and Web Desk check the same file. It covers `ek`, `ct`, both shared secrets, `prk`, `th`, a relay key, a channel key, the signed strings of sections 11.2, 11.4 and 11.5, a sealed data-channel message of each kind in each direction, and a sealed relay terminal frame of each kind.

## 11. Post-quantum protection (2.1.0)

Every key the phone, Web Desk and the host agent agree on comes from a **hybrid** exchange: ML-KEM-768 (FIPS 203) together with X25519. A key falls only if both are broken, so recorded traffic stays safe against a future quantum computer, and it is never weaker than the X25519-only exchange it extends. TLS (`X25519MLKEM768`) and OpenSSH (`mlkem768x25519-sha256`) combine the two the same way. Signatures stay Ed25519: they only have to hold during the handshake, and breaking them later does not decrypt anything recorded. The code is `pq.rs` (exchange, derivations, signed strings) and `dc_seal.rs` (data channels).

**Rules that hold everywhere.**
- *Additive.* Each new field sits beside the old ones. A peer that predates 2.1 ignores it, and the exchange runs exactly as in sections 5 to 7.
- *The responder decides, and signs the decision.* The initiator always offers the hybrid; the responder answers with hybrid fields inside a signed transcript, or with the old signed answer. The offer is covered by the initiator's `ws_auth` payload hash, so a relay cannot strip it, and the answer is signed by the responder's pinned key, so a relay cannot replace a hybrid answer with a classical one. An answer with hybrid fields to an exchange that did not offer them is rejected.
- *Once sealed, never plaintext.* A side that negotiated sealing for a channel or a relay scope drops plaintext frames of a sealed kind on it.

Encodings as elsewhere in this document; `H(x)` is SHA-256 and `||` is concatenation.

### 11.1 The exchange

Initiator I (the phone, the browser, or the source host), responder R.

1. I makes an X25519 key pair `(x_i, X_i)` and an ML-KEM-768 key pair from a fresh 64-byte seed, and sends `X_i` and the encapsulation key `ek` (1184 bytes).
2. R checks `ek` (the FIPS 203 encapsulation-key check) and rejects a low-order `X_i`. It makes `(x_r, X_r)` and a fresh 32-byte `salt`, and encapsulates to `ek`, giving the ciphertext `ct` (1088 bytes) and `ss_kem`. `ss_x = X25519(x_r, X_i)`.
3. I rejects a low-order `X_r`, computes `ss_x = X25519(x_i, X_r)` and decapsulates `ct` to `ss_kem`.
4. Both: `prk = HKDF-Extract(SHA-256, salt, ss_kem || ss_x)`, ML-KEM first as in TLS.
5. `th = H(X_i || X_r || H(ek) || H(ct))` binds every derived key to every public value: each key's HKDF `info` starts with its tag and contains `th`.

The ephemeral secrets are wiped after use. ML-KEM is never used without X25519.

### 11.2 Relay scopes: sealed file operations and agent chat

The `x25519_public_key` exchange of section 6 gains the hybrid. The phone adds `"kem": "mlkem768x25519-v1"` and `"kem_public_key": b64(ek)`. A host that takes it adds `"kem": "mlkem768x25519-v1"` and `"kem_ciphertext": b64(ct)` to `x25519_key_response`, where `public_key` and `salt` keep their meaning, and `sig` then covers

```
thumbdesk-hybrid-kex-v1|host_id|mobile_device_id|session_id|b64(X_i)|b64(X_r)|b64(H(ek))|b64(H(ct))|salt_b64|sig_nonce_b64|sig_ts
```

in place of the `pocketshell-x25519-v1` string. The capability signature is unchanged; a 2.1 host lists `pq-relay-v1` in it. Here `session_id` is the relay scope (`agent:…`, `term:…`, or a files session id). The scope's key is `HKDF-Expand(prk, "thumbdesk-relay-v1" || th || session_id, 32)`, used by the same ChaCha20-Poly1305 cipher with the same direction-and-counter nonces as section 6.

### 11.3 Terminal on the relay

Before 2.1, relay terminal frames (section 5, relay mode) were readable by the backend. With a 2.1 host and app:

- **Capability.** The phone decides from the signed `pq-relay-v1` capability, never from whether frames happen to arrive sealed.
- **Scope.** The phone holds one relay scope per host for terminals, `term:<host_id>:<mobile_device_id>`, set up with the exchange in 11.2.
- **Opting in.** To such a host the phone marks every session open and join with `pq_relay: 1`, signed so a relay cannot strip it. A new session's `open_auth` is version 2, `{ "v": 2, "pq_relay": 1, "nonce", "ts", "signature" }`, over `thumbdesk-session-open-v2|host_id|mobile_device_id|purpose|<hash of attach_target>|pq_relay|nonce|ts`; a version 2 block whose marker was removed or changed fails verification and the open is refused. A `session_join` carries `pq_relay: 1` in its payload, covered by its `ws_auth`. Older hosts get version 1 as before.
- **Per viewer, never plaintext.** The host seals each frame for each opted-in viewer with that viewer's key and addresses it to that device alone. Until a viewer that sent the marker has its `term:` key, the host sends it nothing on the relay, then resumes from the viewer's offset, so nothing is lost and nothing goes out in the clear. A viewer without the marker (an older app) gets plaintext, addressed to it alone. Once a device holds a `term:` key, the host seals all of that device's relay terminal and control frames, and refuses plaintext file requests over `signal` from it.
- **Frame.** `channel`, `offset` and `session_id` stay in clear for routing and gap detection and are repeated inside the seal, so a frame cannot be moved to another session or position. The sealed plaintext is `u8 kind || u16be(len(session_id)) || session_id || u64be(offset) || body`, sent as `"sealed": { "n": nonce, "c": ciphertext }` in place of `data_b64`. Kinds: `0x01` output, `0x02` snapshot (screen size and mode stay in clear), `0x03` phone input, `0x04` phone resize or control.

### 11.4 Data channels

Every peer the phone creates (`session_offer`, `stats_offer`, `files_offer`, `screen_offer`) adds `"pq": { "v": 1, "x25519": b64(X_i), "mlkem_ek": b64(ek) }` to the offer payload, under its `ws_auth`. A 2.1 host answers with `"pq": { "v": 1, "x25519": b64(X_r), "mlkem_ct": b64(ct), "salt": b64 }` and signs the answer with

```
thumbdesk-sdp-v2|sdp_type|sig_nonce_b64|sig_ts|b64(H(X_i))|b64(H(ek))|b64(X_r)|b64(H(ct))|salt_b64|sdp
```

in place of `pocketshell-sdp-v1`. An answer without `pq` is verified the old way and its channels stay unsealed. (This string signs `H(X_i)` where 11.2 and 11.5 sign `X_i`; both bind the key, and implementations follow each string as written.) The peer's `prk` lives as long as the peer connection and is wiped when it closes; a renegotiation on a live peer keeps it.

Each channel still starts with the `\0PSAU` challenge of section 5. When the peer is hybrid, after it succeeds both sides derive

```
k_ch = HKDF-Expand(prk, "thumbdesk-dc-v1" || th || u16be(len(label)) || label || N_psau, 32)
```

where `N_psau` is the 32 raw bytes of that channel's challenge nonce, so a reopened channel with the same label never reuses a key. The PSAU messages themselves stay plaintext; the host adds `"pq": 1` to a successful `auth_result`. From the phone, every message after its `auth_response` is sealed; from the host, every message after `auth_result`. Each sealed message is one binary message, `ChaCha20-Poly1305(k_ch, nonce = u32be(direction) || u64be(counter), u8 kind || payload)` with no associated data: kind `0x00` for a binary message and `0x01` for text, direction 0 from the phone and 1 from the host, and a counter that starts at 0 and goes up by one per message. Channels are ordered and reliable, so the counter is implicit and a missing, repeated or reordered message fails the tag. The legacy `files-` and `agent-` channels, used only by older apps, are not sealed.

### 11.5 Host-to-host transfers

An older destination would reject a hybrid offer, and falling back on failure would let a relay force the classical exchange, so the phone decides inside what it already signs: the version 3 attestation of section 7 ends with `|dst_pq`, and the phone sets it to `1` only when the destination's signed capabilities, from a verified key exchange, list `pq-relay-v1`. The source offers the hybrid exactly when the attestation is version 3 with `dst_pq` 1, and signs that offer with

```
thumbdesk-sdp-offer-v2|sig_nonce_b64|sig_ts|b64(X_i)|b64(H(ek))|sdp
```

A destination that sees `pq` in an offer signed the old way rejects it. The answer is signed as in 11.4. The `host-transfer-{id}` channel is sealed as in 11.4, except that with no PSAU, `N_psau` is `H(transfer_id)` (the peer is new for every transfer) and sealing starts with the first message; direction 0 is source to destination.

### 11.6 The agent's own TLS

Every HTTPS and WSS connection the agent opens (the backend API, the signaling socket, update downloads) uses rustls on the aws-lc-rs provider with `X25519MLKEM768` offered first (`tls.rs`). A server without it picks classical X25519 from the same handshake, so nothing breaks against older servers.

### 11.7 What stays classical

- Screen video and sound travel over WebRTC's SRTP, whose keys come from the classical DTLS handshake. Screen input and file transfers run on data channels and are sealed as in 11.4.
- Pairing (section 2) and every signature are unchanged.
- Any exchange where one side predates 2.1 runs exactly as in sections 5 to 7.

## 12. Web Desk: admitting a browser

A browser at `web.thumbdesk.com` can view and control a host's screen and exchange files with it, but only after a phone already paired with that host approves it. The browser shows a QR holding a link id and a key `K` it just generated. The phone scans it with the app's own scanner from that host's screen, checks that the key the backend holds for the link is the `K` in the QR, asks the user, and on Allow signs a grant with its device key:

```
thumbdesk-desk-grant-v1|host_id|host_public_key|link_id|browser_public_key|phone_device_id|issued_at|expires_at
```

`host_public_key` is the key the phone pinned, `browser_public_key` is `K` from the QR (not from the backend), and `expires_at` is `issued_at` + 120. The JSON form, `{ "v": 1, …the fields…, "signature" }`, travels through the backend to the browser, which sends it as `desk_grant` beside its first `screen_offer`. That offer's `ws_auth` is signed with `K`.

The host checks the grant against its own records alone and never asks the backend: `v` is 1, `host_id` and `host_public_key` are its own, `phone_device_id` is a trusted phone here with a pinned key and the `shell` permission, the signature verifies with that pinned key, and the times fit the window in section 8. It then verifies the offer's `ws_auth` with `K`. The browser becomes a device held in memory, vouched for by that phone, and gets only the screen and Web Desk file paths. The session ends when the browser's screen peer is gone for 30 seconds, after 30 minutes without input, or when the vouching phone is removed or revoked or ends the session from the app. The browser verifies the host's signed answers against `grant.host_public_key`, and its peer is hybrid and sealed as in 11.4.

So the backend relays the approval but cannot create one: admitting a browser takes a signature from a phone the host pinned at pairing.

Questions and corrections: open an issue on [yashagldit/Thumbdesk](https://github.com/yashagldit/Thumbdesk/issues), or email support@thumbdesk.com for anything sensitive (see [SECURITY.md](../SECURITY.md)).
