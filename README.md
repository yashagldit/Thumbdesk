# Thumbdesk
> Your whole desk, on your phone.

Thumbdesk gives you the terminal, screen, files and live stats of your Mac, PC, Linux boxes and servers, on your phone. Pair with a QR code: no port forwarding, no SSH keys, no VPN. The phone and the host agent talk over WebRTC, directly or through TURN, and the backend only introduces them and relays their handshake.

**Get Thumbdesk:** [App Store](https://apps.apple.com/us/app/pocketshell/id6764135099) · [Google Play](https://play.google.com/store/apps/details?id=app.pocketshell.mobile) · [Website](https://thumbdesk.com/)

This repository is the **public releases channel** for the Thumbdesk host agent, the program that runs on the machine you want to reach: signed release binaries, install packaging, and the npm wrapper. Most of the host agent's source is closed, but the parts you would read to decide whether to trust it are published under Apache-2.0 in [`crates/host-core/`](crates/host-core/): pairing, signaling crypto and the post-quantum layer, the backend client and wire models, token and secret storage, the local audit log, and update verification. The protocol is written up field by field in [`docs/protocol.md`](docs/protocol.md). The mobile apps (iOS / Android) and the backend control plane that brokers pairing and signaling are closed-source.

### What you get

- **Terminal.** A real PTY that lives on the machine: close the app, lose signal, switch networks, and you come back to the same shell with everything it printed meanwhile. tmux and screen sessions show up to attach to.
- **Screen.** See and control the screen of a Mac, a Windows PC or a Linux desktop, with the phone as a trackpad or tap-to-click, pinch to zoom, and the machine's sound.
- **Web Desk.** Open [web.thumbdesk.com](https://web.thumbdesk.com) on any computer, scan its QR from the app, and that browser can view and control the machine's screen and move files both ways, until you end it from the phone.
- **Files.** Browse, edit, preview, and move files between the phone and your machines, or from one machine straight to another.
- **Stats and alerts.** CPU, memory, disk, network and temperatures live, with history, the busiest processes, and a push when a threshold is crossed or a machine goes offline.
- **Projects.** A repository as a workspace: the code, a terminal in that folder, git, and your dev server rendered live on the phone.
- **Coding agents.** Claude Code, Codex and Grok sessions on your machines, on the Lock Screen and in the Dynamic Island: chat with an agent in the app, answer its permission requests, or resume a session in a real terminal.
- **SSH hosts too.** Any server you can already SSH into works without the agent, and the app can install and pair the agent there for you.

```
┌──────────┐                         ┌──────────────┐                          ┌──────────┐
│  mobile  │ ──── auth · signal ──── │   backend    │ ──── auth · signal ──── │   host   │
│ (closed) │                         │   (closed)   │                          │  (agent) │
└────┬─────┘                         └──────────────┘                          └────┬─────┘
     │                                                                              │
     └──── WebRTC (DTLS + post-quantum sealing) · ED25519-pinned SDP transcript ────┘
                 terminal · screen · files · stats (relay fallback documented below)
```

On authenticated WebRTC sessions, the backend cannot substitute a peer: the DTLS certificate fingerprint is bound into a signed SDP transcript verified against the device's long-term ED25519 pairing key. Direct and TURN-relayed WebRTC payloads are end-to-end encrypted, and from host agent 2.1 terminal, file and control data is sealed again inside them with keys from a hybrid post-quantum exchange (ML-KEM-768 + X25519). The backend also handles presence, alerts, lightweight metric history, and the signaling relay. Terminal frames, agent chat and file operations on that relay are sealed with ChaCha20-Poly1305 under keys from a host-signed hybrid exchange, so the backend forwards ciphertext. With an app or agent older than 2.1, relayed terminal frames are readable by the backend in transit, and if the file key exchange fails, small file operations can fall back to TLS only. See the [security architecture](https://thumbdesk.com/security/) for exact data paths and limitations.

> Host↔host direct file transfer (a Pro feature) is anchored to the mobile device as introducer: the phone signs an attestation binding both hosts' long-term public keys to the transfer, and each host verifies it against the mobile pubkey pinned at pairing — so the backend can relay SDP but cannot substitute a peer's identity. See [Security model](#security-model).

---

## What's in this repo

```
.github/workflows/  # the release workflows that sign and publish
homebrew/           # the Homebrew cask, published to yashagldit/homebrew-thumbdesk
npm/thumbdesk/      # the `thumbdesk` npm wrapper package
crates/host-core/   # the published host agent source (Apache-2.0), mirrored with its history
docs/protocol.md    # pairing, sessions, sealed signaling and post-quantum protection, field by field
docs/pq-test-vectors.json  # the post-quantum test vectors the agent, the app and Web Desk all check
SECURITY.md         # how to report a vulnerability
LICENSE.md          # the host agent's license agreement
```

Releases, with their SHA-256 checksums and Sigstore signatures, are on the [Releases page](https://github.com/yashagldit/Thumbdesk/releases). Agents older than 2.0.0 update from [yashagldit/PocketShell](https://github.com/yashagldit/PocketShell), which publishes the same builds.

---

## Install

### Pre-built binaries

Pick one (the older `pocketshell` command keeps working as an alias):

```bash
# Homebrew — macOS (Apple Silicon, macOS 13+): the Thumbdesk app + the command
brew install --cask yashagldit/thumbdesk/thumbdesk

# install script — macOS & Linux
brew install cosign  # one-time, for Sigstore signature verification
curl -fsSL https://thumbdesk.com/install.sh | bash

# npm — macOS, Linux & Windows
npm i -g thumbdesk
```

**Install script** (macOS / Linux) detects your OS and arch, fetches the
matching tarball from the latest [GitHub
Release](https://github.com/yashagldit/Thumbdesk/releases), verifies
its SHA-256 checksum and, **if cosign is installed, the Sigstore cosign
keyless signature** (pinned to this repo's release workflow identity),
then installs to `~/.local/bin/thumbdesk` (or
`/usr/local/bin/thumbdesk` if run as root). Without cosign the script
warns and continues, and `thumbdesk update` does the same. The SHA-256
alone is same-origin integrity, not authenticity, so a compromised
release publisher could serve a matching checksum for a malicious
binary: install cosign if you want that covered. When cosign is
present, a failed verification stops the install. Set
`THUMBDESK_SKIP_COSIGN=1` only if you've verified the artifact out of
band. It's a POSIX shell script — on **Windows** use npm (below).

Read the script first if you'd rather not pipe to bash blindly — it's
served from the static site and intentionally short.

**npm** ships the binary inside platform-specific packages
(`@thumbdesk/darwin-arm64`, `@thumbdesk/linux-x64-gnu`,
`@thumbdesk/win32-x64-msvc`, etc.) selected by npm's `os` / `cpu` /
`libc` filters — this is the **recommended path on Windows**. The
packages are published from this repo's release workflow via [npm Trusted
Publishing](https://docs.npmjs.com/trusted-publishers/) (OIDC, no
long-lived tokens), with build provenance attached automatically.

Verify either install:

```bash
thumbdesk --version
```

### Building from source

Not supported. The files in [`crates/host-core/`](crates/host-core/) are a source mirror for review, not a crate that builds on its own: they import private modules. Thumbdesk's backend is not self-hostable either. Use the signed pre-built binaries above.

## Pair and run

Pairing is QR-based — run `thumbdesk pair` on the host, scan the QR from the mobile app.

```bash
# 1. on the host, generate a pairing QR (prints to the terminal)
thumbdesk pair

# 2. in the Thumbdesk app: Hosts → Add host → "Scan Host QR"
#    point the camera at the QR shown in step 1

# 3. start the daemon (runs as your user, not root) as a background service
#    that starts again at login: a systemd user unit on Linux, a LaunchAgent
#    on macOS, a Task Scheduler logon task on Windows
thumbdesk daemon start
#    or keep it in the foreground of a terminal instead:
thumbdesk daemon run

# 4. status & logs
thumbdesk status
journalctl --user -fu thumbdesk-host-agent      # linux
log stream --predicate 'process == "thumbdesk"' # macOS
Get-Content -Wait "$HOME\.thumbdesk\daemon.log" # windows (PowerShell)
```

`thumbdesk daemon stop` and `thumbdesk daemon restart` stop and restart the
service.

Already reach the machine over SSH? Add it in the app as an SSH host, and the app can install the agent there and pair it for you, after you confirm.

The QR carries a short-lived claim plus the host's public key, so the mobile app pins the host identity at pair time rather than trusting a backend-relayed field. To re-pair an existing host onto a different account, run `thumbdesk pair --reset` — this wipes the local identity before generating a fresh QR.

The daemon connects out to the signaling backend over WSS and waits for a peer offer. When your phone wants a session, the backend signals; the data channel is end-to-end encrypted between phone and host.

---

## Project workspace, Git, and dev servers

Besides the terminal, the host agent serves the app's project workspace:

- **Projects.** The agent lists the project folders of your Claude Code, Codex, Grok and Antigravity sessions and the git repositories you worked in recently (read from `.git` files, without running `git`), returns a capped project tree, and supports filename and content search while skipping heavy directories such as `.git` and `node_modules`.
- **Git.** The mobile app can inspect repository status, view diffs and commit history, stage/unstage/discard files, commit, pull, push, list branches, and switch or create branches. Mutating actions are audited locally on the host.
- **Local dev-server preview.** The mobile app can render a local web app running on the host, such as Vite, Next.js, webpack-dev-server, Rails, Django, or Flask. HTTP, Server-Sent Events, and WebSocket traffic tunnel over the encrypted WebRTC data channel, so HMR and framework error overlays work in the in-app preview.

Dev-server access is deny-by-default. A port must be exposed before the mobile app can forward requests to `localhost:<port>`:

```bash
# persistent until removed
thumbdesk expose 5173

# temporary; automatically purged on daemon restart
thumbdesk expose 5173 --ephemeral

thumbdesk exposed
thumbdesk unexpose 5173
```

The app can also discover locally listening HTTP servers and request an ephemeral expose in-app. The daemon re-checks permissions for each expose/unexpose request and records audit events for expose, unexpose, and forwarded HTTP/WebSocket attempts.

---

## How it works

Two planes, deliberately separated. The **control plane** (HTTPS + WebSocket to the backend) carries auth, pairing, presence, SDP offers / answers, and ICE candidates; anything sensitive that passes through it (file operations, agent chat, relayed terminal frames) is sealed with ChaCha20-Poly1305 under hybrid post-quantum keys, so the backend WS sees only ciphertext. The **data plane** (WebRTC peer connection) carries PTY I/O, file chunks, stats samples and the screen directly between phone and host, encrypted by DTLS at the WebRTC layer with the peer cert fingerprint bound into the ED25519-signed SDP, and with each data channel sealed again under its own post-quantum key.

```mermaid
flowchart TB
    subgraph Mobile["📱  Mobile app  (closed source)"]
        direction TB
        M_auth["Email OTP · Apple · Google → JWT<br/>(15 min access · 30 day refresh)"]
        M_key["ED25519 device key<br/>Expo SecureStore"]
        M_ui["Terminal · Screen · Files · Stats<br/>Projects · Git · Dev server preview<br/>Agent chat · Alerts · Web Desk approval"]
        M_ws["Signaling WS client<br/>/ws/mobile"]
        M_rtc["WebRTC peer<br/>(react-native-webrtc)"]
    end

    subgraph Backend["☁️  Backend control plane  (closed source)"]
        direction TB
        B_api["FastAPI · /api/v1/*<br/>auth · devices · pairing · sessions<br/>presence · turn · alerts · desk links"]
        B_ws["ConnectionManager<br/>/ws/mobile  ·  /ws/host<br/>signaling relay only"]
        B_pg[("PostgreSQL<br/>users · hosts · sessions<br/>trusted_devices · audit_log")]
        B_redis[("Redis<br/>presence · live stats<br/>rate-limit · pub/sub relay")]
        B_turn["TURN server<br/>(rotating HMAC creds)"]
    end

    subgraph Host["🖥️  Host agent  (closed; trust layer published in crates/host-core)"]
        direction TB
        H_cli["thumbdesk CLI<br/>pair · daemon · devices · expose · update"]
        H_key["ED25519 host key<br/>OS keychain"]
        H_ws["transport.rs · tls.rs<br/>WS client → /ws/host"]
        H_crypto["signaling_crypto.rs · pq.rs · dc_seal.rs<br/>signed transcripts · hybrid keys · sealing"]
        H_rtc["webrtc_manager.rs<br/>peer-per-mobile-device"]
        H_work["pty.rs · screen · files · stats.rs<br/>git.rs · http_forward.rs · agent_session.rs"]
    end

    M_auth -. "HTTPS · JWT" .-> B_api
    M_ws  -. "WSS · signed signaling<br/>offers / answers · ICE<br/>sealed agent chat · sealed relay terminal" .-> B_ws
    H_cli -. "HTTPS · pair / refresh" .-> B_api
    H_ws  -. "WSS · signaling<br/>session_ack · alerts<br/>host_summary · stats_snapshot" .-> B_ws

    B_api --- B_pg
    B_ws  --- B_redis
    B_api --- B_turn

    M_rtc <==>|"WebRTC — DTLS, each data channel sealed again; never touches the backend<br/><br/><b>terminal</b> (PTY bytes) · <b>stats</b> (JSON ~1 Hz) · <b>fs2</b> (files)<br/><b>screen</b> (video, sound, input) · <b>http-{hostId}</b> (dev-server preview)<br/><br/>P2P direct  ·  TURN relay only when NAT blocks P2P"| H_rtc

    B_turn -. "TURN relay path<br/>(ciphertext only)" .-> M_rtc
    B_turn -. "TURN relay path" .-> H_rtc

    classDef mobile  fill:#1e3a5f,stroke:#4a90e2,color:#fff
    classDef backend fill:#3a2f5c,stroke:#9b6dd1,color:#fff
    classDef host    fill:#2d4a3e,stroke:#5cb88c,color:#fff
    class M_auth,M_key,M_ui,M_ws,M_rtc mobile
    class B_api,B_ws,B_pg,B_redis,B_turn backend
    class H_cli,H_key,H_ws,H_crypto,H_rtc,H_work host
```

### Session establishment (the happy path)

```mermaid
sequenceDiagram
    autonumber
    participant M as 📱 Mobile
    participant B as ☁️ Backend
    participant H as 🖥️ Host daemon

    Note over M,H: Both sides are already authed and connected to /ws/mobile and /ws/host.

    M->>B: POST /api/v1/sessions  (host_id, purpose, open_auth signed by the device key)
    B->>H: session_request  (open_auth relayed as is)
    H->>H: verify open_auth against the pinned device key · check trust and permission · spawn or attach PTY
    H-->>B: session_ack { accepted: true }
    B-->>M: session_ack
    M->>B: session_offer  (SDP + post-quantum offer, ws_auth signed)
    B->>H: relay  session_offer
    H->>H: verify ws_auth
    H->>B: session_answer  (SDP + post-quantum answer, signed with the host key)
    B->>M: relay  session_answer
    M->>M: verify the answer against the host key pinned from the QR
    M-->>H: ice_candidate (× N, both directions, via backend)

    rect rgba(92, 184, 140, 0.15)
      Note over M,H: ── DTLS handshake, then a signed challenge on each data channel ──
      M-->>H: terminal · keystrokes (sealed, inside DTLS)
      H-->>M: terminal · PTY output
      H-->>M: stats · JSON snapshots ~1 Hz
      M-->>H: files · list / read / write
      Note right of B: Direct: the backend sees none of it. TURN: ciphertext only.
    end

    Note over M,H: On host disconnect, state becomes DETACHED. PTY survives — mobile can rejoin.
```

### What flows where

| Plane | Carrier | Payload |
|---|---|---|
| Auth | HTTPS `/api/v1/auth/*` | Email OTP, Apple and Google sign-in, JWT issue / refresh, host pair / re-auth |
| Signaling | WSS `/ws/mobile`, `/ws/host` | `session_request` · `session_offer` · `session_answer` · `ice_candidate` · `session_event` · `stats_offer` · `files_offer` · `screen_offer` · `x25519_public_key` (hybrid key exchange) · `alert` · `host_summary` · `available_sessions` |
| Presence + lightweight metrics | WSS `/ws/host` | `heartbeat` (host_id, active_sessions, app_version) · `host_summary` (cpu%, ram%) · `stats_snapshot` and `stats_minute_batch` (cpu/mem/disk/load/battery/net IO/temps — **no processes, no command lines, no logged-in users**) |
| Metrics history (Pro) | HTTPS `/api/v1/presence/hosts/{id}/stats/history*` | minute / 30-min / hourly / daily aggregates served from PostgreSQL — used by the history charts even when no live session is active |
| **Terminal I/O (preferred)** | **WebRTC `terminal` channel** | **PTY bytes protected by DTLS and sealed again per channel; the backend is not in this channel** |
| **Live stats (rich)** | **WebRTC `stats` channel** | **Top-50 processes · per-core CPU · logged-in users · network connections · OS info · hostname — never touches backend** |
| **File, project, and Git ops** | **WebRTC `fs2-` channel** | **Binary frames (sentinel `\x00PSF2`): listings, reads, writes, streamed uploads and downloads, folder watches · project discovery/tree/search · git status/diff/log/stage/commit/pull/push/branch** |
| **Screen** | **WebRTC screen peer** | **Video and sound over DTLS-SRTP; input, clipboard and Web Desk files on sealed data channels. Never relayed through the backend** |
| **Dev-server preview** | **WebRTC `http-{hostId}` channel** | **HTTP requests, response streams, SSE, and WebSocket/HMR frames forwarded to exposed `localhost:<port>` only** |
| **Agent chat** | **WSS signaling relay, sealed** | **The coding agent's JSON lines, ChaCha20-Poly1305 per device under a host-signed hybrid post-quantum key; the backend forwards ciphertext. Older host agents may send it over TLS only, which the app labels** |
| Terminal relay | WSS signaling | While WebRTC is starting or unavailable. Sealed per viewer under a hybrid post-quantum key with agent 2.1 and the 2.1 apps; with older ones, TLS only and readable by the backend in transit. Frames from the phone are signed and replay-checked |
| File operations over signaling | WSS signaling | Sealed under a hybrid post-quantum key; if the key exchange fails the app can fall back to TLS only for small operations. Large streams require WebRTC |

On the authenticated WebRTC channels, the backend sees ciphertext at most through TURN and nothing on direct P2P. On the signaling relay it forwards sealed frames, except with the older apps and agents noted above.

**What the backend persists.** To deliver the Pro history-chart feature, the backend stores minute-bucket aggregates of numerical metrics (cpu/mem/disk/uptime/load/battery/net IO/disk IO/max temp + collected-at) per host, rolled up into 30-min/hourly/daily over time. It does **not** persist processes, command lines, hostnames, logged-in users, or network connection lists — those flow only over WebRTC and are dropped from Redis after ~35 minutes. Account deletion removes all of the above; see `app/services/account_deletion_service.py`.

---

## Security model

| Layer | Primitive |
|---|---|
| Identity | ED25519 long-term host & device keys |
| Handshake | Hybrid ML-KEM-768 + X25519 ephemeral exchange (X25519 alone with peers older than 2.1) · ED25519-signed SDP transcript binds the DTLS cert fingerprint and the exchange to the device pairing key |
| Data plane | WebRTC DTLS (transport encryption — AES-GCM by default, ciphersuite negotiated) · each data channel also sealed with ChaCha20-Poly1305 under its own post-quantum key · screen video and sound over DTLS-SRTP |
| Signaling envelope | ChaCha20-Poly1305 AEAD · per-direction keys (seals file operations, agent chat and relayed terminal frames that pass through the backend WS) |
| Agent's TLS | rustls on aws-lc-rs, `X25519MLKEM768` offered first |
| KDF | HKDF-SHA256, domain-separated |
| Transport | WebRTC P2P · TURN fallback (rotating credentials) |
| Storage | OS keychain — Apple Keychain · Linux secret-service · Windows DPAPI · 0o600 file fallback for headless Linux |

Long-lived secrets (host private key, refresh token) live in the OS keychain via `crates/host-core/src/secret_store.rs`. Short-lived access tokens sit in `state.json` (mode `0o600`).

### Host↔host transfer trust model

The destination host verifies the source's SDP signature against a public key carried inside a *mobile-signed introducer attestation*, not a backend-relayed field. At transfer-initiation time the mobile app signs `(transfer_id, src_host_id, src_host_pubkey, dst_host_id, dst_host_pubkey, expires_at, nonce)` with its long-term device key; both hosts verify that signature against the mobile pubkey they pinned at pairing. The attestation is short-lived (≤ 5 min), bound to a single `transfer_id`, and both hosts additionally check that their own `host_id`+`public_key` match the attested values. Backend can relay SDP but cannot substitute a peer's identity. The attestation also binds the source and destination paths and the size, and from 2.1 whether the destination takes the post-quantum exchange, so the backend cannot downgrade the transfer either. See `verify_host_transfer_attestation` in [`crates/host-core/src/signaling_crypto.rs`](crates/host-core/src/signaling_crypto.rs) and section 7 of [`docs/protocol.md`](docs/protocol.md).

### Known gaps

- **No per-session approval prompt (by design)** — once a mobile device is trusted, every session offer is accepted immediately. The stolen-and-unlocked-phone case is handled by layered controls instead: app open is gated by device biometric, every paired device shows up in the in-app device list and can be revoked remotely from any other paired device, and sensitive ops are written to the local audit log on the host. Adding a per-session prompt would train users to tap "approve" reflexively and degrade the UX for the common case, so it isn't on the roadmap.

Found something? Email `support@thumbdesk.com`. Public issues are fine for non-sensitive bugs.

---

## Feedback

Issues for the host agent are welcome on this repository; we can't take code contributions here, since the published source is a mirror of a private repository. Issues for the mobile app or the backend are redirected to support@thumbdesk.com.

---

## License

The Thumbdesk host agent is proprietary software. See the [license agreement](./LICENSE.md) and the [Terms of Service](https://thumbdesk.com/terms/).
