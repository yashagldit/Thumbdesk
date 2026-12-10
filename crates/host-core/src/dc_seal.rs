//! Sealed data channels (`docs/pq-wire-contract.md` §3.2, §4).
//!
//! A peer whose creating offer carried `pq` holds `peer_prk` in a
//! [`PeerSecret`] for as long as the peer connection lives (and each channel
//! keeps the secret it was accepted with until it is dropped). Each of its
//! sealed-kind channels (`terminal-`, `stats-`, `control-`, `http-`, `fs2-`,
//! `screen-`; never the legacy `files-` and `agent-`) gets a [`ChannelSeal`],
//! which sits at the two points every message crosses:
//!
//! - inbound, in the channel's `on_message` handler, before any dispatch;
//! - outbound, beside `channel.send`, in wire order (the `Outbox` writer and
//!   `send_within` share one order lock per channel).
//!
//! PSAU itself stays plaintext. The seal watches it go by rather than every
//! channel kind wiring it in: the host's `auth_challenge` gives it `N_psau`;
//! the phone's `auth_response` switches inbound to sealed (the phone seals
//! everything after it); a successful `auth_result` gets `pq: 1` and switches
//! outbound to sealed. Until then nothing but PSAU leaves a hybrid channel.
//! `k_ch = HKDF-Expand(peer_prk, "thumbdesk-dc-v1" || th || u16be(len(label))
//! || label || N_psau, 32)`.
//!
//! A host-to-host transfer channel has no PSAU: its keys are installed
//! ([`ChannelSeal::install`]) before it opens, with `N = H(transfer_id)`, and
//! sealing starts with the first message each way.
//!
//! Any message that does not open — a bad tag, a gap, plaintext after
//! sealing started — fails the channel; the caller closes it.

use crate::daemon::auth::{build_auth_message, AUTH_SENTINEL};
use crate::pq::{ChannelMessage, ChannelOpener, ChannelSealer, HybridSecret, Side};
use bytes::Bytes;
use std::sync::{Arc, Mutex, PoisonError};
use zeroize::Zeroizing;

/// A peer's `peer_prk`. Shared by the peer task and its channels' seals;
/// [`PeerSecret::clear`] at peer close drops the peer's reference, and each
/// channel's snapshot of it goes (and the secret is zeroed) when that
/// channel's seal is dropped. No channel is keyed after the clear.
#[derive(Default)]
pub struct PeerSecret(Mutex<Option<Arc<HybridSecret>>>);

impl PeerSecret {
    fn slot(&self) -> std::sync::MutexGuard<'_, Option<Arc<HybridSecret>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn set(&self, secret: HybridSecret) {
        *self.slot() = Some(Arc::new(secret));
    }

    pub fn get(&self) -> Option<Arc<HybridSecret>> {
        self.slot().clone()
    }

    pub fn is_hybrid(&self) -> bool {
        self.slot().is_some()
    }

    pub fn clear(&self) {
        self.slot().take();
    }
}

enum Mode {
    /// A legacy peer or a legacy channel kind: nothing is sealed.
    Plain,
    /// Sealed after PSAU, keyed from the peer's secret as it was when the
    /// channel was accepted: both directions of one channel use the same
    /// `peer_prk` even if an offer re-keys the peer meanwhile. The peer is
    /// kept beside it so a channel cannot be keyed after the peer closed.
    Psau {
        peer: Arc<PeerSecret>,
        secret: Arc<HybridSecret>,
    },
    /// Keys installed from outside (host-to-host transfers).
    Fixed,
}

enum Inbound {
    Plain,
    /// [`Mode::Fixed`] before its keys are installed.
    AwaitKey,
    Open(ChannelOpener),
    Failed,
}

enum Outbound {
    Plain,
    AwaitKey,
    Sealed(ChannelSealer),
    Failed,
}

/// What to put on the wire for one outbound message.
#[derive(Debug, PartialEq, Eq)]
pub enum Prepared {
    /// A message that goes out unsealed is the caller's own buffer.
    Send(Bytes),
    /// Not sent: a non-PSAU message on a hybrid channel before PSAU finished.
    Skip,
    /// The channel cannot carry it (and never will): close it.
    Fail(String),
}

/// One channel's seal. See the module docs.
pub struct ChannelSeal {
    label: String,
    mode: Mode,
    n_psau: Mutex<Option<[u8; 32]>>,
    inbound: Mutex<Inbound>,
    outbound: Mutex<Outbound>,
    /// Held from sealing a message until `channel.send` has taken it, so
    /// counters follow wire order across every sender of the channel.
    order: tokio::sync::Mutex<()>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The PSAU message's JSON, if `data` is one.
fn psau_json(data: &[u8]) -> Option<serde_json::Value> {
    serde_json::from_slice(data.strip_prefix(AUTH_SENTINEL)?).ok()
}

fn psau_type(json: &serde_json::Value) -> Option<&str> {
    json.get("type").and_then(|v| v.as_str())
}

impl ChannelSeal {
    fn new(label: &str, mode: Mode) -> Arc<Self> {
        let (inbound, outbound) = match mode {
            Mode::Plain | Mode::Psau { .. } => (Inbound::Plain, Outbound::Plain),
            Mode::Fixed => (Inbound::AwaitKey, Outbound::AwaitKey),
        };
        Arc::new(Self {
            label: label.to_string(),
            mode,
            n_psau: Mutex::new(None),
            inbound: Mutex::new(inbound),
            outbound: Mutex::new(outbound),
            order: tokio::sync::Mutex::new(()),
        })
    }

    /// A channel nothing is sealed on.
    pub fn plain() -> Arc<Self> {
        Self::new("", Mode::Plain)
    }

    /// A channel accepted on a peer: sealed after PSAU when its kind is a
    /// sealed one and the peer is hybrid, plain otherwise. The peer's secret
    /// is taken now (see [`Mode::Psau`]).
    pub fn for_peer(label: &str, peer: &Arc<PeerSecret>, sealed_kind: bool) -> Arc<Self> {
        match peer.get() {
            Some(secret) if sealed_kind => Self::new(
                label,
                Mode::Psau {
                    peer: Arc::clone(peer),
                    secret,
                },
            ),
            _ => Self::plain(),
        }
    }

    /// A channel whose keys are installed before it opens (§4). Until
    /// [`Self::install`] or [`Self::install_plain`] nothing passes.
    pub fn fixed(label: &str) -> Arc<Self> {
        Self::new(label, Mode::Fixed)
    }

    /// Both directions of a [`Self::fixed`] channel, from the first message.
    pub fn install(&self, k_ch: &[u8; 32], side: Side) {
        let (sealer, opener) = crate::pq::channel_cipher(k_ch, side);
        *lock(&self.inbound) = Inbound::Open(opener);
        *lock(&self.outbound) = Outbound::Sealed(sealer);
    }

    /// A [`Self::fixed`] channel that turned out legacy (the answer had no
    /// `pq`): nothing is sealed.
    pub fn install_plain(&self) {
        *lock(&self.inbound) = Inbound::Plain;
        *lock(&self.outbound) = Outbound::Plain;
    }

    /// Whether this channel is (or will be) sealed.
    pub fn is_hybrid(&self) -> bool {
        !matches!(self.mode, Mode::Plain)
    }

    /// Whether outbound sealing has started.
    pub fn is_sealing(&self) -> bool {
        matches!(*lock(&self.outbound), Outbound::Sealed(_))
    }

    fn channel_key(&self) -> Option<Zeroizing<[u8; 32]>> {
        let Mode::Psau { peer, secret } = &self.mode else {
            return None;
        };
        if !peer.is_hybrid() {
            // The peer closed.
            return None;
        }
        let n_psau = (*lock(&self.n_psau))?;
        secret.channel_key(&self.label, &n_psau).ok()
    }

    /// One inbound message: `Ok(bytes)` to hand to the existing handler (as
    /// the type it was sent as: the handlers take the bytes), `Err` when the
    /// channel must close.
    pub fn open(&self, data: &[u8], is_string: bool) -> Result<Vec<u8>, String> {
        let mut inbound = lock(&self.inbound);
        match &mut *inbound {
            Inbound::Plain => {
                let Mode::Psau { .. } = self.mode else {
                    return Ok(data.to_vec());
                };
                // The phone seals everything after its `auth_response`.
                let is_response = !is_string
                    && psau_json(data)
                        .as_ref()
                        .and_then(psau_type)
                        .is_some_and(|t| t == "auth_response");
                if is_response {
                    match self.channel_key() {
                        Some(k_ch) => {
                            *inbound = Inbound::Open(ChannelOpener::new(&k_ch, Side::Responder));
                        }
                        None => {
                            *inbound = Inbound::Failed;
                            return Err(format!(
                                "{}: auth_response before a challenge or after the peer closed",
                                self.label
                            ));
                        }
                    }
                }
                Ok(data.to_vec())
            }
            Inbound::Open(opener) => {
                if is_string {
                    *inbound = Inbound::Failed;
                    return Err(format!(
                        "{}: plaintext message on a sealed channel",
                        self.label
                    ));
                }
                match opener.open(data) {
                    Ok(ChannelMessage::Binary(bytes)) => Ok(bytes),
                    Ok(ChannelMessage::Text(text)) => Ok(text.into_bytes()),
                    Err(err) => {
                        *inbound = Inbound::Failed;
                        Err(format!("{}: {err}", self.label))
                    }
                }
            }
            Inbound::AwaitKey => {
                *inbound = Inbound::Failed;
                Err(format!(
                    "{}: message before the channel was keyed",
                    self.label
                ))
            }
            Inbound::Failed => Err(format!("{}: channel already failed", self.label)),
        }
    }

    /// A prepared message was not sent: nothing more goes out on this
    /// channel (the receiver's counter would never line up again).
    pub fn fail_outbound(&self) {
        *lock(&self.outbound) = Outbound::Failed;
    }

    /// Hold this across [`Self::prepare`] and the send of what it returns.
    pub async fn order(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.order.lock().await
    }

    /// One outbound message, in wire order (under [`Self::order`]). What
    /// goes out unsealed is `data` itself, not a copy.
    pub fn prepare(&self, data: Bytes) -> Prepared {
        let mut outbound = lock(&self.outbound);
        match &mut *outbound {
            Outbound::Sealed(sealer) => match sealer.seal_binary(&data) {
                Ok(sealed) => Prepared::Send(Bytes::from(sealed)),
                Err(err) => {
                    *outbound = Outbound::Failed;
                    Prepared::Fail(err.to_string())
                }
            },
            Outbound::Plain => {
                let Mode::Psau { .. } = self.mode else {
                    return Prepared::Send(data);
                };
                let Some(mut json) = psau_json(&data) else {
                    return Prepared::Skip;
                };
                match psau_type(&json) {
                    Some("auth_challenge") => {
                        let nonce = json
                            .get("nonce")
                            .and_then(|v| v.as_str())
                            .and_then(|n| {
                                use base64::Engine;
                                base64::engine::general_purpose::STANDARD.decode(n).ok()
                            })
                            .and_then(|n| <[u8; 32]>::try_from(n.as_slice()).ok());
                        match nonce {
                            Some(nonce) => {
                                *lock(&self.n_psau) = Some(nonce);
                                Prepared::Send(data)
                            }
                            None => {
                                *outbound = Outbound::Failed;
                                Prepared::Fail("auth_challenge nonce is not 32 bytes".into())
                            }
                        }
                    }
                    Some("auth_result")
                        if json.get("ok").and_then(|v| v.as_bool()) == Some(true) =>
                    {
                        let Some(k_ch) = self.channel_key() else {
                            *outbound = Outbound::Failed;
                            return Prepared::Fail(
                                "no channel key: no challenge, or the peer closed".into(),
                            );
                        };
                        json["pq"] = serde_json::json!(1);
                        *outbound = Outbound::Sealed(ChannelSealer::new(&k_ch, Side::Responder));
                        Prepared::Send(Bytes::from(build_auth_message(&json)))
                    }
                    _ => Prepared::Send(data),
                }
            }
            Outbound::AwaitKey => {
                *outbound = Outbound::Failed;
                Prepared::Fail("message before the channel was keyed".into())
            }
            Outbound::Failed => Prepared::Fail("channel already failed".into()),
        }
    }
}

#[cfg(test)]
impl ChannelSeal {
    /// [`Self::prepare`] on a copy of `data`.
    pub(crate) fn prepare_slice(&self, data: &[u8]) -> Prepared {
        self.prepare(Bytes::copy_from_slice(data))
    }
}

impl std::fmt::Debug for ChannelSeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelSeal")
            .field("label", &self.label)
            .field("hybrid", &self.is_hybrid())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::{self, HybridInitiator, MessageKind};
    use base64::Engine;

    fn psau(json: serde_json::Value) -> Vec<u8> {
        build_auth_message(&json)
    }

    /// A hybrid peer as both ends see it: the host's secret in a
    /// [`PeerSecret`], the phone's from finishing the same exchange.
    fn hybrid_peer() -> (Arc<PeerSecret>, HybridSecret) {
        let initiator = HybridInitiator::generate();
        let response =
            pq::respond(&initiator.x25519_public(), initiator.encapsulation_key()).unwrap();
        let phone = initiator
            .finish(
                &response.x25519_public,
                &response.ciphertext,
                &response.salt,
            )
            .unwrap();
        let peer = Arc::new(PeerSecret::default());
        peer.set(response.secret);
        (peer, phone)
    }

    fn sent(p: Prepared) -> Vec<u8> {
        match p {
            Prepared::Send(bytes) => bytes.to_vec(),
            other => panic!("expected a send, got {other:?}"),
        }
    }

    #[test]
    fn a_legacy_peer_or_kind_passes_everything_through() {
        let peer = Arc::new(PeerSecret::default());
        let seal = ChannelSeal::for_peer("terminal-s", &peer, true);
        assert!(!seal.is_hybrid());
        assert_eq!(sent(seal.prepare_slice(b"hello")), b"hello");
        assert_eq!(seal.open(b"typed", false).unwrap(), b"typed");

        let (peer, _) = hybrid_peer();
        let legacy = ChannelSeal::for_peer("files-x", &peer, false);
        assert!(!legacy.is_hybrid(), "files- and agent- stay unsealed");
        assert_eq!(sent(legacy.prepare_slice(b"x")), b"x");
    }

    #[test]
    fn psau_stays_plain_then_both_directions_are_sealed() {
        let (peer, phone) = hybrid_peer();
        let label = "terminal-sess-1";
        let seal = ChannelSeal::for_peer(label, &peer, true);
        let nonce = [9u8; 32];
        let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(nonce);

        // Nothing but PSAU leaves before auth_result.
        assert_eq!(seal.prepare_slice(b"early stats"), Prepared::Skip);
        let challenge = psau(serde_json::json!({"type": "auth_challenge", "nonce": nonce_b64}));
        assert_eq!(sent(seal.prepare_slice(&challenge)), challenge);

        // The phone's response, then a sealed message it sent before the
        // host's auth_result arrived.
        let k_ch = phone.channel_key(label, &nonce).unwrap();
        let (mut phone_tx, mut phone_rx) = pq::channel_cipher(&k_ch, Side::Initiator);
        let response = psau(serde_json::json!({"type": "auth_response", "signature": "s"}));
        assert_eq!(seal.open(&response, false).unwrap(), response);
        let early = phone_tx.seal(MessageKind::Binary, b"ls\r").unwrap();
        assert_eq!(seal.open(&early, false).unwrap(), b"ls\r");
        let text = phone_tx.seal_text("{\"resize\":1}").unwrap();
        assert_eq!(seal.open(&text, false).unwrap(), b"{\"resize\":1}");

        // A successful auth_result goes plaintext with pq: 1 ...
        let result = psau(serde_json::json!({"type": "auth_result", "ok": true, "reason": null}));
        let wire = sent(seal.prepare_slice(&result));
        let json = psau_json(&wire).unwrap();
        assert_eq!(json["pq"], 1);
        assert_eq!(json["ok"], true);
        assert!(seal.is_sealing());
        // ... and everything after it is sealed.
        let out = sent(seal.prepare_slice(b"\x00PSOBoutput"));
        assert_eq!(
            out.len(),
            b"\x00PSOBoutput".len() + pq::CHANNEL_SEAL_OVERHEAD
        );
        assert_eq!(
            phone_rx.open(&out).unwrap(),
            ChannelMessage::Binary(b"\x00PSOBoutput".to_vec())
        );
    }

    #[test]
    fn a_failed_auth_result_carries_no_pq_and_seals_nothing() {
        let (peer, _) = hybrid_peer();
        let seal = ChannelSeal::for_peer("stats-h", &peer, true);
        let nonce_b64 = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        sent(seal.prepare_slice(&psau(
            serde_json::json!({"type": "auth_challenge", "nonce": nonce_b64}),
        )));
        let refused = psau(serde_json::json!({"type": "auth_result", "ok": false, "reason": "no"}));
        assert_eq!(sent(seal.prepare_slice(&refused)), refused);
        assert!(!seal.is_sealing());
        assert_eq!(seal.prepare_slice(b"{\"cpu\":1}"), Prepared::Skip);
    }

    #[test]
    fn plaintext_or_a_forged_message_after_sealing_fails_the_channel() {
        let (peer, phone) = hybrid_peer();
        let label = "control-x";
        let nonce = [3u8; 32];
        let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(nonce);
        let k_ch = phone.channel_key(label, &nonce).unwrap();
        let response = psau(serde_json::json!({"type": "auth_response"}));

        let seal = ChannelSeal::for_peer(label, &peer, true);
        sent(seal.prepare_slice(&psau(
            serde_json::json!({"type": "auth_challenge", "nonce": nonce_b64}),
        )));
        seal.open(&response, false).unwrap();
        assert!(
            seal.open(b"{\"method\":\"kill\"}", false).is_err(),
            "plaintext after auth_response"
        );
        let (mut tx, _) = pq::channel_cipher(&k_ch, Side::Initiator);
        let ok = tx.seal_binary(b"x").unwrap();
        assert!(
            seal.open(&ok, false).is_err(),
            "a failed channel stays failed"
        );

        // A gap (a dropped message) fails the tag.
        let seal = ChannelSeal::for_peer(label, &peer, true);
        sent(seal.prepare_slice(&psau(
            serde_json::json!({"type": "auth_challenge", "nonce": nonce_b64}),
        )));
        seal.open(&response, false).unwrap();
        let (mut tx, _) = pq::channel_cipher(&k_ch, Side::Initiator);
        let _skipped = tx.seal_binary(b"one").unwrap();
        let two = tx.seal_binary(b"two").unwrap();
        assert!(seal.open(&two, false).is_err());

        // A text frame where a sealed one belongs.
        let seal = ChannelSeal::for_peer(label, &peer, true);
        sent(seal.prepare_slice(&psau(
            serde_json::json!({"type": "auth_challenge", "nonce": nonce_b64}),
        )));
        seal.open(&response, false).unwrap();
        assert!(seal.open(b"hi", true).is_err());
    }

    #[test]
    fn the_channel_key_is_bound_to_label_and_nonce() {
        let (peer, phone) = hybrid_peer();
        let nonce = [5u8; 32];
        let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(nonce);
        let seal = ChannelSeal::for_peer("terminal-a", &peer, true);
        sent(seal.prepare_slice(&psau(
            serde_json::json!({"type": "auth_challenge", "nonce": nonce_b64}),
        )));
        seal.open(&psau(serde_json::json!({"type": "auth_response"})), false)
            .unwrap();
        // Keyed for another channel's label: does not open here.
        let other = phone.channel_key("terminal-b", &nonce).unwrap();
        let (mut tx, _) = pq::channel_cipher(&other, Side::Initiator);
        assert!(seal.open(&tx.seal_binary(b"x").unwrap(), false).is_err());
    }

    #[test]
    fn a_closed_peer_cannot_key_a_channel() {
        let (peer, _) = hybrid_peer();
        let seal = ChannelSeal::for_peer("terminal-a", &peer, true);
        let nonce_b64 = base64::engine::general_purpose::STANDARD.encode([5u8; 32]);
        sent(seal.prepare_slice(&psau(
            serde_json::json!({"type": "auth_challenge", "nonce": nonce_b64}),
        )));
        peer.clear();
        assert!(!peer.is_hybrid());
        let result = psau(serde_json::json!({"type": "auth_result", "ok": true}));
        assert!(matches!(seal.prepare_slice(&result), Prepared::Fail(_)));
    }

    /// An offer that re-keys a live peer between a channel's `auth_response`
    /// and its `auth_result` used to key the channel's two directions from
    /// two different secrets. The channel keeps the secret it was accepted
    /// with, both ways.
    #[test]
    fn a_rekeyed_peer_leaves_a_channel_on_the_secret_it_was_accepted_with() {
        let (peer, phone) = hybrid_peer();
        let label = "terminal-r";
        let nonce = [6u8; 32];
        let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(nonce);
        let seal = ChannelSeal::for_peer(label, &peer, true);
        sent(seal.prepare_slice(&psau(
            serde_json::json!({"type": "auth_challenge", "nonce": nonce_b64}),
        )));
        seal.open(&psau(serde_json::json!({"type": "auth_response"})), false)
            .unwrap();
        // An offer with `pq` re-keys the peer for channels opened from now.
        let other = HybridInitiator::generate();
        peer.set(pq::respond(&other.x25519_public(), other.encapsulation_key()).unwrap().secret);

        let k_ch = phone.channel_key(label, &nonce).unwrap();
        let (mut phone_tx, mut phone_rx) = pq::channel_cipher(&k_ch, Side::Initiator);
        assert_eq!(
            seal.open(&phone_tx.seal_binary(b"in").unwrap(), false).unwrap(),
            b"in"
        );
        let result = psau(serde_json::json!({"type": "auth_result", "ok": true}));
        sent(seal.prepare_slice(&result));
        let out = sent(seal.prepare_slice(b"out"));
        assert_eq!(
            phone_rx.open(&out).unwrap(),
            ChannelMessage::Binary(b"out".to_vec())
        );
    }

    #[test]
    fn a_fixed_channel_seals_from_the_first_message_once_keyed() {
        let key = [4u8; 32];
        let source = ChannelSeal::fixed("host-transfer-t");
        assert!(matches!(
            ChannelSeal::fixed("x").prepare_slice(b"early"),
            Prepared::Fail(_)
        ));
        let destination = ChannelSeal::fixed("host-transfer-t");
        source.install(&key, Side::Initiator);
        destination.install(&key, Side::Responder);
        let frame = sent(source.prepare_slice(b"upload_start"));
        assert_eq!(destination.open(&frame, false).unwrap(), b"upload_start");
        let reply = sent(destination.prepare_slice(b"{\"status\":\"ok\"}"));
        assert_eq!(source.open(&reply, false).unwrap(), b"{\"status\":\"ok\"}");
        assert!(destination.open(b"plain", false).is_err());

        let legacy = ChannelSeal::fixed("host-transfer-u");
        legacy.install_plain();
        assert_eq!(sent(legacy.prepare_slice(b"x")), b"x");
        assert_eq!(legacy.open(b"y", false).unwrap(), b"y");
    }
}
