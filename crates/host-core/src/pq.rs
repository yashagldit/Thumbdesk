//! Hybrid post-quantum protection: ML-KEM-768 (FIPS 203) plus X25519.
//!
//! The source of truth is `docs/pq-wire-contract.md`; section numbers below
//! refer to it. This module is the reusable crypto only: the exchange, the
//! keys derived from it, the data-channel and relay-frame seals, and the
//! signed transcripts. Nothing here changes a pre-existing tag, transcript or
//! derivation in [`crate::signaling_crypto`].
//!
//! Roles. The initiator (phone, Web Desk browser, or the source host of a
//! host-to-host transfer) offers `X_i` and `ek`; the responder (the host, or
//! the destination host) answers with `X_r`, `ct` and `salt`. On data
//! channels direction 0 is initiator -> responder and 1 is responder ->
//! initiator, which is the spec's "0 = phone -> host, 1 = host -> phone".
//!
//! `docs/pq-test-vectors.json` is written by the `writes_the_pq_test_vectors`
//! test below and checked by the phone's and Web Desk's tests.

use anyhow::{anyhow, bail, Result};
use base64::Engine;
use chacha20poly1305::{
    aead::{Aead, AeadInPlace, KeyInit},
    ChaCha20Poly1305,
};
use ed25519_dalek::{SigningKey, Verifier};
use hkdf::Hkdf;
use ml_kem::{Decapsulate, KeyExport, MlKem768};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::signaling_crypto::{
    direction_counter_nonce, fresh_nonce_and_ts, parse_device_verifying_key,
    parse_ed25519_signature, parse_ed25519_signing_key, sign_b64, SessionCipher, SignedSdp,
    SignedX25519KeyResponse,
};

/// `kem` value in `x25519_public_key` / `x25519_key_response` payloads (§2).
pub const KEM_NAME: &str = "mlkem768x25519-v1";
/// Host capability listed in the signed `caps` of every
/// `x25519_key_response` by a host that seals relay terminal frames (§2.1).
pub const HOST_CAP_PQ_RELAY_V1: &str = "pq-relay-v1";
/// `v` of the `pq` object in offers and answers (§3.1).
pub const PQ_VERSION: u8 = 1;

/// Domain tag of the host's signature over a hybrid relay exchange (§2).
pub const HYBRID_KEX_SIGNING_PREFIX: &str = "thumbdesk-hybrid-kex-v1";
/// Domain tag of a hybrid SDP answer signature (§3.1).
pub const SDP_ANSWER_V2_SIGNING_PREFIX: &str = "thumbdesk-sdp-v2";
/// Domain tag of a host-signed hybrid SDP offer (§4).
pub const SDP_OFFER_V2_SIGNING_PREFIX: &str = "thumbdesk-sdp-offer-v2";
/// HKDF-Expand info prefix of a relay scope's session key (§2).
pub const RELAY_KEY_INFO_PREFIX: &[u8] = b"thumbdesk-relay-v1";
/// HKDF-Expand info prefix of a data channel's key (§3.2).
pub const CHANNEL_KEY_INFO_PREFIX: &[u8] = b"thumbdesk-dc-v1";

const MLKEM_SEED_LEN: usize = 64;
pub const MLKEM_EK_LEN: usize = 1184;
pub const MLKEM_CT_LEN: usize = 1088;
pub const SALT_LEN: usize = 32;
/// Length of the PSAU challenge nonce a channel key is bound to.
const N_PSAU_LEN: usize = 32;
/// Bytes a sealed data-channel message adds: the kind byte and the tag.
pub const CHANNEL_SEAL_OVERHEAD: usize = 17;

/// Direction of messages the initiator (phone) sends on a sealed channel.
const DIRECTION_INITIATOR_TO_RESPONDER: u32 = 0;
/// Direction of messages the responder (host) sends on a sealed channel.
const DIRECTION_RESPONDER_TO_INITIATOR: u32 = 1;

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn array32(bytes: &[u8], what: &str) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| anyhow!("{what} must be 32 bytes, got {}", bytes.len()))
}

pub(crate) fn decode_b64(value: &str, what: &str) -> Result<Vec<u8>> {
    b64()
        .decode(value)
        .map_err(|e| anyhow!("invalid base64 for {what}: {e}"))
}

/// X25519 that refuses a low-order peer key (an all-zero shared secret).
fn x25519_agree(secret: &StaticSecret, peer: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let shared = secret.diffie_hellman(&PublicKey::from(*peer));
    if !shared.was_contributory() {
        bail!("low-order X25519 public key");
    }
    Ok(Zeroizing::new(*shared.as_bytes()))
}

fn parse_encapsulation_key(ek: &[u8]) -> Result<ml_kem::EncapsulationKey<MlKem768>> {
    let key = ml_kem::Key::<ml_kem::EncapsulationKey<MlKem768>>::try_from(ek).map_err(|_| {
        anyhow!(
            "ML-KEM-768 encapsulation key must be {MLKEM_EK_LEN} bytes, got {}",
            ek.len()
        )
    })?;
    // `new` runs the FIPS 203 §7.2 encapsulation-key check.
    ml_kem::EncapsulationKey::<MlKem768>::new(&key)
        .map_err(|_| anyhow!("invalid ML-KEM-768 encapsulation key"))
}

// ---------------------------------------------------------------------------
// §1 The hybrid exchange
// ---------------------------------------------------------------------------

/// The public values of one exchange: everything `th` and the signatures bind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridPublic {
    /// `X_i`.
    pub initiator_x25519: [u8; 32],
    /// `X_r`.
    pub responder_x25519: [u8; 32],
    /// `H(ek)`.
    pub ek_hash: [u8; 32],
    /// `H(ct)`.
    pub ct_hash: [u8; 32],
    pub salt: [u8; 32],
}

impl HybridPublic {
    pub fn new(
        initiator_x25519: [u8; 32],
        responder_x25519: [u8; 32],
        ek: &[u8],
        ct: &[u8],
        salt: [u8; 32],
    ) -> Self {
        Self {
            initiator_x25519,
            responder_x25519,
            ek_hash: sha256(ek),
            ct_hash: sha256(ct),
            salt,
        }
    }

    /// `th = H(X_i || X_r || H(ek) || H(ct))`.
    pub fn transcript_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.initiator_x25519);
        hasher.update(self.responder_x25519);
        hasher.update(self.ek_hash);
        hasher.update(self.ct_hash);
        hasher.finalize().into()
    }
}

/// The result of an exchange: `prk` and `th`. Held for as long as the scope
/// (relay) or the peer connection (data channels) lives; `prk` is wiped on
/// drop.
pub struct HybridSecret {
    prk: Zeroizing<[u8; 32]>,
    th: [u8; 32],
    public: HybridPublic,
}

impl std::fmt::Debug for HybridSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridSecret")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl HybridSecret {
    /// `prk = HKDF-Extract(SHA-256, salt, ss_kem || ss_x)`.
    fn derive(ss_kem: &[u8; 32], ss_x: &[u8; 32], public: HybridPublic) -> Self {
        let mut ikm = Zeroizing::new([0u8; 64]);
        ikm[..32].copy_from_slice(ss_kem);
        ikm[32..].copy_from_slice(ss_x);
        // HKDF-Extract is HMAC(salt, ikm); computed directly so no HMAC state
        // keyed with `prk` (what `Hkdf::extract` also returns) is left behind,
        // and the output temporary is wiped once copied.
        use hmac::Mac;
        let mut mac = <hmac::Hmac<Sha256> as Mac>::new_from_slice(&public.salt)
            .expect("HMAC takes a key of any length");
        mac.update(ikm.as_slice());
        let mut prk = mac.finalize().into_bytes();
        let mut prk_bytes = Zeroizing::new([0u8; 32]);
        prk_bytes.copy_from_slice(&prk);
        zeroize::Zeroize::zeroize(prk.as_mut_slice());
        Self {
            prk: prk_bytes,
            th: public.transcript_hash(),
            public,
        }
    }

    pub fn public(&self) -> &HybridPublic {
        &self.public
    }

    #[cfg(test)]
    pub fn transcript_hash(&self) -> [u8; 32] {
        self.th
    }

    fn expand(&self, info: &[u8]) -> Zeroizing<[u8; 32]> {
        let hkdf = Hkdf::<Sha256>::from_prk(self.prk.as_slice()).expect("prk is 32 bytes");
        let mut key = Zeroizing::new([0u8; 32]);
        hkdf.expand(info, key.as_mut_slice())
            .expect("32 bytes is a valid HKDF-SHA256 output length");
        key
    }

    /// The relay scope's session key (§2), for [`SessionCipher`]:
    /// `HKDF-Expand(prk, "thumbdesk-relay-v1" || th || session_id, 32)`, where
    /// `session_id` is the exchange's scope (`agent:…`, `term:…`).
    pub fn relay_key(&self, session_id: &str) -> Zeroizing<[u8; 32]> {
        self.expand(&relay_key_info(&self.th, session_id))
    }

    /// A data channel's key (§3.2), derived after PSAU succeeds:
    /// `HKDF-Expand(peer_prk, "thumbdesk-dc-v1" || th || u16be(len(label)) ||
    /// label || N_psau, 32)`. `n_psau` is the 32 raw bytes of the
    /// `auth_challenge` nonce (base64-decoded).
    pub fn channel_key(&self, label: &str, n_psau: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        Ok(self.expand(&channel_key_info(&self.th, label, n_psau)?))
    }
}

fn relay_key_info(th: &[u8; 32], session_id: &str) -> Vec<u8> {
    let mut info = Vec::with_capacity(RELAY_KEY_INFO_PREFIX.len() + 32 + session_id.len());
    info.extend_from_slice(RELAY_KEY_INFO_PREFIX);
    info.extend_from_slice(th);
    info.extend_from_slice(session_id.as_bytes());
    info
}

fn channel_key_info(th: &[u8; 32], label: &str, n_psau: &[u8]) -> Result<Vec<u8>> {
    if n_psau.len() != N_PSAU_LEN {
        bail!("N_psau must be {N_PSAU_LEN} bytes, got {}", n_psau.len());
    }
    let label_len = u16::try_from(label.len()).map_err(|_| anyhow!("channel label too long"))?;
    let mut info =
        Vec::with_capacity(CHANNEL_KEY_INFO_PREFIX.len() + 32 + 2 + label.len() + N_PSAU_LEN);
    info.extend_from_slice(CHANNEL_KEY_INFO_PREFIX);
    info.extend_from_slice(th);
    info.extend_from_slice(&label_len.to_be_bytes());
    info.extend_from_slice(label.as_bytes());
    info.extend_from_slice(n_psau);
    Ok(info)
}

/// The initiator's half of an exchange: an X25519 ephemeral and an ML-KEM-768
/// key pair. Both secrets are wiped when it is finished or dropped.
pub struct HybridInitiator {
    dk: ml_kem::DecapsulationKey<MlKem768>,
    x25519: StaticSecret,
    x25519_public: [u8; 32],
    ek: Vec<u8>,
}

impl HybridInitiator {
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; MLKEM_SEED_LEN]);
        OsRng.fill_bytes(seed.as_mut_slice());
        let mut scalar = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(scalar.as_mut_slice());
        Self::from_secrets(&seed, &scalar)
    }

    /// Deterministic: the 64-byte FIPS 203 seed and the X25519 scalar.
    pub(crate) fn from_secrets(seed: &[u8; MLKEM_SEED_LEN], x25519_scalar: &[u8; 32]) -> Self {
        let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed(ml_kem::Seed::from(*seed));
        let ek = dk.encapsulation_key().to_bytes().to_vec();
        let x25519 = StaticSecret::from(*x25519_scalar);
        let x25519_public = PublicKey::from(&x25519).to_bytes();
        Self {
            dk,
            x25519,
            x25519_public,
            ek,
        }
    }

    /// `X_i`.
    pub fn x25519_public(&self) -> [u8; 32] {
        self.x25519_public
    }

    /// `ek`, 1184 bytes.
    pub fn encapsulation_key(&self) -> &[u8] {
        &self.ek
    }

    /// The `pq` object of a phone-created peer's offer (§3.1).
    pub fn pq_offer(&self) -> PqOffer {
        PqOffer {
            v: PQ_VERSION,
            x25519: b64().encode(self.x25519_public),
            mlkem_ek: b64().encode(&self.ek),
        }
    }

    /// Completes the exchange from the responder's `X_r`, `ct` and `salt`.
    /// Rejects a low-order `X_r`. Verify the responder's signature over these
    /// values first.
    pub fn finish(self, responder_x25519: &[u8], ct: &[u8], salt: &[u8]) -> Result<HybridSecret> {
        let responder_x25519 = array32(responder_x25519, "responder X25519 key")?;
        let salt = array32(salt, "salt")?;
        let ciphertext = ml_kem::Ciphertext::<MlKem768>::try_from(ct).map_err(|_| {
            anyhow!(
                "ML-KEM-768 ciphertext must be {MLKEM_CT_LEN} bytes, got {}",
                ct.len()
            )
        })?;
        let ss_x = x25519_agree(&self.x25519, &responder_x25519)?;
        let ss_kem = Zeroizing::new(<[u8; 32]>::from(self.dk.decapsulate(&ciphertext)));
        let public = HybridPublic::new(self.x25519_public, responder_x25519, &self.ek, ct, salt);
        Ok(HybridSecret::derive(&ss_kem, &ss_x, public))
    }

    /// [`Self::finish`] from the `pq` object of an answer.
    pub fn finish_answer(self, answer: &PqAnswer) -> Result<HybridSecret> {
        let answer = answer.decode()?;
        self.finish(&answer.x25519, &answer.ct, &answer.salt)
    }

    /// The public values of the exchange this initiator's offer and
    /// `answer` make, for checking the responder's signature before
    /// [`Self::finish`].
    pub fn public_with(&self, answer: &HybridAnswerValues) -> HybridPublic {
        HybridPublic::new(
            self.x25519_public,
            answer.x25519,
            &self.ek,
            &answer.ct,
            answer.salt,
        )
    }
}

/// The responder's half of an exchange: what it sends back, and the secret.
#[derive(Debug)]
pub struct HybridResponse {
    /// `X_r`.
    pub x25519_public: [u8; 32],
    /// `ct`, 1088 bytes.
    pub ciphertext: Vec<u8>,
    pub salt: [u8; 32],
    pub secret: HybridSecret,
}

impl HybridResponse {
    /// The `pq` object of a hybrid answer (§3.1).
    pub fn pq_answer(&self) -> PqAnswer {
        PqAnswer {
            v: PQ_VERSION,
            x25519: b64().encode(self.x25519_public),
            mlkem_ct: b64().encode(&self.ciphertext),
            salt: b64().encode(self.salt),
        }
    }
}

/// Responds to an initiator's `X_i` and `ek` (raw bytes): checks `ek`,
/// rejects a low-order `X_i`, and encapsulates with fresh randomness.
pub fn respond(initiator_x25519: &[u8], ek: &[u8]) -> Result<HybridResponse> {
    let mut scalar = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(scalar.as_mut_slice());
    let mut m = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(m.as_mut_slice());
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    respond_with(initiator_x25519, ek, &scalar, &m, salt)
}

/// [`respond`] with every random input given: the X25519 scalar, the FIPS 203
/// encapsulation randomness `m`, and the salt.
pub(crate) fn respond_with(
    initiator_x25519: &[u8],
    ek: &[u8],
    x25519_scalar: &[u8; 32],
    m: &[u8; 32],
    salt: [u8; 32],
) -> Result<HybridResponse> {
    let initiator_x25519 = array32(initiator_x25519, "initiator X25519 key")?;
    let encapsulation_key = parse_encapsulation_key(ek)?;
    let x25519 = StaticSecret::from(*x25519_scalar);
    let ss_x = x25519_agree(&x25519, &initiator_x25519)?;
    let x25519_public = PublicKey::from(&x25519).to_bytes();
    let m = Zeroizing::new(ml_kem::B32::from(*m));
    let (ciphertext, shared) = encapsulation_key.encapsulate_deterministic(&m);
    let ss_kem = Zeroizing::new(<[u8; 32]>::from(shared));
    let ciphertext = ciphertext.to_vec();
    let public = HybridPublic::new(initiator_x25519, x25519_public, ek, &ciphertext, salt);
    Ok(HybridResponse {
        x25519_public,
        ciphertext,
        salt,
        secret: HybridSecret::derive(&ss_kem, &ss_x, public),
    })
}

/// `pq: {v: 1, x25519: b64(X_i), mlkem_ek: b64(ek)}` in a phone-created
/// peer's offer, or a host's offer to another host (§3.1, §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqOffer {
    pub v: u8,
    pub x25519: String,
    pub mlkem_ek: String,
}

impl PqOffer {
    /// Decoded `X_i` and `ek` (the `ek` check runs when it is responded to).
    pub fn decode(&self) -> Result<HybridOffer> {
        if self.v != PQ_VERSION {
            bail!("unsupported pq offer version {}", self.v);
        }
        let x25519 = array32(&decode_b64(&self.x25519, "pq.x25519")?, "pq.x25519")?;
        Ok(HybridOffer {
            x25519,
            ek: decode_b64(&self.mlkem_ek, "pq.mlkem_ek")?,
        })
    }
}

/// A decoded [`PqOffer`]: `X_i` and `ek`, decoded once where the offer is
/// read and carried to where it is answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridOffer {
    /// `X_i`.
    pub x25519: [u8; 32],
    /// `ek`, not yet checked.
    pub ek: Vec<u8>,
}

impl HybridOffer {
    /// Responds to this offer (see [`respond`]).
    pub fn respond(&self) -> Result<HybridResponse> {
        respond(&self.x25519, &self.ek)
    }
}

/// `pq: {v: 1, x25519: b64(X_r), mlkem_ct: b64(ct), salt: b64}` in a hybrid
/// answer (§3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqAnswer {
    pub v: u8,
    pub x25519: String,
    pub mlkem_ct: String,
    pub salt: String,
}

impl PqAnswer {
    /// Decoded `X_r`, `ct` and `salt`.
    pub fn decode(&self) -> Result<HybridAnswerValues> {
        if self.v != PQ_VERSION {
            bail!("unsupported pq answer version {}", self.v);
        }
        Ok(HybridAnswerValues {
            x25519: array32(&decode_b64(&self.x25519, "pq.x25519")?, "pq.x25519")?,
            ct: decode_b64(&self.mlkem_ct, "pq.mlkem_ct")?,
            salt: array32(&decode_b64(&self.salt, "pq.salt")?, "pq.salt")?,
        })
    }
}

/// A decoded [`PqAnswer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridAnswerValues {
    /// `X_r`.
    pub x25519: [u8; 32],
    /// `ct`, length not yet checked.
    pub ct: Vec<u8>,
    pub salt: [u8; 32],
}

// ---------------------------------------------------------------------------
// §3.2 Sealed data-channel messages
// ---------------------------------------------------------------------------

/// Which end of the exchange this side is. The initiator (phone, browser,
/// source host) sends on direction 0; the responder (host, destination host)
/// on direction 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Initiator,
    Responder,
}

impl Side {
    pub fn send_direction(self) -> u32 {
        match self {
            Side::Initiator => DIRECTION_INITIATOR_TO_RESPONDER,
            Side::Responder => DIRECTION_RESPONDER_TO_INITIATOR,
        }
    }

    pub fn receive_direction(self) -> u32 {
        match self {
            Side::Initiator => DIRECTION_RESPONDER_TO_INITIATOR,
            Side::Responder => DIRECTION_INITIATOR_TO_RESPONDER,
        }
    }
}

/// The kind byte of a sealed data-channel message: how the receiver hands
/// the payload on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageKind {
    Binary = 0x00,
    Text = 0x01,
}

/// An opened data-channel message, as the type it was sent as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelMessage {
    Binary(Vec<u8>),
    Text(String),
}

/// Seals one direction of a channel. Seal in wire order (beside the send,
/// never where a queued frame can still be dropped): the receiver's counter
/// is implicit.
pub struct ChannelSealer {
    cipher: ChaCha20Poly1305,
    direction: u32,
    counter: u64,
}

impl ChannelSealer {
    pub fn new(k_ch: &[u8; 32], side: Side) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(k_ch.into()),
            direction: side.send_direction(),
            counter: 0,
        }
    }

    #[cfg(test)]
    pub fn seal(&mut self, kind: MessageKind, payload: &[u8]) -> Result<Vec<u8>> {
        self.seal_kind_byte(kind as u8, payload)
    }

    #[cfg(test)]
    pub fn seal_text(&mut self, text: &str) -> Result<Vec<u8>> {
        self.seal_kind_byte(MessageKind::Text as u8, text.as_bytes())
    }

    /// A binary message: what the host sends (the phone's handlers take
    /// bytes either way).
    pub fn seal_binary(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        self.seal_kind_byte(MessageKind::Binary as u8, payload)
    }

    /// `ChaCha20-Poly1305(k_ch, u32be(direction) || u64be(counter), kind ||
    /// payload)`, no AAD: one binary message, 17 bytes longer than `payload`.
    /// Any kind byte (the tests seal unknown ones).
    fn seal_kind_byte(&mut self, kind: u8, payload: &[u8]) -> Result<Vec<u8>> {
        let next = self
            .counter
            .checked_add(1)
            .ok_or_else(|| anyhow!("channel counter exhausted"))?;
        // Sealed in place: the one buffer goes from plaintext to the message.
        let mut message = Vec::with_capacity(CHANNEL_SEAL_OVERHEAD + payload.len());
        message.push(kind);
        message.extend_from_slice(payload);
        self.cipher
            .encrypt_in_place(
                &direction_counter_nonce(self.direction, self.counter),
                b"",
                &mut message,
            )
            .map_err(|_| anyhow!("channel seal failed"))?;
        self.counter = next;
        Ok(message)
    }

    /// The counter the next message is sealed with.
    #[cfg(test)]
    pub fn counter(&self) -> u64 {
        self.counter
    }
}

/// Opens the other direction of a channel. Messages must arrive in order:
/// a gap, reorder, replay, wrong key or wrong direction fails the tag and
/// leaves the counter where it was.
pub struct ChannelOpener {
    cipher: ChaCha20Poly1305,
    direction: u32,
    counter: u64,
}

impl ChannelOpener {
    pub fn new(k_ch: &[u8; 32], side: Side) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(k_ch.into()),
            direction: side.receive_direction(),
            counter: 0,
        }
    }

    /// An authentic message advances the counter even if its kind is unknown
    /// or its text is not UTF-8 (both errors); the caller should close the
    /// channel on any error.
    pub fn open(&mut self, message: &[u8]) -> Result<ChannelMessage> {
        let next = self
            .counter
            .checked_add(1)
            .ok_or_else(|| anyhow!("channel counter exhausted"))?;
        let mut plaintext = self
            .cipher
            .decrypt(&direction_counter_nonce(self.direction, self.counter), message)
            .map_err(|_| anyhow!("channel message failed to open"))?;
        self.counter = next;
        if plaintext.is_empty() {
            bail!("sealed channel message has no kind byte");
        }
        let kind = plaintext.remove(0);
        match kind {
            k if k == MessageKind::Binary as u8 => Ok(ChannelMessage::Binary(plaintext)),
            k if k == MessageKind::Text as u8 => String::from_utf8(plaintext)
                .map(ChannelMessage::Text)
                .map_err(|_| anyhow!("sealed text message is not UTF-8")),
            other => Err(anyhow!("unknown sealed message kind {other:#04x}")),
        }
    }

    /// The counter the next message must carry.
    #[cfg(test)]
    pub fn counter(&self) -> u64 {
        self.counter
    }
}

/// Both halves of a channel's seal, for the side `side`.
pub fn channel_cipher(k_ch: &[u8; 32], side: Side) -> (ChannelSealer, ChannelOpener) {
    (
        ChannelSealer::new(k_ch, side),
        ChannelOpener::new(k_ch, side),
    )
}

// ---------------------------------------------------------------------------
// §2.1 Relay terminal frames
// ---------------------------------------------------------------------------

/// Kind byte of a sealed relay terminal frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RelayFrameKind {
    /// Host -> phone output; `offset` is the bytes' offset.
    Output = 0x01,
    /// Host -> phone snapshot; `body` is the raw snapshot bytes, `offset` is
    /// `base_offset`.
    Snapshot = 0x02,
    /// Phone -> host input; `offset` is 0.
    Input = 0x03,
    /// Phone -> host resize or control JSON; `offset` is 0.
    Control = 0x04,
}

impl RelayFrameKind {
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::Output),
            0x02 => Some(Self::Snapshot),
            0x03 => Some(Self::Input),
            0x04 => Some(Self::Control),
            _ => None,
        }
    }
}

/// `sealed: {n: nonce_b64, c: ciphertext_b64}`, carried in place of
/// `data_b64`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedRelayFrame {
    pub n: String,
    pub c: String,
}

/// An opened relay terminal frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayFrame {
    pub kind: RelayFrameKind,
    pub body: Vec<u8>,
}

/// `u8 kind || u16be(len(session_id)) || session_id || u64be(offset) || body`.
fn encode_relay_frame(
    kind: RelayFrameKind,
    session_id: &str,
    offset: u64,
    body: &[u8],
) -> Result<Vec<u8>> {
    let id_len =
        u16::try_from(session_id.len()).map_err(|_| anyhow!("terminal session id too long"))?;
    // Room for the AEAD tag too: the frame is sealed in place.
    let mut out = Vec::with_capacity(1 + 2 + session_id.len() + 8 + body.len() + 16);
    out.push(kind as u8);
    out.extend_from_slice(&id_len.to_be_bytes());
    out.extend_from_slice(session_id.as_bytes());
    out.extend_from_slice(&offset.to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

/// Parses a relay frame's plaintext and checks the inner `session_id` and
/// `offset` equal the clear ones, and the kind is one of `allowed`.
fn decode_relay_frame(
    plaintext: &[u8],
    session_id: &str,
    offset: u64,
    allowed: &[RelayFrameKind],
) -> Result<RelayFrame> {
    let (&kind, rest) = plaintext
        .split_first()
        .ok_or_else(|| anyhow!("empty relay frame"))?;
    let kind =
        RelayFrameKind::from_byte(kind).ok_or_else(|| anyhow!("unknown relay frame kind"))?;
    if !allowed.contains(&kind) {
        bail!("unexpected relay frame kind {kind:?}");
    }
    if rest.len() < 2 {
        bail!("truncated relay frame");
    }
    let id_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
    let rest = &rest[2..];
    if rest.len() < id_len + 8 {
        bail!("truncated relay frame");
    }
    let (inner_id, rest) = rest.split_at(id_len);
    if inner_id != session_id.as_bytes() {
        bail!("relay frame session id does not match");
    }
    let (inner_offset, body) = rest.split_at(8);
    let inner_offset = u64::from_be_bytes(inner_offset.try_into().expect("8 bytes"));
    if inner_offset != offset {
        bail!("relay frame offset does not match");
    }
    Ok(RelayFrame {
        kind,
        body: body.to_vec(),
    })
}

/// Seals a terminal frame with a `term:` scope's [`SessionCipher`].
pub fn seal_relay_frame(
    cipher: &mut SessionCipher,
    kind: RelayFrameKind,
    session_id: &str,
    offset: u64,
    body: &[u8],
) -> Result<SealedRelayFrame> {
    // Encrypted in place: no copy of the plaintext is left behind.
    let mut frame = encode_relay_frame(kind, session_id, offset, body)?;
    let nonce = cipher.encrypt_in_place(&mut frame)?;
    Ok(SealedRelayFrame {
        n: b64().encode(nonce),
        c: b64().encode(frame),
    })
}

/// Opens a sealed terminal frame against its clear `session_id` and `offset`
/// (0 for input and control), accepting only the kinds in `allowed`: the host
/// passes `[Input]` or `[Control]`, the phone `[Output]` or `[Snapshot]`.
pub fn open_relay_frame(
    cipher: &mut SessionCipher,
    sealed: &SealedRelayFrame,
    session_id: &str,
    offset: u64,
    allowed: &[RelayFrameKind],
) -> Result<RelayFrame> {
    let nonce = decode_b64(&sealed.n, "sealed.n")?;
    let ciphertext = decode_b64(&sealed.c, "sealed.c")?;
    let plaintext = Zeroizing::new(cipher.decrypt(&nonce, &ciphertext)?);
    decode_relay_frame(&plaintext, session_id, offset, allowed)
}

// ---------------------------------------------------------------------------
// Signed transcripts (§2, §3.1, §4)
//
// Each canonical builder is shared by its signer and verifier. The verifiers
// check the signature only: callers check `ts` against their clock skew
// window, as `daemon::auth::verify_signed_sdp_payload` does.
// ---------------------------------------------------------------------------

/// The relay exchange's identity: host, phone and scope.
#[derive(Debug, Clone, Copy)]
pub struct KexContext<'a> {
    pub host_id: &'a str,
    pub mobile_device_id: &'a str,
    /// The scope, e.g. `term:<host_id>:<mobile_device_id>`.
    pub session_id: &'a str,
}

/// `thumbdesk-hybrid-kex-v1|host_id|mobile_device_id|session_id|b64(X_i)|
/// b64(X_r)|b64(H(ek))|b64(H(ct))|salt_b64|sig_nonce_b64|sig_ts`.
pub fn canonical_hybrid_kex_payload(
    context: &KexContext<'_>,
    public: &HybridPublic,
    nonce_b64: &str,
    ts: i64,
) -> String {
    let e = b64();
    format!(
        "{HYBRID_KEX_SIGNING_PREFIX}|{}|{}|{}|{}|{}|{}|{}|{}|{nonce_b64}|{ts}",
        context.host_id,
        context.mobile_device_id,
        context.session_id,
        e.encode(public.initiator_x25519),
        e.encode(public.responder_x25519),
        e.encode(public.ek_hash),
        e.encode(public.ct_hash),
        e.encode(public.salt),
    )
}

/// `thumbdesk-sdp-v2|sdp_type|sig_nonce_b64|sig_ts|b64(H(X_i))|b64(H(ek))|
/// b64(X_r)|b64(H(ct))|salt_b64|sdp`. Note `H(X_i)` here, raw `X_i` in §2/§4.
pub fn canonical_sdp_answer_v2_payload(
    sdp_type: &str,
    nonce_b64: &str,
    ts: i64,
    public: &HybridPublic,
    sdp: &str,
) -> String {
    let e = b64();
    format!(
        "{SDP_ANSWER_V2_SIGNING_PREFIX}|{sdp_type}|{nonce_b64}|{ts}|{}|{}|{}|{}|{}|{sdp}",
        e.encode(sha256(&public.initiator_x25519)),
        e.encode(public.ek_hash),
        e.encode(public.responder_x25519),
        e.encode(public.ct_hash),
        e.encode(public.salt),
    )
}

/// `thumbdesk-sdp-offer-v2|sig_nonce_b64|sig_ts|b64(X_i)|b64(H(ek))|sdp`.
pub fn canonical_sdp_offer_v2_payload(
    nonce_b64: &str,
    ts: i64,
    initiator_x25519: &[u8; 32],
    ek: &[u8],
    sdp: &str,
) -> String {
    let e = b64();
    format!(
        "{SDP_OFFER_V2_SIGNING_PREFIX}|{nonce_b64}|{ts}|{}|{}|{sdp}",
        e.encode(initiator_x25519),
        e.encode(sha256(ek)),
    )
}

fn verify_b64(public_key_b64: &str, message: &str, sig_b64: &str, what: &str) -> Result<()> {
    let key = parse_device_verifying_key(public_key_b64).map_err(|e| anyhow!(e))?;
    let signature = parse_ed25519_signature(sig_b64).map_err(|e| anyhow!("{what}: {e}"))?;
    key.verify(message.as_bytes(), &signature)
        .map_err(|_| anyhow!("{what} signature did not verify"))
}

/// The host's signature (`sig`, `sig_nonce`, `sig_ts`) over a hybrid
/// `x25519_key_response`, in place of the `pocketshell-x25519-v1` one.
pub fn sign_hybrid_kex_response(
    signing_key: &SigningKey,
    context: &KexContext<'_>,
    public: &HybridPublic,
) -> SignedX25519KeyResponse {
    let (nonce_b64, ts) = fresh_nonce_and_ts();
    let payload = canonical_hybrid_kex_payload(context, public, &nonce_b64, ts);
    SignedX25519KeyResponse {
        sig_b64: sign_b64(signing_key, &payload),
        nonce_b64,
        ts,
    }
}

pub fn verify_hybrid_kex_response(
    host_public_key_b64: &str,
    context: &KexContext<'_>,
    public: &HybridPublic,
    signed: &SignedX25519KeyResponse,
) -> Result<()> {
    let payload = canonical_hybrid_kex_payload(context, public, &signed.nonce_b64, signed.ts);
    verify_b64(
        host_public_key_b64,
        &payload,
        &signed.sig_b64,
        "hybrid key exchange",
    )
}

/// Signs a hybrid answer (`sdp_type` is normally `"answer"`), in place of
/// [`crate::signaling_crypto::sign_sdp`]. Same envelope fields.
pub fn sign_sdp_answer_v2(
    private_key_b64: &str,
    sdp: &str,
    sdp_type: &str,
    public: &HybridPublic,
) -> Result<SignedSdp> {
    let signing_key = parse_ed25519_signing_key(private_key_b64)?;
    let (nonce_b64, ts) = fresh_nonce_and_ts();
    let payload = canonical_sdp_answer_v2_payload(sdp_type, &nonce_b64, ts, public, sdp);
    Ok(SignedSdp {
        sig_b64: sign_b64(&signing_key, &payload),
        nonce_b64,
        ts,
    })
}

pub fn verify_sdp_answer_v2(
    public_key_b64: &str,
    sdp: &str,
    sdp_type: &str,
    public: &HybridPublic,
    signed: &SignedSdp,
) -> Result<()> {
    let payload =
        canonical_sdp_answer_v2_payload(sdp_type, &signed.nonce_b64, signed.ts, public, sdp);
    verify_b64(
        public_key_b64,
        &payload,
        &signed.sig_b64,
        "hybrid SDP answer",
    )
}

/// Signs a host's hybrid offer to another host (§4).
pub fn sign_sdp_offer_v2(
    private_key_b64: &str,
    sdp: &str,
    initiator_x25519: &[u8; 32],
    ek: &[u8],
) -> Result<SignedSdp> {
    let signing_key = parse_ed25519_signing_key(private_key_b64)?;
    let (nonce_b64, ts) = fresh_nonce_and_ts();
    let payload = canonical_sdp_offer_v2_payload(&nonce_b64, ts, initiator_x25519, ek, sdp);
    Ok(SignedSdp {
        sig_b64: sign_b64(&signing_key, &payload),
        nonce_b64,
        ts,
    })
}

pub fn verify_sdp_offer_v2(
    public_key_b64: &str,
    sdp: &str,
    initiator_x25519: &[u8; 32],
    ek: &[u8],
    signed: &SignedSdp,
) -> Result<()> {
    let payload =
        canonical_sdp_offer_v2_payload(&signed.nonce_b64, signed.ts, initiator_x25519, ek, sdp);
    verify_b64(
        public_key_b64,
        &payload,
        &signed.sig_b64,
        "hybrid SDP offer",
    )
}

#[cfg(test)]
mod tests;
