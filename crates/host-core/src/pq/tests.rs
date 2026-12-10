use super::*;
use serde_json::{json, Value};

fn exchange() -> (HybridSecret, HybridResponse) {
    let initiator = HybridInitiator::generate();
    let response = respond(&initiator.x25519_public(), initiator.encapsulation_key()).unwrap();
    let secret = initiator
        .finish(
            &response.x25519_public,
            &response.ciphertext,
            &response.salt,
        )
        .unwrap();
    (secret, response)
}

#[test]
fn pq_both_roles_reach_the_same_keys() {
    let (initiator, response) = exchange();
    let responder = &response.secret;
    assert_eq!(initiator.public(), responder.public());
    assert_eq!(initiator.transcript_hash(), responder.transcript_hash());
    assert_eq!(*initiator.prk, *responder.prk);
    assert_eq!(
        *initiator.relay_key("term:h:m"),
        *responder.relay_key("term:h:m")
    );
    assert_ne!(
        *initiator.relay_key("term:h:m"),
        *initiator.relay_key("agent:h:m")
    );
    assert_eq!(response.ciphertext.len(), MLKEM_CT_LEN);
}

#[test]
fn pq_offer_and_answer_objects_round_trip() {
    let initiator = HybridInitiator::generate();
    let offer: PqOffer =
        serde_json::from_value(serde_json::to_value(initiator.pq_offer()).unwrap()).unwrap();
    let response = offer.decode().unwrap().respond().unwrap();
    let answer: PqAnswer =
        serde_json::from_value(serde_json::to_value(response.pq_answer()).unwrap()).unwrap();
    let secret = initiator.finish_answer(&answer).unwrap();
    assert_eq!(secret.transcript_hash(), response.secret.transcript_hash());

    let mut wrong_version = offer.clone();
    wrong_version.v = 2;
    assert!(wrong_version.decode().is_err());
    let mut wrong_answer = answer.clone();
    wrong_answer.v = 2;
    assert!(wrong_answer.decode().is_err());
}

#[test]
fn pq_low_order_x25519_keys_are_rejected() {
    let initiator = HybridInitiator::generate();
    let ek = initiator.encapsulation_key().to_vec();
    let mut one = [0u8; 32];
    one[0] = 1;
    for low in [[0u8; 32], one] {
        let err = respond(&low, &ek).unwrap_err();
        assert!(err.to_string().contains("low-order"), "{err}");
    }
    // And the initiator refuses a low-order X_r.
    let response = respond(&initiator.x25519_public(), &ek).unwrap();
    let err = initiator
        .finish(&[0u8; 32], &response.ciphertext, &response.salt)
        .unwrap_err();
    assert!(err.to_string().contains("low-order"), "{err}");
}

#[test]
fn pq_bad_encapsulation_keys_are_rejected() {
    let initiator = HybridInitiator::generate();
    let x_i = initiator.x25519_public();
    let ek = initiator.encapsulation_key();
    assert!(respond(&x_i, &ek[..MLKEM_EK_LEN - 1]).is_err());
    let mut longer = ek.to_vec();
    longer.push(0);
    assert!(respond(&x_i, &longer).is_err());
    // Coefficients of 4095 are not reduced mod q: the FIPS 203 check fails.
    let mut unreduced = ek.to_vec();
    unreduced[..384].fill(0xff);
    let err = respond(&x_i, &unreduced).unwrap_err();
    assert!(err.to_string().contains("invalid"), "{err}");
    assert!(respond(&x_i[..31], ek).is_err());
}

#[test]
fn pq_tampered_or_malformed_answers_do_not_agree() {
    let initiator = HybridInitiator::generate();
    let response = respond(&initiator.x25519_public(), initiator.encapsulation_key()).unwrap();
    // ML-KEM rejects implicitly: a changed ciphertext yields another secret.
    let mut ct = response.ciphertext.clone();
    ct[0] ^= 1;
    let tampered = initiator
        .finish(&response.x25519_public, &ct, &response.salt)
        .unwrap();
    assert_ne!(*tampered.prk, *response.secret.prk);
    assert_ne!(
        tampered.transcript_hash(),
        response.secret.transcript_hash()
    );

    let initiator = HybridInitiator::generate();
    assert!(initiator
        .finish(&[9u8; 32], &response.ciphertext[1..], &response.salt)
        .is_err());
    let initiator = HybridInitiator::generate();
    assert!(initiator
        .finish(&[9u8; 32], &response.ciphertext, &response.salt[..31])
        .is_err());
}

#[test]
fn pq_channel_keys_are_bound_to_label_and_nonce() {
    let (secret, _) = exchange();
    let n = [7u8; N_PSAU_LEN];
    let key = secret.channel_key("terminal-1", &n).unwrap();
    assert_ne!(*key, *secret.channel_key("terminal-2", &n).unwrap());
    assert_ne!(*key, *secret.channel_key("terminal-1", &[8u8; 32]).unwrap());
    assert!(secret.channel_key("terminal-1", &n[..31]).is_err());
    assert!(secret.channel_key(&"x".repeat(70_000), &n).is_err());
    // The length prefix keeps label and nonce apart.
    let info_a = channel_key_info(&[0; 32], "ab", &[b'c'; 32]).unwrap();
    assert_eq!(&info_a[15 + 32..15 + 32 + 2], &[0, 2]);
}

#[test]
fn pq_channel_messages_round_trip_both_ways() {
    let key = [0x42u8; 32];
    let (mut phone_tx, mut phone_rx) = channel_cipher(&key, Side::Initiator);
    let (mut host_tx, mut host_rx) = channel_cipher(&key, Side::Responder);

    let sealed = phone_tx.seal_binary(b"\x00\x01\xff").unwrap();
    assert_eq!(sealed.len(), 3 + CHANNEL_SEAL_OVERHEAD);
    assert_eq!(
        host_rx.open(&sealed).unwrap(),
        ChannelMessage::Binary(b"\x00\x01\xff".to_vec())
    );
    let sealed = phone_tx.seal_text("{\"type\":\"ping\"}").unwrap();
    assert_eq!(
        host_rx.open(&sealed).unwrap(),
        ChannelMessage::Text("{\"type\":\"ping\"}".into())
    );
    let sealed = host_tx.seal_text("héllo").unwrap();
    assert_eq!(
        phone_rx.open(&sealed).unwrap(),
        ChannelMessage::Text("héllo".into())
    );
    let sealed = host_tx.seal_binary(&[]).unwrap();
    assert_eq!(sealed.len(), CHANNEL_SEAL_OVERHEAD);
    assert_eq!(
        phone_rx.open(&sealed).unwrap(),
        ChannelMessage::Binary(vec![])
    );
    assert_eq!((phone_tx.counter(), host_rx.counter()), (2, 2));
}

#[test]
fn pq_channel_rejects_wrong_key_direction_order_and_replay() {
    let key = [0x42u8; 32];
    let mut host_tx = ChannelSealer::new(&key, Side::Responder);
    let first = host_tx.seal_text("one").unwrap();
    let second = host_tx.seal_text("two").unwrap();

    // Wrong key.
    let mut other = ChannelOpener::new(&[0x43u8; 32], Side::Initiator);
    assert!(other.open(&first).is_err());
    // Wrong direction: the host cannot open its own messages.
    let mut own = ChannelOpener::new(&key, Side::Responder);
    assert!(own.open(&first).is_err());
    // Reorder: the second message under counter 0 fails, and the failure
    // leaves the counter where it was.
    let mut phone_rx = ChannelOpener::new(&key, Side::Initiator);
    assert!(phone_rx.open(&second).is_err());
    assert_eq!(phone_rx.counter(), 0);
    assert_eq!(
        phone_rx.open(&first).unwrap(),
        ChannelMessage::Text("one".into())
    );
    // Replay.
    assert!(phone_rx.open(&first).is_err());
    assert_eq!(
        phone_rx.open(&second).unwrap(),
        ChannelMessage::Text("two".into())
    );
    // Tampered.
    let mut third = host_tx.seal_text("three").unwrap();
    third[0] ^= 1;
    assert!(phone_rx.open(&third).is_err());
}

#[test]
fn pq_channel_rejects_unknown_kinds_and_bad_text() {
    let key = [0x42u8; 32];
    let mut tx = ChannelSealer::new(&key, Side::Initiator);
    let mut rx = ChannelOpener::new(&key, Side::Responder);
    let unknown = tx.seal_kind_byte(0x02, b"x").unwrap();
    assert!(rx.open(&unknown).is_err());
    let bad_text = tx
        .seal_kind_byte(MessageKind::Text as u8, &[0xff, 0xfe])
        .unwrap();
    assert!(rx.open(&bad_text).is_err());
    // A binary payload is not mistaken for text, or the other way round.
    let binary = tx.seal_binary(b"{}").unwrap();
    assert_eq!(
        rx.open(&binary).unwrap(),
        ChannelMessage::Binary(b"{}".to_vec())
    );
}

#[test]
fn pq_relay_frames_round_trip_and_check_the_clear_fields() {
    let key = [0x24u8; 32];
    let mut host = SessionCipher::new_host(key);
    let mut phone = SessionCipher::new_mobile(key);

    let sealed =
        seal_relay_frame(&mut host, RelayFrameKind::Output, "sess-1", 4096, b"hi").unwrap();
    let frame = open_relay_frame(
        &mut phone,
        &sealed,
        "sess-1",
        4096,
        &[RelayFrameKind::Output],
    )
    .unwrap();
    assert_eq!(frame.kind, RelayFrameKind::Output);
    assert_eq!(frame.body, b"hi");

    // A frame moved to another session, position or kind is refused.
    for (session, offset, allowed) in [
        ("sess-2", 4096, RelayFrameKind::Output),
        ("sess-1", 4097, RelayFrameKind::Output),
        ("sess-1", 4096, RelayFrameKind::Snapshot),
    ] {
        let mut phone = SessionCipher::new_mobile(key);
        let mut host = SessionCipher::new_host(key);
        let sealed =
            seal_relay_frame(&mut host, RelayFrameKind::Output, "sess-1", 4096, b"hi").unwrap();
        assert!(open_relay_frame(&mut phone, &sealed, session, offset, &[allowed]).is_err());
    }

    // The host cannot open its own frames (direction), nor a wrong key's.
    let sealed = seal_relay_frame(&mut phone, RelayFrameKind::Input, "sess-1", 0, b"ls").unwrap();
    let mut wrong = SessionCipher::new_host([0x25u8; 32]);
    assert!(open_relay_frame(&mut wrong, &sealed, "sess-1", 0, &[RelayFrameKind::Input]).is_err());
    let frame =
        open_relay_frame(&mut host, &sealed, "sess-1", 0, &[RelayFrameKind::Input]).unwrap();
    assert_eq!(frame.body, b"ls");
    // Replay.
    assert!(open_relay_frame(&mut host, &sealed, "sess-1", 0, &[RelayFrameKind::Input]).is_err());
}

#[test]
fn pq_relay_frame_encoding_is_exact() {
    let encoded = encode_relay_frame(RelayFrameKind::Snapshot, "ab", 0x0102, b"xyz").unwrap();
    assert_eq!(
        encoded,
        [
            &[0x02, 0x00, 0x02][..],
            b"ab",
            &[0, 0, 0, 0, 0, 0, 0x01, 0x02],
            b"xyz"
        ]
        .concat()
    );
    let all = [
        RelayFrameKind::Output,
        RelayFrameKind::Snapshot,
        RelayFrameKind::Input,
        RelayFrameKind::Control,
    ];
    let frame = decode_relay_frame(&encoded, "ab", 0x0102, &all).unwrap();
    assert_eq!(
        (frame.kind, frame.body.as_slice()),
        (RelayFrameKind::Snapshot, &b"xyz"[..])
    );
    // Truncations, unknown kinds and over-long ids.
    for cut in 0..encoded.len() - 3 {
        assert!(decode_relay_frame(&encoded[..cut], "ab", 0x0102, &all).is_err());
    }
    let mut unknown = encoded.clone();
    unknown[0] = 0x05;
    assert!(decode_relay_frame(&unknown, "ab", 0x0102, &all).is_err());
    assert!(encode_relay_frame(RelayFrameKind::Output, &"s".repeat(70_000), 0, b"").is_err());
}

fn fixed_public() -> HybridPublic {
    HybridPublic {
        initiator_x25519: [0x01; 32],
        responder_x25519: [0x02; 32],
        ek_hash: [0x03; 32],
        ct_hash: [0x04; 32],
        salt: [0x05; 32],
    }
}

const FIXED_CONTEXT: KexContext<'static> = KexContext {
    host_id: "host-1",
    mobile_device_id: "mobile-1",
    session_id: "term:host-1:mobile-1",
};

/// Pinned literally (checked independently), so a transposition that signer
/// and verifier would share still fails here.
#[test]
fn pq_canonical_strings_are_stable() {
    let public = fixed_public();
    assert_eq!(
        canonical_hybrid_kex_payload(&FIXED_CONTEXT, &public, "Tk9OQ0U=", 1_700_000_000),
        "thumbdesk-hybrid-kex-v1|host-1|mobile-1|term:host-1:mobile-1|\
         AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=|\
         AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=|\
         AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=|\
         BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=|\
         BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=|Tk9OQ0U=|1700000000"
    );
    assert_eq!(
        canonical_sdp_answer_v2_payload("answer", "Tk9OQ0U=", 1_700_000_000, &public, "v=0\r\n"),
        "thumbdesk-sdp-v2|answer|Tk9OQ0U=|1700000000|\
         cs1uhCLEB/ttCYaQ8RMLfe1+wvf14dML2dUh8BU2N5M=|\
         AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=|\
         AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=|\
         BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=|\
         BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=|v=0\r\n"
    );
    assert_eq!(
        canonical_sdp_offer_v2_payload("Tk9OQ0U=", 1_700_000_000, &[0x01; 32], b"ek", "v=0\r\n"),
        "thumbdesk-sdp-offer-v2|Tk9OQ0U=|1700000000|\
         AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=|\
         XpMLGytsZd5HZ533KzpzFqVKhPSw0eIVn0g2V/ujvkM=|v=0\r\n"
    );
}

fn host_key() -> (SigningKey, String, String) {
    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let sk_b64 = b64().encode(sk.to_bytes());
    let pk_b64 = b64().encode(sk.verifying_key().to_bytes());
    (sk, sk_b64, pk_b64)
}

/// Every field of the public transcript, changed one at a time.
fn tampered_publics() -> Vec<HybridPublic> {
    let base = fixed_public();
    (0..5)
        .map(|field| {
            let mut p = base.clone();
            match field {
                0 => p.initiator_x25519[0] ^= 1,
                1 => p.responder_x25519[0] ^= 1,
                2 => p.ek_hash[0] ^= 1,
                3 => p.ct_hash[0] ^= 1,
                _ => p.salt[0] ^= 1,
            }
            p
        })
        .collect()
}

#[test]
fn pq_hybrid_kex_signature_binds_the_transcript() {
    let (sk, _, pk_b64) = host_key();
    let public = fixed_public();
    let signed = sign_hybrid_kex_response(&sk, &FIXED_CONTEXT, &public);
    verify_hybrid_kex_response(&pk_b64, &FIXED_CONTEXT, &public, &signed).unwrap();
    for tampered in tampered_publics() {
        assert!(verify_hybrid_kex_response(&pk_b64, &FIXED_CONTEXT, &tampered, &signed).is_err());
    }
    let other_scope = KexContext {
        session_id: "agent:host-1:mobile-1",
        ..FIXED_CONTEXT
    };
    assert!(verify_hybrid_kex_response(&pk_b64, &other_scope, &public, &signed).is_err());
    let mut later = signed.clone();
    later.ts += 1;
    assert!(verify_hybrid_kex_response(&pk_b64, &FIXED_CONTEXT, &public, &later).is_err());
    // Not interchangeable with the legacy X25519 transcript.
    let legacy = crate::signaling_crypto::sign_x25519_key_response(
        &sk,
        "host-1",
        "mobile-1",
        "term:host-1:mobile-1",
        "a",
        "b",
        "c",
    );
    assert!(verify_hybrid_kex_response(&pk_b64, &FIXED_CONTEXT, &public, &legacy).is_err());
}

#[test]
fn pq_sdp_answer_v2_signature_binds_the_transcript() {
    let (_, sk_b64, pk_b64) = host_key();
    let public = fixed_public();
    let sdp = "v=0\r\na=fingerprint:sha-256 AA:BB\r\n";
    let signed = sign_sdp_answer_v2(&sk_b64, sdp, "answer", &public).unwrap();
    verify_sdp_answer_v2(&pk_b64, sdp, "answer", &public, &signed).unwrap();
    for tampered in tampered_publics() {
        assert!(verify_sdp_answer_v2(&pk_b64, sdp, "answer", &tampered, &signed).is_err());
    }
    assert!(verify_sdp_answer_v2(&pk_b64, "v=1\r\n", "answer", &public, &signed).is_err());
    assert!(verify_sdp_answer_v2(&pk_b64, sdp, "offer", &public, &signed).is_err());
    // A legacy v1 signature over the same SDP does not verify as v2.
    let legacy = crate::signaling_crypto::sign_sdp(&sk_b64, sdp, "answer").unwrap();
    assert!(verify_sdp_answer_v2(&pk_b64, sdp, "answer", &public, &legacy).is_err());
}

#[test]
fn pq_sdp_offer_v2_signature_binds_the_offer() {
    let (_, sk_b64, pk_b64) = host_key();
    let initiator = HybridInitiator::generate();
    let (x_i, ek) = (initiator.x25519_public(), initiator.encapsulation_key());
    let sdp = "v=0\r\n";
    let signed = sign_sdp_offer_v2(&sk_b64, sdp, &x_i, ek).unwrap();
    verify_sdp_offer_v2(&pk_b64, sdp, &x_i, ek, &signed).unwrap();
    let mut other_x = x_i;
    other_x[0] ^= 1;
    assert!(verify_sdp_offer_v2(&pk_b64, sdp, &other_x, ek, &signed).is_err());
    let mut other_ek = ek.to_vec();
    other_ek[0] ^= 1;
    assert!(verify_sdp_offer_v2(&pk_b64, sdp, &x_i, &other_ek, &signed).is_err());
    assert!(verify_sdp_offer_v2(&pk_b64, "v=1\r\n", &x_i, ek, &signed).is_err());
    let legacy = crate::signaling_crypto::sign_sdp(&sk_b64, sdp, "offer").unwrap();
    assert!(verify_sdp_offer_v2(&pk_b64, sdp, &x_i, ek, &legacy).is_err());
    // A different host's key.
    let other = b64().encode(
        SigningKey::from_bytes(&[8u8; 32])
            .verifying_key()
            .to_bytes(),
    );
    assert!(verify_sdp_offer_v2(&other, sdp, &x_i, ek, &signed).is_err());
}

#[test]
fn pq_legacy_tags_are_unchanged() {
    use crate::signaling_crypto as legacy;
    assert_eq!(legacy::SDP_SIGNING_PREFIX, "pocketshell-sdp-v1");
    assert_eq!(legacy::X25519_SIGNING_PREFIX, "pocketshell-x25519-v1");
    assert_eq!(legacy::HOST_CAPS_SIGNING_PREFIX, "pocketshell-host-caps-v1");
    assert_eq!(legacy::PROTOCOL_INFO_PREFIX, b"pocketshell-files-v1");
    assert_eq!(
        legacy::canonical_signing_payload("answer", "n", 1, "sdp"),
        "pocketshell-sdp-v1|answer|n|1|sdp"
    );
}

// ---------------------------------------------------------------------------
// docs/pq-test-vectors.json
// ---------------------------------------------------------------------------

const VECTOR_HOST_ID: &str = "9f6b2c74-0000-4000-8000-0000000000aa";
const VECTOR_MOBILE_DEVICE_ID: &str = "mdi-fixture-0001";
const VECTOR_TERMINAL_SESSION_ID: &str = "sess-fixture-0001";
const VECTOR_CHANNEL_LABEL: &str = "terminal-sess-fixture-0001";
const VECTOR_SIG_TS: i64 = 1_700_000_000;
const VECTOR_SDP: &str =
    "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=fingerprint:sha-256 AA:BB\r\n";

fn data_channel_vector(
    sealer: &mut ChannelSealer,
    direction_name: &str,
    kind: MessageKind,
    payload: &[u8],
) -> Value {
    let counter = sealer.counter();
    let sealed = sealer.seal(kind, payload).unwrap();
    let mut aead_plaintext = vec![kind as u8];
    aead_plaintext.extend_from_slice(payload);
    let mut entry = json!({
        "direction": sealer.direction,
        "direction_name": direction_name,
        "counter": counter,
        "kind": if kind == MessageKind::Text { "text" } else { "binary" },
        "kind_byte": kind as u8,
        "payload_b64": b64().encode(payload),
        "nonce_b64": b64().encode(direction_counter_nonce(sealer.direction, counter)),
        "aead_plaintext_b64": b64().encode(&aead_plaintext),
        "message_b64": b64().encode(&sealed),
    });
    if kind == MessageKind::Text {
        entry["payload_text"] = json!(std::str::from_utf8(payload).unwrap());
    }
    entry
}

fn relay_frame_vector(
    cipher: &mut SessionCipher,
    direction: u32,
    direction_name: &str,
    kind: RelayFrameKind,
    offset: u64,
    body: &[u8],
) -> Value {
    let counter = cipher.send_counter();
    let plaintext = encode_relay_frame(kind, VECTOR_TERMINAL_SESSION_ID, offset, body).unwrap();
    let sealed = seal_relay_frame(cipher, kind, VECTOR_TERMINAL_SESSION_ID, offset, body).unwrap();
    json!({
        "direction": direction,
        "direction_name": direction_name,
        "counter": counter,
        "kind": format!("{kind:?}").to_lowercase(),
        "kind_byte": kind as u8,
        "terminal_session_id": VECTOR_TERMINAL_SESSION_ID,
        "offset": offset,
        "body_b64": b64().encode(body),
        "aead_plaintext_b64": b64().encode(&plaintext),
        "sealed": { "n": sealed.n, "c": sealed.c },
    })
}

/// Generates `docs/pq-test-vectors.json` from fixed inputs (byte-stable),
/// which the phone's and Web Desk's tests check their implementations
/// against, and fails when the committed file differs. To (re)write it:
/// `PQ_VECTORS_WRITE=1 cargo test -p host-core -- writes_the_pq_test_vectors`
#[test]
fn writes_the_pq_test_vectors() {
    let e = b64();
    // Fixed inputs.
    let seed: [u8; 64] = std::array::from_fn(|i| i as u8);
    let initiator_scalar: [u8; 32] = std::array::from_fn(|i| (0x20 + i) as u8);
    let responder_scalar: [u8; 32] = std::array::from_fn(|i| (0x60 + i) as u8);
    let m: [u8; 32] = std::array::from_fn(|i| (0xC0 + i) as u8);
    let salt: [u8; 32] = std::array::from_fn(|i| (0xA0 + i) as u8);
    let n_psau: [u8; 32] = std::array::from_fn(|i| (0xE0 + i) as u8);
    let sig_nonce_b64 = e.encode(b"NONCE-FIXTURE-01");
    let relay_scope = format!("term:{VECTOR_HOST_ID}:{VECTOR_MOBILE_DEVICE_ID}");
    let (host_sk, host_sk_b64, host_pk_b64) = host_key();

    // Both roles, from the same inputs, must agree before anything is written.
    let initiator = HybridInitiator::from_secrets(&seed, &initiator_scalar);
    let x_i = initiator.x25519_public();
    let ek = initiator.encapsulation_key().to_vec();
    let pq_offer = initiator.pq_offer();
    let response = respond_with(&x_i, &ek, &responder_scalar, &m, salt).unwrap();
    let ct = response.ciphertext.clone();
    let x_r = response.x25519_public;
    let initiator_secret = initiator.finish(&x_r, &ct, &salt).unwrap();
    let secret = &response.secret;
    assert_eq!(*initiator_secret.prk, *secret.prk);
    assert_eq!(initiator_secret.th, secret.th);

    // Intermediates, recomputed from the pieces so the file shows each step.
    let ss_x = *x25519_agree(&StaticSecret::from(responder_scalar), &x_i).unwrap();
    let ss_kem: [u8; 32] = {
        let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed(ml_kem::Seed::from(seed));
        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ct.as_slice()).unwrap();
        dk.decapsulate(&ct).into()
    };
    let ikm = [ss_kem.as_slice(), ss_x.as_slice()].concat();
    assert_eq!(
        *HybridSecret::derive(&ss_kem, &ss_x, secret.public.clone()).prk,
        *secret.prk
    );
    let th = secret.transcript_hash();
    let relay_key = secret.relay_key(&relay_scope);
    let channel_key = secret.channel_key(VECTOR_CHANNEL_LABEL, &n_psau).unwrap();
    let public = secret.public().clone();

    // Signed payloads (Ed25519 is deterministic, so the signatures are fixed).
    let context = KexContext {
        host_id: VECTOR_HOST_ID,
        mobile_device_id: VECTOR_MOBILE_DEVICE_ID,
        session_id: &relay_scope,
    };
    let kex_payload =
        canonical_hybrid_kex_payload(&context, &public, &sig_nonce_b64, VECTOR_SIG_TS);
    let answer_payload = canonical_sdp_answer_v2_payload(
        "answer",
        &sig_nonce_b64,
        VECTOR_SIG_TS,
        &public,
        VECTOR_SDP,
    );
    let offer_payload =
        canonical_sdp_offer_v2_payload(&sig_nonce_b64, VECTOR_SIG_TS, &x_i, &ek, VECTOR_SDP);
    let signed = |payload: &str| {
        json!({
            "payload": payload,
            "sig_nonce_b64": sig_nonce_b64,
            "sig_ts": VECTOR_SIG_TS,
            "sig_b64": sign_b64(&host_sk, payload),
        })
    };

    // Data channel: one message of each kind each way.
    let mut phone_tx = ChannelSealer::new(&channel_key, Side::Initiator);
    let mut host_tx = ChannelSealer::new(&channel_key, Side::Responder);
    let data_channel_messages = vec![
        data_channel_vector(
            &mut phone_tx,
            "phone_to_host",
            MessageKind::Binary,
            &[0x00, 0x01, 0x02, 0xfe, 0xff],
        ),
        data_channel_vector(
            &mut phone_tx,
            "phone_to_host",
            MessageKind::Text,
            br#"{"type":"input","data":"ls\r"}"#,
        ),
        data_channel_vector(
            &mut host_tx,
            "host_to_phone",
            MessageKind::Binary,
            b"\x1b[32mok\x1b[0m\r\n",
        ),
        data_channel_vector(
            &mut host_tx,
            "host_to_phone",
            MessageKind::Text,
            "{\"type\":\"exit\",\"code\":0,\"note\":\"naïve\"}".as_bytes(),
        ),
    ];

    // Relay terminal frames on the `term:` scope's SessionCipher.
    let mut host_cipher = SessionCipher::new_host(*relay_key);
    let mut phone_cipher = SessionCipher::new_mobile(*relay_key);
    let relay_frames = vec![
        relay_frame_vector(
            &mut host_cipher,
            1,
            "host_to_phone",
            RelayFrameKind::Output,
            4096,
            b"hello\r\n",
        ),
        relay_frame_vector(
            &mut host_cipher,
            1,
            "host_to_phone",
            RelayFrameKind::Snapshot,
            8192,
            b"\x1b[2J\x1b[Hprompt$ ",
        ),
        relay_frame_vector(
            &mut phone_cipher,
            0,
            "phone_to_host",
            RelayFrameKind::Input,
            0,
            b"ls -la\r",
        ),
        relay_frame_vector(
            &mut phone_cipher,
            0,
            "phone_to_host",
            RelayFrameKind::Control,
            0,
            br#"{"type":"resize","cols":120,"rows":40}"#,
        ),
    ];

    let document = json!({
        "_generated_by": concat!(
            "cargo test -p host-core -- writes_the_pq_test_vectors ",
            "(host-core pq::tests); do not hand-edit."
        ),
        "_spec": "docs/pq-wire-contract.md",
        "_encoding": "every *_b64 field is standard base64 with padding; strings are UTF-8",
        "inputs": {
            "mlkem_seed_b64": e.encode(seed),
            "mlkem_encaps_randomness_m_b64": e.encode(m),
            "initiator_x25519_private_b64": e.encode(initiator_scalar),
            "responder_x25519_private_b64": e.encode(responder_scalar),
            "salt_b64": e.encode(salt),
            "host_id": VECTOR_HOST_ID,
            "mobile_device_id": VECTOR_MOBILE_DEVICE_ID,
            "relay_scope_session_id": relay_scope,
            "terminal_session_id": VECTOR_TERMINAL_SESSION_ID,
            "channel_label": VECTOR_CHANNEL_LABEL,
            "n_psau_b64": e.encode(n_psau),
            "host_ed25519_private_b64": host_sk_b64,
            "host_ed25519_public_b64": host_pk_b64,
            "sig_nonce_b64": sig_nonce_b64,
            "sig_ts": VECTOR_SIG_TS,
            "sdp": VECTOR_SDP,
        },
        "exchange": {
            "kem": KEM_NAME,
            "initiator_x25519_public_b64": e.encode(x_i),
            "responder_x25519_public_b64": e.encode(x_r),
            "mlkem_ek_b64": e.encode(&ek),
            "mlkem_ek_hash_b64": e.encode(public.ek_hash),
            "mlkem_ct_b64": e.encode(&ct),
            "mlkem_ct_hash_b64": e.encode(public.ct_hash),
            "ss_kem_b64": e.encode(ss_kem),
            "ss_x_b64": e.encode(ss_x),
            "ikm_b64": e.encode(&ikm),
            "ikm_rule": "ss_kem || ss_x",
            "prk_b64": e.encode(*secret.prk),
            "prk_rule": "HKDF-Extract(SHA-256, salt, ikm)",
            "th_b64": e.encode(th),
            "th_rule": "SHA-256(X_i || X_r || SHA-256(ek) || SHA-256(ct))",
        },
        "relay_key": {
            "rule": "HKDF-Expand(prk, info, 32)",
            "info_rule": "\"thumbdesk-relay-v1\" || th || relay_scope_session_id",
            "info_b64": e.encode(relay_key_info(&th, &relay_scope)),
            "key_b64": e.encode(*relay_key),
        },
        "channel_key": {
            "rule": "HKDF-Expand(prk, info, 32)",
            "info_rule": "\"thumbdesk-dc-v1\" || th || u16be(len(label)) || label || n_psau",
            "info_b64": e.encode(channel_key_info(&th, VECTOR_CHANNEL_LABEL, &n_psau).unwrap()),
            "key_b64": e.encode(*channel_key),
        },
        "signed_payloads": {
            "hybrid_kex_response": signed(&kex_payload),
            "sdp_answer_v2": signed(&answer_payload),
            "sdp_offer_v2": signed(&offer_payload),
        },
        "pq_offer": pq_offer,
        "pq_answer": response.pq_answer(),
        "data_channel": {
            "aead": "ChaCha20-Poly1305 (IETF), key = channel_key, no AAD",
            "nonce_rule": "u32be(direction) || u64be(counter); 0 = phone->host, 1 = host->phone; each direction counts from 0",
            "plaintext_rule": "u8 kind || payload; kind 0x00 binary, 0x01 text (UTF-8)",
            "overhead_bytes": CHANNEL_SEAL_OVERHEAD,
            "messages": data_channel_messages,
        },
        "relay_terminal_frames": {
            "cipher": "SessionCipher: ChaCha20-Poly1305, key = relay_key.key_b64, nonce u32be(direction) || u64be(counter), no AAD",
            "plaintext_rule": "u8 kind || u16be(len(terminal_session_id)) || terminal_session_id || u64be(offset) || body",
            "kinds": { "1": "output", "2": "snapshot", "3": "input", "4": "control" },
            "frames": relay_frames,
        },
    });

    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/pq-test-vectors.json");
    let mut rendered = serde_json::to_string_pretty(&document).expect("render");
    rendered.push('\n');
    // Line endings aside (a Windows checkout), the committed file must be
    // exactly what this code generates: the other implementations test
    // against it, so a derivation change must not pass here unnoticed.
    let existing = std::fs::read_to_string(&path).map(|existing| existing.replace("\r\n", "\n"));
    if std::env::var_os("PQ_VECTORS_WRITE").is_some_and(|v| v == "1") {
        if existing.as_deref().ok() != Some(rendered.as_str()) {
            std::fs::create_dir_all(path.parent().expect("docs/")).expect("create docs/");
            std::fs::write(&path, &rendered).expect("write the vectors");
        }
    } else {
        match existing {
            Ok(existing) => assert!(
                existing == rendered,
                "docs/pq-test-vectors.json differs from what this code generates; \
                 if the change is intended, regenerate it with \
                 PQ_VECTORS_WRITE=1 cargo test -p host-core -- writes_the_pq_test_vectors"
            ),
            Err(err) => panic!(
                "cannot read docs/pq-test-vectors.json ({err}); generate it with \
                 PQ_VECTORS_WRITE=1 cargo test -p host-core -- writes_the_pq_test_vectors"
            ),
        }
    }

    // Prove the written file opens, so a broken fixture fails here.
    let written: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read back")).expect("json");
    let key: [u8; 32] = e
        .decode(written["channel_key"]["key_b64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let mut host_rx = ChannelOpener::new(&key, Side::Responder);
    let mut phone_rx = ChannelOpener::new(&key, Side::Initiator);
    for message in written["data_channel"]["messages"].as_array().unwrap() {
        let sealed = e.decode(message["message_b64"].as_str().unwrap()).unwrap();
        let opener = if message["direction"] == 0 {
            &mut host_rx
        } else {
            &mut phone_rx
        };
        let payload = e.decode(message["payload_b64"].as_str().unwrap()).unwrap();
        let expected = if message["kind"] == "text" {
            ChannelMessage::Text(String::from_utf8(payload).unwrap())
        } else {
            ChannelMessage::Binary(payload)
        };
        assert_eq!(opener.open(&sealed).unwrap(), expected);
    }
    let relay: [u8; 32] = e
        .decode(written["relay_key"]["key_b64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let mut host_rx = SessionCipher::new_host(relay);
    let mut phone_rx = SessionCipher::new_mobile(relay);
    for frame in written["relay_terminal_frames"]["frames"]
        .as_array()
        .unwrap()
    {
        let sealed: SealedRelayFrame = serde_json::from_value(frame["sealed"].clone()).unwrap();
        let kind = RelayFrameKind::from_byte(frame["kind_byte"].as_u64().unwrap() as u8).unwrap();
        let cipher = if frame["direction"] == 0 {
            &mut host_rx
        } else {
            &mut phone_rx
        };
        let opened = open_relay_frame(
            cipher,
            &sealed,
            frame["terminal_session_id"].as_str().unwrap(),
            frame["offset"].as_u64().unwrap(),
            &[kind],
        )
        .unwrap();
        assert_eq!(
            opened.body,
            e.decode(frame["body_b64"].as_str().unwrap()).unwrap()
        );
    }
    for (name, _) in written["signed_payloads"].as_object().unwrap() {
        let entry = &written["signed_payloads"][name];
        verify_b64(
            &host_pk_b64,
            entry["payload"].as_str().unwrap(),
            entry["sig_b64"].as_str().unwrap(),
            name,
        )
        .unwrap();
    }
}
