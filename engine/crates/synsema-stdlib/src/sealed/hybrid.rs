//! Experimental receipt v2 suite. HPKE delegates X-Wing and the key schedule to its provider.

use super::{b64url_encode, pack_plaintext, parse_auditor_key, unpack_plaintext, HYBRID_ENC_BYTES};
use hpke_pq::{
    aead::AesGcm256, kdf::HkdfSha256, kem::XWingRejectNonContrib as XWing, Deserializable,
    Kem as _, OpModeR, OpModeS, Serializable,
};
use zeroize::{Zeroize, Zeroizing};

pub(super) const INFO: &[u8] = b"synsema-receipt-v2";
type PublicKey = <XWing as hpke_pq::Kem>::PublicKey;
type PrivateKey = <XWing as hpke_pq::Kem>::PrivateKey;
type EncappedKey = <XWing as hpke_pq::Kem>::EncappedKey;

pub(super) fn validate_public(bytes: &[u8]) -> Result<(), String> {
    PublicKey::from_bytes(bytes).map_err(|_| "the auditor key is not a valid X-Wing public key")?;
    // X-Wing serializes the X25519 public component in its final 32 bytes.
    parse_auditor_key(&b64url_encode(&bytes[bytes.len() - 32..]))
        .map_err(|_| "the X-Wing auditor key has an invalid X25519 component".to_string())?;
    Ok(())
}

pub(super) fn keypair() -> (String, String) {
    let (private, public) = XWing::gen_keypair();
    let mut private = private.to_bytes();
    let encoded_private = format!("v2:{}", b64url_encode(&private));
    private[..].zeroize();
    (
        encoded_private,
        format!("v2:{}", b64url_encode(&public.to_bytes())),
    )
}

pub(super) fn seal(key: &[u8], content: &[u8], size: usize, aad: &[u8]) -> Result<Vec<u8>, String> {
    let key = PublicKey::from_bytes(key)
        .map_err(|_| "the auditor key is not a valid X-Wing public key")?;
    let plaintext = Zeroizing::new(pack_plaintext(content, size)?);
    let (enc, mut ct) = hpke_pq::single_shot_seal::<AesGcm256, HkdfSha256, XWing>(
        &OpModeS::Base,
        &key,
        INFO,
        &plaintext,
        aad,
    )
    .map_err(|e| format!("sealing the hybrid receipt failed: {e:?}"))?;
    let mut envelope = Vec::with_capacity(HYBRID_ENC_BYTES + ct.len());
    envelope.extend_from_slice(&enc.to_bytes());
    envelope.append(&mut ct);
    Ok(envelope)
}

pub(super) fn open(
    key: &[u8],
    expected_public: &str,
    envelope: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    let key = PrivateKey::from_bytes(key)
        .map_err(|_| "the X-Wing auditor private key must be 32 bytes")?;
    if b64url_encode(&XWing::sk_to_pk(&key).to_bytes()) != expected_public {
        return Err("the hybrid receipt names a different auditor public key".to_string());
    }
    let (enc, ct) = envelope
        .split_at_checked(HYBRID_ENC_BYTES)
        .ok_or("hybrid envelope too short")?;
    let enc = EncappedKey::from_bytes(enc).map_err(|_| "malformed hybrid encapsulated key")?;
    let plaintext = Zeroizing::new(
        hpke_pq::single_shot_open::<AesGcm256, HkdfSha256, XWing>(
            &OpModeR::Base, &key, &enc, INFO, ct, aad,
        ).map_err(|_| "the hybrid envelope does not open with this key (wrong key, or the envelope or header was changed)")?,
    );
    unpack_plaintext(&plaintext)
}
