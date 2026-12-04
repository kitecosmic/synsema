//! ML-DSA signing for sealed receipt identities.

use super::{b64url_decode, b64url_encode};
use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use zeroize::Zeroizing;

const KEY_PREFIX: &str = "mldsa65:";
const PUBLIC_BYTES: usize = 1952;

pub(crate) struct Signer(PqdsaKeyPair);

impl Signer {
    pub(crate) fn generate() -> Result<Self, String> {
        PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
            .map(Self)
            .map_err(|_| "ML-DSA receipt key generation failed".to_string())
    }
    pub(super) fn from_file(file: &std::ffi::OsStr) -> Result<Self, String> {
        let text = Zeroizing::new(
            std::fs::read_to_string(file)
                .map_err(|e| format!("cannot read SYNSEMA_RECEIPT_SIGNER_KEY_FILE: {e}"))?,
        );
        Self::parse(&text)
    }

    pub(super) fn parse(text: &str) -> Result<Self, String> {
        let pkcs8 = text
            .trim()
            .strip_prefix(KEY_PREFIX)
            .ok_or("the receipt signing key needs the mldsa65: prefix")?;
        let pkcs8 = Zeroizing::new(
            b64url_decode(pkcs8).map_err(|_| "the receipt signing key is not base64url")?,
        );
        PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &pkcs8)
            .map(Self)
            .map_err(|_| "the receipt signing key is not ML-DSA-65 PKCS#8".to_string())
    }

    pub(crate) fn public(&self) -> String {
        format!(
            "{KEY_PREFIX}{}",
            b64url_encode(self.0.public_key().as_ref())
        )
    }

    pub(super) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        let mut signature = vec![0; ML_DSA_65_SIGNING.signature_len()];
        let len = self
            .0
            .sign(message, &mut signature)
            .map_err(|_| "ML-DSA receipt signing failed".to_string())?;
        signature.truncate(len);
        Ok(signature)
    }
}

pub(super) fn keypair() -> Result<(Zeroizing<String>, String), String> {
    let pair = Signer::generate()?;
    let private = pair
        .0
        .to_pkcs8v1()
        .map_err(|_| "ML-DSA receipt key encoding failed")?;
    Ok((
        Zeroizing::new(format!("{KEY_PREFIX}{}", b64url_encode(private.as_ref()))),
        pair.public(),
    ))
}

pub(super) fn verify(public: &str, message: &[u8], signature: &str) -> Result<(), String> {
    let public = public
        .strip_prefix(KEY_PREFIX)
        .filter(|key| key.len() == (PUBLIC_BYTES * 4).div_ceil(3))
        .ok_or("invalid ML-DSA receipt public key")?;
    let public = b64url_decode(public).map_err(|_| "invalid ML-DSA receipt public key")?;
    if signature.len() != (ML_DSA_65_SIGNING.signature_len() * 4).div_ceil(3) {
        return Err("invalid ML-DSA receipt signature length".to_string());
    }
    let signature =
        b64url_decode(signature).map_err(|_| "invalid ML-DSA receipt signature encoding")?;
    UnparsedPublicKey::new(&ML_DSA_65, &public)
        .verify(message, &signature)
        .map_err(|_| "the ML-DSA receipt signature does not verify".to_string())
}
