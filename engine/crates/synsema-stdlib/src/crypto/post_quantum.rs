//! Native FIPS 203/204 primitives. Protocol and credential formats are built in Synsema.

use super::{err, require_random};
use aws_lc_rs::kem::{DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use std::cell::RefCell;
use std::rc::Rc;
use synsema_capabilities::model::CapabilitySet;
use synsema_core::interpreter::{Control, Interpreter};
use synsema_core::secret::SecretInner;
use synsema_core::tokens::SourceLocation;
use synsema_core::types::{syn_bytes, syn_map, syn_secret_bytes, SynMap, SynValue};

const KEM_KEY: &str = "ml_kem_768_keypair.private";
const KEM_SECRET: &str = "ml_kem_768.shared_secret";
const DSA_KEY: &str = "ml_dsa_65_keypair.private";

fn public_bytes<'a>(value: &'a SynValue, operation: &str, arg: &str) -> Result<&'a [u8], Control> {
    match value {
        SynValue::Bytes(bytes) => Ok(bytes),
        _ => Err(err(format!("{operation}: {arg} must be bytes"))),
    }
}

fn private_secret<'a>(value: &'a SynValue, operation: &str) -> Result<&'a SecretInner, Control> {
    match value {
        SynValue::Secret(secret) => Ok(secret),
        _ => Err(err(format!(
            "{operation}: the private key must be a secret"
        ))),
    }
}

fn keypair(name: &str, private: &[u8], public: &[u8]) -> SynValue {
    let mut pair = SynMap::new();
    pair.insert("private", syn_secret_bytes(name, private.to_vec()));
    pair.insert("public", syn_bytes(public));
    syn_map(pair)
}

fn kem_keypair(caps: &Rc<RefCell<CapabilitySet>>) -> Result<SynValue, Control> {
    const F: &str = "ml_kem_768_keypair";
    require_random(caps, F)?;
    let private = DecapsulationKey::generate(&ML_KEM_768)
        .map_err(|_| err(format!("{F}: key generation failed")))?;
    let public = private
        .encapsulation_key()
        .and_then(|key| key.key_bytes())
        .map_err(|_| err(format!("{F}: public key encoding failed")))?;
    let private = private
        .key_bytes()
        .map_err(|_| err(format!("{F}: private key encoding failed")))?;
    Ok(keypair(KEM_KEY, private.as_ref(), public.as_ref()))
}

fn encapsulate(caps: &Rc<RefCell<CapabilitySet>>, key: &SynValue) -> Result<SynValue, Control> {
    const F: &str = "ml_kem_768_encapsulate";
    require_random(caps, F)?;
    let key = public_bytes(key, F, "the public key")?;
    let key = EncapsulationKey::new(&ML_KEM_768, key)
        .map_err(|_| err(format!("{F}: invalid ML-KEM-768 public key")))?;
    let (ciphertext, shared) = key
        .encapsulate()
        .map_err(|_| err(format!("{F}: encapsulation failed")))?;
    let mut result = SynMap::new();
    result.insert("ciphertext", syn_bytes(ciphertext.as_ref()));
    result.insert(
        "shared_secret",
        syn_secret_bytes(KEM_SECRET, shared.as_ref().to_vec()),
    );
    Ok(syn_map(result))
}

fn decapsulate(key: &SynValue, ciphertext: &SynValue) -> Result<SynValue, Control> {
    const F: &str = "ml_kem_768_decapsulate";
    let key = private_secret(key, F)?
        .expose_bytes_checked(F)
        .map_err(err)?;
    let ciphertext = public_bytes(ciphertext, F, "the ciphertext")?;
    let key = DecapsulationKey::new(&ML_KEM_768, key)
        .map_err(|_| err(format!("{F}: invalid ML-KEM-768 private key")))?;
    let shared = key.decapsulate(ciphertext.into()).map_err(|_| {
        err(format!(
            "{F}: invalid ML-KEM-768 ciphertext length or decapsulation failed"
        ))
    })?;
    Ok(syn_secret_bytes(KEM_SECRET, shared.as_ref().to_vec()))
}

fn dsa_keypair(caps: &Rc<RefCell<CapabilitySet>>) -> Result<SynValue, Control> {
    const F: &str = "ml_dsa_65_keypair";
    require_random(caps, F)?;
    let pair = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
        .map_err(|_| err(format!("{F}: key generation failed")))?;
    let private = pair
        .to_pkcs8v1()
        .map_err(|_| err(format!("{F}: private key encoding failed")))?;
    Ok(keypair(
        DSA_KEY,
        private.as_ref(),
        pair.public_key().as_ref(),
    ))
}

fn sign(
    caps: &Rc<RefCell<CapabilitySet>>,
    key: &SynValue,
    message: &SynValue,
    loc: &SourceLocation,
) -> Result<SynValue, Control> {
    const F: &str = "ml_dsa_65_sign";
    let message = public_bytes(message, F, "the message")?;
    let secret = private_secret(key, F)?;
    let key = secret.expose_bytes_checked(F).map_err(err)?;
    require_random(caps, F)?;
    crate::blockchain::gate_and_audit(caps, secret.name(), "ML-DSA-65", loc)?;
    let key = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, key)
        .map_err(|_| err(format!("{F}: invalid ML-DSA-65 PKCS#8 private key")))?;
    let mut signature = vec![0; ML_DSA_65_SIGNING.signature_len()];
    let len = key
        .sign(message, &mut signature)
        .map_err(|_| err(format!("{F}: signing failed")))?;
    signature.truncate(len);
    Ok(syn_bytes(signature))
}

fn verify(key: &SynValue, message: &SynValue, signature: &SynValue) -> Result<SynValue, Control> {
    const F: &str = "ml_dsa_65_verify";
    let key = public_bytes(key, F, "the public key")?;
    let message = public_bytes(message, F, "the message")?;
    let signature = public_bytes(signature, F, "the signature")?;
    let valid = UnparsedPublicKey::new(&ML_DSA_65, key)
        .verify(message, signature)
        .is_ok();
    Ok(SynValue::Bool(valid))
}

pub(super) fn register(interp: &Interpreter, caps: &Rc<RefCell<CapabilitySet>>) {
    let random = caps.clone();
    interp.register_builtin(
        "ml_kem_768_keypair",
        0,
        Rc::new(move |_, _, _| kem_keypair(&random)),
    );
    let random = caps.clone();
    interp.register_builtin(
        "ml_kem_768_encapsulate",
        1,
        Rc::new(move |_, args, _| encapsulate(&random, &args[0])),
    );
    interp.register_builtin(
        "ml_kem_768_decapsulate",
        2,
        Rc::new(|_, args, _| decapsulate(&args[0], &args[1])),
    );
    let random = caps.clone();
    interp.register_builtin(
        "ml_dsa_65_keypair",
        0,
        Rc::new(move |_, _, _| dsa_keypair(&random)),
    );
    let signing = caps.clone();
    interp.register_builtin(
        "ml_dsa_65_sign",
        2,
        Rc::new(move |_, args, loc| sign(&signing, &args[0], &args[1], loc)),
    );
    interp.register_builtin(
        "ml_dsa_65_verify",
        3,
        Rc::new(|_, args, _| verify(&args[0], &args[1], &args[2])),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use synsema_capabilities::model::{Capability, CapabilityType};

    fn with_random() -> Rc<RefCell<CapabilitySet>> {
        let mut caps = CapabilitySet::new("post-quantum-test");
        caps.grant(Capability::new(CapabilityType::Random, None));
        Rc::new(RefCell::new(caps))
    }

    fn ok(value: Result<SynValue, Control>) -> SynValue {
        match value {
            Ok(value) => value,
            Err(Control::Error(error)) => panic!("{error}"),
            _ => panic!("unexpected control flow"),
        }
    }

    #[test]
    fn kem_round_trip_and_implicit_rejection() {
        let caps = with_random();
        let SynValue::Map(pair) = ok(kem_keypair(&caps)) else {
            panic!("expected keypair")
        };
        let pair = pair.borrow();
        let private = pair.get("private").unwrap();
        let SynValue::Map(sent) = ok(encapsulate(&caps, pair.get("public").unwrap())) else {
            panic!("expected encapsulation")
        };
        let sent = sent.borrow();
        let ciphertext = sent.get("ciphertext").unwrap();
        let expected = sent.get("shared_secret").unwrap();
        let opened = ok(decapsulate(private, ciphertext));
        let bytes = |value: &SynValue| {
            private_secret(value, "test")
                .unwrap_or_else(|_| panic!("expected secret"))
                .expose_bytes()
                .to_vec()
        };
        assert_eq!(bytes(&opened), bytes(expected));
        let mut tampered = public_bytes(ciphertext, "test", "ciphertext")
            .map_err(|_| ())
            .unwrap()
            .to_vec();
        tampered[0] ^= 1;
        let rejected = ok(decapsulate(private, &syn_bytes(tampered)));
        assert_ne!(bytes(&rejected), bytes(expected));
        assert!(decapsulate(private, &syn_bytes(vec![0; 8])).is_err());
    }

    #[test]
    fn verifies_mldsa_and_signing_checks_capability() {
        let caps = with_random();
        let SynValue::Map(pair) = ok(dsa_keypair(&caps)) else {
            panic!("expected keypair")
        };
        let pair = pair.borrow();
        let public = pair.get("public").unwrap();
        let private = pair.get("private").unwrap();
        let loc = SourceLocation {
            file: "post_quantum_test".into(),
            line: 1,
            column: 1,
            offset: 0,
        };
        let message = syn_bytes(&b"agent request"[..]);
        assert!(sign(&caps, private, &message, &loc).is_err());

        let key = private_secret(private, "test").map_err(|_| ()).unwrap();
        let pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, key.expose_bytes()).unwrap();
        let mut sig = vec![0; ML_DSA_65_SIGNING.signature_len()];
        pair.sign(b"agent request", &mut sig).unwrap();
        let sig = syn_bytes(sig);
        assert!(matches!(
            ok(verify(public, &message, &sig)),
            SynValue::Bool(true)
        ));
        assert!(matches!(
            ok(verify(public, &syn_bytes(&b"other request"[..]), &sig)),
            SynValue::Bool(false)
        ));
    }
}
