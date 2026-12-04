//! Host policy for Synsema-owned TLS connections.

use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, CommonState, ConfigBuilder, ServerConfig, WantsVerifier};
use std::sync::Arc;

static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Policy {
    Classic,
    PreferHybrid,
    RequireHybrid,
    RequireMlDsa,
}

impl Policy {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "" | "classic" => Ok(Self::Classic),
            "prefer-hybrid" => Ok(Self::PreferHybrid),
            "require-hybrid" => Ok(Self::RequireHybrid),
            _ => Err("SYNSEMA_TLS_KX must be classic, prefer-hybrid or require-hybrid".to_string()),
        }
    }

    fn from_env() -> Result<Self, String> {
        use std::env::VarError;
        let kx = match std::env::var("SYNSEMA_TLS_KX") {
            Ok(value) => Self::parse(&value),
            Err(VarError::NotPresent) => Ok(Self::Classic),
            Err(VarError::NotUnicode(_)) => Err("SYNSEMA_TLS_KX must be valid UTF-8".to_string()),
        }?;
        match std::env::var("SYNSEMA_TLS_AUTH") {
            Err(VarError::NotPresent) => Ok(kx),
            Ok(value) if value.is_empty() || value == "default" => Ok(kx),
            Ok(value) if value == "require-ml-dsa" => Ok(Self::RequireMlDsa),
            _ => Err("SYNSEMA_TLS_AUTH must be default or require-ml-dsa".to_string()),
        }
    }

    fn requires_hybrid(self) -> bool {
        matches!(self, Self::RequireHybrid | Self::RequireMlDsa)
    }

    fn provider(self) -> Result<Arc<CryptoProvider>, String> {
        let provider = rustls::crypto::ring::default_provider();
        if self == Self::Classic {
            return Ok(Arc::new(provider));
        }
        #[cfg(feature = "post-quantum")]
        {
            use rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
            let mut provider = provider;
            if self.requires_hybrid() {
                provider.kx_groups.clear();
                provider
                    .cipher_suites
                    .retain(|suite| suite.tls13().is_some());
            }
            provider.kx_groups.insert(0, X25519MLKEM768);
            if self == Self::RequireMlDsa {
                mldsa::configure(&mut provider);
            }
            Ok(Arc::new(provider))
        }
        #[cfg(not(feature = "post-quantum"))]
        Err("the TLS policy requires a build with the post-quantum feature".to_string())
    }

    fn versions(self) -> &'static [&'static rustls::SupportedProtocolVersion] {
        if self.requires_hybrid() {
            TLS13_ONLY
        } else {
            rustls::DEFAULT_VERSIONS
        }
    }

    fn client(self) -> Result<ConfigBuilder<ClientConfig, WantsVerifier>, String> {
        ClientConfig::builder_with_provider(self.provider()?)
            .with_protocol_versions(self.versions())
            .map_err(|e| format!("TLS config error: {e}"))
    }

    fn server(self) -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, String> {
        ServerConfig::builder_with_provider(self.provider()?)
            .with_protocol_versions(self.versions())
            .map_err(|e| format!("TLS config error: {e}"))
    }
}

pub(crate) fn client_builder() -> Result<ConfigBuilder<ClientConfig, WantsVerifier>, String> {
    Policy::from_env()?.client()
}

pub(crate) fn server_builder() -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, String> {
    Policy::from_env()?.server()
}

pub(crate) fn check_server_certificate_chain(
    certs: &[rustls::pki_types::CertificateDer<'_>],
) -> Result<(), String> {
    if Policy::from_env()? == Policy::RequireMlDsa {
        for cert in certs {
            use x509_parser::prelude::FromDer;
            let (_, cert) = x509_parser::certificate::X509Certificate::from_der(cert.as_ref())
                .map_err(|_| "the configured TLS certificate is not valid X.509")?;
            match cert.signature_algorithm.algorithm.to_id_string().as_str() {
                // RFC 9881 (id-ml-dsa-44, id-ml-dsa-65, id-ml-dsa-87).
                "2.16.840.1.101.3.4.3.17"
                | "2.16.840.1.101.3.4.3.18"
                | "2.16.840.1.101.3.4.3.19" => {}
                _ => {
                    return Err(
                        "SYNSEMA_TLS_AUTH=require-ml-dsa needs an ML-DSA-signed certificate chain"
                            .to_string(),
                    )
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn managed_server_builder() -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, String>
{
    let policy = Policy::from_env()?;
    if policy == Policy::RequireMlDsa {
        return Err("SYNSEMA_TLS_AUTH=require-ml-dsa needs manually supplied ML-DSA certificates; tls auto is unavailable".to_string());
    }
    policy.server()
}

#[cfg(feature = "post-quantum")]
mod mldsa {
    use rustls::crypto::{CryptoProvider, KeyProvider, WebPkiSupportedAlgorithms};
    use rustls::pki_types::{PrivateKeyDer, SignatureVerificationAlgorithm};
    use rustls::sign::SigningKey;
    use rustls::{Error, SignatureScheme};
    use std::sync::{Arc, OnceLock};

    const SCHEMES: &[SignatureScheme] = &[
        SignatureScheme::ML_DSA_65,
        SignatureScheme::ML_DSA_87,
        SignatureScheme::ML_DSA_44,
    ];
    type Algorithm = &'static dyn SignatureVerificationAlgorithm;
    type Mapping = (SignatureScheme, &'static [Algorithm]);
    static ALGORITHMS: OnceLock<(Vec<Algorithm>, Vec<Mapping>)> = OnceLock::new();

    pub(super) fn configure(provider: &mut CryptoProvider) {
        let (all, mapping) = ALGORITHMS.get_or_init(|| {
            let aws =
                rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
            let mapping: Vec<_> = SCHEMES
                .iter()
                .filter_map(|scheme| aws.mapping.iter().find(|entry| entry.0 == *scheme).copied())
                .collect();
            let all = mapping
                .iter()
                .flat_map(|entry| entry.1.iter().copied())
                .collect();
            (all, mapping)
        });
        provider.signature_verification_algorithms = WebPkiSupportedAlgorithms { all, mapping };
        provider.key_provider = &MlDsaKeys;
    }

    #[derive(Debug)]
    struct MlDsaKeys;

    impl KeyProvider for MlDsaKeys {
        fn load_private_key(
            &self,
            key: PrivateKeyDer<'static>,
        ) -> Result<Arc<dyn SigningKey>, Error> {
            let key = rustls::crypto::aws_lc_rs::default_provider()
                .key_provider
                .load_private_key(key)?;
            if key.choose_scheme(SCHEMES).is_none() {
                return Err(Error::General(
                    "SYNSEMA_TLS_AUTH=require-ml-dsa needs an ML-DSA private key".to_string(),
                ));
            }
            Ok(key)
        }
    }
}

/// Validation of ownership via ACME TLS-ALPN-01 has its own handshake and serves no HTTP.
pub(crate) fn acme_challenge_builder() -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, String>
{
    Policy::Classic.server()
}

/// Third-party DB and ACME clients may rely on rustls's implicit process provider.
/// Keep their default selectable when ring and aws-lc-rs are both compiled in.
#[cfg(feature = "post-quantum")]
pub(crate) fn install_legacy_default() {
    if CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}

pub(crate) fn report_negotiated(role: &str, conn: &CommonState) {
    if std::env::var("SYNSEMA_TLS_LOG_NEGOTIATION").as_deref() != Ok("1") {
        return;
    }
    if let (Some(version), Some(group)) = (
        conn.protocol_version(),
        conn.negotiated_key_exchange_group(),
    ) {
        eprintln!("[TLS {role}] {version:?} {:?}", group.name());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_names_are_explicit() {
        assert_eq!(Policy::parse("").unwrap(), Policy::Classic);
        assert_eq!(
            Policy::parse("prefer-hybrid").unwrap(),
            Policy::PreferHybrid
        );
        assert_eq!(
            Policy::parse("require-hybrid").unwrap(),
            Policy::RequireHybrid
        );
        assert!(Policy::parse("required").is_err());
    }

    #[cfg(feature = "post-quantum")]
    fn handshake(
        client: Policy,
        server: Policy,
    ) -> Result<(rustls::ProtocolVersion, rustls::NamedGroup), rustls::Error> {
        use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
        use rustls::{ClientConnection, RootCertStore, ServerConnection};

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let client_config = client
            .client()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_config = server
            .server()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
            )
            .unwrap();
        let mut client = ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("localhost").unwrap(),
        )?;
        let mut server = ServerConnection::new(Arc::new(server_config))?;
        for _ in 0..12 {
            let mut wire = Vec::new();
            client.write_tls(&mut wire).unwrap();
            if !wire.is_empty() {
                server.read_tls(&mut wire.as_slice()).unwrap();
                server.process_new_packets()?;
            }
            wire.clear();
            server.write_tls(&mut wire).unwrap();
            if !wire.is_empty() {
                client.read_tls(&mut wire.as_slice()).unwrap();
                client.process_new_packets()?;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                let group = client.negotiated_key_exchange_group().unwrap().name();
                assert_eq!(
                    group,
                    server.negotiated_key_exchange_group().unwrap().name()
                );
                return Ok((client.protocol_version().unwrap(), group));
            }
        }
        panic!("TLS handshake did not finish");
    }

    #[test]
    #[cfg(feature = "post-quantum")]
    fn negotiated_group_and_strict_rejection_in_both_roles() {
        use rustls::{NamedGroup, ProtocolVersion};
        use Policy::{Classic, PreferHybrid, RequireHybrid};
        let hybrid = (ProtocolVersion::TLSv1_3, NamedGroup::X25519MLKEM768);
        assert_eq!(handshake(PreferHybrid, PreferHybrid).unwrap(), hybrid);
        assert_eq!(handshake(RequireHybrid, PreferHybrid).unwrap(), hybrid);
        assert_eq!(handshake(PreferHybrid, RequireHybrid).unwrap(), hybrid);
        assert_eq!(
            handshake(PreferHybrid, Classic).unwrap().1,
            NamedGroup::X25519
        );
        assert_eq!(
            handshake(Classic, PreferHybrid).unwrap().1,
            NamedGroup::X25519
        );
        assert!(handshake(RequireHybrid, Classic).is_err());
        assert!(handshake(Classic, RequireHybrid).is_err());
    }

    #[test]
    #[cfg(feature = "post-quantum")]
    fn require_ml_dsa_advertises_only_post_quantum_signatures_and_rejects_classic_keys() {
        use rustls::{NamedGroup, SignatureScheme};
        let provider = Policy::RequireMlDsa.provider().unwrap();
        let groups: Vec<_> = provider
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(groups, [NamedGroup::X25519MLKEM768]);
        let algorithms = provider.signature_verification_algorithms;
        assert_eq!(
            algorithms.supported_schemes(),
            [
                SignatureScheme::ML_DSA_65,
                SignatureScheme::ML_DSA_87,
                SignatureScheme::ML_DSA_44,
            ]
        );
        assert_eq!(algorithms.all.len(), 3);

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into();
        let error = provider.key_provider.load_private_key(key).unwrap_err();
        assert!(error.to_string().contains("needs an ML-DSA private key"));
        assert!(handshake(Policy::RequireMlDsa, Policy::RequireHybrid).is_err());
    }

    #[test]
    #[cfg(not(feature = "post-quantum"))]
    fn unavailable_policy_fails_when_configured() {
        assert!(Policy::RequireHybrid.client().is_err());
        assert!(Policy::PreferHybrid.server().is_err());
        assert!(Policy::RequireMlDsa.server().is_err());
    }
}
