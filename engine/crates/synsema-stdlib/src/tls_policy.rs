//! Host policy for Synsema-owned TLS connections. Certificate authentication keeps its
//! existing provider; the opt-in AWS-LC group changes key establishment only.

use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, CommonState, ConfigBuilder, ServerConfig, WantsVerifier};
use std::sync::Arc;

static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Policy {
    Classic,
    PreferHybrid,
    RequireHybrid,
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
        match std::env::var("SYNSEMA_TLS_KX") {
            Ok(value) => Self::parse(&value),
            Err(VarError::NotPresent) => Ok(Self::Classic),
            Err(VarError::NotUnicode(_)) => Err("SYNSEMA_TLS_KX must be valid UTF-8".to_string()),
        }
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
            if self == Self::RequireHybrid {
                provider.kx_groups.clear();
                provider
                    .cipher_suites
                    .retain(|suite| suite.tls13().is_some());
            }
            provider.kx_groups.insert(0, X25519MLKEM768);
            Ok(Arc::new(provider))
        }
        #[cfg(not(feature = "post-quantum"))]
        Err("SYNSEMA_TLS_KX requests hybrid TLS; rebuild with the post-quantum feature".to_string())
    }

    fn versions(self) -> &'static [&'static rustls::SupportedProtocolVersion] {
        if self == Self::RequireHybrid {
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
    #[cfg(not(feature = "post-quantum"))]
    fn unavailable_policy_fails_when_configured() {
        assert!(Policy::RequireHybrid.client().is_err());
        assert!(Policy::PreferHybrid.server().is_err());
    }
}
