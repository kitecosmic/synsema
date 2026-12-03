# Post-quantum agent credentials

`credentials.syn` is an importable Synsema module. It assembles and verifies a detached JWS using ML-DSA-65. The signing application holds the private key and calls the native signing builtin. The verifying application obtains the expected issuer and public key from its trust store.

Build and test from the repository root.

```sh
cargo build --manifest-path engine/Cargo.toml -p synsema-cli --features post-quantum
engine/target/debug/synsema test examples/post_quantum_agents/credentials.test.syn
```

On Windows, run the end-to-end demo with `pwsh -NoProfile -File examples/post_quantum_agents/demo.ps1`. It creates local test certificates, runs an HTTPS/WSS listener, and verifies a signed request. It also exercises replay rejection and a classical TLS client against the strict listener.

Before accepting a request, the receiver looks up the pending challenge in its own store and builds the request map from the received method, target and digest of the actual body. Pass the current time and a callback to `accept_request`. After successful signature verification, the callback must atomically confirm and consume that exact, still-pending challenge. Use a unique, cryptographically random nonce and a short expiration for each challenge.

On both agents, set the host environment variable `SYNSEMA_TLS_KX=require-hybrid` to require TLS 1.3 and `X25519MLKEM768` on their Synsema HTTPS connections. Set `SYNSEMA_TLS_LOG_NEGOTIATION=1` to see what was negotiated. Configure ordinary TLS certificates and trust roots for the transport. The detached JWS authenticates the request at the application layer.
