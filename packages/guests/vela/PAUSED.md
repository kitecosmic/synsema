# Vela adapter status

Paused on 2026-12-17. Mid-2027 is a tentative review date. Reactivation
depends on the published host contract and successful compatibility tests.

The adapter, example apps, client, verifier, build tools, lockfiles and probes
remain in the repository. New releases omit `synsema-vela-guest.wasm` and
its SHA-256 file. For an existing deployment, use the exact historical tag
and verify the signed provenance and pinned hash before using the artifact.
Do not substitute a generic WASM binary for the Vela guest.

The [attested service](../../attested/README.md), generic WASM targets,
chain clients, labels and attestation verifiers remain independent of this
adapter. Their release process continues.

## Reconnection checklist

1. Compare the published executor ABI, import list, limits, request formats,
   encryption, attestation and output policy against this snapshot. Check
   deployed clients before changing formats or key handling.
2. Reconcile the guest and stub locks with the current engine. Run the
   [manual workflow](../../../.github/workflows/vela.yml) from Actions once
   it is on the default branch. It audits the locks and exercises the native
   apps, WASI stub, Node and both Wasmtime probes without publishing.
3. Validate on a compatible test network, including private inputs, denied
   outputs, return values, logs and client verification. Recheck any new
   imports before admitting them.
4. Restore automated tests, the differential oracle root and program load
   coverage. Review the release steps at commit
   `026a5e24b69b0cb652fdbac21fee9d1f371d6565` using
   `git show 026a5e2:.github/workflows/release.yml`. Port only the guest
   build, probes, hash comparison, provenance and publication steps to the
   current workflow. Check a trial build before resuming distribution.
