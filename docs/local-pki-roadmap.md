# Local PKI roadmap

SSL Gen manages local infrastructure Root CAs and TLS certificates through a Docker CLI and a loopback web UI. The goals below build on the shared file-backed stores, existing trust guide, expiry dashboard, and backup workflows. Complete Phase 1 before expanding issuance and deployment features.

## Phase 1 · Protect signing keys and existing stores

### 1. Keep passphrases out of responses, logs, and process arguments

- Make saved passphrase fields write-only. Return whether a secret is configured and support explicit replacement or removal.
- Prompt for the Root CA passphrase when issuing. Provide an explicit secret input for scripted runs. Pass secrets to OpenSSL through a dedicated file descriptor and use restrictive permissions from creation for any secret-bearing files.
- Require an explicit password for new PKCS#12 exports. Keep existing bundles readable with their existing passwords.

Acceptance: Generate with an encrypted Root CA from the CLI and UI. Verify that save, fetch, generation, and log responses omit passwords and that OpenSSL arguments contain no secret values.

### 2. Protect CA material and sensitive UI actions

- Reject CA and leaf artifact name collisions before any write or delete. Apply consistent path and symlink checks across issuance, deletion, import, and download.
- Keep the UI bound to loopback by default and enforce that boundary in the supported startup path. Require a local session for private-key access and destructive actions.

Acceptance: Normal issuance and leaf deletion preserve the CA certificate and key. Requests that fail name, path, or session validation leave the store intact.

### 3. Make issuance, renewal, and restore recoverable

- Stage each certificate and its artifacts as a set. Verify key and certificate pairs and issuer relationships before publishing. Coordinate CLI and UI writes with a shared store lock and support recovery after interrupted writes.
- Apply import conflict decisions to whole certificate sets. Make preview and apply agree, including when a set is renamed. Preserve existing committed artifacts if a restore fails.
- Write new encrypted backups in a versioned, authenticated format. Retain a reader for existing backups and keep public-only export as the default.

Acceptance: Verify that interrupted writes and competing operations preserve usable material. Restore existing archives, confirm renamed sets remain paired, and reject modified or incorrectly unlocked encrypted backups before writing files.

### 4. Verify chains and separate server bundles from trust anchors

- Verify issuer signatures and show chain validity, selected trust anchor, and hostname match as separate results.
- Offer a server bundle with the leaf and required intermediates, plus a separate Root CA download for trust installation. Document which file each deployment example uses and how existing full-chain consumers can migrate.

Acceptance: Distinguish two issuer certificates with the same subject. Cover expired certificates, missing intermediates, and hostname mismatches. Verify a deployment using the server bundle with the root installed separately.

## Phase 2 · Manage certificates across local infrastructure

### 5. Add renewal and deployment checks

- Add a CLI check that reports upcoming expiry and can compare a certificate on disk with the certificate a service presents.
- Preview a renewal, preserve SANs by default, and stage the replacement before deployment. Document how to keep the previous certificate and revert a failed rollout.

Acceptance: Identify a service still presenting the old certificate after renewal. Verify that a renewal preserves the requested SANs and that the previous deployment can be restored.

### 6. Support offline roots, intermediates, and CSR signing

- Allow stores containing only the public root. Support signing via an intermediate so the root private key can stay offline.
- Accept CSRs so services can generate and retain their own private keys. Show requested identities before signing and enforce the selected issuance policy.
- Document Root CA rotation, including trust distribution, reissuance, verification across clients, and removal of the retiring trust anchor.

Acceptance: Import an offline root's public certificate, issue a service certificate from a CSR using its intermediate, and verify the resulting chain. Walk through a rotation with both trust anchors installed during the transition.
