# MnemoCA

**An open-source, post-quantum-ready certificate authority in Go.**

MnemoCA is a small, opinionated CA built for the ML-DSA era of machine
identity: pure and hybrid post-quantum certificate issuance, ACME for
Kubernetes, pluggable signing backends, a tamper-evident signed audit log,
and first-class multi-tenancy — one CA instance, many certificate tenants.

Built by [MnemoShare](https://mnemoshare.com) as the certificate backbone of
its secure MFT platform, and released under Apache-2.0 for anyone who needs a
PQC-capable CA they can actually read.

## Why

NIST finalized the post-quantum signature standard **ML-DSA (FIPS 204)** in
2024 and its X.509 profile (**RFC 9881**) in 2025. Long-lived machine
identities — hardware-bound mTLS client certificates, service mesh identities,
device enrollments — need quantum-resistant signatures *now*, not when the
incumbent CA stacks get around to it. MnemoCA is deliberately minimal:
~an afternoon to read the issuance path end to end.

## Features

- **Pure ML-DSA issuance** — ML-DSA-44/65/87 certificates, CSRs, and CRLs per
  RFC 9881 (FIPS 204).
- **Hybrid issuance** — parallel classical + ML-DSA chains from a paired root
  (works with every deployed TLS stack), plus experimental composite
  certificates per draft-ietf-lamps-pq-composite-sigs-19 behind
  `--experimental-composite`.
- **Classical issuance** — ECDSA P-256/P-384 and Ed25519, byte-identical to
  Go's crypto/x509.
- **ACME (RFC 8555)** — the subset cert-manager needs: http-01, dns-01,
  External Account Binding; per-tenant directories.
- **Multi-tenant** — every tenant gets its own issuing CA, serial space, and
  CRL under a shared (or dedicated) root.
- **Pluggable signing** — one small `Backend` interface; encrypted software
  keys built in, PKCS#11/KMS plug points defined.
- **Signed audit log** — append-only hash chain, every record signed with a
  dedicated ML-DSA-65 key, offline-verifiable with just the public key.
- **CLI + REST API** — everything scriptable; JSON API for integration.

## Quick start

```bash
go install github.com/mnemoshare/mnemoca/cmd/mnemoca@latest

export MNEMOCA_PASSPHRASE=change-me

# Hybrid root: ML-DSA-87 primary + ECDSA P-384 pair
mnemoca init --alg ml-dsa-87 --pair-alg ecdsa-p384 --name "My Root"

# A tenant with its own issuing CA on both chains
mnemoca tenant create prod --hybrid

# Issue: generate an ML-DSA-65 key, CSR, and certificate
mnemoca keygen --alg ml-dsa-65 -o svc.key
mnemoca csr --key svc.key --cn svc.internal --dns svc.internal -o svc.csr
mnemoca issue --tenant prod --csr svc.csr -o svc.pem

mnemoca inspect svc.pem
mnemoca audit verify

# Serve the REST API + ACME
mnemoca serve --listen :8443 --external-url https://ca.example.com

# First start (embedded store): the operator API key is written to
# ./mnemoca-data/bootstrap-api-key (mode 0600) -- never to the logs.
export MNEMOCA_API_KEY=$(cat mnemoca-data/bootstrap-api-key)
```

### Operator API key

On first start with no API keys, `serve` creates the initial operator key:

- **`MNEMOCA_BOOTSTRAP_API_KEY_FILE`** (or `--bootstrap-api-key-file`) names a
  file holding the key; it is adopted and stored hashed. The format is
  `mnemoca_<16 lowercase hex>_<64 lowercase hex>`, for example
  `printf 'mnemoca_%s_%s' $(openssl rand -hex 8) $(openssl rand -hex 32)`.
  A malformed key fails startup.
- **Unset, `--db bolt`:** a random key is minted into
  `<data-dir>/bootstrap-api-key` with mode 0600.
- **Unset, `--db mongo`:** startup fails. Replicas cannot safely share a
  locally written file, so the key must be supplied.

The key is never written to stdout or stderr. Concurrent replicas on an empty
shared store create exactly one bootstrap key. The file is only consulted when
the store has no API keys; otherwise the server logs a warning naming the key
ID (never the secret) and ignores it.

The file is consulted whenever the store holds **no operator key** (first start,
or recovery after every operator key was lost; recovery is audited as
`apikey.bootstrap.recover`). It is ignored while any operator key exists.
Consequence: if you rotate keys and revoke the key from this file, the next
restart that finds no operator key re-adopts it, bringing a revoked key back.
After rotating, replace the file's key (or remove the Secret/file setting).
On the embedded store, revoking the minted bootstrap key deletes
`<data-dir>/bootstrap-api-key`.

Rotate keys with the operator-only API: `POST /api/v1/apikeys` creates one
(`Client.CreateAPIKey`), `DELETE /api/v1/apikeys/{id}` revokes one
(`Client.RevokeAPIKey`). Revocation is audited. The store counts live operator
keys in a store document updated atomically, so two concurrent revocations
(including on different replicas) cannot both succeed when they would remove
the last one. The count is reconciled with the stored keys at startup; it
cannot protect against keys removed by editing the store directly, and a crash
mid-revoke leaves the key uncounted for 5 minutes. That is why the bootstrap
file doubles as a recovery path.

### Upgrading from 0.1.x

Releases before 0.1.3 printed the bootstrap operator key to the server's
stdout/stderr, so it may sit in container logs and log aggregation. On every
install that ran such a release:

1. Upgrade to 0.1.3 or later.
2. Create a new operator key: `POST /api/v1/apikeys` with `{"role":"operator"}`
   and store the result (a Kubernetes Secret, for the chart).
3. Revoke the old bootstrap key with `DELETE /api/v1/apikeys/<id>`. The id is
   the 16 hex characters after `mnemoca_` in the printed key; for keys minted by
   0.1.3+ on the embedded store it is `0000000000000000`.
4. Purge or rotate the log lines that contained the old key, and update every
   client holding it.

### cert-manager

Point a stock ACME `Issuer` at a tenant directory:

```yaml
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: mnemoca
spec:
  acme:
    server: https://ca.example.com/acme/prod/directory
    externalAccountBinding:
      keyID: <eab-kid>
      keySecretRef: {name: mnemoca-eab, key: secret}
    privateKeySecretRef:
      name: mnemoca-account
    solvers:
      - http01: {ingress: {class: nginx}}
```

## Verifying MnemoCA images

Docker Hub release images (`mnemoshare/mnemoca`) are scanned with Docker Scout
(amd64 and arm64, critical and high findings block the release) and then signed
keyless with cosign (Sigstore), by digest, by the release workflow at a version
tag. Docker Hub tags drop the leading `v`: tag `v0.1.4` is
`mnemoshare/mnemoca:0.1.4`. Signing starts with the next release after v0.1.3;
v0.1.3 and earlier tags are unsigned. A prerelease tag never moves `:latest`.

```bash
cosign verify docker.io/mnemoshare/mnemoca:0.1.4 \
  --certificate-identity-regexp '^https://github\.com/MnemoShare/mnemoca/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

CI builds on GHCR (`ghcr.io/mnemoshare/mnemoca`) are signed by the CI workflow
on `main` or a version tag, but are not gated by the Scout scan:

```bash
cosign verify ghcr.io/mnemoshare/mnemoca:latest \
  --certificate-identity-regexp '^https://github\.com/MnemoShare/mnemoca/\.github/workflows/ci\.yml@refs/(heads/main|tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Tags are attached only to a digest whose signature verified. Pin and verify the
digest (`repo@sha256:...`) in admission policy where you can.

## Algorithms

| Algorithm | ID | Status |
|---|---|---|
| ECDSA P-256 / P-384 | `ecdsa-p256`, `ecdsa-p384` | stable |
| Ed25519 | `ed25519` | stable |
| ML-DSA-44/65/87 (FIPS 204, RFC 9881) | `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` | stable |
| Composite ML-DSA-65 + ECDSA P-256 | `composite-draft-19-mldsa65-ecdsa-p256-sha256` | experimental (draft-19) |
| Composite ML-DSA-44 + Ed25519 | `composite-draft-19-mldsa44-ed25519-sha512` | experimental (draft-19) |

ML-KEM (FIPS 203) protects MnemoCA's own TLS endpoints via Go's default
`X25519MLKEM768` hybrid key exchange.

Composite profiles track the IETF LAMPS draft and are version-stamped; they
will change when the RFC publishes. Parallel-chain hybrid (`--pair-alg` +
`--chain both`) is the supported hybrid mode.

## High availability

MnemoCA has exactly two storage backends behind one small interface
(ADR-0010). The default, `--db bolt`, keeps everything in the data directory
(embedded bbolt, file-encrypted keys, JSONL audit log) — simple, but
single-writer, so run one replica. For HA, `--db mongo` (with `--mongo-uri`
and `--mongo-db`, or `$MNEMOCA_DB`, `$MNEMOCA_MONGO_URI`,
`$MNEMOCA_MONGO_DATABASE`) moves documents, the encrypted key envelopes
(`storekey` backend, same scrypt + AES-256-GCM format), and the hash-chained
audit log into MongoDB: audit appends serialize across replicas by
compare-and-swap on the chain head, ACME nonces become atomic takes, and CRL
numbers are atomic counters — so replicas are stateless and `replicas: N`
just works.

## FIPS 140-3 / 203 / 204

MnemoCA is built and shipped FIPS-first:

- **FIPS 204 (ML-DSA)** — all PQ issuance and the audit log signatures. The
  implementation is the Go standard library's FIPS-module ML-DSA code
  (via `filippo.io/mldsa` until `crypto/mldsa` lands in Go 1.27, ADR-0002).
- **FIPS 203 (ML-KEM)** — MnemoCA's TLS listener negotiates the
  `X25519MLKEM768` hybrid key exchange by default, including in FIPS mode.
- **FIPS 140-3** — the Docker image is compiled against the *validated* Go
  Cryptographic Module (`GOFIPS140=v1.0.0`, CMVP-certified) and runs with
  `GODEBUG=fips140=on`, which enables the module's self-tests and restricts
  TLS and classical crypto to approved algorithms. Note: the frozen v1.0.0
  module predates ML-DSA's inclusion in the Go module; ML-DSA signing uses the
  same code that ships in newer module versions, whose validation is tracked
  upstream. Classical operations (ECDSA, key derivation for TLS) run inside
  the validated module boundary.

```bash
# FIPS-enabled image (in-build: full test suite under fips140=on, then an
# OpenSSL 3.5 interop gate that independently verifies an ML-DSA chain)
docker build --platform linux/amd64 -t ghcr.io/mnemoshare/mnemoca:dev .

docker run -v mnemoca-data:/data -p 8443:8443 \
  -e MNEMOCA_PASSPHRASE=... ghcr.io/mnemoshare/mnemoca:dev \
  serve --external-url https://ca.example.com
```

## Testing

```bash
GODEBUG=fips140=on go test ./...   # full suite in FIPS runtime mode
go test -race ./...                # race detector
golangci-lint run ./...            # lint

# fuzz the attacker-facing DER parsers
go test -run '^$' -fuzz 'FuzzParseCertificate$' -fuzztime 60s ./internal/pkix/
```

CI runs all of the above plus a 30s fuzz smoke per parser, and the image
build itself re-runs the full suite under FIPS mode and the OpenSSL interop
gate before a layer is ever pushed.

## Design

Start with [PLAN.md](PLAN.md) and the ADRs in [docs/adr/](docs/adr/):
why we built this instead of adopting EJBCA (ADR-0001), the ML-DSA
implementation strategy (ADR-0002), the minimal X.509 DER layer (ADR-0003),
hybrid strategy (ADR-0004), signer backends (ADR-0005), multi-tenancy
(ADR-0006), ACME scope (ADR-0007), the audit chain (ADR-0008), and licensing
(ADR-0009).

```
cmd/mnemoca        CLI (init, serve, tenant, issue, revoke, inspect, audit)
internal/pkix      algorithm registry + ML-DSA/composite X.509 DER layer
internal/ca        CA engine: roots, tenants, profiles, issuance, CRLs
internal/signer    pluggable signing backends (softkey; pkcs11/kms stubs)
internal/acme      RFC 8555 server subset + EAB
internal/api       REST API
internal/audit     hash-chained, ML-DSA-signed audit log
internal/store     storage interface: embedded bbolt (default) + MongoDB (HA)
```

## Status

v0 — under active development. The issuance core (pure ML-DSA, composite,
classical, CSRs, CRLs, audit chain) is implemented and tested; ACME and the
REST API are stabilizing. Not yet audited — do not put a production root on
it without reading ADR-0005 and putting keys in your own backend.

## License

Apache-2.0. See [LICENSE](LICENSE).
