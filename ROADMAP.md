# SocrateAI CryptoShield — Post-v2.25.0 Roadmap & Improvement Plan

This roadmap incorporates the first independent validation ([`reports/independent_validation_2026-12.md`](reports/independent_validation_2026-12.md)) and user adoption feedback after `v2.25.0`. Every item is ordered by real-world adoption leverage: **installability → precision/trust → speed → modularity → estate coverage → contributor growth**.

---

## Release Train & Semantic Versioning Policy

CryptoShield uses a single [`CHANGELOG.md`](CHANGELOG.md) and **Semantic Versioning for rule changes**:
- **Patch (`vX.Y.Z+1`)**: False-positive fixes, crash fixes, packaging/CI fixes, and location-format corrections.
- **Minor (`vX.Y+1.0`)**: New detection rules, stricter severity/thresholds, new CLI flags, or new estate coverage families.
- **Major (`vX+1.0.0`)**: Breaking CLI flag removals or incompatible report/CBOM schema changes.
- **Baseline Regeneration Notice**: Any release that changes finding locations or fingerprint tokens includes an explicit `Baseline Regeneration Notice` in [`CHANGELOG.md`](CHANGELOG.md) so teams using `--baseline` know when to run `socrate-crypto quick-protect --write-baseline`.

---

## Phased Delivery Plan

### Phase 1 — `v2.25.1` (Shipped in Current Loop)
*Goal: Make `pip install socrate-crypto` real, close PR #13 cert-location usability, eliminate adoption friction, and ship initial speed + governance + mesh/DB/KMS foundations.*

| Direction | Deliverable | Status |
| :--- | :--- | :---: |
| **1. Real Install & Provenance** | Integrate PR #13 (certificate findings report actual source file / K8s manifest line / keystore instead of `inline.pem`), bump to `v2.25.1`, add tag-triggered [`.github/workflows/release.yml`](.github/workflows/release.yml) with **PyPI Trusted Publishing** (OIDC, zero API token), GitHub **build provenance attestations**, and project **CycloneDX 1.6 SBOM** attached to every GitHub Release. | Shipped |
| **2. Precision & Rule Explainability** | Add declarative [`rule_catalog.py`](src/socrate_crypto/rule_catalog.py) + `socrate-crypto explain <rule>` and `socrate-crypto quick-protect --explain <rule>` showing trigger rationale, remediation, false-positive notes, and suppression syntax. | Shipped |
| **3. Commit-Speed Scanning** | Add `--changed-since <ref>` (git diff + untracked files) for sub-second pre-commit/PR runs and deterministic SHA-256 per-file caching (`--cache-dir <dir>`), keeping full scans for CI on `main`. | Shipped |
| **4. Modular Architecture Seed** | Extract new estate coverage into standalone module [`estate_mesh_db_rules.py`](src/socrate_crypto/estate_mesh_db_rules.py) + [`test_validation_mesh_db_kms_rules.py`](tests/test_validation_mesh_db_kms_rules.py) with declarative `RuleRecord` entries as the blueprint for splitting `tls_pki_auditor.py`. | Shipped |
| **5. Boring Release Train** | Introduce single [`CHANGELOG.md`](CHANGELOG.md) with SemVer rule policy and explicit `v2.25.1` baseline-regeneration notice for PR #13. | Shipped |
| **6. Contributor & Supply-Chain Hygiene** | Add [`.github/CODEOWNERS`](.github/CODEOWNERS), SHA-pinned [`.github/workflows/scorecard.yml`](.github/workflows/scorecard.yml) (OpenSSF Scorecard), and 10 curated `good first issue` blueprints below. | Shipped |
| **7. Next Estate Coverage & Drift** | Ship **Service-Mesh mTLS** (Istio `PeerAuthentication`/`DestinationRule`, Linkerd `Server`/`AuthorizationPolicy`), **Database Server TLS** (PostgreSQL `ssl`/`ssl_min_protocol_version`, MySQL/MariaDB `require_secure_transport`/`tls_version`), **Cloud KMS/HSM policies** (Terraform + Pulumi), and **`--drift-out`** per-new-finding drift export against `--baseline`. | Shipped |
| **8. One-Page Threat Model** | Add [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) linked from [`README.md`](README.md) and [`SECURITY.md`](SECURITY.md). | Shipped |

### Phase 2 — `v2.26.0` (Precision Benchmark + Monolith Split Wave 1)
*Goal: Publish empirical rule precision across real OSS repos and break up the `tls_pki_auditor.py` monolith.*

1. **Weekly OSS Precision Harness (Direction 2):**
   - Scheduled GitHub Action running `quick-protect` weekly across 20–30 popular OSS repos (Flask, Django, Requests, FastAPI, SQLAlchemy, Kubernetes manifests, ingress-nginx, cert-manager, Bitnami Helm charts, Envoy, Caddy).
   - Publish per-rule precision tables (`TP / (TP + FP)`) in `reports/oss_precision_benchmark.md`.
   - Convert every confirmed false positive into a minimal regression fixture (following PR #12's Python docstring model) and target `< 2%` FP rate on all `HIGH`/`CRITICAL` rules.
2. **Split `tls_pki_auditor.py` (~14.4k lines) into Rule-Family Modules (Direction 4):**
   - `rules/tls_proxies.py` (Nginx, Caddy, HAProxy, Envoy, Traefik, Apache)
   - `rules/jvm_dotnet.py` (JCA, JDK `java.security`, ASP.NET, .NET TLS)
   - `rules/gateways_auth.py` (Apigee, Azure APIM, Kong, JWT, OIDC/SAML)
   - `rules/payments_hsm.py` (PCI PIN, TDEA, TR-31, PKCS#11, Cloud KMS/HSM)
   - `rules/k8s_mesh_db.py` (K8s manifests, OpenShift Routes, Istio/Linkerd, PostgreSQL/MySQL)
   - `rules/pki_keystores.py` (PEM/DER/PKCS#12/JKS/K8s base64 cert extraction & X.509 checks)
   - Split `tests/test_socrate_crypto.py` (~15.7k lines) into per-family test modules matching `rules/*`.
   - Every rule registers a declarative `RuleRecord` (`id`, `family`, `severity`, `file_types`, `fixture`, `reference`) so contributors can add a rule in < 50 lines without reading the engine.

### Phase 3 — `v2.27.0` (Container Cert Stores + Automated Drift Issue Opener)
*Goal: Close the remaining enterprise infrastructure blind spots.*

1. **Container Image Certificate Store Auditing (Direction 7):**
   - Offline OCI image tar / `skopeo` / `docker save` layer scanner reading `/etc/ssl/certs`, `/etc/pki/ca-trust`, JVM `cacerts`, and app-bundled `.p12`/`.jks`/`.pem` files inside container layers without executing untrusted images.
2. **Automated Drift Mode GitHub Action (Direction 7):**
   - Consume `quick-protect --baseline .cryptoshield-baseline.json --drift-out drift.json` in a scheduled workflow that deduplicates by finding fingerprint and opens/updates **one GitHub Issue per newly weak endpoint or secret regression** (with `--explain` remediation inline).
3. **PyPI Trusted Publisher Activation (One-Time Maintainer Step):**
   - Register `xaviercallens/SocrateAI-Scientific-CryptoShield` + `.github/workflows/release.yml` + environment `pypi` on [pypi.org/manage/account/publishing](https://pypi.org/manage/account/publishing/), then push tag `v2.25.1` to publish the first signed wheel + provenance + SBOM automatically.
   - Enable branch protection on `main` requiring 1 reviewer (`.github/CODEOWNERS`) and passing `cryptoshield-verify` + `py-compat` checks.

---

## 10 Curated `good first issue` Blueprints (Direction 6)

Ready to be opened and labeled `good first issue` to grow external contributors:

1. **Config Rule — Redis TLS:** Flag `tls-protocols` containing `TLSv1`/`TLSv1.1` and `tls-auth-clients no` in `redis.conf` with hardened twin fixture.
2. **Config Rule — MongoDB `mongod.conf`:** Flag `net.tls.mode: disabled|allowTLS` and `allowConnectionsWithoutCertificates: true` with hardened twin.
3. **Config Rule — Traefik Dynamic YAML:** Flag `tls.options.*.minVersion: VersionTLS10|VersionTLS11` and weak cipher suites.
4. **Config Rule — RabbitMQ `rabbitmq.conf`:** Flag `ssl_options.verify = verify_none` and legacy `ssl_options.versions` (`tlsv1.1`/`tlsv1`).
5. **FP Fixture — JavaScript/TypeScript JSDoc comments:** Add regression fixtures ensuring JSDoc examples mentioning `createHash('sha1')` or `RS256` do not false-trigger.
6. **FP Fixture — Go/Rust doc comments & test vectors:** Verify `//` and `///` doc comments referencing deprecated curves stay silent while real calls fire.
7. **K8s Rule — cert-manager `Issuer` / `ClusterIssuer`:** Flag `privateKey.algorithm: ECDSA` with `size: 256` or `RSA` with `size: 2048` on CA issuers.
8. **Cloud KMS — GCP Terraform `google_kms_crypto_key`:** Flag missing or `> 365d` `rotation_period` on symmetric/asymmetric keys.
9. **Explain Catalog Coverage:** Add detailed `false_positive_notes` and remediation examples for all Wave B2–B5 blockchain/custody rules in `rule_catalog.py`.
10. **Documentation — GitLab CI & Bitbucket Pipelines snippet:** Add a 10-line copy-paste job using `quick-protect --changed-since` + `--baseline` to `docs/SMALL_TEAMS.md`.
