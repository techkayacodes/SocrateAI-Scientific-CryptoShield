# CryptoShield Threat Model (One-Page Reference)

This page states precisely **what SocrateAI CryptoShield detects**, **what is out of scope**, **what offline guarantees hold**, and **how the signed threat-intelligence feed is trusted**.

---

## 1. What CryptoShield Detects

| Layer | Concrete Detections | Epistemic Tier |
| :--- | :--- | :--- |
| **Static Config & Code (`quick-protect`, `audit-pki`, `gwaya-gate`)** | Weak TLS (`< 1.3`, `SSLv3`, `ssl_verify: false`, `InsecureSkipVerify`, JVM trust-all, `curl -k`), legacy symmetric/hash (`AES-ECB`, `3DES`, `RC4`, `MD5`, `SHA-1`), JWT (`alg: none`, `HS256`/`RS256` legacy), weak SSH (`ssh-dss`, `< 3072` RSA, missing hybrid KEX), enterprise estates (IBM MQ, Apigee/Azure APIM/Kong, Istio/Linkerd mTLS, PostgreSQL/MySQL TLS, OpenShift Routes, Kafka/LDAP/Vault/Docker cleartext, SAML `rsa-sha1`, ASP.NET `machineKey`, PCI PIN TDEA/TR-31 vA, Terraform/Pulumi Cloud KMS/HSM), and hardcoded secrets (PEM/DER/PKCS#8, raw high-entropy hex keys, BIP-39 seeds, cloud tokens). | `OFFICIAL_POLICY` / `VERIFIED_MATH` |
| **X.509 Certificates & Stores** | `P-256` CA distrust, `RSA < 3072`, non-allowlisted curves, weak signature algorithms across PEM, DER, fullchains, Kubernetes/OpenShift base64 manifests, and Java PKCS#12/JKS keystores (read-only via OpenSSL/`keytool`). | `OFFICIAL_POLICY` |
| **Wire Policy (`runux-crypto-fw`, optional L4/L5 proxy)** | Inspects TLS `ClientHello`/`ServerHello`/HRR (deciding on server selection, monitor-by-default), blocks UDP QUIC bypass & `0-RTT`, enforces bounded multi-record handshake reassembly, and enforces IKEv2 `ECP-384` + RFC 8784 `USE_PPK`. | `OFFICIAL_POLICY` |
| **Math & Leak Models (`leak-audit`, `curves`, `lean/`)** | Reproducible LLL partial-nonce HNP, RFC 6979 fault attack vs FIPS 186-5 hedged ECDSA, GF($2^{128}$) GCM nonce-reuse forgery vs RFC 8452 `AES-256-GCM-SIV`, Order-2 Dudect timing harness, and 5 constructive Lean 4.36.0 proofs (`0 sorry`, `0 Classical.choice`). | `VERIFIED_MATH` / `PUBLISHED_VALUE` |

> **Epistemic Separation:** Preprints (`PREPRINT`), extrapolations (`EXTRAPOLATED`), unverified public claims (`EXTERNAL_CLAIM_UNVERIFIED`), and speculative sensitivity stress tests (`HYPOTHETICAL`, e.g. $O(2^{r/3})$) are tagged per output and **never** alter deterministic policy risk tiers or pass/fail CI gates.

---

## 2. What Is Explicitly Out of Scope

1. **Application-layer (L7) vulnerabilities:** SQLi, SSRF, XSS, broken authorization, or exfiltration sent *inside* a valid TLS 1.3 hybrid-PQC connection require an L7 WAF, IAM, and DLP.
2. **Already-recorded traffic & existing ECC keys:** CryptoShield shortens time-to-rotate; it cannot protect traffic already harvested under classical ECDHE and cannot make an elliptic curve harder. `P-384` is **not** a hedge against a structural ECDLP break — diversify confidentiality with hybrid ML-KEM + symmetric PPK/PSK and WebPKI auth with RSA-3072/4096 (interim) → ML-DSA/SLH-DSA (target).
3. **Shared-CPU microarchitectural side channels:** Software constant-time code cannot stop cache/DMP attacks (*GoFetch*/*KyberSlash*) on multi-tenant CPUs; keep long-term signing keys in dedicated HSM/KMS/TPM hardware.
4. **Live third-party exploitation or scanning:** CryptoShield is strictly defensive; never target infrastructure you do not own.
5. **Dynamic runtime execution:** Static audits do not execute scanned repositories, Helm templates, or container images; runtime-constructed weak crypto (e.g., dynamically assembled algorithm names from a remote config service) requires runtime telemetry (`runux-crypto-fw --mode monitor`) or live TLS endpoint checks.

---

## 3. Offline & Fail-Closed Security Guarantees

- **Zero network calls & zero external Python dependencies:** The CLI, auditors, CBOM/SARIF exporters, baseline engine, and `quick-protect` run 100% offline using Python 3.11+ stdlib plus system `openssl` (`keytool` optional for JKS).
- **Read-only target tree:** `quick-protect` refuses `--out-dir` inside `--dir`, refuses `--cache-dir` inside `--dir`, and never modifies scanned files (all suggested patches are written as review-only unified diffs).
- **Symlink & resource-exhaustion defenses:** `reject_symlink_components` blocks user symlink traversal on outputs/baselines/caches (permitting only root-owned Darwin `/tmp`/`/var`/`/etc` OS mount links on macOS); file reads enforce strict byte caps (`read_regular_file_bounded`, `O_NOFOLLOW | O_NONBLOCK`); JSON parsing rejects `NaN`/`Infinity`, duplicate keys, and lone surrogates; writes use atomic temp-file replacement (`atomic_write_text`).
- **Non-suppressible critical secrets:** `sec-*` findings are **never** accepted by `--baseline` and cannot be suppressed via `.cryptoshieldignore` or inline pragmas — a leaked private key always fails the gate.
- **Keystore hygiene:** Certificate extraction passes `openssl pkcs12 -nokeys` and reads passwords via environment variable only — private keys and passwords are never printed or written to JSON/SARIF/CBOM outputs.

---

## 4. Signed Threat-Intelligence Feed Trust Model

- **Pinned Offline Public Key:** `feeds/cryptoshield_threat_feed_v1.json` is verified offline against a repository-pinned ECDSA-P384 public key (`socrateai-feed-p384-2026`) with domain-separated SHA-384 signing (`threat_feed.py`).
- **Fail-Closed by Default:** `threat-feed --verify` enforces `--require-signed` by default. Unsigned drafts (such as candidate preprints under `feeds/proposals/`) are rejected unless `--allow-unsigned` is explicitly passed for offline review.
- **Anti-Tamper & Anti-Rollback:** Any payload modification, replayed signature, or sequence-number rollback fails verification with a non-zero exit code.
- **Advisory Separation:** Threat-feed entries and `JEPA-Sec Micro` anomaly scores inform prioritization and reporting; they can never relax deterministic CI gate or firewall `DROP` rules.

---

*See also: [`SECURITY.md`](../SECURITY.md) (vulnerability reporting & review history), [`ROADMAP.md`](../ROADMAP.md), and [`reports/independent_validation_2026-12.md`](../reports/independent_validation_2026-12.md).*
