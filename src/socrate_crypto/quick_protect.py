"""One-Command Open-Source & Enterprise Quick-Protect Orchestrator (`socrate-crypto quick-protect`).

Provides open-source maintainers and enterprise security teams with a single, zero-dependency,
read-only command that works straight after `pip install socrate-crypto` (even outside a git
checkout, via `socrate_crypto._data`) to go from zero visibility to an actionable protection
bundle in seconds without locking out clients or modifying target files:

  1. Environment preflight (`doctor`: Python, OpenSSL ML-KEM/TLS 1.3, Rust, Docker, bundled feed/kit)
  2. Multi-stack configuration, secret, JDK `java.security`, BN254/ZK, KMS/Miniscript/Web3Signer/
     EIP-712, and X.509 certificate chain (`--dir` PEM/DER) audit
  3. CycloneDX 1.6 CBOM generation with OIDs & HNDL/compliance matching (`match_cbom_to_plan_b`)
  4. Non-lockout Plan B remediation planning + safe dry-run unified diffs + Option B version-aware
     strongSwan 5.9 LTS vs 6.0+ ML-KEM+PPK template selection
  5. Signed threat-intelligence feed verification (`require_signed=True`)
  6. Actionable OSS or Enterprise staged rollout playbook (`--mode monitor` -> `--mode enforce`,
     confidentiality hybrid ML-KEM first, P-384 labelled compliance-only, RSA-3072/4096 interim
     WebPKI hedge, ML-DSA/SLH-DSA/LMS target) + optional self-contained bundle export (`--out-dir`)

Security & Safety Invariants:
- Strictly READ-ONLY on `target_dir` (never mutates target files).
- Rejects symlink components on `target_dir` and `out_dir` via `reject_symlink_components`.
- Refuses `out_dir == target_dir` so generated artifacts never overwrite target repo files; scans
  `target_dir` completely BEFORE creating `out_dir` so output bundles never pollute the scan.
- Sanitizes every exported `.patch` and template filename to prevent path traversal or collisions.
- Zero `numpy` dependency; works in pure Python 3.11+ stdlib.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ._data import DEFAULT_THREAT_FEED, resolve_data_file
from .baseline import build_baseline, load_baseline, split_new_and_known
from .cbom import _iter_certificate_sources, build_cyclonedx_cbom
from .doctor import run_environment_doctor, sanitize_doctor_text
from .industry_plan_b import (
    STRONGSWAN_59_TEMPLATE,
    STRONGSWAN_60_TEMPLATE,
    generate_industry_remediation_plan,
)
from .siem_governance import MAX_EXPORT_FINDINGS, atomic_write_text, export_findings_to_sarif
from .standard_matcher import match_cbom_to_plan_b
from .threat_feed import load_threat_feed
from .tls_pki_auditor import audit_config_directory, audit_pem_chain
from .user_rex import reject_symlink_components

QUICK_PROTECT_SCHEMA_VERSION = "1.0.0"
ALLOWED_PROFILES: Tuple[str, ...] = ("oss", "enterprise")
ALLOWED_FAIL_ON: Tuple[str, ...] = ("none", "critical", "high", "medium")
_SEVERITY_ORDER: Dict[str, int] = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0, "INFO": 0}
_FAIL_ON_MIN_RANK: Dict[str, int] = {"none": 99, "critical": 3, "high": 2, "medium": 1}
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MAX_EXPORTED_TEMPLATES = 24
_MAX_EXPORTED_PATCHES = 128


def _safe_artifact_filename(rel_posix: str, suffix: str = "") -> str:
    """Turn a relative POSIX path into a collision-resistant flat filename safe under an output dir."""
    digest = hashlib.sha256(rel_posix.encode("utf-8")).hexdigest()[:8]
    stem = _SAFE_NAME_RE.sub("_", rel_posix.replace("/", "__")).strip("._") or "item"
    if len(stem) > 72:
        stem = stem[:72].rstrip("._")
    return f"{stem}_{digest}{suffix}"


def _resolve_git_changed_files(target_dir: Path, ref: str) -> List[str]:
    """Return relative POSIX paths modified since `ref` plus untracked files (fails closed on invalid git ref)."""
    import subprocess

    ref_s = str(ref).strip()
    if not ref_s or ref_s.startswith("-"):
        raise ValueError(f"Invalid git ref for --changed-since: {ref!r}")
    verify = subprocess.run(
        ["git", "-C", str(target_dir), "rev-parse", "--verify", f"{ref_s}^{{commit}}"],
        capture_output=True,
        text=True,
    )
    if verify.returncode != 0:
        raise ValueError(f"--changed-since ref {ref_s!r} is not a valid commit in {target_dir.name}: {verify.stderr.strip()}")
    diff = subprocess.run(
        ["git", "-C", str(target_dir), "diff", "--name-only", "--diff-filter=ACMRTUXB", ref_s, "--"],
        capture_output=True,
        text=True,
        check=True,
    )
    untracked = subprocess.run(
        ["git", "-C", str(target_dir), "ls-files", "--others", "--exclude-standard"],
        capture_output=True,
        text=True,
        check=True,
    )
    paths = {
        line.strip().replace("\\", "/")
        for line in (diff.stdout + "\n" + untracked.stdout).splitlines()
        if line.strip()
    }
    return sorted(paths)


def _build_drift_report(
    new_findings: Sequence[Dict[str, Any]],
    *,
    target_name: str,
    baseline_name: Optional[str],
) -> Dict[str, Any]:
    """Build a structured one-issue-per-newly-weak-endpoint drift report from new findings."""
    from .baseline import finding_fingerprint

    issues: List[Dict[str, Any]] = []
    seen_fp: set = set()
    for f in new_findings:
        rule_id = str(f.get("rule_id", "unknown"))
        loc = str(f.get("location", ""))
        fp = finding_fingerprint(f)
        dedup_key = (fp, loc)
        if dedup_key in seen_fp:
            continue
        seen_fp.add(dedup_key)
        sev = str(f.get("severity", "INFO")).upper()
        issues.append(
            {
                "fingerprint": fp,
                "title": f"[CryptoShield Drift] {sev}: {rule_id} at {loc or target_name}",
                "rule_id": rule_id,
                "severity": sev,
                "location": loc,
                "summary": str(f.get("summary", "")),
                "remediation": str(f.get("remediation", "")),
                "explain_command": f"socrate-crypto explain {rule_id}",
            }
        )
    return {
        "schema_version": "1.0.0",
        "tool": "SocrateAI-CryptoShield-Drift",
        "target_dir": target_name,
        "baseline": baseline_name,
        "new_drift_issues_count": len(issues),
        "issues": issues,
    }


def _audit_dir_certificates(
    target_dir: Path,
    include_files: Optional[Sequence[str]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Audit every PEM/DER/K8s-embedded/keystore certificate under `target_dir` (same rules as `audit-pki --dir`)."""
    import subprocess

    include_set: Optional[set] = (
        {Path(p).as_posix().lstrip("./") for p in include_files}
        if include_files is not None
        else None
    )
    cert_audits: List[Dict[str, Any]] = []
    flat_findings: List[Dict[str, Any]] = []
    for rel_path, pem_text in _iter_certificate_sources(target_dir):
        if include_set is not None:
            base_file = rel_path.split("#", 1)[0].split(":", 1)[0]
            if base_file not in include_set:
                continue
        try:
            res = audit_pem_chain(pem_text, label=rel_path)
        except (ValueError, OSError, UnicodeDecodeError, subprocess.SubprocessError) as exc:
            cert_audits.append({"file": rel_path, "error": sanitize_doctor_text(str(exc))})
            continue
        res["chain_file"] = rel_path
        cert_audits.append({"file": rel_path, **res})
        for finding in res.get("findings", []):
            f_copy = dict(finding)
            f_copy.setdefault("location", rel_path)
            flat_findings.append(f_copy)
    return cert_audits, flat_findings


def _collect_recommended_templates(
    plan: Dict[str, Any],
    profile: str,
) -> List[str]:
    """Build a deduplicated, version-aware list of Plan B templates matched to the scan."""
    swan_sel = plan.get("strongswan_template_selection", {})
    picked_swan = str(swan_sel.get("template") or STRONGSWAN_59_TEMPLATE)
    other_swan = STRONGSWAN_60_TEMPLATE if picked_swan == STRONGSWAN_59_TEMPLATE else STRONGSWAN_59_TEMPLATE

    templates: List[str] = []
    seen = set()

    def _add(rel: str) -> None:
        norm = rel.strip().lstrip("/")
        if not norm or norm in seen or len(templates) >= _MAX_EXPORTED_TEMPLATES:
            return
        # Respect Option B: only recommend the version-matched strongSwan template, not the incompatible one.
        if norm == other_swan:
            return
        seen.add(norm)
        templates.append(norm)

    for match in plan.get("standard_algorithm_matches", []):
        for art in match.get("patch_kit_artifacts", []):
            if str(art).startswith("patches/industry_plan_b/"):
                _add(str(art))

    ws_status = {w["workstream"]: w["status"] for w in plan.get("workstreams", [])}
    if ws_status.get("B3") == "ACTION_REQUIRED":
        _add(picked_swan)

    # Always provide practical starter baselines when an org runs quick-protect on a fresh/clean repo
    if not templates:
        if profile == "enterprise":
            for baseline in (
                "patches/industry_plan_b/b1_webpki_proxies/haproxy_p384_tls13.cfg",
                "patches/industry_plan_b/b4_ssh_jwt_supplychain/sshd_pqc_hybrid_p384.conf",
                "patches/industry_plan_b/b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.py",
                picked_swan,
                "patches/industry_plan_b/b6_cbom_siem_governance/cbom_governance_policy.json",
            ):
                _add(baseline)
        else:
            for baseline in (
                "patches/industry_plan_b/b1_webpki_proxies/Caddyfile.p384_tls13",
                "patches/industry_plan_b/b4_ssh_jwt_supplychain/sshd_pqc_hybrid_p384.conf",
                "patches/industry_plan_b/b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.py",
            ):
                _add(baseline)

    return templates


def _build_staged_rollout(
    profile: str,
    plan: Dict[str, Any],
    cbom_summary: Dict[str, Any],
    cert_finding_count: int,
    sev_counts: Dict[str, int],
) -> List[Dict[str, Any]]:
    """Produce a zero-lockout 3-phase rollout plan tailored for OSS maintainers or enterprise SecOps."""
    swan_sel = plan.get("strongswan_template_selection", {})
    swan_tpl = swan_sel.get("template", STRONGSWAN_59_TEMPLATE)
    swan_tier = swan_sel.get("version_tier", "strongswan-5.9-lts")
    diff_count = int(plan.get("dry_run_patch_diffs_count", 0))
    hndl_count = int(cbom_summary.get("hndl_exposed_count", 0))

    if profile == "enterprise":
        return [
            {
                "phase": "Day 0 — Immediate Non-Breaking Visibility & Secret Containment",
                "mode": "MONITOR_AND_CONTAIN",
                "actions": [
                    "Deploy `runux-crypto-fw --mode monitor` (default; ECH allowed) in front of edge proxies/VPN gateways to log `WOULD_DROP` telemetry before enforcing.",
                    f"Rotate any exposed private keys/mnemonics/secrets immediately (CRITICAL findings: {sev_counts['CRITICAL']}; secret/key rules are never suppressible).",
                    "Publish `cbom.cdx.json` into SIEM/governance tooling and baseline `hndl_exposed_count` "
                    f"({hndl_count} asset(s)) and X.509 certificate findings ({cert_finding_count}).",
                    "Gate pull requests in CI with `socrate-crypto quick-protect --dir . --profile enterprise --fail-on high`.",
                ],
            },
            {
                "phase": "Day 1–14 — Key-Exchange Hybridization First (Zero-Lockout)",
                "mode": "HYBRID_FIRST_WITH_FALLBACKS",
                "actions": [
                    f"Review and apply the {diff_count} safe dry-run patch diff(s) after verifying local binary versions (`nginx -V`, `haproxy -vv`, `ssh -Q kex && sshd -t`).",
                    "TLS proxies: prepend `X25519MLKEM768` while keeping `X25519:secp384r1:prime256v1` fallbacks and TLS 1.2 forward-secret AEAD until telemetry confirms zero TLS 1.2 clients.",
                    f"IPsec / IKEv2: deploy `{swan_tpl}` ({swan_tier}; RFC 8784 mandatory PPK; Libreswan stages `ppk=permit` before promoting to `ppk=insist` once both peers confirm).",
                    "JWT services: deploy staged verifier (`PLANB_JWT_STAGE=migrate` -> `target` -> `pqc-only`; restrict HS384 strictly to single-issuer = single-verifier services).",
                ],
            },
            {
                "phase": "Day 15–30 — Certificate Migration, Custody Hardening & Firewall Enforce",
                "mode": "ENFORCE_AFTER_TELEMETRY",
                "actions": [
                    "WebPKI/CAs: replace legacy `P-256` / `RSA-2048` issuing CAs (`P-384` satisfies CNSA 1.0 compliance only, not an ECDLP hedge; use `RSA-3072/4096` as the drop-in WebPKI classical-ECDLP hedge and `ML-DSA` / `LMS` / `XMSS` for internal PKI & firmware).",
                    "Custody & KMS: enforce non-exportable HSM keys (AWS/GCP/Azure KMS), hash-hidden Bitcoin Miniscript `wsh()` + CSV `older(>=4320)`, Web3Signer mTLS + `?sslmode=verify-full`, and offline `socrate-crypto audit-eip712` pre-sign checks.",
                    "Once monitor-mode `WOULD_DROP` counters hit zero for legitimate traffic, switch edge firewall to `runux-crypto-fw --mode enforce`.",
                ],
            },
        ]

    # Open-source / SME fast path
    return [
        {
            "phase": "Step 1 (5 min) — Stop Secret Leaks & Add Zero-Dependency CI Gate",
            "mode": "FAST_OSS_TRIAGE",
            "actions": [
                f"Fix CRITICAL secret/key/signing findings first ({sev_counts['CRITICAL']} CRITICAL, {sev_counts['HIGH']} HIGH, {cert_finding_count} cert finding(s)).",
                "Add `pip install socrate-crypto && socrate-crypto quick-protect --dir . --profile oss --fail-on critical` to GitHub Actions (Python stdlib only; no `numpy` needed).",
                "Use `.cryptoshieldignore` with explicit justification ONLY for intentional test fixtures (critical secret/key/wildcards remain non-suppressible).",
            ],
        },
        {
            "phase": "Step 2 (15 min) — Apply Version-Safe Hybrid Key Exchange & Auth Templates",
            "mode": "SAFE_CONFIG_UPGRADE",
            "actions": [
                f"Review the {diff_count} non-lockout dry-run diff(s) in `dry_run_patches/` (OpenSSH keeps `rsa-sha2-512,rsa-sha2-256` + `ed25519` transition; proxies keep classical fallbacks).",
                "Prioritize hybrid ML-KEM key exchange (`X25519MLKEM768` on OpenSSL >= 3.5 / Go >= 1.24; `sntrup761x25519-sha512@openssh.com` on OpenSSH 8.5–9.8 or `mlkem768x25519-sha256` on 9.9+).",
                f"For VPN/IPsec, use `{swan_tpl}` ({swan_tier}) so 5.9 LTS hosts never discard connections.",
            ],
        },
        {
            "phase": "Step 3 (Optional Edge Shield) — Monitor Before Enforce",
            "mode": "MONITOR_FIRST_SHIELD",
            "actions": [
                "Run `runux-crypto-fw` in its default `--mode monitor` (ECH allowed) to observe real client handshakes with zero outages before switching to `--mode enforce`.",
                "Export `cbom.cdx.json` with releases so downstream enterprise adopters can verify your cryptographic posture.",
            ],
        },
    ]


def run_quick_protect(
    target_dir: Path,
    *,
    profile: str = "oss",
    out_dir: Optional[Path] = None,
    ike_version_hint: Optional[str] = None,
    fail_on: Optional[str] = None,
    skip_doctor: bool = False,
    skip_feed: bool = False,
    baseline: Optional[Path] = None,
    write_baseline: Optional[Path] = None,
    sarif_out: Optional[Path] = None,
    changed_since: Optional[str] = None,
    cache_dir: Optional[Path] = None,
    drift_out: Optional[Path] = None,
) -> Dict[str, Any]:
    """Execute the end-to-end OSS / Enterprise Quick-Protect pipeline (strictly read-only on `target_dir`).

    `baseline`: only findings absent from this baseline count toward `fail_on` (secret rules always count).
    `write_baseline`: record today's findings as the baseline. `sarif_out`: SARIF 2.1.0 for code scanning
    (new findings only when a baseline is given). `changed_since`: scan only files changed since a git ref
    plus untracked files. `cache_dir`: deterministic per-file SHA-256 cache outside `target_dir`.
    `drift_out`: write one deduplicated drift issue payload per newly introduced finding."""
    prof = str(profile).strip().lower()
    if prof not in ALLOWED_PROFILES:
        raise ValueError(f"Unsupported profile {profile!r}; expected one of {ALLOWED_PROFILES}")

    eff_fail_on = ("high" if prof == "enterprise" else "critical") if fail_on is None else str(fail_on).strip().lower()
    if eff_fail_on not in ALLOWED_FAIL_ON:
        raise ValueError(f"Unsupported fail_on {fail_on!r}; expected one of {ALLOWED_FAIL_ON}")

    reject_symlink_components(target_dir)
    if not target_dir.exists() or not target_dir.is_dir():
        raise ValueError(f"target_dir does not exist or is not a directory: {target_dir}")

    resolved_target = target_dir.resolve()
    resolved_out: Optional[Path] = None
    if out_dir is not None:
        reject_symlink_components(out_dir)
        resolved_out = out_dir.resolve()
        if resolved_out == resolved_target or resolved_out.is_relative_to(resolved_target):
            raise ValueError(
                "out_dir must be outside target_dir (e.g. ../cryptoshield-out) so target_dir stays strictly read-only and generated bundles are never re-scanned"
            )
    if cache_dir is not None:
        reject_symlink_components(cache_dir)
        resolved_cache = cache_dir.resolve()
        if resolved_cache == resolved_target or resolved_cache.is_relative_to(resolved_target):
            raise ValueError("cache_dir must be outside target_dir so target_dir stays strictly read-only")

    changed_files: Optional[List[str]] = None
    if changed_since is not None:
        changed_files = _resolve_git_changed_files(target_dir, changed_since)

    # 1. Environment preflight (read-only, no port binds so CI/local runs never collide)
    doctor_summary: Optional[Dict[str, Any]] = None
    if not skip_doctor:
        doc_rep = run_environment_doctor(tcp_ports=(), udp_ports=())
        doctor_summary = {
            "verdict": doc_rep.get("verdict"),
            "counts": doc_rep.get("counts"),
            "checks": [
                {"id": c.get("id"), "status": c.get("status"), "detail": c.get("detail")}
                for c in doc_rep.get("checks", [])
            ],
        }

    # 2. Signed threat-feed verification (works both inside checkout and from installed wheel)
    feed_summary: Optional[Dict[str, Any]] = None
    if not skip_feed:
        feed_path = resolve_data_file(DEFAULT_THREAT_FEED)
        try:
            _fdoc, fsum = load_threat_feed(feed_path, require_signed=True)
            feed_summary = {
                "verified": bool(fsum.get("verified")),
                "signature_authenticated": bool(fsum.get("signature_authenticated")),
                "sequence_number": fsum.get("sequence_number"),
                "entry_count": fsum.get("entry_count"),
                "feed_sha256": fsum.get("feed_sha256"),
                "source": "workspace" if feed_path.resolve().as_posix().endswith(DEFAULT_THREAT_FEED) and "_bundled" not in feed_path.parts else "bundled_wheel",
            }
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            feed_summary = {
                "verified": False,
                "signature_authenticated": False,
                "error": sanitize_doctor_text(str(exc)),
            }

    # 3. Config + secret + BN254 + custody + certificate chain audit (single pass reused by planner & CBOM!)
    cfg_audit = audit_config_directory(target_dir, include_files=changed_files, cache_dir=cache_dir)
    cert_audits, cert_findings = _audit_dir_certificates(target_dir, include_files=changed_files)
    plan = generate_industry_remediation_plan(
        target_dir,
        ike_version_hint=ike_version_hint,
        precomputed_cfg_audit=cfg_audit,
    )

    # 4. CycloneDX 1.6 CBOM + Plan B compliance/HNDL mapping
    cbom_doc = build_cyclonedx_cbom(
        target_dir=target_dir,
        precomputed_cfg_audit=cfg_audit,
        include_files=changed_files,
    )
    cbom_match = match_cbom_to_plan_b(cbom_doc)
    cbom_summary = {
        "spec_version": cbom_doc.get("specVersion", "1.6"),
        "components_count": len(cbom_doc.get("components", [])),
        "matched_count": int(cbom_match.get("matched_count", 0)),
        "unmatched_count": int(cbom_match.get("unmatched_count", 0)),
        "hndl_exposed_count": int(cbom_match.get("hndl_exposed_count", 0)),
        "status_counts": dict(cbom_match.get("status_counts", {})),
    }

    # Aggregate severity counts across config/secret audit + certificate chain audit + BN254 findings
    sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for sev_k, cnt in cfg_audit.get("severity_counts", {}).items():
        if sev_k in sev_counts:
            sev_counts[sev_k] += int(cnt)
    for cf in cert_findings:
        sv = str(cf.get("severity", "HIGH")).upper()
        sev_counts[sv if sv in sev_counts else "HIGH"] += 1

    # Add BN254 P0 findings not already counted in cfg_audit
    bn_ws = next((w for w in plan.get("workstreams", []) if w.get("workstream") == "B2"), None)
    bn_findings_count = int(bn_ws.get("findings", 0)) if bn_ws else 0
    if bn_findings_count > 0:
        # Avoid double-counting config-level zk findings already inside cfg_audit
        cfg_zk_count = sum(
            1 for f in cfg_audit.get("findings", [])
            if str(f.get("rule_id", "")).startswith(("bn254", "zk-"))
        )
        extra_bn = max(0, bn_findings_count - cfg_zk_count)
        sev_counts["HIGH"] += extra_bn

    feed_unverified = feed_summary is not None and not feed_summary.get("verified")
    if feed_unverified:
        sev_counts["CRITICAL"] += 1

    all_findings: List[Dict[str, Any]] = list(cfg_audit.get("findings", [])) + list(cert_findings)
    bn_extra = extra_bn if bn_findings_count > 0 else 0
    gate_counts = sev_counts
    baseline_summary: Optional[Dict[str, Any]] = None
    new_findings = all_findings
    if baseline is not None:
        base_doc = load_baseline(baseline)
        new_findings, known_findings = split_new_and_known(all_findings, base_doc)
        gate_counts = {k: 0 for k in sev_counts}
        for nf in new_findings:
            sv = str(nf.get("severity", "HIGH")).upper()
            gate_counts[sv if sv in gate_counts else "HIGH"] += 1
        gate_counts["HIGH"] += max(0, bn_extra - int(base_doc.get("aggregates", {}).get("bn254_extra", 0)))
        if feed_unverified:
            gate_counts["CRITICAL"] += 1  # an unverified threat feed is never accepted by a baseline
        baseline_summary = {
            "file": Path(baseline).name,
            "known_findings": len(known_findings),
            "new_findings": len(new_findings),
            "new_severity_counts": gate_counts,
            "secret_rules_never_baselined": True,
        }

    min_fail_rank = _FAIL_ON_MIN_RANK[eff_fail_on]
    blocking_count = sum(
        cnt for sev, cnt in gate_counts.items() if _SEVERITY_ORDER.get(sev, 0) >= min_fail_rank
    )
    verdict = "PASS" if blocking_count == 0 else "ACTION_REQUIRED"
    exit_code = 0 if verdict == "PASS" else 1

    recommended_templates = _collect_recommended_templates(plan, prof)
    staged_rollout = _build_staged_rollout(
        prof, plan, cbom_summary, len(cert_findings), sev_counts
    )

    body: Dict[str, Any] = {
        "schema_version": QUICK_PROTECT_SCHEMA_VERSION,
        "tool": "SocrateAI-CryptoShield-Quick-Protect",
        "epistemic_tag": "OFFICIAL_POLICY / OPERATIONAL_PROTECTION_PLAN",
        "epistemic_notes": [
            "P-384 satisfies CNSA 1.0 / Chrome 164 compliance only and is NOT an ECDLP hedge; diversify confidentiality with hybrid ML-KEM + symmetric PPK/PSK and WebPKI interim auth with RSA-3072/4096.",
            "Edge firewall (`runux-crypto-fw`) defaults to `--mode monitor` with ECH allowed; promote to `--mode enforce` only after observing zero legitimate `WOULD_DROP` hits.",
            "strongSwan 5.9 LTS template (`strongswan_rfc8784_ppk_swanctl.conf`) avoids `ke1_mlkem1024` connection discards; strongSwan 6.0+ template (`strongswan6_mlkem_ppk_swanctl.conf`) is selected only when >= 6.0 is detected or hinted.",
        ],
        "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "profile": prof,
        "fail_on": eff_fail_on,
        "target_dir": target_dir.name,
        "verdict": verdict,
        "exit_code": exit_code,
        "blocking_findings_count": blocking_count,
        "severity_counts": sev_counts,
        "baseline": baseline_summary,
        "files_scanned": int(cfg_audit.get("files_scanned", 0)),
        "config_finding_count": int(cfg_audit.get("finding_count", 0)),
        "suppressed_count": int(cfg_audit.get("suppressed_count", 0)),
        "certificate_files_audited": len(cert_audits),
        "certificate_finding_count": len(cert_findings),
        "dry_run_patch_diffs_count": int(plan.get("dry_run_patch_diffs_count", 0)),
        "strongswan_template_selection": plan.get("strongswan_template_selection"),
        "doctor_preflight": doctor_summary,
        "threat_feed": feed_summary,
        "cbom_summary": cbom_summary,
        "workstreams": plan.get("workstreams", []),
        "standard_algorithm_matches": plan.get("standard_algorithm_matches", []),
        "recommended_templates": recommended_templates,
        "staged_rollout": staged_rollout,
        "config_findings": cfg_audit.get("findings", []),
        "certificate_findings": cert_findings,
        "dry_run_patch_diffs": plan.get("dry_run_patch_diffs", []),
        "exported_bundle": None,
    }

    if changed_since is not None and changed_files is not None:
        body["changed_since"] = {"ref": str(changed_since), "files_considered": len(changed_files)}
    if cache_dir is not None and "cache_stats" in cfg_audit:
        body["cache_stats"] = cfg_audit["cache_stats"]

    # 5a. Baseline, SARIF, and Drift files (AFTER all target_dir reads, like the bundle below)
    if write_baseline is not None:
        atomic_write_text(Path(write_baseline), json.dumps(
            build_baseline(all_findings, aggregates={"bn254_extra": bn_extra}), indent=2) + "\n")
        body["baseline_written"] = {"file": Path(write_baseline).name,
                                    "fingerprinted_findings": len(all_findings) - sum(
                                        1 for f in all_findings if str(f.get("rule_id", "")).startswith("sec-"))}
    if sarif_out is not None:
        ranked = sorted(new_findings, key=lambda f: -_SEVERITY_ORDER.get(str(f.get("severity", "")).upper(), 0))
        sarif_doc = export_findings_to_sarif(ranked[:MAX_EXPORT_FINDINGS])
        atomic_write_text(Path(sarif_out), json.dumps(sarif_doc, indent=2) + "\n")
        body["sarif_written"] = {"file": Path(sarif_out).name, "results": len(ranked[:MAX_EXPORT_FINDINGS]),
                                 "truncated": len(ranked) > MAX_EXPORT_FINDINGS}
    if drift_out is not None:
        drift_doc = _build_drift_report(
            new_findings,
            target_name=target_dir.name or ".",
            baseline_name=Path(baseline).name if baseline is not None else None,
        )
        atomic_write_text(Path(drift_out), json.dumps(drift_doc, indent=2) + "\n")
        body["drift_written"] = {
            "file": Path(drift_out).name,
            "new_drift_issues": drift_doc["new_drift_issues_count"],
        }

    # 5. Optional self-contained protection bundle export (AFTER all target_dir reads!)
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        patches_dir = out_dir / "dry_run_patches"
        tpl_dir = out_dir / "recommended_templates"
        reject_symlink_components(patches_dir)
        reject_symlink_components(tpl_dir)
        written_patches: List[str] = []
        written_templates: List[str] = []

        diffs = plan.get("dry_run_patch_diffs", [])
        if diffs:
            patches_dir.mkdir(parents=True, exist_ok=True)
            for diff_item in diffs[:_MAX_EXPORTED_PATCHES]:
                rel_f = str(diff_item.get("file", "config"))
                pname = _safe_artifact_filename(rel_f, suffix=".patch")
                atomic_write_text(patches_dir / pname, str(diff_item.get("unified_diff", "")))
                written_patches.append(f"dry_run_patches/{pname}")

        if recommended_templates:
            tpl_dir.mkdir(parents=True, exist_ok=True)
            for rel_tpl in recommended_templates:
                src_tpl = resolve_data_file(rel_tpl)
                if src_tpl.is_file():
                    tname = _safe_artifact_filename(rel_tpl)
                    # Preserve original extension for readability
                    orig_name = Path(rel_tpl).name
                    safe_orig = _SAFE_NAME_RE.sub("_", orig_name).strip("._") or tname
                    dest_p = tpl_dir / safe_orig
                    if dest_p.exists():
                        dest_p = tpl_dir / tname
                    atomic_write_text(dest_p, src_tpl.read_text(encoding="utf-8", errors="replace"))
                    written_templates.append(f"recommended_templates/{dest_p.name}")

        cbom_path = out_dir / "cbom.cdx.json"
        atomic_write_text(cbom_path, json.dumps(cbom_doc, indent=2) + "\n")

        body["exported_bundle"] = {
            "out_dir": out_dir.name,
            "cbom_file": "cbom.cdx.json",
            "report_json": "quick_protect_report.json",
            "summary_markdown": "quick_protect_summary.md",
            "dry_run_patches": written_patches,
            "recommended_templates_copied": written_templates,
        }

    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    body["integrity_sha256"] = hashlib.sha256(canonical).hexdigest()

    if out_dir is not None:
        atomic_write_text(out_dir / "quick_protect_report.json", json.dumps(body, indent=2) + "\n")
        atomic_write_text(out_dir / "quick_protect_summary.md", render_quick_protect_markdown(body))

    return body


def render_quick_protect_markdown(report: Dict[str, Any]) -> str:
    """Render a clean, actionable Markdown summary for PR comments, security tickets, or CLI output."""
    sev = report.get("severity_counts", {})
    cbom = report.get("cbom_summary", {})
    swan = report.get("strongswan_template_selection", {}) or {}
    lines: List[str] = [
        f"# CryptoShield Quick-Protect Report (`{report.get('profile', 'oss').upper()}` profile)",
        "",
        f"- **Verdict:** `{report.get('verdict')}` (`fail_on={report.get('fail_on')}`, blocking findings: `{report.get('blocking_findings_count', 0)}`)",
        f"- **Target:** `{report.get('target_dir')}` (`{report.get('files_scanned', 0)}` files scanned, `{report.get('certificate_files_audited', 0)}` certificate files audited)",
        f"- **Findings:** `CRITICAL={sev.get('CRITICAL', 0)}` · `HIGH={sev.get('HIGH', 0)}` · `MEDIUM={sev.get('MEDIUM', 0)}` · `LOW={sev.get('LOW', 0)}` · `suppressed={report.get('suppressed_count', 0)}`",
    ]
    bl = report.get("baseline") or None
    if bl:
        lines.append(f"- **Baseline (`{bl.get('file')}`):** `{bl.get('new_findings', 0)}` new findings gate `fail_on`; `{bl.get('known_findings', 0)}` known findings accepted for now (secret/key-leak rules are never baselined)")
    lines += [
        f"- **CBOM (CycloneDX {cbom.get('spec_version', '1.6')}):** `{cbom.get('components_count', 0)}` assets (`hndl_exposed_count={cbom.get('hndl_exposed_count', 0)}`)",
        f"- **Dry-Run Safe Patch Diffs:** `{report.get('dry_run_patch_diffs_count', 0)}` (read-only; review before applying)",
        f"- **strongSwan Selection (Option B):** `{swan.get('template', STRONGSWAN_59_TEMPLATE)}` (`{swan.get('version_tier', 'strongswan-5.9-lts')}`)",
        f"- **Integrity SHA-256:** `{report.get('integrity_sha256', '')}`",
        "",
        "## Staged Rollout Plan (Zero-Lockout)",
        "",
    ]
    for step in report.get("staged_rollout", []):
        lines.append(f"### {step.get('phase')} (`{step.get('mode')}`)")
        for act in step.get("actions", []):
            lines.append(f"- {act}")
        lines.append("")

    ws_action = [w for w in report.get("workstreams", []) if w.get("status") == "ACTION_REQUIRED"]
    if ws_action:
        lines.extend(["## Active Workstreams Requiring Action", ""])
        for w in ws_action:
            lines.append(
                f"- **{w['workstream']} ({w['priority']}) — {w['domain']}:** `{w['findings']}` finding(s) "
                f"(`P0={w['p0_findings']}`, `P1={w['p1_findings']}`)"
            )
        lines.append("")

    tpls = report.get("recommended_templates", [])
    if tpls:
        lines.extend(["## Recommended Plan B Drop-In Templates", ""])
        for t in tpls:
            lines.append(f"- `{t}`")
        lines.append("")

    lines.extend(["## Epistemic & Deployment Notes", ""])
    for note in report.get("epistemic_notes", []):
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)
