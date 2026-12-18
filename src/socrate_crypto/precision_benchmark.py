"""OSS Precision Benchmark Harness for SocrateAI CryptoShield (Roadmap Direction 2).

Measures per-rule precision (`TP / (TP + FP)`), recall (`TP / (TP + FN)`), and scan throughput
across:
1. A deterministic offline ground-truth corpus (`OFFLINE_PRECISION_CASES`) encoding both
   true positives and confirmed real-world OSS benign controls (Flask docstrings, JS/TS JSDoc,
   Go/Rust doc comments, Kong ACL pairs, JWT/JDK deny-lists, hardened mesh/DB/KMS configs).
2. A curated 25-repository public OSS corpus (`OSS_BENCHMARK_CORPUS`) executed weekly by
   `.github/workflows/oss-precision-benchmark.yml` to track findings and scan speed over time.
"""

from __future__ import annotations

import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .quick_protect import run_quick_protect
from .tls_pki_auditor import audit_config_directory


@dataclass(frozen=True)
class OssRepoSpec:
    """Public OSS repository entry for the weekly precision & speed benchmark."""

    slug: str
    category: str
    url: str
    subdir: str = ""


# 25 popular OSS repositories spanning Python, Go, Rust, proxies, K8s manifests, Helm charts, and IAM/Vault.
OSS_BENCHMARK_CORPUS: Tuple[OssRepoSpec, ...] = (
    OssRepoSpec("pallets/flask", "python-web", "https://github.com/pallets/flask.git"),
    OssRepoSpec("django/django", "python-web", "https://github.com/django/django.git", "django/core"),
    OssRepoSpec("psf/requests", "python-http", "https://github.com/psf/requests.git"),
    OssRepoSpec("fastapi/fastapi", "python-web", "https://github.com/fastapi/fastapi.git", "fastapi"),
    OssRepoSpec("pallets/werkzeug", "python-web", "https://github.com/pallets/werkzeug.git", "src"),
    OssRepoSpec("pallets/click", "python-cli", "https://github.com/pallets/click.git", "src"),
    OssRepoSpec("sqlalchemy/sqlalchemy", "python-db", "https://github.com/sqlalchemy/sqlalchemy.git", "lib/sqlalchemy/dialects"),
    OssRepoSpec("paramiko/paramiko", "python-ssh", "https://github.com/paramiko/paramiko.git", "paramiko"),
    OssRepoSpec("pyca/cryptography", "python-crypto", "https://github.com/pyca/cryptography.git", "src/cryptography/x509"),
    OssRepoSpec("jpadilla/pyjwt", "python-jwt", "https://github.com/jpadilla/pyjwt.git", "jwt"),
    OssRepoSpec("urllib3/urllib3", "python-http", "https://github.com/urllib3/urllib3.git", "src"),
    OssRepoSpec("envoyproxy/envoy", "proxy", "https://github.com/envoyproxy/envoy.git", "configs"),
    OssRepoSpec("caddyserver/caddy", "proxy", "https://github.com/caddyserver/caddy.git", "modules/caddytls"),
    OssRepoSpec("traefik/traefik", "proxy", "https://github.com/traefik/traefik.git", "pkg/tls"),
    OssRepoSpec("kubernetes/ingress-nginx", "k8s-manifests", "https://github.com/kubernetes/ingress-nginx.git", "charts"),
    OssRepoSpec("cert-manager/cert-manager", "k8s-pki", "https://github.com/cert-manager/cert-manager.git", "deploy/charts"),
    OssRepoSpec("istio/istio", "service-mesh", "https://github.com/istio/istio.git", "manifests/charts"),
    OssRepoSpec("linkerd/linkerd2", "service-mesh", "https://github.com/linkerd/linkerd2.git", "charts"),
    OssRepoSpec("kubernetes-sigs/external-dns", "k8s-helm", "https://github.com/kubernetes-sigs/external-dns.git", "charts"),
    OssRepoSpec("argoproj/argo-cd", "gitops", "https://github.com/argoproj/argo-cd.git", "manifests/base"),
    OssRepoSpec("hashicorp/vault", "secrets-kms", "https://github.com/hashicorp/vault.git", "command/server"),
    OssRepoSpec("keycloak/keycloak", "iam-oidc", "https://github.com/keycloak/keycloak.git", "quarkus/config-api"),
    OssRepoSpec("Kong/kong", "api-gateway", "https://github.com/Kong/kong.git", "kong/plugins/jwt"),
    OssRepoSpec("helm/helm", "k8s-helm", "https://github.com/helm/helm.git", "pkg/tlsutil"),
    OssRepoSpec("kubernetes/examples", "k8s-manifests", "https://github.com/kubernetes/examples.git", "staging"),
)


@dataclass(frozen=True)
class LabeledPrecisionCase:
    """Single labeled test case for offline precision/recall verification."""

    case_id: str
    rel_path: str
    content: str
    expected_rules: Tuple[str, ...]  # empty tuple => confirmed benign OSS control (any hit is an FP!)
    note: str


OFFLINE_PRECISION_CASES: Tuple[LabeledPrecisionCase, ...] = (
    # --- Real-world benign OSS controls (expected_rules = ()) ---
    LabeledPrecisionCase(
        "benign-flask-docstring-sha1",
        "src/flask/sessions.py",
        'class SecureCookieSessionInterface:\n    """Legacy docs mention ``hashlib.sha1`` and MD5."""\n    digest = "sha384"\n',
        (),
        "PR #10/#12 Flask docstring control (PEP 257 & Sphinx)",
    ),
    LabeledPrecisionCase(
        "benign-jsdoc-sha1-rs256",
        "src/auth/token.ts",
        "/**\n * Do not use crypto.createHash('sha1') or RS256.\n * @example verify(tok, { algorithms: ['ES384'] })\n */\nexport const ALG = 'ES384';\n",
        (),
        "Issue #21 JS/TS JSDoc multiline comment control",
    ),
    LabeledPrecisionCase(
        "benign-go-rust-doc-comments",
        "pkg/tls/doc.go",
        "// Avoid P-256, TLSv1.0, and InsecureSkipVerify: true in production.\npackage tls\nconst MinVer = \"TLSv1.3\"\n",
        (),
        "Issue #22 Go doc-comment control",
    ),
    LabeledPrecisionCase(
        "benign-jwt-denylist-yaml",
        "config/jwt_policy.yaml",
        "blocked_jwt_algorithms:\n  - none\n  - HS256\n  - RS256\nallowed_algorithms:\n  - ES384\n",
        (),
        "Multiline JWT deny-list control",
    ),
    LabeledPrecisionCase(
        "benign-kong-anonymous-with-acl",
        "gateway/kong.yaml",
        "_format_version: '3.0'\nplugins:\n  - name: mtls-auth\n    config:\n      anonymous: guest-user\n  - name: acl\n    config:\n      allow: [admins, guests]\n",
        (),
        "PR #9 Kong anonymous+acl mixed-access control",
    ),
    LabeledPrecisionCase(
        "benign-istio-strict-mtls",
        "mesh/peerauth.yaml",
        "apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\nspec:\n  mtls:\n    mode: STRICT\n",
        (),
        "Hardened Istio PeerAuthentication STRICT control",
    ),
    LabeledPrecisionCase(
        "benign-postgres-tls13",
        "db/postgresql.conf",
        "ssl = on\nssl_min_protocol_version = 'TLSv1.3'\n",
        (),
        "Hardened PostgreSQL TLSv1.3 control",
    ),
    LabeledPrecisionCase(
        "benign-mysql-tls13",
        "db/my.cnf",
        "[mysqld]\nrequire_secure_transport = ON\ntls_version = TLSv1.3\n",
        (),
        "Hardened MySQL TLSv1.3 control",
    ),
    LabeledPrecisionCase(
        "benign-ibmmq-tls13",
        "mq/channel.mqsc",
        "DEFINE CHANNEL(APP.SVRCONN) CHLTYPE(SVRCONN) SSLCAUTH(REQUIRED) SSLCIPH(ANY_TLS13_OR_HIGHER)\n",
        (),
        "Hardened IBM MQ TLS 1.3 control",
    ),
    LabeledPrecisionCase(
        "benign-kms-p384-rotation",
        "infra/kms.tf",
        'resource "aws_kms_key" "ok" {\n  enable_key_rotation = true\n  customer_master_key_spec = "ECC_NIST_P384"\n}\n',
        (),
        "Hardened Terraform AWS KMS P-384 + rotation control",
    ),
    LabeledPrecisionCase(
        "benign-public-sha256-digest",
        "release/checksums.txt",
        "sha256_digest = 'b1ea726e81279842545f41fadb87887d735f9b0b2c14d4439b4168f39c656b8d'\n",
        (),
        "Public SHA-256 digest (not a raw hex private key)",
    ),
    # --- Confirmed true-positive cases ---
    LabeledPrecisionCase(
        "tp-python-hashlib-new-sha1",
        "src/legacy_hash.py",
        'import hashlib\ndef digest(b: bytes):\n    return hashlib.new("sha1")\n',
        ("crypto-weak-hash",),
        "Python hashlib.new('sha1') runtime call",
    ),
    LabeledPrecisionCase(
        "tp-node-createhash-sha1",
        "src/legacy_hash.js",
        "const crypto = require('crypto');\nconst h = crypto.createHash('sha1').update('x');\n",
        ("crypto-weak-hash",),
        "Node.js crypto.createHash('sha1') runtime call",
    ),
    LabeledPrecisionCase(
        "tp-istio-permissive",
        "mesh/permissive.yaml",
        "apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\nspec:\n  mtls:\n    mode: PERMISSIVE\n",
        ("mesh-mtls-permissive-or-weak",),
        "Istio PeerAuthentication PERMISSIVE (single canonical finding)",
    ),
    LabeledPrecisionCase(
        "tp-linkerd-unauth-server",
        "mesh/linkerd.yaml",
        "apiVersion: policy.linkerd.io/v1beta1\nkind: Server\nspec:\n  accessPolicy: all-unauthenticated\n",
        ("ztna-or-linkerd-policy-weak",),
        "Linkerd Server all-unauthenticated (single canonical finding)",
    ),
    LabeledPrecisionCase(
        "tp-linkerd-unauth-authz",
        "mesh/linkerd_authz.yaml",
        "apiVersion: policy.linkerd.io/v1beta1\nkind: ServerAuthorization\nspec:\n  client:\n    unauthenticated: {}\n",
        ("service-mesh-mtls-weak",),
        "Linkerd ServerAuthorization unauthenticated: {}",
    ),
    LabeledPrecisionCase(
        "tp-postgres-tls11",
        "db/postgresql.conf",
        "ssl = on\nssl_min_protocol_version = 'TLSv1.1'\n",
        ("database-server-tls-weak",),
        "PostgreSQL ssl_min_protocol_version TLSv1.1",
    ),
    LabeledPrecisionCase(
        "tp-mysql-tls11",
        "db/my.cnf",
        "[mysqld]\nrequire_secure_transport = ON\ntls_version = TLSv1.1,TLSv1.2\n",
        ("database-server-tls-weak",),
        "MySQL legacy tls_version TLSv1.1",
    ),
    LabeledPrecisionCase(
        "tp-ibmmq-sslcauth-opt",
        "mq/weak.mqsc",
        "DEFINE CHANNEL(APP.SVRCONN) CHLTYPE(SVRCONN) SSLCAUTH(OPTIONAL) SSLCIPH(ANY_TLS13_OR_HIGHER)\n",
        ("ibm-mq-tls-weak",),
        "IBM MQ SSLCAUTH(OPTIONAL)",
    ),
    LabeledPrecisionCase(
        "tp-apigee-hs256",
        "gw/vj.xml",
        "<VerifyJWT name='VJ-1'><Algorithm>HS256</Algorithm></VerifyJWT>\n",
        ("api-gateway-jwt-mtls-weak",),
        "Apigee VerifyJWT HS256 (single deduplicated finding)",
    ),
    LabeledPrecisionCase(
        "tp-kms-wildcard-policy",
        "kms/open_policy.json",
        '{"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "kms:*", "Resource": "*"}]}\n',
        ("cloud-kms-hsm-policy-weak",),
        "KMS wildcard Principal + kms:* policy",
    ),
    LabeledPrecisionCase(
        "tp-hardcoded-pem-key",
        "secrets/leak.py",
        'KEY = """-----BEGIN RSA PRIVATE KEY-----\nREDACTED_TEST_BODY_NOT_ASN1\n-----END RSA PRIVATE KEY-----"""\n',
        ("sec-hardcoded-private-key",),
        "Hardcoded PEM private key header",
    ),
)


def run_offline_precision_benchmark(
    *,
    cases: Sequence[LabeledPrecisionCase] = OFFLINE_PRECISION_CASES,
    min_precision: float = 0.98,
) -> Dict[str, Any]:
    """Evaluate per-rule precision and recall across the deterministic offline labeled corpus."""
    t0 = time.monotonic()
    per_rule: Dict[str, Dict[str, int]] = {}
    case_results: List[Dict[str, Any]] = []

    def _bucket(rule_id: str) -> Dict[str, int]:
        return per_rule.setdefault(rule_id, {"tp": 0, "fp": 0, "fn": 0})

    for case in cases:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            fpath = root / case.rel_path
            fpath.parent.mkdir(parents=True, exist_ok=True)
            fpath.write_text(case.content, encoding="utf-8")
            rep = audit_config_directory(root)
            actual = [str(f["rule_id"]) for f in rep["findings"]]

        expected_set = set(case.expected_rules)
        actual_set = set(actual)
        tps = sorted(expected_set & actual_set)
        fps = sorted(actual_set - expected_set)
        fns = sorted(expected_set - actual_set)

        for r in tps:
            _bucket(r)["tp"] += 1
        for r in fps:
            _bucket(r)["fp"] += 1
        for r in fns:
            _bucket(r)["fn"] += 1

        case_results.append(
            {
                "case_id": case.case_id,
                "rel_path": case.rel_path,
                "expected_rules": list(case.expected_rules),
                "actual_rules": sorted(actual_set),
                "tp": tps,
                "fp": fps,
                "fn": fns,
                "passed": (not fps and not fns),
                "note": case.note,
            }
        )

    rule_metrics: List[Dict[str, Any]] = []
    tot_tp = tot_fp = tot_fn = 0
    for rid in sorted(per_rule):
        b = per_rule[rid]
        tp, fp, fn = b["tp"], b["fp"], b["fn"]
        tot_tp += tp
        tot_fp += fp
        tot_fn += fn
        prec = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        rule_metrics.append(
            {
                "rule_id": rid,
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "precision": round(prec, 4),
                "recall": round(rec, 4),
            }
        )

    overall_precision = tot_tp / (tot_tp + tot_fp) if (tot_tp + tot_fp) > 0 else 1.0
    overall_recall = tot_tp / (tot_tp + tot_fn) if (tot_tp + tot_fn) > 0 else 1.0
    elapsed = round(time.monotonic() - t0, 3)

    return {
        "mode": "offline",
        "cases_total": len(cases),
        "cases_passed": sum(1 for c in case_results if c["passed"]),
        "total_tp": tot_tp,
        "total_fp": tot_fp,
        "total_fn": tot_fn,
        "overall_precision": round(overall_precision, 4),
        "overall_recall": round(overall_recall, 4),
        "min_precision_threshold": min_precision,
        "passed": overall_precision >= min_precision and tot_fn == 0,
        "elapsed_seconds": elapsed,
        "per_rule": rule_metrics,
        "cases": case_results,
    }


def run_oss_clone_benchmark(
    *,
    repos: Sequence[OssRepoSpec] = OSS_BENCHMARK_CORPUS,
    max_repos: int = 25,
    timeout_per_repo_sec: int = 90,
) -> Dict[str, Any]:
    """Shallow-clone public OSS repositories and measure quick-protect speed & per-rule finding counts."""
    t0 = time.monotonic()
    selected = list(repos[: max(1, max_repos)])
    repo_rows: List[Dict[str, Any]] = []
    rule_totals: Dict[str, int] = {}

    with tempfile.TemporaryDirectory(prefix="cryptoshield_oss_bench_") as td:
        base = Path(td).resolve()
        cache_root = base / "cache"
        cache_root.mkdir()
        for spec in selected:
            dest = base / spec.slug.replace("/", "__")
            clone_t0 = time.monotonic()
            proc = subprocess.run(
                ["git", "clone", "--depth", "1", "--quiet", spec.url, str(dest)],
                capture_output=True,
                text=True,
                timeout=timeout_per_repo_sec,
            )
            if proc.returncode != 0:
                repo_rows.append(
                    {
                        "slug": spec.slug,
                        "category": spec.category,
                        "status": "CLONE_FAILED",
                        "error": proc.stderr.strip()[:200],
                    }
                )
                continue
            scan_target = (dest / spec.subdir) if spec.subdir else dest
            if not scan_target.is_dir():
                scan_target = dest
            scan_t0 = time.monotonic()
            rep = run_quick_protect(
                scan_target,
                profile="oss",
                skip_doctor=True,
                skip_feed=True,
                cache_dir=cache_root / spec.slug.replace("/", "__"),
            )
            scan_sec = round(time.monotonic() - scan_t0, 3)
            files_n = int(rep.get("files_scanned", 0))
            by_rule: Dict[str, int] = {}
            for f in (*rep.get("config_findings", []), *rep.get("certificate_findings", [])):
                rid = str(f.get("rule_id", "unknown"))
                by_rule[rid] = by_rule.get(rid, 0) + 1
                rule_totals[rid] = rule_totals.get(rid, 0) + 1
            repo_rows.append(
                {
                    "slug": spec.slug,
                    "category": spec.category,
                    "status": "SCANNED",
                    "files_scanned": files_n,
                    "scan_seconds": scan_sec,
                    "files_per_sec": round(files_n / scan_sec, 1) if scan_sec > 0 else float(files_n),
                    "total_findings": sum(by_rule.values()),
                    "severity_counts": rep.get("severity_counts", {}),
                    "findings_by_rule": by_rule,
                    "clone_seconds": round(scan_t0 - clone_t0, 2),
                }
            )

    return {
        "mode": "clone",
        "repos_attempted": len(selected),
        "repos_scanned": sum(1 for r in repo_rows if r.get("status") == "SCANNED"),
        "elapsed_seconds": round(time.monotonic() - t0, 2),
        "rule_totals": dict(sorted(rule_totals.items(), key=lambda kv: (-kv[1], kv[0]))),
        "repos": repo_rows,
        "corpus": [asdict(s) for s in selected],
    }


def render_precision_markdown(report: Dict[str, Any]) -> str:
    """Render an offline precision or live OSS clone benchmark report as Markdown."""
    mode = report.get("mode", "offline")
    if mode == "offline":
        lines = [
            "# CryptoShield Offline Precision & Recall Benchmark",
            "",
            f"- **Verdict:** `{'PASS' if report.get('passed') else 'FAIL'}` "
            f"(Precision: `{report['overall_precision']:.2%}`, Recall: `{report['overall_recall']:.2%}`, "
            f"Threshold: `>= {report['min_precision_threshold']:.0%}`)",
            f"- **Cases:** `{report['cases_passed']}/{report['cases_total']}` passed "
            f"(`TP={report['total_tp']}`, `FP={report['total_fp']}`, `FN={report['total_fn']}`) in `{report['elapsed_seconds']}s`",
            "",
            "| Rule ID | TP | FP | FN | Precision | Recall |",
            "| :--- | :---: | :---: | :---: | :---: | :---: |",
        ]
        for rm in report.get("per_rule", []):
            lines.append(
                f"| `{rm['rule_id']}` | {rm['tp']} | {rm['fp']} | {rm['fn']} | {rm['precision']:.2%} | {rm['recall']:.2%} |"
            )
        lines.append("")
        return "\n".join(lines)

    lines = [
        "# CryptoShield Weekly OSS Repository Benchmark",
        "",
        f"- **Repositories Scanned:** `{report['repos_scanned']}/{report['repos_attempted']}` in `{report['elapsed_seconds']}s`",
        "",
        "| Repository | Category | Files | Scan (s) | Files/s | Findings | CRITICAL | HIGH |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in report.get("repos", []):
        if r.get("status") != "SCANNED":
            lines.append(f"| `{r['slug']}` | {r['category']} | — | — | — | `{r.get('status')}` | — | — |")
            continue
        sc = r.get("severity_counts", {})
        lines.append(
            f"| `{r['slug']}` | {r['category']} | {r['files_scanned']} | {r['scan_seconds']} | "
            f"{r['files_per_sec']} | {r['total_findings']} | {sc.get('CRITICAL', 0)} | {sc.get('HIGH', 0)} |"
        )
    if report.get("rule_totals"):
        lines.extend(["", "## Findings by Rule (for weekly FP triage)", "", "| Rule ID | Total Hits |", "| :--- | ---: |"])
        for rid, cnt in report["rule_totals"].items():
            lines.append(f"| `{rid}` | {cnt} |")
    lines.append("")
    return "\n".join(lines)
