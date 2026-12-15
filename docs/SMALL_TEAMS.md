# CryptoShield for open-source maintainers and small IT teams

This guide is for a team with no cryptographer and limited time. It takes about 15 minutes, needs only Python 3.11+, and changes nothing in your repository except the files you choose to commit.

## 1. Look once (2 minutes)

```bash
pip install socrate-crypto            # no dependencies
socrate-crypto quick-protect --dir . --format md --out-dir ../cryptoshield-out
```

- **Report:** read the Markdown in the terminal. `../cryptoshield-out/` holds the JSON report, a CycloneDX CBOM, **dry-run patches** (never applied for you) and hardened templates.
- **Fix first:** CRITICAL findings, especially `sec-*` (a leaked private key, seed or token). Rotate the secret, then remove it from Git history. Deleting the file is not enough.

## 2. Accept the past and block the future (3 minutes)

Most repositories have legacy findings that cannot all be fixed this week. Record them once:

```bash
socrate-crypto quick-protect --dir . --write-baseline .cryptoshield-baseline.json
git add .cryptoshield-baseline.json && git commit -m "chore: CryptoShield baseline"
```

From now on, `--baseline .cryptoshield-baseline.json` makes only **new** findings count toward `--fail-on`:
- Everything is still reported.
- Moving code around does not turn a known finding into a new one.
- A second copy of a known weakness is new.
- **Secret and key-leak findings are never baselined.** A leaked key keeps blocking until it is removed.

To shrink the baseline as you fix things, regenerate it and review the diff in a pull request.

## 3. CI in one step (5 minutes)

`.github/workflows/cryptoshield.yml`:

```yaml
name: CryptoShield
on: [push, pull_request]
permissions:
  contents: read
jobs:
  quick-protect:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # SARIF upload to code scanning; drop it if you do not use code scanning
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - uses: xaviercallens/SocrateAI-Scientific-CryptoShield@<commit-sha>   # pin a commit, update with Dependabot
        with:
          baseline: .cryptoshield-baseline.json
          # profile: enterprise   # stricter: fails on HIGH instead of CRITICAL
```

- **Job summary:** the Markdown report is posted there.
- **Code scanning:** findings appear as alerts, new ones only when a baseline is set. On fork PRs without `security-events: write`, the upload is skipped without failing the job.
- **Exit codes:** `0` = pass, `1` = blocking findings, `2` = the tool could not run (bad baseline file, unreadable directory).
- **Other CI systems:** run the same command and keep `--sarif-out cryptoshield.sarif`. GitLab, Azure DevOps and Jenkins all ingest SARIF 2.1.0.

## 4. Before every commit (optional, 2 minutes)

`.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/xaviercallens/SocrateAI-Scientific-CryptoShield
    rev: <tag or commit SHA>
    hooks:
      - id: cryptoshield
        args: [--baseline, .cryptoshield-baseline.json]
```

The hook scans the whole tree read-only, because crypto findings depend on context across files.

- **Speed:** measured on a laptop, a 36-file service takes about 1 s and Flask (230 files) about 10 s. A 600-file repository full of crypto test fixtures takes about 2 minutes.
- **Larger repositories:** run the hook at push time instead of every commit, with `stages: [pre-push]` under the hook id. CI still checks every pull request.

## 5. When a finding is wrong

- **One line:** end it with a reviewed suppression, for example `ssl_protocols TLSv1.2;  # cryptoshield: ignore tls-legacy-protocol -- legacy POS terminals, ticket OPS-123`. The rule id and a reason after `--` are required.
- **A whole path** (vendored code, test fixtures): add a glob to `.cryptoshieldignore` at the repository root, one per line, for example `third_party/` or `tests/fixtures/*.pem`. The first path segment must be literal: `*.py` or `**/` are refused, so one line cannot silence the whole tree.
- `sec-*` secret rules cannot be suppressed either way, by design.
- Please open an issue with the snippet (redact anything real). False positives are bugs.

## 6. Keep it current (monthly, 1 minute)

- **Upgrade:** `pip install -U socrate-crypto`, or bump the pinned action SHA (Dependabot can do it: `package-ecosystem: github-actions`).
- **Threat feed:** check it with `socrate-crypto threat-feed --verify --require-signed`. The signed feed ships inside the package.
- **Templates:** before you apply a recommended template on a server, test it on one host. The templates are written to load on current LTS products (HAProxy 2.8, OpenSSH 9.6, strongSwan 5.9) without locking users out. Your fleet may differ.

## What CryptoShield does not do

- It does not change files, rotate keys or restart services.
- It does not send data anywhere. It runs offline, apart from the optional threat-feed fetch.
- It does not replace a penetration test or a code review. It finds known-weak cryptography, broken TLS verification, cleartext channels and leaked secrets in configuration and code.
