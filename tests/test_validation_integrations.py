"""Guards for the drop-in integrations (action.yml, .pre-commit-hooks.yaml) used by small teams.

- every `uses:` is pinned to a full commit SHA (supply-chain hygiene the scanner itself recommends);
- action inputs reach shell only through `env:`, never `${{ inputs.* }}` inside `run:` (script injection);
- the pre-commit entry and the action's flags exist in the quick-protect CLI.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ACTION = ROOT / "action.yml"
HOOKS = ROOT / ".pre-commit-hooks.yaml"


def _run_blocks(text: str) -> list:
    blocks, cur, ind = [], None, None
    for line in text.splitlines():
        m = re.match(r"^(\s*)run:\s*\|\s*$", line)
        if m:
            cur, ind = [], len(m.group(1))
            blocks.append(cur)
            continue
        if cur is not None:
            if line.strip() and len(line) - len(line.lstrip()) <= ind:
                cur = None
            else:
                cur.append(line)
    return ["\n".join(b) for b in blocks]


class TestDropInIntegrations(unittest.TestCase):
    def test_action_pins_every_action_to_a_commit_sha(self) -> None:
        uses = re.findall(r"^\s*(?:-\s+)?uses:\s*(\S+)", ACTION.read_text(), re.M)
        self.assertTrue(uses)
        for ref in uses:
            self.assertRegex(ref, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$", ref)

    def test_action_inputs_never_interpolated_into_shell(self) -> None:
        for block in _run_blocks(ACTION.read_text()):
            self.assertNotIn("${{", block)

    def test_action_and_hook_flags_exist_in_the_cli(self) -> None:
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        helptext = subprocess.run([sys.executable, "-m", "socrate_crypto.cli", "quick-protect", "--help"],
                                  capture_output=True, text=True, env=env, check=True).stdout
        flags = set(re.findall(r"--[a-z][a-z-]+", ACTION.read_text() + HOOKS.read_text()))
        for flag in sorted(flags - {"--no-deps", "--quiet", "--disable-pip-version-check", "--baseline", "--profile"}):
            self.assertIn(flag, helptext, flag)
        for flag in ("--baseline", "--profile", "--sarif-out", "--write-baseline"):
            self.assertIn(flag, helptext)

    def test_hook_scans_the_whole_tree_without_filenames(self) -> None:
        text = HOOKS.read_text()
        self.assertIn("id: cryptoshield", text)
        self.assertIn("pass_filenames: false", text)
        self.assertIn("entry: socrate-crypto quick-protect --dir .", text)

    def test_yaml_configs_have_no_unquoted_colon_space_in_plain_scalars(self) -> None:
        """Guard against YAML 1.2 plain-scalar `: ` syntax errors (e.g. Dependabot `/action.yml not parseable`)."""
        targets = [ACTION, HOOKS, ROOT / ".github" / "dependabot.yml"]
        targets.extend(sorted((ROOT / ".github" / "workflows").glob("*.y*ml")))
        for path in targets:
            in_block_scalar = False
            block_ind = -1
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                ind = len(line) - len(line.lstrip(" "))
                if in_block_scalar:
                    if ind > block_ind:
                        continue
                    in_block_scalar = False
                m = re.match(r"^\s*(?:-\s+)?[A-Za-z0-9_.-]+\s*:\s*(.*)$", line)
                if not m:
                    continue
                val = m.group(1).strip()
                if not val or val in {"|", ">", "|-", ">-", "|+", ">+"}:
                    if val.startswith(("|", ">")):
                        in_block_scalar = True
                        block_ind = ind
                    continue
                if val.startswith(('"', "'", "[", "{")):
                    continue
                # Strip inline `# comment` before checking for unquoted `: `
                code_val = re.split(r"\s+#", val, maxsplit=1)[0]
                if "://" in code_val:
                    code_val = re.sub(r"https?://\S+", "", code_val)
                with self.subTest(file=path.name, line=lineno):
                    self.assertNotIn(
                        ": ",
                        code_val,
                        f"{path.name}:{lineno} has unquoted `: ` in plain YAML scalar: {val!r}",
                    )

    def test_fast_restart_backup_and_restore_from_shallow_clone(self) -> None:
        """Regression for main CI exit 128: backup_fast_restart.sh + restore_fast_restart.sh must work on --depth 1 clones."""
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            t = Path(td).resolve()
            shallow = t / "shallow_repo"
            subprocess.run(
                ["git", "clone", "--depth", "1", f"file://{ROOT}", str(shallow)],
                capture_output=True, text=True, check=True,
            )
            # Copy the updated backup script into the shallow clone so the test exercises the current tree
            (shallow / "scripts" / "backup_fast_restart.sh").write_text(
                (ROOT / "scripts" / "backup_fast_restart.sh").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            bdir = t / "backups"
            env = dict(os.environ, BACKUP_DIR=str(bdir), RELEASE_TAG="v1.0.0-shallow")
            bproc = subprocess.run(
                ["bash", str(shallow / "scripts" / "backup_fast_restart.sh")],
                capture_output=True, text=True, check=True, env=env,
            )
            self.assertIn("FAST_RESTART_BACKUP: PASS", bproc.stdout)
            restored = t / "restored"
            rproc = subprocess.run(
                [
                    "bash",
                    str(ROOT / "scripts" / "restore_fast_restart.sh"),
                    "--archive",
                    str(bdir / "latest-fast-restart.tar.gz"),
                    "--dest",
                    str(restored),
                ],
                capture_output=True, text=True, check=True,
            )
            self.assertIn("FAST_RESTART_RESTORE: PASS", rproc.stdout)
            self.assertTrue((restored / "src" / "socrate_crypto" / "mini_cirg.py").is_file())


if __name__ == "__main__":
    unittest.main()
