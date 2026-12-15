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


if __name__ == "__main__":
    unittest.main()
