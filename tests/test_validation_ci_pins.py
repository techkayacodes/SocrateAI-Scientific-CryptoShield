"""CI supply-chain guard: every third-party action in .github/workflows is pinned to a full commit SHA, and
write permissions are granted per job, never at workflow level (the hygiene CryptoShield recommends to users)."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

WORKFLOWS = sorted((Path(__file__).resolve().parent.parent / ".github" / "workflows").glob("*.y*ml"))


class TestWorkflowPins(unittest.TestCase):
    def test_workflows_exist(self) -> None:
        self.assertTrue(WORKFLOWS)

    def test_every_action_is_pinned_to_a_commit_sha(self) -> None:
        for wf in WORKFLOWS:
            for ref in re.findall(r"^\s*(?:-\s+)?uses:\s*(\S+)", wf.read_text(), re.M):
                if ref.startswith("./"):
                    continue
                with self.subTest(workflow=wf.name, ref=ref):
                    self.assertRegex(ref, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")

    def test_no_write_permission_at_workflow_level(self) -> None:
        for wf in WORKFLOWS:
            m = re.search(r"^permissions:\s*\n((?:[ \t]+.*\n)+)", wf.read_text(), re.M)
            if m:
                with self.subTest(workflow=wf.name):
                    self.assertNotIn("write", m.group(1))

    def test_raw_github_script_fetches_are_commit_sha_pinned(self) -> None:
        for wf in WORKFLOWS:
            for url in re.findall(r"https://raw\.githubusercontent\.com/[^\s\"'|]+", wf.read_text()):
                with self.subTest(workflow=wf.name, url=url):
                    self.assertRegex(
                        url,
                        r"^https://raw\.githubusercontent\.com/[\w.-]+/[\w.-]+/[0-9a-f]{40}/",
                        f"Unpinned raw.githubusercontent.com fetch in {wf.name}: {url}",
                    )


if __name__ == "__main__":
    unittest.main()
