"""E-4: the threat feed, open-weights model and patch kits ship in the wheel and are found outside a checkout."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto import _data  # noqa: E402
from socrate_crypto._data import DEFAULT_THREAT_FEED, resolve_data_file  # noqa: E402


class TestResolveDataFile(unittest.TestCase):
    def test_working_directory_copy_wins(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            local = Path(td) / DEFAULT_THREAT_FEED
            local.parent.mkdir(parents=True)
            local.write_text("{}", encoding="utf-8")
            self.assertEqual(resolve_data_file(DEFAULT_THREAT_FEED, base_dir=Path(td)), local)

    def test_bundled_copy_used_outside_a_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as empty, tempfile.TemporaryDirectory() as pkg:
            bundled = Path(pkg) / "_bundled" / DEFAULT_THREAT_FEED
            bundled.parent.mkdir(parents=True)
            bundled.write_text("{}", encoding="utf-8")
            with mock.patch.object(_data, "bundled_path", lambda rel: Path(pkg) / "_bundled" / rel):
                self.assertEqual(resolve_data_file(DEFAULT_THREAT_FEED, base_dir=Path(empty)), bundled)

    def test_missing_everywhere_names_the_expected_local_path(self) -> None:
        with tempfile.TemporaryDirectory() as empty, tempfile.TemporaryDirectory() as pkg:
            with mock.patch.object(_data, "bundled_path", lambda rel: Path(pkg) / "_bundled" / rel):
                self.assertEqual(resolve_data_file(DEFAULT_THREAT_FEED, base_dir=Path(empty)), Path(empty) / DEFAULT_THREAT_FEED)


@unittest.skipUnless(importlib.util.find_spec("setuptools"), "setuptools is needed to build the wheel offline")
class TestWheelCarriesData(unittest.TestCase):
    def test_wheel_contains_feed_model_and_patches_but_no_cargo_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = dict(os.environ, PIP_NO_INDEX="1", PIP_DISABLE_PIP_VERSION_CHECK="1")
            r = subprocess.run(
                [sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "-q", "-w", td, str(ROOT)],
                capture_output=True, text=True, env=env, timeout=600,
            )
            if r.returncode != 0:
                self.skipTest(f"wheel build unavailable offline: {r.stderr.strip()[-300:]}")
            wheel = next(Path(td).glob("socrate_crypto-*.whl"))
            names = zipfile.ZipFile(wheel).namelist()
            for rel in (DEFAULT_THREAT_FEED, _data.DEFAULT_OPEN_WEIGHTS_MODEL,
                        "patches/industry_plan_b/manifest.json", "patches/wave1/p0_webpki_tls"):
                self.assertTrue(any(n.startswith(f"socrate_crypto/_bundled/{rel}") for n in names), rel)
            self.assertFalse([n for n in names if "/target/" in n or n.endswith(".pyc")])

    def test_installed_wheel_works_outside_a_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = dict(os.environ, PIP_NO_INDEX="1", PIP_DISABLE_PIP_VERSION_CHECK="1")
            env.pop("PYTHONPATH", None)
            r = subprocess.run(
                [sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "-q", "-w", td, str(ROOT)],
                capture_output=True, text=True, env=env, timeout=600,
            )
            if r.returncode != 0:
                self.skipTest(f"wheel build unavailable offline: {r.stderr.strip()[-300:]}")
            wheel = next(Path(td).glob("socrate_crypto-*.whl"))
            site = Path(td) / "site"
            zipfile.ZipFile(wheel).extractall(site)
            empty = Path(td) / "empty"
            empty.mkdir()
            env["PYTHONPATH"] = str(site)

            def cli(*argv: str) -> subprocess.CompletedProcess:
                code = "import sys; from socrate_crypto.cli import main; sys.exit(main(sys.argv[1:]))"
                return subprocess.run([sys.executable, "-c", code, *argv], cwd=empty,
                                      capture_output=True, text=True, env=env, timeout=300)

            feed = cli("threat-feed", "--verify", "--require-signed")
            self.assertEqual(feed.returncode, 0, feed.stderr[-500:])
            self.assertTrue(json.loads(feed.stdout)["signature_authenticated"])

            doctor = cli("doctor", "--json", "--ports", "", "--udp-ports", "")
            self.assertEqual(doctor.returncode, 0, doctor.stderr[-500:])
            status = {c["id"]: c["status"] for c in json.loads(doctor.stdout)["checks"]}
            self.assertEqual(status["signed_threat_feed"], "PASS")
            self.assertEqual(status["plan_b_kit_and_rex_backlog"], "PASS")
            self.assertEqual(list(empty.iterdir()), [], "no stray writes into the working directory")

if __name__ == "__main__":
    unittest.main()
