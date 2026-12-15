"""Build hook: ship the repository-root data directories inside the wheel.

All project metadata lives in pyproject.toml. ``feeds/``, ``models/`` and ``patches/`` sit at the
repository root (tests, CI and the docs refer to them there), so they are copied into
``socrate_crypto/_bundled/`` at build time instead of being moved. Runtime lookup: ``socrate_crypto._data``.
"""

import shutil
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py

ROOT = Path(__file__).resolve().parent
BUNDLED_DIRS = ("feeds", "models", "patches")
IGNORE = shutil.ignore_patterns("target", "__pycache__", "*.pyc", ".DS_Store")


class BuildPyWithData(build_py):
    def run(self) -> None:
        super().run()
        dest_root = Path(self.build_lib) / "socrate_crypto" / "_bundled"
        shutil.rmtree(dest_root, ignore_errors=True)  # a reused build/ must not carry files deleted from the tree
        for name in BUNDLED_DIRS:
            src = ROOT / name
            if src.is_dir():
                shutil.copytree(src, dest_root / name, ignore=IGNORE, dirs_exist_ok=True)


setup(cmdclass={"build_py": BuildPyWithData})
