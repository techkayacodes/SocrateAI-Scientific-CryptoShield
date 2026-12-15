"""Locate the data files shipped with CryptoShield (threat feed, open-weights model, patch kits).

In a source checkout they live at the repository root (``feeds/``, ``models/``, ``patches/``). A wheel
built from the checkout carries a copy under ``socrate_crypto/_bundled/`` (see ``setup.py``), so an
installed tool works outside a checkout. Reads try the historical working-directory path first, so
existing invocations from the repository root behave exactly as before; writes never target the
bundled copy.
"""

from __future__ import annotations

from importlib import resources
from pathlib import Path

DEFAULT_THREAT_FEED = "feeds/cryptoshield_threat_feed_v1.json"
DEFAULT_OPEN_WEIGHTS_MODEL = "models/jepa_sec_micro_open_weights_v1.json"


def bundled_path(rel: str) -> Path:
    """Path of ``rel`` inside the installed package's bundled data (may not exist, e.g. editable installs).

    The package directory is resolved: it is where the running code already lives, and an install
    under a symlinked prefix (macOS ``/tmp``, Homebrew, ``/usr/local``) must not trip the
    symlink-component guard that protects user-supplied paths."""
    return Path(str(resources.files("socrate_crypto"))).resolve() / "_bundled" / rel


def resolve_data_file(rel: str, base_dir: Path | None = None) -> Path:
    """Path to read ``rel`` from: ``base_dir``/``rel`` (default: the working directory) if it exists,
    else the bundled copy. When neither exists, the first candidate is returned so callers fail closed
    with a message naming the path users expect."""
    local = (base_dir if base_dir is not None else Path(".")) / rel
    if local.exists():
        return local
    bundled = bundled_path(rel)
    return bundled if bundled.exists() else local
