"""Regression guard: no invalid escape sequences in shipped Python sources.

Python 3.12 reports an invalid escape such as ``'\\.'`` in a non-raw string as a
SyntaxWarning (3.11 and older: DeprecationWarning), and later versions make it an
error. ``industry_plan_b.py`` (Kyverno ``subjectRegExp``) and the
``siem_governance.py`` docstring both had one. This test compiles every file in
memory, so it writes no ``.pyc`` files.
"""

from __future__ import annotations

import unittest
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE_DIRS = ("src", "scripts", "examples")


def _escape_warnings(source: str, filename: str) -> list[str]:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        try:
            compile(source, filename, "exec", dont_inherit=True)
        except SyntaxError as exc:  # a hard error in newer Pythons
            if "escape sequence" in str(exc):
                return [f"{filename}:{exc.lineno}: {exc.msg}"]
            raise
    return [
        f"{filename}:{w.lineno}: {w.message}"
        for w in caught
        if issubclass(w.category, (SyntaxWarning, DeprecationWarning)) and "escape sequence" in str(w.message)
    ]


class TestNoInvalidEscapeSequences(unittest.TestCase):
    def test_guard_detects_invalid_escape(self) -> None:
        bad = "X = '''\n    subjectRegExp: '^https://github\\.com/your-org/.*'\n'''\n"
        self.assertTrue(_escape_warnings(bad, "<bad>"))
        good = bad.replace("\\.", "\\\\.")
        self.assertEqual(_escape_warnings(good, "<good>"), [])

    def test_sources_have_no_invalid_escape_sequences(self) -> None:
        files = sorted(p for d in SOURCE_DIRS if (ROOT / d).is_dir() for p in (ROOT / d).rglob("*.py"))
        self.assertTrue(files, "no Python sources found")
        problems: list[str] = []
        for path in files:
            rel = str(path.relative_to(ROOT))
            problems.extend(_escape_warnings(path.read_text(encoding="utf-8"), rel))
        self.assertEqual(problems, [], "invalid escape sequences:\n" + "\n".join(problems))


if __name__ == "__main__":
    unittest.main()
