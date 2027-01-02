#!/usr/bin/env python3
"""Offline unit tests for packaging/homebrew/render_formula.py."""
from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import render_formula  # noqa: E402


SAMPLE_SUMS = """\
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  nanowarden-v1.6.0-aarch64-apple-darwin.tar.gz
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  nanowarden-v1.6.0-aarch64-unknown-linux-gnu.tar.gz
cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc  nanowarden-v1.6.0-x86_64-unknown-linux-gnu.tar.gz
dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd  nanowarden-v1.6.0-x86_64-pc-windows-msvc.zip
"""


class RenderFormulaTests(unittest.TestCase):
    def test_renders_valid_formula_and_passes_ruby_syntax_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            sums = tmp_dir / "SHA256SUMS.txt"
            out = tmp_dir / "nanowarden.rb"
            sums.write_text(SAMPLE_SUMS, encoding="utf-8")

            rc = render_formula.main([
                "--version", "v1.6.0",
                "--checksums", str(sums),
                "--out", str(out),
                "--check-ruby",
            ])
            self.assertEqual(rc, 0)
            rb = out.read_text(encoding="utf-8")

            self.assertIn('class Nanowarden < Formula', rb)
            self.assertIn('version "1.6.0"', rb)
            self.assertIn('license "Apache-2.0"', rb)
            self.assertIn("nanowarden-v1.6.0-aarch64-apple-darwin.tar.gz", rb)
            self.assertIn("nanowarden-v1.6.0-aarch64-unknown-linux-gnu.tar.gz", rb)
            self.assertIn("nanowarden-v1.6.0-x86_64-unknown-linux-gnu.tar.gz", rb)
            self.assertIn(f'sha256 "{"a" * 64}"', rb)
            self.assertIn(f'sha256 "{"b" * 64}"', rb)
            self.assertIn(f'sha256 "{"c" * 64}"', rb)
            self.assertIn('bin.install "bin/warden", "bin/nanowarden-gateway"', rb)
            self.assertIn('share/"nanowarden/probes/openclaw"', rb)
            self.assertIn('pkgshare/"policies"', rb)
            self.assertIn("warden --version", rb)
            self.assertIn("warden redteam --json", rb)

            if shutil.which("ruby"):
                proc = subprocess.run(["ruby", "-c", str(out)], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_accepts_version_without_v_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sums = pathlib.Path(tmp) / "SHA256SUMS.txt"
            sums.write_text(SAMPLE_SUMS, encoding="utf-8")
            rb = render_formula.render_formula("1.6.0", sums)
            self.assertIn("download/v1.6.0/nanowarden-v1.6.0-", rb)
            self.assertIn('version "1.6.0"', rb)

    def test_fails_closed_when_checksum_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sums = pathlib.Path(tmp) / "SHA256SUMS.txt"
            sums.write_text(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  nanowarden-v1.6.0-aarch64-apple-darwin.tar.gz\n",
                encoding="utf-8",
            )
            with self.assertRaises(KeyError):
                render_formula.render_formula("v1.6.0", sums)

    def test_fails_closed_on_invalid_version_or_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sums = pathlib.Path(tmp) / "SHA256SUMS.txt"
            sums.write_text(SAMPLE_SUMS, encoding="utf-8")
            with self.assertRaises(ValueError):
                render_formula.render_formula("not-a-version", sums)

            bad_sums = pathlib.Path(tmp) / "BADSUMS.txt"
            bad_sums.write_text(
                "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz  nanowarden-v1.6.0-aarch64-apple-darwin.tar.gz\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                render_formula.render_formula("v1.6.0", bad_sums)


if __name__ == "__main__":
    unittest.main()
