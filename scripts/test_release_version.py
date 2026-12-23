#!/usr/bin/env python3
"""release-version.sh の回帰テスト。

実行: python3 scripts/test_release_version.py
"""

import subprocess
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "release-version.sh"


def run(tag, version):
    return subprocess.run(
        ["bash", str(SCRIPT), tag, version],
        capture_output=True,
        text=True,
        check=False,
    )


class ReleaseVersionTest(unittest.TestCase):
    def test_accepts_tag_matching_cargo_version(self):
        for tag, prerelease in [
            ("v0.1.0", "false"),
            ("v0.1.0-rc.1", "true"),
            ("v1.2.3-rc.10", "true"),
        ]:
            with self.subTest(tag=tag):
                result = run(tag, tag[1:])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, f"prerelease={prerelease}\n")

    def test_rejects_malformed_tag_even_if_version_matches(self):
        for tag in [
            "v0.1",
            "v0.1.0-",
            "v0.1.0+build",
            "v0.1.0-rc.1+build",
            "vfoo",
            "0.1.0",
            "v01.1.0",
            "v0.1.0-rc",
            "v0.1.0-rc1",
            "v0.1.0-rc.0",
            "v0.1.0-rc.01",
            "v0.1.0-beta.1",
        ]:
            with self.subTest(tag=tag):
                result = run(tag, tag.removeprefix("v"))
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn("形が不正", result.stderr)

    def test_rejects_tag_that_differs_from_cargo_version(self):
        # RC のタグを正式版の版のままのコミットに打つ、またはその逆を止める
        for tag, version in [
            ("v0.1.0-rc.1", "0.1.0"),
            ("v0.1.0", "0.1.0-rc.1"),
            ("v0.1.0-rc.2", "0.1.0-rc.1"),
        ]:
            with self.subTest(tag=tag, version=version):
                result = run(tag, version)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn("一致しません", result.stderr)


if __name__ == "__main__":
    unittest.main()
