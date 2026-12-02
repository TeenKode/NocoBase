"""Regression tests for the stable bootstrap's embedded release selector."""
import copy
import runpy
import subprocess
import re
from pathlib import Path
import unittest

script = (Path(__file__).resolve().parent.parent / "install.sh").read_text()
code = script.split("<<'PY_RELEASE_SELECTOR'\n", 1)[1].split("\nPY_RELEASE_SELECTOR\n", 1)[0]
namespace = {"__name__": "selector_test"}
exec(compile(code, "install.sh:release_selector", "exec"), namespace)
select_release = namespace["select_release"]


def release(version, draft=False):
    name = f"otkrytie-{version}-signed.zip"
    return {
        "tag_name": f"v{version}", "draft": draft, "prerelease": True,
        "assets": [{"name": name, "state": "uploaded", "digest": "sha256:" + "a" * 64,
                    "browser_download_url": f"https://github.com/TeenKode/NocoBase/releases/download/v{version}/{name}"}],
    }


class SelectorTests(unittest.TestCase):
    def test_numeric_latest_and_draft_exclusion(self):
        self.assertEqual(select_release([release("0.1.9"), release("0.1.10"),
                                         release("0.2.0", True), release("0.0.99")]),
                         ("0.1.10", "a" * 64))

    def test_reject_incomplete_highest_without_fallback(self):
        latest = release("0.2.0")
        latest["assets"] = []
        with self.assertRaises(ValueError):
            select_release([release("0.1.0"), latest])

    def test_reject_metadata_tampering(self):
        for key, value in [("digest", "sha256:bad"), ("state", "new"),
                           ("browser_download_url", "https://example.test/evil.zip")]:
            item = copy.deepcopy(release("0.1.0"))
            item["assets"][0][key] = value
            with self.assertRaises(ValueError):
                select_release([item])

    def test_no_compatible_release_or_duplicate(self):
        for items in ([], [release("0.0.9")], [release("1.0.0")],
                      [release("0.1.0"), release("0.1.0")]):
            with self.assertRaises(ValueError):
                select_release(items)

    def test_download_bound_matches_verifier(self):
        verifier = runpy.run_path(str(Path(__file__).with_name("install-signed-preview.py")))
        limit = int(re.search(r"^archive_max_bytes=(\d+)$", script, re.MULTILINE).group(1))
        self.assertEqual(limit, verifier["MAX_ARCHIVE"] + 1024**2)
        self.assertIn('artifact.zip "$archive_max_bytes"', script)

    def test_api_authentication_is_scoped(self):
        api = script.split("download_metadata() {", 1)[1].split("\n}", 1)[0]
        self.assertIn("https://api.github.com/repos/TeenKode/NocoBase/releases?", api)
        self.assertIn("--header @-", api)
        self.assertNotIn("--location", api)
        self.assertIn("unset OTKRYTIE_RELEASE_API_TOKEN", script)
        self.assertNotIn("api_token", script.split("download() {", 1)[1].split("\n}", 1)[0])
        self.assertIn("unset api_token", script)

    def test_bearer_token_formats_and_header_injection(self):
        # Exercise the actual shell function with fake curl and synthetic tokens.
        function = "download_metadata() {" + script.split(
            "download_metadata() {", 1)[1].split("\n}", 1)[0] + "\n}"
        harness = r'''
set -euo pipefail
api_token="$1"
stage=/tmp
curl() {
  printf 'ARG:%s\n' "$@"
  for arg in "$@"; do
    if [[ "$arg" == @- ]]; then cat; break; fi
  done
}
''' + "\n" + function + "\ndownload_metadata 1 releases.json\n"
        for token in ("ghs_synthetic_123", "eyJhbGciOiJ.abc-def_xyz.signature",
                      "example+token/with~padding=="):
            result = subprocess.run(["bash", "-c", harness, "test", token],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Authorization: Bearer " + token, result.stdout)
            self.assertNotIn("ARG:" + token, result.stdout)
            self.assertNotIn("ARG:--location", result.stdout)
        for token in ("bad token", "bad\r\nX-Injected: yes", "bad\nheader",
                      "bad\tvalue", "bad:token", "bad=middle"):
            result = subprocess.run(["bash", "-c", harness, "test", token],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertIn("Invalid release API token format", result.stderr)
        result = subprocess.run(["bash", "-c", harness, "test", ""],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("Authorization:", result.stdout)

    def test_verifier_is_independently_pinned(self):
        self.assertIn("verifier_version=0.1.0", script)
        self.assertIn("verifier_sha256=5affa1184aba0dfaf4f49942436e70c89aeb5e82d2090aa60ccb1c93ac527f73", script)
        self.assertIn('bash "$stage/launcher.sh" "$mode" "$stage/artifact.zip" "$version" "$fingerprint"', script)


if __name__ == "__main__":
    unittest.main()
