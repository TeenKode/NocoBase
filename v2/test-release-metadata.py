"""Synthetic metadata selection; never make external requests in unit tests."""
import json
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import release_metadata as meta


def release(version="0.1.2", **changes):
    name = f"otkrytie-{version}-signed.zip"
    item = {"tag_name": "v" + version, "draft": False, "prerelease": True,
            "body": "<script>literal text</script>",
            "assets": [{"name": name, "state": "uploaded", "size": 1024,
                        "digest": "sha256:" + "a" * 64,
                        "browser_download_url": f"{meta.DOWNLOAD}/v{version}/{name}"}]}
    item.update(changes)
    return item


class ReleaseMetadataTests(unittest.TestCase):
    def test_numeric_preview_only(self):
        result = meta.select_preview([release("0.1.9"), release("0.1.10"),
                                      release("0.3.0", prerelease=False),
                                      release("0.4.0", draft=True),
                                      release("0.0.99"), release("0.1.11-rc.1")])
        self.assertEqual(result["version"], "0.1.10")
        self.assertFalse(result["signature_verified"])
        self.assertEqual(result["compatibility"], "unknown")
        self.assertEqual(result["notes"], "<script>literal text</script>")

    def test_broken_highest_fails_without_fallback(self):
        for field, value in (("digest", None), ("size", True), ("size", meta.MAX_ARCHIVE + 1),
                             ("state", "new"), ("browser_download_url", "https://evil.example/archive")):
            newest = release("0.2.0")
            newest["assets"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                meta.select_preview([release(), newest])
        with self.assertRaises(ValueError):
            meta.select_preview([release(), release()])
        with self.assertRaises(ValueError):
            meta.select_preview([release(), release("0.3.0", assets=[])])

    def test_notes_are_bounded_and_no_external_fields(self):
        result = meta.select_preview([release(body="\x00" + "а" * 15000, html_url="https://evil.example")])
        self.assertEqual(len(result["notes"]), 4000)
        self.assertNotIn("\x00", result["notes"])
        self.assertEqual(set(result), {"version", "archive_bytes", "notes", "signature_verified", "compatibility"})

    def test_internal_asset_digest_not_exposed_to_status(self):
        candidate = meta.select_preview([release()], include_digest=True)
        self.assertEqual(candidate["archive_sha256"], "a" * 64)
        with patch.object(meta, "installed_version", return_value="0.1.0"), \
             patch.object(meta, "inventory", return_value=[release()]):
            self.assertNotIn("archive_sha256", meta.check_preview()["release"])

    def test_fetch_fixed_url_and_no_credentials(self):
        with patch.object(meta.subprocess, "run", return_value=SimpleNamespace(stdout=b"[]")) as run:
            self.assertEqual(meta.fetch_page(1), [])
        args = run.call_args.args[0]
        self.assertEqual(args[-1], meta.API + "?per_page=100&page=1")
        self.assertNotIn("--location", args)
        self.assertIn("--noproxy", args)
        self.assertEqual(run.call_args.kwargs["env"], meta.ENV)
        self.assertNotIn("Authorization", " ".join(args))
        self.assertEqual(run.call_args.kwargs["timeout"], 8)
        with patch.object(meta.subprocess, "run", return_value=SimpleNamespace(stdout=b"{}")):
            with self.assertRaises(ValueError):
                meta.fetch_page(1)

    def test_pagination_bounded(self):
        with patch.object(meta, "fetch_page", side_effect=[[{}] * 100, [release()]]) as fetch:
            self.assertEqual(len(meta.inventory()), 101)
            self.assertEqual(fetch.call_count, 2)
        with patch.object(meta, "fetch_page", return_value=[{}] * 100) as fetch:
            with self.assertRaises(ValueError):
                meta.inventory()
            self.assertEqual(fetch.call_count, meta.MAX_PAGES)

    def test_status_is_advisory_and_errors_are_sanitized(self):
        for current, expected in (("0.1.0", "newer"), ("0.1.2", "no_newer"), ("0.2.0", "no_newer")):
            with patch.object(meta, "installed_version", return_value=current), \
                 patch.object(meta, "inventory", return_value=[release()]):
                result = meta.check_preview()
                self.assertEqual(result["state"], expected)
                self.assertFalse(result["apply_enabled"])
        with patch.object(meta, "installed_version", side_effect=ValueError("private")), \
             patch.object(meta, "inventory", return_value=[release()]):
            self.assertEqual(meta.check_preview()["state"], "installed_unknown")
        with patch.object(meta, "installed_version", return_value="0.1.0"), \
             patch.object(meta, "inventory", side_effect=subprocess.TimeoutExpired("private", 8)):
            result = meta.check_preview()
            self.assertEqual(result["state"], "unavailable")
            self.assertNotIn("private", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
