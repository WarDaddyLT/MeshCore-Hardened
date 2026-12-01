"""Offline release policy tests. No GitHub writes or credentials are used."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import release_management as release


REPO = "example/MeshCore-Hardened"
SHA = "a" * 40
FIRST = "v0.1.0-prealpha.1"


class VersionTests(unittest.TestCase):
    def test_lifecycle_and_historical_tags(self):
        published = ["v1.18.0-hardened-alpha-rc1", "firmware-v1.18.0-hardened"]
        for version in (FIRST, "v0.1.0-prealpha.2", "v0.1.0-alpha.1", "v0.1.0-beta.1",
                        "v0.1.0-rc.1", "v0.1.0", "v0.2.0-prealpha.1"):
            release.validate_next(version, published)
            published.append(version)

    def test_reject_bad_transitions_and_tags(self):
        for version in ("0.1.0", "v00.1.0", "v0.1.0-prealpha.0", "v0.1.0-rc.01", "v0.1.0+build"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                release.version_key(version)
        for version in ("v0.1.0-prealpha.3", "v0.1.0-alpha.2", "v0.1.0-beta.1", "v0.2.0-prealpha.1"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                release.validate_next(version, [FIRST])


class IntegrityTests(unittest.TestCase):
    def test_build_manifest_and_corrupt_file(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            image = path / f"ThinkNode_M5_Repeater-{FIRST}-aaaaaaa-merged.bin"
            image.write_bytes(b"fixture")
            release.refresh_checksums(path)
            release.build_manifest(path, FIRST, SHA, "repeater", ["ThinkNode_M5_Repeater"])
            metadata = json.loads((path / release.CANDIDATE).read_text())
            self.assertEqual(metadata["commit"], SHA)
            self.assertEqual(metadata["upstream"]["version"], "v1.18.0")
            self.assertTrue(set(release.NOTICES) <= release.read_checksums(path).keys())
            image.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "corrupt asset"):
                release.read_checksums(path)

    def test_reject_unlisted_and_wrong_source(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / f"RAK_3401_repeater-{FIRST}-bbbbbbb.zip").write_bytes(b"fixture")
            release.refresh_checksums(path)
            with self.assertRaisesRegex(ValueError, "source revision"):
                release.build_manifest(path, FIRST, SHA, "repeater", ["RAK_3401_repeater"])
            (path / "unlisted.bin").write_bytes(b"extra")
            with self.assertRaisesRegex(ValueError, "inventory"):
                release.read_checksums(path)

    def test_existing_refs_require_explicit_recovery_at_same_sha(self):
        ref = {"ref": f"refs/tags/{FIRST}", "object": {"type": "commit", "sha": SHA}}
        for resume, allowed in ((None, False), ("b" * 40, False), (SHA, True)):
            with self.subTest(resume=resume), patch.object(release, "api", side_effect=[[], [ref]]):
                if allowed:
                    self.assertIsNone(release.release_history(REPO, FIRST, 10, resume))
                else:
                    with self.assertRaises(ValueError):
                        release.release_history(REPO, FIRST, 10, resume)

    def test_duplicate_draft_is_rejected(self):
        draft = {"id": 20, "tag_name": FIRST, "draft": True}
        with patch.object(release, "api", return_value=[draft]), self.assertRaisesRegex(ValueError, "already uses"):
            release.release_history(REPO, FIRST)


class ApprovalTests(unittest.TestCase):
    def test_approval_is_explicit_and_for_the_correct_environment(self):
        environment = {"name": "unrelated"}
        review = {"state": "approved", "user": {"login": "dispatcher"}, "environments": [environment]}
        with patch.dict(release.os.environ, GITHUB_RUN_ATTEMPT="1", GITHUB_RUN_ID="9"):
            with patch.object(release, "api", return_value=[review]), self.assertRaisesRegex(ValueError, "explicit approval"):
                release.verify_approval(REPO)
            environment["name"] = release.ENVIRONMENT
            with patch.object(release, "api", return_value=[review]):
                release.verify_approval(REPO)

    def test_draft_modified_after_review_cannot_publish(self):
        original = {"id": 3, "tag_name": FIRST, "target_commitish": SHA, "name": "title",
                    "body": "approved", "prerelease": True}
        assets = {"firmware.bin": (4, "a" * 64)}
        approved = release.approval_digest(original, assets)
        changed = dict(original, body="edited after approval")
        with (patch.object(release, "verify_reviewers"),
              patch.object(release, "verify_approval"),
              patch.object(release, "inspect_draft", return_value=(changed, assets, {})),
              patch.object(release, "api") as api,
              self.assertRaisesRegex(ValueError, "changed after")):
            release.publish(REPO, FIRST, 3, approved, False)
        api.assert_not_called()


    def test_publication_creates_the_exact_ref_once_then_verifies_immutability(self):
        draft = {"id": 3, "tag_name": FIRST, "target_commitish": SHA, "name": "title",
                 "body": "approved", "prerelease": True, "draft": True}
        assets = {"firmware.bin": (4, "a" * 64)}
        approved = release.approval_digest(draft, assets)
        published = dict(draft, draft=False, immutable=True, html_url="https://github.com/release")
        ref = {"object": {"type": "commit", "sha": SHA}}
        functions = [{}, draft, published, ref]
        with (patch.dict(release.os.environ, RELEASE_SETTINGS_TOKEN="test-only"),
              patch.object(release, "verify_reviewers"),
              patch.object(release, "verify_approval"),
              patch.object(release, "inspect_draft", return_value=(draft, assets, {"commit": SHA})),
              patch.object(release, "asset_inventory", return_value=assets),
              patch.object(release, "api", side_effect=functions) as api,
              patch.object(release.subprocess, "run") as settings,
              patch.object(release, "summary")):
            settings.return_value.returncode = 0
            settings.return_value.stdout = '{"enabled": true}'
            release.publish(REPO, FIRST, 3, approved, False)
        self.assertEqual(api.call_args_list[0].args[1], "git/refs")
        self.assertEqual(api.call_args_list[0].kwargs["data"],
                         {"ref": f"refs/tags/{FIRST}", "sha": SHA})
        self.assertEqual(api.call_args_list[2].kwargs["data"],
                         {"draft": False, "prerelease": True, "make_latest": "false"})


if __name__ == "__main__":
    unittest.main()
