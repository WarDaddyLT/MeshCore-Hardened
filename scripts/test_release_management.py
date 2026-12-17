"""Offline release policy tests. No GitHub writes or credentials are used."""

import json
import re
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import release_management as release
from collect_repeater_release import collect


REPO = "example/MeshCore-Hardened"
SHA = "a" * 40
FIRST = "v0.1.0-alpha.1"
REPEATER_TAG = f"repeater-{FIRST}"


class VersionTests(unittest.TestCase):
    def test_initial_version_matches_workflow_defaults(self):
        for workflow in ("release-candidate", "release-draft"):
            source = (release.ROOT / ".github/workflows" / f"{workflow}.yml").read_text()
            version_input = re.search(r"(?m)^      version:\n((?:        .*\n)+)", source).group(1)
            self.assertIn(f"default: {FIRST}", version_input)
        self.assertIsNone(release.validate_next(FIRST, []))
        for invalid in ("v0.1.0-prealpha.1", "v0.1.0-alpha.2", "v0.1.0-beta.1", "v0.1.0"):
            with self.subTest(version=invalid), self.assertRaisesRegex(ValueError, "first project release"):
                release.validate_next(invalid, [])

    def test_lifecycle_and_historical_tags(self):
        published = ["v1.18.0-hardened-alpha-rc1", "firmware-v1.18.0-hardened"]
        for version in (FIRST, "v0.1.0-alpha.2", "v0.1.0-beta.1",
                        "v0.1.0-rc.1", "v0.1.0", "v0.2.0-prealpha.1"):
            release.validate_next(version, published)
            published.append(version)

    def test_reject_bad_transitions_and_tags(self):
        for version in ("0.1.0", "v00.1.0", "v0.1.0-prealpha.0", "v0.1.0-rc.01", "v0.1.0+build"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                release.version_key(version)
        for version in ("v0.1.0-prealpha.1", FIRST, "v0.1.0-alpha.3", "v0.1.0-beta.2", "v0.2.0-prealpha.1"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                release.validate_next(version, [FIRST])


class IntegrityTests(unittest.TestCase):
    def test_alpha_notes_use_current_evidence(self):
        manifest = dict(tag="repeater-v0.1.0-alpha.1", commit=SHA, category="repeater",
                        upstream=dict(version="1.18.0", save_meshcore_commit=SHA),
                        evidence="https://example.com/bench", prepared_date="2026-12-16",
                        run_id=42, known_issues="")
        with patch.object(release, "api", return_value={"body": "Release changes"}):
            notes = release.notes_for(REPO, "v0.1.0-alpha.1", None, manifest, {"firmware": []})
        self.assertIn(manifest["evidence"], notes)
        self.assertIn(f"/blob/{SHA}/docs/hardened/firmware-catalog.md", notes)
        self.assertIn("Signed channel messages require a repeater", notes)
        self.assertNotIn("waived", notes)

    def test_alpha_requires_every_target(self):
        with patch.object(release, "firmware_targets", return_value=["one", "two"]):
            with self.assertRaisesRegex(ValueError, "complete standard suite"):
                release.build_manifest(None, "v0.1.0-alpha.1", "", "suite", ["one"])

    def test_build_manifest_and_corrupt_file(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            image = path / f"ThinkNode_M5_Repeater-{FIRST}-aaaaaaa-merged.bin"
            image.write_bytes(b"fixture")
            (path / f"ThinkNode_M5_Repeater-{FIRST}-aaaaaaa.bin").write_bytes(b"application")
            release.refresh_checksums(path)
            with (patch.object(release, "firmware_targets", return_value=["ThinkNode_M5_Repeater"]),
                  patch.object(release.subprocess, "check_output", return_value="ESP32_PLATFORM\n")):
                release.build_manifest(path, FIRST, SHA, "suite", ["ThinkNode_M5_Repeater"])
            rows = json.loads((path / release.FIRMWARE_INVENTORY).read_text())["firmware"]
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["hardware_identifier"], "ThinkNode_M5")
            self.assertEqual(rows[0]["variant"], "merged")
            self.assertEqual(rows[0]["size_bytes"], 7)
            self.assertEqual(rows[0]["sha256"], release.file_digest(image))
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
            with (patch.object(release, "firmware_targets", return_value=["RAK_3401_repeater"]),
                  patch.object(release.subprocess, "check_output", return_value="NRF52_PLATFORM\n"),
                  self.assertRaisesRegex(ValueError, "source revision")):
                release.build_manifest(path, FIRST, SHA, "suite", ["RAK_3401_repeater"])
            (path / "unlisted.bin").write_bytes(b"extra")
            with self.assertRaisesRegex(ValueError, "inventory"):
                release.read_checksums(path)

    def test_existing_refs_require_explicit_recovery_at_same_sha(self):
        ref = {"ref": f"refs/tags/{REPEATER_TAG}", "object": {"type": "commit", "sha": SHA}}
        for resume, allowed in ((None, False), ("b" * 40, False), (SHA, True)):
            with self.subTest(resume=resume), patch.object(release, "api", side_effect=[[], [ref]]):
                if allowed:
                    self.assertIsNone(release.release_history(REPO, "repeater", FIRST, 10, resume))
                else:
                    with self.assertRaises(ValueError):
                        release.release_history(REPO, "repeater", FIRST, 10, resume)

    def test_duplicate_draft_is_rejected(self):
        draft = {"id": 20, "tag_name": REPEATER_TAG, "draft": True}
        with patch.object(release, "api", return_value=[draft]), self.assertRaisesRegex(ValueError, "already uses"):
            release.release_history(REPO, "repeater", FIRST)


class InventoryTests(unittest.TestCase):
    def test_inventory_distinguishes_formats_roles_and_failures(self):
        target = "Board-X_rev2_companion_radio_ble_oled"
        metadata = {"version": FIRST, "commit": SHA, "profile": "suite", "targets": [target],
                    "packaging_platforms": {target: "ESP32_PLATFORM"}}
        payload = (1, "b" * 64, 42)
        stem = f"{target}-{FIRST}-aaaaaaa"
        assets = {stem + ".bin": payload, stem + "-merged.bin": payload}
        inventory = release.firmware_inventory(metadata, assets, "approved")
        row = inventory["firmware"][0]
        self.assertEqual(row["category"], "Companion")
        self.assertEqual(row["hardware_identifier"], "Board-X_rev2")
        self.assertEqual(row["interfaces"], ["BLE"])
        self.assertEqual(row["target_qualifier"], "_oled")
        self.assertEqual(row["validation_status"], "approved")
        invalid = {stem + ".bin": payload, stem + "a.bin": payload,
                   stem + ".zip": payload, "unknown.txt": payload}
        with self.assertRaises(ValueError) as error:
            release.firmware_inventory(metadata, invalid, "approved")
        for reason in ("Duplicate target", "Unsupported target", "Unclassified filename", "Missing artifact"):
            self.assertIn(reason, str(error.exception))

    def test_collect_only_matching_rak_1w_copies(self):
        target = "RAK_3401_repeater"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / ("repeater-" + target)
            source.mkdir()
            for prefix in (target, "RAK_1W_repeater"):
                (source / f"{prefix}-{FIRST}-aaaaaaa.uf2").write_bytes(b"fixture")
            release.refresh_checksums(source)
            collect([target], root, root / "valid")
            (source / f"RAK_1W_repeater-{FIRST}-aaaaaaa.uf2").write_bytes(b"changed")
            release.refresh_checksums(source)
            with self.assertRaisesRegex(ValueError, "mismatched asset alias"):
                collect([target], root, root / "invalid")

    def test_rak_1w_downloads_require_identical_canonical_files(self):
        target = "RAK_3401_repeater"
        metadata = {"version": FIRST, "commit": SHA, "profile": "repeater", "targets": [target],
                    "packaging_platforms": {target: "NRF52_PLATFORM"}}
        assets = {}
        for ext in (".uf2", ".zip"):
            for prefix in (target, "RAK_1W_repeater"):
                assets[f"{prefix}-{FIRST}-aaaaaaa{ext}"] = (len(assets), ext, len(ext))
        rows = release.firmware_inventory(metadata, assets, "verified")["firmware"]
        self.assertEqual(len(rows), 4)
        self.assertEqual({r["build_target"] for r in rows}, {target})
        self.assertEqual({r["alias_of"] for r in rows if "alias_of" in r},
                         {name for name in assets if name.startswith(target)})
        alias = f"RAK_1W_repeater-{FIRST}-aaaaaaa.zip"
        for changed in ((0, "wrong", 4), (0, ".zip", 7)):
            with self.assertRaisesRegex(ValueError, "alias differs"):
                release.firmware_inventory(metadata, {**assets, alias: changed}, "approved")
        del assets[alias]
        with self.assertRaisesRegex(ValueError, "Missing artifact"):
            release.firmware_inventory(metadata, assets, "approved")

    def test_draft_requires_review_and_alpha_requires_evidence(self):
        with patch.dict(release.os.environ, GITHUB_ACTOR="maintainer"):
            with self.assertRaisesRegex(ValueError, "Confirm inventory review"):
                release.prepare_draft(REPO, "repeater", FIRST, 10, "", False, "")
            with self.assertRaisesRegex(ValueError, "require a link"):
                release.prepare_draft(REPO, "repeater", "v0.1.0-alpha.1", 10, "", True, "")

    def test_category_history_advances_independently(self):
        rows = [{"id": 20, "tag_name": REPEATER_TAG, "draft": False},
                {"id": 21, "tag_name": release.LEGACY_RELEASE, "draft": False}]
        with patch.object(release, "api", side_effect=[rows, [], rows, [], rows, []]):
            self.assertEqual(release.release_history(REPO, "companion", FIRST), release.LEGACY_RELEASE)
            self.assertEqual(release.release_history(REPO, "repeater", "v0.1.0-alpha.2"), REPEATER_TAG)
            with self.assertRaisesRegex(ValueError, "first project release"):
                release.release_history(REPO, "room-server", "v0.1.0-alpha.2")

    def test_prepare_and_inspect_exact_candidate(self):
        targets = ["Board-X_companion_radio_ble", "RAK_3401_repeater", "Board-Y_room_server"]
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            for target in targets:
                for ext in (".uf2", ".zip"):
                    (path / f"{target}-{FIRST}-aaaaaaa{ext}").write_bytes(ext.encode())
                    if target == "RAK_3401_repeater":
                        (path / f"RAK_1W_repeater-{FIRST}-aaaaaaa{ext}").write_bytes(ext.encode())
            release.refresh_checksums(path)
            with (patch.object(release, "firmware_targets", return_value=sorted(targets)),
                  patch.object(release.subprocess, "check_output", return_value="NRF52_PLATFORM\n" * 3)):
                release.build_manifest(path, FIRST, SHA, "suite", targets)
            files, draft = {}, {}

            def upload(url, name, path, checksum, token, existing):
                files[name] = path.read_bytes()

            def asset_metadata():
                return {name: (idx, release.hashlib.sha256(data).hexdigest(), len(data))
                        for idx, (name, data) in enumerate(files.items(), 1)}

            def api(repo, endpoint, **kwargs):
                if endpoint == "releases?per_page=100" or endpoint.startswith("git/matching-refs/tags/"):
                    return []
                if endpoint == "releases/generate-notes":
                    return {"body": "### Fixed issues\n\n- A fix."}
                if endpoint == "releases":
                    draft.update(kwargs["data"], id=5, html_url="https://github.com/draft",
                                 upload_url=f"https://uploads.github.com/repos/{REPO}/releases/5/assets")
                return draft

            with (patch.dict(release.os.environ, GITHUB_ACTOR="maintainer", GH_TOKEN="test-only"),
                  patch.object(release, "source_artifact", return_value=(
                      {"head_sha": SHA, "run_attempt": 1}, {"id": 4, "digest": "sha256:" + "d" * 64})),
                  patch.object(release, "download_candidate", side_effect=lambda r, a, dest: shutil.copytree(path, dest)),
                  patch.object(release, "api", side_effect=api),
                  patch.object(release, "upload", side_effect=upload),
                  patch.object(release, "sleep"),
                  patch.object(release, "asset_inventory", side_effect=lambda *args: asset_metadata()),
                  patch.object(release, "download_asset", side_effect=lambda r, a, dest: dest.write_bytes(files[dest.name]))):
                for category, target in zip(release.RELEASE_CATEGORIES, targets, strict=True):
                    with self.subTest(category=category):
                        files.clear()
                        release.prepare_draft(REPO, category, FIRST, 10, "https://example.com/bench", True, "Fixture limitation.")
                        _, _, metadata = release.inspect_draft(REPO, category, FIRST, 5, False)
                        self.assertEqual(metadata["inventory_reviewed_by"], "maintainer")
                        self.assertEqual(metadata["targets"], [target])
                        self.assertEqual(metadata["category"], category)
                        self.assertEqual(metadata["tag"], f"{category}-{FIRST}")
                        label = release.RELEASE_CATEGORIES[category]
                        self.assertEqual(draft["name"], f"MeshCore Hardened {label} {FIRST}")
                        self.assertEqual(draft["tag_name"], f"{category}-{FIRST}")
                        firmware = json.loads(files[release.FIRMWARE_INVENTORY])["firmware"]
                        self.assertEqual({row["category"] for row in firmware}, {label})
                        self.assertEqual({name for name in files if name.endswith((".uf2", ".zip"))},
                                         {row["filename"] for row in firmware})
                        for item in ('alt="MeshCore Hardened"', "C2_color_lockup_720w.png",
                                     "C2_color_dark_background_lockup_720w.png",
                                     "Alpha 1", "https://example.com/bench", f"/releases/tag/{category}-{FIRST}", "Fixed issues",
                                     "Fixture limitation.", "Validation status", "Compatibility warnings"):
                            self.assertIn(item, draft["body"])
                        with self.assertRaisesRegex(ValueError, "release ID"):
                            release.inspect_draft(REPO, "repeater" if category != "repeater" else "companion",
                                                  FIRST, 5, False)
                        name = next(name for name in files if name.endswith(".uf2"))
                        files[name] += b"changed"
                        with self.assertRaisesRegex(ValueError, "differ from SHA256SUMS"):
                            release.inspect_draft(REPO, category, FIRST, 5, False)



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
        original = {"id": 3, "tag_name": REPEATER_TAG, "target_commitish": SHA, "name": "title",
                    "body": "approved", "prerelease": True}
        assets = {"firmware.bin": (4, "a" * 64)}
        approved = release.approval_digest(original, assets)
        changed = dict(original, body="edited after approval")
        with (patch.object(release, "verify_reviewers"),
              patch.object(release, "verify_approval"),
              patch.object(release, "inspect_draft", return_value=(changed, assets, {})),
              patch.object(release, "api") as api,
              self.assertRaisesRegex(ValueError, "changed after")):
            release.publish(REPO, "repeater", FIRST, 3, approved, False)
        api.assert_not_called()


    def test_publication_creates_the_exact_ref_once_without_immutable_releases(self):
        draft = {"id": 3, "tag_name": REPEATER_TAG, "target_commitish": SHA, "name": "title",
                 "body": "approved", "prerelease": True, "draft": True}
        assets = {"firmware.bin": (4, "a" * 64)}
        approved = release.approval_digest(draft, assets)
        published = dict(draft, draft=False, immutable=False, html_url="https://github.com/release",
                         published_at="2026-12-01T10:00:00Z")
        ref = {"object": {"type": "commit", "sha": SHA}}
        functions = [{}, draft, published, ref]
        with (patch.object(release, "verify_reviewers"),
              patch.object(release, "verify_approval"),
              patch.object(release, "inspect_draft", return_value=(draft, assets, {"commit": SHA})),
              patch.object(release, "asset_inventory", return_value=assets),
              patch.object(release, "api", side_effect=functions) as api,
              patch.object(release, "summary")):
            release.publish(REPO, "repeater", FIRST, 3, approved, False)
        self.assertEqual(api.call_args_list[0].args[1], "git/refs")
        self.assertEqual(api.call_args_list[0].kwargs["data"],
                         {"ref": f"refs/tags/{REPEATER_TAG}", "sha": SHA})
        self.assertEqual(api.call_args_list[2].kwargs["data"],
                         {"draft": False, "prerelease": True, "make_latest": "false"})


if __name__ == "__main__":
    unittest.main()
