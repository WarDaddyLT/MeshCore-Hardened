"""Build candidate metadata, prepare a GitHub draft, and publish an approved release."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
from string import Template
import subprocess
import sys
import tempfile
from time import sleep
from urllib.parse import urlparse
import zipfile

from build_repeaters import CHECKSUMS, STANDARD_ROLE_MARKERS, firmware_targets, write_checksums
from release_inventory import FIRMWARE_INVENTORY, category_counts, firmware_inventory, inventory_summary
from upload_release_firmware import upload

ROOT = Path(__file__).resolve().parents[1]
FIRST_RELEASE = "v0.1.0-prealpha.1"
LEGACY_RELEASE = "v1.18.0-hardened-alpha-rc1"
RELEASE_CATEGORIES = {"companion": "Companion", "repeater": "Repeater", "room-server": "Room Server"}
STAGES = ("prealpha", "alpha", "beta", "rc", "stable")
TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-(prealpha|alpha|beta|rc)\.([1-9][0-9]*))?")
SHA = re.compile(r"[a-f0-9]{40}")
DIGEST = re.compile(r"[a-f0-9]{64}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
CANDIDATE = "build-manifest.json"
MANIFEST = "release-manifest.json"
NOTES = "RELEASE_NOTES.md"
NOTICES = {"LICENSE.txt": "license.txt", "LICENSE-ed25519.txt": "lib/ed25519/license.txt"}
CANDIDATE_WORKFLOW = "release-candidate.yml"
ENVIRONMENT = "release-publication"
PROFILES = (*STANDARD_ROLE_MARKERS, "suite", "suite-with-pilot", "pilot")


def version_key(version):
    match = TAG.fullmatch(version)
    if not match:
        raise ValueError(f"Invalid Hardened release version: {version!r}")
    major, minor, patch, stage, iteration = match.groups()
    return (int(major), int(minor), int(patch), STAGES.index(stage or "stable"), int(iteration or 0))


def release_stage(version):
    return STAGES[version_key(version)[3]]


def validate_next(version, published):
    proposed = version_key(version)
    managed = [tag for tag in published if TAG.fullmatch(tag)]
    previous = max(managed, key=version_key, default=None)
    if previous is None:
        if version != FIRST_RELEASE:
            raise ValueError(f"The first project release must be {FIRST_RELEASE}.")
        return None
    prior = version_key(previous)
    same_line = proposed[:3] == prior[:3]
    stage, iteration = proposed[3:]
    prior_stage, prior_iteration = prior[3:]
    if same_line:
        if prior_stage < 4 and stage == prior_stage and iteration == prior_iteration + 1:
            return previous
        if stage == prior_stage + 1 and iteration == (0 if stage == 4 else 1):
            return previous
    elif proposed[:3] > prior[:3] and prior_stage == 4 and (stage, iteration) == (0, 1):
        return previous
    raise ValueError(f"{version} is not the next lifecycle version after {previous}.")


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def metadata_digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def read_checksums(directory):
    sums = {}
    manifest = directory / CHECKSUMS
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("Missing or invalid checksum manifest.")
    for line in manifest.read_text(encoding="utf-8").splitlines():
        digest, separator, name = line.partition("  ")
        if (not separator or not DIGEST.fullmatch(digest) or not NAME.fullmatch(name)
                or name == CHECKSUMS):
            raise ValueError(f"Invalid checksum entry: {line!r}")
        if name in sums:
            raise ValueError(f"Duplicate filename: {name}")
        sums[name] = digest
    actual = {p.name for p in directory.iterdir()} - {CHECKSUMS}
    if not sums or set(sums) != actual:
        raise ValueError(f"Asset inventory mismatch. Missing: {sorted(sums.keys() - actual)}. "
                         f"Unclassified (unlisted): {sorted(actual - sums.keys())}.")
    for name, digest in sums.items():
        path = directory / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0 or file_digest(path) != digest:
            raise ValueError(f"Missing, empty or corrupt asset: {name}")
    return sums


def validate_build(metadata, assets, status):
    version, commit = metadata["version"], metadata["commit"]
    version_key(version)
    if not SHA.fullmatch(commit) or metadata.get("schema") != 2 or metadata.get("profile") not in PROFILES:
        raise ValueError("Invalid candidate schema, profile, or source SHA.")
    upstream = metadata["upstream"]
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", upstream["version"]):
        raise ValueError("Invalid upstream version metadata.")
    if not SHA.fullmatch(upstream["save_meshcore_commit"]) or not DIGEST.fullmatch(upstream["archive_sha256"]):
        raise ValueError("Invalid source baseline metadata.")
    targets, platforms = metadata["targets"], metadata["packaging_platforms"]
    if (not targets or len(targets) != len(set(targets)) or set(targets) != platforms.keys()
            or not all(NAME.fullmatch(t) for t in targets)):
        raise ValueError("Invalid or empty PlatformIO packaging plan.")
    auxiliary = {CANDIDATE, MANIFEST, NOTES, FIRMWARE_INVENTORY, CHECKSUMS, *NOTICES}
    return firmware_inventory(metadata, {name: asset for name, asset in assets.items() if name not in auxiliary},
                              status)


def local_assets(directory, sums):
    return {name: (None, digest, (directory / name).stat().st_size) for name, digest in sums.items()}


def build_manifest(directory, version, commit, profile, targets):
    if version == "v0.1.0-alpha.1" and (profile != "suite" or sorted(targets) != firmware_targets("suite")):
        raise ValueError("Community Alpha requires the complete standard suite from one commit.")
    sums = read_checksums(directory)
    upstream = json.loads((ROOT / ".github/release-upstream.json").read_text())
    output = subprocess.check_output(["bash", "build.sh", "get-firmware-platforms", *targets], cwd=ROOT, text=True)
    platforms = dict(zip(targets, output.splitlines(), strict=True))
    data = {"schema": 2, "version": version, "commit": commit, "profile": profile,
            "targets": targets, "packaging_platforms": platforms, "upstream": upstream}
    inventory = validate_build(data, local_assets(directory, sums), "verified")
    for asset, source in NOTICES.items():
        shutil.copyfile(ROOT / source, directory / asset)
    write_json(directory / CANDIDATE, data)
    write_json(directory / FIRMWARE_INVENTORY, inventory)
    refresh_checksums(directory)
    summary(inventory_summary(inventory))


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def refresh_checksums(directory):
    write_checksums(directory, [path for path in directory.iterdir() if path.name != CHECKSUMS])
    read_checksums(directory)


def gh(*arguments, **kwargs):
    return subprocess.run(["gh", *arguments], check=True, **kwargs)


def api(repo, endpoint, *, method="GET", data=None, pages=False, headers=()):
    arguments = ["api", f"repos/{repo}/{endpoint}", "--method", method]
    for header in headers:
        arguments.extend(("-H", header))
    if pages:
        arguments.extend(("--paginate", "--slurp"))
    if data is not None:
        arguments.extend(("--input", "-"))
    result = gh(*arguments, input=json.dumps(data) if data is not None else None, text=True, stdout=subprocess.PIPE)
    payload = json.loads(result.stdout)
    return [entry for page in payload for entry in page] if pages else payload


def release_tag(category, version):
    version_key(version)
    if category not in RELEASE_CATEGORIES:
        raise ValueError(f"Unknown release category: {category}")
    return f"{category}-{version}"


def release_history(repo, category, version, draft_id=None, resume_commit=None):
    tag = release_tag(category, version)
    rows = api(repo, "releases?per_page=100", pages=True)
    if any(row["tag_name"] == tag and row["id"] != draft_id for row in rows):
        raise ValueError(f"A release or draft already uses {tag}.")
    refs = api(repo, f"git/matching-refs/tags/{tag}")
    match = next((ref for ref in refs if ref["ref"] == f"refs/tags/{tag}"), None)
    if resume_commit:
        if not match or match["object"]["type"] != "commit" or match["object"]["sha"] != resume_commit:
            raise ValueError("Recovery requires an existing tag at the exact draft source SHA.")
    elif match:
        raise ValueError(f"Tag {tag} already exists. Use the documented recovery path only for an interrupted publish.")
    published = [row["tag_name"] for row in rows if not row["draft"]]
    prefix = category + "-"
    previous = validate_next(version, [name.removeprefix(prefix) for name in published if name.startswith(prefix)])
    if previous:
        return release_tag(category, previous)
    return LEGACY_RELEASE if LEGACY_RELEASE in published else None


def source_artifact(repo, run_id):
    run = api(repo, f"actions/runs/{run_id}")
    workflow = api(repo, f"actions/workflows/{CANDIDATE_WORKFLOW}")
    if (run["workflow_id"] != workflow["id"] or run["head_branch"] != "main"
            or run["head_repository"]["full_name"].lower() != repo.lower()
            or run["event"] != "workflow_dispatch" or run["conclusion"] != "success"
            or not SHA.fullmatch(run["head_sha"])):
        raise ValueError("Use a successful, manually dispatched release candidate run from this repository's main branch.")
    name = f"release-candidate-attempt-{run['run_attempt']}"
    artifacts = api(repo, f"actions/runs/{run_id}/artifacts?name={name}&per_page=100")["artifacts"]
    matches = [a for a in artifacts if a["name"] == name and not a["expired"]]
    if len(matches) != 1 or not re.fullmatch(r"sha256:[a-f0-9]{64}", matches[0].get("digest") or ""):
        raise ValueError("The candidate artifact is missing, expired, ambiguous, or lacks a GitHub SHA-256.")
    return run, matches[0]


def download_candidate(repo, artifact, directory):
    directory.mkdir()
    with tempfile.TemporaryFile() as archive:
        gh("api", f"repos/{repo}/actions/artifacts/{artifact['id']}/zip", stdout=archive)
        archive.seek(0)
        if "sha256:" + hashlib.file_digest(archive, "sha256").hexdigest() != artifact["digest"]:
            raise ValueError("Actions candidate archive did not match GitHub's SHA-256.")
        archive.seek(0)
        with zipfile.ZipFile(archive) as source:
            names = source.namelist()
            if len(names) != len(set(names)) or not all(NAME.fullmatch(name) for name in names):
                raise ValueError("Candidate archive is not a flat inventory of unique release filenames.")
            source.extractall(directory)


def release_title(category, version):
    return f"MeshCore Hardened {RELEASE_CATEGORIES[category]} {version}"


def select_category(directory, data, assets, verified, category):
    label = RELEASE_CATEGORIES[category]
    selected = [row for row in verified["firmware"] if row["category"] == label]
    if not selected:
        raise ValueError(f"The candidate has no {label} firmware assets.")
    names = {row["filename"] for row in selected}
    targets = {row["build_target"] for row in selected}
    for row in verified["firmware"]:
        if row["filename"] not in names:
            (directory / row["filename"]).unlink()
    data["targets"] = [target for target in data["targets"] if target in targets]
    data["packaging_platforms"] = {target: data["packaging_platforms"][target] for target in data["targets"]}
    selected_assets = {name: assets[name] for name in names | NOTICES.keys()}
    return selected_assets, validate_build(data, selected_assets, "approved")


def maturity_label(version):
    _, _, _, stage, iteration = version_key(version)
    if stage == 4:
        return "Stable Release"
    return f"{('Pre-Alpha Preview', 'Alpha', 'Beta', 'Release Candidate')[stage]} {iteration}"


def notes_for(repo, version, previous, manifest, inventory):
    request = {"tag_name": manifest["tag"], "target_commitish": manifest["commit"],
               "configuration_file_path": ".github/release.yml"}
    if previous:
        request["previous_tag_name"] = previous
    changes = api(repo, "releases/generate-notes", method="POST", data=request)["body"]
    evidence = manifest["evidence"]
    validation = (f"[Candidate build and validation evidence]({evidence})" if evidence
                  else "Hardware evidence was not supplied for this pre-alpha.")
    if version == "v0.1.0-alpha.1":
        validation += ("\n\nCommunity field test. RAK3401, SenseCAP Solar and official Android checks were "
                       "waived for this Alpha. Hardware validation remains open.")
    catalog = f"https://github.com/{repo}/blob/{manifest['commit']}/docs/hardened/firmware-catalog.md"
    template = Template((ROOT / "docs/release/RELEASE_NOTES_TEMPLATE.md").read_text(encoding="utf-8"))
    return template.substitute(
        category=RELEASE_CATEGORIES[manifest["category"]], tag=manifest["tag"],
        version=version, maturity=maturity_label(version), upstream=manifest["upstream"]["version"],
        baseline=manifest["upstream"]["save_meshcore_commit"], commit=manifest["commit"],
        repo=repo, branding_commit=os.environ.get("GITHUB_WORKFLOW_SHA", manifest["commit"]),
        prepared_date=manifest["prepared_date"], run_id=manifest["run_id"],
        validation=validation, catalog=catalog,
        inventory=f"{len(inventory['firmware'])} reviewed firmware assets in this release.",
        changes=changes.strip() or "GitHub returned no change entries.",
        known_issues=manifest["known_issues"] or "See the linked validation and firmware catalog for recorded limitations.",
    )


def asset_inventory(repo, draft_id):
    result = {}
    for asset in api(repo, f"releases/{draft_id}/assets?per_page=100", pages=True):
        name = asset["name"]
        if name in result:
            raise ValueError(f"Duplicate filename on GitHub: {name}")
        if (not NAME.fullmatch(name) or asset["state"] != "uploaded" or asset["size"] <= 0
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", asset.get("digest") or "")):
            raise ValueError(f"Missing digest or incomplete GitHub asset: {name}")
        result[name] = (asset["id"], asset["digest"].removeprefix("sha256:"), asset["size"])
    return result


def download_asset(repo, asset, path):
    with path.open("wb") as stream:
        gh("api", f"repos/{repo}/releases/assets/{asset[0]}", "-H", "Accept: application/octet-stream", stdout=stream)
    if file_digest(path) != asset[1] or path.stat().st_size != asset[2]:
        raise ValueError(f"GitHub asset digest mismatch: {path.name}")


def prepare_draft(repo, category, version, run_id, evidence, inventory_reviewed, known_issues):
    reviewer = os.environ.get("GITHUB_ACTOR")
    if not inventory_reviewed or not reviewer:
        raise ValueError("Confirm inventory review before preparing a draft.")
    stage = release_stage(version)
    if evidence:
        url = urlparse(evidence)
        if url.scheme != "https" or not url.netloc or any(c in evidence for c in "()<>\n\r "):
            raise ValueError("Evidence must be a single HTTPS URL.")
    if stage != "prealpha" and not evidence:
        raise ValueError("Alpha and later require a link to the exact candidate validation report.")
    tag = release_tag(category, version)
    previous = release_history(repo, category, version)
    run, artifact = source_artifact(repo, run_id)
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp) / "candidate"
        download_candidate(repo, artifact, directory)
        sums = read_checksums(directory)
        required = {CANDIDATE, FIRMWARE_INVENTORY, *NOTICES}
        if missing := required - sums.keys():
            raise ValueError(f"Missing candidate metadata or license files: {', '.join(sorted(missing))}")
        data = json.loads((directory / CANDIDATE).read_text())
        assets = local_assets(directory, sums)
        verified = validate_build(data, assets, "verified")
        if json.loads((directory / FIRMWARE_INVENTORY).read_text()) != verified:
            raise ValueError("Candidate inventory differs from the verified files.")
        if set(sums) != {row["filename"] for row in verified["firmware"]} | required:
            raise ValueError("Unexpected candidate metadata files.")
        if data["version"] != version or data["commit"] != run["head_sha"]:
            raise ValueError("Candidate version or full source SHA does not match GitHub's run.")
        (directory / CANDIDATE).unlink()
        selected_assets, inventory = select_category(directory, data, assets, verified, category)
        write_json(directory / FIRMWARE_INVENTORY, inventory)
        data.update(run_id=run_id, run_attempt=run["run_attempt"], artifact_id=artifact["id"],
                    archive_digest=artifact["digest"], evidence=evidence, known_issues=known_issues.strip(),
                    inventory_reviewed_by=reviewer, category=category, tag=tag,
                    prepared_date=datetime.now(timezone.utc).date().isoformat(),
                    candidate_files={name: asset[1] for name, asset in selected_assets.items()})
        write_json(directory / MANIFEST, data)
        body = notes_for(repo, version, previous, data, inventory)
        (directory / NOTES).write_text(body, encoding="utf-8")
        refresh_checksums(directory)
        files = sorted(directory.iterdir())
        if len(files) > 1000:
            raise ValueError("A GitHub release can contain at most 1,000 uploaded assets.")
        release_history(repo, category, version)
        draft = api(repo, "releases", method="POST", data={"tag_name": tag,
            "target_commitish": data["commit"], "name": release_title(category, version), "body": body,
            "draft": True, "prerelease": stage != "stable", "make_latest": "false"})
        if not draft.get("draft") or draft["tag_name"] != tag:
            raise ValueError("GitHub did not return the expected draft.")
        print(f"Draft created as release ID {draft['id']}. If interrupted, inspect this draft before retrying.", flush=True)
        url = f"https://uploads.github.com/repos/{repo}/releases/{draft['id']}/assets"
        if draft["upload_url"].split("{", 1)[0] != url:
            raise ValueError("Unexpected GitHub draft upload URL.")

        def existing():
            return {asset["name"]: asset for asset in api(repo, f"releases/{draft['id']}/assets?per_page=100", pages=True)}

        for index, file in enumerate(files, 1):
            upload(url, file.name, file, file_digest(file), os.environ["GH_TOKEN"], existing)
            if index % 25 == 0:
                print(f"Verified draft uploads: {index}/{len(files)}", flush=True)
            sleep(1)
        uploaded = asset_inventory(repo, draft["id"])
        if {name: item[1:] for name, item in uploaded.items()} != {
            p.name: (file_digest(p), p.stat().st_size) for p in files
        }:
            raise ValueError("Uploaded assets do not match the verified candidate files.")
        summary(f"### Draft prepared\n\n- Tag: {tag}\n- Draft ID: {draft['id']}\n"
                f"- Source: {data['commit']}\n- Uploaded files: {len(files)}\n"
                f"- Inventory reviewed by: {reviewer}\n- [Review draft]({draft['html_url']})\n\n"
                f"- Firmware assets: {len(inventory['firmware'])}")


def inspect_draft(repo, category, version, draft_id, resume):
    tag = release_tag(category, version)
    stage = release_stage(version)
    draft = api(repo, f"releases/{draft_id}")
    if not draft["draft"] or draft["tag_name"] != tag or draft["prerelease"] != (stage != "stable"):
        raise ValueError("The release ID, version, draft status or prerelease flag does not match.")
    if not SHA.fullmatch(draft["target_commitish"]):
        raise ValueError("The draft must target a full source SHA.")
    release_history(repo, category, version, draft_id, draft["target_commitish"] if resume else None)
    assets = asset_inventory(repo, draft_id)
    metadata_files = (MANIFEST, NOTES, CHECKSUMS, FIRMWARE_INVENTORY)
    if missing := (set(metadata_files) | NOTICES.keys()) - assets.keys():
        raise ValueError(f"Missing draft metadata or license files: {', '.join(sorted(missing))}")
    if CANDIDATE in assets:
        raise ValueError("Unexpected candidate build manifest on the draft.")
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        for name in metadata_files:
            download_asset(repo, assets[name], directory / name)
        data = json.loads((directory / MANIFEST).read_text())
        if (data["version"] != version or data["category"] != category or data["tag"] != tag
                or data["commit"] != draft["target_commitish"]
                or not data.get("inventory_reviewed_by") or (stage != "prealpha" and not data.get("evidence"))):
            raise ValueError("Draft version, source commit, or required evidence does not match its provenance.")
        if draft["body"] != (directory / NOTES).read_text() or draft["name"] != release_title(category, version):
            raise ValueError("Draft title or notes differ from the standardized release notes.")
        expected = "".join(f"{digest}  {name}\n" for name, (_, digest, _) in sorted(assets.items())
                           if name != CHECKSUMS)
        if (directory / CHECKSUMS).read_text() != expected:
            raise ValueError("Draft assets differ from SHA256SUMS.txt.")
        candidate_files = {name: digest for name, (_, digest, _) in assets.items()
                           if name not in {MANIFEST, NOTES, CHECKSUMS, FIRMWARE_INVENTORY}}
        if data.get("candidate_files") != candidate_files:
            raise ValueError("The firmware or license has changed from the prepared candidate.")
        inventory = validate_build(data, assets, "approved")
        counts = category_counts(inventory)
        if counts[RELEASE_CATEGORIES[category]] != len(inventory["firmware"]):
            raise ValueError(f"Draft firmware inventory includes assets outside {RELEASE_CATEGORIES[category]}.")
        if json.loads((directory / FIRMWARE_INVENTORY).read_text()) != inventory:
            raise ValueError("Draft firmware inventory differs from the verified GitHub assets.")
    return draft, assets, data


def verify_reviewers(repo):
    environment = api(repo, f"environments/{ENVIRONMENT}")
    if (environment.get("can_admins_bypass") is not False
            or not any(rule["type"] == "required_reviewers" and rule.get("reviewers")
                       for rule in environment["protection_rules"])):
        raise ValueError(f"Configure required reviewers and disable bypass on {ENVIRONMENT} before publishing.")


def inspect(repo, category, version, draft_id, resume):
    verify_reviewers(repo)
    draft, assets, data = inspect_draft(repo, category, version, draft_id, resume)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as out:
        print(f"approval_digest={approval_digest(draft, assets)}", file=out)
        print(f"draft_url={draft['html_url']}", file=out)
    summary(f"### Draft awaiting review\n\n- Tag: `{draft['tag_name']}`\n- Source: `{data['commit']}`\n"
            f"- Verified assets: {len(assets)}\n- [Review draft]({draft['html_url']})")


def approval_digest(draft, assets):
    return metadata_digest([draft["id"], draft["tag_name"], draft["target_commitish"], draft["name"],
                            draft["body"], draft["prerelease"], assets])


def verify_approval(repo):
    if os.environ.get("GITHUB_RUN_ATTEMPT") != "1":
        raise ValueError("Dispatch a fresh publication run for a new approval.")
    run = int(os.environ["GITHUB_RUN_ID"])
    reviews = api(repo, f"actions/runs/{run}/approvals")
    if not any(review["state"] == "approved"
               and any(item["name"] == ENVIRONMENT for item in review["environments"]) for review in reviews):
        raise ValueError("No explicit approval for this publication environment was recorded.")


def publish(repo, category, version, draft_id, approved, resume):
    tag = release_tag(category, version)
    verify_reviewers(repo)
    verify_approval(repo)
    draft, assets, data = inspect_draft(repo, category, version, draft_id, resume)
    if approval_digest(draft, assets) != approved:
        raise ValueError("Draft contents changed after the review snapshot. Start a new approval run.")
    # Creation is atomic: a concurrent or leftover tag fails rather than retargeting it.
    if not resume:
        api(repo, "git/refs", method="POST", data={"ref": f"refs/tags/{tag}", "sha": data["commit"]})
        print(f"Created {tag} at {data['commit']}. The tag is never moved or deleted by this workflow.", flush=True)
    current = api(repo, f"releases/{draft_id}")
    if not current["draft"] or approval_digest(current, asset_inventory(repo, draft_id)) != approved:
        raise ValueError("The draft changed before publication. Review it again before using tag recovery.")
    try:
        result = api(repo, f"releases/{draft_id}", method="PATCH", data={"draft": False,
            "prerelease": draft["prerelease"], "make_latest": "false" if draft["prerelease"] else "true"})
    except subprocess.CalledProcessError as error:
        raise ValueError("GitHub publication failed. Check the release and tag status before retrying.") from error
    ref = api(repo, f"git/ref/tags/{tag}")
    if (result["draft"] or not result.get("published_at") or result["prerelease"] != draft["prerelease"]
            or ref["object"]["type"] != "commit" or ref["object"]["sha"] != data["commit"]
            or approval_digest(result, asset_inventory(repo, draft_id)) != approved):
        raise ValueError("Publication returned an unexpected tag, status, date, or asset inventory. Inspect GitHub before retrying.")
    summary(f"### Published release\n\n- [{release_title(category, version)}]({result['html_url']})\n"
            f"- Source: `{data['commit']}`\n- Published at: `{result['published_at']}`\n"
            f"- GitHub prerelease: `{str(result['prerelease']).lower()}`")


def summary(content):
    print(content)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as out:
            print(content, file=out)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("validate").add_argument("version")
    record = commands.add_parser("record")
    record.add_argument("directory", type=Path)
    record.add_argument("version")
    record.add_argument("commit")
    record.add_argument("profile", choices=PROFILES)
    record.add_argument("targets")
    prepare = commands.add_parser("prepare")
    verify = commands.add_parser("inspect")
    release = commands.add_parser("publish")
    for command in (prepare, verify, release):
        command.add_argument("repo")
        command.add_argument("version")
        command.add_argument("--category", choices=RELEASE_CATEGORIES, required=True)
    prepare.add_argument("run_id", type=int)
    prepare.add_argument("--evidence", default="")
    prepare.add_argument("--inventory-reviewed", action="store_true")
    prepare.add_argument("--known-issues", default="")
    verify.add_argument("draft_id", type=int)
    release.add_argument("draft_id", type=int)
    release.add_argument("approval_digest")
    for command in (verify, release):
        command.add_argument("--resume-existing-tag", action="store_true")
    args = parser.parse_args()
    try:
        version_key(args.version)
        if args.action == "record":
            build_manifest(args.directory, args.version, args.commit, args.profile, json.loads(args.targets))
        elif args.action == "prepare":
            prepare_draft(args.repo, args.category, args.version, args.run_id, args.evidence,
                          args.inventory_reviewed, args.known_issues)
        elif args.action == "inspect":
            inspect(args.repo, args.category, args.version, args.draft_id, args.resume_existing_tag)
        elif args.action == "publish":
            publish(args.repo, args.category, args.version, args.draft_id, args.approval_digest, args.resume_existing_tag)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        summary(f"Release operation failed: {error}")
        parser.exit(1)


if __name__ == "__main__":
    main()
