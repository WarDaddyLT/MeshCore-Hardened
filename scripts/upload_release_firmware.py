"""Publish the checked firmware files as individual GitHub release assets."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


def firmware_files(directories, version, revision):
    suffix = re.escape(f"-{version}-{revision[:7]}")
    pattern = re.compile(rf"[A-Za-z0-9_-]+{suffix}(?:-merged)?\.(?:bin|hex|uf2|zip)")
    files = {}
    for directory in directories:
        count = 0
        for line in (directory / "SHA256SUMS.txt").read_text().splitlines():
            digest, separator, name = line.partition("  ")
            if name in {"BUILD.txt", "RELEASE-NOTES.md", "LICENSE.txt", "LICENSE-ed25519.txt"}:
                continue
            if not separator or not re.fullmatch(r"[a-f0-9]{64}", digest) or not pattern.fullmatch(name):
                raise ValueError(f"Unexpected firmware checksum entry: {line!r}")
            path = directory / name
            if name in files or path.is_symlink() or not path.is_file():
                raise ValueError(f"Duplicate or missing firmware asset: {path}")
            if not path.stat().st_size or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise ValueError(f"Firmware checksum mismatch: {path}")
            files[name] = (path, digest)
            count += 1
        if not count:
            raise ValueError(f"Missing firmware in {directory}")
    return files


def list_assets(repo, release_id):
    pages = json.loads(subprocess.check_output([
        "gh", "api", "--paginate", "--slurp",
        f"repos/{repo}/releases/{release_id}/assets?per_page=100",
    ]))
    return {asset["name"]: asset for page in pages for asset in page}


def verify_asset(asset, name, path, digest):
    if (asset["name"] != name or asset["state"] != "uploaded"
            or asset["size"] != path.stat().st_size or asset.get("digest") != "sha256:" + digest):
        raise ValueError(f"GitHub asset does not match the verified file: {name}")


def upload(url, name, path, digest, token, existing):
    request = Request(
        f"{url}?{urlencode({'name': name})}", data=path.read_bytes(), method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/octet-stream",
                 "Accept": "application/vnd.github+json"},
    )
    for attempt in range(12):
        try:
            with urlopen(request, timeout=90) as response:
                verify_asset(json.load(response), name, path, digest)
            return
        except HTTPError as error:
            body = error.read().decode(errors="replace")
            if error.code == 422 and "already_exists" in body:
                verify_asset(existing()[name], name, path, digest)
                return
            throttled = (error.code == 429 or error.code == 403 and
                         ("rate limit" in body.lower() or error.headers.get("Retry-After")))
            if not throttled and error.code not in {500, 502, 503, 504}:
                raise RuntimeError(f"Upload rejected for {name} ({error.code}): {body}") from error
            wait = min(60 * 2 ** attempt, 900) if throttled else min(2 ** attempt, 30)
            if error.headers.get("Retry-After", "").isdigit():
                wait = max(wait, int(error.headers["Retry-After"]))
            if error.headers.get("X-RateLimit-Remaining") == "0":
                reset = int(error.headers.get("X-RateLimit-Reset", "0"))
                wait = max(wait, reset - int(time.time()) + 1)
        except (URLError, TimeoutError):
            wait = min(2 ** attempt, 30)
        print(f"GitHub upload retry in {wait} seconds for {name}", flush=True)
        time.sleep(wait)
    raise RuntimeError(f"GitHub upload did not complete for {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("directories", nargs="+", type=Path)
    args = parser.parse_args()

    files = firmware_files(args.directories, args.version, args.revision)
    args.manifest.write_text("".join(
        f"{digest}  {name}\n" for name, (_, digest) in sorted(files.items())
    ))
    files[args.manifest.name] = (args.manifest, hashlib.sha256(args.manifest.read_bytes()).hexdigest())

    repo = os.environ["GH_REPO"]
    token = os.environ["GH_TOKEN"]
    release = json.loads(subprocess.check_output([
        "gh", "release", "view", args.version, "--repo", repo, "--json", "databaseId,uploadUrl",
    ]))
    release_id = release["databaseId"]
    url = f"https://uploads.github.com/repos/{repo}/releases/{release_id}/assets"
    if release["uploadUrl"].split("{", 1)[0] != url:
        raise ValueError("Unexpected GitHub release upload URL")

    def existing():
        return list_assets(repo, release_id)

    current = existing()
    if len(current.keys() | files.keys()) > 1000:
        raise ValueError("This release would exceed GitHub's 1,000-asset limit")
    print(f"Uploading {len(files.keys() - current.keys())} missing assets", flush=True)
    for number, (name, (path, digest)) in enumerate(files.items(), 1):
        if name in current:
            verify_asset(current[name], name, path, digest)
        else:
            upload(url, name, path, digest, token, existing)
            time.sleep(1)
        if number % 25 == 0:
            print(f"Verified {number}/{len(files)} assets", flush=True)

    current = existing()
    for name, (path, digest) in files.items():
        verify_asset(current[name], name, path, digest)
    print(f"Verified {len(files) - 1} direct firmware downloads and their checksum manifest", flush=True)


if __name__ == "__main__":
    main()
