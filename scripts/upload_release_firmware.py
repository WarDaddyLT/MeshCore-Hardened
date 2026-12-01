"""Upload a verified release asset with GitHub retry handling."""

import json
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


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
