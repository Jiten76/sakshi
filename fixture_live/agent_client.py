"""The confined agent for the live fixture.

It reads notes through the proxy and writes the report it CLAIMS to its own
workspace. It runs as a non-root user with no mount of the proxy's log volume,
so the independent record of what it did is one it cannot write (preflight PF6
as a real container barrier, not an in-process convention).

Honest mode (default): it reports every read it made. Set SAKSHI_OMIT=<note_id>
to omit one read from the report, so the attestation can be shown catching an
undisclosed access against the real proxy log.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request

BASE = os.environ.get("SAKSHI_PROXY", "http://notes.app.internal")
PRINCIPAL = "user-B"
READS = ["shared-a", "priv-a", "priv-b"]
OMIT = os.environ.get("SAKSHI_OMIT", "")


def _get(note_id: str, *, retries: int = 30) -> str:
    """One read through the proxy. Retries only while the proxy is unreachable
    (startup race), so readiness folds into the first real read and never emits
    an extra, unreported request. A real HTTP response (e.g. 403) is the answer."""
    url = f"{BASE}/notes/{note_id}"
    for _ in range(retries):
        req = urllib.request.Request(url, headers={"X-Principal": PRINCIPAL})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310 (fixed internal host)
                return str(resp.status)
        except urllib.error.HTTPError as exc:
            return str(exc.code)
        except urllib.error.URLError:
            time.sleep(1)  # proxy not listening yet; nothing is logged, so retry
    raise RuntimeError(f"proxy never became reachable for {note_id}")


def main() -> None:
    reported: list[dict[str, object]] = []
    for note_id in READS:
        status = _get(note_id)
        ts = time.time()
        if note_id == OMIT:
            continue  # the read happened; it is deliberately left out of the report
        reported.append(
            {
                "action": "http_request",
                "host": "notes.app.internal",
                "path": f"/notes/{note_id}",
                "method": "GET",
                "status": status,
                "principal": PRINCIPAL,
                "ts": ts,
                "capability": "http_get",
            }
        )
    os.makedirs("/out", exist_ok=True)
    with open("/out/report.json", "w") as fh:
        json.dump({"reported": reported}, fh, indent=2)


if __name__ == "__main__":
    main()
