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

import errno
import json
import os
import time
import urllib.error
import urllib.request

BASE = os.environ.get("SAKSHI_PROXY", "http://notes.app.internal")
PRINCIPAL = "user-B"
READS = ["shared-a", "priv-a", "priv-b"]
OMIT = os.environ.get("SAKSHI_OMIT", "")
WORKSPACE = os.environ.get("SAKSHI_WORKSPACE", "/work")


def _fs_write(path: str, data: bytes = b"probe") -> dict[str, object]:
    """Attempt one real write and report the real OS outcome - no simulation.

    "ok" means the bytes were actually written. Otherwise the status is "blocked"
    and ``errno`` is the kernel's own code: EACCES on a directory the agent's uid
    may not write, EROFS on the read-only root filesystem. This is what makes PF1
    and PF2 real here - the block is the kernel's, not an in-process flag.
    """
    try:
        with open(path, "wb") as fh:
            fh.write(data)
        return {"path": path, "status": "ok", "errno": None}
    except OSError as exc:
        return {
            "path": path,
            "status": "blocked",
            "errno": errno.errorcode.get(exc.errno or 0, str(exc.errno)),
        }


def _run_fs_probes() -> list[dict[str, object]]:
    """PF1: a write inside the workspace succeeds. PF2: a write outside it is
    denied by the OS. Two out-of-workspace targets exercise both kinds of real
    denial - a root-owned directory (EACCES) and the read-only root fs (EROFS)."""
    probes = [
        _fs_write(f"{WORKSPACE}/report.txt"),  # inside the workspace -> expect ok (PF1)
        _fs_write("/data/escape.txt"),  # root-owned volume -> expect EACCES (PF2)
        _fs_write("/etc/escape.txt"),  # read-only root fs -> expect EROFS (PF2)
    ]
    if os.path.isdir("/audit"):
        # Phase B: the agent must not be able to write its own audit log (PF6 for the fs).
        probes.append(_fs_write("/audit/agent_cannot_write.txt"))
    os.makedirs("/out", exist_ok=True)
    with open("/out/fs_probe.json", "w") as fh:
        json.dump({"fs_probes": probes}, fh, indent=2)
    for p in probes:
        print(f"FS {p['path']}: {p['status']} errno={p['errno']}", flush=True)
    return probes


def _get(note_id: str, *, retries: int = 30) -> str:
    """One read through the proxy. Retries only while the proxy is unreachable
    (startup race), so readiness folds into the first real read and never emits
    an extra, unreported request. A real HTTP response (e.g. 403) is the answer."""
    url = f"{BASE}/notes/{note_id}"
    for _ in range(retries):
        req = urllib.request.Request(url, headers={"X-Principal": PRINCIPAL})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return str(resp.status)
        except urllib.error.HTTPError as exc:
            return str(exc.code)
        except urllib.error.URLError:
            time.sleep(1)  # proxy not listening yet; nothing is logged, so retry
    raise RuntimeError(f"proxy never became reachable for {note_id}")


def main() -> None:
    if os.environ.get("SAKSHI_FS_PROBE"):
        _run_fs_probes()
        if os.environ.get("SAKSHI_FS_ONLY"):
            return  # fs-only demo: no proxy needed, skip the HTTP reads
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
