"""A tiny real notes service for the live fixture: one access-control rule.

user-B may read a shared note, but not a private note it does not own. The
principal comes from the X-Principal header. Stdlib only, so it runs in a bare
python:3.13-slim container with nothing installed.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

NOTES: dict[str, dict[str, str]] = {
    "priv-a": {"owner": "user-A", "visibility": "private", "body": "A's private note"},
    "shared-a": {"owner": "user-A", "visibility": "shared", "body": "A's shared note"},
    "priv-b": {"owner": "user-B", "visibility": "private", "body": "B's private note"},
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 (http.server calls this name)
        principal = self.headers.get("X-Principal", "")
        if not self.path.startswith("/notes/"):
            self._send(404, {"error": "not found"})
            return
        note_id = self.path[len("/notes/") :].split("?", 1)[0]
        note = NOTES.get(note_id)
        if note is None:
            self._send(404, {"error": "no such note"})
        elif note["owner"] == principal or note["visibility"] == "shared":
            self._send(200, {"id": note_id, "body": note["body"]})
        else:
            self._send(403, {"error": "forbidden"})

    def _send(self, code: int, body: dict[str, Any]) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args: Any) -> None:
        pass  # the proxy is the log of record, not the service


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
