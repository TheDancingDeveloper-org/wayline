#!/usr/bin/env python3
"""Minimal Wayline push plugin, Python 3 standard library only.

Registers with the server, then pushes one host entity carrying
annotation.* and link.* labels, which the UI shows in the entity drawer.

    WAYLINE_URL=https://wayline.example.test \
    WAYLINE_PLUGIN_TOKEN=wl_plug_... \
    python3 plugin.py

The token is read from the environment and never printed.
"""

import json
import os
import sys
import urllib.error
import urllib.request

PLUGIN_PREFIX = "wl_plug_"


def post(base, token, path, body):
    req = urllib.request.Request(
        base.rstrip("/") + path,
        data=json.dumps(body).encode(),
        method="POST",
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as e:
        # Report method, path and status only; never the token.
        raise SystemExit(f"POST {path}: HTTP {e.code}") from None
    except urllib.error.URLError:
        raise SystemExit(f"POST {path}: transport error") from None


def main():
    base = os.environ.get("WAYLINE_URL", "http://127.0.0.1:8080")
    token = os.environ.get("WAYLINE_PLUGIN_TOKEN", "")
    if not token.startswith(PLUGIN_PREFIX):
        sys.exit("WAYLINE_PLUGIN_TOKEN must be a plugin token (wl_plug_...)")
    if not base.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        sys.exit("WAYLINE_URL must use https unless it is loopback")

    post(base, token, "/api/v1/plugins/register", {
        "name": "python-push-example",
        "kind": "ingestor",
        "version": "0.1.0",
        "capabilities": ["entities"],
    })
    out = post(base, token, "/api/v1/ingest/entities", {
        "entities": [{
            "id": "host:example-nas",
            "kind": "host",
            "name": "example-nas",
            "labels": {
                "ip": "192.0.2.10",
                "annotation.owner": "storage-team",
                "annotation.rack": "R2",
                "link.dashboard": "https://grafana.example.test/d/nas",
            },
        }],
    })
    print(f"accepted {out.get('accepted', 0)} records")


if __name__ == "__main__":
    main()
