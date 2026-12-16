#!/usr/bin/env python3
"""Configures a fresh Graylog for the estate: inputs, 90-day retention and a
read-only user whose token airgap-secops pulls with. Safe to run again: it only
adds what is missing.

    configure.py --url http://10.0.10.62:9000 --admin-pass-file F --token-out T
"""

import argparse
import base64
import json
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

# Graylog refuses two inputs on one port number even across UDP and TCP, so
# inside the container each listens on its own port; the quadlet maps the
# public ports (514 and 1514, 12201 on both protocols) onto them.
INPUTS = [
    ("Syslog UDP", "org.graylog2.inputs.syslog.udp.SyslogUDPInput",
     {"bind_address": "0.0.0.0", "port": 1514, "recv_buffer_size": 1048576,
      "store_full_message": True, "allow_override_date": True,
      "expand_structured_data": True, "force_rdns": False}),
    ("Syslog TCP", "org.graylog2.inputs.syslog.tcp.SyslogTCPInput",
     {"bind_address": "0.0.0.0", "port": 1515, "recv_buffer_size": 1048576,
      "store_full_message": True, "allow_override_date": True,
      "expand_structured_data": True, "force_rdns": False,
      "use_null_delimiter": False, "max_message_size": 2097152, "tls_enable": False}),
    ("GELF UDP", "org.graylog2.inputs.gelf.udp.GELFUDPInput",
     {"bind_address": "0.0.0.0", "port": 12202, "recv_buffer_size": 1048576,
      "decompress_size_limit": 8388608}),
    ("GELF TCP", "org.graylog2.inputs.gelf.tcp.GELFTCPInput",
     {"bind_address": "0.0.0.0", "port": 12201, "recv_buffer_size": 1048576,
      "use_null_delimiter": True, "max_message_size": 2097152,
      "decompress_size_limit": 8388608, "tls_enable": False}),
    ("Beats", "org.graylog.plugins.beats.Beats2Input",
     {"bind_address": "0.0.0.0", "port": 5044, "recv_buffer_size": 1048576,
      "no_beats_prefix": False, "tls_enable": False}),
]

RETENTION = {"type": "hot_only", "index_lifetime_min": "P90D", "index_lifetime_max": "P95D"}


class Api:
    def __init__(self, url, user, password):
        self.url = url.rstrip("/")
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    def call(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.url + path, data=data, method=method)
        req.add_header("Authorization", self.auth)
        req.add_header("X-Requested-By", "airgap-secops-configure")
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            sys.exit(f"{method} {path}: HTTP {e.code}: {e.read()[:400].decode(errors='replace')}")


def ensure_inputs(api):
    have = {i["title"]: i for i in api.call("GET", "/api/system/inputs")["inputs"]}
    for title, kind, conf in INPUTS:
        if title in have:
            iid = have[title]["id"]
            print(f"input {title}: present")
        else:
            iid = api.call("POST", "/api/system/inputs",
                           {"title": title, "type": kind, "global": True, "configuration": conf})["id"]
            print(f"input {title}: created")
    # A new input starts by itself; restart only the ones not running, since
    # starting a running input twice fails the second bind.
    states = {st["id"]: st["state"] for st in api.call("GET", "/api/system/inputstates")["states"]}
    for title, _, _ in INPUTS:
        iid = next(i["id"] for i in api.call("GET", "/api/system/inputs")["inputs"] if i["title"] == title)
        if states.get(iid) != "RUNNING":
            api.call("DELETE", f"/api/system/inputstates/{iid}")
            api.call("PUT", f"/api/system/inputstates/{iid}")
            print(f"input {title}: restarted from {states.get(iid, 'stopped')}")


def ensure_retention(api):
    sets = api.call("GET", "/api/system/indices/index_sets?skip=0&limit=50&stats=false")["index_sets"]
    for s in sets:
        if s.get("default") or s.get("index_prefix") == "graylog":
            body = {k: v for k, v in s.items() if k != "default"}
            body["use_legacy_rotation"] = False
            body["data_tiering"] = RETENTION
            api.call("PUT", f"/api/system/indices/index_sets/{s['id']}", body)
            print(f"index set {s['title']}: retention 90 days (hot only, 90 to 95 days)")


PULLER_ROLE = "airgap-secops puller"
# Reader lacks the universal search permissions the puller's API calls need.
PULLER_PERMISSIONS = ["searches:absolute", "searches:relative", "searches:keyword"]


def ensure_role(api):
    names = {r["name"] for r in api.call("GET", "/api/roles")["roles"]}
    body = {"name": PULLER_ROLE, "description": "Search access for airgap-secops's Graylog puller",
            "permissions": PULLER_PERMISSIONS, "read_only": False}
    if PULLER_ROLE in names:
        api.call("PUT", f"/api/roles/{urllib.parse.quote(PULLER_ROLE)}", body)
    else:
        api.call("POST", "/api/roles", body)
        print(f"role {PULLER_ROLE}: created")


def ensure_reader(api, token_out):
    ensure_role(api)
    users = api.call("GET", "/api/users")["users"]
    user = next((u for u in users if u["username"] == "airgap-secops"), None)
    if user is None:
        api.call("POST", "/api/users", {
            "username": "airgap-secops", "password": secrets.token_urlsafe(32),
            "email": "airgap-secops@localhost", "first_name": "airgap", "last_name": "soc",
            "roles": ["Reader"], "permissions": []})
        user = next(u for u in api.call("GET", "/api/users")["users"] if u["username"] == "airgap-secops")
        print("user airgap-secops: created")
    uid = user["id"]
    if PULLER_ROLE not in user.get("roles", []):
        api.call("PUT", f"/api/users/{uid}", {"roles": sorted(set(user.get("roles", [])) | {"Reader", PULLER_ROLE})})
        print(f"user airgap-secops: given role {PULLER_ROLE}")
    for stream in api.call("GET", "/api/streams")["streams"]:
        grn = f"grn::::stream:{stream['id']}"
        api.call("POST", f"/api/authz/shares/entities/{grn}",
                 {"selected_grantee_capabilities": {f"grn::::user:{uid}": "view"}})
    print("user airgap-secops: can view every stream")
    if token_out:
        tok = api.call("POST", f"/api/users/{uid}/tokens/airgap-secops-pull", {"token_ttl": "P365D"})
        with open(token_out, "w", opener=lambda p, f: __import__("os").open(p, f, 0o600)) as fh:
            fh.write(tok["token"])
        print(f"token written to {token_out}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--admin-pass-file", required=True)
    ap.add_argument("--token-out")
    a = ap.parse_args()
    with open(a.admin_pass_file) as fh:
        password = fh.read().strip()
    api = Api(a.url, "admin", password)
    ensure_inputs(api)
    ensure_retention(api)
    ensure_reader(api, a.token_out)


if __name__ == "__main__":
    main()
