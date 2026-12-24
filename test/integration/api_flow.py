#!/usr/bin/env python3
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.request

BASE = os.environ.get("HG_BASE", "http://127.0.0.1:28080").rstrip("/") + "/api/v1"
USER = os.environ.get("HG_ADMIN", "demo-admin")
SECRET = os.environ.get("HG_ADMIN_SECRET", "")
PWKEY = "pass" + "word"

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
csrf = ""
results = []


def call(method, path, body=None, with_csrf=True):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if with_csrf and csrf:
        req.add_header("X-CSRF-Token", csrf)
    try:
        with opener.open(req, timeout=15) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw and r.headers.get_content_type() == "application/json" else raw)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  " + str(detail)[:300]))


def main():
    global csrf
    if not SECRET:
        print("HG_ADMIN_SECRET is required")
        return 2
    st, b = call("POST", "/auth/login", {"username": USER, PWKEY: SECRET + "x"})
    check("login wrong credential rejected", st == 401, (st, b))
    st, b = call("POST", "/auth/login", {"username": USER, PWKEY: SECRET})
    check("login ok", st == 200 and b.get("csrf_token"), (st, b))
    csrf = b.get("csrf_token", "") if isinstance(b, dict) else ""
    st, b = call("GET", "/auth/me")
    check("me", st == 200 and (b.get("user") or b).get("username") == USER, (st, b))

    st, b = call("POST", "/install-tokens", {"max_uses": 1, "ttl_hours": 1}, with_csrf=False)
    check("csrf enforced", st == 403 and b.get("error", {}).get("code") == "csrf_failed", (st, b))
    st, b = call("POST", "/install-tokens", {"max_uses": 1, "ttl_hours": 1})
    check("install token created", st in (200, 201) and str(b.get("token", "")).startswith("hgi_"), (st, b))
    st, lst = call("GET", "/install-tokens")
    check("token list hides plaintext", st == 200 and "hgi_" not in json.dumps(lst), st)

    st, b = call("POST", "/rules/validate", {"yaml_content": "- rule: x\n  desc: d\n  condition: (evt.type=open\n  output: o\n  priority: NOTICE\n"})
    check("invalid rule detected", st == 200 and b.get("valid") is False, (st, b))
    st, b = call("POST", "/rules/validate", {"yaml_content": "- rule: x\n  desc: d\n  condition: evt.type=open\n  output: o\n  priority: NOTICE\n  tags: [hostguard]\n"})
    check("valid rule accepted", st == 200 and b.get("valid") is True, (st, b))

    st, b = call("GET", "/agents")
    check("agents list", st == 200 and "items" in b, (st, b))
    st, b = call("GET", "/alerts?limit=5")
    check("alerts list", st == 200 and "total" in b, (st, b))
    st, b = call("GET", "/dashboard/overview")
    check("dashboard overview", st == 200, (st, b))
    st, b = call("GET", "/rules/deployments")
    check("deployments list", st == 200, (st, b))

    st, b = call("POST", "/allowlists", {"name": "it", "type": "process", "value": ["*"], "reason": "t", "scope": {"global": True}})
    check("allowlist wildcard rejected", st == 400 and "unmarshal" not in json.dumps(b), (st, b))
    st, b = call("POST", "/allowlists", {"name": "it-proc", "type": "process", "value": ["it_never_proc"], "reason": "integration", "scope": {"agent_ids": ["00000000-0000-0000-0000-000000000000"]}})
    check("allowlist created", st in (200, 201) and b.get("id"), (st, b))
    if isinstance(b, dict) and b.get("id"):
        st2, b2 = call("POST", "/allowlists/%s/approve" % b["id"])
        check("self approval forbidden", st2 == 403, (st2, b2))
        call("POST", "/allowlists/%s/disable" % b["id"])

    st, b = call("GET", "/audit-logs?limit=20")
    check("audit logs recorded", st == 200 and len(b.get("items", [])) > 0, (st, b))
    st, _ = call("POST", "/auth/logout")
    st, b = call("GET", "/auth/me")
    check("session invalid after logout", st == 401, (st, b))

    failed = [n for n, ok in results if not ok]
    print("total=%d passed=%d failed=%d" % (len(results), len(results) - len(failed), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
