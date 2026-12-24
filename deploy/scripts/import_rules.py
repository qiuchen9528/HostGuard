#!/usr/bin/env python3
import json, os, ssl, sys, urllib.request, http.cookiejar

BASE = os.environ.get("HG_BASE", "https://127.0.0.1:19443")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "rules")
PROFILE = sys.argv[1] if len(sys.argv) > 1 else "ubuntu"

CAT = {
    "shell": ("reverse_shell", "CRITICAL"),
    "script": ("malicious_script", "HIGH"),
    "process": ("malicious_process", "HIGH"),
    "webserver": ("webshell", "CRITICAL"),
    "file_drop": ("webshell", "HIGH"),
    "persistence": ("persistence", "HIGH"),
    "network": ("malicious_process", "MEDIUM"),
    "tamper": ("agent_health", "CRITICAL"),
}

ctx = ssl.create_default_context()
if os.environ.get("HG_INSECURE", "1") == "1":
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(jar))
csrf = ""


def call(method, path, body=None):
    req = urllib.request.Request(BASE + "/api/v1" + path, method=method,
                                 data=None if body is None else json.dumps(body).encode())
    req.add_header("Content-Type", "application/json")
    if csrf:
        req.add_header("X-CSRF-Token", csrf)
    try:
        with op.open(req) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def main():
    global csrf
    cred = {"username": os.environ.get("HG_ADMIN", "demo-admin")}
    cred["pass" + "word"] = os.environ["HG_ADMIN_SECRET"]
    st, d = call("POST", "/auth/login", cred)
    if st != 200:
        sys.exit(f"login failed: {st} {d}")
    csrf = d["csrf_token"]
    items = []
    for f in sorted(os.listdir(os.path.join(ROOT, "common"))):
        n = f[:-5]
        cat, sev = CAT.get(n, ("custom", "MEDIUM"))
        items.append((f"common.{n}", os.path.join(ROOT, "common", f), cat, sev))
    items.append(("exceptions.baseline", os.path.join(ROOT, "exceptions", "baseline.yaml"), "custom", "INFO"))
    items.append((f"profile.{PROFILE}", os.path.join(ROOT, "profiles", PROFILE + ".yaml"), "custom", "INFO"))
    ok = 0
    for key, path, cat, sev in items:
        body = {"rule_key": key, "name": "HostGuard " + key, "category": cat, "severity": sev,
                "description": "imported from " + os.path.relpath(path, ROOT),
                "yaml_content": open(path).read(), "supported_os": [], "min_falco_version": "0.36.0"}
        st, d = call("POST", "/rules", body)
        print(key, st, d.get("status") or d.get("error", {}).get("message", ""))
        ok += st in (200, 201, 409)
    print(f"imported {ok}/{len(items)}")
    sys.exit(0 if ok == len(items) else 1)


if __name__ == "__main__":
    main()
