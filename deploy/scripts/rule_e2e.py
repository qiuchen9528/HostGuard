#!/usr/bin/env python3
import json, os, shutil, subprocess, sys, time, glob
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = "/tmp/hg_rule_e2e_events.json"


def run(cmd):
    return subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def fired(rule, since):
    try:
        with open(OUT) as f:
            for line in f:
                try:
                    o = json.loads(line)
                except ValueError:
                    continue
                if o.get("rule") == rule and o.get("time", "") >= since:
                    return True
    except FileNotFoundError:
        pass
    return False


def main():
    profile = sys.argv[1] if len(sys.argv) > 1 else "ubuntu"
    stock = ["/etc/falco/falco_rules.yaml"] if os.path.exists("/etc/falco/falco_rules.yaml") else []
    files = stock + sorted(glob.glob(f"{ROOT}/rules/common/*.yaml")) + [
        f"{ROOT}/rules/profiles/{profile}.yaml", f"{ROOT}/rules/exceptions/baseline.yaml"]
    cases = yaml.safe_load(open(f"{ROOT}/rules/tests/rule_test_cases.yaml"))
    if os.path.exists(OUT):
        os.remove(OUT)
    args = ["falco", "-o", "engine.kind=modern_ebpf", "-o", "json_output=true",
            "-o", "file_output.enabled=true", "-o", f"file_output.filename={OUT}",
            "-o", "stdout_output.enabled=false", "-o", "rule_matching=all"]
    for f in files:
        args += ["-r", f]
    falco = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=open("/tmp/hg_rule_e2e_falco.log", "w"))
    time.sleep(8)
    if falco.poll() is not None:
        print("falco failed to start, see /tmp/hg_rule_e2e_falco.log")
        return 2
    run("bash -c true")
    time.sleep(3)
    passed = failed = skipped = 0
    try:
        for c in cases:
            if c.get("requires") and not shutil.which(c["requires"]):
                print(f"SKIP {c['id']} (missing {c['requires']})")
                skipped += 1
                continue
            if c.get("setup"):
                run(c["setup"])
            since = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time()))
            run(c["cmd"])
            time.sleep(2)
            got = fired(c["rule"], since)
            if c.get("cleanup"):
                run(c["cleanup"])
            ok = got == c["expect"]
            passed += ok
            failed += not ok
            print(f"{'PASS' if ok else 'FAIL'} {c['id']} expect={c['expect']} got={got} rule={c['rule']}")
    finally:
        falco.terminate()
        falco.wait(timeout=20)
    print(f"total={len(cases)} passed={passed} failed={failed} skipped={skipped}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
