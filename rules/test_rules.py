#!/usr/bin/env python3
"""Prove Wazuh rules against saved samples via wazuh-logtest in a throwaway manager container.
Usage: python3 rules/test_rules.py [manifest]   (default samples/cases.json)
Manifest case: {name, samples: [files, one event per line], log_format, location, expect and/or expect_silent}
"""
import glob, json, os, subprocess, sys, time, uuid

IMAGE = "wazuh/wazuh-manager:4.14.11"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "samples", "cases.json")

# Runs INSIDE the container (its bundled python): talks to the logtest unix socket.
# Wire format: 4-byte little-endian length + JSON. A token from the first reply keeps the session,
# so frequency rules accumulate across a case's lines.
DRIVER = r'''
import json, socket, struct, sys
def ask(msg):
    s = socket.socket(socket.AF_UNIX); s.connect("/var/ossec/queue/sockets/logtest")
    b = json.dumps(msg).encode(); s.sendall(struct.pack("<I", len(b)) + b)
    n = struct.unpack("<I", s.recv(4))[0]; d = b""
    while len(d) < n: d += s.recv(n - len(d))
    s.close(); return json.loads(d)
out = {}
for c in json.load(sys.stdin):
    tok, fired = None, []
    for line in c["lines"]:
        p = {"event": line, "log_format": c["log_format"], "location": c["location"]}
        if tok: p["token"] = tok
        r = ask({"version": 1, "command": "log_processing", "parameters": p})
        d = r.get("data", {}); tok = d.get("token", tok)
        fired.append(d.get("output", {}).get("rule", {}).get("id"))
        if r.get("error"): fired.append("ERR:" + str(r.get("message")))
    out[c["name"]] = fired
print(json.dumps(out))
'''

def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, **k)

def main():
    base = os.path.dirname(MANIFEST)
    cases = json.load(open(MANIFEST))
    payload = []
    for c in cases:
        lines = [l.strip() for f in c["samples"] for l in open(os.path.join(base, f)) if l.strip()]
        payload.append({"name": c["name"], "lines": lines, "log_format": c["log_format"], "location": c["location"]})

    name = "acd-rules-test-" + uuid.uuid4().hex[:6]
    # mount rule files individually so the stock etc/rules/local_rules.xml stays in place
    mounts = []
    for f in sorted(glob.glob(os.path.join(ROOT, "rules", "*.xml"))):
        mounts += ["-v", f"{f}:/var/ossec/etc/rules/{os.path.basename(f)}:ro"]
    # test-only decoder shim, mounted before the stock json decoder (see the file for why)
    shim = os.path.join(ROOT, "rules", "test_support", "0001-windows_eventchannel_shim.decoder.xml")
    mounts += ["-v", f"{shim}:/var/ossec/ruleset/decoders/0001-windows_eventchannel_shim.xml:ro"]
    r = sh("docker", "run", "-d", "--rm", "--name", name, "--network", "none", *mounts, IMAGE)
    if r.returncode:
        sys.exit("docker run failed: " + r.stderr)
    try:
        for _ in range(45):  # wait until the logtest socket answers
            p = sh("docker", "exec", name, "/var/ossec/framework/python/bin/python3", "-c",
                   "import socket;s=socket.socket(socket.AF_UNIX);s.connect('/var/ossec/queue/sockets/logtest')")
            if p.returncode == 0:
                break
            time.sleep(2)
        else:  # usually a rule XML error: show what the manager logged
            sys.exit("logtest never became ready:\n" + sh("docker", "exec", name, "grep", "-E", "ERROR|CRITICAL", "/var/ossec/logs/ossec.log").stdout[-800:])
        p = sh("docker", "exec", "-i", name, "/var/ossec/framework/python/bin/python3", "-c", DRIVER,
               input=json.dumps(payload))
        if p.returncode:
            sys.exit("driver failed: " + p.stderr)
        got = json.loads(p.stdout)
    finally:
        sh("docker", "rm", "-f", name)

    fails = 0
    print(f"{'case':24} {'expected':34} {'got (per line)':60} result")
    for c in cases:
        fired = [str(x) for x in got[c["name"]]]
        # a case may carry expect, expect_silent, or both
        ok, exp = True, []
        if "expect" in c:
            ok &= str(c["expect"]) in fired
            exp.append(str(c["expect"]))
        if "expect_silent" in c:
            ok &= not set(map(str, c["expect_silent"])) & set(fired)
            exp.append("silent:" + ",".join(map(str, c["expect_silent"])))
        exp = " ".join(exp)
        fails += not ok
        print(f"{c['name']:24} {exp:34} {','.join(fired):60} {'PASS' if ok else 'FAIL'}")
    sys.exit(1 if fails else 0)

main()
