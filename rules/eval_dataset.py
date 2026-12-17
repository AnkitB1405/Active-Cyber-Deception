#!/usr/bin/env python3
"""Score the Wazuh rules against a large real-world corpus, the way Log Parser was
scored against AIT: stream a foreign newline-JSON log through the ACTUAL rules in a
throwaway wazuh-manager container and count what fires, per rule, with the alert rate
per day. For Cowrie it also counts raw ground-truth events (logins, downloads, ...)
straight from the data so recall = (rule fires) / (ground truth) is a transparent
number, not something this script guesses.

Usage:
  rules/eval_dataset.py --log-format json --location /var/ossec/logs/honeypot/cowrie.json \\
       --truth cowrie  CORPUS.jsonl [CORPUS2.jsonl ...]
  rules/eval_dataset.py --log-format eventchannel --location EventChannel  WIN_EVENTS.jsonl

Reuses the container/driver model of test_rules.py. One logtest session (shared token)
is used for the whole corpus, in file order, so frequency rules (spray, brute force)
accumulate exactly as the live manager would see them. Feed events in time order.
"""
import collections, glob, gzip, json, os, subprocess, sys, time, uuid

IMAGE = "wazuh/wazuh-manager:4.14.11"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Runs INSIDE the container: streams stdin line by line through the logtest socket and
# emits one JSON summary at EOF. Memory stays flat (only counters), so a million-line
# corpus is fine. LOGFMT/LOC come from the environment.
DRIVER = r'''
import json, os, socket, struct, sys, collections
FMT, LOC = os.environ["LOGFMT"], os.environ["LOC"]
def ask(msg):
    s = socket.socket(socket.AF_UNIX); s.connect("/var/ossec/queue/sockets/logtest")
    b = json.dumps(msg).encode(); s.sendall(struct.pack("<I", len(b)) + b)
    n = struct.unpack("<I", s.recv(4))[0]; d = b""
    while len(d) < n: d += s.recv(n - len(d))
    s.close(); return json.loads(d)
tok = None
counts = collections.Counter(); desc = {}; lvl = {}
total = errors = 0
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    total += 1
    p = {"event": line, "log_format": FMT, "location": LOC}
    if tok: p["token"] = tok
    r = ask({"version": 1, "command": "log_processing", "parameters": p})
    if r.get("error"): errors += 1; continue
    d = r.get("data", {}); tok = d.get("token", tok)
    rule = d.get("output", {}).get("rule", {})
    rid = rule.get("id")
    if rid:
        counts[rid] += 1
        desc.setdefault(rid, rule.get("description", "")); lvl[rid] = rule.get("level")
print(json.dumps({"total": total, "errors": errors,
                  "counts": counts, "desc": desc, "lvl": lvl}))
'''

# Ground truth read straight from the raw Cowrie events (no rules involved): the honest
# denominator for recall. Keyed by the rule the project maps it to.
COWRIE_TRUTH = {
    "100110 brute-force success (cowrie.login.success)": lambda e: e.get("eventid") == "cowrie.login.success",
    "100112/100400 file download (cowrie.session.file_download)": lambda e: e.get("eventid") == "cowrie.session.file_download",
    "100113 authorized_keys / command input (cowrie.command.input)": lambda e: e.get("eventid") == "cowrie.command.input",
}


def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, **k)


def truth_counts(files):
    c = collections.Counter()
    for f in files:
        op = gzip.open if f.endswith(".gz") else open
        for line in op(f, "rt", errors="replace"):
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except ValueError:
                continue
            for label, pred in COWRIE_TRUTH.items():
                if pred(e):
                    c[label] += 1
    return c


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--log-format", required=True)
    ap.add_argument("--location", required=True)
    ap.add_argument("--truth", choices=["cowrie"], help="also print raw ground-truth counts")
    ap.add_argument("corpus", nargs="+")
    a = ap.parse_args()
    files = [p for g in a.corpus for p in sorted(glob.glob(g))] or a.corpus
    for f in files:
        if not os.path.isfile(f):
            sys.exit("no such file: " + f)

    name = "acd-eval-" + uuid.uuid4().hex[:6]
    mounts = []
    for f in sorted(glob.glob(os.path.join(ROOT, "rules", "*.xml"))):
        mounts += ["-v", f"{f}:/var/ossec/etc/rules/{os.path.basename(f)}:ro"]
    shim = os.path.join(ROOT, "rules", "test_support", "0001-windows_eventchannel_shim.decoder.xml")
    mounts += ["-v", f"{shim}:/var/ossec/ruleset/decoders/0001-windows_eventchannel_shim.xml:ro"]
    r = sh("docker", "run", "-d", "--rm", "--name", name, "--network", "none", *mounts, IMAGE)
    if r.returncode:
        sys.exit("docker run failed: " + r.stderr)
    try:
        for _ in range(45):
            p = sh("docker", "exec", name, "/var/ossec/framework/python/bin/python3", "-c",
                   "import socket;s=socket.socket(socket.AF_UNIX);s.connect('/var/ossec/queue/sockets/logtest')")
            if p.returncode == 0:
                break
            time.sleep(2)
        else:
            sys.exit("logtest never became ready:\n" +
                     sh("docker", "exec", name, "grep", "-E", "ERROR|CRITICAL",
                        "/var/ossec/logs/ossec.log").stdout[-800:])
        # stream every corpus file into one logtest session, in order
        reader = ["gzip", "-dc"] if files[0].endswith(".gz") else ["cat"]
        cat = subprocess.Popen([*reader, *files], stdout=subprocess.PIPE)
        t0 = time.time()
        p = subprocess.run(
            ["docker", "exec", "-i", "-e", "LOGFMT=" + a.log_format, "-e", "LOC=" + a.location,
             name, "/var/ossec/framework/python/bin/python3", "-c", DRIVER],
            stdin=cat.stdout, capture_output=True, text=True)
        cat.wait()
        if p.returncode:
            sys.exit("driver failed: " + p.stderr)
        res = json.loads(p.stdout)
    finally:
        sh("docker", "rm", "-f", name)

    span = max(1.0, (time.time() - t0))  # wall seconds, only for a throughput line
    total = res["total"]
    print(f"\ncorpus: {total:,} events from {len(files)} file(s)  "
          f"({total/span:,.0f} ev/s, {res['errors']} parse errors)\n")
    print(f"{'rule':8} {'lvl':>3} {'fired':>9}  description")
    for rid, n in sorted(res["counts"].items(), key=lambda kv: -kv[1]):
        print(f"{rid:8} {str(res['lvl'].get(rid,'')):>3} {n:>9,}  {res['desc'].get(rid,'')[:70]}")
    if not res["counts"]:
        print("  (nothing fired — check the decoder matches this corpus's field names)")

    if a.truth == "cowrie":
        print("\nground truth (counted directly from the raw events):")
        for label, n in truth_counts(files).items():
            print(f"  {n:>9,}  {label}")
        print("  recall per mapped rule = (its 'fired' count above) / (its ground-truth count)")


if __name__ == "__main__":
    main()
