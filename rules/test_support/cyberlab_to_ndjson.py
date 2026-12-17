#!/usr/bin/env python3
"""Flatten CyberLab honeynet files (Zenodo 3687527, CC BY 4.0) into flat
newline-delimited Cowrie events that the Wazuh Cowrie rules can read.

CyberLab ships each day as ONE big JSON array of {session_id: [event, ...]}
wrappers, and anonymises the source IP to a hash in `src_ip_identifier`. The
production rules key on `src_ip` and group brute force by it (same_field src_ip).
So per event we: lift it out of the session wrapper and copy
src_ip_identifier -> src_ip (a consistent 1:1 stand-in for the real IP, correct
for grouping). The rules themselves are scored unmodified.

Memory-safe: streams the top-level array with stdlib raw_decode, one wrapper at a
time, so a 1 GB+ file never loads whole. No external deps.

  python3 -I cyberlab_to_ndjson.py day.json.gz [day2.json.gz ...] > out.jsonl
  python3 -I cyberlab_to_ndjson.py day.json.gz | <consumer>

ponytail: events are emitted in capture/session order, not globally time-sorted
per day. Under logtest replay the timeframe is wall-clock, so frequency rules are
count-based regardless; add a per-day timestamp sort only if a metric needs it.
"""
import gzip, json, sys


def stream_items(fobj, chunk=1 << 20):
    """Yield each element of a top-level JSON array, one at a time."""
    dec = json.JSONDecoder()
    buf = ""
    while "[" not in buf:                       # skip to array open
        c = fobj.read(chunk)
        if not c:
            return
        buf += c
    buf = buf[buf.index("[") + 1:]
    eof = False
    while True:
        buf = buf.lstrip()
        if buf[:1] == "]" or (eof and not buf):
            return
        if buf[:1] == ",":
            buf = buf[1:]
            continue
        try:
            obj, end = dec.raw_decode(buf)
            yield obj
            buf = buf[end:]
        except json.JSONDecodeError:            # object not fully in buffer yet
            if eof:
                return
            c = fobj.read(chunk)
            if c:
                buf += c
            else:
                eof = True


def events(path):
    op = gzip.open if path.endswith(".gz") else open
    with op(path, "rt", errors="replace") as f:
        for item in stream_items(f):
            if not isinstance(item, dict):
                continue
            for v in item.values():             # {session_id: [event, ...]}
                for e in (v if isinstance(v, list) else [v]):
                    if isinstance(e, dict):
                        yield e


def main(argv):
    out = sys.stdout
    n = 0
    for path in argv:
        for e in events(path):
            ident = e.get("src_ip_identifier")
            if ident and not e.get("src_ip"):
                e["src_ip"] = ident             # map hash into the slot rules read
            out.write(json.dumps(e) + "\n")
            n += 1
    sys.stderr.write(f"{n} events from {len(argv)} file(s)\n")


def _selfcheck():
    import io
    # newlines mid-array + a chunk boundary inside an object are the tricky cases
    sample = ('[{"s1": [{"eventid":"cowrie.login.failed","src_ip_identifier":"H1",\n'
              '"username":"root"},{"eventid":"cowrie.login.success",'
              '"src_ip_identifier":"H1"}]}\n,{"s2":[{"eventid":"cowrie.session.connect",'
              '"src_ip_identifier":"H2"}]}]')
    items = list(stream_items(io.StringIO(sample), chunk=16))   # tiny chunk on purpose
    evs = [e for item in items for v in item.values() for e in v]
    assert len(items) == 2, items
    assert len(evs) == 3, evs
    assert evs[0]["eventid"] == "cowrie.login.failed"
    assert evs[2]["src_ip_identifier"] == "H2"
    print("selfcheck ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selfcheck"]:
        _selfcheck()
    else:
        main(sys.argv[1:])
