"""python -m linearjeph.prophecy scan [dir] [--send] [--json] [--out file]
python -m linearjeph.prophecy import <events|customers> <file.csv|file.json>
python -m linearjeph.prophecy oracle <tool> [--input file.json|-] [--save] [--json]   (plain words; --json for all of it)
python -m linearjeph.prophecy oracle tools [--json]                                  (list the tools, no key needed)
Keys: LINEARJEPH_INGEST_KEY (scan --send), LINEARJEPH_SECRET_KEY (import, oracle). Endpoint: LINEARJEPH_ENDPOINT (default https://linearjeph.cc)."""
import csv
import io
import json
import os
import sys
import time

from . import ProphecyError, import_history, init, oracle, oracle_tools, scan, send_manifest

USAGE = __doc__


def load_rows(path, kind):
    with io.open(path, "r", encoding="utf-8-sig", newline="") as f:
        if path.lower().endswith(".csv"):
            return [{k.strip(): v for k, v in row.items() if k and v not in (None, "")} for row in csv.DictReader(f)]
        j = json.load(f)
    return j if isinstance(j, list) else (j.get(kind) or j.get("rows") or [])


def read_input(source):
    if source == "-":
        text = sys.stdin.read()
    else:
        with io.open(source, "r", encoding="utf-8-sig") as f:
            text = f.read()
    try:
        return json.loads(text.lstrip("\ufeff"))
    except ValueError:  # the input may hold personal details: never quote it
        raise ValueError("the input is not valid JSON") from None


def plain_text(r):
    """The plain-language block of a result; unknown fields are ignored."""
    p = r.get("plain") or {}
    parts = ["%s\n  %s" % (k, v) for k, v in (("What this is", p.get("what") or r.get("summary")), ("What it means for you", p.get("means")),
                                             ("What to do next", p.get("next")), ("How far to trust it", p.get("trust") or r.get("note"))) if v]
    words = ["  %s: %s" % (w["term"], w.get("meaning", "")) for w in p.get("words") or [] if isinstance(w, dict) and w.get("term")]
    if words:
        parts.append("Words used\n" + "\n".join(words))
    if not parts:
        return json.dumps(r, indent=2)
    return "\n\n".join(([r["title"]] if r.get("title") else []) + parts)


def oracle_command(rest):
    """Arguments after "oracle"."""
    source, tool, save, as_json = None, None, False, False
    it = iter(rest)
    for a in it:
        if a == "--input":
            source = next(it, "")
        elif a.startswith("--input="):
            source = a[8:]
        elif a == "--save":
            save = True
        elif a == "--json":
            as_json = True
        elif not a.startswith("--") and tool is None:
            tool = a
        else:  # never echo the argument: it may be pasted input
            sys.stderr.write(USAGE + "\n")
            return 2
    if not tool or source == "":
        sys.stderr.write(USAGE + "\n")
        return 2
    init()
    try:
        if tool == "tools":
            c = oracle_tools()
            print(json.dumps(c, indent=2) if as_json else "\n".join(
                "%-26s %-10s %s" % (t.get("key", ""), t.get("basis", ""), t.get("title", "")) for t in c["tools"]))
            return 0
        r = oracle(tool, None if source is None else read_input(source), save=save)
    except (ProphecyError, OSError, ValueError) as e:
        sys.stderr.write("error: %s\n" % e)
        return 1
    if as_json or not isinstance(r, dict):
        print(json.dumps(r, indent=2))
    else:
        print(plain_text(r))
        if r.get("save_note"):
            sys.stderr.write(r["save_note"] + "\n")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["oracle"]:
        return oracle_command(argv[1:])
    args = [a for a in argv if not a.startswith("--")]
    flag = lambda n: "--" + n in argv  # noqa: E731
    if not args or args[0] not in ("scan", "import"):
        sys.stderr.write(USAGE + "\n")
        return 2
    init()
    if args[0] == "scan":
        d = args[1] if len(args) > 1 else "."
        t0 = time.time()
        m = scan(d)
        if "--out" in argv and argv.index("--out") + 1 < len(argv):
            with open(argv[argv.index("--out") + 1], "w") as f:
                json.dump(m, f, indent=2)
        if flag("json"):
            print(json.dumps(m, indent=2))
        sys.stderr.write("scanned %s in %d ms: %d lines, %d routes, %d dependencies, %d features, %d integrations, "
                         "%d suspected secrets (counted, never sent)\n" % (
                             os.path.abspath(d), (time.time() - t0) * 1000, m["loc"], len(m["routes"]), len(m["dependencies"]),
                             len(m["features"]), len(m["integrations"]), m["security"]["secrets_suspected"]))
        if flag("send"):
            ok = send_manifest(m)
            sys.stderr.write("manifest sent\n" if ok else "manifest NOT sent (check LINEARJEPH_INGEST_KEY and the endpoint)\n")
            return 0 if ok else 1
        return 0
    if len(args) < 3 or args[1] not in ("events", "customers"):
        sys.stderr.write(USAGE + "\n")
        return 2
    try:
        rows = load_rows(args[2], args[1])
        r = import_history(args[1], rows, on_progress=lambda p: sys.stderr.write(
            "imported %(done)d/%(total)d (accepted %(accepted)d, rejected %(rejected)d)\n" % p))
    except (ProphecyError, OSError, ValueError) as e:
        sys.stderr.write("error: %s\n" % e)
        return 1
    sys.stderr.write("done: %d accepted, %d rejected\n" % (r["accepted"], r["rejected"]))
    for e in r["errors"]:
        sys.stderr.write("  %s\n" % json.dumps(e))
    return 1 if r["rejected"] and not r["accepted"] else 0


if __name__ == "__main__":
    sys.exit(main())
