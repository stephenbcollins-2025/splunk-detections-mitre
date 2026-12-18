#!/usr/bin/env python3
"""Replay the Sigma rules in sigma/ against Windows EVTX files and report which rules fire.

Usage:
    python scripts/replay_evtx.py <folder with .evtx files> [--out docs/replay_results.md]

Needs: pip install pyyaml evtx

A small, dependency-light Sigma evaluator for the features these ten rules use:
field modifiers (contains, startswith, endswith, all, windash, cidr), value lists,
conditions with and / or / not / "1 of x*", and the three correlation types
(event_count, value_count, temporal_ordered) with group-by, aliases and timespan.
It is a test harness, not a general Sigma engine.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent

# Sigma logsource category -> (event filter, field renames) for Sysmon and Security logs.
CATEGORY = {
    "process_creation": [("Microsoft-Windows-Sysmon", 1, {}),
                         ("Microsoft-Windows-Security-Auditing", 4688, {"NewProcessName": "Image"})],
    "process_access": [("Microsoft-Windows-Sysmon", 10, {})],
    "file_event": [("Microsoft-Windows-Sysmon", 11, {})],
}
SERVICE = {"security": "Security", "system": "System"}
SPAN = {"m": 60, "h": 3600, "s": 1}
DASHES = ["-", "/", "\u2013", "\u2014", "\u2015"]


# ---------------------------------------------------------------- events
def load_events(path: Path):
    import evtx  # imported here so the module can be read without it installed

    parser = evtx.PyEvtxParser(str(path))
    for rec in parser.records_json():
        try:
            ev = json.loads(rec["data"])["Event"]
        except (ValueError, KeyError):
            continue
        sysd = ev.get("System", {})
        eid = sysd.get("EventID")
        if isinstance(eid, dict):
            eid = eid.get("#text")
        prov = (sysd.get("Provider") or {}).get("#attributes", {}).get("Name", "")
        fields = {
            "EventID": int(eid) if str(eid).isdigit() else eid,
            "Channel": sysd.get("Channel", ""),
            "Computer": sysd.get("Computer", ""),
            "Provider": prov,
        }
        data = ev.get("EventData") or ev.get("UserData") or {}
        if isinstance(data, dict):
            for k, v in data.items():
                if isinstance(v, dict):
                    for k2, v2 in v.items():
                        if not k2.startswith("#"):
                            fields[k2] = v2
                elif not k.startswith("#"):
                    fields[k] = v
        ts = sysd.get("TimeCreated", {}).get("#attributes", {}).get("SystemTime", "")
        try:
            fields["_time"] = datetime.fromisoformat(ts.replace("Z", "+00:00")[:26] + "+00:00" if "." in ts else ts.replace("Z", "+00:00"))
        except ValueError:
            fields["_time"] = None
        yield fields


# ---------------------------------------------------------------- matching
def _str(v):
    return "" if v is None else str(v)


def match_value(actual, expected, mods):
    a = _str(actual)
    exp = expected if isinstance(expected, list) else [expected]
    if "cidr" in mods:
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            return False
        return any(ip in ipaddress.ip_network(e) for e in exp)
    variants = []
    for e in exp:
        e = _str(e)
        if "windash" in mods and e.strip().startswith("-"):
            variants.append([e.replace("-", d, 1) for d in DASHES])
        else:
            variants.append([e])

    def one(e):
        al, el = a.lower(), e.lower()
        if "contains" in mods:
            return el in al
        if "startswith" in mods:
            return al.startswith(el)
        if "endswith" in mods:
            return al.endswith(el)
        if isinstance(expected, int) or (isinstance(expected, list) and expected and isinstance(expected[0], int)):
            return al == el
        return al == el

    hits = [any(one(v) for v in group) for group in variants]
    return all(hits) if "all" in mods else any(hits)


def match_selection(event, sel):
    for key, expected in sel.items():
        name, *mods = key.split("|")
        if name not in event:
            return False
        if not match_value(event[name], expected, mods):
            return False
    return True


def eval_condition(cond, results):
    def of_repl(m):
        n, pat = m.group(1), m.group(2)
        names = [k for k in results if re.fullmatch(pat.replace("*", ".*"), k)]
        vals = [results[k] for k in names]
        ok = all(vals) if n == "all" else sum(vals) >= int(n)
        return " True " if ok else " False "

    expr = re.sub(r"\b(all|\d+) of ([A-Za-z0-9_*]+)", of_repl, cond)
    expr = re.sub(r"[A-Za-z_][A-Za-z0-9_]*",
                  lambda m: m.group(0) if m.group(0) in ("and", "or", "not", "True", "False")
                  else str(bool(results.get(m.group(0), False))), expr)
    return eval(expr, {"__builtins__": {}}, {})


def event_matches(rule, event):
    ls = rule.get("logsource", {})
    if "category" in ls:
        for prov, eid, renames in CATEGORY.get(ls["category"], []):
            if prov in event.get("Provider", "") and event.get("EventID") == eid:
                ev = dict(event)
                for src, dst in renames.items():
                    if src in ev:
                        ev[dst] = ev[src]
                break
        else:
            return False
    elif "service" in ls:
        if event.get("Channel") != SERVICE.get(ls["service"], ls["service"]):
            return False
        ev = event
    else:
        ev = event
    det = rule["detection"]
    results = {k: match_selection(ev, v) for k, v in det.items() if k != "condition" and isinstance(v, dict)}
    return eval_condition(det["condition"], results)


# ---------------------------------------------------------------- correlations
def correlate(corr, base_hits):
    span = timedelta(seconds=int(corr["timespan"][:-1]) * SPAN[corr["timespan"][-1]])
    groups = corr.get("group-by", [])
    aliases = corr.get("aliases", {})

    def key(rule_name, ev):
        out = []
        for g in groups:
            field = aliases.get(g, {}).get(rule_name, g) if g in aliases else g
            out.append(_str(ev.get(field)))
        return tuple(out)

    fired = []
    kind = corr["type"]
    if kind in ("event_count", "value_count"):
        name = corr["rules"][0]
        buckets = defaultdict(list)
        for ev in base_hits.get(name, []):
            if ev["_time"]:
                buckets[key(name, ev)].append(ev)
        cond = corr["condition"]
        for k, evs in buckets.items():
            evs.sort(key=lambda e: e["_time"])
            for i, first in enumerate(evs):
                window = [e for e in evs[i:] if e["_time"] - first["_time"] <= span]
                n = len(window) if kind == "event_count" else len({_str(e.get(cond["field"])) for e in window})
                if n >= cond["gte"]:
                    fired.append({"group": k, "count": n, "time": window[-1]["_time"]})
                    break
    elif kind == "temporal_ordered":
        names = corr["rules"]
        idx = [defaultdict(list) for _ in names]
        for i, name in enumerate(names):
            for ev in base_hits.get(name, []):
                if ev["_time"]:
                    idx[i][key(name, ev)].append(ev["_time"])
        for k, times0 in idx[0].items():
            for t0 in sorted(times0):
                t = t0
                ok = True
                for nxt in idx[1:]:
                    later = [x for x in nxt.get(k, []) if t <= x <= t0 + span]
                    if not later:
                        ok = False
                        break
                    t = min(later)
                if ok:
                    fired.append({"group": k, "count": len(names), "time": t0})
                    break
    return fired


# ---------------------------------------------------------------- driver
def to_events(corr, fired):
    """Turn correlation results into events, so another correlation can use them."""
    out = []
    for c in fired:
        ev = {"_time": c["time"]}
        ev.update(dict(zip(corr.get("group-by", []), c["group"])))
        out.append(ev)
    return out


def evaluate(doc, events, registry, cache=None):
    """Events matched by a detection rule, or results of a correlation rule (resolved by name)."""
    cache = {} if cache is None else cache
    if "detection" in doc:
        return [e for e in events if event_matches(doc, e)]
    corr = doc["correlation"]
    hits = {}
    for name in corr["rules"]:
        if name not in cache:
            cache[name] = evaluate(registry[name], events, registry, cache)
        hits[name] = cache[name]
    fired = correlate(corr, hits)
    return to_events(corr, fired) if "name" in doc else fired


def load_rules():
    rules = []
    for path in sorted((ROOT / "sigma").glob("*.yml")):
        docs = [d for d in yaml.safe_load_all(path.read_text()) if d]
        det_id = re.search(r"det-(\d+)", path.name).group(1)
        rules.append(("DET-" + det_id, path.name, docs))
    return rules


def run(folder: Path):
    rules = load_rules()
    registry = {d["name"]: d for _, _, docs in rules for d in docs if "name" in d}
    files = sorted(folder.rglob("*.evtx"))
    total_events = 0
    hits = defaultdict(list)  # det -> [(file, detail)]
    for f in files:
        try:
            events = list(load_events(f))
        except Exception as exc:  # noqa: BLE001 - a corrupt or unsupported file is reported, not fatal
            print(f"skip {f.name}: {exc}", file=sys.stderr)
            continue
        total_events += len(events)
        cache = {}
        for det, _, docs in rules:
            tops = [d for d in docs if "name" not in d]
            for top in tops:
                res = evaluate(top, events, registry, cache)
                if res and "correlation" in top:
                    c = res[0]
                    hits[det].append((f, f"{c['count']} events, group {', '.join(c['group'])}"))
                elif res:
                    hits[det].append((f, f"{len(res)} matching event{'s' if len(res) != 1 else ''}"))
    return rules, files, total_events, hits


def report(folder, rules, files, total, hits):
    lines = [
        "# Replay results: public attack data",
        "",
        (
            f"The {len(rules)} Sigma rules in `sigma/` were replayed with `scripts/replay_evtx.py` against "
            f"{len(files)} EVTX files ({total:,} events) from [EVTX-ATTACK-SAMPLES]"
            "(https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), a public set of Windows logs recorded "
            "while real attack tools ran (commit `4ceed2f`). The Splunk searches in `detections/` express "
            "the same logic. Regenerate with "
            "`python scripts/replay_evtx.py <path to EVTX-ATTACK-SAMPLES> --out docs/replay_results.md`."
        ),
        "",
        "| Rule | Technique | Fired | Files it fired on |",
        "| --- | --- | --- | --- |",
    ]
    for det, fname, docs in rules:
        tech = fname.split("_", 1)[1].replace(".yml", "").replace("_", ".").upper()
        found = hits.get(det, [])
        where = "<br>".join(f"`{f.relative_to(folder)}` ({d})" for f, d in found[:4])
        if len(found) > 4:
            where += f"<br>and {len(found) - 4} more"
        lines.append(f"| {det} | {tech} | {'yes' if found else 'no'} | {where or 'no matching activity in the set'} |")
    lines += ["", f"{sum(1 for r in rules if hits.get(r[0]))} of {len(rules)} rules fired on at least one recorded attack."]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("folder", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--json", type=Path, help="also write the raw hits as JSON")
    ap.add_argument("--min-fired", type=int, default=0, help="exit 1 if fewer rules fire (regression check in CI)")
    a = ap.parse_args()
    rules, files, total, hits = run(a.folder)
    text = report(a.folder, rules, files, total, hits)
    print(text)
    if a.out:
        a.out.write_text(text)
    if a.json:
        a.json.write_text(json.dumps({k: [[str(f.relative_to(a.folder)), d] for f, d in v] for k, v in hits.items()}, indent=2))
    fired = sum(1 for det, _, _ in rules if hits.get(det))
    if fired < a.min_fired:
        print(f"Regression: {fired} rules fired, expected at least {a.min_fired}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
