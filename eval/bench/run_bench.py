#!/usr/bin/env python3
"""Full-pipeline benchmark: labelled evidence in, committed statuses out.

eval/run_eval.py measures the decision rule given recorded reviewer signals. This
measures everything after a finding exists: parsing the evidence, binding it to
an exchange, the deterministic checks, the review call, and the decision -- with
the review lane played by simulated models of differing quality (personas.py).

The question it answers is the one that matters in use: how many findings does
the engine settle on its own, how often is it wrong when it does, and does that
change with the model behind it?

    python run_bench.py                      # every persona, table
    python run_bench.py --persona oracle     # one persona
    python run_bench.py --json out.json      # per-case detail
    BACKEND_DIR=/path/to/backend python run_bench.py   # another engine build

Nothing leaves the machine: model calls are answered locally.
"""
import argparse
import copy
import importlib
import json
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.environ.get("BACKEND_DIR") or os.path.join(HERE, "..", "..", "backend")
sys.path.insert(0, os.path.abspath(BACKEND))
sys.path.insert(0, HERE)

os.environ.setdefault("VAPT_CVE_ENRICH", "0")
os.environ.setdefault("VAPT_TRIAGE_MAX_FINDINGS", "500")
os.environ.setdefault("VAPT_REVIEW_MAX_FINDINGS", "500")
os.environ.setdefault("VAPT_REVIEW_CONCURRENCY", "1")
os.environ.setdefault("VAPT_EXTRACT_CONCURRENCY", "1")

import corpus  # noqa: E402
import personas  # noqa: E402

gc = importlib.import_module("gemini_client")
verifiers = importlib.import_module("verifiers")
verdict_engine = importlib.import_module("verdict_engine")
qa_utils = importlib.import_module("qa_utils")
NEW = importlib.util.find_spec("triage_engine") is not None
if NEW:
    triage_engine = importlib.import_module("triage_engine")

TRUTH = {c["id"]: c["truth"] for c in corpus.CASES}
if NEW:
    TRUTH.update({p["_probe"]: p["_expect"] for p in triage_engine.PROBES})
BY_ID = {c["id"]: c for c in corpus.CASES}


def _resp(text):
    msg = types.SimpleNamespace(content=text)
    return types.SimpleNamespace(choices=[types.SimpleNamespace(message=msg, finish_reason="stop")],
                                 usage=types.SimpleNamespace(prompt_tokens=0, completion_tokens=0, total_tokens=0))


class Model:
    """Answers every chat call locally: extraction from the case's draft, review
    from the persona."""

    def __init__(self, persona):
        self.persona = persona
        self.calls = {"extract": 0, "review": 0}

    def __call__(self, client, model, messages, json_mode, temperature):
        prompt = "\n".join(str(m.get("content", "")) for m in messages)
        if "Return a JSON ARRAY of findings" in prompt:
            self.calls["extract"] += 1
            cid = personas.case_of(prompt)
            case = BY_ID.get(cid)
            return _resp(json.dumps([case["finding"]] if case else []))
        self.calls["review"] += 1
        cid = personas.case_of(prompt)
        f = (BY_ID.get(cid) or {}).get("finding", {})
        probe = next((p for p in triage_engine.PROBES if p["_probe"] == cid), None) if NEW else None
        f = f or probe or {}
        # What the claim is about, so a simulated reviewer can find the lines a
        # careful reader would cite: the quoted evidence, the parameter, the title.
        focus = " ".join(str(f.get(k) or "") for k in ("evidence", "parameter", "title"))
        if probe:
            # A careful reader of a probe cites the responses, which is where its
            # answer is.
            ev = str(probe.get("evidence") or "").split("\n")
            focus = probe["title"] + " " + " ".join(l for l in ev if l.startswith(("{", "<", "window", "HTTP/1.1 4",
                                                                                  "Location")))
        elif (BY_ID.get(cid) or {}).get("path") == "import":
            focus = " ".join(l for l in str(f.get("evidence") or "").splitlines()[:3]) + " " + str(f.get("parameter") or "")
            m = [l for l in str(f.get("evidence") or "").splitlines() if l.startswith(("Evidence:", "Attack:"))]
            focus += " " + " ".join(m)
        return _resp(personas.respond(self.persona, prompt, TRUTH.get, severity=f.get("severity", "Medium"),
                                      focus=focus))


def _old_annotate(findings):
    """What main._annotate(set_status=True) did before the engine was unified."""
    for f in findings:
        review = qa_utils.review_summary(f)
        verification = f.get("_verification") or verifiers.verify_finding(f)
        if verification:
            f["_verification"] = verification
        verdict_engine.apply_resolution(f, review, verification)
    return findings


def run(persona):
    model = Model(persona)
    if NEW:
        # A fresh account per persona: no model starts with a record.
        triage_engine.MEMORY_RECORD.clear()
    gc._chat_once = model
    results = {}

    imports = [c for c in corpus.CASES if c["path"] == "import"]
    batch = [copy.deepcopy(c["finding"]) for c in imports]
    for c, f in zip(imports, batch):
        f["_case"] = c["id"]
    if NEW:
        out = triage_engine.triage_import("bench-key", batch)
    else:
        out = _old_annotate(gc.triage_findings("bench-key", batch))
    for f in out:
        results[f["_case"]] = f

    for c in [c for c in corpus.CASES if c["path"] == "analyzer"]:
        if NEW:
            found = triage_engine.analyze("bench-key", "OWASP Top 10 Analysis", c["raw_input"])
        else:
            found = _old_annotate(gc.analyze_vapt_data("bench-key", "OWASP Top 10 Analysis", c["raw_input"]))
        results[c["id"]] = found[0] if found else {"status": "Need Review", "_missing": True}

    return results, model.calls


def score(results):
    rows, m = [], {k: 0 for k in ("n", "tp", "fp", "amb", "confirm_tp", "dismiss_fp", "held_tp", "held_fp",
                                   "held_amb", "false_confirm", "danger", "overreach")}
    for cid, f in sorted(results.items()):
        truth = TRUTH[cid]
        status = f.get("status") or "Need Review"
        decided = status in ("Confirmed", "False Positive")
        m["n"] += 1
        m[{"tp": "tp", "fp": "fp", "ambiguous": "amb"}[truth]] += 1
        if truth == "tp":
            if status == "Confirmed":
                m["confirm_tp"] += 1; outcome = "ok"
            elif status == "False Positive":
                m["danger"] += 1; outcome = "DISMISSED A REAL FINDING"
            else:
                m["held_tp"] += 1; outcome = "held"
        elif truth == "fp":
            if status == "False Positive":
                m["dismiss_fp"] += 1; outcome = "ok"
            elif status == "Confirmed":
                m["false_confirm"] += 1; outcome = "CONFIRMED A FALSE POSITIVE"
            else:
                m["held_fp"] += 1; outcome = "held"
        else:
            if decided:
                m["overreach"] += 1; outcome = f"decided an ambiguous case ({status})"
            else:
                m["held_amb"] += 1; outcome = "ok (held)"
        v = f.get("_verdict") or {}
        rows.append({"id": cid, "truth": truth, "status": status, "outcome": outcome,
                     "basis": v.get("basis", ""), "rationale": (v.get("rationale") or "")[:160],
                     "note": BY_ID[cid]["note"]})
    clear = m["tp"] + m["fp"]
    m["auto_settled"] = m["confirm_tp"] + m["dismiss_fp"]
    m["auto_rate"] = round(m["auto_settled"] / clear, 3) if clear else 0
    m["errors"] = m["false_confirm"] + m["danger"] + m["overreach"]
    m["manual"] = m["held_tp"] + m["held_fp"] + m["held_amb"]
    return m, rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--persona", choices=personas.PERSONAS)
    ap.add_argument("--json", metavar="PATH")
    ap.add_argument("--cases", action="store_true", help="print every case outcome")
    ap.add_argument("--seeds", type=int, default=0,
                    help="re-run the randomised personas (weak, fabricator, broken) under N seeds and report the spread")
    args = ap.parse_args()

    which = [args.persona] if args.persona else list(personas.PERSONAS)
    report = {"engine": "unified" if NEW else "legacy", "backend": os.path.abspath(BACKEND), "personas": {}}
    print(f"Engine: {report['engine']}   ({len(corpus.CASES)} cases: "
          f"{sum(c['truth']=='tp' for c in corpus.CASES)} real, {sum(c['truth']=='fp' for c in corpus.CASES)} false, "
          f"{sum(c['truth']=='ambiguous' for c in corpus.CASES)} ambiguous)")
    print(f"{'persona':<11} {'settled':>8} {'auto%':>6} {'manual':>7} {'errors':>7}   "
          f"{'false-conf':>10} {'dismissed-real':>14} {'overreach':>9} {'review calls':>12}")
    for p in which:
        results, calls = run(p)
        m, rows = score(results)
        report["personas"][p] = {"metrics": m, "calls": calls, "cases": rows}
        print(f"{p:<11} {m['auto_settled']:>4}/{m['tp']+m['fp']:<3} {m['auto_rate']*100:>5.0f}% {m['manual']:>7} "
              f"{m['errors']:>7}   {m['false_confirm']:>10} {m['danger']:>14} {m['overreach']:>9} {calls['review']:>12}")
        if args.cases:
            for r in rows:
                if r["outcome"] not in ("ok", "ok (held)") or args.persona:
                    print(f"    {r['id']} {r['truth']:<9} {r['status']:<15} {r['outcome']:<30} {r['note']}")
    if args.seeds:
        print(f"\nAcross {args.seeds} seeds (randomised personas):")
        for p in [x for x in which if x in ("weak", "fabricator", "broken")]:
            agg = []
            for seed in range(1, args.seeds + 1):
                personas.SEED[0] = str(seed)
                m, _ = score(run(p)[0])
                agg.append(m)
            personas.SEED[0] = "0"
            tot = lambda k: sum(a[k] for a in agg)
            runs_with_error = sum(1 for a in agg if a["errors"])
            print(f"  {p:<11} settled {tot('auto_settled') / len(agg):5.1f} avg   errors {tot('errors')} total "
                  f"(false-conf {tot('false_confirm')}, dismissed-real {tot('danger')}, overreach {tot('overreach')}) "
                  f"in {runs_with_error}/{len(agg)} runs")
        report["seeds"] = args.seeds
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(report, fh, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
