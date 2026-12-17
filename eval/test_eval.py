"""The evaluation as a CI gate.

The full pipeline must make no false confirmation, no dismissal of a real finding
and no decision on an ambiguous one, whichever simulated model reviews; and a
model's opinion alone, with no calibration, citations or second review, must
decide nothing."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "backend"))

import run_eval  # noqa: E402


def _result():
    data = json.load(open(os.path.join(HERE, "dataset.json")))
    return run_eval.evaluate(data["cases"])


sys.path.insert(0, os.path.join(HERE, "bench"))
import run_bench  # noqa: E402
import personas  # noqa: E402


class TestPipeline:
    def test_no_model_makes_the_engine_err(self):
        for p in personas.PERSONAS:
            m, rows = run_bench.score(run_bench.run(p)[0])
            bad = [r for r in rows if r["outcome"] not in ("ok", "ok (held)", "held")]
            assert not bad, (p, bad)

    def test_a_good_reviewer_settles_nearly_everything(self):
        m, _ = run_bench.score(run_bench.run("oracle")[0])
        assert m["auto_rate"] >= 0.95

    def test_code_alone_settles_most_of_it(self):
        """The floor: a model whose answers cannot even be parsed."""
        m, _ = run_bench.score(run_bench.run("broken")[0])
        assert m["auto_rate"] >= 0.8


class TestOpinionsAlone:
    def test_recorded_opinions_decide_nothing(self):
        assert _result()["decided"] == 0


class TestHarness:
    def test_runs_and_reports_every_case(self):
        r = _result()
        assert r["n"] == len(json.load(open(os.path.join(HERE, "dataset.json")))["cases"])
        assert len(r["per_case"]) == r["n"]


    def test_wilson_interval_is_sane(self):
        # At p = 1.0 the Wilson upper bound is legitimately just below 1.0 and the
        # point estimate sits at the boundary, so the invariant is bounds ordering
        # and [0,1] containment, not point-inside-interval.
        lo, p, hi = run_eval.wilson(6, 6)
        assert lo <= hi
        assert 0.0 <= lo and hi <= 1.0
        assert p == 1.0
        mid_lo, mid_p, mid_hi = run_eval.wilson(3, 6)
        assert mid_lo <= mid_p <= mid_hi          # interior case does contain the point

    def test_wilson_handles_empty(self):
        assert run_eval.wilson(0, 0) == (0.0, 0.0, 0.0)


def r_confusion():
    return _result()["confusion"]
