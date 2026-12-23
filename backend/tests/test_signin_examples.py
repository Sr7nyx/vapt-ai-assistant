"""The sign-in page follows three findings to an outcome. These are those outcomes.

The page is the first claim the product makes, so it is held to the same rule as
everything else: frontend/src/lib/signinCases.ts may only show what the engine
actually returns for the exchange it describes."""
import os
import re

import pytest

import qa_utils
import verdict_engine
import verifiers

EXCHANGE = (
    "GET /account HTTP/1.1\nHost: portal.example.test\n\n"
    "HTTP/1.1 200 OK\nContent-Type: text/html\nServer: nginx/1.18.0\n"
    "Set-Cookie: lang=en; Path=/\nContent-Security-Policy: default-src 'self'\n\n"
    "<html><body>Account</body></html>"
)
PAGE = os.path.join(os.path.dirname(__file__), "..", "..", "frontend", "src", "lib", "signinCases.ts")
WORD = {"Confirmed": "Confirmed", "Need Review": "Needs review", "False Positive": "False positive"}


@pytest.mark.parametrize("n,title,status,basis", [
    ("01", 'Server Leaks Version Information via "Server" HTTP Response Header Field', "Confirmed", "proven"),
    ("02", "Cookie No HttpOnly Flag", "Need Review", "held"),
    ("03", "Content Security Policy (CSP) Header Not Set", "False Positive", "disproven"),
])
def test_the_page_shows_what_the_engine_decides(n, title, status, basis):
    f = {"title": title, "severity": "Low", "affected_url": "https://portal.example.test/account",
         "evidence": EXCHANGE, "status": "Need Review"}
    verdict = verdict_engine.resolve_verdict(f, qa_utils.review_summary(f), verifiers.verify_finding(f))
    assert (verdict["resolved_status"], verdict["basis"]) == (status, basis)

    if not os.path.exists(PAGE):
        pytest.skip("frontend not checked out")
    case = re.search(r'n: "%s".*?proof: "([^"]+)"' % n, open(PAGE, encoding="utf-8").read(), re.S)
    assert f'standing: "{WORD[status]}"' in case.group(0)
    assert case.group(1) in EXCHANGE


def test_a_reviewer_without_proof_does_not_move_finding_02():
    """What the page says at Challenge: an opinion that cites nothing decides nothing."""
    f = {"title": "Cookie No HttpOnly Flag", "severity": "Low", "evidence": EXCHANGE, "status": "Need Review",
         "affected_url": "https://portal.example.test/account"}
    review = dict(qa_utils.review_summary(f), reviewed=True, verdict="Confirmed", exploitability="Demonstrated",
                  calibration="passed", citations="rejected")
    verdict = verdict_engine.resolve_verdict(f, review, verifiers.verify_finding(f))
    assert (verdict["resolved_status"], verdict["basis"]) == ("Need Review", "held")
    assert "did not cite evidence lines" in verdict["rationale"]
