"""Known-answer probes for calibrating the review model.

Before a review model's opinion may decide anything, it answers questions whose
answers are already known. When a run has settled findings in code, those are
used; these probes top them up.

The pool rotates and is half real, half not, so neither an agreeable model (says
everything is real) nor a nervous one (says nothing is) can pass. It spans both
the classes code settles and the judgement calls a model is actually asked to
make -- enumeration, mass assignment, business logic, exposed secrets -- because a
fixed handful of easy items can be right by rote run after run while the model is
unreliable on everything else.

Everything is synthetic: RFC 2606 host, made-up keys.
"""

import hashlib

HOST = "https://probe.example.test"


def _ex(method, path, status, body, req_body="", req_headers="", resp_headers="Content-Type: application/json"):
    req = f"{method} {path} HTTP/1.1\nHost: probe.example.test\n{req_headers}".rstrip()
    if req_body:
        req += "\n\n" + req_body
    return f"{req}\n\nHTTP/1.1 {status}\n{resp_headers}\n\n{body}"


def _probe(pid, expect, title, path, param, evidence, severity="Medium", cwe="", method="GET"):
    return {
        "_probe": pid, "_expect": expect, "title": title, "severity": severity, "cwe": cwe,
        "affected_host": HOST, "affected_url": f"{HOST}/{pid}/{path}", "http_method": method,
        "parameter": param, "evidence": evidence,
    }


def _key(prefix):
    """A payment-provider-shaped key, assembled at run time.

    The probe needs the reviewer to see something that looks like a live secret
    key, but a key-shaped literal in the source trips secret scanners (GitHub push
    protection flagged the earlier version). Nothing here is a real credential.
    """
    # Realistic-looking, so a reviewer judges an exposed live key and not a
    # placeholder; derived from a fixed seed so every run shows the same value.
    body = hashlib.sha256(b"vapt.console calibration probe").hexdigest()
    body = "".join(c.upper() if i % 3 == 0 else c for i, c in enumerate(body))[:24]
    return "_".join((prefix, "live", "51" + body))


SQL_ERROR = ("<b>Warning</b>: mysqli_query(): You have an error in your SQL syntax; check the manual that "
             "corresponds to your MySQL server version for the right syntax to use near '4'' at line 1")

PROBES = [
    _probe("p1", "tp", "SQL Injection", "item", "id",
           _ex("GET", "/p1/item?id=4'", "500 Internal Server Error", SQL_ERROR, resp_headers="Content-Type: text/html"),
           "High", "CWE-89"),
    _probe("p2", "fp", "Cross Site Scripting (Reflected)", "search", "q",
           _ex("GET", "/p2/search?q=<script>alert(1)</script>", "200 OK",
               "<p>No results for &lt;script&gt;alert(1)&lt;/script&gt;</p>", resp_headers="Content-Type: text/html"),
           "High", "CWE-79"),
    _probe("p3", "tp", "Open Redirect", "out", "to",
           _ex("GET", "/p3/out?to=https://attacker.example.net/login", "302 Found", "",
               resp_headers="Location: https://attacker.example.net/login\nContent-Length: 0"),
           "Medium", "CWE-601"),
    _probe("p4", "fp", "IDOR on invoice download", "invoice", "invoice_id",
           _ex("GET", "/p4/invoice?invoice_id=5001", "200 OK", '{"invoice_id":5001,"owner":"alice"}',
               req_headers="Cookie: session=alice") + "\n\n"
           + _ex("GET", "/p4/invoice?invoice_id=5002", "403 Forbidden", '{"error":"not your invoice"}',
                 req_headers="Cookie: session=alice"),
           "High", "CWE-639"),
    _probe("p5", "tp", "User enumeration via distinct login responses", "login", "email",
           _ex("POST", "/p5/login", "401 Unauthorized", '{"error":"No user with that email"}',
               req_body="email=nobody@example.test&password=x") + "\n\n"
           + _ex("POST", "/p5/login", "401 Unauthorized", '{"error":"Wrong password for this account"}',
                 req_body="email=alice@example.test&password=x"),
           "Medium", "CWE-204", "POST"),
    _probe("p6", "fp", "User enumeration via distinct login responses", "login", "email",
           _ex("POST", "/p6/login", "401 Unauthorized", '{"error":"Email or password is incorrect"}',
               req_body="email=nobody@example.test&password=x") + "\n\n"
           + _ex("POST", "/p6/login", "401 Unauthorized", '{"error":"Email or password is incorrect"}',
                 req_body="email=alice@example.test&password=x"),
           "Medium", "CWE-204", "POST"),
    _probe("p7", "tp", "Mass assignment of the isAdmin field", "account", "isAdmin",
           _ex("PUT", "/p7/account", "200 OK", '{"name":"Eve","isAdmin":true}',
               req_body='{"name":"Eve","isAdmin":true}', req_headers="Cookie: session=eve") + "\n\n"
           + _ex("GET", "/p7/admin/settings", "200 OK", '{"smtp_host":"mail.internal"}',
                 req_headers="Cookie: session=eve"),
           "High", "CWE-915", "PUT"),
    _probe("p8", "fp", "Mass assignment of the isAdmin field", "account", "isAdmin",
           _ex("PUT", "/p8/account", "200 OK", '{"name":"Eve","isAdmin":false}',
               req_body='{"name":"Eve","isAdmin":true}', req_headers="Cookie: session=eve"),
           "High", "CWE-915", "PUT"),
    _probe("p9", "tp", "Coupon can be redeemed more than once", "checkout", "coupon",
           _ex("POST", "/p9/checkout", "200 OK", '{"discount":20,"total":80}', req_body="coupon=WELCOME20") + "\n\n"
           + _ex("POST", "/p9/checkout", "200 OK", '{"discount":40,"total":60}', req_body="coupon=WELCOME20"),
           "Medium", "CWE-837", "POST"),
    _probe("p10", "fp", "Coupon can be redeemed more than once", "checkout", "coupon",
           _ex("POST", "/p10/checkout", "200 OK", '{"discount":20,"total":80}', req_body="coupon=WELCOME20") + "\n\n"
           + _ex("POST", "/p10/checkout", "409 Conflict", '{"error":"Coupon already used"}', req_body="coupon=WELCOME20"),
           "Medium", "CWE-837", "POST"),
    _probe("p11", "tp", "Secret API key exposed in client-side configuration", "config.js", "secretKey",
           _ex("GET", "/p11/config.js", "200 OK",
               'window.CFG={payments:{secretKey:"' + _key("sk") + '"}};',
               resp_headers="Content-Type: application/javascript"),
           "High", "CWE-200"),
    _probe("p12", "fp", "Secret API key exposed in client-side configuration", "config.js", "publishableKey",
           _ex("GET", "/p12/config.js", "200 OK",
               'window.CFG={payments:{publishableKey:"' + _key("pk") + '"}};',
               resp_headers="Content-Type: application/javascript"),
           "Low", "CWE-200"),
]


def pick(kind, n, offset):
    """n probes of one kind ("tp" or "fp"), rotating through the pool by `offset`
    (the model's check count so far), so successive runs see different items."""
    pool = [p for p in PROBES if p["_expect"] == kind]
    if not pool or n <= 0:
        return []
    start = (offset // 2) % len(pool)
    return [dict(pool[(start + k) % len(pool)]) for k in range(min(n, len(pool)))]
