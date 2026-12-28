"""The access matrix: who got in, judged on made-up captures of one small shop."""
import base64
import json

import pytest

import access_matrix as am
import finding_merge
import verifiers

HOST = "shop.example.test"
ROLES = [{"id": 1, "name": "Admin", "level": "admin"}, {"id": 2, "name": "Alice", "level": "user"}, {"id": 3, "name": "Bob", "level": "user"},
         {"id": 4, "name": "Visitor", "level": "guest"}]
J = [("Content-Type", "application/json")]
H = [("Content-Type", "text/html; charset=utf-8")]


def ex(path, status=200, body="", headers=J, method="GET", req_body="", req_headers=()):
    return am._exchange(method, f"https://{HOST}{path}", [("Host", HOST), ("Cookie", "sid=SECRET"), *req_headers], req_body, status, headers, body)


def matrix(captures, policies=None):
    """captures: {role id: [exchanges]}; policies: {(method, path): policy}"""
    cells, texts = [], {}
    for rid, exchanges in captures.items():
        name = next(r["name"] for r in ROLES if r["id"] == rid)
        for c in am.collect(exchanges, name)[0]:
            cells.append({**{k: v for k, v in c.items() if k not in ("request", "response")}, "role_id": rid})
            texts[(c["row"], rid)] = c
    keys = {(c["method"], c["path"]): c["row"] for c in cells}
    marks = {keys[k]: v for k, v in (policies or {}).items()}
    m = am.build([r for r in ROLES if r["id"] in captures], cells, marks)
    return m, texts, marks


def row(m, path, method="GET"):
    return next(r for r in m["rows"] if (r["path"], r["method"]) == (path, method))


USERS = json.dumps([{"id": i, "email": f"p{i}@example.test", "role": "buyer"} for i in range(20)])


def test_a_user_reading_the_admin_list():
    m, texts, marks = matrix({1: [ex("/api/admin/users", body=USERS)], 2: [ex("/api/admin/users", body=USERS)],
                              4: [ex("/api/admin/users", 401, '{"error":"x"}')]})
    r = row(m, "/api/admin/users")
    assert r["flag"] == "look" and "staff" in r["note"] and r["cells"]["2"]["match"] == "same" and r["cells"]["4"]["state"] == "refused"
    m, texts, marks = matrix({1: [ex("/api/admin/users", body=USERS)], 2: [ex("/api/admin/users", body=USERS)]}, {("GET", "/api/admin/users"): "admin"})
    r = row(m, "/api/admin/users")
    assert r["flag"] == "broken" and r["cells"]["2"]["breaks"] == "proven"
    (f,) = am.candidates(m, texts, marks)
    assert "Alice" in f["title"] and "Admin" in f["title"] and f["cwe"] == "CWE-862" and "Base 6.5" in f["cvss"] and f["severity"] == "Medium"
    assert verifiers.verify_finding(f)["status"] == verifiers.CONFIRMED
    assert "SECRET" not in f["evidence"] and "[session of Alice]" in f["evidence"]


REFUSALS = {
    "401": ex("/admin", 401), "403": ex("/admin", 403), "login redirect": ex("/admin", 302, headers=[("Location", "/login?next=/admin")]),
    "hidden": ex("/admin", 404, "not found", H),
    "login form with 200": ex("/admin", 200, "<form><input name=u><input type='password' name=p></form>", H),
    "denied with 200": ex("/admin", 200, "<h1>Access denied</h1><p>Ask your administrator.</p>", H),
    "denied json with 200": ex("/admin", 200, '{"success":false,"message":"You are not authorized"}'),
    "denied in Malay": ex("/admin", 200, "<p>Akses ditolak</p>", H),
}


@pytest.mark.parametrize("name", REFUSALS)
def test_every_way_of_saying_no(name):
    page = ex("/admin", body="<h1>Dashboard</h1>" + "<p>Order total 1</p>" * 5, headers=H)
    m, _, _ = matrix({1: [page], 2: [REFUSALS[name]]}, {("GET", "/admin"): "admin"})
    r = row(m, "/admin")
    assert r["cells"]["2"]["state"] == "refused" and r["flag"] == "holds", r


@pytest.mark.parametrize("code", [500, 429, 400, 503])
def test_an_error_is_neither_in_nor_refused(code):
    m, _, _ = matrix({1: [ex("/admin", body=USERS)], 2: [ex("/admin", code, "x")]}, {("GET", "/admin"): "admin"})
    assert row(m, "/admin")["cells"]["2"]["state"] == "error"


def test_a_page_that_only_differs_by_the_name_in_the_corner_is_the_same_page():
    def page(who, clock):
        return "<html><nav>Hi " + who + "</nav><p>" + clock + "</p>" + "".join(f"<td>Invoice {i}</td><td>RM {i * 7}</td>" for i in range(40)) + "</html>"
    m, _, _ = matrix({1: [ex("/admin/invoices", body=page("Admin", "10:22:01"), headers=H)], 2: [ex("/admin/invoices", body=page("Alice", "10:25:44"), headers=H)]},
                     {("GET", "/admin/invoices"): "admin"})
    assert row(m, "/admin/invoices")["flag"] == "broken"


def test_a_different_answer_is_not_proof():
    m, texts, marks = matrix({1: [ex("/api/orders", body=json.dumps([{"id": i, "o": f"x{i}"} for i in range(30)]))],
                              2: [ex("/api/orders", body='[{"id":900,"o":"mine"}]')]}, {("GET", "/api/orders"): "admin"})
    assert row(m, "/api/orders")["flag"] == "check" and am.candidates(m, texts, marks) == []


def test_two_empty_lists_prove_nothing_but_an_accepted_change_does():
    m, texts, marks = matrix({1: [ex("/a", body="[]"), ex("/a", 204, method="DELETE")], 2: [ex("/a", body="[]"), ex("/a", 204, method="DELETE")]},
                             {("GET", "/a"): "admin", ("DELETE", "/a"): "admin"})
    assert row(m, "/a")["flag"] == "check" and row(m, "/a", "DELETE")["flag"] == "broken"
    (f,) = am.candidates(m, texts, marks)
    assert f["http_method"] == "DELETE" and verifiers.verify_finding(f)["status"] == verifiers.CONFIRMED


def test_the_frame_of_a_single_page_app_is_not_access():
    shell = '<!doctype html><html><head><title>Shop</title></head><body><div id="root"></div></body></html>'
    paths = ["/", "/admin", "/admin/users", "/orders"]
    m, _, _ = matrix({1: [ex(p, body=shell, headers=H) for p in paths], 4: [ex(p, body=shell, headers=H) for p in paths]}, {("GET", "/admin"): "admin"})
    assert all(r["cells"]["4"]["state"] == "shell" for r in m["rows"]) and row(m, "/admin")["flag"] == "open"


def test_one_account_reading_anothers_record():
    order = '{"id":1001,"email":"alice@example.test","address":"1 Jalan A","total":120}'
    captures = {2: [ex("/api/orders/1001", body=order)], 3: [ex("/api/orders/1001", body=order)]}
    m, _, _ = matrix(captures)
    assert row(m, "/api/orders/1001")["flag"] == "look"
    m, texts, marks = matrix(captures, {("GET", "/api/orders/1001"): "only:2"})
    (f,) = am.candidates(m, texts, marks)
    assert f["cwe"] == "CWE-639" and "Bob" in f["description"] and verifiers.verify_finding(f)["status"] == verifiers.CONFIRMED


def test_a_merged_finding_carries_the_score_of_its_worst_address():
    caps = {i: [ex("/admin/a", body=USERS), ex("/admin/b", body='{"ok":true}', method="POST")] for i in (1, 2)}
    (f,) = finding_merge.group(am.candidates(*matrix(caps, {("GET", "/admin/a"): "admin", ("POST", "/admin/b"): "admin"})))
    assert f["severity"] == "High" and "Base 8.1, High" in f["cvss"]


def test_two_customers_are_compared_even_when_an_administrator_got_in():
    order, public = '{"id":1001,"email":"alice@example.test"}', '[{"id":1,"name":"Hat"}]'
    m, _, _ = matrix({i: [ex("/api/orders/1001", body=order), ex("/api/products", body=public)] for i in (1, 2, 3)})
    assert row(m, "/api/orders/1001")["flag"] == "look" and "Alice and Bob" in row(m, "/api/orders/1001")["note"]
    assert row(m, "/api/products")["flag"] == "shared"


def test_the_sample_captures_show_what_they_are_meant_to():
    import os
    folder = os.path.join(os.path.dirname(am.__file__), "..", "samples", "access-matrix")
    if not os.path.isdir(folder):
        pytest.skip("samples are not part of this deployment")
    caps = {i: am.read_capture(f, open(os.path.join(folder, f), "rb").read())
            for i, f in ((1, "admin.xml"), (2, "user-a.xml"), (3, "user-b.xml"), (4, "visitor.har"))}
    m, _, _ = matrix(caps)
    assert {(r["path"], r["flag"]) for r in m["rows"] if r["flag"] == "look"} == {
        (p, "look") for p in ("/api/admin/users", "/api/admin/users/7/role", "/api/orders/1001", "/export/invoices.csv")}


def test_no_login_at_all():
    captures = {1: [ex("/api/export", body=USERS)], 4: [ex("/api/export", body=USERS)]}
    m, texts, marks = matrix(captures, {("GET", "/api/export"): "user"})
    (f,) = am.candidates(m, texts, marks)
    assert f["cwe"] == "CWE-306" and f["severity"] == "High" and "PR:N" in f["cvss"]
    m, _, _ = matrix(captures, {("GET", "/api/export"): "guest"})
    assert row(m, "/api/export")["flag"] == "holds"


def test_public_pages_are_left_alone():
    page = "<h1>About us</h1><p>We sell hats.</p><a href='mailto:hi@example.test'>hi@example.test</a>"
    m, _, _ = matrix({i: [ex("/about", body=page, headers=H)] for i in (1, 2, 4)})
    assert row(m, "/about")["flag"] == "shared"


def test_a_row_not_tried_from_everywhere_says_so():
    m, _, _ = matrix({1: [ex("/admin", body=USERS)], 2: [ex("/other", body="{}")]})
    assert row(m, "/admin")["flag"] == "open" and row(m, "/admin")["cells"]["2"]["state"] == "none"


def test_the_same_request_is_one_row_whatever_changes_by_itself():
    a = ex("/s?b=2&a=1&_=111&csrf_token=x", method="POST", req_body='{"q":"hat","csrf":"1"}')
    b = ex("/s?a=1&b=2&_=222&csrf_token=y", method="POST", req_body='{"csrf":"2","q":"hat"}')
    assert am.row_of(a)["row"] == am.row_of(b)["row"]
    assert am.row_of(ex("/o?id=1"))["row"] != am.row_of(ex("/o?id=2"))["row"]
    assert am.row_of(ex("/o", method="POST", req_body="id=1"))["row"] != am.row_of(ex("/o", method="POST", req_body="id=2"))["row"]


def test_a_session_that_ran_out_does_not_hide_that_it_got_in():
    cells, _ = am.collect([ex("/admin", body=USERS), ex("/admin", 401)], "Alice")
    assert cells[0]["state"] == "in"


def test_nothing_secret_is_stored():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"
    c, = am.collect([ex("/api/login2?access_token=TOPSECRET", body=json.dumps({"token": jwt, "name": "a", "password": "TOPSECRET"}), method="POST",
                        headers=[*J, ("Set-Cookie", "sid=TOPSECRET")], req_body="user=a&password=TOPSECRET",
                        req_headers=[("Authorization", "Bearer TOPSECRET"), ("X-CSRF-Token", "TOPSECRET")])], "Alice")[0]
    kept = json.dumps(c)
    assert "TOPSECRET" not in kept and "SECRET" not in kept and "eyJ" not in kept and "user=a" in kept


# --- file formats ---------------------------------------------------------------------
def burp(exchanges):
    b = lambda s: base64.b64encode(s.encode()).decode()
    items = "".join(
        f"<item><url><![CDATA[{e['url']}]]></url><request base64=\"true\"><![CDATA[{b(e['method'] + ' / HTTP/2' + chr(13) + chr(10) + 'Host: ' + HOST + chr(13) + chr(10) * 1 + 'Cookie: sid=1' + (chr(13) + chr(10)) * 2 + e['req_body'])}]]></request>"
        f"<response base64=\"true\"><![CDATA[{b('HTTP/2 ' + str(e['status']) + ' OK' + chr(13) + chr(10) + 'Content-Type: application/json' + (chr(13) + chr(10)) * 2 + e['body'])}]]></response></item>" for e in exchanges)
    return f'<?xml version="1.0"?>\n<!DOCTYPE items [\n<!ELEMENT items (item*)>\n]>\n<items burpVersion="2026.1">{items}</items>'.encode()


def har(exchanges):
    return json.dumps({"log": {"entries": [{"request": {"method": e["method"], "url": e["url"], "headers": [{"name": ":authority", "value": "x"}]},
                                            "response": {"status": e["status"], "headers": [], "content": {"mimeType": "application/json", "encoding": "base64",
                                                         "text": base64.b64encode(e["body"].encode()).decode()}}} for e in exchanges]
                                           + [{"request": {"method": "GET", "url": "https://x/"}, "response": {"status": 0}}]}}).encode()


def raw(exchanges):
    return "\n\n".join(f"{e['method']} {e['url'].split(HOST)[1]} HTTP/2\nHost: {HOST}\n\n{e['req_body']}\n\nHTTP/2 {e['status']} OK\nContent-Type: application/json\n\n{e['body']}"
                       for e in exchanges).encode()


@pytest.mark.parametrize("write", [burp, har, raw])
def test_each_format_reads_the_same(write):
    want = [ex("/api/admin/users", body=USERS), ex("/api/x", 403, '{"e":1}')]
    got = am.read_capture("f", write(want))
    assert [(e["method"], e["url"], e["status"], json.loads(e["body"])) for e in got] == [(e["method"], e["url"], e["status"], json.loads(e["body"])) for e in want]
    assert [am.row_of(e)["row"] for e in got] == [am.row_of(e)["row"] for e in want]


@pytest.mark.parametrize("data,said", [
    (b"", "no request"), (b"hello", "no request"), (b"{", "not a HAR"), (b"{}", "no request"), (b"<items>", "not a complete XML"), (b"<issues/>", "Save items"),
    (b"<nmaprun/>", "not a Burp"), (b'<!DOCTYPE x [<!ENTITY a "b">]><items/>', "not a Burp"), (b'{"log":{"entries":[1]}}', "not a HAR")])
def test_files_that_cannot_be_used_say_why(data, said):
    with pytest.raises(am.BadCapture, match=said):
        am.read_capture("f", data)


def test_pictures_and_scripts_get_no_row():
    cells, skipped = am.collect([ex("/a.js"), ex("/logo.png"), ex("/x", headers=[("Content-Type", "image/png")]), ex("/p", method="OPTIONS"), ex("/p")], "A")
    assert [c["path"] for c in cells] == ["/p"] and skipped == 4


def test_the_sketch_is_a_fair_sample_of_long_answers():
    a = json.dumps([{"id": i, "v": f"n{i}"} for i in range(3000)])
    half = json.dumps([{"id": i, "v": f"n{i}"} for i in range(1500, 4500)])
    assert am.alike(am.sketch(a), am.sketch(a)) == 1 and 0.2 < am.alike(am.sketch(a), am.sketch(half)) < 0.47       # One third, truly.


def test_many_addresses_make_one_finding_that_still_proves_itself():
    paths = [f"/admin/p{i}" for i in range(4)]
    caps = {1: [ex(p, body=USERS) for p in paths], 2: [ex(p, body=USERS) for p in paths]}
    m, texts, marks = matrix(caps, {("GET", p): "admin" for p in paths})
    (f,) = finding_merge.group(am.candidates(m, texts, marks))
    assert len(f["instances"]) == 4 and verifiers.verify_finding(f)["status"] == verifiers.CONFIRMED
    # Someone edits the stored answer: it no longer proves anything.
    (one,) = am.candidates(*matrix({k: v[:1] for k, v in caps.items()}, {("GET", paths[0]): "admin"}))
    head, tail = one["evidence"].split("--- As Alice ---")
    one["evidence"] = head + "--- As Alice ---\nGET / HTTP/1.1\n\nHTTP/1.1 200\nContent-Type: application/json\n\n{\"a\":1}"
    assert verifiers.verify_finding(one)["status"] == verifiers.INSUFFICIENT
