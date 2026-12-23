"""Reading a project's findings: one query, cached derivations, same answers."""
import copy

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("psycopg_pool")
from fastapi.testclient import TestClient

import auth
import main

ROW = {"id": 7, "project_id": 1, "title": "Cookie without Secure flag", "severity": "Low", "cwe": "CWE-614",
       "status": "Need Review", "affected_url": "https://a.example.test/", "additional_remarks": "", "cvss": "",
       "evidence": "HTTP/1.1 200 OK\nSet-Cookie: sessionid=abc; Path=/; HttpOnly\n\nok", "instances": []}


@pytest.fixture
def api(monkeypatch):
    rows = {("owner", 1): [ROW]}
    calls = []

    def findings(user, pid):
        calls.append("findings")
        return copy.deepcopy(rows.get((user, pid), []))

    def project(user, pid):
        calls.append("project")
        return {"id": pid} if (user, pid) in {("owner", 1), ("owner", 2)} else None

    monkeypatch.setattr(main.store, "get_findings_by_project", findings)
    monkeypatch.setattr(main.store, "get_project", project)
    monkeypatch.setattr(main, "_annotations", main._Annotations())
    who = {"id": "owner"}
    main.app.dependency_overrides[auth.get_current_user] = lambda: auth.User(id=who["id"], email="")
    # No `with`: startup would need a database.
    yield TestClient(main.app), calls, who, rows
    main.app.dependency_overrides.clear()


def test_one_query_when_there_are_findings(api):
    client, calls, _, _ = api
    assert client.get("/projects/1/findings").json()[0]["id"] == 7
    assert calls == ["findings"]


def test_empty_and_foreign_projects_are_told_apart(api):
    client, _, who, _ = api
    assert client.get("/projects/2/findings").json() == []
    who["id"] = "stranger"
    for path in ("/projects/1/findings", "/projects/1/retest", "/projects/1/attack"):
        assert client.get(path).status_code == 404


def test_a_remembered_reading_is_the_same_reading(api):
    client, _, _, _ = api
    first = client.get("/projects/1/findings").json()
    assert first == client.get("/projects/1/findings").json()
    assert first[0]["_verdict"] and first[0]["_assessment"]


def test_an_edit_is_never_answered_with_the_old_reading(api):
    client, _, _, rows = api
    before = client.get("/projects/1/findings").json()[0]
    rows[("owner", 1)][0] = dict(ROW, evidence=ROW["evidence"].replace("HttpOnly", "HttpOnly; Secure"))
    after = client.get("/projects/1/findings").json()[0]
    assert before["_verification"] != after["_verification"]


def test_callers_cannot_alter_what_is_remembered(api):
    first = main._annotate([copy.deepcopy(ROW)])[0]
    want = copy.deepcopy(first)
    first["_verdict"]["basis"] = "tampered"
    second = main._annotate([copy.deepcopy(ROW)])[0]
    second["_assessment"]["tampered"] = True
    assert main._annotate([copy.deepcopy(ROW)])[0] == want


@pytest.mark.parametrize("sql,tries,ok", [("SELECT 1", 2, True), ("\n  select 1", 2, True),
                                          ("INSERT INTO t VALUES (1) RETURNING id", 1, False)])
def test_only_reads_are_repeated_on_a_dead_connection(monkeypatch, sql, tries, ok):
    import psycopg
    store, seen = main.store, []

    class Pool:
        checked = 0

        def check(self):
            self.checked += 1

    def run(s, params, fetch):
        seen.append(s)
        if len(seen) == 1:
            raise psycopg.OperationalError("server closed the connection")
        return "row"

    monkeypatch.setattr(store, "_pool", Pool())
    monkeypatch.setattr(store, "_run", run)
    if ok:
        assert store._one(sql) == "row" and store._pool.checked == 1
    else:
        with pytest.raises(psycopg.OperationalError):
            store._one(sql)
    assert len(seen) == tries
