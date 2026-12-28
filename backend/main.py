"""FastAPI backend for the VAPT assistant (multi-tenant, Postgres + Google auth).

Wraps the framework-agnostic brain modules (gemini_client, scan_import, risk_map,
cve_enrich, exporter) and exposes them as a per-user HTTP API for a Next.js
frontend. Data lives in Supabase Postgres via pg_store; every request is
authenticated with a Google ID token (auth.get_current_user) and every query is
scoped to that user, so accounts are isolated.

Deploy on a PERSISTENT container host (Render/Railway/Fly), not Vercel serverless:
analyze/triage run for minutes and use background threads, which serverless kills.
Put the Next.js app on Vercel and set FRONTEND_ORIGINS to its origin.

Local run:
    pip install -r requirements.txt
    export DATABASE_URL=postgresql://...        # Supabase pooled connection string
    export GOOGLE_CLIENT_ID=...apps.googleusercontent.com
    export VAPT_MAIN_API_KEY=sk-or-...           # or send api_key per request
    export VAPT_AUTH_DISABLED=true               # dev only: bypass Google auth
    uvicorn main:app --reload --port 8000
"""
import copy
import hashlib
import json
import os
import re
import uuid
import tempfile
import threading
import time
from contextlib import asynccontextmanager
from typing import Optional, List, Dict, Any

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from starlette.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, RedirectResponse, JSONResponse, Response
from pydantic import BaseModel

import requests
from urllib.parse import urlparse
from openai import OpenAI

import gemini_client
import triage_engine
import sensors
import llm_config
import scan_import
import risk_map
import qa_utils
import verdict_engine
import verifiers
import input_guard
import exporter
import report_html
import cve_enrich
import exploit_watch
import finding_identity
import finding_merge
import access_matrix
import attack_map
import retest as retest_mod
import retest_guide
import retest_now
import safe_fetch
import learning
import next_request
import precedent
from collections import Counter, OrderedDict
import pg_store as store
from auth import get_current_user, User


@asynccontextmanager
async def lifespan(app: FastAPI):
    store.init()
    # Jobs still marked running are from a process that no longer exists. Left
    # alone they present as a spinner that never resolves.
    store.reap_stale_jobs()
    exploit_watch.start()
    yield


app = FastAPI(title="VAPT Assistant API", version="2.0.0", lifespan=lifespan)

@app.middleware("http")
async def _errors_carry_cors(request, call_next):
    """Turn an unhandled exception into a JSON 500 INSIDE the CORS middleware.

    Starlette answers unhandled errors from its outermost layer, above CORS, so
    the response has no Access-Control-Allow-Origin header. The browser then
    discards it and the page sees only "Failed to fetch" -- which is how a
    failing commit reached the user with no reason attached. Registered before
    CORSMiddleware, so it sits inside it and its responses get CORS headers.
    """
    try:
        return await call_next(request)
    except Exception as exc:
        import traceback
        traceback.print_exc()
        return JSONResponse(status_code=500, content={"detail": f"Server error: {type(exc).__name__}: {exc}"[:500]})


_origins = [o.strip() for o in os.environ.get("FRONTEND_ORIGINS", "http://localhost:3000").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    # How long a browser may skip asking permission before each request. Two hours
    # is the most Chrome honours; the default is ten minutes.
    max_age=7200,
)
# Outermost, so it covers everything. Findings are mostly evidence text and shrink
# about tenfold.
app.add_middleware(GZipMiddleware, minimum_size=1000, compresslevel=5)


# --- Schemas -----------------------------------------------------------------
class ProjectIn(BaseModel):
    name: str
    client: str = ""
    scope: str = ""
    tester: str = ""
    start_date: str = ""
    end_date: str = ""


class LaneCfgIn(BaseModel):
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    models: Optional[List[str]] = None


class ProviderIn(BaseModel):
    base_url: str
    api_key: str
    model: Optional[str] = None
    lane: Optional[str] = None
    lane_config: Optional[Dict[str, "LaneCfgIn"]] = None


class AnalyzeIn(BaseModel):
    analysis_type: str
    raw_input: str
    api_key: Optional[str] = None
    lane_config: Optional[Dict[str, LaneCfgIn]] = None


class FindingIn(BaseModel):
    data: Dict[str, Any]


class CommitIn(BaseModel):
    candidates: List[Dict[str, Any]]
    # Merge findings that describe the same issue (title + CWE) into one finding
    # listing every affected asset, including into a finding already stored.
    merge: bool = True


class MergeIn(BaseModel):
    ids: List[int]


class RetestIn(BaseModel):
    retest_status: str
    retester: str = ""
    retest_date: str = ""
    retest_evidence: str = ""
    note: str = ""


class TriageIn(BaseModel):
    candidates: List[Dict[str, Any]]
    api_key: Optional[str] = None
    lane_config: Optional[Dict[str, LaneCfgIn]] = None


class ReportIn(BaseModel):
    fmt: str = "docx"
    exec_summary: str = ""
    methodology: str = ""
    finding_ids: Optional[List[int]] = None


# --- Helpers -----------------------------------------------------------------
def _api_key(explicit: Optional[str]) -> str:
    return (explicit or os.environ.get("VAPT_MAIN_API_KEY") or "").strip()


def _lanes(raw) -> dict:
    """Validate a caller-supplied per-lane provider config (SSRF-checked)."""
    try:
        return llm_config.sanitize_lane_config(
            {k: v.model_dump() for k, v in (raw or {}).items()}
        )
    except llm_config.ConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# Demo quota. The shared server key sits on a free provider tier, so a single
# enthusiastic visitor could exhaust it for everyone. Runs that use the shared
# key are capped per user over a rolling window; runs on a user's own key are
# not counted at all, so supplying a key is the way to keep going.
DEMO_LIMIT = int(os.environ.get("VAPT_DEMO_RUN_LIMIT", "5") or 5)
DEMO_WINDOW_HOURS = int(os.environ.get("VAPT_DEMO_WINDOW_HOURS", "24") or 24)


def _uses_server_key(explicit_key: Optional[str], lanes: dict) -> bool:
    """True when this request will be billed to the server's shared key."""
    if (explicit_key or "").strip():
        return False
    for cfg in (lanes or {}).values():
        if (cfg or {}).get("api_key"):
            return False
    return True


def _enforce_demo_limit(user_id: str, kind: str, explicit_key: Optional[str], lanes: dict) -> None:
    """Raise 429 when a user has spent their shared-key allowance."""
    if not _uses_server_key(explicit_key, lanes):
        return
    if DEMO_LIMIT <= 0:
        return
    used = store.count_demo_runs(user_id, DEMO_WINDOW_HOURS)
    if used >= DEMO_LIMIT:
        raise HTTPException(
            status_code=429,
            detail={
                "error": "demo_limit_reached",
                "message": (
                    f"You have used all {DEMO_LIMIT} demo runs for the shared key in the last "
                    f"{DEMO_WINDOW_HOURS} hours. Add your own provider API key in Settings to "
                    "continue with your own quota."
                ),
                "limit": DEMO_LIMIT,
                "used": used,
                "window_hours": DEMO_WINDOW_HOURS,
            },
        )
    store.record_demo_run(user_id, kind)


def _require_project(user: User, project_id: int) -> dict:
    project = store.get_project(user.id, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    return project


def _project_findings(user: User, project_id: int) -> list:
    """The project's findings, or 404. Findings prove the project is the user's, so
    the second question is only asked when there are none."""
    findings = store.get_findings_by_project(user.id, project_id)
    if not findings:
        _require_project(user, project_id)
    return exploit_watch.attach(findings)


def _dupe_key(x: dict):
    return (
        (x.get("title") or "").strip().lower(),
        (x.get("affected_host") or "").strip().lower(),
        (x.get("affected_url") or "").strip().lower(),
        (x.get("parameter") or "").strip().lower(),
    )


# --- In-memory job store -----------------------------------------------------
_jobs: Dict[str, Dict[str, Any]] = {}
_jobs_lock = threading.Lock()


def _new_job(user_id: str) -> str:
    jid = uuid.uuid4().hex
    try:
        store.create_job(jid, user_id, kind="analyze")
    except Exception:
        # A job that cannot be recorded should still run. The in-memory copy is
        # what serves this request; the row is what survives a restart.
        pass
    with _jobs_lock:
        _jobs[jid] = {
            "id": jid, "user_id": user_id, "status": "running", "progress": 0.0,
            "stage": "Starting", "result": None, "error": None, "done": False,
            # Every stage message, in order. The client polls about once a second
            # while stages can pass in milliseconds, so keeping only the latest
            # would drop most of the run. Bounded so a long job cannot grow it
            # without limit.
            "log": [],
            # Structured events for the live analyzer view (sweep, chunks,
            # findings with evidence lines, checks, verdicts) and the run's
            # summary. In memory only: they describe a run as it happens, and the
            # persisted result is what matters afterwards.
            "events": [],
            "meta": {},
        }
    return jid


def _job(jid: str) -> Optional[Dict[str, Any]]:
    with _jobs_lock:
        job = _jobs.get(jid)
    if job is not None:
        return job
    return None


# --- Meta --------------------------------------------------------------------
@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/")
def root():
    # Base URL -> interactive API docs (avoids a bare 404 at "/").
    return RedirectResponse(url="/docs")


@app.get("/me")
def me(user: User = Depends(get_current_user)):
    return {"id": user.id, "email": user.email}


# Windows the UI offers, mapped to hours. Bounded on purpose: an arbitrary
# caller-supplied interval is a needless surface on an aggregate query.
USAGE_WINDOWS = {"1h": 1, "24h": 24, "7d": 168, "30d": 720, "all": 0}


@app.get("/usage")
def usage(window: str = "all", user: User = Depends(get_current_user)):
    hours = USAGE_WINDOWS.get((window or "all").lower())
    if hours is None:
        raise HTTPException(
            status_code=400,
            detail=f"window must be one of: {', '.join(USAGE_WINDOWS)}",
        )
    out = store.get_usage_summary(user.id, hours or None)
    out["window"] = (window or "all").lower()
    return out


@app.get("/demo/quota")
def demo_quota(user: User = Depends(get_current_user)):
    """Shared-key allowance for this user. Irrelevant once they supply their own
    key, which the UI uses to decide whether to show the banner at all."""
    used = store.count_demo_runs(user.id, DEMO_WINDOW_HOURS)
    return {
        "limit": DEMO_LIMIT,
        "used": used,
        "remaining": max(0, DEMO_LIMIT - used),
        "window_hours": DEMO_WINDOW_HOURS,
    }


class LanesIn(BaseModel):
    lane_config: Optional[Dict[str, LaneCfgIn]] = None


@app.post("/llm/lanes")
def llm_lanes(body: LanesIn, user: User = Depends(get_current_user)):
    """Which provider and model each lane will actually use for this caller.

    Resolution is delegated to the client module so the reported configuration
    cannot drift from the one the pipeline uses. No key is ever returned, only
    whether one is present and where it came from.
    """
    lanes = _lanes(body.lane_config)
    server_key = os.environ.get("VAPT_MAIN_API_KEY", "")
    with gemini_client.lane_config(lanes):
        resolved = gemini_client.describe_lanes(server_key)
    for name, info in resolved.items():
        supplied = bool((lanes.get(name) or {}).get("api_key"))
        if supplied:
            info["key_source"] = "your key"
        elif info["key_configured"]:
            info["key_source"] = "server key"
        elif not info.get("shares_main_provider", True):
            # A different provider with no key of its own: name the variable that
            # is missing rather than leaving a bare 401 to be decoded later.
            info["key_source"] = f"missing (set VAPT_{name}_API_KEY for {info['provider']})"
        else:
            info["key_source"] = "none"
        info["overridden"] = bool(lanes.get(name))
    return {"lanes": resolved}


@app.get("/llm/providers")
def llm_providers(user: User = Depends(get_current_user)):
    """Provider hosts this server will call. User-supplied base URLs are
    restricted to these to prevent SSRF."""
    return {"allowed_hosts": sorted(llm_config.allowed_hosts())}


@app.post("/llm/models")
def llm_models(body: ProviderIn, user: User = Depends(get_current_user)):
    """List the models a provider exposes, so the UI can offer a real dropdown
    instead of asking the user to type a model id from memory."""
    try:
        base_url = llm_config.validate_base_url(body.base_url)
    except llm_config.ConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    key = (body.api_key or "").strip() or os.environ.get("VAPT_MAIN_API_KEY", "")
    if not key:
        raise HTTPException(status_code=400, detail="An API key is required to list models.")
    try:
        resp = requests.get(
            f"{base_url}/models",
            headers={"Authorization": f"Bearer {key}"},
            timeout=20,
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Could not reach provider: {exc}")
    if resp.status_code >= 400:
        raise HTTPException(status_code=resp.status_code, detail=f"Provider rejected the request: {resp.text[:200]}")
    try:
        payload = resp.json()
    except Exception:
        raise HTTPException(status_code=502, detail="Provider returned an unreadable response.")
    items = payload.get("data") if isinstance(payload, dict) else payload
    models = []
    for item in items or []:
        name = item.get("id") if isinstance(item, dict) else str(item)
        if name:
            models.append(name)
    return {"models": sorted(set(models))}


@app.post("/llm/test")
def llm_test(body: ProviderIn, user: User = Depends(get_current_user)):
    """Make one tiny completion so configuration errors surface here, in a second,
    instead of three minutes into an analysis job."""
    try:
        base_url = llm_config.validate_base_url(body.base_url)
    except llm_config.ConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not body.model:
        raise HTTPException(status_code=400, detail="A model is required to test.")
    # Resolve the key exactly as the pipeline would for this lane. Falling back to
    # the extraction key regardless of lane would test the reviewer's provider with
    # the extraction provider's credential and report a false failure.
    lane = (body.lane or "").strip().upper()
    key = (body.api_key or "").strip()
    if not key and lane in ("MAIN", "REVIEW"):
        defaults = (
            gemini_client.DEFAULT_MAIN_MODELS if lane == "MAIN" else gemini_client.DEFAULT_REVIEW_MODELS
        )
        with gemini_client.lane_config(_lanes(body.lane_config)):
            _, key, _ = gemini_client._lane(lane, defaults, os.environ.get("VAPT_MAIN_API_KEY", ""))
    if not key:
        key = os.environ.get("VAPT_MAIN_API_KEY", "") if lane not in ("MAIN", "REVIEW") else ""
    if not key:
        detail = (
            f"No API key is configured for the {lane.lower()} lane at {urlparse(base_url).hostname}. "
            f"Set VAPT_{lane}_API_KEY, or enter a key in Settings."
            if lane in ("MAIN", "REVIEW")
            else "An API key is required to test."
        )
        raise HTTPException(status_code=400, detail=detail)
    try:
        client = OpenAI(base_url=base_url, api_key=key, timeout=25.0, max_retries=0)
        completion = client.chat.completions.create(
            model=body.model,
            messages=[{"role": "user", "content": "Reply with the single word: ok"}],
            max_tokens=8,
        )
        reply = (completion.choices[0].message.content or "").strip()
        return {"ok": True, "model": body.model, "reply": reply[:80]}
    except Exception as exc:
        return {"ok": False, "model": body.model, "error": str(exc)[:300]}


@app.get("/overview")
def overview(project_id: Optional[int] = None, user: User = Depends(get_current_user)):
    """Dashboard aggregates: severity/status/category breakdowns, risk priorities,
    OWASP 2025 coverage, QA verification flags, and usage.

    Across ALL of the user's projects by default; for one project when project_id
    is given (the Overview page is the selected case's board). Usage is always the
    account's: model calls are not attributed to projects."""
    # Two queries, not one per project. The aggregation below costs single-digit
    # milliseconds for hundreds of findings; the round trips were the entire cost.
    projects = store.get_projects(user.id)
    if project_id is not None:
        if not any(p["id"] == project_id for p in projects):
            raise HTTPException(status_code=404, detail="Project not found")
        findings = store.get_findings_by_project(user.id, project_id)
    else:
        findings = store.get_findings_by_user(user.id)
    exploit_watch.attach(findings)

    by_severity = Counter((f.get("severity") or "Unknown") for f in findings)
    by_status = Counter((f.get("status") or "Unknown") for f in findings)
    by_category = Counter((f.get("category") or "Uncategorized") for f in findings)

    risk = Counter()
    owasp = Counter()
    qa_flags = 0
    for f in findings:
        risk[risk_map.compute_risk_priority(f)["priority"]] += 1
        fw = risk_map.map_frameworks(f)
        label = fw["owasp"] if fw.get("mapped") and fw.get("owasp") else "Unmapped (assign manually)"
        owasp[label] += 1
        if qa_utils.summarize_qa(f).get("warnings"):
            qa_flags += 1

    sev_order = ["Critical", "High", "Medium", "Low", "Informational"]
    sev_sorted = sorted(by_severity.items(), key=lambda kv: sev_order.index(kv[0]) if kv[0] in sev_order else 99)

    def rows(items):
        return [{"label": k, "count": v} for k, v in items]

    return {
        "projects": len(projects),
        "findings": len(findings),
        "critical": by_severity.get("Critical", 0),
        "high": by_severity.get("High", 0),
        "by_severity": rows(sev_sorted),
        "by_status": rows(by_status.most_common()),
        "by_category": rows(by_category.most_common()),
        "risk_priorities": {p: risk.get(p, 0) for p in ["Urgent", "High", "Moderate", "Low"]},
        "owasp_coverage": rows(sorted(owasp.items(), key=lambda kv: (kv[0] == "Unmapped (assign manually)", kv[0]))),
        "qa_flags": qa_flags,
        "usage": store.get_usage_summary(user.id),
    }


# --- Projects ----------------------------------------------------------------
# --- Exploit watch -------------------------------------------------------------
_last_check: Dict[str, float] = {}


@app.get("/watch")
def watch(user: User = Depends(get_current_user)):
    return exploit_watch.summary(user.id)


@app.post("/watch/check")
def watch_check(user: User = Depends(get_current_user)):
    """Check this account's CVEs now instead of waiting for the daily run."""
    if not exploit_watch.enabled():
        raise HTTPException(status_code=409, detail="CVE lookups are turned off on this server.")
    # The sources change once a day; a minute apart is already generous.
    if time.time() - _last_check.get(user.id, 0) < 60:
        raise HTTPException(status_code=429, detail="Checked less than a minute ago.")
    _last_check[user.id] = time.time()
    result = exploit_watch.run(user_id=user.id)
    if result["error"]:
        raise HTTPException(status_code=502, detail=f"{result['error']}. The last known values are kept.")
    return {"checked": result["checked"], **exploit_watch.summary(user.id)}


class AlertsSeenIn(BaseModel):
    ids: List[int]


@app.post("/watch/seen")
def watch_seen(body: AlertsSeenIn, user: User = Depends(get_current_user)):
    store.mark_alerts_seen(user.id, body.ids)
    return {"ok": True}


@app.get("/projects")
def list_projects(user: User = Depends(get_current_user)):
    return store.get_projects(user.id)


@app.post("/projects")
def create_project(body: ProjectIn, user: User = Depends(get_current_user)):
    pid = store.create_project(
        user.id, body.name, body.client, body.scope, body.tester or user.email,
        body.start_date, body.end_date,
    )
    return store.get_project(user.id, pid)


@app.get("/projects/{project_id}")
def get_project(project_id: int, user: User = Depends(get_current_user)):
    return _require_project(user, project_id)


class ScopeIn(BaseModel):
    host: str
    # The tester's own statement, asked for in words on the page. Without it the
    # server does not contact a host.
    authorised: bool = False


@app.post("/projects/{project_id}/scope")
def add_to_scope(project_id: int, body: ScopeIn, user: User = Depends(get_current_user)):
    """Add one host to the project's scope."""
    project = _require_project(user, project_id)
    host = body.host.strip().lower().rstrip(".")
    if not body.authorised:
        raise HTTPException(status_code=400, detail="Confirm that you have written permission to test this host.")
    try:
        if safe_fetch.split_url(f"https://{host}/")[1] != host:
            raise safe_fetch.Refused("Give the host name alone, for example app.acme.test.")
    except safe_fetch.Refused as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    scope = str(project.get("scope") or "").strip()
    if not retest_now.in_scope(host, scope):
        if host in retest_now.scope_hosts(scope)[1]:
            raise HTTPException(status_code=409, detail=f"The scope of this project excludes {host}.")
        # In front, because everything after an "except" is read as excluded.
        scope = f"{host}, {scope}" if scope else host
        store.update_project(user.id, project_id, scope=scope)
        store.record_event(user.id, None, project_id, actor=_actor(user), action="scope_added", field="scope",
                           new_value=host, rationale="Tester stated written permission to test this host.")
    return {"scope": scope}


@app.delete("/projects/{project_id}")
def delete_project(project_id: int, user: User = Depends(get_current_user)):
    _require_project(user, project_id)
    store.delete_project(user.id, project_id)
    return {"ok": True}


def _actor(user: User) -> str:
    """Who performed an action, for the audit trail. Email is more legible than a
    Google subject id, but the id is the stable identity, so fall back to it."""
    return f"user:{user.email or user.id}"


# Display-only annotations that must never be written to a finding's columns.
_ANNOTATION_KEYS = ("_verdict", "_review", "_verification", "_assessment", "_risk", "_uid",
                    "noise", "source", "scanner_confidence")


def _strip_annotations(candidate: dict) -> dict:
    # _intel is not in the list above because it is an input to the annotations, not
    # one of them: a finding whose CVE news changed must be annotated again.
    return {k: v for k, v in candidate.items() if k not in _ANNOTATION_KEYS and k != "_intel"}


_INTAKE = re.compile(r"^- Decision at intake: (?P<status>[^|]+?) \| (?P<basis>[^|]*?) \| (?P<conf>[^|]*?) \| (?P<why>.*)$",
                     re.M)


def _with_intake(candidate: dict) -> dict:
    """The candidate with the engine's decision written into its remarks.

    The decision was made with the whole evidence (the pasted input, every
    instance). A later read has only what was stored, and a recheck of that
    excerpt can come out "held" for a finding that was proven at intake. The
    line lets the read show the decision that was actually made, and why.
    """
    v = candidate.get("_verdict") or {}
    status = v.get("resolved_status") if isinstance(v, dict) else ""
    if not status or status == "Need Review" or not v.get("auto_set"):
        return candidate
    if candidate.get("status") != status or _INTAKE.search(str(candidate.get("additional_remarks") or "")):
        return candidate
    why = re.sub(r"\s+", " ", str(v.get("rationale") or "")).strip()[:600]
    conf = v.get("confidence")
    conf_txt = f"{v.get('confidence_label', '')} {conf:.2f}" if isinstance(conf, (int, float)) else str(v.get("confidence_label", ""))
    line = f"- Decision at intake: {status} | {v.get('basis_label', '')} | {conf_txt} | {why}"
    out = dict(candidate)
    out["additional_remarks"] = (str(candidate.get("additional_remarks") or "").rstrip() + "\n" + line).strip()
    return out


def _stored_decision(f: dict, recheck: dict) -> dict:
    """The verdict to show for a stored finding: its status, and on what basis.

    The stored status is the decision. When a recheck of the stored excerpt
    agrees, the recheck is shown (it is the same decision with live detail);
    when it does not, the decision recorded at intake, or the person who set it,
    is what the reader needs to see.
    """
    stored = str(f.get("status") or "")
    if not stored or stored in ("Need Review", "Draft") or recheck.get("resolved_status") == stored:
        return recheck
    m = _INTAKE.search(str(f.get("additional_remarks") or ""))
    base = {"signals": recheck.get("signals", {}), "auto_set": False, "needs": "",
            "recheck": recheck.get("rationale", "")}
    if m and m.group("status").strip() == stored:
        label, _, num = (m.group("conf").strip() or "Medium").partition(" ")
        try:
            value = float(num)
        except ValueError:
            value = {"High": 0.9, "Medium": 0.6}.get(label, 0.4)
        return dict(base, resolved_status=stored, basis="recorded", basis_label=m.group("basis").strip() or "Recorded",
                    confidence=value, confidence_label=label or "Medium",
                    rationale=f"Decided at intake: {m.group('why').strip()}")
    return dict(base, resolved_status=stored, basis="human", basis_label="Set by a person",
                confidence=1.0, confidence_label="High",
                rationale=f"Status set to {stored} during review. The engine's own read of the stored evidence: "
                          f"{recheck.get('rationale', '')}")


def _engine_note(candidate: dict) -> str:
    """The verdict engine's reasoning, if it set this finding's status.

    Recording it at commit time is the point: the engine's decision is otherwise
    a transient object on a job result, so there would be nothing to answer
    "why is this Confirmed?" once the finding is in the database.
    """
    v = candidate.get("_verdict") or {}
    if not isinstance(v, dict) or not v.get("auto_set"):
        return ""
    if v.get("resolved_status") in ("", "Need Review"):
        return ""
    conf = v.get("confidence_label") or ""
    return f"verdict engine ({conf} confidence): {v.get('rationale', '')}".strip()


class _Annotations:
    """What _annotate derived for a stored finding, kept until the finding changes.

    The derivation is a pure function of the row, and a list is read far more often
    than it is edited. Keyed by the row's whole content, so any edit, by any route,
    is a different key and cannot be answered with the old reading.
    """

    def __init__(self, size=2000):
        self._size = size
        self._held = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def key(finding):
        return hashlib.blake2b(repr(sorted(finding.items())).encode("utf-8", "replace"), digest_size=16).digest()

    def get(self, key):
        with self._lock:
            if key not in self._held:
                return None
            self._held.move_to_end(key)
            return copy.deepcopy(self._held[key])

    def put(self, key, derived):
        with self._lock:
            self._held[key] = copy.deepcopy(derived)
            while len(self._held) > self._size:
                self._held.popitem(last=False)


_annotations = _Annotations()


def _annotate(findings, set_status=False):
    """Attach risk, framework, and reviewer assessments, and the deterministic
    verdict resolution.

    set_status controls whether the resolver may change the finding's status:
      - True  for fresh analyze/triage output, where the resolved status is the
        engine's proposal and is what gets committed.
      - False when listing findings already stored, where the status is whatever
        was committed or a human later set; here the resolution is shown for
        transparency but must not overwrite the stored value on every fetch.
    """
    for f in findings or []:
        key = None
        if not set_status and f.get("id") and not any(k in f for k in _ANNOTATION_KEYS):
            key = _annotations.key(f)
            known = _annotations.get(key)
            if known is not None:
                f.update(known)
                continue
        f["_assessment"] = risk_map.assess(f)
        review = qa_utils.review_summary(f)
        f["_review"] = review
        # Re-run the mechanical check on read: it is free, and it means a stored
        # finding shows the same verification a fresh one does, even if the
        # verifiers have improved since it was committed.
        verification = f.get("_verification") or verifiers.verify_finding(f)
        if verification:
            f["_verification"] = verification
        if set_status:
            verdict_engine.apply_resolution(f, review, verification)
        else:
            f["_verdict"] = _stored_decision(f, verdict_engine.resolve_verdict(f, review, verification))
        if key:
            _annotations.put(key, {k: f[k] for k in _ANNOTATION_KEYS if k in f})
    return findings


# --- Findings ----------------------------------------------------------------
@app.get("/projects/{project_id}/findings")
def list_findings(project_id: int, user: User = Depends(get_current_user)):
    # Rows and annotations are already plain JSON types; FastAPI's own encoder would
    # walk every value of every finding to discover that.
    return Response(
        json.dumps(_annotate(_project_findings(user, project_id)), default=str, ensure_ascii=False, separators=(",", ":")),
        media_type="application/json",
    )


@app.post("/projects/{project_id}/findings")
def create_finding(project_id: int, body: FindingIn, user: User = Depends(get_current_user)):
    _require_project(user, project_id)
    payload = _strip_annotations(_with_intake(body.data))
    fid = store.create_finding(
        user.id, project_id, payload,
        actor=_actor(user), rationale=_engine_note(body.data),
    )
    if cve_enrich.extract_cves(payload):
        exploit_watch.check_soon(project_id)
    return {"id": fid}


def _group_results(findings):
    """Merge model or triage output that repeats one issue across hosts.

    Each source finding's own verification travels with its instance, so the
    merged finding is judged per asset on the evidence it was found with rather
    than re-checked against a combined block. Derived annotations on the merged
    finding are dropped so _annotate recomputes them from the result.
    """
    findings = [f for f in (findings or []) if isinstance(f, dict)]
    groups, order = {}, []
    for f in findings:
        k = finding_merge.group_key(f)
        if k not in groups:
            groups[k] = []
            order.append(k)
        groups[k].append(f)
    out = []
    for k in order:
        items = groups[k]
        if len(items) == 1:
            out.append(items[0])
            continue
        # A member the engine dismissed does not ride along inside a finding that
        # stands on other assets: the report would list a host that is not
        # affected. It is named in the remarks instead.
        standing = [x for x in items if x.get("status") != "False Positive"]
        dismissed = [x for x in items if x.get("status") == "False Positive"]
        if standing and dismissed:
            items = standing
            excluded = "; ".join(
                f"{x.get('affected_url') or x.get('affected_host') or 'an instance'} "
                f"({((x.get('_verdict') or {}).get('rationale') or 'dismissed')[:140]})" for x in dismissed[:6])
            for x in items:
                x["additional_remarks"] = (str(x.get("additional_remarks") or "") +
                                           f"\n- Excluded instance(s): {excluded}").strip()
            if len(items) == 1:
                out.append(items[0])
                continue
        merged = finding_merge.merge(items)
        # Where each instance was quoted from, so the merged finding still points
        # at every line of evidence behind it.
        lines = sorted({n for x in items for n in (x.get("_evidence_lines") or []) if isinstance(n, int)})
        if lines:
            merged["_evidence_lines"] = lines[:24]
        for inst, src in zip(merged.get("instances") or [], items):
            if isinstance(src.get("_verification"), dict):
                inst["_verification"] = src["_verification"]
        for key in ("_verification", "_verdict", "_review", "_assessment"):
            merged.pop(key, None)
        out.append(merged)
    return out


@app.post("/projects/{project_id}/findings/commit")
def commit_candidates(project_id: int, body: CommitIn, user: User = Depends(get_current_user)):
    """Bulk-commit candidates in one transaction.

    Exact duplicates already in the project (title + host + url + parameter) are
    skipped. With merge on, a candidate for an issue the project already holds is
    folded into that finding as new instances instead of becoming a second
    finding, so a later scan that finds the same weakness on another host extends
    the existing item rather than duplicating it.
    """
    existing = _project_findings(user, project_id)
    existing_keys = {_dupe_key(e) for e in existing}
    by_group = {}
    for e in existing:
        by_group.setdefault(finding_merge.group_key(e), e)

    candidates = finding_merge.group(body.candidates) if body.merge else list(body.candidates)
    to_create, updates = [], {}
    skipped = merged_into = 0
    for c in candidates:
        if _dupe_key(c) in existing_keys and len(finding_merge.instances_of(c)) <= 1:
            skipped += 1
            continue
        target = by_group.get(finding_merge.group_key(c)) if body.merge else None
        if target is not None:
            fields, added = finding_merge.absorb(target, c)
            if not added:
                skipped += 1
                continue
            target.update(fields)                 # later candidates see the union
            updates[target["id"]] = fields
            merged_into += added
            continue
        to_create.append((_strip_annotations(_with_intake(c)), _engine_note(c)))
        existing_keys.add(_dupe_key(c))
        if body.merge:
            by_group.setdefault(finding_merge.group_key(c), c)

    ids = store.create_findings(user.id, project_id, to_create, actor=_actor(user)) or []
    for fid, fields in updates.items():
        store.update_finding(user.id, fid, fields, actor=_actor(user))
    if any(cve_enrich.extract_cves(c) for c in candidates):
        exploit_watch.check_soon(project_id)
    return {"committed": len(ids), "skipped": skipped, "merged": merged_into,
            "updated": len(updates)}


@app.post("/findings/merge")
def merge_findings(body: MergeIn, user: User = Depends(get_current_user)):
    """Merge stored findings into the first selected one.

    The kept finding takes every instance and the highest severity; the others are
    deleted, each with an audit event naming where it went. Findings must belong
    to one project -- merging across engagements would mix clients.
    """
    ids = list(dict.fromkeys(body.ids))
    if len(ids) < 2:
        raise HTTPException(status_code=400, detail="Select at least two findings to merge.")
    rows = [store.get_finding(user.id, i) for i in ids]
    if any(r is None for r in rows):
        raise HTTPException(status_code=404, detail="One or more findings were not found.")
    if len({r["project_id"] for r in rows}) > 1:
        raise HTTPException(status_code=400, detail="Findings from different projects cannot be merged.")
    keep = rows[0]
    merged = finding_merge.merge(rows)
    fields = {k: merged.get(k) for k in finding_merge.INSTANCE_FIELDS + (
        "instances", "severity", "additional_remarks", "description", "impact", "remediation",
        "references_data", "steps", "scenario")}
    store.update_finding(user.id, keep["id"], fields, actor=_actor(user))
    for r in rows[1:]:
        store.record_event(user.id, r["id"], r["project_id"], actor=_actor(user), action="merged",
                           field="merged_into", new_value=str(keep["id"]),
                           rationale=f"merged into finding {keep['id']}")
        store.delete_finding(user.id, r["id"], actor=_actor(user))
    return {"id": keep["id"], "merged": len(rows) - 1,
            "instances": len(finding_merge.instances_of(merged))}


@app.patch("/findings/{finding_id}")
def update_finding(finding_id: int, body: FindingIn, user: User = Depends(get_current_user)):
    if not store.update_finding(user.id, finding_id, _strip_annotations(body.data), actor=_actor(user)):
        raise HTTPException(status_code=404, detail="Finding not found")
    return {"ok": True}


@app.delete("/findings/{finding_id}")
def delete_finding(finding_id: int, user: User = Depends(get_current_user)):
    if not store.delete_finding(user.id, finding_id, actor=_actor(user)):
        raise HTTPException(status_code=404, detail="Finding not found")
    return {"ok": True}


class BulkIdsIn(BaseModel):
    ids: List[int]


@app.post("/findings/bulk-delete")
def bulk_delete_findings(body: BulkIdsIn, user: User = Depends(get_current_user)):
    """Delete several findings in one call.

    Each deletion goes through the same owner-scoped, audited path as the single
    delete, so ids belonging to another account are simply not found rather than
    being refused loudly -- there is no oracle here for probing which ids exist.
    """
    deleted, missing = 0, 0
    for fid in body.ids[:500]:
        if store.delete_finding(user.id, int(fid), actor=_actor(user)):
            deleted += 1
        else:
            missing += 1
    return {"deleted": deleted, "missing": missing}


@app.post("/findings/{finding_id}/retest")
def retest_finding(finding_id: int, body: RetestIn, user: User = Depends(get_current_user)):
    ok = store.set_retest_result(
        user.id, finding_id, body.retest_status, body.retester,
        body.retest_date, body.retest_evidence, body.note,
        actor=_actor(user),
    )
    if not ok:
        raise HTTPException(status_code=404, detail="Finding not found")
    return {"ok": True}


# --- Access matrix ---------------------------------------------------------------
def _matrix(user: User, project_id: int) -> dict:
    roles = store.access_roles(user.id, project_id)
    if not roles:
        _require_project(user, project_id)
        return {"roles": [], "rows": [], "counts": {}}
    return access_matrix.build(roles, store.access_cells(user.id, project_id), store.access_policies(user.id, project_id))


@app.get("/projects/{project_id}/access")
def access_view(project_id: int, user: User = Depends(get_current_user)):
    return _matrix(user, project_id)


@app.post("/projects/{project_id}/access/capture")
async def access_capture(project_id: int, name: str = Form(...), level: str = Form(...), text: str = Form(""),
                         files: List[UploadFile] = File(default=[]), user: User = Depends(get_current_user)):
    """Add what one account received, from Burp "Save items", a HAR, or pasted text."""
    name = re.sub(r"\s+", " ", name).strip()
    if not name or len(name) > 40 or "---" in name:
        raise HTTPException(status_code=400, detail="Give the account a name of up to 40 characters, for example Admin.")
    if level not in access_matrix.LEVELS:
        raise HTTPException(status_code=400, detail="Choose what kind of account this is.")
    data = [(f.filename or "file", await f.read(access_matrix.MAX_FILE + 1)) for f in files[:10]]
    if text.strip():
        data.append(("The pasted text", text.encode("utf-8")))
    if not data:
        raise HTTPException(status_code=400, detail="Add a file or paste the requests with their responses.")

    def work():
        _require_project(user, project_id)
        roles = store.access_roles(user.id, project_id)
        if len(roles) >= access_matrix.MAX_ROLES and name not in {r["name"] for r in roles}:
            raise HTTPException(status_code=400, detail=f"Up to {access_matrix.MAX_ROLES} accounts can be compared.")
        exchanges = [e for n, d in data for e in access_matrix.read_capture(n, d)]
        cells, skipped = access_matrix.collect(exchanges, name)
        if not cells:
            raise access_matrix.BadCapture("Only images, scripts and styles were in there. Save the page and API requests.")
        store.save_access_capture(user.id, project_id, name, level, cells)
        return {"added": len(cells), "skipped": skipped, **_matrix(user, project_id)}

    try:
        # Reading a large capture takes seconds, and this route is async for the upload.
        return await run_in_threadpool(work)
    except access_matrix.BadCapture as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.delete("/projects/{project_id}/access/roles/{role_id}")
def access_remove(project_id: int, role_id: int, user: User = Depends(get_current_user)):
    if not store.delete_access_role(user.id, project_id, role_id):
        raise HTTPException(status_code=404, detail="Account not found")
    return _matrix(user, project_id)


class AccessPolicyIn(BaseModel):
    rows: List[str]
    policy: str = ""


@app.post("/projects/{project_id}/access/policy")
def access_policy(project_id: int, body: AccessPolicyIn, user: User = Depends(get_current_user)):
    """Say who some requests are meant for. Empty takes the mark off."""
    _require_project(user, project_id)
    if not access_matrix.valid_policy(body.policy, store.access_roles(user.id, project_id)):
        raise HTTPException(status_code=400, detail="That is not one of the accounts in this matrix.")
    store.set_access_policy(user.id, project_id, [r[:32] for r in body.rows[:access_matrix.MAX_ROWS * 3]], body.policy)
    return _matrix(user, project_id)


@app.get("/projects/{project_id}/access/rows/{row}")
def access_row(project_id: int, row: str, user: User = Depends(get_current_user)):
    """What each account sent and received on one row."""
    texts = store.access_texts(user.id, project_id, [row])
    if not texts:
        raise HTTPException(status_code=404, detail="Not found")
    return {str(role): {"request": t["request"], "response": t["response"]} for (_, role), t in texts.items()}


@app.post("/projects/{project_id}/access/findings")
def access_findings(project_id: int, user: User = Depends(get_current_user)):
    """Put every proven break on file, one finding per kind with each address in it."""
    matrix = _matrix(user, project_id)
    broken = [r["row"] for r in matrix["rows"] if r["flag"] == "broken"]
    if not broken:
        raise HTTPException(status_code=400, detail="Nothing is proven yet. Mark who a page is meant for first.")
    found = access_matrix.candidates(matrix, store.access_texts(user.id, project_id, broken), store.access_policies(user.id, project_id))
    return commit_candidates(project_id, CommitIn(candidates=_annotate(_group_results(found), set_status=True), merge=True), user)


# --- Retest now ------------------------------------------------------------------
_SENDS_PER_HOUR = 60
_sends: Dict[str, list] = {}
_runs: "OrderedDict[str, dict]" = OrderedDict()
_runs_lock = threading.Lock()


def _allow_sends(user_id: str, wanted: int) -> None:
    """A ceiling per account, so that this can never be used to load a site."""
    now = time.time()
    with _runs_lock:
        recent = [t for t in _sends.get(user_id, []) if now - t < 3600]
        if len(recent) + wanted > _SENDS_PER_HOUR:
            raise HTTPException(status_code=429, detail=f"At most {_SENDS_PER_HOUR} pages are checked per hour. Try again later.")
        _sends[user_id] = recent + [now] * wanted


@app.get("/findings/{finding_id}/retest-now")
def retest_now_preview(finding_id: int, user: User = Depends(get_current_user)):
    """The exact requests Retest now would send. Sends nothing."""
    finding = _held_finding(user, finding_id)
    project = _require_project(user, finding["project_id"])
    return {**retest_now.preview(finding, project.get("scope")), "user_agent": safe_fetch.USER_AGENT}


@app.post("/findings/{finding_id}/retest-now")
def retest_now_run(finding_id: int, user: User = Depends(get_current_user)):
    finding = _held_finding(user, finding_id)
    project = _require_project(user, finding["project_id"])
    plan = retest_now.preview(finding, project.get("scope"))
    if not plan["available"]:
        raise HTTPException(status_code=400, detail=plan["reason"])
    wanted = [r for r in plan["requests"] if r["in_scope"]]
    if not wanted:
        raise HTTPException(status_code=403, detail=f"{plan['out_of_scope'][0]} is not in this project's scope.")
    _allow_sends(user.id, len(wanted))
    outcome, summary, results = retest_now.run(finding, project.get("scope"))
    # Logged whether or not the tester records it: this server contacted a client's
    # site, and that has to be answerable later.
    store.record_event(user.id, finding_id, finding["project_id"], actor=_actor(user), action="retest_sent", field="request",
                       new_value="; ".join(r["url"] for r in results), rationale=f"{outcome}: {summary}")
    run_id = uuid.uuid4().hex
    with _runs_lock:
        _runs[run_id] = {"user": user.id, "finding": finding_id, "at": time.time(), "outcome": outcome,
                         "summary": summary, "results": results}
        while len(_runs) > 200:
            _runs.popitem(last=False)
    return {"run": run_id, "outcome": outcome, "summary": summary, "results": results,
            "records_as": retest_now.retest_status(outcome, finding), "out_of_scope": plan["out_of_scope"]}


class RecordRunIn(BaseModel):
    run: str
    note: str = ""


@app.post("/findings/{finding_id}/retest-now/record")
def retest_now_record(finding_id: int, body: RecordRunIn, user: User = Depends(get_current_user)):
    """Store a run's outcome. Taken from what this server saw, not from the page."""
    with _runs_lock:
        run = _runs.get(body.run)
        usable = run and run["user"] == user.id and run["finding"] == finding_id and time.time() - run["at"] < 3600
        if usable:
            _runs.pop(body.run)      # Once: a second click must not open another round.
    if not usable:
        raise HTTPException(status_code=410, detail="That result is no longer held. Run the retest again.")
    finding = _held_finding(user, finding_id)
    status = retest_now.retest_status(run["outcome"], finding)
    if not status:
        raise HTTPException(status_code=400, detail="This result does not decide anything, so there is nothing to record.")
    note = run["summary"] + (f" {body.note.strip()}" if body.note.strip() else "")
    store.set_retest_result(user.id, finding_id, status, user.email or "", "", retest_now.stored_evidence(run["results"]),
                            note, actor=_actor(user))
    return {"ok": True, "retest_status": status}


@app.get("/findings/{finding_id}/events")
def finding_events(finding_id: int, user: User = Depends(get_current_user)):
    """Audit trail for one finding: every recorded change, oldest first.

    Access is authorized through the finding itself, which is already owner-scoped,
    so one account cannot read another's history.
    """
    if not store.get_finding(user.id, finding_id):
        raise HTTPException(status_code=404, detail="Finding not found")
    events = store.get_finding_events(user.id, finding_id)
    for e in events:
        at = e.get("created_at")
        e["created_at"] = at.isoformat() if hasattr(at, "isoformat") else str(at or "")
    return events


@app.get("/findings/{finding_id}/retest-guide")
def finding_retest_guide(finding_id: int, ai: bool = False,
                         api_key: Optional[str] = None,
                         user: User = Depends(get_current_user)):
    """Finding-specific retest guidance: the exact commands to reproduce and clear
    this finding.

    Derived from the finding on demand rather than stored, so every finding --
    including ones committed before this feature existed -- has a guide, and it
    cannot drift out of step with the finding. Access is authorised through the
    finding itself, which is already owner-scoped.

    The deterministic guide is always returned. `ai=1` additionally asks the review
    lane to refine the prose under a strict no-fabrication constraint; if that is
    unavailable or fails, the deterministic guide is returned unchanged, so the
    endpoint never fails because of the optional AI step.
    """
    finding = store.get_finding(user.id, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    guide = retest_guide.build_guide(finding)
    if ai:
        guide = retest_guide.enrich(finding, guide, _api_key(api_key))
    guide["copy_all"] = retest_guide.copy_all_text(guide)
    return guide


# --- Analyze (background job) ------------------------------------------------
class AnswerIn(BaseModel):
    asset: int = 0
    answers: List[str]
    blanks: Dict[str, str] = {}
    # False reads the answer and says what it shows; True also stores it.
    record: bool = False


def _held_finding(user: User, finding_id: int) -> dict:
    finding = store.get_finding(user.id, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


@app.get("/findings/{finding_id}/next")
def next_step(finding_id: int, user: User = Depends(get_current_user)):
    """The request that would settle a finding still held for review."""
    finding = _held_finding(user, finding_id)
    needs = (_annotate([dict(finding)])[0].get("_verdict") or {}).get("needs", "")
    return next_request.build(finding, needs)


@app.post("/findings/{finding_id}/next")
def next_answer(finding_id: int, body: AnswerIn, user: User = Depends(get_current_user)):
    finding = _held_finding(user, finding_id)
    try:
        reading, fields = next_request.judge(finding, body.asset, body.answers, body.blanks)
    except next_request.BadAnswer as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if body.record:
        # The code decided, on evidence a person collected. Named as the engine's so
        # that the learning page does not count it as someone's opinion.
        actor = f"engine, from {_actor(user)}'s answer" if reading["decides"] else _actor(user)
        store.update_finding(user.id, finding_id, fields, actor=actor)
        store.record_event(user.id, finding_id, finding.get("project_id"), actor=actor, action="answered",
                           field="evidence", rationale=reading["summary"])
    return {**reading, "recorded": body.record}


def _event_sink(job):
    """An event_cb that appends numbered, timestamped events to the job.

    Called from several worker threads at once (parallel extraction and review),
    so appends are serialised. Bounded, so a long run cannot grow it without
    limit."""
    started = time.monotonic()
    lock = threading.Lock()

    def ev(event):
        with lock:
            events = job["events"]
            event = dict(event)
            event["seq"] = len(events)
            event["ms"] = int((time.monotonic() - started) * 1000)
            events.append(event)
            if len(events) > 800:
                del events[:-800]

    return ev


def _operator_context(user_id):
    """The account's adjudicated findings (precedents for the reviewer) and the
    classes it has repeatedly dismissed (priors). Fetched once per job. Either may
    be missing; neither is needed for a run to complete."""
    try:
        history = store.get_findings_by_user(user_id)
    except Exception:
        history = None
    try:
        prior_rows = learning.priors(history or [], store.get_correction_events(user_id))
    except Exception:
        prior_rows = None
    return history, prior_rows


def _run_analyze(jid: str, user_id: str, api_key: str, analysis_type: str, raw_input: str, lanes: dict):
    job = _job(jid)
    try:
        usage_records: List[dict] = []

        def cb(fraction, message):
            job["progress"] = max(0.0, min(1.0, float(fraction)))
            text = str(message)
            job["stage"] = text
            log = job["log"]
            if not log or log[-1] != text:      # collapse repeats
                log.append(text)
                del log[:-400]
                # Persisted on new lines only. Stage messages can arrive
                # milliseconds apart, and a write per progress tick would cost
                # more than the analysis it is recording.
                store.save_job(job)

        ev = _event_sink(job)
        meta: dict = {}
        history, prior_rows = _operator_context(user_id)
        # Lane overrides are thread-local, so this job's provider/model choice
        # cannot bleed into any other user's concurrent job.
        with gemini_client.lane_config(lanes):
            findings = gemini_client.analyze_vapt_data(
                api_key, analysis_type, raw_input, usage_sink=usage_records, progress_cb=cb,
                event_cb=ev, meta_sink=meta, history=history, prior_rows=prior_rows,
                record=triage_engine.StoreRecord(store, user_id),
            )
        job["meta"] = meta
        try:
            store.record_usage_batch(user_id, usage_records)
        except Exception:
            pass
        job["result"] = _annotate(_group_results(findings), set_status=True)
        job["status"] = "done"
        job["progress"] = 1.0
        job["stage"] = "Complete"
    except Exception as exc:
        job["status"] = "error"
        job["error"] = str(exc)
    finally:
        job["done"] = True
        # The final write is what makes the run recoverable: without it a restart
        # leaves the row saying "running" forever.
        store.save_job(job)


@app.get("/projects/{project_id}/retest")
def retest_campaign(project_id: int, round: Optional[int] = None,
                    user: User = Depends(get_current_user)):
    """The state of a retest round for this project.

    A campaign is derived from the retest data already on each finding rather than
    stored separately, so it cannot drift out of step with the findings it
    describes.
    """
    findings = _project_findings(user, project_id)
    state = retest_mod.campaign(findings, round)
    state["delta"] = retest_mod.delta_report(findings, round)
    state["candidates"] = [
        {"id": f.get("id"), "title": f.get("title"), "severity": f.get("severity"),
         "status": f.get("status"), "affected_url": f.get("affected_url")}
        for f in retest_mod.candidates(findings)
    ]
    state["outcomes"] = retest_mod.OUTCOMES
    return state


@app.get("/projects/{project_id}/attack")
def attack_coverage(project_id: int, user: User = Depends(get_current_user)):
    """MITRE ATT&CK coverage for this project, grouped by tactic."""
    findings = _annotate(_project_findings(user, project_id))
    return attack_map.coverage(findings)


@app.get("/learning")
def learning_summary(user: User = Depends(get_current_user)):
    """What the system has learned from being corrected.

    Nothing here trains a model. It reads decisions the operator already made and
    reports two things: whether the verdict engine's confidence means what it
    says, and which finding classes have been dismissed often enough that
    re-reviewing them is waste.
    """
    findings = _annotate(store.get_findings_by_user(user.id))
    events = store.get_correction_events(user.id)
    rows = learning.priors(findings, events)
    for r in rows:
        # Fingerprints are internal; a UI showing one would be noise.
        r.pop("fingerprint", None)
    return {
        "calibration": learning.calibration(findings, events),
        "priors": rows,
        # Which finding classes no verifier claims: a ranked list of what to build
        # next, produced by the system rather than guessed at.
        "gaps": learning.verifier_gaps(findings),
        # How much history the reviewer has to draw on. Reported so the feature is
        # honest about being weak early rather than silently doing nothing.
        "precedents": precedent.precedent_stats(findings),
        "findings_considered": len(findings),
        # Each review model's standing on known-answer checks, and whether the
        # engine currently lets its opinions decide anything.
        "reviewers": _reviewer_records(user.id),
    }


def _reviewer_records(user_id):
    try:
        rows = store.list_calibration(user_id)
    except Exception:
        return []
    out = []
    for r in rows:
        passed, total = int(r.get("passed") or 0), int(r.get("total") or 0)
        rate = passed / total if total else 0.0
        if total < triage_engine.RECORD_MIN_CHECKS:
            standing = "warming up"
        elif rate >= triage_engine.RECORD_BAR:
            standing = "trusted"
        else:
            standing = "not trusted"
        updated = r.get("updated_at")
        out.append({"model": r.get("model"), "passed": passed, "total": total, "rate": round(rate, 3),
                    "standing": standing, "bar": triage_engine.RECORD_BAR, "min_checks": triage_engine.RECORD_MIN_CHECKS,
                    "updated_at": updated.isoformat() if hasattr(updated, "isoformat") else updated})
    return out


@app.get("/jobs")
def job_history(user: User = Depends(get_current_user)):
    """Recent runs for this account.

    Persisted state gives the analyses a history, which is the more useful half of
    making them durable: LLM usage was already recorded but could not be attributed
    to a particular run.
    """
    rows = store.list_jobs(user.id)
    for r in rows:
        for key in ("created_at", "finished_at"):
            at = r.get(key)
            r[key] = at.isoformat() if hasattr(at, "isoformat") else (str(at) if at else None)
    return rows


@app.post("/analyze")
def analyze(body: AnalyzeIn, user: User = Depends(get_current_user)):
    key = _api_key(body.api_key)
    if not key:
        raise HTTPException(status_code=400, detail="No LLM API key configured")
    lanes = _lanes(body.lane_config)

    # Checked before the quota is touched, so turning input away costs the user
    # nothing: no model calls, and no demo run consumed.
    verdict = input_guard.assess_input(body.raw_input)
    if not verdict["ok"]:
        raise HTTPException(
            status_code=422,
            detail={"error": "not_security_evidence", "message": verdict["reason"], "chars": verdict["chars"]},
        )

    _enforce_demo_limit(user.id, "analyze", body.api_key, lanes)
    jid = _new_job(user.id)
    threading.Thread(
        target=_run_analyze,
        args=(jid, user.id, key, body.analysis_type, body.raw_input, lanes),
        daemon=True,
    ).start()
    return {"job_id": jid}


# --- Scanner import ----------------------------------------------------------
class GuardIn(BaseModel):
    raw_input: str = ""


@app.post("/llm/precheck")
def precheck(body: GuardIn, user: User = Depends(get_current_user)):
    """Whether input would be accepted for analysis, without running any.

    Free to call: it is pure pattern matching, so the interface can warn before a
    user presses the button rather than after.
    """
    verdict = input_guard.assess_input(body.raw_input)
    # The sensor sweep is pure code too, so the analyzer can mark leads on the
    # evidence while it is being pasted. Bounded: a precheck is called on every
    # pause in typing, and a sweep over megabytes is not a precheck.
    if body.raw_input and len(body.raw_input) <= 400_000:
        try:
            verdict["sweep"] = sensors.sweep(body.raw_input)
        except Exception:
            pass
    return verdict


@app.post("/scan/parse")
async def scan_parse(
    files: List[UploadFile] = File(...),
    project_id: Optional[int] = Form(default=None),
    user: User = Depends(get_current_user),
):
    all_candidates: List[dict] = []
    per_file: List[dict] = []
    warnings: List[str] = []
    for uf in files:
        data = await uf.read()
        try:
            fmt, cands, warns = scan_import.detect_and_parse(uf.filename, data)
        except Exception as exc:
            fmt, cands, warns = "Error", [], [f"parser error: {exc}"]
        per_file.append({"file": uf.filename, "format": fmt, "count": len(cands)})
        warnings.extend(f"{uf.filename}: {w}" for w in warns)
        all_candidates.extend(cands)

    deduped, removed = scan_import.dedupe(all_candidates)
    instance_count = len(deduped)
    # One finding per issue, with each affected URL/host kept as an instance.
    # Also halves (or better) the reviewer calls a triage run makes.
    deduped = finding_merge.group(deduped)
    deduped = scan_import.sort_candidates(deduped)
    for i, c in enumerate(deduped):
        c["_uid"] = f"scan_{i}"
        exploit_watch.attach([c])
        c["_risk"] = risk_map.compute_risk_priority(c)["priority"]

    # Compared against what the project already holds. Without this a rescan
    # produces an entirely new set of findings and nobody can answer the questions
    # a programme is actually run on: what is new, what came back, what is finally
    # gone. Identity deliberately ignores severity, so a re-rated finding keeps its
    # history at the moment it gets worse rather than losing it.
    delta = None
    absent = []
    if project_id:
        try:
            _require_project(user, project_id)
            existing = store.get_findings_by_project(user.id, project_id)
            deduped, absent, delta = finding_identity.classify(deduped, existing)
        except HTTPException:
            raise
        except Exception:
            # A comparison failure must not cost the user their parsed scan.
            delta, absent = None, []

    # Priors: classes this operator has repeatedly dismissed arrive already
    # carrying that history. Nothing is hidden -- the candidate still appears and
    # is still committable -- but the caller can now skip an expensive review for
    # a class it has been told about three or more times.
    savings = None
    try:
        prior_rows = learning.priors(
            store.get_findings_by_user(user.id), store.get_correction_events(user.id)
        )
        if prior_rows:
            deduped, _ = learning.apply_priors(deduped, prior_rows)
            savings = learning.review_savings(deduped)
    except Exception:
        # A prior is an optimisation. Losing it must not cost the user their scan.
        savings = None

    return {
        "candidates": deduped, "removed": removed, "per_file": per_file,
        "warnings": warnings, "summary": scan_import.summarize(deduped),
        "instance_count": instance_count,
        "delta": delta,
        "prior_savings": savings,
        # Open findings the scan did not report. Never closed automatically: the
        # scan may simply not have covered them, and a tool that silently marks
        # findings fixed is worse than one that says nothing.
        "absent": [
            {"id": a.get("id"), "title": a.get("title"), "severity": a.get("severity"),
             "status": a.get("status"), "affected_url": a.get("affected_url")}
            for a in absent
        ],
    }


# --- Triage (background job) -------------------------------------------------
def _run_triage(jid: str, user_id: str, api_key: str, candidates: List[dict], lanes: dict):
    job = _job(jid)
    try:
        usage_records: List[dict] = []

        def cb(fraction, message):
            job["progress"] = max(0.0, min(1.0, float(fraction)))
            text = str(message)
            job["stage"] = text
            log = job["log"]
            if not log or log[-1] != text:      # collapse repeats
                log.append(text)
                del log[:-400]
                # Persisted on new lines only. Stage messages can arrive
                # milliseconds apart, and a write per progress tick would cost
                # more than the analysis it is recording.
                store.save_job(job)

        history, prior_rows = _operator_context(user_id)
        with gemini_client.lane_config(lanes):
            result = gemini_client.triage_findings(
                api_key, candidates, usage_sink=usage_records, progress_cb=cb, history=history,
                event_cb=_event_sink(job), record=triage_engine.StoreRecord(store, user_id),
                prior_rows=prior_rows,
            )
        try:
            store.record_usage_batch(user_id, usage_records)
        except Exception:
            pass
        job["result"] = _annotate(_group_results(result), set_status=True) if isinstance(result, list) else result
        job["status"] = "done"
        job["progress"] = 1.0
        job["stage"] = "Complete"
    except Exception as exc:
        job["status"] = "error"
        job["error"] = str(exc)
    finally:
        job["done"] = True
        # The final write is what makes the run recoverable: without it a restart
        # leaves the row saying "running" forever.
        store.save_job(job)


@app.post("/scan/triage")
def scan_triage(body: TriageIn, user: User = Depends(get_current_user)):
    key = _api_key(body.api_key)
    if not key:
        raise HTTPException(status_code=400, detail="No LLM API key configured")
    lanes = _lanes(body.lane_config)
    _enforce_demo_limit(user.id, "triage", body.api_key, lanes)
    jid = _new_job(user.id)
    threading.Thread(target=_run_triage, args=(jid, user.id, key, body.candidates, lanes), daemon=True).start()
    return {"job_id": jid}


# --- Job status --------------------------------------------------------------
@app.get("/jobs/{job_id}")
def job_status(job_id: str, user: User = Depends(get_current_user)):
    job = _job(job_id)
    if not job or job.get("user_id") != user.id:
        raise HTTPException(status_code=404, detail="Job not found")
    return job


# --- Report export -----------------------------------------------------------
@app.post("/projects/{project_id}/report")
def export_report(project_id: int, body: ReportIn, user: User = Depends(get_current_user)):
    project = _require_project(user, project_id)
    findings = exploit_watch.attach(store.get_findings_by_project(user.id, project_id))

    # An explicit subset lets a report cover, say, only confirmed high-severity
    # findings. Ids are intersected with what the project already returned, so a
    # caller cannot pull another project's findings into their report.
    if body.finding_ids:
        wanted = {int(i) for i in body.finding_ids}
        findings = [f for f in findings if int(f.get("id", 0)) in wanted]
        if not findings:
            raise HTTPException(status_code=400, detail="No findings matched the selection.")

    fmt = (body.fmt or "docx").lower()
    tmp_dir = tempfile.mkdtemp()
    path = os.path.join(tmp_dir, f"report.{fmt}")

    if fmt == "docx":
        exporter.export_to_docx(project, findings, body.exec_summary, body.methodology, path)
        media = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    elif fmt == "pdf":
        exporter.export_to_pdf(project, findings, body.exec_summary, body.methodology, path)
        media = "application/pdf"
    elif fmt == "xlsx":
        exporter.export_to_excel(project, findings, path)
        media = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    elif fmt == "json":
        exporter.export_to_json(project, findings, body.exec_summary, body.methodology, path)
        media = "application/json"
    elif fmt == "html":
        # Annotated first: the HTML report is the only format that shows the
        # deterministic check, and the annotations are added on read rather than
        # stored.
        report_html.export_to_html(project, _annotate(findings), body.exec_summary, body.methodology, path)
        media = "text/html; charset=utf-8"
    else:
        raise HTTPException(status_code=400, detail="Unsupported format")

    safe_name = (project.get("name") or "report").replace("/", "_").replace("\\", "_")
    return FileResponse(path, media_type=media, filename=f"{safe_name}.{fmt}")
