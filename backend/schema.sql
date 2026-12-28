-- VAPT Assistant - Supabase Postgres schema (multi-tenant)
-- Run this once in the Supabase SQL editor. The API also ensures these on startup.

create table if not exists users (
    id         text primary key,          -- Google "sub"
    email      text default '',
    created_at timestamptz default now()
);

create table if not exists projects (
    id              bigserial primary key,
    user_id         text not null references users(id) on delete cascade,
    name            text not null,
    client          text default '',
    scope           text default '',
    tester          text default '',
    start_date      text default '',
    end_date        text default '',
    report_ref      text default 'SECTEST-XXXX',
    reviewer        text default '',
    assessment_type text default 'VAPT',
    environment     text default 'STG',
    created_at      text default ''
);
create index if not exists idx_projects_user on projects(user_id);

create table if not exists findings (
    id                 bigserial primary key,
    project_id         bigint not null references projects(id) on delete cascade,
    title              text default 'Untitled Finding',
    severity           text default 'Medium',
    cwe                text default '',
    cvss               text default '',
    category           text default '',
    status             text default 'Draft',
    environment        text default '',
    affected_host      text default '',
    affected_url       text default '',
    http_method        text default '',
    parameter          text default '',
    owner              text default '',
    description        text default '',
    evidence           text default '',
    evidence_files     text default '',
    impact             text default '',
    scenario           text default '',
    steps              text default '',
    remediation        text default '',
    fp_checks          text default '',
    retest_notes       text default '',
    additional_remarks text default '',
    references_data    text default '',
    retest_status      text default 'Not Retested',
    retest_round       integer default 0,
    retest_date        text default '',
    retester           text default '',
    retest_evidence    text default '',
    retest_history     text default '',
    original_severity  text default '',
    first_found_date   text default '',
    created_at         text default '',
    updated_at         text default ''
);
create index if not exists idx_findings_project on findings(project_id);
-- Merged findings: one entry per affected asset (host, URL, method, parameter, evidence).
alter table findings add column if not exists instances jsonb not null default '[]'::jsonb;

create table if not exists llm_usage (
    id                bigserial primary key,
    user_id           text default '',
    lane              text default '',
    model             text default '',
    prompt_tokens     integer default 0,
    completion_tokens integer default 0,
    total_tokens      integer default 0,
    created_at        timestamptz default now()
);
create index if not exists idx_usage_user on llm_usage(user_id);

-- Each review model's record on known-answer checks, per account (triage_engine).
create table if not exists model_calibration (
    user_id    text not null,
    model      text not null,
    passed     integer default 0,
    total      integer default 0,
    updated_at timestamptz default now(),
    primary key (user_id, model)
);

-- Exploit watch: what is known about each CVE, the alerts raised, and the last run.
CREATE TABLE IF NOT EXISTS cve_watch (
    cve        TEXT PRIMARY KEY,
    kev        BOOLEAN,
    kev_added  TEXT DEFAULT '',
    kev_name   TEXT DEFAULT '',
    ransomware BOOLEAN DEFAULT false,
    epss       REAL,
    percentile REAL,
    checked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS exploit_alerts (
    id         BIGSERIAL PRIMARY KEY,
    user_id    TEXT NOT NULL,
    project_id BIGINT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    cve        TEXT NOT NULL,
    kind       TEXT NOT NULL,
    old_epss   REAL,
    new_epss   REAL,
    created_at TIMESTAMPTZ DEFAULT now(),
    seen_at    TIMESTAMPTZ,
    UNIQUE (project_id, cve, kind)
);
CREATE INDEX IF NOT EXISTS idx_alerts_user ON exploit_alerts(user_id, id DESC);

CREATE TABLE IF NOT EXISTS watch_state (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    claimed_at  TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    catalog     TEXT DEFAULT '',
    error       TEXT DEFAULT ''
);
INSERT INTO watch_state (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS demo_runs (
    id         BIGSERIAL PRIMARY KEY,
    user_id    TEXT DEFAULT '',
    kind       TEXT DEFAULT '',
    created_at TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_demo_user_time ON demo_runs(user_id, created_at);

CREATE TABLE IF NOT EXISTS finding_events (
    id         BIGSERIAL PRIMARY KEY,
    user_id    TEXT NOT NULL,
    project_id INTEGER,
    finding_id INTEGER,
    actor      TEXT DEFAULT '',
    action     TEXT DEFAULT '',
    field      TEXT DEFAULT '',
    old_value  TEXT DEFAULT '',
    new_value  TEXT DEFAULT '',
    rationale  TEXT DEFAULT '',
    created_at TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_events_finding ON finding_events(finding_id, id);
CREATE INDEX IF NOT EXISTS idx_events_user ON finding_events(user_id, id);

CREATE TABLE IF NOT EXISTS jobs (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL,
    project_id  INTEGER,
    kind        TEXT DEFAULT '',
    status      TEXT DEFAULT 'running',
    progress    REAL DEFAULT 0,
    stage       TEXT DEFAULT '',
    log         TEXT DEFAULT '',
    result      TEXT DEFAULT '',
    error       TEXT DEFAULT '',
    finding_count INTEGER DEFAULT 0,
    total_tokens  INTEGER DEFAULT 0,
    created_at  TIMESTAMPTZ DEFAULT now(),
    finished_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_jobs_user ON jobs(user_id, created_at DESC);

-- The access matrix.
CREATE TABLE IF NOT EXISTS access_roles (
    id         BIGSERIAL PRIMARY KEY,
    project_id BIGINT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    level      TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT now(),
    UNIQUE (project_id, name)
);

CREATE TABLE IF NOT EXISTS access_cells (
    role_id  BIGINT NOT NULL REFERENCES access_roles(id) ON DELETE CASCADE,
    row_key  TEXT NOT NULL,
    facts    JSONB NOT NULL,
    request  TEXT DEFAULT '',
    response TEXT DEFAULT '',
    PRIMARY KEY (role_id, row_key)
);

CREATE TABLE IF NOT EXISTS access_policy (
    project_id BIGINT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    row_key    TEXT NOT NULL,
    policy     TEXT NOT NULL,
    PRIMARY KEY (project_id, row_key)
);

-- Row level security -----------------------------------------------------------
-- Supabase exposes every public-schema table through PostgREST, reachable with the
-- anon key. That key is public by design, so with RLS off anyone holding it can
-- read and write application data directly, bypassing the API along with its token
-- verification, per-user scoping and audit trail.
--
-- RLS is enabled with NO policies. No policy means no row is visible to the roles
-- PostgREST uses, which closes that path. The application connects as a role that
-- bypasses RLS and is unaffected.
--
-- Confirm before running, or every query will silently return nothing:
--   SELECT current_user, rolbypassrls, rolsuper FROM pg_roles WHERE rolname = current_user;

ALTER TABLE users          ENABLE ROW LEVEL SECURITY;
ALTER TABLE projects       ENABLE ROW LEVEL SECURITY;
ALTER TABLE findings       ENABLE ROW LEVEL SECURITY;
ALTER TABLE llm_usage      ENABLE ROW LEVEL SECURITY;
ALTER TABLE demo_runs      ENABLE ROW LEVEL SECURITY;
ALTER TABLE finding_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE jobs           ENABLE ROW LEVEL SECURITY;
ALTER TABLE model_calibration ENABLE ROW LEVEL SECURITY;
ALTER TABLE cve_watch ENABLE ROW LEVEL SECURITY;
ALTER TABLE exploit_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE watch_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE access_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE access_cells ENABLE ROW LEVEL SECURITY;
ALTER TABLE access_policy ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON users          FROM anon, authenticated;
REVOKE ALL ON projects       FROM anon, authenticated;
REVOKE ALL ON findings       FROM anon, authenticated;
REVOKE ALL ON llm_usage      FROM anon, authenticated;
REVOKE ALL ON demo_runs      FROM anon, authenticated;
REVOKE ALL ON finding_events FROM anon, authenticated;
REVOKE ALL ON jobs           FROM anon, authenticated;
REVOKE ALL ON model_calibration FROM anon, authenticated;
REVOKE ALL ON cve_watch FROM anon, authenticated;
REVOKE ALL ON exploit_alerts FROM anon, authenticated;
REVOKE ALL ON watch_state FROM anon, authenticated;
REVOKE ALL ON access_roles FROM anon, authenticated;
REVOKE ALL ON access_cells FROM anon, authenticated;
REVOKE ALL ON access_policy FROM anon, authenticated;
