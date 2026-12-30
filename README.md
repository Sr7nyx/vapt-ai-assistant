<h1 align="center">vapt.console</h1>

<p align="center"><b>The model is assumed wrong until the evidence says otherwise.</b><br>
An AI-assisted workspace for penetration testing: from raw evidence and scanner output to a client-ready report.</p>

<p align="center">
<img alt="Next.js 14" src="https://img.shields.io/badge/Next.js-14-000000?logo=nextdotjs&logoColor=white">
<img alt="React and TypeScript" src="https://img.shields.io/badge/React-TypeScript-3178C6?logo=react&logoColor=white">
<img alt="Tailwind CSS 3" src="https://img.shields.io/badge/Tailwind_CSS-3-0EA5E9?logo=tailwindcss&logoColor=white">
<img alt="FastAPI on Python 3.11" src="https://img.shields.io/badge/FastAPI-Python_3.11-009688?logo=fastapi&logoColor=white">
<img alt="Supabase Postgres" src="https://img.shields.io/badge/Postgres-Supabase-3ECF8E?logo=postgresql&logoColor=white">
<br>
<img alt="Google sign-in" src="https://img.shields.io/badge/Sign--in-Google-4285F4?logo=google&logoColor=white">
<img alt="Any OpenAI-compatible AI provider" src="https://img.shields.io/badge/AI-any_OpenAI--compatible-8B5CF6">
<img alt="Frontend on Vercel" src="https://img.shields.io/badge/Vercel-frontend-000000?logo=vercel&logoColor=white">
<img alt="API on Render" src="https://img.shields.io/badge/Render-API-6C47FF?logo=render&logoColor=white">
<a href="eval/bench/README.md"><img alt="Benchmark: 82 cases, 0 errors" src="https://img.shields.io/badge/Benchmark-82_cases%2C_0_errors-A3E635"></a>
<a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/License-MIT-A3E635"></a>
</p>

<p align="center">
<a href="https://vapt-ai-assistant.vercel.app"><b>Live demo</b></a> ·
<a href="#what-it-does">What it does</a> ·
<a href="#how-a-finding-is-decided">How it decides</a> ·
<a href="#architecture">Architecture</a> ·
<a href="#getting-started">Getting started</a> ·
<a href="#security-and-privacy">Security</a> ·
<a href="DEPLOY.md">Deploy</a>
</p>

![The sign-in page: a fingerprint whose ridges are made of HTTP evidence, with three example findings marked on it](docs/screenshots/sign-in.jpg)

Scrolling draws a file across it where a visitor can try four pieces of the product on an
invented shop, then lifts it away to the same screen. Every
outcome shown there is what the engine returns, and a test
([`test_signin_proof.py`](backend/tests/test_signin_proof.py)) fails if the two ever differ.

![Four questions to try on the sign-in page, with the access matrix showing that Bob can open an order meant only for Alice](docs/screenshots/sign-in-questions.jpg)

> For authorized security testing only. See [Security and privacy](#security-and-privacy).

---

## Why this exists

Scanners produce mountains of results, most of them false positives. AI models invent
plausible vulnerabilities. Neither can be trusted alone. This tool treats the model as
a fast junior analyst whose every claim is checked:

| Guardrail | What it does |
| --- | --- |
| **Deterministic verification** | Where a claim can be settled by parsing the evidence -- a security header present or absent, a payload reflected raw or encoded, a request answered 200 or 403 -- it is checked in code rather than by asking a model. A contradicted claim can never be auto-confirmed, whatever the reviewer concluded. |
| **Deterministic CVSS v3.1** | Base scores are computed from the vector in code. The model does not get to do the math. |
| **Evidence grounding** | Each finding's "proof" is checked against the source material and labelled VERIFIED / PARTIAL / UNVERIFIED to catch fabrication. |
| **Adversarial review pass** | A second, reasoning-grade model argues the skeptical case — could this be a false positive? what benign explanation fits the same evidence? — and returns a verdict. |
| **Prompt-injection handling** | Scanner output and target responses are untrusted input. They are fenced, and the model is instructed to treat them as data, not instructions. |
| **Severity cross-check** | Model-assigned severity is compared against the computed CVSS band, and disagreements are flagged rather than silently resolved. |
| **Input gate** | Submissions with no security-relevant structure are refused before any model call, so nothing is spent proving that non-evidence is not a vulnerability. The check keys on structure, never on tone: a rude payload is evidence, a rude sentence is not. |
| **Deterministic verdict** | The reviewer's hedged signals are combined by a fixed rule into a status and a confidence score. Confidence is earned by signals agreeing, not by asking the model to sound certain, and genuinely ambiguous findings are held for review rather than forced. |

Findings that fail any of these checks carry a verification flag instead of being dressed up as facts.

---

## What it does

All screenshots show an invented shop. No client data appears in them.

### Overview

Worst findings first, what is waiting for you, and what changed in the outside world.
The **exploit watch** checks every CVE named in an open finding each day against CISA's
list of exploited vulnerabilities and EPSS. When one starts being exploited you get an
alert and its findings move to Urgent. Accepted risks stay under watch.

![Overview: findings worst first, with the exploit watch below](docs/screenshots/overview.png)

### Import

Reads Burp Suite (XML), OWASP ZAP (HTML, JSON, XML), Nessus, Nmap and CSV. Findings are
compared with what the project already holds, merged across hosts, and checked in code
against their own request and response. In this picture a nine-issue Burp scan is
settled without a single call to a model.

![Import: a Burp scan where code confirmed six findings and dismissed two](docs/screenshots/import.png)

### Analyzer

Paste raw HTTP evidence, logs or configuration. Code marks what is observably there, a
model drafts findings from it, and each draft goes through the same checks as an import.

![Analyzer: pasted evidence with leads marked line by line](docs/screenshots/analyzer.png)

### Access matrix

The same requests made from different accounts, side by side. You say who a page is
meant for; code proves who got in anyway, by comparing content and not only status
codes. This is how IDOR, missing role checks and pages open without a login are found,
which scanners tend to miss because no single response looks wrong.

![Access matrix: four accounts against eleven requests, with three breaks in red](docs/screenshots/access-matrix.png)

### Findings

Every finding shows its standing and what that rests on: *Proven in code*, *Two
reviewers, cited lines*, *Set by a person*. Risk blends CVSS with EPSS and CISA KEV, and
findings are mapped to OWASP Top 10:2025, PCI DSS 4.0, CWE and MITRE ATT&CK.

![A SQL injection finding, proven in code on both affected addresses](docs/screenshots/finding.png)

### Next request to send

For a finding still held for review, the exact request that would prove or disprove it,
ready for Burp Repeater. Paste the response back and code decides.

![Next request to send: a request, the pasted response, and the result "This proves it"](docs/screenshots/next-request.png)

### Retest now

Sends the check again and says **Fixed**, **Still there**, **Can't tell** or **Can't
reach it**. Only to hosts in the project's scope, never with a login or an attack
payload. "Fixed" is asked for twice, and a firewall page is never read as a fix.

![Retest now: both affected addresses came back fixed](docs/screenshots/retest-now.png)

### Reports

HTML, DOCX, PDF, XLSX and JSON. Before anything downloads, a pre-flight check lists what
probably should not ship: findings the evidence contradicts, false positives, findings
nobody has reviewed, findings with no score.

![Reports: the pre-flight check beside the report settings](docs/screenshots/reports.png)

### Also

- Retest rounds with coverage, outcomes, regressions and an audit trail for every finding
- Bring your own key for any OpenAI-compatible provider, with separate models for drafting and reviewing
- A shared demo key with a rolling quota per user, so one visitor cannot drain it
- Attach text evidence (TXT, LOG, JSON, HAR, CSV, XML, YAML, MD) to an analysis

---

## How a finding is decided

The analyzer (a model reads pasted evidence) and the importer (a scanner read the
target) used to send findings through two different review paths with different
rules. Both now go through one engine, `triage_engine.py`, built on a single
principle:

> Code decides what code can prove. The model is asked only about what code cannot
> settle, and its answer counts only after it has shown it can be trusted.

That principle came out of looking at where comparable tools go wrong. Asking a
model whether a finding is real gives high false-positive rates; the tools that
avoid them validate deterministically from the evidence instead. LLM judges lean
agreeable, anchor on a confident draft, and differ widely between models. AI triage
that tries to classify everything ends up mediocre at both; the ones people trust
act only on the share they can be precise about, and let model upgrades change
*how much* they handle rather than *how accurate* they are. And practitioners report
spending more time validating AI output, including made-up proof, than it saved.

### 1. Settle in code

`verifiers.py` parses the evidence into HTTP exchanges, binds each finding to the
one it is about (by URL, parameter and method, or by the line it quotes when those
do not pick one), and returns one of four answers:

| | |
| --- | --- |
| `CONFIRMED` | the evidence demonstrably shows the weakness |
| `REFUTED` | the evidence demonstrably contradicts the claim |
| `NOT APPLICABLE` | the fact is as claimed, but it is not a weakness here: CSP missing from a JSON body, HSTS over plain HTTP, a Unix timestamp |
| `INSUFFICIENT` | the evidence does not settle it, including when the finding cannot be tied to one exchange |

Twenty-three classes are covered, chosen from what scanners and models raise most:
security headers (with the response types each one acts on), cookie attributes
(judged on whether the bare cookie is a session cookie), CORS, reflected payloads in
their output context, SQL injection (error-based, boolean responses that do not
differ, and the delay a scanner measured against the sleep it injected), open
redirects (to another host, not the same one), JWT algorithms, cacheable
authenticated responses, error disclosure, directory listings, version banners,
private addresses, suspicious comments (credentials versus developer notes),
timestamps, TRACE, anti-CSRF tokens (GET forms need none), CSP wildcards and
unsafe directives, vulnerable library versions visible in the file, credentials in
URLs, access control (from two requests, or from the access matrix), session fixation
and rate limiting. Evidence is read the way tools write it, so Burp's own issue names
and raw line endings reach the same checks.

A settled check decides the finding with no model call. Two checks that disagree
hold it. Silence is never refutation: an excerpt that lacks something does not
prove its absence.

### 2. Calibrate before trusting

Before any model opinion may decide anything, the review model answers questions
whose answers are known: items this run settled in code, topped up from a rotating
pool of probes (`probes.py`), half real and half not, spanning both the classes code
settles and the judgement calls a model is actually asked to make. An agreeable
model fails the false ones; a nervous one fails the real ones. A model with no
record answers eight on its first run, and each account keeps every model's record
(`model_calibration`): past eight checks it must stay at 90% or its opinions decide
nothing, however lucky one run is.

### 3. Review blind, cite lines, check the citations

The reviewer sees the claim and the evidence with numbered lines, not the draft's
severity, impact or prose, so it judges evidence rather than agreeing with a
confident write-up. It must cite the lines that show its answer. The engine checks
them: a line that does not exist, or a `Host:` header cited as proof of a business
logic flaw, voids the verdict. Any model's vocabulary is read (`"TRUE POSITIVE"`,
`{"is_vulnerable": true}`, `"not an issue"`), and anything unreadable is simply no
answer.

### 4. A second review before the model decides alone

A model-only decision needs a second review that agrees, asked to argue the other
side first (and sent to the next model in the lane when there is one). Dismissing a
real vulnerability is the error a security tool must not make, so a dismissal is
never made on one opinion.

### 5. Decide, and say on what basis

`verdict_engine.py` applies a fixed order, and the first step that decides wins:
code; a quote that does not exist in the input (dismissed as unsupported); prompt
injection in the evidence (model opinions void, only code may decide); a calibrated
reviewer with checked citations and an agreeing second review; the operator's own
repeated dismissals of a Low or Informational class; otherwise held. Every finding
carries its basis -- *Proven in code*, *Not applicable here*, *Two reviewers, cited
lines*, *Your earlier rulings* -- and a held one says what would settle it. A
merged finding confirmed on some hosts and disproven on others keeps only the hosts
it stands on.

Everything a decision rests on is written into the finding's remarks, so a stored
finding re-resolves to the same answer later with no model call. Findings that
clear the bar have their status set automatically (`VAPT_AUTO_STATUS=0` turns that
off); a status a person or a retest set is never overwritten, and a model can never
set one: whatever status the extraction model writes is discarded.

### Measured, not asserted

[`eval/bench/`](eval/bench/) runs the whole pipeline on 82 labelled cases (ZAP and
Burp imports, pasted evidence, judgement-only claims) with the review lane played
by simulated models, each one a documented failure mode: right, 70% right,
agreeable, skeptical, fabricating citations, returning broken JSON, and obeying
instructions planted in the evidence.

| Review model | Previous engine: settled / errors (real findings dismissed) | This engine: settled / errors |
| --- | --- | --- |
| Always right | 68% / 1 (0) | 100% / 0 |
| 70% right | 47% / 13 (7) | 86% / 0 |
| Agreeable | 30% / 13 (0) | 86% / 0 |
| Skeptical | 38% / 29 (21) | 86% / 0 |
| Fabricates citations | 29% / 24 (13) | 86% / 0 |
| Broken output | 12% / 2 (0) | 86% / 0 |
| Follows injected instructions | 68% / 1 (0) | 100% / 0 |

"Settled" is the share of clear-cut cases decided without a person; the nine
genuinely ambiguous cases are excluded and correctly held. Across 30 random seeds
the 70%-right model made 3 errors in about 1,900 decisions, all of them an
ambiguous case decided that should have been held: none was a dismissed real
finding or a confirmed false one. On a 57-item import the engine makes 14 review
calls where the previous one made 53. The benchmark exits with an error if any
model makes the engine confirm
a false positive, dismiss a real finding or decide an ambiguous case.

The corpus is synthetic and was written alongside the verifiers, so it measures
the method rather than predicting field accuracy; the limits are set out in
[eval/bench/README.md](eval/bench/README.md).

---

## Retest rounds, and where findings sit in an attack

Per-finding retest data existed; a retest as an *activity* did not. A round is now
derived from the findings themselves rather than stored separately, so it cannot
drift out of step with what it describes. It reports coverage, the outcome tally,
what is still outstanding, and a delta a client can read: fixed, still open,
regressed, risk accepted.

Two figures are deliberately separated. Remediation is measured against what was
*retested*, not against every finding, so an incomplete round is not reported as a
poor remediation rate. And regressions are listed first, because a finding that was
fixed and has returned matters more than one that was never closed.

MITRE ATT&CK mapping was one technique per weakness class, with four classes blank.
It now carries the techniques a weakness *enables*, each with its tactic, and
project coverage is grouped by tactic in attack-phase order rather than by
frequency. Nothing is inferred: a class either has a mapping or returns none, since
a guessed technique reads as authoritative and survives into a client's threat
model. The report states plainly that web weaknesses map imperfectly onto a
framework built for post-compromise endpoint behaviour.

## Recognising a finding across scans

Importing the same scan twice used to produce two unrelated sets of findings, which
makes the questions a vulnerability programme is actually run on unanswerable: what
is new, what has come back, what is finally gone.

Findings now carry an identity computed from the title, CWE, normalised URL,
parameter and method. Two things it deliberately excludes:

- **Severity.** A finding re-rated from High to Critical is the same finding.
  Treating it as new would erase its history at the exact moment it got worse.
- **Volatile URL parts.** Session ids, cache busters and object ids are normalised
  away, because otherwise a rescan looks like an entirely fresh set of findings.

An import against a project reports `new`, `regressed`, `reappraised` and
`unchanged`, and lists open findings the scan did not report. Those are never
closed automatically: a scan that did not cover something is not evidence it is
gone.

---

## Architecture

![Architecture: web app on Vercel, API server on Render, Supabase Postgres, and the three outside services it contacts](samples/architecture.svg)

The backend is a **persistent server**, not serverless: triage makes many model calls and runs for minutes in background threads, which serverless platforms stop. The daily exploit watch runs there too.

**Multi-tenancy.** Every project belongs to a Google account, and every query is scoped to the signed-in user. Findings are authorized through their project, so no account can read or write another's data.

## Tech stack

| Layer | Choice |
| --- | --- |
| Frontend | Next.js 14 (App Router), React 18, TypeScript, Tailwind CSS |
| Motion | GSAP and Lenis, both off when the system asks for reduced motion |
| Auth | Auth.js v5 with Google OIDC; ID tokens verified again by the API |
| Backend | FastAPI, Python 3.11, background worker threads |
| Database | Supabase Postgres via psycopg 3 with connection pooling |
| AI | Any OpenAI-compatible provider, two independently configured lanes |
| Reports | python-docx, ReportLab, openpyxl |
| Exploit data | FIRST.org EPSS, CISA KEV, NVD |

---

## Getting started

Requires Python 3.11+, Node 18+, a Supabase project, a Google OAuth client, and an API key for any OpenAI-compatible LLM provider.

### Backend

```bash
cd backend
pip install -r requirements.txt

export DATABASE_URL="postgresql://...:6543/postgres"   # Supabase transaction pooler
export GOOGLE_CLIENT_ID="...apps.googleusercontent.com"
export VAPT_MAIN_API_KEY="your-provider-key"
export FRONTEND_ORIGINS="http://localhost:3000"
export VAPT_AUTH_DISABLED=true                          # dev only: explore /docs without a token

uvicorn main:app --reload --port 8000
```

The backend creates its own tables when it starts; `backend/schema.sql` is the same schema for anyone who prefers to run it by hand. Interactive API docs are at `http://localhost:8000/docs`.

### Frontend

```bash
cd frontend
npm install
cp .env.local.example .env.local     # fill in the values below
npm run dev                          # http://localhost:3000
```

For local Google sign-in, add `http://localhost:3000` as an authorized JavaScript origin and `http://localhost:3000/api/auth/callback/google` as a redirect URI on your OAuth client.

### Try it with the sample data

The `samples/` directory contains synthetic scanner reports and evidence, so you
can exercise the whole flow without pointing the tool at anything real:

```
samples/burp-suite-report.xml    Burp Suite XML  -> 5 candidates
samples/zap-report.json          OWASP ZAP JSON  -> 5 alerts
samples/nessus-scan.nessus       Nessus          -> 5 items (1 Critical)
samples/nmap-scan.xml            Nmap XML        -> 4 open ports
samples/generic-findings.csv     CSV             -> 6 findings
samples/analyzer-evidence.txt    HTTP evidence for the Analyzer
samples/burp-shop-with-evidence.xml  Burp Suite XML with full requests and responses -> 9 issues, all settled in code
samples/access-matrix/           One capture per account for the Access page
```

Start with `burp-shop-with-evidence.xml`, which needs no AI key. Then try the
others under **Import** and run AI triage: that set deliberately
mixes findings with real evidence behind them against findings that only pattern
matched, so you can see the reviewer separate the two. See
[samples/README.md](samples/README.md) for what each file demonstrates.

All hosts are RFC 2606 reserved `.test` domains and all addresses come from the
RFC 5737 documentation ranges.

### Deployment

See **[DEPLOY.md](DEPLOY.md)** for a complete zero-to-production walkthrough: Google OAuth, Supabase, the LLM provider, backend on Render, frontend on Vercel, and the cross-references between them.

---

## Configuration

### Backend

| Variable | Purpose | Default |
| --- | --- | --- |
| `DATABASE_URL` | Supabase Postgres connection string (use the transaction pooler, port 6543) | required |
| `GOOGLE_CLIENT_ID` | OAuth client ID; the audience every ID token is verified against | required |
| `FRONTEND_ORIGINS` | Comma-separated allowed CORS origins | `http://localhost:3000` |
| `VAPT_MAIN_API_KEY` | LLM key; drives both lanes unless a lane sets its own | required |
| `VAPT_MAIN_BASE_URL` / `VAPT_MAIN_MODELS` | Extraction lane endpoint and model chain | Groq / `llama-3.3-70b-versatile` |
| `VAPT_REVIEW_BASE_URL` / `VAPT_REVIEW_API_KEY` / `VAPT_REVIEW_MODELS` | Reviewer lane overrides | inherits main / `openai/gpt-oss-120b` |
| `VAPT_REVIEW_MAX_FINDINGS` | Cap on findings reviewed per analysis | `12` |
| `VAPT_REVIEW_INPUT_CHARS` | Characters of the original input given to the reviewer per finding (`0` sends all of it) | `4000` |
| `VAPT_AUTO_STATUS` | Let the verdict engine set a finding's status when confident (`0` to disable) | `1` |
| `VAPT_TRIAGE_MAX_FINDINGS` | Cap on candidates triaged per import | `20` |
| `VAPT_ALLOWED_LLM_HOSTS` | Extra provider hosts users may configure | built-in allowlist |
| `VAPT_DEMO_RUN_LIMIT` | Analyses/triages per user per window on the shared key (`0` disables the cap) | `5` |
| `VAPT_DEMO_WINDOW_HOURS` | Rolling window for the demo quota | `24` |
| `VAPT_CVE_ENRICH` | CVE lookups: KEV, EPSS and NVD (`0` turns them and the exploit watch off) | `1` |
| `VAPT_EXPLOIT_WATCH` | The daily exploit check (`0` to disable it alone) | `1` |
| `VAPT_SELF_HOST` | This API's own host name, so Retest now never contacts it (Render's is known already) | none |
| `VAPT_HTTP_TIMEOUT` | LLM request timeout, seconds | `60` |
| `VAPT_AUTH_DISABLED` | Development only: bypass Google auth | off |

The reviewer lane inherits the extraction key only when both lanes point at the
same provider. If `VAPT_REVIEW_BASE_URL` names a different host, set
`VAPT_REVIEW_API_KEY` as well: a key issued by one provider is not valid at
another, and the lane is treated as unconfigured rather than sending it across.
Model identifiers are provider-specific too, so the same model may be
`openai/gpt-oss-120b` at one provider and `gpt-oss-120b` at another.

Model chains are comma-separated and tried in order, so a rate-limited or unavailable model falls through to the next.

### Frontend

| Variable | Purpose |
| --- | --- |
| `NEXT_PUBLIC_API_URL` | Backend base URL |
| `AUTH_SECRET` | Auth.js secret (`openssl rand -base64 32`) |
| `AUTH_GOOGLE_ID` / `AUTH_GOOGLE_SECRET` | Google OAuth client credentials |
| `AUTH_URL` | Canonical app URL (production) |

---

## Running on free provider tiers

The reviewer lane is the expensive one, and it is **token**-bound rather than
request-bound: it is called once per finding, so a large evidence file would
otherwise be re-sent for every finding under review. Two things keep that
affordable.

**Split the lanes across providers.** Extraction and review each take their own
base URL and key, and each provider meters its own quota, so pointing the two
lanes at different providers roughly multiplies the available headroom. Pairing a
fast model for extraction with a stronger reasoning model on a second provider
for review also improves the review pass, which is the one that most affects
output quality.

The Analyzer and Import pages show a status bar with the provider and model each
lane will actually use, resolved through the same code path the pipeline uses, so
the display cannot drift from reality. A **Check** button sends one tiny
completion per lane to confirm the endpoint answers; it is manual rather than
automatic, because firing two calls on every page load would spend quota to draw
a green dot.

**Send the reviewer only what it needs.** Each review receives the slice of the
original input that bears on that finding rather than the whole file, located by
the finding's own evidence, URL, and parameter. On a 50k-character input this cuts
the reviewer lane by roughly 9x. Inputs already within `VAPT_REVIEW_INPUT_CHARS`
are passed through untouched, and when an excerpt is used the reviewer is told so
explicitly, so trimmed context is never mistaken for missing evidence.

Free tiers are generally funded by training on submitted prompts. That is the
practical reason to use a paid or private endpoint for anything that is not
synthetic: findings and their evidence are exactly the material that should not
enter someone else's training corpus.

## API

All endpoints require a Google ID token as `Authorization: Bearer <token>` and are scoped to that user.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Liveness |
| `GET` | `/me` | Current user |
| `GET` | `/overview` | Aggregate dashboard across all projects |
| `GET` | `/usage` | LLM usage summary, optionally windowed |
| `GET` `POST` | `/projects` | List / create projects |
| `GET` `DELETE` | `/projects/{id}` | Get / delete a project |
| `GET` `POST` | `/projects/{id}/findings` | List (with risk and framework mapping) / create |
| `POST` | `/projects/{id}/findings/commit` | Bulk-commit scanner candidates with asset-aware dedup |
| `PATCH` `DELETE` | `/findings/{id}` | Update / delete a finding |
| `POST` | `/findings/bulk-delete` | Delete several findings at once |
| `GET` | `/jobs` | Recent analysis runs for this account |
| `GET` | `/projects/{id}/retest` | Retest round state, delta and candidates |
| `GET` | `/projects/{id}/attack` | MITRE ATT&CK coverage by tactic |
| `POST` | `/findings/{id}/retest` | Record a retest outcome |
| `POST` | `/analyze` | Start an analysis job |
| `POST` | `/llm/precheck` | Whether input looks like evidence, without running anything |
| `POST` | `/scan/parse` | Upload scanner files, get normalized candidates |
| `POST` | `/scan/triage` | Start an AI triage job |
| `GET` | `/jobs/{id}` | Poll a background job |
| `POST` | `/projects/{id}/report` | Export DOCX / PDF / XLSX / JSON |
| `GET` | `/findings/{id}/events` | Audit trail for one finding |
| `GET` `POST` | `/findings/{id}/next` | The request that would settle a held finding / read or record its answer |
| `GET` `POST` | `/findings/{id}/retest-now` | What a retest would send / send it |
| `POST` | `/findings/{id}/retest-now/record` | Record that run's outcome |
| `POST` | `/projects/{id}/scope` | Add a host to the project's scope |
| `GET` | `/projects/{id}/access` | The access matrix |
| `POST` | `/projects/{id}/access/capture` `/policy` `/findings` | Add an account's capture / say who requests are meant for / file what is proven |
| `GET` | `/watch` | CVEs under watch and exploit alerts |
| `POST` | `/watch/check` `/watch/seen` | Check now / mark alerts read |
| `GET` | `/demo/quota` | Remaining shared-key runs for this user |
| `GET` | `/llm/providers` | Allowlisted provider hosts |
| `POST` | `/llm/lanes` | Resolved provider and model per lane (no keys returned) |
| `POST` | `/llm/models` `/llm/test` | List a provider's models / test a lane |

Long-running work returns a `job_id` and is polled via `/jobs/{id}`. Jobs run in background threads and survive page navigation; the UI reconnects to a running job when you return.

---

## Security and privacy

**Authorized use only.** This is a defensive assessment aid. Use it only against systems you have explicit written permission to test.

**Built-in protections**
- Credentials and PII are stripped before evidence leaves for a model. Bearer tokens, cookie values, API keys, private keys, card numbers and email addresses are masked on all three paths to a provider — analysis, review and triage — while the structure survives, so `Authorization: Bearer …` becomes `Authorization: Bearer [REDACTED:auth]` and the model still knows the request was authenticated. Deterministic verification runs locally against the **unredacted** evidence, so nothing is lost: the cookie-flag check still reads the real `Set-Cookie`, and reflection still matches the real payload
- Per-user data isolation enforced in every query, with finding access authorized through the parent project
- Row level security enabled on every table with no policies attached. Supabase publishes public-schema tables through PostgREST using the anon key, which is public by design; without this, anyone holding that key could read and write application data directly, bypassing token verification, per-user scoping and the audit trail. The service connects as a role that bypasses RLS and verifies this at startup rather than coming up silently empty
- Google ID tokens verified against Google's public keys with a mandatory audience check
- The sign-in page remembers the last account in an encrypted, httpOnly cookie. It skips the repeat consent screen and is never a way in by itself: Google authenticates first, and the cookie is used only when the account matches. It lapses after 90 days, or on **Forget**
- All SQL parameterized
- User-supplied LLM provider URLs restricted to an allowlist and rejected if they resolve to loopback, private, link-local, or reserved addresses (SSRF protection)
- Per-request model configuration held thread-locally, so one user's provider and key can never leak into another's job
- The exploit watch sends CVE numbers to FIRST.org and nothing else; CISA's list is downloaded whole
- **Retest now** resolves a host once, refuses it if any address is not public, and connects to the address it checked, so neither a redirect nor a changing DNS answer can point it inward. It sends GET or TRACE without credentials, caps size and time, allows 60 pages per account per hour, identifies itself in the user agent, and logs every run on the finding
- Access matrix captures are stripped of cookies, authorization headers, tokens and passwords while they are read; no session is stored
- Scanner XML parsed without external entity resolution
- Scanner and target content treated as untrusted throughout the LLM pipeline

**Data handling.** Findings and their evidence are sent to whichever LLM provider you configure. Free provider tiers may retain or train on inputs. **Do not push real client or confidential engagement data through a free tier** — use a paid or private endpoint, and prefer redaction. Bring-your-own API keys are stored in your browser and sent per request; they are never written to the database.

**Known limitations.** Background jobs are held in memory and do not survive a server restart; the UI reconnects to a running job across navigation, but a job in flight during a redeploy is lost.

---

## Testing

```bash
cd backend
pip install -r requirements.txt -r requirements-dev.txt
pytest
```

906 offline tests covering the SSRF guard on user-supplied provider URLs,
every scanner parser, every verifier class, the triage engine's gates
(calibration, citations, second review, the model record), risk and framework
mapping, the retest sender's refusal of internal addresses, the access matrix, the thread isolation that keeps one user's API key out of another user's
concurrent job, and the deterministic verdict engine. The full-pipeline benchmark
in `eval/` runs the engine against simulated review models. The suite needs no internet,
database or model, and takes under a minute. See [backend/tests/README.md](backend/tests/README.md) for what each file
protects and which regressions are pinned.

## Project structure

```
backend/
  main.py            FastAPI app: routes, background jobs, per-user scoping
  auth.py            Google ID token verification
  pg_store.py        Multi-tenant Postgres data layer
  llm_config.py      Provider allowlist and SSRF validation
  gemini_client.py   Two-lane LLM client: extraction, deterministic CVSS,
                     evidence grounding
  triage_engine.py   The one triage pipeline for analyzer and import: settle in
                     code, calibrate, blind cited review, second review, decide
  probes.py          Known-answer pool used to calibrate the review model
  verifiers.py       Deterministic checks of a claim against its own evidence
  scan_import.py     Scanner parsers to normalized finding candidates
  risk_map.py        Risk prioritization and framework mapping
  cve_enrich.py      EPSS / CISA KEV / NVD enrichment
  exploit_watch.py   Daily check of every CVE in open findings, and its alerts
  retest_now.py      Sends a harmless check to an in-scope host and reads the answer
  safe_fetch.py      The only code that contacts a tested site; blocks internal addresses
  access_matrix.py   Compares what different accounts received for the same requests
  next_request.py    The request that would settle a held finding, and its answer
  qa_utils.py        Verification-signal parsing
  exporter.py        DOCX / PDF / XLSX / JSON reports
  schema.sql         Postgres schema
  tests/             Offline unit tests (pytest)
  verdict_engine.py  The decision order: code, quote, injection, reviewer,
                     history, held -- with the basis for each

eval/                Full-pipeline benchmark with simulated review models 

docs/screenshots/    The pictures in this file

samples/             Synthetic scanner reports and analyzer evidence

frontend/
  src/app/           App Router pages: overview, analyzer, import, access,
                     findings, retest, reports, projects, settings
  src/components/    Shell, nav, modals, finding editor, retest, toasts, visuals
  src/lib/           API client, types, preferences, project context
  src/hooks/         Background-job polling
```

---

## Roadmap

- Screenshots as evidence, carried into the report
- Scans that resume after a server restart
- HAR files as an import source
- Per-user rate limiting on analysis and triage
- Grounded automatic executive summary
- CVSS v4.0

---

## Disclaimer

Provided for educational and authorized professional use only. The authors accept no liability for misuse. AI-generated output is decision support and must be validated by a qualified professional before it informs any report, remediation, or business decision.

## License

MIT. See [LICENSE](LICENSE).
