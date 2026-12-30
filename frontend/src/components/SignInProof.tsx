"use client";
import { ReactNode, RefObject, useCallback, useEffect, useRef, useState } from "react";
import { motionReduced } from "@/lib/motion";
import { ACCOUNTS, ANSWERS, ASK, BROKEN, HOLDS, RECHECKS, ROWS, WATCHED } from "@/lib/signinProof";

/**
 * Four questions a finding has to answer, each with the instrument that answers it.
 *
 * The product is shown by letting the visitor use a piece of it, not by a picture
 * of it. Each piece plays its own first move when it is reached, so someone only
 * scrolling still sees it work, and stops the moment it is touched.
 */

/** Runs `play` once, a beat after the piece is properly on screen. Returns a
 *  function that calls it off: the visitor got there first. */
function useArrival(ref: RefObject<HTMLElement>, play: () => void | (() => void)) {
  const spent = useRef(false);
  const stop = useRef<(() => void) | void>();
  const latest = useRef(play);
  latest.current = play;
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const io = new IntersectionObserver(
      ([e]) => {
        clearTimeout(timer);
        if (!e.isIntersecting || spent.current) return;
        timer = setTimeout(() => {
          if (spent.current) return;
          spent.current = true;
          io.disconnect();
          stop.current = latest.current();
        }, motionReduced() ? 0 : 650);
      },
      { threshold: 0.7 }
    );
    io.observe(el);
    return () => {
      clearTimeout(timer);
      io.disconnect();
      if (stop.current) stop.current();
    };
  }, [ref]);
  return useCallback(() => {
    spent.current = true;
    if (stop.current) stop.current();
  }, []);
}

function Picks({ label, options, at, onPick }: { label: string; options: string[]; at: number | null; onPick: (i: number) => void }) {
  return (
    <div className="flex flex-wrap gap-1.5" role="group" aria-label={label}>
      {options.map((o, i) => (
        <button key={o} type="button" aria-pressed={i === at} onClick={() => onPick(i)} className={`pick ${i === at ? "is-on" : ""}`}>
          {o}
        </button>
      ))}
    </div>
  );
}

const TONE = { good: "text-accent", bad: "text-danger", held: "text-warn", quiet: "text-text" } as const;
/** What was decided. The evidence for it is on the panel above. */
function Outcome({ tone, word, k }: { tone: keyof typeof TONE; word: string; k: string | number }) {
  return (
    <div className="bench-foot min-h-[56px] flex items-center !px-4 !py-3" role="status">
      <p key={k} className={`case-body text-[17px] font-semibold leading-snug tracking-[-0.01em] ${TONE[tone]}`}>{word}</p>
    </div>
  );
}

/* ---- Is it real? ---------------------------------------------------------- */
const STANDING = {
  Confirmed: { tone: "good", word: "Confirmed" },
  "False Positive": { tone: "bad", word: "False positive" },
  "Need Review": { tone: "held", word: "Needs review" },
} as const;

function NextRequestPiece() {
  const ref = useRef<HTMLDivElement>(null);
  const [at, setAt] = useState<number | null>(null);
  const touch = useArrival(ref, () => setAt(0));
  const answer = at === null ? null : ANSWERS[at];
  const s = STANDING[answer?.status ?? "Need Review"];
  return (
    <div ref={ref} className="bench">
      <div className="bench-bar !px-4">
        <span className="text-[13.5px] font-medium">{ASK.title}</span>
      </div>
      <div className="px-4 pt-4 pb-5 grid gap-5">
        <div>
          <p className="text-[12.5px] text-muted mb-2">Request</p>
          <pre className="text-[12.5px] leading-[1.7] whitespace-pre-wrap break-all" translate="no">{ASK.request.join("\n")}</pre>
        </div>
        <div>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2 mb-3">
            <p className="text-[12.5px] text-muted">Response</p>
            <Picks label="Choose what came back" options={ANSWERS.map((a) => a.pick)} at={at} onPick={(i) => (touch(), setAt(i))} />
          </div>
          <div className="scale-frame min-h-[88px]">
            {answer ? (
              <pre key={at} className="case-body text-[12.5px] leading-[1.7] whitespace-pre-wrap break-words" translate="no">
                <span className="text-muted">HTTP/1.1 200 OK{"\n"}Content-Type: text/html{"\n"}</span>
                {answer.body}
              </pre>
            ) : (
              <p className="text-[12.5px] text-muted leading-[1.7]">No response yet.</p>
            )}
          </div>
        </div>
      </div>
      <Outcome tone={s.tone} word={s.word} k={at ?? "none"} />
    </div>
  );
}

/* ---- Who else gets in? ---------------------------------------------------- */
function AccessPiece() {
  const ref = useRef<HTMLDivElement>(null);
  const [row, setRow] = useState(0);
  const [marks, setMarks] = useState<(number | null)[]>(ROWS.map(() => null));
  const mark = (i: number) => setMarks((m) => m.map((v, r) => (r === row ? i : v)));
  const touch = useArrival(ref, () => mark(0));

  const breaks = (r: number, a: number) => {
    const c = marks[r];
    return c !== null && ROWS[r].got[a] && !ROWS[r].choices[c].allow[a];
  };
  const current = ROWS[row];
  const marked = marks[row];
  const broken = ACCOUNTS.some((_, a) => breaks(row, a));

  return (
    <div ref={ref} className="bench">
      <div role="table" aria-label="Which account received each address">
        <div role="row" className="access-row bench-bar !py-0 text-[12.5px] text-muted">
          <span role="columnheader" className="access-path"><span className="sr-only">Address</span></span>
          {ACCOUNTS.map((a) => <span key={a} role="columnheader">{a}</span>)}
        </div>
        {ROWS.map((r, i) => (
          <div key={r.path} role="row" className={`access-row border-b border-border/60 cursor-pointer transition-colors duration-150 ${i === row ? "bg-surface" : "hover:bg-surface/50"}`} onClick={() => (touch(), setRow(i))}>
            <span role="cell" className="access-path min-w-0">
              <button type="button" aria-pressed={i === row} className="font-mono text-[12.5px] text-left truncate max-w-full h-9 sm:h-12" translate="no">
                {r.path}
              </button>
            </span>
            {ACCOUNTS.map((a, c) => {
              const bad = breaks(i, c);
              return (
                <span key={a} role="cell" className={`flex items-center gap-2 text-[12.5px] transition-colors duration-200 ${bad ? "text-danger" : r.got[c] ? "text-text" : "text-muted"}`}>
                  <i aria-hidden="true" className={`access-cell ${bad ? "is-bad" : r.got[c] ? "is-in" : ""}`} />
                  {r.got[c] ? "Got in" : "Refused"}
                </span>
              );
            })}
          </div>
        ))}
      </div>
      <div className="px-4 py-4 flex flex-wrap items-center gap-x-3 gap-y-2.5">
        <p className="text-[12.5px] text-muted">
          Who is <span className="font-mono text-text" translate="no">{current.path}</span> meant for?
        </p>
        <Picks label={`Who ${current.path} is meant for`} options={current.choices.map((c) => c.label)} at={marked} onPick={(i) => (touch(), mark(i))} />
      </div>
      {marked === null ? (
        <Outcome tone="held" word={current.unmarked} k={`${row}-n`} />
      ) : (
        <Outcome tone={broken ? "bad" : "good"} word={broken ? BROKEN : HOLDS} k={`${row}-${marked}`} />
      )}
    </div>
  );
}

/* ---- Is anyone using it? -------------------------------------------------- */
const DAY = 86_400_000;
const date = (n: number) =>
  new Date(WATCHED.published + n * DAY).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
const SWEEP_MS = 2600;

function WatchPiece() {
  const ref = useRef<HTMLDivElement>(null);
  const [day, setDay] = useState(0);
  const touch = useArrival(ref, () => {
    if (motionReduced()) return setDay(WATCHED.days);
    let raf = 0;
    const from = performance.now();
    const tick = (now: number) => {
      const t = Math.min(1, (now - from) / SWEEP_MS);
      setDay(Math.round(t * WATCHED.days));
      if (t < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  });
  const listed = day >= WATCHED.days;
  return (
    <div ref={ref} className="bench">
      <div className="bench-bar !px-4 justify-between">
        <span className="text-[13.5px] font-medium">{WATCHED.name}</span>
        <span className={`text-[13px] font-medium transition-colors duration-200 ${listed ? "text-danger" : "text-muted"}`}>{listed ? "Urgent" : ""}</span>
      </div>
      <div className="px-4 pt-6 pb-5">
        <div className="flex items-baseline justify-between gap-4">
          <p className="text-[30px] sm:text-[38px] leading-none font-semibold tracking-[-0.03em] tabular-nums">
            Day {day}
          </p>
          <p className="text-[13.5px] text-muted tabular-nums">{date(day)}</p>
        </div>
        <input
          type="range"
          min={0}
          max={WATCHED.days}
          value={day}
          onChange={(e) => (touch(), setDay(Number(e.target.value)))}
          onPointerDown={touch}
          className={`day-rule mt-5 ${listed ? "is-listed" : ""}`}
          style={{ "--at": `${(day / WATCHED.days) * 100}%` } as React.CSSProperties}
          aria-label="Days since the vulnerability was published"
          aria-valuetext={`Day ${day}, ${date(day)}`}
        />
        <div className="mt-2 flex justify-between text-[12.5px] text-muted">
          <span>Published</span>
          <span>Added to CISA&rsquo;s list</span>
        </div>
      </div>
      {/* Announced only when it changes, not on every day of the sweep. */}
      <Outcome tone={listed ? "bad" : "quiet"} word={listed ? `${WATCHED.cve} is being exploited` : "Not on CISA’s list"} k={listed ? "yes" : "no"} />
    </div>
  );
}

/* ---- Is it fixed? --------------------------------------------------------- */
function RetestPiece() {
  const ref = useRef<HTMLDivElement>(null);
  const [at, setAt] = useState(0);
  const touch = useArrival(ref, () => setAt(1));
  const r = RECHECKS[at];
  return (
    <div ref={ref} className="bench">
      <div className="bench-bar !px-4 justify-between">
        <span className="text-[13.5px] font-medium">Missing Anti-clickjacking Header</span>
        <Picks label="Choose what the site answers" options={RECHECKS.map((x) => x.pick)} at={at} onPick={(i) => (touch(), setAt(i))} />
      </div>
      <div className="grid sm:grid-cols-2 sm:divide-x divide-y sm:divide-y-0 divide-border/60">
        {r.headers.map((has, i) => (
          <div key={i} className="px-4 pt-4 pb-5">
            <p className="text-[12.5px] text-muted mb-2">{i ? "Second reply" : "First reply"}</p>
            <pre className="text-[12.5px] leading-[1.7] whitespace-pre-wrap" translate="no">
              <span className="text-muted">HTTP/1.1 200 OK{"\n"}Content-Type: text/html{"\n"}</span>
              <span key={`${at}`} className={`case-body inline-block px-1.5 -mx-1.5 ${has ? "text-accent bg-accent/10" : "text-danger bg-danger/10"}`}>
                {has ? "X-Frame-Options: DENY" : "no X-Frame-Options"}
              </span>
            </pre>
          </div>
        ))}
      </div>
      <Outcome tone={r.outcome === "fixed" ? "good" : "bad"} word={r.outcome === "fixed" ? "Fixed" : "Still there"} k={at} />
    </div>
  );
}

const QUESTIONS: { id: string; ask: string; piece: ReactNode }[] = [
  {
    id: "real",
    ask: "Is it real?",
    piece: <NextRequestPiece />,
  },
  {
    id: "access",
    ask: "Who else gets in?",
    piece: <AccessPiece />,
  },
  {
    id: "exploited",
    ask: "Is anyone using it?",
    piece: <WatchPiece />,
  },
  {
    id: "fixed",
    ask: "Is it fixed?",
    piece: <RetestPiece />,
  },
];

export default function SignInProof() {
  const root = useRef<HTMLElement>(null);
  const [at, setAt] = useState(0);

  // The question being answered is the one crossing the middle of the window.
  useEffect(() => {
    const items = Array.from(root.current?.querySelectorAll<HTMLElement>("[data-q]") ?? []);
    const io = new IntersectionObserver(
      (entries) => entries.forEach((e) => e.isIntersecting && setAt(Number((e.target as HTMLElement).dataset.q))),
      { rootMargin: "-50% 0px -50% 0px" }
    );
    items.forEach((el) => io.observe(el));
    return () => io.disconnect();
  }, []);

  return (
    <section ref={root} id="questions" aria-labelledby="questions-title" className="relative">
      <div className="w-full max-w-[1440px] mx-auto px-6 lg:px-10">
        <h2 id="questions-title" className="sr-only">
          Four questions every finding has to answer
        </h2>
        <div className="lg:grid lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)] lg:gap-x-16">
          <nav aria-label="The four questions" className="hidden lg:flex sticky top-0 h-screen flex-col justify-center self-start">
            <ol className="q-line" style={{ "--at": at / (QUESTIONS.length - 1) } as React.CSSProperties}>
              {QUESTIONS.map((q, i) => (
                <li key={q.id}>
                  <a href={`#${q.id}`} aria-current={i === at ? "true" : undefined} className={`q-ask ${i === at ? "is-on" : ""}`}>
                    <span className={`q-node ${i <= at ? "is-passed" : ""}`} aria-hidden="true" />
                    {q.ask}
                  </a>
                </li>
              ))}
            </ol>
          </nav>
          <div className="q-items">
            {QUESTIONS.map((q, i) => (
              <article key={q.id} id={q.id} data-q={i} className="q-item py-12 lg:py-6 flex flex-col justify-center">
                <h3 className="lg:sr-only text-[34px] sm:text-[44px] leading-[1.02] font-bold tracking-[-0.035em] mb-4" style={{ fontStretch: "108%" }}>
                  {q.ask}
                </h3>
                {q.piece}
              </article>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
