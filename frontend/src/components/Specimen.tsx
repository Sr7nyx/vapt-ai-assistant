"use client";
import { useRef } from "react";
import { gsap, useGSAP, INSTRUMENT } from "@/lib/gsap";
import { motionReduced } from "@/lib/motion";

/**
 * The specimen.
 *
 * The sign-in page's one visual, and it is the product rather than a picture of
 * one: a single synthetic HTTP exchange, examined the way the app examines
 * evidence, in the app's own vocabulary. The forensic light passes and the leads
 * fluoresce; three findings are logged on the lines they quote; code confirms
 * two; the second model argues the third away (a JSON response does not need a
 * CSP); the review stamp lands. Then it rests and runs again.
 *
 * Hovering a capability below seeks the run to that act and holds it there, so
 * the words and the visual remain one statement. The latent ridge field behind
 * it is the room; this is the bench.
 *
 * The evidence is invented, and labelled as such.
 */

export type Act = "sweep" | "extract" | "verify" | "challenge" | "report";
export type SpecimenFocus = "verify" | "challenge" | "report" | null;

const LINES = [
  "GET /api/account HTTP/1.1",
  "Host: portal.example.test",
  "",
  "HTTP/1.1 200 OK",
  "Server: nginx/1.18.0",
  "Content-Type: application/json",
  "Set-Cookie: sid=9f2c41e7; Path=/",
  "",
  '{"id":4182,"role":"member"}',
];

const FINDINGS = [
  { n: "01", sev: "Low", tone: "text-info", title: "Server version disclosed", line: 5, code: true, verdict: "Likely valid", out: false },
  { n: "02", sev: "Low", tone: "text-info", title: "Session cookie without HttpOnly", line: 7, code: true, verdict: "Likely valid", out: false },
  { n: "03", sev: "Med", tone: "text-warn", title: "Content-Security-Policy missing", line: 4, code: false, verdict: "False positive", out: true },
];

const LEAD_LINES = [4, 5, 7];
const LH = 19;
const PAD = 10;
const y = (line: number) => PAD + (line - 1) * LH;

const ACT_AT: Record<Exclude<SpecimenFocus, null>, string> = {
  verify: "verified",
  challenge: "argued",
  report: "stamped",
};

export default function Specimen({ focus, onAct }: { focus: SpecimenFocus; onAct?: (act: Act) => void }) {
  const root = useRef<HTMLDivElement>(null);
  const tlRef = useRef<gsap.core.Timeline | null>(null);
  const actRef = useRef<string>("");
  // Set by the timeline's setup; used by the hold, because seeking a timeline
  // does not fire the callbacks it skips over.
  const showAct = useRef<(a: Act) => void>(() => {});

  useGSAP(
    () => {
      const q = gsap.utils.selector(root);
      const act = (a: Act) => () => {
        if (actRef.current === a) return;
        actRef.current = a;
        const label = root.current?.querySelector("[data-act]");
        if (label) label.textContent = { sweep: "Sweep", extract: "Extract", verify: "Verify", challenge: "Challenge", report: "Report" }[a];
        onAct?.(a);
      };

      showAct.current = (a: Act) => act(a)();
      const tl = gsap.timeline({ repeat: -1, repeatDelay: 0.4, defaults: { ease: "power2.out" } });
      tlRef.current = tl;

      // Reset (also what the loop returns to).
      tl.set(q(".sp-lead, .sp-tag, .sp-row, .sp-code, .sp-verdict, .sp-stamp, .sp-wash"), { autoAlpha: 0 })
        .set(q(".sp-row"), { y: 6 })
        .set(q(".sp-strike"), { scaleX: 0 })
        .set(q(".sp-beam"), { y: -90, autoAlpha: 0 })
        .set(q(".sp-argue"), { autoAlpha: 0, xPercent: -100 })
        .set(q(".sp-line"), { opacity: 0.55 })
        .call(act("sweep"));

      // 1. Sweep: the light passes, leads fluoresce as it reaches them.
      const sweepDur = 1.3;
      tl.to(q(".sp-beam"), { autoAlpha: 1, duration: 0.1 }, "sweep")
        .to(q(".sp-beam"), { y: y(LINES.length) + 40, duration: sweepDur, ease: "power1.inOut" }, "sweep")
        .to(q(".sp-beam"), { autoAlpha: 0, duration: 0.2 }, `sweep+=${sweepDur - 0.1}`);
      LEAD_LINES.forEach((l) => {
        const at = ((y(l) + 90) / (y(LINES.length) + 130)) * sweepDur;
        tl.to(q(`.sp-lead[data-l="${l}"]`), { autoAlpha: 1, scale: 1, duration: 0.2, ease: "back.out(2.4)" }, `sweep+=${at}`)
          .to(q(`.sp-wash[data-l="${l}"]`), { autoAlpha: 1, duration: 0.25 }, `sweep+=${at}`)
          .to(q(`.sp-line[data-l="${l}"]`), { opacity: 1, duration: 0.25 }, `sweep+=${at}`);
      });

      // 2. Extract: findings are logged on the lines they quote.
      tl.addLabel("extract", "+=0.25").call(act("extract"), [], "extract");
      FINDINGS.forEach((f, i) => {
        tl.fromTo(q(`.sp-tag[data-n="${f.n}"]`), { autoAlpha: 0, scale: 1.4, y: -6 }, { autoAlpha: 1, scale: 1, y: 0, duration: 0.26, ease: "power4.in" }, `extract+=${i * 0.22}`)
          .to(q(`.sp-row[data-n="${f.n}"]`), { autoAlpha: 1, y: 0, duration: 0.3 }, `extract+=${i * 0.22 + 0.05}`);
      });

      // 3. Verify: code settles what it can.
      tl.addLabel("verify", "+=0.5").call(act("verify"), [], "verify");
      FINDINGS.forEach((f, i) => {
        tl.to(q(`.sp-code[data-n="${f.n}"]`), { autoAlpha: 1, duration: 0.25 }, `verify+=${i * 0.18}`);
      });
      tl.addLabel("verified", "+=0.4");

      // 4. Challenge: the second model argues each; the third does not survive.
      tl.addLabel("challenge", "verified").call(act("challenge"), [], "challenge");
      FINDINGS.forEach((f, i) => {
        const at = `challenge+=${i * 0.5}`;
        tl.fromTo(q(`.sp-argue[data-n="${f.n}"]`), { autoAlpha: 1, xPercent: -100 }, { xPercent: 260, duration: 0.7, ease: INSTRUMENT }, at)
          .set(q(`.sp-argue[data-n="${f.n}"]`), { autoAlpha: 0 })
          .fromTo(q(`.sp-verdict[data-n="${f.n}"]`), { autoAlpha: 0, scale: 1.5, rotate: -6 }, { autoAlpha: 1, scale: 1, rotate: 0, duration: 0.24, ease: "power4.in" }, `challenge+=${i * 0.5 + 0.55}`);
      });
      tl.to(q('.sp-strike[data-n="03"]'), { scaleX: 1, duration: 0.35, ease: INSTRUMENT }, "challenge+=1.75")
        .to(q('.sp-row[data-n="03"], .sp-tag[data-n="03"], .sp-wash[data-l="4"]'), { opacity: 0.4, duration: 0.3 }, "challenge+=1.8")
        .addLabel("argued", "+=0.2");

      // 5. Report: the stamp.
      // A beat after "argued", so holding on Challenge never lands on Report's cue.
      tl.addLabel("report", "argued+=0.05").call(act("report"), [], "report");
      tl.fromTo(
        q(".sp-stamp"),
        { autoAlpha: 0, scale: 1.6, rotate: -11, filter: "blur(3px)" },
        { autoAlpha: 1, scale: 1, rotate: -4, filter: "blur(0px)", duration: 0.24, ease: "power4.in" },
        "report"
      )
        .to(q(".sp-stamp"), { scale: 0.97, duration: 0.06 }, "report+=0.24")
        .to(q(".sp-stamp"), { scale: 1, duration: 0.16, clearProps: "filter" }, "report+=0.3")
        .addLabel("stamped", "report+=0.5")
        // Rest on the result, then clear the bench for the next run.
        .to({}, { duration: 2.6 })
        .to(q(".sp-lead, .sp-tag, .sp-row, .sp-code, .sp-verdict, .sp-stamp, .sp-wash, .sp-strike"), { autoAlpha: 0, duration: 0.4, ease: "power1.in" });

      if (motionReduced()) {
        tl.pause().seek("stamped");
        actRef.current = "";
        act("report")();
      }
      return () => {
        tlRef.current = null;
      };
    },
    { scope: root }
  );

  // A hovered capability holds the run at the end of its act.
  useGSAP(
    () => {
      const tl = tlRef.current;
      if (!tl) return;
      if (!focus) {
        if (!motionReduced()) tl.play();
        else showAct.current("report");
        return;
      }
      const label = ACT_AT[focus];
      if (motionReduced()) {
        tl.pause().seek(label);
        showAct.current(focus);
        return;
      }
      showAct.current(focus);
      tl.pause();
      const target = tl.labels[label];
      // Forward to it if it is ahead; jump straight to it if the run is past it.
      if (target >= tl.time())
        gsap.to(tl, {
          time: target,
          duration: Math.min(0.9, (target - tl.time()) * 0.5 + 0.2),
          ease: "power2.out",
          overwrite: true,
          onComplete: () => showAct.current(focus),
        });
      else {
        tl.seek(label);
        showAct.current(focus); // the seek may cross Report's cue on a looping timeline
      }
    },
    { dependencies: [focus] }
  );

  const height = PAD * 2 + LINES.length * LH;

  return (
    <div ref={root} className="specimen" aria-label="An example examination: three findings logged from one exchange; two confirmed, one argued down as a false positive.">
      <div className="specimen-head">
        <span className="exhibit !h-[20px] !min-w-[44px] !text-[11.5px]">EX 01</span>
        <span className="font-mono text-[11px] text-muted truncate" translate="no">portal.example.test</span>
        <span className="ml-auto flex items-center gap-1.5 text-[12px] text-text/90">
          <span className="sp-live" aria-hidden="true" />
          <span data-act>Sweep</span>
        </span>
      </div>

      <div className="specimen-body" style={{ height }} aria-hidden="true">
        <div className="specimen-gutter">
          {LINES.map((_, i) => (
            <span key={i} className="sp-num" style={{ top: y(i + 1) }}>{i + 1}</span>
          ))}
          {LEAD_LINES.map((l) => (
            <span key={l} className="sp-lead" data-l={l} style={{ top: y(l) + LH / 2 - 3.5 }} />
          ))}
          {FINDINGS.map((f) => (
            <span key={f.n} className="sp-tag" data-n={f.n} style={{ top: y(f.line) + 3 }}>{f.n}</span>
          ))}
        </div>
        <div className="relative flex-1 min-w-0">
          {LEAD_LINES.map((l) => (
            <span key={l} className="sp-wash" data-l={l} style={{ top: y(l) }} />
          ))}
          {LINES.map((t, i) => (
            <span key={i} className="sp-line" data-l={i + 1} style={{ top: y(i + 1) }} translate="no">{t || "\u00a0"}</span>
          ))}
          <span className="sp-beam" />
        </div>
      </div>

      <ul className="specimen-rows" aria-hidden="true">
        {FINDINGS.map((f) => (
          <li key={f.n} className="sp-row" data-n={f.n}>
            <span className="sp-argue" data-n={f.n} />
            <span className={`${f.tone} text-[10px] font-semibold uppercase tracking-[0.05em] w-8 shrink-0`}>{f.sev}</span>
            <span className="relative min-w-0 flex-1 truncate text-[12.5px]">
              {f.title}
              <span className="sp-strike" data-n={f.n} />
            </span>
            <span className={`sp-code text-[11px] ${f.code ? "text-accent" : "text-muted/70"}`} data-n={f.n}>
              {f.code ? "\u2713 code" : "\u2013 code"}
            </span>
            <span className={`sp-verdict text-[10.5px] font-semibold uppercase tracking-[0.05em] ${f.out ? "text-danger" : "text-accent"}`} data-n={f.n}>
              {f.verdict}
            </span>
          </li>
        ))}
      </ul>

      <span className="sp-stamp stamp text-accent" aria-hidden="true">2 confirmed · 1 argued down</span>
    </div>
  );
}
