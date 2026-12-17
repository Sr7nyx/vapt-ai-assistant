"use client";
import dynamic from "next/dynamic";
import { useEffect, useState } from "react";

/**
 * Latent prints.
 *
 * The sign-in page's ground is a field of ridge lines, the kind a forensic light
 * brings up on a surface that looked clean. They sit just above the dark until the
 * cursor passes over them, and then they fluoresce under it -- the visitor holds
 * the light. It is the product's premise in one gesture: what is there is only
 * believed once it has been brought out and looked at.
 *
 * Drawn by React Bits' Topography (WebGL2), seen from directly overhead so the
 * contours read as ridges rather than terrain, and loaded on its own so the
 * signed-in app never ships it. Without WebGL2 nothing is drawn and the page
 * stands on its plain background.
 *
 * Cost. It is a full-screen shader, so its price is pixels per frame. Two things
 * keep it smooth without lowering what a capable machine shows:
 *  - Adaptive resolution: it starts sharp (up to 1.5x), watches the page's real
 *    frame times for a moment, and steps down (1x, then 0.75x) only if the device
 *    cannot keep up. A dim, slow-drifting field loses nothing visible at 1x; a
 *    dropped frame under the cursor is visible at once.
 *  - Idle cap: with no pointer over it, it renders at 30 fps (see idleFps in the
 *    vendored component); under the pointer it runs at full rate.
 */
const Topography = dynamic(() => import("./vendor/Topography"), { ssr: false });

const STEPS = [1.5, 1, 0.75];
const SLOW_MS = 21; // median frame time above this is not 60 fps

export default function LatentField() {
  const [step, setStep] = useState(0);
  const [dpr, setDpr] = useState<number | undefined>(undefined);

  useEffect(() => {
    setDpr(Math.min(window.devicePixelRatio || 1, STEPS[step]));
  }, [step]);

  // Measure after the entrance has settled, a second at a time, and step down
  // while the median frame is slow. Stops once a level holds, or at the floor.
  useEffect(() => {
    if (dpr === undefined || step >= STEPS.length - 1) return;
    let raf = 0;
    let last = 0;
    const times: number[] = [];
    let began = 0;
    const start = window.setTimeout(() => {
      // One second of real frames is enough to tell: a device that is going to
      // struggle shows it at once, and waiting for a frame count would make a
      // slow device wait longest.
      const tick = (now: number) => {
        if (document.hidden) {
          last = 0;
          raf = requestAnimationFrame(tick);
          return;
        }
        if (!began) began = now;
        if (last) times.push(now - last);
        last = now;
        if (now - began < 1000 || times.length < 6) {
          raf = requestAnimationFrame(tick);
          return;
        }
        times.sort((a, b) => a - b);
        if (times[times.length >> 1] > SLOW_MS) setStep((s) => Math.min(STEPS.length - 1, s + 1));
      };
      raf = requestAnimationFrame(tick);
    }, step === 0 ? 1800 : 500);
    return () => {
      clearTimeout(start);
      cancelAnimationFrame(raf);
    };
  }, [dpr, step]);

  return (
    <div className="absolute inset-0" aria-hidden="true">
      {dpr !== undefined && (
        <Topography
          color="#a6ec6f"
          lineCount={46}
          lineWidth={0.9}
          majorLines={false}
          elevation={0.9}
          foreground={0}
          scale={1.6}
          detail={0.55}
          tilt={90}
          speed={0.05}
          direction="right"
          morph={0.12}
          glow={0.35}
          depthOfField={0}
          fog={0}
          brightness={0.42}
          mouseInteraction
          hoverEffect="light"
          mouseRadius={1.15}
          mouseStrength={1}
          trail={0.55}
          parallax={0}
          clickEffect="none"
          intro
          dpr={dpr}
          idleFps={30}
        />
      )}
    </div>
  );
}
