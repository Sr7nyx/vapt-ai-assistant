"use client";
import dynamic from "next/dynamic";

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
 */
const Topography = dynamic(() => import("./vendor/Topography"), { ssr: false });

export default function LatentField() {
  return (
    <div className="absolute inset-0" aria-hidden="true">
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
      />
    </div>
  );
}
