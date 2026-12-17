"use client";

/**
 * GSAP, registered once and only in the browser. Import from here rather than
 * from the packages directly so plugin registration cannot be skipped or
 * repeated. GSAP is free in full, plugins included, since 3.13.
 */
import { gsap } from "gsap";
import { useGSAP } from "@gsap/react";
import { ScrambleTextPlugin } from "gsap/ScrambleTextPlugin";

if (typeof window !== "undefined") {
  gsap.registerPlugin(useGSAP, ScrambleTextPlugin);
}

/** The one easing family the instrument moves on: a firm start and a firm stop.
 *  Matches --ease-instrument in globals.css so CSS and GSAP motion agree. */
export const INSTRUMENT = "power3.inOut";
/** The duration of a move between stations; the light sweep uses the same. */
export const TRAVEL_S = 0.48;

export { gsap, useGSAP };
