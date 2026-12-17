import type { Config } from "tailwindcss";

/**
 * The examination bench.
 *
 * The console is modelled on a forensic laboratory, not a hacker terminal: every
 * finding is an exhibit, measured against its evidence and stamped only after a
 * second review. The ground is the darkened examination room, where evidence is
 * read under a forensic light source and traces fluoresce yellow-green -- which is
 * why the one accent is that fluorescence, and why the orb still belongs here.
 *
 * Token NAMES are unchanged so every component follows; only the world changed.
 */
const config: Config = {
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        // Examination-room black: neutral, a breath of green so the accent sits in it.
        bg: "#0b0d0c",
        // The bench: panels, rails and inputs sit one step up from the room.
        surface: "#151916",
        // A third layer for things lifted off the bench (popovers, the selected row).
        raised: "#1c211d",
        border: "#29302b",
        text: "#e4e8e2",
        // 6.9:1 on bg, 6.2:1 on surface.
        muted: "#939b94",
        // Fluorescence under the forensic light: primary actions, confirmed state,
        // the current selection. Never decoration.
        accent: "#a6ec6f",
        // The live highlight -- the orb and the cursor only.
        highlight: "#c6ff34",
        // Case red: refuted, critical, destructive.
        danger: "#f2565c",
        // Evidence-marker yellow: pending review, attention, Medium.
        warn: "#ebbd4a",
        // High severity sits between the two, so the scale reads as a scale.
        high: "#f38a4c",
        // Steel: Low severity and neutral information.
        info: "#7eaad0",
        // Held for review: neither pass nor fail.
        suspect: "#cbbcf3",
        // Exhibit tags are printed labels: bone, with black ink.
        bone: "#e9e6dc",
      },
      fontFamily: {
        sans: ['"Archivo Variable"', "Archivo", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: [
          '"JetBrains Mono Variable"',
          "ui-monospace",
          "SFMono-Regular",
          "Menlo",
          "Consolas",
          "monospace",
        ],
      },
      borderRadius: {
        // Printed forms and instrument panels: corners are cut, not rounded.
        sm: "2px",
        DEFAULT: "3px",
        md: "3px",
        lg: "4px",
        xl: "5px",
        "2xl": "6px",
      },
      transitionTimingFunction: {
        out: "cubic-bezier(0.16, 1, 0.3, 1)",
      },
    },
  },
  plugins: [],
};
export default config;
