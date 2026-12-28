"use client";
import { useState } from "react";

export default function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setDone(true);
      setTimeout(() => setDone(false), 1200);
    } catch {
      // Clipboard denied (insecure context / permissions): fall back to select.
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        setDone(true);
        setTimeout(() => setDone(false), 1200);
      } catch {
        /* nothing else to do; the text is still visible to copy by hand */
      }
      document.body.removeChild(ta);
    }
  };
  return (
    <button className="btn-sm shrink-0" onClick={copy} aria-label={label}>
      {done ? "Copied" : label}
    </button>
  );
}
