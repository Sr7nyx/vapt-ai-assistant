import { ReactNode } from "react";

/**
 * A notice that needs attention before the work continues.
 *
 * A full hairline frame with a light tint and a leading mark. Replaces the
 * coloured bar down one side, which reads as a generic callout and gives the eye
 * nothing to land on but a stripe.
 */
const TONES = {
  warn: { box: "border-warn/35 bg-warn/[0.06] text-warn", icon: <path d="M12 4 2.5 20h19L12 4zM12 10v4.5M12 17.5h.01" /> },
  danger: { box: "border-danger/40 bg-danger/[0.07] text-danger", icon: <path d="M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 8v5M12 16h.01" /> },
} as const;

export default function Notice({
  tone = "warn",
  children,
  className = "",
}: {
  tone?: keyof typeof TONES;
  children: ReactNode;
  className?: string;
}) {
  const t = TONES[tone];
  return (
    <div role={tone === "danger" ? "alert" : "status"} className={`flex items-start gap-2.5 rounded border px-3 py-2.5 text-[14px] ${t.box} ${className}`}>
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"
        strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className="shrink-0 mt-[2px]">
        {t.icon}
      </svg>
      <div className="min-w-0">{children}</div>
    </div>
  );
}
