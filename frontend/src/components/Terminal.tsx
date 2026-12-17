"use client";
import { ReactNode } from "react";

/** A dense status line of label/value pairs, the way a console reports state:
 *  everything that matters at a glance, on one row, before any charts. */
export function StatStrip({ children }: { children: ReactNode }) {
  return <div className="statstrip">{children}</div>;
}

export function Stat({
  label,
  value,
  tone,
}: {
  label: string;
  value: ReactNode;
  tone?: "accent" | "highlight" | "danger" | "warn" | "suspect";
}) {
  const color =
    tone === "highlight" ? "text-highlight"
    : tone === "danger" ? "text-danger"
    : tone === "warn" ? "text-warn"
    : tone === "suspect" ? "text-suspect"
    : tone === "accent" ? "text-accent"
    : "text-text";
  return (
    <span className="flex items-center gap-1.5">
      <span className="text-muted">{label}:</span>
      <span className={color}>{value}</span>
    </span>
  );
}

export function Sep() {
  return <span className="sep">|</span>;
}

/**
 * A heading and a hairline. Not a box.
 *
 * Boxing every group turns a page into a stack of identical containers with no
 * hierarchy. A rule separates, a heading names, the note says what the section
 * is for, and the content is left to be the content. Titles are written in
 * sentence case and shown as written -- the uppercase `> PROMPT` was a costume.
 */
export function Section({
  title,
  note,
  actions,
  children,
}: {
  title: string;
  note?: string;
  /** Controls that belong to this section, placed on the rule itself. */
  actions?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section>
      <div className="sec-head">
        <h2 className="sec-title shrink-0">{title}</h2>
        {note && <p className="sec-note hidden md:block flex-1 basis-64">{note}</p>}
        {actions && <div className="ml-auto flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {children}
    </section>
  );
}

/**
 * Label above a number, inline.
 *
 * The figure is the content. A bordered card around each one adds height and
 * nothing else, and four of them in a row is the most template-like pattern in
 * dashboard design.
 */
export function Figure({
  label,
  value,
  tone,
}: {
  label: string;
  value: number | string;
  tone?: "danger" | "high" | "warn" | "accent" | "highlight";
}) {
  const color =
    tone === "danger" ? "text-danger"
    : tone === "high" ? "text-high"
    : tone === "warn" ? "text-warn"
    : tone === "highlight" ? "text-highlight"
    : tone === "accent" ? "text-accent"
    : "text-text";
  const zero = typeof value === "number" && value === 0;
  return (
    <div>
      <div className="text-[12px] text-muted">{label}</div>
      <div className={`text-[26px] leading-tight font-semibold tabular-nums tracking-[-0.02em] ${zero ? "text-muted/50" : color}`}>
        {typeof value === "number" ? value.toLocaleString() : value}
      </div>
    </div>
  );
}

/** A small heading inside a section. */
export function SectionHeading({ children, note }: { children: ReactNode; note?: string }) {
  return (
    <div className="mb-3">
      <h3 className="text-[13px] font-semibold text-text">{children}</h3>
      {note && <p className="text-[13px] text-muted mt-0.5">{note}</p>}
    </div>
  );
}
