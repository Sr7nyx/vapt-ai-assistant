import { ReactNode } from "react";

/** The page's own heading: what it is, in one line of what it does. Every
 *  workspace page opens the same way, so the custody bar above is the only
 *  navigation and this is the only orientation. */
export default function PageHead({ title, children, actions }: { title: string; children?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="flex flex-wrap items-end justify-between gap-4">
      <div className="grid gap-1.5 min-w-0">
        <h1 className="text-[22px] font-semibold tracking-[-0.015em]">{title}</h1>
        {children && <p className="text-[14px] text-muted max-w-[78ch]">{children}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}
