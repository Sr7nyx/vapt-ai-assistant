/** The account the sign-in page may offer to continue as (see lib/remembered.ts). */
export type LastAccount = { email: string; picture?: string; at: number; needsConsent: boolean };

let pending: Promise<LastAccount | null> | null = null;

/** Asked once per page load. Any failure means the ordinary sign-in button. */
export function loadLastAccount(): Promise<LastAccount | null> {
  pending ??= fetch("/api/auth/remembered", { cache: "no-store" })
    .then((r) => (r.ok ? r.json() : null))
    .catch(() => null);
  return pending;
}

export async function forgetLastAccount(): Promise<boolean> {
  const ok = await fetch("/api/auth/remembered", { method: "DELETE" }).then((r) => r.ok, () => false);
  if (ok) pending = Promise.resolve(null);
  return ok;
}

/** "2 hours ago", from the coarsest unit that is not zero. */
export function ago(at: number): string {
  const min = Math.max(0, Math.round((Date.now() - at) / 60000));
  if (min < 1) return "just now";
  const f = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
  if (min < 60) return f.format(-min, "minute");
  if (min < 60 * 24) return f.format(-Math.round(min / 60), "hour");
  return f.format(-Math.round(min / 1440), "day");
}
