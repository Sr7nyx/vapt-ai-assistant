"use client";
import { instancesOf, hostsOf } from "@/lib/instances";

type F = Record<string, unknown>;

/** The asset column: the URL for a single finding, "3 hosts · 5 instances" for a merged one. */
export function AssetCell({ f, className = "" }: { f: F; className?: string }) {
  const insts = instancesOf(f);
  if (insts.length <= 1) {
    return (
      <span className={`block truncate font-mono text-[11px] text-muted ${className}`} translate="no">
        {String(f.affected_url || f.affected_host || "")}
      </span>
    );
  }
  const hosts = hostsOf(f);
  return (
    <span
      className={`text-xs ${className}`}
      title={insts.map((i) => i.affected_url || i.affected_host).join("\n")}
    >
      <span className="chip">
        {hosts.length} host{hosts.length === 1 ? "" : "s"} &middot; {insts.length} instances
      </span>{" "}
      <span className="font-mono text-[11px] text-muted" translate="no">{hosts.slice(0, 2).map((h) => h.replace(/^https?:\/\//, "")).join(", ")}</span>
      {hosts.length > 2 && <span className="text-muted"> +{hosts.length - 2}</span>}
    </span>
  );
}

type InstanceCheck = { where?: string; status?: string };

/** Every affected asset of a merged finding, with its own verification result. */
export function InstanceList({ f }: { f: F }) {
  const insts = instancesOf(f);
  if (insts.length <= 1) return null;
  const checks = ((f._verification as { instances?: InstanceCheck[] } | undefined)?.instances) || [];
  const statusFor = (url: string) => checks.find((c) => c.where === url)?.status;
  const tone = (s?: string) =>
    s === "CONFIRMED" ? "text-accent" : s === "REFUTED" ? "text-danger" : s === "NOT APPLICABLE" ? "text-warn" : "text-muted";

  return (
    <div>
      <p className="text-[12px] font-medium text-muted mb-2">
        Affected assets &middot; {hostsOf(f).length} host{hostsOf(f).length === 1 ? "" : "s"}, {insts.length} instance{insts.length === 1 ? "" : "s"}
      </p>
      <table className="w-full text-xs">
        <thead className="text-muted text-left">
          <tr className="border-b border-border/60">
            <th className="py-1 font-medium">Host</th>
            <th className="py-1 font-medium">URL</th>
            <th className="py-1 font-medium">Method</th>
            <th className="py-1 font-medium">Parameter</th>
            <th className="py-1 font-medium">Check</th>
          </tr>
        </thead>
        <tbody>
          {insts.map((i, n) => {
            const s = statusFor(i.affected_url || i.affected_host || "");
            return (
              <tr key={n} className="border-b border-border/40 align-top">
                <td className="py-1 pr-3 whitespace-nowrap">{(i.affected_host || "").replace(/^https?:\/\//, "")}</td>
                <td className="py-1 pr-3 break-all font-mono text-[11px] text-text/85">{i.affected_url}</td>
                <td className="py-1 pr-3">{i.http_method}</td>
                <td className="py-1 pr-3">{i.parameter}</td>
                <td className={`py-1 ${tone(s)}`}>{s ? s.toLowerCase() : "-"}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
