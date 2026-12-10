/**
 * Client side of merged findings (see backend/finding_merge.py).
 *
 * The backend merges one issue across hosts into a single finding and keeps each
 * affected asset as an instance. The pages only need to read that shape, and to
 * undo it when someone wants to see or commit the instances separately.
 */
export type Instance = {
  affected_host?: string;
  affected_url?: string;
  http_method?: string;
  parameter?: string;
  evidence?: string;
  _verification?: unknown;
};

type F = Record<string, unknown>;

const INSTANCE_FIELDS = ["affected_host", "affected_url", "http_method", "parameter", "evidence"] as const;

export function instancesOf(f: F): Instance[] {
  const list = f.instances;
  if (Array.isArray(list) && list.length > 0) return list as Instance[];
  return [
    Object.fromEntries(INSTANCE_FIELDS.map((k) => [k, (f[k] as string) || ""])) as Instance,
  ];
}

function hostOf(i: Instance): string {
  if (i.affected_host) return i.affected_host;
  const m = (i.affected_url || "").match(/^(https?:\/\/[^/]+)/);
  return m ? m[1] : "";
}

export function hostsOf(f: F): string[] {
  return Array.from(new Set(instancesOf(f).map(hostOf).filter(Boolean)));
}

export function isMerged(f: F): boolean {
  return instancesOf(f).length > 1;
}

/** A merged finding back into one finding per instance (mirrors finding_merge.split). */
export function splitFinding(f: F): F[] {
  const insts = instancesOf(f);
  if (insts.length <= 1) return [f];
  return insts.map((inst) => {
    const out: F = { ...f, instances: [] };
    for (const k of INSTANCE_FIELDS) out[k] = inst[k] || "";
    out.additional_remarks = String(f.additional_remarks || "").replace(/\[MERGED\][^\n]*\n?/, "").trim();
    // The instance's own check, so the split row shows what was verified for it.
    if (inst._verification) out._verification = inst._verification;
    else delete out._verification;
    delete out._verdict;
    return out;
  });
}

export function splitAll<T extends F>(list: T[]): T[] {
  return list.flatMap((f) => splitFinding(f) as T[]);
}

const SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"];

function groupKey(f: F): string {
  const title = String(f.title || "").trim().toLowerCase().replace(/\s+/g, " ").replace(/[^a-z0-9 ]+/g, "");
  return `${title}|${String(f.cwe || "").replace(/[^0-9]/g, "")}`;
}

/**
 * Re-merge after a split, for display. Mirrors finding_merge.group closely enough
 * for the list; the backend regroups on commit and rebuilds the combined
 * evidence from the instances, so that text is not reproduced here.
 */
export function groupAll<T extends F>(list: T[]): T[] {
  const buckets = new Map<string, T[]>();
  for (const f of list) {
    const k = groupKey(f);
    const b = buckets.get(k);
    if (b) b.push(f);
    else buckets.set(k, [f]);
  }
  return Array.from(buckets.values()).map((items) => {
    if (items.length === 1) return items[0];
    const seen = new Set<string>();
    const instances: Instance[] = [];
    for (const f of items)
      for (const i of instancesOf(f)) {
        const key = `${(i.affected_url || i.affected_host || "").toLowerCase()}|${(i.parameter || "").toLowerCase()}|${(i.http_method || "").toUpperCase()}`;
        if (!seen.has(key)) {
          seen.add(key);
          instances.push(i);
        }
      }
    const sev = items
      .map((f) => String(f.severity || ""))
      .sort((a, b) => (SEVERITY_ORDER.indexOf(a) + 99) % 99 - (SEVERITY_ORDER.indexOf(b) + 99) % 99)[0];
    const merged: F = { ...items[0], instances, severity: sev };
    merged.affected_host = Array.from(new Set(instances.map(hostOf).filter(Boolean))).join("\n");
    merged.affected_url = Array.from(new Set(instances.map((i) => i.affected_url).filter(Boolean))).join("\n");
    delete merged._verification;
    delete merged._verdict;
    return merged as T;
  });
}
