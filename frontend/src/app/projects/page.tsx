"use client";
import { useCallback, useEffect, useLayoutEffect, useState } from "react";
import { useSession } from "next-auth/react";
import { api } from "@/lib/api";
import { swr, readCache, invalidate } from "@/lib/cache";
import { warmProject } from "@/lib/warm";
import { useProject } from "@/lib/ProjectContext";
import { Project } from "@/lib/types";
import { useToast } from "@/components/Toast";
import { Skeleton } from "@/components/Loading";
import PageHead from "@/components/PageHead";
import { caseNumber } from "@/components/CustodyBar";
import { useRouter } from "next/navigation";
import { navigate } from "@/lib/transition";

export default function ProjectsPage() {
  const { data: session } = useSession();
  const token = session?.id_token;
  const { projectId, setProjectId } = useProject();
  const { notify } = useToast();
  const router = useRouter();
  const [projects, setProjects] = useState<Project[]>([]);
  const [loading, setLoading] = useState(() => !readCache<Project[]>("projects"));
  const [creating, setCreating] = useState(false);
  const [form, setForm] = useState({ name: "", client: "", scope: "" });

  // Cache-then-revalidate. Every page switch used to be a cold round trip to the
  // API, which on a free-tier instance is two to four seconds of skeleton for data
  // that has almost certainly not changed. The list now paints from cache
  // immediately and refreshes behind it.
  const load = useCallback(() => {
    if (!token) return;
    invalidate("projects");
    return swr<Project[]>("projects", () => api.listProjects(token), (value) => {
      setProjects(value);
      setLoading(false);
    });
  }, [token]);

  useLayoutEffect(() => {
    if (!token) return;
    return swr<Project[]>("projects", () => api.listProjects(token), (value) => {
      setProjects(value);
      setLoading(false);
    });
  }, [token]);

  const create = async () => {
    if (!form.name.trim()) return;
    setCreating(true);
    try {
      const p = await api.createProject(token, form);
      invalidate("overview");
      setForm({ name: "", client: "", scope: "" });
      setProjectId(p.id);
      notify(`Created "${p.name}"`, "success");
      load();
    } catch (e) {
      notify((e as Error).message, "error");
    } finally {
      setCreating(false);
    }
  };

  const del = async (p: Project) => {
    if (!confirm(`Delete project "${p.name}" and all its findings?`)) return;
    try {
      await api.deleteProject(token, p.id);
      invalidate("overview");
      if (projectId === p.id) setProjectId(null);
      notify("Project deleted", "success");
      load();
    } catch (e) {
      notify((e as Error).message, "error");
    }
  };

  const open = (p: Project) => {
    setProjectId(p.id);
    navigate(router, "/");
  };

  return (
    <div className="grid gap-8">
      <PageHead title="Projects">
        One project per engagement. Everything else in the console works against the one selected in the bar above; each
        gets a case number that stays with it.
      </PageHead>

      <div className="page-grid">
        <section className="min-w-0 grid gap-2" aria-label="Case files">
          <div className="flex items-baseline gap-3">
            <h2 className="text-[15px] font-semibold">Case files</h2>
            {projects.length > 0 && <span className="text-[13px] text-muted">{projects.length} in this account.</span>}
          </div>
          {loading ? (
            <Skeleton rows={3} />
          ) : projects.length === 0 ? (
            <div className="intake !min-h-[260px] cursor-default">
              <span className="text-[16px] font-semibold">No projects yet</span>
              <span className="text-[13px] text-muted max-w-[46ch]">
                A project holds an engagement&rsquo;s findings. Open the first one with the form beside this.
              </span>
            </div>
          ) : (
            <ul className="bench divide-y divide-border/60">
              {projects.map((p) => {
                const active = projectId === p.id;
                return (
                  <li key={p.id} className={`flex items-center gap-4 px-4 py-3.5 min-w-0 ${active ? "bg-raised/60" : ""}`}>
                    <span className="case-no">{caseNumber(p.id)}</span>
                    <span className="min-w-0 flex-1">
                      <span className="flex items-center gap-2 min-w-0">
                        <span className="truncate text-[15px] font-medium">{p.name}</span>
                        {active && <span className="text-[11px] text-accent font-semibold uppercase tracking-[0.06em] shrink-0">Open</span>}
                      </span>
                      <span className="flex flex-wrap gap-x-3 text-[12px] text-muted min-w-0">
                        <span>{p.client || "No client recorded"}</span>
                        {p.scope && <span className="font-mono text-[11.5px] truncate" translate="no">{p.scope}</span>}
                        {p.created_at && <span>Opened {String(p.created_at).slice(0, 10)}</span>}
                      </span>
                    </span>
                    <button
                      className="btn-sm shrink-0"
                      onClick={() => open(p)}
                      // Reaching for it is notice enough to have it ready.
                      onPointerEnter={() => token && warmProject(token, p.id)}
                      onFocus={() => token && warmProject(token, p.id)}
                    >
                      {active ? "Case board" : "Open"}
                    </button>
                    <button className="btn-sm-danger shrink-0" onClick={() => del(p)} aria-label={`Delete ${p.name}`}>
                      Delete
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        <aside className="side-panel grid gap-4 min-w-0">
          <h2 className="text-[15px] font-semibold">New project</h2>
          <div className="grid gap-3">
            <label className="field-inline">
              <span>Name</span>
              <input className="input" placeholder="acme-web-2026" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </label>
            <label className="field-inline">
              <span>Client</span>
              <input className="input" placeholder="Acme Ltd" value={form.client} onChange={(e) => setForm({ ...form, client: e.target.value })} />
            </label>
            <label className="field-inline">
              <span>Scope</span>
              <input className="input font-mono" placeholder="app.acme.test" value={form.scope} onChange={(e) => setForm({ ...form, scope: e.target.value })} />
            </label>
          </div>
          <button className="btn h-11 text-[15px]" onClick={create} disabled={creating || !form.name.trim()}>
            {creating ? "Opening\u2026" : "Open project"}
          </button>
          <p className="text-[12px] text-muted">It becomes the selected project, and gets the next case number.</p>
        </aside>
      </div>
    </div>
  );
}
