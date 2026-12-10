import { api } from "@/lib/api";

/**
 * Commit candidates in chunks.
 *
 * The backend writes each request in one transaction, so a chunk either lands
 * whole or not at all. Chunking keeps every request small and quick, gives the
 * page something to report while a large scan goes in, and means a failure
 * names how far it got instead of leaving the user guessing what was saved.
 */
const CHUNK = 25;

export type CommitTotals = { committed: number; skipped: number; merged: number; updated: number };

export async function commitInChunks(
  token: string | undefined,
  projectId: number,
  items: Record<string, unknown>[],
  opts: { merge: boolean; onProgress?: (done: number, total: number) => void }
): Promise<CommitTotals> {
  const totals: CommitTotals = { committed: 0, skipped: 0, merged: 0, updated: 0 };
  for (let start = 0; start < items.length; start += CHUNK) {
    const chunk = items.slice(start, start + CHUNK);
    opts.onProgress?.(start, items.length);
    try {
      const r = await api.commitCandidates(token, projectId, chunk, opts.merge);
      totals.committed += r.committed || 0;
      totals.skipped += r.skipped || 0;
      totals.merged += r.merged || 0;
      totals.updated += r.updated || 0;
    } catch (e) {
      const saved = start === 0 ? "Nothing was saved" : `The first ${start} of ${items.length} were saved`;
      throw new Error(`${saved}; the rest failed: ${(e as Error).message}`);
    }
  }
  opts.onProgress?.(items.length, items.length);
  return totals;
}

export function commitMessage(t: CommitTotals): string {
  const parts = [`Committed ${t.committed}`];
  if (t.merged) parts.push(`added ${t.merged} instance(s) to ${t.updated} existing finding(s)`);
  if (t.skipped) parts.push(`skipped ${t.skipped} already present`);
  return parts.join(", ");
}
