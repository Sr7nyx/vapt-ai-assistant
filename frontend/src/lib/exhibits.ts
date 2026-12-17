/** Exhibit numbers follow the order findings were logged (by id), so a number
 *  means the same finding on every page and survives filtering and re-sorting. */
export function exhibitMap(items: { id: number }[]): Map<number, number> {
  const m = new Map<number, number>();
  [...items].sort((a, b) => a.id - b.id).forEach((f, i) => m.set(f.id, i + 1));
  return m;
}

export const exhibitTag = (n: number | undefined) => String(n || 0).padStart(2, "0");

const SEV = ["Critical", "High", "Medium", "Low", "Informational"];
export const sevIndex = (s?: string) => {
  const i = SEV.indexOf(String(s || ""));
  return i < 0 ? SEV.length : i;
};
