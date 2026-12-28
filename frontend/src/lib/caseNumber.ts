export function caseNumber(id: number | null | undefined): string {
  return id ? `C-${String(id).padStart(4, "0")}` : "C-\u00b7\u00b7\u00b7\u00b7";
}
