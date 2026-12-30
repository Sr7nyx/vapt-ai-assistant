/**
 * What a visitor can try on the sign-in page: four questions, one invented shop.
 *
 * Nothing here is written for effect. backend/tests/test_signin_proof.py puts the
 * same exchanges through the engine and fails if an outcome or a sentence differs
 * from what it returns. Change them together.
 */

/* ---- Is it real? ---------------------------------------------------------- */
export const ASK = {
  title: "Cross Site Scripting (Reflected)",
  why: "The evidence does not show the page's own answer to a payload, so whether it encodes the value is still open.",
  request: ["GET /search?q=%3Cscript%3Ealert%281%29%3C%2Fscript%3E HTTP/1.1", "Host: shop.example.test"],
};
export type Answer = { pick: string; body: string; status: "Confirmed" | "False Positive" | "Need Review"; said: string };
export const ANSWERS: Answer[] = [
  {
    pick: "Script comes back",
    body: "<p>Results for <script>alert(1)</script></p>",
    status: "Confirmed",
    said: "The payload is returned unencoded in the HTML body, which is an executable context.",
  },
  {
    pick: "Comes back encoded",
    body: "<p>Results for &lt;script&gt;alert(1)&lt;/script&gt;</p>",
    status: "False Positive",
    said: "The payload is returned encoded rather than raw, which is what a response that handles the input correctly does.",
  },
  {
    pick: "Doesn’t come back",
    body: "<p>No results</p>",
    status: "Need Review",
    said: "A payload was submitted but does not appear in this response.",
  },
];

/* ---- Who else gets in? ---------------------------------------------------- */
export const ACCOUNTS = ["Admin", "Alice", "Bob", "Visitor"];
export const BROKEN = "An account got in that should not";
export const HOLDS = "Works as you marked it";
export type Choice = { policy: string; label: string; allow: boolean[] };
export type Row = { path: string; got: boolean[]; unmarked: string; choices: Choice[] };
export const ROWS: Row[] = [
  {
    path: "/api/orders/1001",
    got: [true, true, true, false],
    unmarked: "Worth a look: Alice and Bob both see the same personal details",
    choices: [
      { policy: "only:2", label: "Only Alice and Admin", allow: [true, true, false, false] },
      { policy: "only:3", label: "Only Bob and Admin", allow: [true, false, true, false] },
      { policy: "user", label: "Anyone signed in", allow: [true, true, true, false] },
    ],
  },
  {
    path: "/api/admin/users",
    got: [true, true, false, false],
    unmarked: "Worth a look: the address looks like it is for staff",
    choices: [
      { policy: "admin", label: "Only Admin", allow: [true, false, false, false] },
      { policy: "user", label: "Anyone signed in", allow: [true, true, true, false] },
    ],
  },
  {
    path: "/api/products",
    got: [true, true, true, true],
    unmarked: "Several accounts see this, and nothing suggests they should not",
    choices: [
      { policy: "user", label: "Anyone signed in", allow: [true, true, true, false] },
      { policy: "guest", label: "Everyone", allow: [true, true, true, true] },
    ],
  },
];

/* ---- Is anyone using it? -------------------------------------------------- */
/** Public record, not an example. Published by NVD on 24 January 2024; CISA added
 *  it to its list on 19 August 2024 and marks it as used by ransomware. */
export const WATCHED = {
  cve: "CVE-2024-23897",
  name: "Jenkins CLI path traversal",
  published: Date.UTC(2024, 0, 24),
  /** Days from publication to the listing. */
  days: 208,
};

/* ---- Is it fixed? --------------------------------------------------------- */
export type Recheck = { pick: string; headers: [boolean, boolean]; outcome: "fixed" | "open"; said: string };
export const RECHECKS: Recheck[] = [
  {
    pick: "Fixed in both replies",
    headers: [true, true],
    outcome: "fixed",
    said: "X-Frame-Options is claimed missing but is present on this response. Asked twice, same answer.",
  },
  {
    pick: "Fixed in one",
    headers: [true, false],
    outcome: "open",
    said: "Fixed in one reply and still there in the next, so the fix has not reached every server. X-Frame-Options is absent from this response.",
  },
];
