"use client";
import { useRef, useState } from "react";
import { useSession } from "next-auth/react";
import { api } from "@/lib/api";
import { AccessLevel, AccessMatrix } from "@/lib/types";
import Modal from "./Modal";
import { Spinner } from "./Loading";

const KINDS: { level: AccessLevel; label: string; hint: string; name: string }[] = [
  { level: "admin", label: "Administrator", hint: "Has the most access", name: "Admin" },
  { level: "user", label: "Signed-in user", hint: "An ordinary account", name: "User A" },
  { level: "guest", label: "Not signed in", hint: "No session at all", name: "Visitor" },
];

/** What one account received: a file or a paste, under a name. */
export default function AccessCapture({ projectId, taken, onDone, onClose }: {
  projectId: number;
  taken: { name: string; level: AccessLevel }[];
  onDone: (m: AccessMatrix & { added: number; skipped: number }, name: string) => void;
  onClose: () => void;
}) {
  const { data: session } = useSession();
  // The next account usually missing: an administrator, a user, a visitor, then more users.
  const first = KINDS.find((k) => !taken.some((t) => t.level === k.level)) || KINDS[1];
  const free = (k: (typeof KINDS)[number]) => {
    if (k.level !== "user") return k.name;
    const letter = ["A", "B", "C", "D", "E"].find((x) => !taken.some((t) => t.name === `User ${x}`)) || "F";
    return `User ${letter}`;
  };
  const [level, setLevel] = useState<AccessLevel>(first.level);
  const [name, setName] = useState(free(first));
  const [files, setFiles] = useState<File[]>([]);
  const [text, setText] = useState("");
  const [over, setOver] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const again = taken.some((t) => t.name === name.trim());

  const submit = async () => {
    setBusy(true);
    setError("");
    try {
      onDone(await api.accessCapture(session?.id_token, projectId, { name: name.trim(), level, files, text }), name.trim());
    } catch (e) {
      setError((e as Error).message);
      setBusy(false);
    }
  };

  return (
    <Modal
      title="Add an account"
      onClose={onClose}
      footer={
        <>
          <button className="btn-sm" onClick={onClose}>Cancel</button>
          <button className="btn" onClick={submit} disabled={busy || !name.trim() || (!files.length && !text.trim())}>
            {busy ? <span className="flex items-center gap-2"><Spinner /> Reading</span> : again ? `Add to ${name.trim()}` : "Add account"}
          </button>
        </>
      }
    >
      <div className="grid grid-cols-[minmax(0,1fr)] gap-5">
        <fieldset className="grid sm:grid-cols-3 gap-2">
          <legend className="text-[13px] text-muted mb-1.5">What kind of account made these requests?</legend>
          {KINDS.map((k) => (
            <label key={k.level} className={`rounded border px-3 py-2.5 cursor-pointer transition-colors duration-150 has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-accent/60 ${level === k.level ? "border-accent/70 bg-accent/[0.05]" : "border-border hover:border-[#3a423c]"}`}>
              <input
                type="radio"
                name="level"
                className="sr-only"
                checked={level === k.level}
                onChange={() => {
                  setLevel(k.level);
                  setName(free(k));
                }}
              />
              <span className="block text-[14px] font-medium">{k.label}</span>
              <span className="block text-[12.5px] text-muted">{k.hint}</span>
            </label>
          ))}
        </fieldset>
        <label className="grid gap-1.5">
          <span className="text-[13px] text-muted">Name</span>
          <input className="input" value={name} maxLength={40} onChange={(e) => setName(e.target.value)} />
          {again && <span className="text-[12.5px] text-muted">{name.trim()} is already here. These requests are added to it.</span>}
        </label>
        <div className="grid gap-1.5">
          <span className="text-[13px] text-muted">What it received</span>
          <input ref={input} type="file" multiple accept=".xml,.har,.json,.txt" className="hidden"
            onChange={(e) => {
              setFiles(Array.from(e.target.files || []));
              e.target.value = "";
            }} />
          <button
            type="button"
            className={`rounded-md border border-dashed px-4 py-6 text-center transition-colors duration-150 ${over ? "border-accent bg-accent/[0.05]" : "border-border hover:border-accent/60"}`}
            onClick={() => input.current?.click()}
            onDragOver={(e) => {
              e.preventDefault();
              setOver(true);
            }}
            onDragLeave={() => setOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setOver(false);
              setFiles(Array.from(e.dataTransfer.files));
            }}
          >
            <span className="block text-[14px] font-medium">{files.length ? files.map((f) => f.name).join(", ") : "Choose a file, or drop it here"}</span>
            <span className="block text-[12.5px] text-muted mt-1">Burp &ldquo;Save items&rdquo; (.xml) or a browser recording (.har)</span>
          </button>
          <details className="text-[13px]">
            <summary className="text-muted cursor-pointer hover:text-text py-1">Or paste requests with their responses</summary>
            <textarea className="input font-mono text-[12px] min-h-[120px] mt-1.5 w-full" value={text} onChange={(e) => setText(e.target.value)} spellCheck={false}
              placeholder={"GET /api/users HTTP/1.1\nHost: app.acme.test\n\nHTTP/1.1 200 OK\n\n[\u2026]"} />
          </details>
        </div>
        <p className="text-[12.5px] text-muted leading-relaxed">Cookies, tokens and passwords are removed while the file is read. They are never stored.</p>
        {error && <p role="alert" className="text-[14px] text-danger">{error}</p>}
      </div>
    </Modal>
  );
}
