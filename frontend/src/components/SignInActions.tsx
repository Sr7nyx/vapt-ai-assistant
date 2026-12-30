"use client";
import { useEffect, useRef, useState } from "react";
import { signIn } from "next-auth/react";
import { EVAL_URL, GithubButton } from "./SourceLinks";
import { markSignInStarted } from "@/lib/handoff";
import { ago, forgetLastAccount, LastAccount, loadLastAccount } from "@/lib/lastAccount";

/** Past this the ordinary button shows, whatever the lookup is still doing. */
const LOOKUP_MS = 900;
const FORGOT = "vapt:account-forgotten";

function GoogleMark({ size = 17 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true">
      <path
        fill="currentColor"
        d="M21.35 11.1h-9.17v2.98h5.27c-.23 1.4-1.6 4.1-5.27 4.1-3.17 0-5.76-2.62-5.76-5.85s2.59-5.85 5.76-5.85c1.8 0 3.01.77 3.7 1.43l2.52-2.43C16.9 3.6 14.76 2.7 12.18 2.7 6.98 2.7 2.7 6.98 2.7 12.18s4.28 9.48 9.48 9.48c5.47 0 9.1-3.85 9.1-9.27 0-.62-.07-1.1-.17-1.29z"
      />
    </svg>
  );
}

function Avatar({ account }: { account: LastAccount }) {
  const [broken, setBroken] = useState(false);
  return (
    <span className="relative shrink-0 h-8 w-8" aria-hidden="true">
      {account.picture && !broken ? (
        // eslint-disable-next-line @next/next/no-img-element
        <img
          src={account.picture}
          alt=""
          width={32}
          height={32}
          referrerPolicy="no-referrer"
          onError={() => setBroken(true)}
          className="h-8 w-8 rounded-full object-cover"
        />
      ) : (
        <span className="h-8 w-8 rounded-full bg-bone text-[#0b0d0c] grid place-items-center text-[14px] font-bold uppercase">
          {account.email[0]}
        </span>
      )}
      <span className="absolute -right-1 -bottom-1 h-4 w-4 rounded-full bg-bg text-text grid place-items-center">
        <GoogleMark size={10} />
      </span>
    </span>
  );
}

/**
 * The way in. A browser that has been here before is offered its last account,
 * and Google is told which one, so a click goes straight through if that account
 * is still signed in there. Everyone else gets the ordinary button.
 */
export default function SignInActions({ again = false }: { /** The second one on the page. */ again?: boolean }) {
  // undefined: still finding out.
  const [last, setLast] = useState<LastAccount | null | undefined>(undefined);
  const [leaving, setLeaving] = useState<"last" | "other" | null>(null);
  const [approving, setApproving] = useState(false);
  const [note, setNote] = useState("");
  const signInRef = useRef<HTMLButtonElement>(null);
  const refocus = useRef(false);
  const resumed = useRef(false);

  const go = async (how: "last" | "other", params: Record<string, string>) => {
    setNote("");
    setLeaving(how);
    // Recorded before the redirect: the page is about to be destroyed, so nothing
    // in memory survives to say this happened.
    markSignInStarted();
    try {
      await signIn("google", { redirectTo: "/" }, params);
    } catch {
      setLeaving(null);
      setNote("Couldn’t reach the sign-in service. Try again.");
    }
  };
  const hint = (a: LastAccount) => ({ login_hint: a.email, ...(a.needsConsent ? { prompt: "consent" } : {}) });

  useEffect(() => {
    let live = true;
    const cap = setTimeout(() => live && setLast((v) => v ?? null), LOOKUP_MS);
    loadLastAccount().then((found) => {
      if (!live) return;
      setLast(found);
      // Sent back by the server (auth.ts): Google let them in but gave no way to
      // keep the session alive, which takes one approval.
      const url = new URL(window.location.href);
      if (!again && url.searchParams.has("approve") && !resumed.current) {
        resumed.current = true;
        window.history.replaceState(null, "", "/");
        if (found) {
          setApproving(true);
          go("last", { ...hint(found), prompt: "consent" });
        }
      }
    });
    // Back from Google with the browser's back button: the page may be restored
    // exactly as it was left, mid-click.
    const onShow = (e: PageTransitionEvent) => {
      if (!e.persisted) return;
      setLeaving(null);
      setApproving(false);
    };
    window.addEventListener("pageshow", onShow);
    // Forgotten in one place on the page is forgotten in the other.
    const onForgot = () => setLast(null);
    window.addEventListener(FORGOT, onForgot);
    return () => {
      live = false;
      clearTimeout(cap);
      window.removeEventListener("pageshow", onShow);
      window.removeEventListener(FORGOT, onForgot);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (last === null && refocus.current) {
      refocus.current = false;
      signInRef.current?.focus();
    }
  }, [last]);

  const forget = async () => {
    setNote("");
    if (await forgetLastAccount()) {
      refocus.current = true;
      window.dispatchEvent(new Event(FORGOT));
    } else setNote("Couldn’t forget this account. Try again.");
  };

  // The space is held, so nothing below moves when the answer arrives.
  if (last === undefined) return <div className="h-[104px] sm:h-11" aria-busy="true" />;

  return (
    <div className="float-in max-w-lg">
      {last ? (
        <>
          <button
            type="button"
            className="account-row"
            disabled={!!leaving}
            aria-label={`Sign in with Google as ${last.email}`}
            onClick={() => go("last", hint(last))}
          >
            <span className="flex-1 min-w-0 flex items-center gap-3.5 px-3.5">
              <Avatar account={last} />
              <span className="min-w-0 grid gap-0.5">
                <span className="truncate text-[15px] font-medium leading-tight" translate="no">
                  {last.email}
                </span>
                <span className="truncate text-[12.5px] leading-tight text-muted">
                  {approving
                    ? "Google needs your approval once more"
                    : leaving === "last"
                      ? "Opening Google…"
                      : `Last used ${ago(last.at)}`}
                </span>
              </span>
            </span>
            <span className="account-go" aria-hidden="true">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
                <path d="M4 12h15M13 6l6 6-6 6" />
              </svg>
            </span>
          </button>
          <div className="flex flex-wrap items-center gap-x-5 mt-1.5 text-[13.5px]">
            <button
              type="button"
              className="h-11 sm:h-8 font-medium text-text underline underline-offset-4 decoration-border hover:decoration-accent disabled:opacity-50"
              disabled={!!leaving}
              onClick={() => go("other", { prompt: "select_account consent" })}
            >
              {leaving === "other" ? "Opening Google…" : "Sign in with another account"}
            </button>
            <button
              type="button"
              className="h-11 sm:h-8 text-muted hover:text-text disabled:opacity-50"
              disabled={!!leaving}
              onClick={forget}
              aria-label={`Forget ${last.email} on this browser`}
            >
              Forget this one
            </button>
          </div>
        </>
      ) : (
        <div className="flex flex-col sm:flex-row gap-2.5">
          <button
            ref={signInRef}
            type="button"
            className={`btn h-11 min-h-[44px] text-[15px] ${again ? "w-full sm:w-72" : "flex-1"}`}
            disabled={!!leaving}
            onClick={() => go("other", { prompt: "consent" })}
          >
            <GoogleMark />
            {leaving ? "Opening Google…" : "Sign in with Google"}
          </button>
          {!again && (
            // flex: the link stretches to the button's height.
            <div className="sm:w-60 flex h-11">
              <GithubButton full label="See how it&rsquo;s tested" href={EVAL_URL} />
            </div>
          )}
        </div>
      )}
      <p role="status" className={`text-[13px] text-danger ${note ? "mt-2" : ""}`}>
        {note}
      </p>
    </div>
  );
}
