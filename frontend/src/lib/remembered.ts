import { cookies } from "next/headers";
import { decode, encode } from "next-auth/jwt";

/**
 * The account last used in this browser. Server only.
 *
 * Google hands out a refresh token when the user approves access, not on every
 * sign-in. Asking for approval every time guarantees one, and puts a consent
 * screen in front of someone who was here an hour ago. So the token is kept
 * instead, and a returning user goes straight through.
 *
 * What makes that safe to keep after signing out:
 *  - it is encrypted with AUTH_SECRET, httpOnly, and sent to /api/auth only;
 *  - it is not a way in. It is read only after Google has just authenticated
 *    someone, and used only if that someone is the same Google `sub`;
 *  - it lapses after REMEMBER_DAYS, and "Forget" deletes it.
 */
const COOKIE = "vapt_account";
const REMEMBER_DAYS = 90;
const MAX_AGE = REMEMBER_DAYS * 24 * 60 * 60;

export type Remembered = {
  sub: string;
  email: string;
  picture?: string;
  /** When this account last signed in here, ms. */
  at: number;
  refresh_token?: string;
  /** Google was already asked to renew approval and still sent no token. */
  asked?: boolean;
};

const secret = () => process.env.AUTH_SECRET || process.env.NEXTAUTH_SECRET || "";
const options = {
  httpOnly: true,
  sameSite: "lax" as const,
  secure: process.env.NODE_ENV === "production",
  path: "/api/auth",
};

export async function readRemembered(): Promise<Remembered | null> {
  const raw = cookies().get(COOKIE)?.value;
  if (!raw || !secret()) return null;
  try {
    const held = (await decode({ token: raw, secret: secret(), salt: COOKIE })) as unknown as Remembered | null;
    return held?.sub && held.email ? held : null;
  } catch {
    return null; // Lapsed, tampered with, or written under an older AUTH_SECRET.
  }
}

export async function writeRemembered(account: Remembered): Promise<void> {
  if (!secret()) return;
  const value = await encode({ token: { ...account }, secret: secret(), salt: COOKIE, maxAge: MAX_AGE });
  cookies().set(COOKIE, value, { ...options, maxAge: MAX_AGE });
}

export function forgetRemembered(): void {
  cookies().set(COOKIE, "", { ...options, maxAge: 0 });
}
