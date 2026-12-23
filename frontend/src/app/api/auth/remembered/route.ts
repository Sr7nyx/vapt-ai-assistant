import { NextResponse } from "next/server";
import { forgetRemembered, readRemembered } from "@/lib/remembered";

export const dynamic = "force-dynamic";
const headers = { "Cache-Control": "no-store" };

/** Who the sign-in page may offer to continue as. Never the token itself. */
export async function GET() {
  const held = await readRemembered();
  return NextResponse.json(
    held && { email: held.email, picture: held.picture, at: held.at, needsConsent: !held.refresh_token },
    { headers },
  );
}

export async function DELETE() {
  forgetRemembered();
  return new NextResponse(null, { status: 204, headers });
}
