// Self-hosted, so no request leaves for a font CDN and the build needs no network.
// Archivo carries the whole interface: its width axis gives condensed exhibit
// numbers and stamps and wider display settings from one file. Monospace is kept
// for what is actually code or data -- requests, URLs, identifiers -- and nothing else.
import "@fontsource-variable/archivo/standard.css";
import "@fontsource-variable/jetbrains-mono/index.css";
import "./globals.css";
import { ReactNode } from "react";
import type { Metadata, Viewport } from "next";
import Providers from "@/components/Providers";
import AppShell from "@/components/AppShell";

// Absolute URLs are required for social previews. Vercel injects VERCEL_URL on
// every deployment, so preview builds advertise themselves rather than pointing
// their cards at production.
const siteUrl =
  process.env.NEXT_PUBLIC_SITE_URL ||
  (process.env.VERCEL_URL ? `https://${process.env.VERCEL_URL}` : "https://vapt-ai-assistant.vercel.app");

const title = "VAPT Console";
const description =
  "An AI-assisted workspace for penetration testing, built so the AI is assumed wrong until proven otherwise. Deterministic CVSS, evidence grounding, and a skeptical reviewer that argues the false-positive case before anything reaches a report.";

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl),
  title: { default: title, template: "%s | VAPT Console" },
  description,
  applicationName: title,
  authors: [{ name: "VAPT Console" }],
  keywords: [
    "penetration testing", "VAPT", "vulnerability assessment", "AI security",
    "false positive triage", "OWASP", "CVSS", "security reporting",
  ],
  openGraph: {
    type: "website",
    url: siteUrl,
    siteName: title,
    title: "VAPT Console - AI-assisted VAPT, with guardrails",
    description,
    images: [{ url: "/og.png", width: 1200, height: 630, alt: "VAPT Console" }],
  },
  twitter: {
    card: "summary_large_image",
    title: "VAPT Console - AI-assisted VAPT, with guardrails",
    description,
    images: ["/og.png"],
  },
  // Nothing here should surface in search results: it is an authenticated tool,
  // and indexing a sign-in wall helps nobody.
  robots: { index: false, follow: false },
};

export const viewport: Viewport = {
  themeColor: "#0b0d0c",
  colorScheme: "dark",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    // suppressHydrationWarning: the bootstrap below rewrites data-motion before
    // React hydrates, so the attribute legitimately differs from the server HTML.
    <html lang="en" data-motion="on" suppressHydrationWarning>
      {/* Applied before paint. Without this the document renders with the default
          and then flips, which is a visible flash for anyone who chose reduced.

          It must live inside <head>. A <script> placed directly under <html> is
          moved into <head> by the HTML parser, so the DOM React hydrates no longer
          matches the tree it rendered: every page threw hydration error #418 and
          re-rendered from scratch on the client. */}
      <head>
        <script
          dangerouslySetInnerHTML={{
            __html:
              "try{var m=localStorage.getItem('vapt_motion');" +
              "document.documentElement.setAttribute('data-motion'," +
              "m==='system'||m==='reduced'?m:'on');}catch(e){}",
          }}
        />
      </head>
      <body>
        <a href="#main" className="skip-link">
          Skip to content
        </a>
        <Providers>
          <AppShell>{children}</AppShell>
        </Providers>
      </body>
    </html>
  );
}
