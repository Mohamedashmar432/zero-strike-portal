import type { Metadata } from "next";
import { headers } from "next/headers";
import localFont from "next/font/local";
import "./globals.css";
import { AppProviders } from "@/providers/app-providers";

/**
 * Signal Room type pairing.
 *
 * Archivo — an industrial grotesque with tight apertures and a tall x-height.
 * Holds up at 11-12px in dense tables (where this app spends most of its time)
 * without the anonymous, every-startup feel of Inter or Hanken Grotesk.
 *
 * JetBrains Mono — carries every heading, metric readout, badge and micro-label,
 * not just code. Security engineers read hashes, CVE ids, file paths and line
 * numbers all day; making mono the *display* face states what the tool is
 * instead of decorating it. Slashed zero via `ss01`/`zero` (see globals.css).
 */
// Self-hosted (@fontsource-variable, latin subset) rather than next/font/google: that one downloads
// from fonts.googleapis.com at build time, which the Azure DevOps image build cannot reach, so the
// build failed with "next/font/google queries have exactly one entry".
const archivo = localFont({
  src: "../node_modules/@fontsource-variable/archivo/files/archivo-latin-wght-normal.woff2",
  variable: "--font-sans",
  weight: "100 900",
  display: "swap",
});

const jetbrainsMono = localFont({
  src: "../node_modules/@fontsource-variable/jetbrains-mono/files/jetbrains-mono-latin-wght-normal.woff2",
  variable: "--font-mono",
  weight: "100 800",
  display: "swap",
});

export const metadata: Metadata = {
  title: "thinkShield Portal",
  description: "Application security scanning, findings, and remediation.",
};

export default async function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  // Reading the request headers also makes every page render per request, which the nonce needs: it
  // is minted per request in proxy.ts, and a page built ahead of time would ship scripts the browser
  // then refuses to run.
  const nonce = (await headers()).get("x-nonce") ?? undefined;
  return (
    <html
      lang="en"
      className={`${archivo.variable} ${jetbrainsMono.variable} h-full antialiased`}
      suppressHydrationWarning
    >
      <body className="min-h-full flex flex-col">
        <AppProviders nonce={nonce}>{children}</AppProviders>
      </body>
    </html>
  );
}
