import type { Metadata, Viewport } from "next";
import { IBM_Plex_Mono, IBM_Plex_Sans } from "next/font/google";
import Link from "next/link";

import { CommandPalette } from "@/components/command-palette";
import { InlineScript } from "@/components/inline-script";
import { Nav } from "@/components/nav";
import { ThemeToggle } from "@/components/theme-toggle";

import "./globals.css";

const sans = IBM_Plex_Sans({
  subsets: ["latin"],
  weight: ["400", "500", "600"],
  variable: "--font-plex-sans",
});
const mono = IBM_Plex_Mono({
  subsets: ["latin"],
  weight: ["400", "500"],
  variable: "--font-plex-mono",
});

const description = "Windows binary analysis with evidence behind every finding.";

export const metadata: Metadata = {
  metadataBase: new URL("http://localhost:3000"),
  title: { default: "BLACKICE", template: "%s | BLACKICE" },
  description,
};

export const viewport: Viewport = {
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#f8fafc" },
    { media: "(prefers-color-scheme: dark)", color: "#0c1015" },
  ],
};

const THEME = `(function(){var t;try{t=localStorage.getItem("theme")}catch(e){}
if(t!=="light"&&t!=="dark")t=matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light";
document.documentElement.dataset.theme=t})()`;

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className={`${sans.variable} ${mono.variable}`} suppressHydrationWarning>
      <body>
        <InlineScript html={THEME} />
        <a href="#main" className="btn sr-only focus:not-sr-only focus:absolute focus:m-2 focus:z-20">
          Skip to content
        </a>
        <header className="header-fade bg-bg sticky top-0 z-10">
          <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-3 gap-y-2 px-5 py-3 sm:gap-x-6">
            <Link href="/" className="mono text-base font-medium">
              blackice
            </Link>
            <Nav />
            <div className="ml-auto flex items-center gap-1 sm:gap-2">
              <CommandPalette />
              <ThemeToggle />
            </div>
          </div>
        </header>
        <main id="main" className="mx-auto max-w-6xl px-5 pt-8 pb-20">
          {children}
        </main>
      </body>
    </html>
  );
}
