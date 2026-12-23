"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

const LINKS = [
  { href: "/", label: "Samples", match: (p: string) => p === "/" || p.startsWith("/samples") },
  { href: "/compare", label: "Compare", match: (p: string) => p.startsWith("/compare") },
  { href: "/research", label: "Research", match: (p: string) => p.startsWith("/research") },
];

export function Nav() {
  const path = usePathname();
  return (
    <nav aria-label="Main" className="segmented">
      {LINKS.map((link) => (
        <Link key={link.href} href={link.href} aria-current={link.match(path) ? "true" : undefined}>
          {link.label}
        </Link>
      ))}
    </nav>
  );
}
