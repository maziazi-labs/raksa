// Site-wide footer, shown on every page.
const LINK_CLASS =
  "inline-flex min-h-11 items-center text-sm font-semibold leading-[22px] text-ink underline underline-offset-2 hover:text-ink-2";

const LINKS = [
  { label: "GitHub repository", href: "https://github.com/maziazi-labs/raksa" },
  { label: "Docs", href: "#/docs" },
  { label: "Common questions", href: "#/docs/help/faq" },
  { label: "License", href: "https://github.com/maziazi-labs/raksa/blob/main/LICENSE" },
  {
    label: "Report a security problem",
    href: "https://github.com/maziazi-labs/raksa/security/advisories/new",
  },
] as const;

export function Footer() {
  return (
    <footer className="border-t border-line bg-surface">
      <div className="mx-auto flex max-w-[1440px] flex-col gap-2 px-4 py-5 sm:flex-row sm:flex-wrap sm:items-start sm:justify-between sm:gap-6 sm:px-8 sm:py-7">
        <div className="flex flex-col">
          <a href="https://github.com/maziazi-labs" className={LINK_CLASS}>
            Made by Maziazi Labs
          </a>
          <p className="text-sm leading-[22px] text-ink-2">
            © 2026 Maziazi Labs. Open source, Apache License 2.0.
          </p>
        </div>
        <div className="flex flex-col sm:flex-row sm:flex-wrap sm:gap-x-6">
          {LINKS.map((link) => (
            <a key={link.label} href={link.href} className={LINK_CLASS}>
              {link.label}
            </a>
          ))}
        </div>
      </div>
    </footer>
  );
}
