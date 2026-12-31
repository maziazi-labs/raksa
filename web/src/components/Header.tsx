// Site-wide header: brand plus links to pages that exist today.
import { ROUTES, type RouteInfo } from "../router";

export function Header({ route }: { route: RouteInfo }) {
  return (
    <header className="border-b border-line bg-surface">
      <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-x-6 gap-y-1 px-4 py-3 sm:px-8">
        <a
          href="#/"
          className="flex min-h-11 flex-wrap items-center gap-x-3 gap-y-0.5 rounded-sm"
        >
          <span className="text-xl font-semibold leading-7 text-ink">Raksa</span>
          <span className="text-sm leading-[22px] text-ink-2">
            Security gate for FastAPI services
          </span>
        </a>
        <nav aria-label="Main" className="flex flex-wrap items-center gap-1">
          {ROUTES.map((item) => {
            const active = item.id === route.id;
            return (
              <a
                key={item.id}
                href={`#${item.path}`}
                aria-current={active ? "page" : undefined}
                className={`inline-flex min-h-11 items-center rounded-sm px-3 py-2 text-sm leading-[22px] ${
                  active
                    ? "bg-raised font-semibold text-ink"
                    : "text-ink-2 hover:bg-raised hover:text-ink"
                }`}
              >
                {item.label}
              </a>
            );
          })}
        </nav>
      </div>
    </header>
  );
}
