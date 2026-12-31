// Docs: the book's menu and one page, both read from /api/v1/docs.
//
// From 1024px the menu is a sidebar. On a phone the menu becomes the "All pages"
// page, linked above every Docs page. Pages never animate apart from hover.
import { useEffect, useState, type ReactNode } from "react";

import { ApiError } from "../api/client";
import { docSlug, getDocPage, getDocsMenu } from "../api/docs";
import type { DocGroup, DocPage } from "../api/schema";
import { Markdown } from "../components/Markdown";

const WIDE_QUERY = "(min-width: 1024px)";
const BOOK_BLOB = "https://github.com/maziazi-labs/raksa/blob/gitbook/";

const LINK_CLASS =
  "font-semibold text-ink underline underline-offset-2 hover:text-ink-2";

type MenuState =
  | { status: "loading" }
  | { status: "ready"; groups: DocGroup[] }
  | { status: "error"; message: string };

type PageState =
  | { status: "loading"; path: string }
  | { status: "ready"; path: string; page: DocPage }
  | { status: "error"; path: string; statusCode: number | null; message: string };

function useWideScreen(): boolean {
  const read = () =>
    typeof window.matchMedia === "function"
      ? window.matchMedia(WIDE_QUERY).matches
      : true;
  const [wide, setWide] = useState(read);

  useEffect(() => {
    if (typeof window.matchMedia !== "function") return;
    const query = window.matchMedia(WIDE_QUERY);
    const sync = () => setWide(query.matches);
    sync();
    query.addEventListener?.("change", sync);
    return () => query.removeEventListener?.("change", sync);
  }, []);

  return wide;
}

function errorMessage(error: unknown): string {
  if (error instanceof Error && error.message !== "") return error.message;
  return "The docs could not be loaded.";
}

/** "31 December 2026 at 14:05" in UTC, as the API sends `fetched_at`. */
export function formatSavedAt(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  const day = new Intl.DateTimeFormat("en-GB", {
    day: "numeric",
    month: "long",
    year: "numeric",
    timeZone: "UTC",
  }).format(date);
  const time = new Intl.DateTimeFormat("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
    timeZone: "UTC",
  }).format(date);
  return `${day} at ${time}`;
}

function MenuGroups({ groups, activePath }: { groups: DocGroup[]; activePath: string }) {
  return (
    <div className="flex flex-col gap-3">
      {groups.map((group) => (
        <div key={group.title} className="flex flex-col">
          <div className="px-3 pb-1 pt-2 text-sm font-semibold leading-[22px] text-ink-2">
            {group.title}
          </div>
          {group.pages.map((page) => {
            const slug = docSlug(page.path);
            const active = slug === activePath;
            return (
              <a
                key={page.path}
                href={`#/docs/${slug}`}
                aria-current={active ? "page" : undefined}
                className={`flex min-h-11 items-center rounded-sm px-3 py-2 text-[15px] leading-6 ${
                  active
                    ? "bg-raised font-semibold text-ink"
                    : "text-ink-2 hover:bg-raised hover:text-ink"
                }`}
              >
                {page.title}
              </a>
            );
          })}
        </div>
      ))}
    </div>
  );
}

function ErrorNotice({
  title,
  message,
  onRetry,
}: {
  title: string;
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      className="flex flex-col gap-2 rounded-sm bg-notice-field px-4 py-3 text-ink"
    >
      <h2 className="text-xl font-semibold leading-7">{title}</h2>
      <p className="text-[15px] leading-6 lg:text-base lg:leading-6">{message}</p>
      {onRetry !== undefined && (
        <button
          type="button"
          onClick={onRetry}
          className="min-h-11 self-start rounded-sm border border-line-strong px-4 py-2.5 text-sm font-semibold leading-[22px] text-ink hover:bg-raised"
        >
          Try again
        </button>
      )}
    </div>
  );
}

function SavedNotice({ page, path }: { page: DocPage; path: string }) {
  return (
    <div
      role="status"
      className="flex flex-col gap-1 rounded-sm bg-notice-field px-4 pb-2 pt-3"
    >
      <p className="text-[15px] leading-6 text-ink lg:text-base lg:leading-6">
        GitHub does not answer. You are reading a copy saved on{" "}
        {formatSavedAt(page.fetched_at)}.
      </p>
      <a
        href={`${BOOK_BLOB}${path}.md`}
        className={`inline-flex min-h-11 items-center self-start text-[15px] leading-6 lg:text-base lg:leading-6 ${LINK_CLASS}`}
      >
        Read it on GitHub
      </a>
    </div>
  );
}

export function Docs({ docPath }: { docPath: string }) {
  const wide = useWideScreen();
  const [menuRetry, setMenuRetry] = useState(0);
  const [menuState, setMenuState] = useState<MenuState>({ status: "loading" });
  const [retryKey, setRetryKey] = useState(0);
  const [pageState, setPageState] = useState<PageState | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    setMenuState({ status: "loading" });
    getDocsMenu({ signal: controller.signal })
      .then((menu) => {
        if (!controller.signal.aborted) {
          setMenuState({ status: "ready", groups: menu.groups });
        }
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted) return;
        setMenuState({ status: "error", message: errorMessage(error) });
      });
    return () => controller.abort();
  }, [menuRetry]);

  const groups = menuState.status === "ready" ? menuState.groups : null;
  const firstPath = groups?.flatMap((group) => group.pages)[0]?.path;
  const targetPath =
    docPath !== ""
      ? docPath
      : wide && firstPath !== undefined
        ? docSlug(firstPath)
        : null;

  useEffect(() => {
    if (targetPath === null) return;
    const controller = new AbortController();
    setPageState({ status: "loading", path: targetPath });
    getDocPage(`${targetPath}.md`, { signal: controller.signal })
      .then((page) => {
        if (!controller.signal.aborted) {
          setPageState({ status: "ready", path: targetPath, page });
        }
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted) return;
        setPageState({
          status: "error",
          path: targetPath,
          statusCode: error instanceof ApiError ? error.status : null,
          message: errorMessage(error),
        });
      });
    return () => controller.abort();
  }, [targetPath, retryKey]);

  const showAllPages = !wide && docPath === "";
  const currentPage = pageState !== null && pageState.path === targetPath ? pageState : null;
  const retryMenu = () => setMenuRetry((key) => key + 1);

  const menuError =
    menuState.status === "error" ? (
      <ErrorNotice
        title="Could not load the Docs"
        message={menuState.message}
        onRetry={retryMenu}
      />
    ) : null;

  let content: ReactNode;
  if (menuState.status === "error") {
    content = menuError;
  } else if (targetPath === null) {
    content =
      groups !== null ? (
        <p role="status" className="text-[15px] leading-6 text-ink-2">
          The book has no pages yet.
        </p>
      ) : (
        <p role="status" className="text-[15px] leading-6 text-ink-2">
          Loading the menu…
        </p>
      );
  } else if (currentPage === null || currentPage.status === "loading") {
    content = (
      <p role="status" className="text-[15px] leading-6 text-ink-2">
        Loading the page…
      </p>
    );
  } else if (currentPage.status === "error") {
    content =
      currentPage.statusCode === 404 ? (
        <div
          role="alert"
          className="flex flex-col gap-2 rounded-sm bg-notice-field px-4 py-3 text-ink"
        >
          <h2 className="text-xl font-semibold leading-7">This page does not exist</h2>
          <p className="text-[15px] leading-6 lg:text-base lg:leading-6">
            The page is not in the book.{" "}
            <a href="#/docs" className={LINK_CLASS}>
              Open Docs
            </a>{" "}
            to pick another.
          </p>
        </div>
      ) : (
        <ErrorNotice
          title="Could not load this page"
          message={currentPage.message}
          onRetry={() => setRetryKey((key) => key + 1)}
        />
      );
  } else {
    const page = currentPage.page;
    content = (
      <article className="flex min-w-0 flex-col gap-7 lg:gap-8">
        {page.source !== "github" && <SavedNotice page={page} path={targetPath} />}
        <div className="flex flex-col gap-2">
          <h1
            id="page-heading"
            tabIndex={-1}
            className="text-2xl font-semibold leading-8 text-ink lg:text-[32px] lg:leading-10"
          >
            {page.title}
          </h1>
          {page.description !== "" && (
            <p className="text-[15px] leading-6 text-ink-2 lg:text-base lg:leading-6">
              {page.description}
            </p>
          )}
        </div>
        <Markdown markdown={page.markdown} docPath={targetPath} />
      </article>
    );
  }

  return (
    <div className="flex flex-1 flex-col lg:flex-row">
      {!showAllPages && (
        <nav
          aria-label="Docs"
          className="hidden w-[296px] shrink-0 flex-col gap-3 bg-sunken px-4 pb-8 pt-6 lg:flex"
        >
          {groups !== null ? (
            <MenuGroups groups={groups} activePath={targetPath ?? ""} />
          ) : menuState.status === "loading" ? (
            <p role="status" className="px-3 py-2 text-[15px] leading-6 text-ink-2">
              Loading the menu…
            </p>
          ) : null}
        </nav>
      )}
      <div className="flex min-w-0 flex-1 flex-col">
        {docPath !== "" && (
          <a
            href="#/docs"
            className={`flex min-h-11 items-center border-b border-line px-4 py-3 text-[15px] leading-6 lg:hidden ${LINK_CLASS}`}
          >
            All pages
          </a>
        )}
        {showAllPages ? (
          <div className="flex flex-col gap-4 px-1 pb-8 pt-6">
            <h1
              id="page-heading"
              tabIndex={-1}
              className="px-3 text-2xl font-semibold leading-8 text-ink"
            >
              All pages
            </h1>
            {groups !== null ? (
              <MenuGroups groups={groups} activePath="" />
            ) : menuState.status === "error" ? (
              <div className="px-3">{menuError}</div>
            ) : (
              <p role="status" className="px-3 text-[15px] leading-6 text-ink-2">
                Loading the menu…
              </p>
            )}
          </div>
        ) : (
          <div className="px-4 pb-8 pt-6 lg:px-12 lg:pb-14 lg:pl-16 lg:pt-10">
            <div className="flex min-w-0 max-w-[760px] flex-col gap-7 lg:gap-8">
              {content}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
