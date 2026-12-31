// Renders book Markdown as React. The text is untrusted: raw HTML is never
// parsed (no rehype-raw) and react-markdown's default URL filter stays on.
//
// GitBook blocks are handled before the Markdown is parsed: frontmatter is
// dropped, `hint` blocks in the three styles become coloured notes, and every
// other `{% ... %}` tag is removed while its text stays.
import {
  Children,
  cloneElement,
  isValidElement,
  useEffect,
  useRef,
  useState,
  type ComponentProps,
  type ReactElement,
  type ReactNode,
} from "react";
import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";

const HINT_BACKGROUND = {
  info: "bg-raised",
  warning: "bg-notice-field",
  danger: "bg-leak-field",
} as const;

type HintStyle = keyof typeof HINT_BACKGROUND;

const VERDICTS = new Set([
  "PASS_NO_EXPLOIT_CONFIRMED",
  "PATCHED_VERIFIED",
  "BLOCKED_EXPLOIT_CONFIRMED",
  "NEEDS_HUMAN_REVIEW",
  "ERROR_DEGRADED",
]);

const LINK_CLASS =
  "font-semibold text-ink underline underline-offset-2 hover:text-ink-2";

const FRONT_MATTER = /^---\r?\n[\s\S]*?\r?\n---\r?\n?/;
const HINT_BLOCK = /\{%\s*hint\s+style="(info|warning|danger)"\s*%\}([\s\S]*?)\{%\s*endhint\s*%\}/g;
const SHORTCODE = /\{%[\s\S]*?%\}/g;

interface Block {
  style: HintStyle | null;
  markdown: string;
}

function stripTags(text: string): string {
  return text.replace(SHORTCODE, "");
}

/** Split the Markdown on the three known hint styles, dropping every other tag. */
function splitBlocks(markdown: string): Block[] {
  const body = markdown.replace(FRONT_MATTER, "");
  const blocks: Block[] = [];
  let last = 0;
  for (const match of body.matchAll(HINT_BLOCK)) {
    const index = match.index ?? 0;
    const before = stripTags(body.slice(last, index)).trim();
    if (before !== "") blocks.push({ style: null, markdown: before });
    blocks.push({
      style: match[1] as HintStyle,
      markdown: stripTags(match[2] ?? "").trim(),
    });
    last = index + match[0].length;
  }
  const rest = stripTags(body.slice(last)).trim();
  if (rest !== "") blocks.push({ style: null, markdown: rest });
  return blocks;
}

function textOf(node: ReactNode): string {
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(textOf).join("");
  if (isValidElement<{ children?: ReactNode }>(node)) return textOf(node.props.children);
  return "";
}

function labelsOf(children: ReactNode): string[] {
  const sections = Children.toArray(children);
  const head = sections[0];
  if (!isValidElement<{ children?: ReactNode }>(head)) return [];
  const row = Children.toArray(head.props.children)[0];
  if (!isValidElement<{ children?: ReactNode }>(row)) return [];
  return Children.toArray(row.props.children).map((cell) => textOf(cell).trim());
}

interface TdProps {
  children?: ReactNode;
  /** Header text shown above the value when the table is stacked on a phone. */
  label?: string;
}

function VerdictMark({ name }: { name: string }) {
  switch (name) {
    case "PASS_NO_EXPLOIT_CONFIRMED":
      return (
        <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true" className="shrink-0">
          <path className="fill-intact" d="M0 6h6v6H0zM6 0h6v6H6zM6 12h6v6H6zM12 6h6v6h-6z" />
        </svg>
      );
    case "PATCHED_VERIFIED":
      return (
        <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true" className="shrink-0">
          <path
            className="fill-ink"
            d="M0 0h6v6H0zM0 6h6v6H0zM0 12h6v6H0zM6 0h6v6H6zM6 6h6v6H6zM6 12h6v6H6zM12 0h6v6h-6zM12 6h6v6h-6zM12 12h6v6h-6z"
          />
        </svg>
      );
    case "BLOCKED_EXPLOIT_CONFIRMED":
      return (
        <svg width="12" height="18" viewBox="0 0 12 18" aria-hidden="true" className="shrink-0">
          <path className="fill-leak" d="M6 0h6v6H6zM0 6h6v6H0zM6 12h6v6H6z" />
        </svg>
      );
    case "NEEDS_HUMAN_REVIEW":
      return (
        <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true" className="shrink-0">
          <path className="fill-line-strong" d="M0 0h18v18H0zM3 3v12h12V3z" />
        </svg>
      );
    case "ERROR_DEGRADED":
      return (
        <svg width="16" height="18" viewBox="0 0 16 18" aria-hidden="true" className="shrink-0">
          <path className="fill-line-strong" d="M0 0h3v18H0zM6.5 0h3v18h-3zM13 0h3v18h-3z" />
        </svg>
      );
    default:
      return null;
  }
}

function Table({ children }: ComponentProps<"table">) {
  const labels = labelsOf(children);
  const sections = Children.map(children, (section) => {
    if (!isValidElement<{ children?: ReactNode }>(section)) return section;
    const rows = Children.map(section.props.children, (row) => {
      if (!isValidElement<{ children?: ReactNode }>(row)) return row;
      const cells = Children.map(row.props.children, (cell, index) => {
        if (!isValidElement<{ children?: ReactNode }>(cell) || cell.type !== Td) return cell;
        return cloneElement(cell as ReactElement<TdProps>, {
          label: index === 0 ? undefined : labels[index],
        });
      });
      return cloneElement(row, {}, cells);
    });
    return cloneElement(section, {}, rows);
  });
  return (
    <div className="min-w-0 max-w-full">
      <table className="block w-full border-collapse text-left lg:table">{sections}</table>
    </div>
  );
}

function Thead({ children }: ComponentProps<"thead">) {
  return <thead className="hidden lg:table-header-group">{children}</thead>;
}

function Tbody({ children }: ComponentProps<"tbody">) {
  return <tbody className="block lg:table-row-group">{children}</tbody>;
}

function Tr({ children }: ComponentProps<"tr">) {
  return (
    <tr className="flex flex-col gap-1.5 border-b border-line py-3 lg:table-row lg:py-0">
      {children}
    </tr>
  );
}

function Th({ children }: ComponentProps<"th">) {
  return (
    <th
      scope="col"
      className="border-b border-line-strong pb-2 pr-6 text-left text-sm font-semibold leading-[22px] text-ink-2 last:pr-0"
    >
      {children}
    </th>
  );
}

function Td({ children, label }: TdProps) {
  const text = textOf(children).trim();
  const verdict = VERDICTS.has(text);
  const classes =
    label === undefined
      ? "block break-words text-[15px] font-semibold leading-6 text-ink lg:table-cell lg:py-3 lg:pr-6 lg:align-middle lg:text-[15px] lg:leading-6 lg:last:pr-0"
      : "block break-words text-[15px] leading-6 text-ink before:block before:text-[13px] before:leading-5 before:font-normal before:text-ink-2 before:content-[attr(data-label)] lg:table-cell lg:py-3 lg:pr-6 lg:align-middle lg:text-sm lg:font-normal lg:leading-[22px] lg:text-ink-2 lg:before:hidden lg:last:pr-0";
  return (
    <td className={classes} data-label={label}>
      {verdict ? (
        <span className="flex items-center gap-2.5 font-mono text-sm font-normal leading-[22px] text-ink">
          <VerdictMark name={text} />
          <span className="min-w-0 break-words">{children}</span>
        </span>
      ) : (
        children
      )}
    </td>
  );
}

function CodeBlock({ children }: ComponentProps<"pre">) {
  const preRef = useRef<HTMLPreElement>(null);
  const timer = useRef<number | undefined>(undefined);
  const [status, setStatus] = useState<"idle" | "copied" | "failed">("idle");

  useEffect(
    () => () => {
      window.clearTimeout(timer.current);
    },
    [],
  );

  const copy = async () => {
    try {
      const text = (preRef.current?.textContent ?? "").replace(/\n$/, "");
      await navigator.clipboard.writeText(text);
      setStatus("copied");
    } catch {
      setStatus("failed");
    }
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setStatus("idle"), 1600);
  };

  const label = status === "copied" ? "Copied" : status === "failed" ? "Copy failed" : "Copy";
  return (
    <div className="min-w-0 max-w-full overflow-hidden rounded-sm border border-line bg-term">
      <div className="flex items-center justify-between border-b border-line pl-4">
        <span className="text-[13px] leading-5 text-ink-2">Terminal</span>
        <button
          type="button"
          onClick={copy}
          aria-live="polite"
          className="min-h-11 px-4 py-2.5 text-sm font-semibold leading-[22px] text-ink underline underline-offset-2 hover:text-ink-2"
        >
          {label}
        </button>
      </div>
      <pre
        ref={preRef}
        className="min-w-0 overflow-x-auto p-4 font-mono text-sm leading-[22px] text-ink"
      >
        {children}
      </pre>
    </div>
  );
}

/** Rewrite a relative `.md` link against the current Docs page path. */
export function docLinkTarget(href: string, docPath: string): string {
  if (href === "" || href.startsWith("#") || href.startsWith("/")) return href;
  if (/^[a-z][a-z0-9+.-]*:/i.test(href)) return href;
  const [beforeHash = ""] = href.split("#");
  if (!beforeHash.endsWith(".md")) return href;
  const parts = docPath.split("/").filter(Boolean);
  parts.pop();
  for (const part of beforeHash.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") {
      if (parts.length === 0) return href;
      parts.pop();
    } else {
      parts.push(part);
    }
  }
  const last = parts.pop() ?? "";
  const slug = last.replace(/\.md$/, "");
  if (slug === "") return href;
  return `#/docs/${[...parts, slug].join("/")}`;
}

function buildComponents(docPath: string): Components {
  return {
    a: ({ href, children }) => {
      const target = href ? docLinkTarget(href, docPath) : "";
      if (target === "") return <>{children}</>;
      return (
        <a href={target} className={LINK_CLASS}>
          {children}
        </a>
      );
    },
    h1: ({ children }) => (
      <h1 className="text-2xl font-semibold leading-8 text-ink lg:text-[32px] lg:leading-10">
        {children}
      </h1>
    ),
    h2: ({ children }) => (
      <h2 className="mt-5 text-xl font-semibold leading-7 text-ink first:mt-0">{children}</h2>
    ),
    h3: ({ children }) => (
      <h3 className="mt-2 font-mono text-base font-semibold leading-6 text-ink">{children}</h3>
    ),
    p: ({ children }) => <p className="text-ink">{children}</p>,
    ul: ({ children }) => (
      <ul className="flex list-[square] flex-col gap-2 pl-5">{children}</ul>
    ),
    ol: ({ children }) => (
      <ol className="flex list-decimal flex-col gap-2 pl-5">{children}</ol>
    ),
    li: ({ children }) => (
      <li className="marker:font-semibold marker:text-line-strong">{children}</li>
    ),
    strong: ({ children }) => <strong className="font-semibold text-ink">{children}</strong>,
    table: Table,
    thead: Thead,
    tbody: Tbody,
    tr: Tr,
    th: Th,
    td: Td,
    pre: CodeBlock,
  };
}

export interface MarkdownProps {
  markdown: string;
  /** Docs page path without `.md`; relative `.md` links resolve against it. */
  docPath?: string;
}

export function Markdown({ markdown, docPath = "" }: MarkdownProps) {
  const blocks = splitBlocks(markdown);
  const components = buildComponents(docPath);
  return (
    <div className="flex min-w-0 flex-col gap-3 text-[15px] leading-6 text-ink [&_code]:font-mono lg:text-base lg:leading-6">
      {blocks.map((block, index) =>
        block.style === null ? (
          <ReactMarkdown key={index} remarkPlugins={[remarkGfm]} components={components}>
            {block.markdown}
          </ReactMarkdown>
        ) : (
          <div
            key={index}
            data-hint={block.style}
            className={`flex min-w-0 flex-col gap-3 rounded-sm px-4 py-3 ${HINT_BACKGROUND[block.style]}`}
          >
            <ReactMarkdown remarkPlugins={[remarkGfm]} components={components}>
              {block.markdown}
            </ReactMarkdown>
          </div>
        ),
      )}
    </div>
  );
}
