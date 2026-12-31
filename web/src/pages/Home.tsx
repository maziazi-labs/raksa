// Home page: fixed plain-language text for a reader who does not write code.
// Every number names its source; pictures are decorative and the text beside
// them says the same thing.
import { Illustration, type IllustrationName } from "../components/Illustration";
import { ROUTES } from "../router";

const REPO = "https://github.com/maziazi-labs/raksa";

const SOURCE = {
  veracode2025:
    "https://www.veracode.com/resources/analyst-reports/2025-genai-code-security-report/",
  palmer: "https://mattpalmer.io/posts/statement-on-CVE-2025-48757/",
  veracodeDbir: "https://www.veracode.com/blog/2026-verizon-dbir-application-security/",
  ibm: "https://www.ibm.com/reports/data-breach",
  readme: REPO,
  quickstart: `${REPO}#quickstart`,
  threatModel: `${REPO}/blob/main/docs/public/threat-model.md`,
  benchmark: `${REPO}/blob/main/docs/public/benchmark.md`,
  results: `${REPO}#exit-codes-of-raksa-gate`,
  limits: `${REPO}#limits-and-what-a-pass-does-not-mean`,
  mcp: `${REPO}/blob/main/docs/public/mcp.md`,
  action: `${REPO}/blob/main/docs/public/github-action.md`,
} as const;

/** Link a guide route once that page exists; otherwise use the real guide in the repo. */
function guideRoute(path: string, fallback: string): string {
  return ROUTES.some((route) => route.path === path) ? `#${path}` : fallback;
}

const LINK_CLASS =
  "inline-flex min-h-11 items-center rounded-sm text-base font-semibold leading-6 text-ink underline underline-offset-2 transition-colors duration-[160ms] hover:bg-ink-2/15 active:bg-ink-2/25";

const CARD_CLASS =
  "flex min-w-0 flex-col rounded-sm bg-raised transition-colors duration-[160ms] hover:bg-ink-2/15 active:bg-ink-2/25";

const ROW_CLASS =
  "flex w-full min-w-0 items-start gap-4 rounded-sm border-b border-line py-4 transition-colors duration-[160ms] hover:bg-ink-2/15 active:bg-ink-2/25 lg:items-center lg:gap-6";

interface Fact {
  picture: IllustrationName;
  number: string;
  text: string;
  source: string;
  href: string;
}

const FACTS: readonly Fact[] = [
  {
    picture: "flaw",
    number: "45%",
    text: "of the test tasks given to AI ended with a known security flaw. Newer, larger models did no better.",
    source: "Veracode, 2025",
    href: SOURCE.veracode2025,
  },
  {
    picture: "exposed",
    number: "170 apps",
    text: "out of 1,645 made with one AI app builder had weak rules on who can read the data.",
    source: "Matt Palmer, 2025",
    href: SOURCE.palmer,
  },
  {
    picture: "slow",
    number: "6 to 7 months",
    text: "to fix half of the top three kinds of flaw, even in teams that take security seriously.",
    source: "Veracode, quoting the 2026 Verizon DBIR",
    href: SOURCE.veracodeDbir,
  },
  {
    picture: "cost",
    number: "$4.99 million",
    text: "was the global average cost of a data breach in 2026, a record high.",
    source: "IBM, 2026",
    href: SOURCE.ibm,
  },
];

const GOALS = [
  {
    title: "Prove it",
    text: "A leak counts only when a planted secret comes out. You get evidence, not a list of maybes.",
  },
  {
    title: "Fix it",
    text: "Raksa writes a small change and attacks again. The leak must be gone, and the app must still work.",
  },
  {
    title: "Make it easy",
    text: "Made for small teams without a security expert. Plain words, free and open source.",
  },
] as const;

interface Step {
  picture: IllustrationName;
  title: string;
  text: string;
  action: string;
  href: string;
}

const STEPS: readonly Step[] = [
  {
    picture: "copy",
    title: "1. Copy your app",
    text: "Raksa puts a copy in a sealed space with no internet. It hides a fake secret inside.",
    action: "How it stays safe",
    href: SOURCE.threatModel,
  },
  {
    picture: "attack",
    title: "2. Attack the copy",
    text: "It sends the requests an attacker would send. If the secret comes out, the leak is proven.",
    action: "See the proof",
    href: "#/playground",
  },
  {
    picture: "fix",
    title: "3. Test a fix",
    text: "It writes a small change, then repeats the attack on a new copy with a new secret.",
    action: "See a tested fix",
    href: "#/playground",
  },
];

const LOOKS: readonly { picture: IllustrationName; title: string; text: string }[] = [
  {
    picture: "records",
    title: "Other people's records",
    text: "Someone changes a number in the address and opens a stranger's data.",
  },
  {
    picture: "database",
    title: "Database tricks",
    text: "Text typed in a search box turns into a command for the database.",
  },
  {
    picture: "commands",
    title: "Hidden commands",
    text: "Text from a visitor runs as a command on your server.",
  },
  {
    picture: "files",
    title: "Private files",
    text: "A visitor asks for a public file and gets a private one.",
  },
];

type MarkState = "whole" | "patched" | "partial";

function VerdictMark({ state }: { state: MarkState }) {
  const CELLS =
    "M0 0h6v6h-6z M6 0h6v6h-6z M12 0h6v6h-6z M0 6h6v6h-6z M6 6h6v6h-6z M12 6h6v6h-6z M0 12h6v6h-6z M6 12h6v6h-6z M12 12h6v6h-6z";
  return (
    <svg
      viewBox="0 0 18 18"
      width="18"
      height="18"
      aria-hidden="true"
      focusable="false"
      className="block h-[18px] w-[18px] shrink-0"
    >
      {state === "whole" && (
        <>
          <path
            className="fill-intact"
            d="M0 6h6v6h-6z M6 0h6v6h-6z M6 12h6v6h-6z M12 6h6v6h-6z"
          />
          <path
            className="fill-ink"
            d="M0 0h6v6h-6z M0 12h6v6h-6z M6 6h6v6h-6z M12 0h6v6h-6z M12 12h6v6h-6z"
          />
        </>
      )}
      {state === "patched" && (
        <>
          <path className="fill-ink" d={CELLS} />
          <rect className="fill-intact" x="4" y="4" width="14" height="14" />
        </>
      )}
      {state === "partial" && (
        <>
          <path
            className="fill-line-strong"
            fillRule="evenodd"
            d="M0 0h18v18h-18z M3 3v12h12v-12z"
          />
          <rect className="fill-ink" x="7" y="7" width="4" height="4" />
        </>
      )}
    </svg>
  );
}

const RESULTS: readonly { mark: MarkState; title: string; text: string }[] = [
  {
    mark: "whole",
    title: "Nothing leaked in this run",
    text: "You can go on. This is not a promise that the app is secure.",
  },
  {
    mark: "patched",
    title: "It leaked, and a tested fix is ready",
    text: "Read the fix, apply it and run Raksa again.",
  },
  {
    mark: "partial",
    title: "A person must decide",
    text: "The leak is proven, but no fix passed in time. Do not release this version.",
  },
];

interface UseCase {
  picture: IllustrationName;
  title: string;
  text: string;
  action: string;
  href: string;
}

const USES: readonly UseCase[] = [
  {
    picture: "browser",
    title: "In your browser",
    text: "Try sample apps now. Nothing to install.",
    action: "Open the playground",
    href: "#/playground",
  },
  {
    picture: "terminal",
    title: "In your terminal",
    text: "Check a folder on your own computer.",
    action: "Open the CLI guide",
    href: guideRoute("/cli", SOURCE.quickstart),
  },
  {
    picture: "editor",
    title: "In your code editor",
    text: "Your AI coding agent checks what it writes.",
    action: "Open the MCP guide",
    href: guideRoute("/mcp", SOURCE.mcp),
  },
  {
    picture: "github",
    title: "On GitHub",
    text: "Every proposed change is tested before it is merged.",
    action: "Open the Action guide",
    href: guideRoute("/action", SOURCE.action),
  },
];

const BENCHMARK: readonly {
  picture: IllustrationName;
  number: string;
  label: string;
}[] = [
  { picture: "caught", number: "34 of 40", label: "leaking runs were caught" },
  { picture: "flagged", number: "0 of 30", label: "safe runs were wrongly flagged" },
  { picture: "fixed", number: "9 of 40", label: "leaks got a fix that passed every test" },
];

function SectionTitle({
  id,
  title,
  text,
}: {
  id: string;
  title: string;
  text?: string;
}) {
  return (
    <div className="flex max-w-[760px] flex-col gap-2">
      <h2 id={id} className="text-2xl font-semibold leading-8 text-ink">
        {title}
      </h2>
      {text !== undefined && (
        <p className="text-[15px] leading-6 text-ink-2 lg:text-base">{text}</p>
      )}
    </div>
  );
}

export function Home() {
  return (
    <div className="mx-auto flex w-full max-w-[1440px] flex-col gap-14 px-4 pb-12 pt-6 lg:gap-[88px] lg:px-12 lg:pb-[72px] lg:pt-12">
      <section
        aria-labelledby="page-heading"
        className="flex flex-col gap-8 lg:flex-row lg:items-center lg:gap-12"
      >
        <div className="flex min-w-0 flex-1 flex-col items-start gap-5 py-0 lg:py-6">
          <h1
            id="page-heading"
            tabIndex={-1}
            className="text-[32px] font-semibold leading-10 text-ink lg:text-[44px] lg:leading-[52px]"
          >
            Find the leak before someone else does
          </h1>
          <p className="text-base leading-6 text-ink lg:text-lg lg:leading-[26px]">
            Raksa is a security check for web apps. It attacks a copy of your app, shows
            you what got out, then writes a fix and tests it.
          </p>
          <div className="flex flex-wrap gap-3">
            <a
              href="#/playground"
              className="inline-flex min-h-11 items-center justify-center rounded-sm bg-ink px-4 py-3 text-sm font-semibold leading-[22px] text-canary-ink transition-colors duration-[160ms] hover:bg-ink-2 active:bg-line-strong"
            >
              See it find a leak
            </a>
            <a
              href={SOURCE.quickstart}
              className="inline-flex min-h-11 items-center justify-center rounded-sm border border-line-strong px-4 py-3 text-sm font-semibold leading-[22px] text-ink transition-colors duration-[160ms] hover:bg-raised active:bg-line"
            >
              Check my own app
            </a>
          </div>
          <p className="text-sm leading-[22px] text-ink-2">
            Free and open source, for apps built with Python and FastAPI. The demo needs
            no account.
          </p>
        </div>
        <figure className="flex w-full max-w-[624px] min-w-0 flex-col gap-3 lg:w-[624px] lg:shrink-0">
          <Illustration name="hero" />
          <figcaption className="text-sm leading-[22px] text-ink-2">
            Raksa tries the doors on a copy of your app. This one was left open.
          </figcaption>
        </figure>
      </section>

      <div className="flex flex-col gap-8">
        <section aria-labelledby="reason-heading" className="flex flex-col gap-8">
          <div className="flex max-w-[760px] flex-col gap-2">
            <h2
              id="reason-heading"
              className="text-2xl font-semibold leading-8 text-ink lg:text-[32px] lg:leading-10"
            >
              Leaks are easy to ship and slow to fix
            </h2>
            <p className="text-[15px] leading-6 text-ink lg:text-lg lg:leading-[26px]">
              Small teams now build apps with AI, faster than they can check the code. A
              leak can go live before anyone tries to find it.
            </p>
          </div>
          <div className="grid gap-8 sm:grid-cols-2 lg:grid-cols-4 lg:gap-6">
            {FACTS.map((fact) => (
              <a
                key={fact.number}
                href={fact.href}
                className="-m-2 flex min-w-0 flex-col gap-3 rounded-sm p-2 transition-colors duration-[160ms] hover:bg-ink-2/15 active:bg-ink-2/25"
              >
                <Illustration name={fact.picture} />
                <div className="flex flex-col gap-1">
                  <h3 className="text-2xl font-semibold leading-8 text-ink lg:text-[32px] lg:leading-10">
                    {fact.number}
                  </h3>
                  <p className="text-[15px] leading-6 text-ink lg:text-base">
                    {fact.text}
                  </p>
                  <p className="text-sm leading-[22px] text-ink-2 underline underline-offset-2">
                    {fact.source}
                  </p>
                </div>
              </a>
            ))}
          </div>
        </section>

        <section
          aria-labelledby="goal-heading"
          className="flex flex-col items-start gap-5 rounded-sm bg-intact-field p-6 pb-4 lg:gap-6 lg:px-8 lg:pb-6 lg:pt-8"
        >
          <div className="flex flex-col gap-1">
            <p className="text-base leading-6 text-ink">The goal of Raksa</p>
            <h2
              id="goal-heading"
              className="text-2xl font-semibold leading-8 text-ink lg:text-[32px] lg:leading-10"
            >
              Catch the leak before release, and prove that the fix works
            </h2>
          </div>
          <div className="grid gap-5 lg:grid-cols-3 lg:gap-8">
            {GOALS.map((goal) => (
              <div key={goal.title} className="flex min-w-0 flex-col gap-1">
                <h3 className="text-lg font-semibold leading-[26px] text-ink">
                  {goal.title}
                </h3>
                <p className="text-[15px] leading-6 text-ink lg:text-base">{goal.text}</p>
              </div>
            ))}
          </div>
          <a href={SOURCE.readme} className={LINK_CLASS}>
            Read why Raksa exists
          </a>
        </section>
      </div>

      <section aria-labelledby="how-heading" className="flex flex-col gap-6">
        <SectionTitle
          id="how-heading"
          title="How Raksa works"
          text="Think of a guard who tests the doors before the building opens. The building is a copy, so your live app is never touched."
        />
        <div className="grid gap-6 sm:grid-cols-2 lg:grid-cols-3">
          {STEPS.map((step) => (
            <a key={step.title} href={step.href} className={CARD_CLASS}>
              <Illustration name={step.picture} />
              <div className="flex flex-col gap-2 p-4">
                <h3 className="text-lg font-semibold leading-[26px] text-ink">
                  {step.title}
                </h3>
                <p className="text-[15px] leading-6 text-ink-2">{step.text}</p>
                <p className="text-[15px] font-semibold leading-6 text-ink underline underline-offset-2">
                  {step.action}
                </p>
              </div>
            </a>
          ))}
        </div>
        <p className="text-base leading-6 text-ink">
          AI suggests the attacks and the fixes. Ordinary code decides the result.
        </p>
      </section>

      <section aria-labelledby="looks-heading" className="flex flex-col gap-6">
        <SectionTitle
          id="looks-heading"
          title="What Raksa looks for"
          text="Four ways an app can give away what it should protect."
        />
        <div className="grid gap-6 sm:grid-cols-2 lg:grid-cols-4">
          {LOOKS.map((item) => (
            <a key={item.title} href="#/playground" className={CARD_CLASS}>
              <Illustration name={item.picture} />
              <div className="flex flex-col gap-1 p-4">
                <h3 className="text-base font-semibold leading-6 text-ink underline underline-offset-2">
                  {item.title}
                </h3>
                <p className="text-[15px] leading-6 text-ink-2">{item.text}</p>
              </div>
            </a>
          ))}
        </div>
      </section>

      <section aria-labelledby="get-heading" className="flex flex-col gap-3">
        <h2 id="get-heading" className="text-2xl font-semibold leading-8 text-ink">
          What you get
        </h2>
        <div className="flex flex-col">
          {RESULTS.map((result) => (
            <a key={result.title} href="#/playground" className={ROW_CLASS}>
              <VerdictMark state={result.mark} />
              <div className="flex min-w-0 flex-1 flex-col gap-1 lg:flex-row lg:gap-6">
                <p className="text-base font-semibold leading-6 text-ink lg:w-[400px] lg:shrink-0">
                  {result.title}
                </p>
                <p className="flex-1 text-[15px] leading-6 text-ink-2 lg:text-base">
                  {result.text}
                </p>
              </div>
            </a>
          ))}
        </div>
        <a href={SOURCE.results} className={LINK_CLASS}>
          Read about every result
        </a>
      </section>

      <section aria-labelledby="use-heading" className="flex flex-col gap-3">
        <h2 id="use-heading" className="text-2xl font-semibold leading-8 text-ink">
          Choose how to use it
        </h2>
        <div className="flex flex-col">
          {USES.map((use) => (
            <a key={use.title} href={use.href} className={ROW_CLASS}>
              <div className="w-[72px] shrink-0">
                <Illustration name={use.picture} />
              </div>
              <div className="flex min-w-0 flex-1 flex-col gap-1 lg:flex-row lg:items-center lg:gap-6">
                <p className="text-base font-semibold leading-6 text-ink lg:w-[240px] lg:shrink-0">
                  {use.title}
                </p>
                <p className="flex-1 text-[15px] leading-6 text-ink-2 lg:text-base">
                  {use.text}
                </p>
                <p className="text-[15px] font-semibold leading-6 text-ink underline underline-offset-2 lg:shrink-0">
                  {use.action}
                </p>
              </div>
            </a>
          ))}
        </div>
      </section>

      <section aria-labelledby="results-heading" className="flex flex-col gap-4">
        <SectionTitle
          id="results-heading"
          title="How well it works"
          text="We ran Raksa 70 times on 14 sample apps that we wrote, in the same cloud sandbox as the demo. One square is one run."
        />
        <div className="grid gap-6 sm:grid-cols-3">
          {BENCHMARK.map((item) => (
            <div key={item.number} className="flex min-w-0 flex-col gap-2">
              <h3 className="text-2xl font-semibold leading-8 text-ink">
                {item.number}
              </h3>
              <Illustration name={item.picture} />
              <p className="text-[15px] leading-6 text-ink-2">{item.label}</p>
            </div>
          ))}
        </div>
        <div className="flex flex-col items-start gap-2 sm:flex-row sm:gap-6">
          <a href={SOURCE.benchmark} className={LINK_CLASS}>
            See all test results
          </a>
          <a href={SOURCE.limits} className={LINK_CLASS}>
            What Raksa cannot tell you
          </a>
        </div>
      </section>
    </div>
  );
}
