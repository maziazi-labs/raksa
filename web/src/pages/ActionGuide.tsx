// GitHub Action practice guide: save secrets, add the workflow and read the check.
import { useState, type ReactNode } from "react";

import { useVersion } from "../api/useVersion";
import { Steps } from "../components/Steps";
import {
  CommandLine,
  DiffLine,
  OutputText,
  Terminal,
  TerminalFallback,
} from "../components/Terminal";

const RECORDED_VERSION = "v1.0.0";

const STEPS = [
  { id: "secrets", title: "Save the secrets" },
  { id: "workflow", title: "Add the workflow" },
  { id: "pull-request", title: "Open a pull request" },
  { id: "red", title: "Read a red check" },
  { id: "green", title: "Apply the patch, go green" },
];

const TIMINGS = [
  { label: "Checkout", text: "Fetches the pull request code. 2 seconds." },
  { label: "Install uv, gate", text: "Installs Raksa at the pinned tag. 3 seconds." },
  {
    label: "Build sandbox image",
    text: "Prepares an isolated container. 13 seconds.",
  },
  { label: "Run the gate", text: "Attacks, writes a patch, tests again. 19 seconds." },
  { label: "Upload report", text: "Saves raksa-report as an artifact." },
  { label: "Job summary", text: "Writes the verdict and patch on the run page." },
] as const;

const TITLE = "text-2xl font-semibold leading-8 text-ink";
const DESC = "text-base leading-6 text-ink-2";
const NOTE = "rounded-sm bg-notice-field px-4 py-3 text-[15px] leading-6 text-ink";
const CAPTION = "text-sm leading-[22px] text-ink-2";
const NAV = "flex flex-wrap items-center gap-3 pt-2";
const PRIMARY =
  "inline-flex min-h-11 items-center justify-center rounded-sm border border-ink bg-ink px-4 py-3 text-sm font-semibold leading-5 text-surface hover:bg-ink-2";
const SECONDARY =
  "inline-flex min-h-11 items-center justify-center rounded-sm border border-line bg-surface px-4 py-3 text-sm font-semibold leading-5 text-ink hover:bg-raised";
const BOX_BUTTON =
  "inline-flex min-h-11 shrink-0 items-center justify-center rounded-sm border border-line-strong bg-surface px-4 py-3 text-sm font-semibold leading-5 text-ink hover:bg-raised";

function workflow(tag: string): string {
  return [
    "name: Security gate",
    "on:",
    "  pull_request:",
    "permissions:",
    "  contents: read",
    "jobs:",
    "  raksa:",
    `    uses: maziazi-labs/raksa/.github/workflows/raksa.yml@${tag}`,
    "    with:",
    "      path: app",
    "    secrets:",
    "      RAKSA_LLM_API_KEY: ${{ secrets.RAKSA_LLM_API_KEY }}",
    "      RAKSA_LLM_MODEL: ${{ secrets.RAKSA_LLM_MODEL }}",
    "      RAKSA_LLM_BASE_URL: ${{ secrets.RAKSA_LLM_BASE_URL }}",
  ].join("\n");
}

function MergeBox({
  mark,
  heading,
  children,
  action,
}: {
  mark: string;
  heading: string;
  children: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col gap-4 rounded-sm bg-raised p-4 sm:flex-row sm:items-center sm:gap-4">
      <span
        aria-hidden="true"
        className={`inline-block size-4 shrink-0 rounded-sm ${mark}`}
      />
      <div className="min-w-0 flex-1">
        <h3 className="text-lg font-semibold leading-[26px] text-ink">{heading}</h3>
        <p className="text-sm leading-[22px] text-ink-2">{children}</p>
      </div>
      {action}
    </div>
  );
}

export function ActionGuide() {
  const [activeId, setActiveId] = useState<string>("secrets");
  const [merged, setMerged] = useState(false);
  const { tag, error, readmeUrl } = useVersion();
  const activeIndex = Math.max(
    0,
    STEPS.findIndex((item) => item.id === activeId),
  );
  const step = STEPS[activeIndex];

  function select(id: string) {
    setMerged(false);
    setActiveId(id);
  }

  function go(offset: number) {
    const next = STEPS[activeIndex + offset];
    if (next !== undefined) select(next.id);
  }

  const yaml = tag === null ? null : workflow(tag);

  return (
    <Steps
      title="Raksa on pull requests"
      intro="Every pull request is tested before merge. A red check means a proven exploit or a gate that could not run."
      steps={STEPS}
      activeId={activeId}
      onSelect={select}
      docs={{ href: "#/docs/guides/github-action", label: "Read the Action page in Docs" }}
    >
      <h2 className={TITLE}>
        {activeId === "green" && merged ? "The change is merged" : step?.title}
      </h2>

      {activeId === "secrets" ? (
        <>
          <p className={DESC}>
            You type each value when asked, so it stays out of your shell history. The first
            two are required.
          </p>
          <Terminal
            label="your repository"
            copy={"gh secret set RAKSA_LLM_API_KEY\ngh secret set RAKSA_LLM_MODEL"}
          >
            <CommandLine>gh secret set RAKSA_LLM_API_KEY</CommandLine>
            <CommandLine>gh secret set RAKSA_LLM_MODEL</CommandLine>
            <OutputText>
              Optional: RAKSA_LLM_BASE_URL (defaults to OpenRouter) and DAYTONA_API_KEY
            </OutputText>
          </Terminal>
          <p className={DESC}>
            On the web: Settings, Secrets and variables, Actions, New repository secret.
          </p>
          <div className={NAV}>
            <button type="button" className={PRIMARY} onClick={() => select("workflow")}>
              Next: Add the workflow
            </button>
          </div>
        </>
      ) : null}

      {activeId === "workflow" ? (
        <>
          <p className={DESC}>
            Add this one file to your main branch. Pin a release tag, not @main.
          </p>
          {yaml !== null ? (
            <Terminal label=".github/workflows/raksa.yml" copy={yaml}>
              <OutputText tone="ink">{yaml}</OutputText>
            </Terminal>
          ) : (
            <TerminalFallback message={error} readmeUrl={readmeUrl} />
          )}
          <div className={NAV}>
            <button
              type="button"
              className={PRIMARY}
              onClick={() => select("pull-request")}
            >
              Next: Open a pull request
            </button>
            <button type="button" className={SECONDARY} onClick={() => select("secrets")}>
              Back
            </button>
          </div>
        </>
      ) : null}

      {activeId === "pull-request" ? (
        <>
          <p className={DESC}>
            The gate runs by itself on a GitHub runner. The timings below come from run
            52894447632.
          </p>
          <ul className="flex flex-col">
            {TIMINGS.map((row) => (
              <li
                key={row.label}
                className="flex flex-col gap-1 border-b border-line py-3 sm:flex-row sm:items-center sm:gap-4"
              >
                <p className="shrink-0 font-mono text-sm font-semibold leading-[22px] text-ink sm:w-72">
                  {row.label}
                </p>
                <p className="flex-1 text-[15px] leading-6 text-ink-2">{row.text}</p>
              </li>
            ))}
          </ul>
          <div className={NAV}>
            <button type="button" className={PRIMARY} onClick={() => select("red")}>
              Next: Read a red check
            </button>
            <button type="button" className={SECONDARY} onClick={() => select("workflow")}>
              Back
            </button>
          </div>
        </>
      ) : null}

      {activeId === "red" ? (
        <>
          <p className={DESC}>
            This pull request removes the invoice owner check. Raksa proves the leak, so the
            check fails.
          </p>
          <Terminal label="raksa / raksa gate" outputVersion={RECORDED_VERSION}>
            <OutputText>
              raksa gate: attack: completed (6230 ms) - 1 attacks and 5 variants sent, 1
              captured a canary, 2 benign requests promoted
            </OutputText>
            <OutputText tone="intact">
              PATCHED_VERIFIED: an exploit was confirmed and the patch below stops it.
            </OutputText>
            <OutputText>
              {
                "Execution mode: LIVE_DOCKER_SANDBOX\n\nVerification: exploit blocked=True, canary leaked=False, normal requests passed=True"
              }
            </OutputText>
            <DiffLine kind="remove">{"    if invoice is None:"}</DiffLine>
            <DiffLine kind="add">
              {'    if invoice is None or invoice["tenant"] != tenant:'}
            </DiffLine>
            <OutputText tone="leak">Process completed with exit code 1.</OutputText>
          </Terminal>
          <p className={CAPTION}>
            This output comes from the vulnerable sample pull request, run 51778892340.
          </p>
          <MergeBox
            mark="bg-leak"
            heading="Merging is blocked"
            action={
              <button type="button" className={BOX_BUTTON} onClick={() => select("green")}>
                Merge pull request
              </button>
            }
          >
            raksa / raksa gate failed with exit 1.
          </MergeBox>
          <p className={NOTE}>
            A red check blocks the merge only when raksa / raksa gate is a required status
            check in branch protection.
          </p>
          <div className={NAV}>
            <button type="button" className={PRIMARY} onClick={() => select("green")}>
              Next: Apply the patch, go green
            </button>
            <button type="button" className={SECONDARY} onClick={() => select("pull-request")}>
              Back
            </button>
          </div>
        </>
      ) : null}

      {activeId === "green" ? (
        <>
          <p className={DESC}>
            {merged
              ? "The gate passed, so GitHub allowed the merge."
              : "Apply the patch from the job summary, commit, then push. The gate runs again on the new commit."}
          </p>
          <Terminal label="raksa / raksa gate" outputVersion={RECORDED_VERSION}>
            <OutputText>
              raksa gate: attack: completed (6665 ms) - 1 attacks and 5 variants sent, 0
              captured a canary, 2 benign requests promoted
            </OutputText>
            <OutputText>
              raksa gate: remediation: skipped - no exploit was confirmed
            </OutputText>
            <OutputText tone="intact">
              PASS: no exploit was confirmed in this run.
            </OutputText>
            <OutputText>Execution mode: LIVE_DOCKER_SANDBOX</OutputText>
          </Terminal>
          {merged ? (
            <MergeBox mark="bg-intact" heading="Merged">
              The tested change is now on the main branch.
            </MergeBox>
          ) : (
            <MergeBox
              mark="bg-intact"
              heading="Ready to merge"
              action={
                <button
                  type="button"
                  className={BOX_BUTTON}
                  onClick={() => setMerged(true)}
                >
                  Merge pull request
                </button>
              }
            >
              raksa / raksa gate passed with exit 0.
            </MergeBox>
          )}
          <p className={CAPTION}>
            This output comes from the safe sample pull request, run 51778635066.
          </p>
          <p className={NOTE}>
            Pull requests from forks get no secrets, so they end in ERROR_DEGRADED with exit
            2.
          </p>
          <div className={NAV}>
            <a className={PRIMARY} href="#/playground">
              Open the playground
            </a>
            <button type="button" className={SECONDARY} onClick={() => go(-1)}>
              Back
            </button>
          </div>
        </>
      ) : null}
    </Steps>
  );
}
