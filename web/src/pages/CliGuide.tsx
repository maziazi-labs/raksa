// CLI practice guide: five numbered steps on one sample app.
import { useState } from "react";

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
  { id: "practice", title: "Set up a practice folder" },
  { id: "check", title: "Quick look: check" },
  { id: "gate", title: "Prove it: gate" },
  { id: "apply", title: "Apply the patch: --apply" },
  { id: "result", title: "Read the result" },
];

const FINDINGS = [
  {
    location: "app.py:50",
    title: "Invoice lookup never checks the owner",
    hint: "Compare the invoice tenant with the caller.",
  },
  {
    location: "requirements.txt",
    title: "Package does not exist on PyPI",
    hint: "Remove fastapi-tenant-guard-helperx.",
  },
] as const;

const VERDICTS = [
  {
    mark: "bg-intact",
    name: "PASS_NO_EXPLOIT_CONFIRMED",
    text: "exit 0. You can merge.",
  },
  {
    mark: "bg-intact",
    name: "PATCHED_VERIFIED",
    text: "exit 1. Apply the patch, then run again.",
  },
  {
    mark: "bg-leak",
    name: "NEEDS_HUMAN_REVIEW",
    text: "exit 1. Exploit proven, but no patch passed the tests.",
  },
  {
    mark: "bg-leak",
    name: "BLOCKED_EXPLOIT_CONFIRMED",
    text: "exit 1. Exploit proven, patching turned off with --no-patch.",
  },
  {
    mark: "bg-ash-field",
    name: "ERROR_DEGRADED",
    text: "exit 2. The LLM or sandbox failed. --fail-open turns this into exit 0.",
  },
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

export function CliGuide() {
  const [activeId, setActiveId] = useState<string>("practice");
  const { tag, error, readmeUrl } = useVersion();
  const activeIndex = Math.max(
    0,
    STEPS.findIndex((item) => item.id === activeId),
  );
  const step = STEPS[activeIndex];

  function select(id: string) {
    setActiveId(id);
  }

  function go(offset: number) {
    const next = STEPS[activeIndex + offset];
    if (next !== undefined) select(next.id);
  }

  const step1 =
    tag === null
      ? null
      : [
          "mkdir -p ~/raksa-practice && cd ~/raksa-practice",
          `curl -fsSLO https://raw.githubusercontent.com/maziazi-labs/raksa/${tag}/fixtures/idor-invoice/app.py`,
          "printf 'fastapi\\nuvicorn\\nfastapi-tenant-guard-helperx\\n' > requirements.txt",
          [
            "cat > raksa.yaml <<'YAML'",
            "tenant_a_headers:",
            "  Authorization: Bearer fake-tenant-a-token",
            "smoke_requests:",
            "  - method: GET",
            "    path: /invoices/1",
            "    headers:",
            "      Authorization: Bearer fake-tenant-a-token",
            "  - method: GET",
            "    path: /invoices/2",
            "    headers:",
            "      Authorization: Bearer fake-tenant-b-token",
            "YAML",
          ].join("\n"),
          `uvx --from "git+https://github.com/maziazi-labs/raksa.git@${tag}" raksa version`,
        ];

  const checkCommands =
    tag === null
      ? null
      : [
          `uvx --from "git+https://github.com/maziazi-labs/raksa.git@${tag}" raksa check .`,
          "echo $?",
        ];

  const gateCommands =
    tag === null
      ? null
      : [
          "export RAKSA_LLM_API_KEY=...  RAKSA_LLM_MODEL=...",
          `uvx --from "raksa[gate,api] @ git+https://github.com/maziazi-labs/raksa.git@${tag}" raksa gate .`,
        ];

  const applyCommands =
    tag === null
      ? null
      : [
          'git init && git add . && git commit -m "vulnerable sample"',
          `uvx --from "raksa[gate,api] @ git+https://github.com/maziazi-labs/raksa.git@${tag}" raksa gate . --apply`,
          "git diff",
          `uvx --from "git+https://github.com/maziazi-labs/raksa.git@${tag}" raksa check .`,
        ];

  return (
    <Steps
      title="Raksa in the terminal"
      intro="check gives hints in seconds. gate attacks a copy of your app in a sandbox, then decides."
      steps={STEPS}
      activeId={activeId}
      onSelect={select}
      docs={{ href: "#/docs/start/first-check", label: "Read the CLI page in Docs" }}
    >
      <h2 className={TITLE}>{step?.title}</h2>

      {activeId === "practice" ? (
        <>
          <p className={DESC}>
            You need uv and an internet connection. The sample app is vulnerable on purpose, so
            do not deploy it.
          </p>
          {step1 !== null ? (
            <Terminal
              label="zsh"
              copy={step1.join("\n")}
              outputVersion={RECORDED_VERSION}
            >
              {step1.map((command) => (
                <CommandLine key={command}>{command}</CommandLine>
              ))}
              <OutputText tone="intact">1.0.0</OutputText>
            </Terminal>
          ) : (
            <TerminalFallback message={error} readmeUrl={readmeUrl} />
          )}
          <p className={NOTE}>
            Do not run &quot;uvx raksa&quot; on its own. The name raksa on PyPI belongs to another
            project. Use the GitHub address shown above.
          </p>
          <div className={NAV}>
            <button type="button" className={PRIMARY} onClick={() => select("check")}>
              Next: Quick look
            </button>
          </div>
        </>
      ) : null}

      {activeId === "check" ? (
        <>
          <p className={DESC}>
            check reads your code without running it and without an LLM. It gives hints, not a
            merge decision.
          </p>
          {checkCommands !== null ? (
            <Terminal
              label="raksa-practice"
              copy={checkCommands.join("\n")}
              outputVersion={RECORDED_VERSION}
            >
              <CommandLine>{checkCommands[0]}</CommandLine>
              <OutputText>
                {"Raksa check: feedback only, not the merge gate.\n\nPossible issues (1):"}
              </OutputText>
              <OutputText tone="notice">
                A possible way for one customer to read another customer&apos;s data (app.py:50
                in get_invoice)
              </OutputText>
              <OutputText>{`What can happen
Someone signed in to the service could ask for a record that belongs to a different customer and see or change it.

Why this line
This line looks up a record using a number or name from the request, without checking that the record belongs to the signed-in caller. The reported call is \`possible IDOR: INVOICES.get(invoice_id)\`.

What to do next
Filter the lookup by the caller's tenant or owner, or compare the record's owner with the caller before sending the record back.

A safe example
\`\`\`python
item = db.query(Item).filter(
    Item.id == item_id,
    Item.tenant_id == current_user.tenant_id,
).first()
if item is None:
    raise HTTPException(status_code=404)
\`\`\``}</OutputText>
              <OutputText>Dependencies:</OutputText>
              <OutputText tone="leak">
                {"  fastapi-tenant-guard-helperx: HALLUCINATED_404"}
              </OutputText>
              <CommandLine>{checkCommands[1]}</CommandLine>
              <OutputText>1</OutputText>
            </Terminal>
          ) : (
            <TerminalFallback message={error} readmeUrl={readmeUrl} />
          )}
          <ul className="flex flex-col gap-2">
            {FINDINGS.map((finding) => (
              <li
                key={finding.location}
                className="flex flex-col gap-2 rounded-sm bg-sunken px-4 py-3.5 sm:flex-row sm:items-center sm:gap-4"
              >
                <div className="flex shrink-0 items-center gap-3 sm:w-52">
                  <span
                    aria-hidden="true"
                    className="inline-block size-3.5 shrink-0 rounded-sm bg-notice"
                  />
                  <p className="font-mono text-sm font-semibold leading-[22px] text-ink">
                    {finding.location}
                  </p>
                </div>
                <p className="flex-1 text-[15px] leading-6 text-ink">{finding.title}</p>
                <p className="flex-1 text-sm leading-[22px] text-ink-2">{finding.hint}</p>
              </li>
            ))}
          </ul>
          <p className={DESC}>Both findings are hints. Only the gate proves an exploit.</p>
          <div className={NAV}>
            <button type="button" className={PRIMARY} onClick={() => select("gate")}>
              Next: Prove it
            </button>
            <button type="button" className={SECONDARY} onClick={() => select("practice")}>
              Back
            </button>
          </div>
        </>
      ) : null}

      {activeId === "gate" ? (
        <>
          <p className={DESC}>
            gate needs Docker, the sandbox image and an LLM. Raksa plants a fake secret, attacks,
            writes a patch, then repeats the attack in a fresh sandbox. The practice folder&apos;s
            raksa.yaml supplies tenant A&apos;s headers and the benign smoke requests.
          </p>
          {gateCommands !== null ? (
            <Terminal
              label="raksa-practice"
              copy={gateCommands.join("\n")}
              outputVersion={RECORDED_VERSION}
            >
              {gateCommands.map((command) => (
                <CommandLine key={command}>{command}</CommandLine>
              ))}
              <OutputText>{`raksa gate: recon: completed (7 ms) - 2 routes, 1 sinks
raksa gate: attack: completed (3612 ms) - 1 round(s), 1 attacks and 5 variants sent, 2 captured a canary, 2 benign requests promoted
raksa gate: remediation: completed (15 ms) - attempt 1
raksa gate: verification: completed (2785 ms) - attempt 1
raksa gate: ledger: completed`}</OutputText>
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
            </Terminal>
          ) : (
            <TerminalFallback message={error} readmeUrl={readmeUrl} />
          )}
          <p className={CAPTION}>
            This output comes from a local gate run with the recorded model on 31 December 2026.
            Timings on your machine will differ.
          </p>
          <div className={NAV}>
            <button type="button" className={PRIMARY} onClick={() => select("apply")}>
              Next: Apply the patch
            </button>
            <button type="button" className={SECONDARY} onClick={() => select("check")}>
              Back
            </button>
          </div>
        </>
      ) : null}

      {activeId === "apply" ? (
        <>
          <p className={DESC}>
            --apply writes only a verified patch, and only to a clean git worktree. Outside git,
            Raksa refuses.
          </p>
          {applyCommands !== null ? (
            <Terminal
              label="raksa-practice"
              copy={applyCommands.join("\n")}
              outputVersion={RECORDED_VERSION}
            >
              <CommandLine>{applyCommands[0]}</CommandLine>
              <CommandLine>{applyCommands[1]}</CommandLine>
              <CommandLine>{applyCommands[2]}</CommandLine>
              <DiffLine kind="remove">{"    if invoice is None:"}</DiffLine>
              <DiffLine kind="add">
                {'    if invoice is None or invoice["tenant"] != tenant:'}
              </DiffLine>
              <CommandLine>{applyCommands[3]}</CommandLine>
              <OutputText>
                {
                  "Raksa check: feedback only, not the merge gate.\n\nNo dangerous calls found.\n\nDependencies:"
                }
              </OutputText>
              <OutputText tone="leak">
                {"  fastapi-tenant-guard-helperx: HALLUCINATED_404"}
              </OutputText>
            </Terminal>
          ) : (
            <TerminalFallback message={error} readmeUrl={readmeUrl} />
          )}
          <p className={NOTE}>
            --apply does not test again after writing the patch. Run gate once more to get exit
            0.
          </p>
          <div className={NAV}>
            <button type="button" className={PRIMARY} onClick={() => select("result")}>
              Next: Read the result
            </button>
            <button type="button" className={SECONDARY} onClick={() => select("gate")}>
              Back
            </button>
          </div>
        </>
      ) : null}

      {activeId === "result" ? (
        <>
          <p className={DESC}>
            Scripts and CI only need the exit code. 0 means this run found no exploit. It does
            not prove the code is safe.
          </p>
          <ul className="flex flex-col">
            {VERDICTS.map((verdict) => (
              <li
                key={verdict.name}
                className="flex flex-col gap-1 border-b border-line py-3 sm:flex-row sm:items-center sm:gap-4"
              >
                <div className="flex shrink-0 items-center gap-3 sm:w-72">
                  <span
                    aria-hidden="true"
                    className={`inline-block size-3.5 shrink-0 rounded-sm ${verdict.mark}`}
                  />
                  <p className="font-mono text-sm font-semibold leading-[22px] text-ink">
                    {verdict.name}
                  </p>
                </div>
                <p className="flex-1 text-[15px] leading-6 text-ink-2">{verdict.text}</p>
              </li>
            ))}
          </ul>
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
