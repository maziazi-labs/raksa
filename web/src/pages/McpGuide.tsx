// MCP practice guide: install the server in an editor and use its two tools.
import { useState } from "react";

import { useVersion } from "../api/useVersion";
import { EditorTabs, Steps, type EditorTab } from "../components/Steps";
import {
  CommandLine,
  DiffLine,
  OutputText,
  Terminal,
  TerminalFallback,
} from "../components/Terminal";

const RECORDED_VERSION = "v1.0.0";

const STEPS = [
  { id: "install", title: "Add it to your editor" },
  { id: "connection", title: "Check the connection" },
  { id: "ask", title: "Ask the agent to check" },
  { id: "fix", title: "Fix, then check again" },
  { id: "flow", title: "How it works" },
];

const EDITORS = [
  { id: "claude-code", label: "Claude Code" },
  { id: "cursor", label: "Cursor" },
  { id: "vs-code", label: "VS Code" },
  { id: "windsurf", label: "Windsurf" },
  { id: "codex", label: "Codex" },
] as const;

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

const FLOW = [
  { label: "1  You", text: "Give the agent a request in your editor." },
  { label: "2  Agent", text: "Picks a tool and sends a path over stdio." },
  {
    label: "3  raksa mcp",
    text: "Refuses any path outside --workspace before opening a file.",
  },
  { label: "4  raksa_scan_file", text: "Looks for routes and dangerous calls. No network." },
  {
    label: "5  raksa_check_dependencies",
    text: "Looks up package names on pypi.org. The only network access.",
  },
  {
    label: "6  Agent",
    text: "Reads the JSON, explains it, then edits code with your permission.",
  },
] as const;

const ASK_MESSAGE =
  "Check app.py and requirements.txt with Raksa. Explain the findings, but do not change code yet.";
const FIX_MESSAGE = "Fix both, then check again with Raksa.";

const CONNECTION_OUTPUT = `raksa:
  Scope: Local config (private to you in this project)
  Status: ✔ Connected
  Type: stdio
  Command: uvx
  Args: --from git+https://github.com/maziazi-labs/raksa.git@${RECORDED_VERSION} raksa mcp --workspace /tmp/raksa-practice

To remove this server, run: claude mcp remove raksa -s local`;

const TITLE = "text-2xl font-semibold leading-8 text-ink";
const DESC = "text-base leading-6 text-ink-2";
const NOTE = "rounded-sm bg-notice-field px-4 py-3 text-[15px] leading-6 text-ink";
const NAV = "flex flex-wrap items-center gap-3 pt-2";
const PRIMARY =
  "inline-flex min-h-11 items-center justify-center rounded-sm border border-ink bg-ink px-4 py-3 text-sm font-semibold leading-5 text-surface hover:bg-ink-2";
const SECONDARY =
  "inline-flex min-h-11 items-center justify-center rounded-sm border border-line bg-surface px-4 py-3 text-sm font-semibold leading-5 text-ink hover:bg-raised";

function claudeCommand(tag: string): string {
  return `claude mcp add raksa -- uvx --from \\\n    "git+https://github.com/maziazi-labs/raksa.git@${tag}" \\\n    raksa mcp --workspace "$PWD"`;
}

function codexCommand(tag: string): string {
  return `codex mcp add raksa -- uvx --from \\\n    "git+https://github.com/maziazi-labs/raksa.git@${tag}" \\\n    raksa mcp --workspace "$PWD"`;
}

function mcpServersJson(tag: string): string {
  return `{
  "mcpServers": {
    "raksa": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/maziazi-labs/raksa.git@${tag}",
               "raksa", "mcp", "--workspace", "/absolute/path/to/raksa-practice"]
    }
  }
}`;
}

function vscodeJson(tag: string): string {
  return `{
  "servers": {
    "raksa": {
      "type": "stdio",
      "command": "uvx",
      "args": ["--from", "git+https://github.com/maziazi-labs/raksa.git@${tag}",
               "raksa", "mcp", "--workspace", "/absolute/path/to/raksa-practice"]
    }
  }
}`;
}

export function McpGuide() {
  const [activeId, setActiveId] = useState<string>("install");
  const [editorId, setEditorId] = useState<string>("claude-code");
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

  const claude = tag === null ? null : claudeCommand(tag);
  const codex = tag === null ? null : codexCommand(tag);
  const servers = tag === null ? null : mcpServersJson(tag);
  const vscode = tag === null ? null : vscodeJson(tag);

  function editorContent(id: string) {
    if (id === "claude-code") {
      return (
        <>
          <p className={DESC}>
            Run this from the practice folder. It applies to that project only.
          </p>
          {claude !== null ? (
            <Terminal label="raksa-practice" copy={claude}>
              <CommandLine>{claude}</CommandLine>
            </Terminal>
          ) : (
            <TerminalFallback message={error} readmeUrl={readmeUrl} />
          )}
          <p className={NOTE}>
            For every project, add --scope user and write an absolute path in --workspace.
          </p>
        </>
      );
    }
    if (id === "cursor") {
      return (
        <>
          <p className={DESC}>
            Save as .cursor/mcp.json for one project, or ~/.cursor/mcp.json for every project.
          </p>
          {servers !== null ? (
            <Terminal label=".cursor/mcp.json" copy={servers}>
              <OutputText tone="ink">{servers}</OutputText>
            </Terminal>
          ) : (
            <TerminalFallback message={error} readmeUrl={readmeUrl} />
          )}
        </>
      );
    }
    if (id === "vs-code") {
      return (
        <>
          <p className={DESC}>
            Save as .vscode/mcp.json. The outer key is servers, not mcpServers.
          </p>
          {vscode !== null ? (
            <Terminal label=".vscode/mcp.json" copy={vscode}>
              <OutputText tone="ink">{vscode}</OutputText>
            </Terminal>
          ) : (
            <TerminalFallback message={error} readmeUrl={readmeUrl} />
          )}
        </>
      );
    }
    if (id === "windsurf") {
      return (
        <>
          <p className={DESC}>
            Save as ~/.codeium/windsurf/mcp_config.json, then press refresh in the MCP panel.
          </p>
          {servers !== null ? (
            <Terminal label="~/.codeium/windsurf/mcp_config.json" copy={servers}>
              <OutputText tone="ink">{servers}</OutputText>
            </Terminal>
          ) : (
            <TerminalFallback message={error} readmeUrl={readmeUrl} />
          )}
          <p className={NOTE}>Based on the Windsurf docs. Not tested with Raksa yet.</p>
        </>
      );
    }
    return (
      <>
        <p className={DESC}>This command writes an entry to ~/.codex/config.toml.</p>
        {codex !== null ? (
          <Terminal label="raksa-practice" copy={codex}>
            <CommandLine>{codex}</CommandLine>
          </Terminal>
        ) : (
          <TerminalFallback message={error} readmeUrl={readmeUrl} />
        )}
        <p className={NOTE}>Based on the Codex docs. Not tested with Raksa yet.</p>
      </>
    );
  }

  const tabs: EditorTab[] = EDITORS.map((editor) => ({
    id: editor.id,
    label: editor.label,
    content: editorContent(editor.id),
  }));

  return (
    <Steps
      title="Raksa in your editor"
      intro="Your agent calls Raksa as a tool while it writes code. The server runs locally over stdio and only reads."
      steps={STEPS}
      activeId={activeId}
      onSelect={select}
      docs={{ href: "#/docs/guides/mcp", label: "Read the MCP page in Docs" }}
    >
      <h2 className={TITLE}>{step?.title}</h2>

      {activeId === "install" ? (
        <>
          <EditorTabs
            label="Editors"
            tabs={tabs}
            activeId={editorId}
            onSelect={setEditorId}
          />
          <div className={NAV}>
            <button type="button" className={PRIMARY} onClick={() => select("connection")}>
              Next: Check the connection
            </button>
          </div>
        </>
      ) : null}

      {activeId === "connection" ? (
        <>
          <p className={DESC}>
            The status should be Connected and both tools should appear. In a Claude Code
            session, type /mcp to see raksa_scan_file and raksa_check_dependencies.
          </p>
          <Terminal
            label="raksa-practice"
            copy="claude mcp get raksa"
            outputVersion={RECORDED_VERSION}
          >
            <CommandLine>claude mcp get raksa</CommandLine>
            <OutputText>{CONNECTION_OUTPUT}</OutputText>
          </Terminal>
          <p className="text-sm leading-[22px] text-ink-2">
            Paths on your machine will differ.
          </p>
          <p className={DESC}>
            If it fails, run the uvx command directly in a terminal. The error message shows
            there.
          </p>
          <div className={NAV}>
            <button type="button" className={PRIMARY} onClick={() => select("ask")}>
              Next: Ask the agent to check
            </button>
            <button type="button" className={SECONDARY} onClick={() => select("install")}>
              Back
            </button>
          </div>
        </>
      ) : null}

      {activeId === "ask" ? (
        <>
          <p className={DESC}>
            Write a plain request. The agent picks the tool and Raksa returns structured data.
          </p>
          <Terminal
            label="Agent conversation"
            copy={ASK_MESSAGE}
            outputVersion={RECORDED_VERSION}
          >
            <CommandLine prompt=">">{ASK_MESSAGE}</CommandLine>
            <OutputText tone="ink">raksa_scan_file(path: &quot;app.py&quot;)</OutputText>
            <OutputText tone="notice">
              dangerous_sinks: app.py:50  idor  possible IDOR: INVOICES.get(invoice_id)
            </OutputText>
            <OutputText tone="ink">
              raksa_check_dependencies(manifest_path: &quot;requirements.txt&quot;)
            </OutputText>
            <OutputText>{"fastapi: VERIFIED\n  uvicorn: VERIFIED"}</OutputText>
            <OutputText tone="leak">
              fastapi-tenant-guard-helperx: HALLUCINATED_404
            </OutputText>
          </Terminal>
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
          <div className={NAV}>
            <button type="button" className={PRIMARY} onClick={() => select("fix")}>
              Next: Fix, then check again
            </button>
            <button type="button" className={SECONDARY} onClick={() => select("connection")}>
              Back
            </button>
          </div>
        </>
      ) : null}

      {activeId === "fix" ? (
        <>
          <p className={DESC}>
            Ask the agent to fix both findings, then call the same tools again.
          </p>
          <Terminal
            label="Agent conversation"
            copy={FIX_MESSAGE}
            outputVersion={RECORDED_VERSION}
          >
            <CommandLine prompt=">">{FIX_MESSAGE}</CommandLine>
            <DiffLine kind="remove">{"    if invoice is None:"}</DiffLine>
            <DiffLine kind="add">
              {'    if invoice is None or invoice["tenant"] != tenant:'}
            </DiffLine>
            <DiffLine kind="remove">{" fastapi-tenant-guard-helperx"}</DiffLine>
            <OutputText tone="ink">raksa_scan_file(path: &quot;app.py&quot;)</OutputText>
            <OutputText>dangerous_sinks: []</OutputText>
          </Terminal>
          <p className={NOTE}>
            An empty result does not mean the code is safe.{" "}
            {tag === null ? "MCP" : `MCP in ${tag}`} runs static checks only. Attack proof
            still comes from the gate.
          </p>
          <div className={NAV}>
            <button type="button" className={PRIMARY} onClick={() => select("flow")}>
              Next: How it works
            </button>
            <button type="button" className={SECONDARY} onClick={() => select("ask")}>
              Back
            </button>
          </div>
        </>
      ) : null}

      {activeId === "flow" ? (
        <>
          <p className={DESC}>
            Over MCP, Raksa never edits files, runs code or calls an LLM.
          </p>
          <ul className="flex flex-col">
            {FLOW.map((row) => (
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
