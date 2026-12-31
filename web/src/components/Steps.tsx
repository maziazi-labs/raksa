// Guide layout: numbered steps in the sidebar and editor tabs in the content.
import { useRef, type KeyboardEvent, type ReactNode } from "react";

import { resolveRoute } from "../router";

export interface StepInfo {
  id: string;
  title: string;
}

export interface StepsProps {
  title: string;
  intro: string;
  steps: readonly StepInfo[];
  activeId: string;
  onSelect: (id: string) => void;
  docs?: { href: string; label: string };
  children: ReactNode;
}

export function Steps({ title, intro, steps, activeId, onSelect, docs, children }: StepsProps) {
  const buttons = useRef<Array<HTMLButtonElement | null>>([]);
  const activeIndex = steps.findIndex((step) => step.id === activeId);

  function focusStep(index: number) {
    const bounded = (index + steps.length) % steps.length;
    const step = steps[bounded];
    if (step === undefined) return;
    onSelect(step.id);
    buttons.current[bounded]?.focus();
  }

  function handleKeyDown(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      focusStep(index + 1);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      focusStep(index - 1);
    } else if (event.key === "Home") {
      event.preventDefault();
      focusStep(0);
    } else if (event.key === "End") {
      event.preventDefault();
      focusStep(steps.length - 1);
    }
  }

  const docsVisible = docs !== undefined && resolveRoute(docs.href).known;

  return (
    <div className="flex min-w-0 flex-col lg:flex-row">
      <aside className="flex min-w-0 shrink-0 flex-col gap-3 bg-sunken p-6 sm:p-8 lg:w-[400px]">
        <h1
          id="page-heading"
          tabIndex={-1}
          className="text-2xl font-semibold leading-8 text-ink"
        >
          {title}
        </h1>
        <p className="text-[15px] leading-6 text-ink-2">{intro}</p>
        <nav aria-label="Steps">
          <ol className="flex flex-col gap-1 pt-1">
            {steps.map((step, index) => {
              const active = step.id === activeId;
              const done = index < activeIndex;
              return (
                <li key={step.id}>
                  <button
                    ref={(element) => {
                      buttons.current[index] = element;
                    }}
                    type="button"
                    aria-current={active ? "step" : undefined}
                    onClick={() => onSelect(step.id)}
                    onKeyDown={(event) => handleKeyDown(event, index)}
                    className={`flex min-h-11 w-full items-start gap-3 rounded-sm p-3 text-left ${
                      active ? "bg-raised" : "hover:bg-raised"
                    }`}
                  >
                    <span
                      className={`font-mono text-sm font-semibold leading-[22px] ${
                        done || active ? "text-ink" : "text-ink-2"
                      }`}
                    >
                      {index + 1}
                    </span>
                    <span
                      className={`text-[15px] leading-6 ${
                        active ? "font-semibold text-ink" : "text-ink-2"
                      }`}
                    >
                      {step.title}
                    </span>
                  </button>
                </li>
              );
            })}
          </ol>
        </nav>
        {docsVisible && docs !== undefined ? (
          <a
            href={docs.href}
            className="inline-flex min-h-11 items-center px-3 text-[15px] font-semibold leading-6 text-ink underline underline-offset-2 hover:text-ink-2"
          >
            {docs.label}
          </a>
        ) : null}
      </aside>
      <section className="min-w-0 flex-1 p-6 sm:p-8 lg:p-12">{children}</section>
    </div>
  );
}

export interface EditorTab {
  id: string;
  label: string;
  content: ReactNode;
}

export interface EditorTabsProps {
  label?: string;
  tabs: readonly EditorTab[];
  activeId: string;
  onSelect: (id: string) => void;
}

export function EditorTabs({
  label = "Editors",
  tabs,
  activeId,
  onSelect,
}: EditorTabsProps) {
  const buttons = useRef<Array<HTMLButtonElement | null>>([]);
  const found = tabs.findIndex((tab) => tab.id === activeId);
  const activeIndex = found === -1 ? 0 : found;
  const activeTab = tabs[activeIndex];

  function focusTab(index: number) {
    const bounded = (index + tabs.length) % tabs.length;
    const tab = tabs[bounded];
    if (tab === undefined) return;
    onSelect(tab.id);
    buttons.current[bounded]?.focus();
  }

  function handleKeyDown(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    if (event.key === "ArrowRight") {
      event.preventDefault();
      focusTab(index + 1);
    } else if (event.key === "ArrowLeft") {
      event.preventDefault();
      focusTab(index - 1);
    } else if (event.key === "Home") {
      event.preventDefault();
      focusTab(0);
    } else if (event.key === "End") {
      event.preventDefault();
      focusTab(tabs.length - 1);
    }
  }

  return (
    <div className="min-w-0">
      <div
        role="tablist"
        aria-label={label}
        className="flex flex-wrap gap-x-6 border-b border-line"
      >
        {tabs.map((tab, index) => {
          const selected = tab.id === activeId;
          return (
            <button
              key={tab.id}
              ref={(element) => {
                buttons.current[index] = element;
              }}
              type="button"
              role="tab"
              id={`editor-tab-${tab.id}`}
              aria-selected={selected}
              aria-controls={`editor-panel-${tab.id}`}
              tabIndex={selected ? 0 : -1}
              onClick={() => onSelect(tab.id)}
              onKeyDown={(event) => handleKeyDown(event, index)}
              className={`inline-flex min-h-11 items-end border-b px-0 pb-3 pt-2 text-[15px] leading-6 ${
                selected
                  ? "border-ink font-semibold text-ink"
                  : "border-transparent text-ink-2 hover:text-ink"
              }`}
            >
              {tab.label}
            </button>
          );
        })}
      </div>
      {activeTab !== undefined ? (
        <div
          key={activeTab.id}
          role="tabpanel"
          id={`editor-panel-${activeTab.id}`}
          aria-labelledby={`editor-tab-${activeTab.id}`}
          tabIndex={0}
          className="min-w-0 pt-5"
        >
          {activeTab.content}
        </div>
      ) : null}
    </div>
  );
}
