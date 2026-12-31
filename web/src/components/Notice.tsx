// One notice for every state in which a live scan does not run, plus the label
// on a stored result. Titles, fields and roles come from DESIGN.md; the body is
// always text from the API, never a sample value.

import { retryAfterText } from "../api/client";

export type NoticeKind =
  | "stored-result"
  | "limit"
  | "expired"
  | "error"
  | "secret";

const TITLES: Record<NoticeKind, string> = {
  "stored-result": "Stored result",
  limit: "Rate limited",
  expired: "This scan is no longer available",
  error: "Could not load this scan",
  secret: "Remove the secret first",
};

const FIELDS: Record<NoticeKind, string> = {
  "stored-result": "bg-ash-field",
  limit: "bg-notice-field",
  expired: "bg-ash-field",
  error: "bg-notice-field",
  secret: "bg-notice-field",
};

export interface NoticeAction {
  label: string;
  onClick: () => void;
}

export interface NoticeProps {
  kind: NoticeKind;
  /** Text from the API (`detail`, or `review_reason` for a stored result). */
  body: string;
  /** Wait time from the `Retry-After` header, when the API sent one. */
  waitSeconds?: number | null;
  action?: NoticeAction;
}

export function Notice({ kind, body, waitSeconds, action }: NoticeProps) {
  const stored = kind === "stored-result";
  return (
    <div
      role={stored ? "status" : "alert"}
      className={`m-up rounded-sm px-4 py-3 text-ink ${FIELDS[kind]}`}
    >
      <h2 className="text-base font-semibold leading-6 text-ink">{TITLES[kind]}</h2>
      <p className="mt-0.5 text-sm leading-[22px] text-ink">{body}</p>
      {waitSeconds !== undefined && waitSeconds !== null ? (
        <p className="mt-0.5 text-sm leading-[22px] text-ink">
          {retryAfterText(waitSeconds)}
        </p>
      ) : null}
      {action ? (
        <button
          type="button"
          onClick={action.onClick}
          className="mt-3 inline-flex min-h-11 items-center rounded-sm border border-ink px-4 py-2 text-sm font-semibold leading-5 text-ink hover:bg-raised"
        >
          {action.label}
        </button>
      ) : null}
    </div>
  );
}
