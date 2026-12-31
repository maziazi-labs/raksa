// The verdict is a woven cloth: one shape and one dye for each state, so color
// is never the only cue. The verdict and its exit code always come from the API;
// this component only picks the words from DESIGN.md.

import type { HttpTranscript, ScanResponse } from "../api/schema";
import { Cloth } from "./ClothBanner";
import type { ClothState } from "./cloth";

export const CANARY_MARKER = "[CANARY_CAPTURED]";

type Verdict = NonNullable<ScanResponse["verdict"]>;

/** Mirrors `exit_code_for` in raksa_cli/exit_codes.py with fail_open=False. */
export function exitCodeFor(verdict: Verdict): 0 | 1 | 2 {
  if (verdict === "PASS_NO_EXPLOIT_CONFIRMED") return 0;
  if (verdict === "ERROR_DEGRADED") return 2;
  return 1;
}

export function transcriptHasCanary(item: HttpTranscript): boolean {
  const headers = Object.values(item.headers ?? {}).join("\n");
  return (item.body ?? "").includes(CANARY_MARKER) || headers.includes(CANARY_MARKER);
}

/** Only an exploit transcript proves a leak; a baseline canary is the owner's own record. */
export function leakProven(scan: ScanResponse): boolean {
  return (scan.transcripts ?? []).some(
    (item) => item.phase === "exploit" && transcriptHasCanary(item),
  );
}

interface BannerWords {
  cloth: ClothState;
  title: string;
  sentence: string;
}

function wordsFor(scan: ScanResponse): BannerWords | null {
  const verdict = scan.verdict;
  if (verdict === undefined || verdict === null) return null;
  if (verdict === "PASS_NO_EXPLOIT_CONFIRMED") {
    return {
      cloth: "whole",
      title: "No exploit confirmed",
      sentence: "Behavioral HTTP check only. It does not prove absence of unprobed or blind flaws.",
    };
  }
  if (verdict === "PATCHED_VERIFIED") {
    return {
      cloth: "patched",
      title: "Exploit proven, verified patch ready",
      sentence: "The patch held in a clean second sandbox. Apply it to turn this check green.",
    };
  }
  if (verdict === "BLOCKED_EXPLOIT_CONFIRMED") {
    return {
      cloth: "torn",
      title: "Exploit confirmed, patching disabled",
      sentence: "This run used --no-patch, so no fix was proposed.",
    };
  }
  if (verdict === "NEEDS_HUMAN_REVIEW") {
    if (leakProven(scan)) {
      return {
        cloth: "partial",
        title: "Exploit confirmed, patch incomplete",
        sentence: "The attack worked, but no patch passed in time. A person must review this change.",
      };
    }
    return {
      cloth: "unwoven",
      title: "Needs human review",
      sentence: scan.review_reason ?? "",
    };
  }
  return {
    cloth: "unwoven",
    title: "Static checks only, live gate not run",
    sentence: scan.degraded_reason
      ? `Reason: ${scan.degraded_reason}. This is not a pass.`
      : "This is not a pass.",
  };
}

export interface VerdictBannerProps {
  scan: ScanResponse;
}

export function VerdictBanner({ scan }: VerdictBannerProps) {
  const words = wordsFor(scan);
  const title = words?.title ?? "No verdict yet";
  const sentence = words?.sentence ?? "The scan has not produced a verdict yet.";

  return (
    <div className="flex flex-col items-start gap-4 rounded-sm bg-raised p-4 sm:flex-row sm:items-center sm:gap-6 sm:pr-6">
      {words !== null ? <Cloth state={words.cloth} /> : null}
      <div className="min-w-0 flex-1 space-y-1">
        <h2 className="text-xl font-semibold leading-7 text-ink">{title}</h2>
        {sentence !== "" ? <p className="text-sm leading-5 text-ink">{sentence}</p> : null}
      </div>
      {scan.verdict ? (
        <p className="shrink-0 font-mono text-sm font-semibold leading-5 text-ink">
          {`exit ${exitCodeFor(scan.verdict)}`}
        </p>
      ) : null}
    </div>
  );
}
