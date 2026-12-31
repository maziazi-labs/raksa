import { cleanup, render } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";

import { Cloth } from "./ClothBanner";
import type { ClothState } from "./cloth";

// The six verdict rows in DESIGN.md map to the five cloth states.
const STATES: readonly (readonly [string, ClothState])[] = [
  ["PASS_NO_EXPLOIT_CONFIRMED", "whole"],
  ["PATCHED_VERIFIED", "patched"],
  ["BLOCKED_EXPLOIT_CONFIRMED", "torn"],
  ["NEEDS_HUMAN_REVIEW with a proven leak", "partial"],
  ["NEEDS_HUMAN_REVIEW with no leak", "unwoven"],
  ["ERROR_DEGRADED", "unwoven"],
];

afterEach(cleanup);

for (const [name, state] of STATES) {
  test(`renders the ${state} cloth for ${name} and hides it from assistive tech`, () => {
    const { container } = render(<Cloth state={state} />);
    const svg = container.querySelector("svg");
    expect(svg).toBeTruthy();
    expect(svg?.getAttribute("aria-hidden")).toBe("true");
    expect(svg?.querySelectorAll("path").length ?? 0).toBeGreaterThan(0);
  });
}
