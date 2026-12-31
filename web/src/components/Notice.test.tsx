import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import { Notice } from "./Notice";
import type { NoticeKind } from "./Notice";

afterEach(cleanup);

const CASES: readonly [NoticeKind, string, "status" | "alert", string][] = [
  ["stored-result", "Stored result", "status", "bg-ash-field"],
  ["limit", "Rate limited", "alert", "bg-notice-field"],
  ["expired", "This scan is no longer available", "alert", "bg-ash-field"],
  ["error", "Could not load this scan", "alert", "bg-notice-field"],
  ["secret", "Remove the secret first", "alert", "bg-notice-field"],
];

for (const [kind, title, role, field] of CASES) {
  test(`${kind} shows its title, role, field, API text and action`, () => {
    const onClick = vi.fn();
    const { container } = render(
      <Notice
        kind={kind}
        body="the daily scan budget is used up; try again later"
        waitSeconds={5}
        action={{ label: "Try again", onClick }}
      />,
    );

    const notice = screen.getByRole(role);
    expect(notice.textContent).toContain(title);
    expect(notice.textContent).toContain(
      "the daily scan budget is used up; try again later",
    );
    expect(notice.textContent).toContain("Try again in 5 seconds.");
    expect(container.firstElementChild?.className).toContain(field);
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(onClick).toHaveBeenCalledTimes(1);
  });
}

test("a stored result needs no action", () => {
  render(<Notice kind="stored-result" body="replay: a stored result is shown" />);
  expect(screen.getByRole("status").textContent).toContain("replay:");
  expect(screen.queryByRole("button")).toBeNull();
});
