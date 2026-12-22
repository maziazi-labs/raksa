import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";

import { App } from "./App";

test("renders the three dashboard panels", () => {
  render(<App />);
  for (const name of ["Target", "Trace", "Verdict"]) {
    expect(screen.getByRole("region", { name })).toBeTruthy();
  }
});
