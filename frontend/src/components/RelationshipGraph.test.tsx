import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { GraphErrorBoundary } from "./GraphErrorBoundary";

function Boom(): never {
  throw new Error("canvas failed");
}

describe("GraphErrorBoundary", () => {
  it("renders accessible fallback when lazy graph chunk crashes", () => {
    const orig = console.error;
    console.error = () => {};
    try {
      render(
        <GraphErrorBoundary>
          <Boom />
        </GraphErrorBoundary>,
      );
      expect(screen.getByRole("alert")).toHaveTextContent(/canvas failed/i);
      expect(screen.getByText(/Accessible Table View/i)).toBeInTheDocument();
    } finally {
      console.error = orig;
    }
  });
});
