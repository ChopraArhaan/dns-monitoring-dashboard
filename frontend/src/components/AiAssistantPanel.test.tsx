import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { AiAssistantPanel } from "./AiAssistantPanel";
import { AskBar } from "./AskBar";

describe("Phase 10 AI UI (disabled-safe)", () => {
  it("renders global Ask bar with translate button", () => {
    render(<AskBar />);
    expect(screen.getByLabelText(/ask:/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /translate/i })).toBeInTheDocument();
  });

  it("renders AI Assistant Panel in safe not-configured state by default", async () => {
    globalThis.fetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        enabled: false,
        kill_switch: false,
        configured: false,
        provider: "none",
        model: "",
        api_key_last4: "",
        remaining_daily_tokens: 100000,
        hosted_disclosed_fields: ["Alert metadata"],
      }),
    }) as unknown as typeof fetch;

    render(<AiAssistantPanel />);
    expect(await screen.findByText(/AI Not Configured/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /preview data sent/i })).toBeInTheDocument();
  });
});
