import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { RequestTraceDrawer } from "../components/RequestTraceDrawer";
import type { RequestTrace } from "../types";

const mk = (id: string, status: number, time: string): RequestTrace => ({
  id,
  host: "example.test",
  path: "/",
  hops: [
    { observer: "edge", time, status },
    { observer: "origin", time, status },
  ],
});

describe("RequestTraceDrawer tabs", () => {
  it("renders distinct, informative labels for traces sharing path /", async () => {
    const onSelect = vi.fn();
    const traces = [
      mk("a", 200, "2026-01-01T10:00:01Z"),
      mk("b", 404, "2026-01-01T10:05:02Z"),
      mk("c", 502, "2026-01-01T10:09:03Z"),
    ];
    render(
      <RequestTraceDrawer host="example.test" traces={traces} entities={[]} selectedId="a" onSelect={onSelect} onClose={() => {}} />,
    );
    const tabs = screen.getAllByRole("tab");
    expect(tabs).toHaveLength(3);
    const texts = tabs.map((t) => t.textContent);
    expect(new Set(texts).size).toBe(3);
    expect(texts[0]).toContain("200");
    expect(texts[1]).toContain("404");
    expect(texts[2]).toContain("502");
    for (const t of tabs) {
      expect(t.textContent).not.toBe("/");
      expect(t.textContent).toContain("/");
      expect(t.textContent).toMatch(/\d{1,2}:\d{2}:\d{2}/);
      expect(t).toHaveAttribute("title");
    }
    expect(tabs[0]).toHaveAttribute("aria-selected", "true");
    await userEvent.click(tabs[1]);
    expect(onSelect).toHaveBeenCalledWith("b");
  });
});
