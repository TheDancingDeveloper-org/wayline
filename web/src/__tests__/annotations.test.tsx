import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { EntityAnnotations, pluginLabels } from "../components/EntityAnnotations";
import { EntityDrawer, Hosts } from "../pages/Hosts";
import type { Entity } from "../types";

const labels = {
  ip: "192.0.2.10",
  "annotation.owner": "storage-team",
  "annotation.rack": "R2",
  "link.dashboard": "https://grafana.example.test/d/nas",
  "link.wiki": "http://wiki.example.test/nas",
  "link.evil": "javascript:alert(1)",
  "link.data": "data:text/html,<script>alert(1)</script>",
};

describe("EntityAnnotations", () => {
  it("renders annotation.* rows and only http(s) link.* badges", () => {
    render(<EntityAnnotations labels={labels} />);
    const notes = screen.getByLabelText("Annotations");
    expect(within(notes).getByText("owner")).toBeInTheDocument();
    expect(within(notes).getByText("storage-team")).toBeInTheDocument();
    expect(within(notes).getByText("R2")).toBeInTheDocument();
    expect(within(notes).queryByText("192.0.2.10")).toBeNull(); // core labels are not annotations

    const links = within(screen.getByLabelText("External links")).getAllByRole("link");
    expect(links.map((a) => a.textContent)).toEqual(["dashboard", "wiki"]);
    expect(links[0]).toHaveAttribute("href", "https://grafana.example.test/d/nas");
    expect(links[0]).toHaveAttribute("rel", "noreferrer noopener");
    expect(screen.queryByText("evil")).toBeNull();
    expect(screen.queryByText("data")).toBeNull();
    for (const a of document.querySelectorAll("a")) {
      expect(a.getAttribute("href")).toMatch(/^https?:/);
    }
  });

  it("shows an empty state when a plugin supplied nothing", () => {
    render(<EntityAnnotations labels={{ ip: "192.0.2.1", "link.x": "javascript:void(0)" }} />);
    expect(screen.getByText("No plugin annotations.")).toBeInTheDocument();
    expect(pluginLabels(undefined)).toEqual({ annotations: [], links: [] });
  });
});

describe("Hosts entity drawer", () => {
  it("shows entity metadata with its annotations and closes", async () => {
    const e: Entity = { id: "host:nas", kind: "host", name: "nas-01", labels, source: "cmdb", updated_at: new Date().toISOString() };
    let closed = false;
    render(<EntityDrawer entity={e} onClose={() => (closed = true)} />);
    const meta = await screen.findByLabelText("Entity metadata");
    expect(within(meta).getByText("cmdb")).toBeInTheDocument();
    expect(within(meta).getByText("192.0.2.10")).toBeInTheDocument();
    expect(within(meta).queryByText("storage-team")).toBeNull();
    expect(screen.getByRole("link", { name: /dashboard/ })).toHaveAttribute("href", "https://grafana.example.test/d/nas");
    await userEvent.keyboard("{Escape}");
    expect(closed).toBe(true);
  });
});

describe("Hosts page", () => {
  afterEach(() => vi.unstubAllEnvs());

  it("opens the entity drawer when a row is clicked", async () => {
    vi.stubEnv("MODE", "mock");
    render(<Hosts />);
    const rows = await screen.findAllByTestId("entity-row");
    await userEvent.click(within(rows[0]!).getAllByRole("cell")[0]!);
    expect(await screen.findByLabelText("Entity metadata")).toBeInTheDocument();
    expect(screen.getByText("Plugin annotations")).toBeInTheDocument();
  });
});
