import { act, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { dateTime } from "../format";
import { useLoad } from "../hooks";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App, NAV } from "../App";
import { api, ApiError } from "../api";
import { safeHttpUrl } from "../components/EntityAnnotations";
import { decisionFor, targetCovers, ttlLeft } from "../components/Threat";
import { resetSecurityMock } from "../mock/security";
import { bySeverityThenRecent } from "../components/Impact";
import { Security } from "../pages/Security";

const at = (ui: React.ReactElement, path = "/security") => render(<MemoryRouter initialEntries={[path]}>{ui}</MemoryRouter>);
const tab = async (name: string) => {
  await userEvent.click(await screen.findByRole("tab", { name }));
};
const rowFor = (testId: string, text: string) => screen.getAllByTestId(testId).find((r) => r.textContent?.includes(text))!;

beforeEach(() => {
  vi.stubEnv("MODE", "mock");
  resetSecurityMock();
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe("shell", () => {
  it("adds a Security nav item with a route", async () => {
    expect(NAV.flatMap((g) => g.items).some((i) => i.href === "/security" && i.label === "Security")).toBe(true);
    at(<App />, "/security");
    expect(await screen.findByRole("heading", { level: 1, name: "Security" })).toBeInTheDocument();
  });

  it("renders inside a PageContainer scroll wrapper", async () => {
    const { container } = at(<Security />);
    await screen.findByRole("heading", { level: 1 });
    expect(container.querySelector(".app-scroll")).not.toBeNull();
  });
});

describe("posture", () => {
  it("shows the four KPI cards from the overview", async () => {
    at(<Security />);
    expect(await screen.findByText("Active decisions")).toBeInTheDocument();
    expect(screen.getByText("Open incidents")).toBeInTheDocument();
    expect(screen.getByText("Pending approvals")).toBeInTheDocument();
    expect(screen.getByText("Healthy enforcers")).toBeInTheDocument();
    expect(screen.getByText("1/1")).toBeInTheDocument();
    expect(screen.queryByTestId("observe-banner")).toBeNull();
  });

  it("explains observe-only mode, without broken buttons, when no enforcer is registered", async () => {
    resetSecurityMock({ enforcers: [] });
    at(<Security />);
    const banner = await screen.findByTestId("observe-banner");
    expect(banner).toHaveTextContent("No enforcer plugins registered");
    expect(banner).toHaveTextContent("observe mode");
    // Operators can still record decisions and act on incidents.
    expect((await screen.findAllByRole("button", { name: /Block .* permanently/ })).length).toBeGreaterThan(0);
    await userEvent.click(await screen.findByRole("button", { name: "Inspect incident 198.51.100.23" }));
    expect(await within(await screen.findByTestId("incident-drawer")).findByRole("button", { name: /Block .* for 1h/ })).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");
    await tab("Rules & Enforcers");
    expect(await screen.findByText("No enforcers registered")).toBeInTheDocument();
    expect(screen.getByText(/optional external plugins/)).toBeInTheDocument();
  });

  it("shows enforcer chips with descriptions and jumps to the Rules & Enforcers tab", async () => {
    at(<Security />);
    const chip = await screen.findByTestId("enforcer-chip");
    expect(chip).toHaveTextContent("edge-waf · enforce");
    expect(chip).toHaveAttribute("title", "Edge firewall IP access rules (block)");
    await userEvent.click(chip);
    expect(await screen.findByTestId("enforcer-description")).toHaveTextContent("Edge firewall IP access rules (block)");
    expect(rowFor("enforcer-row", "edge-waf")).toHaveTextContent("healthy");
  });

  it("warns when a circuit breaker has tripped", async () => {
    const real = api.security.overview;
    vi.spyOn(api.security, "overview").mockImplementation(async () => ({ ...(await real()), breaker_tripped: ["auth-burst"] }));
    at(<Security />);
    expect(await screen.findByTestId("breaker-banner")).toHaveTextContent("auth-burst");
    await tab("Rules & Enforcers");
    expect(within(rowFor("rule-row", "Auth failure burst")).getByText("breaker tripped")).toBeInTheDocument();
  });
});

describe("incidents", () => {
  it("lists open incidents with target, domains, paths and source", async () => {
    at(<Security />);
    const row = await waitFor(() => rowFor("incident-row", "198.51.100.23"));
    expect(row).toHaveTextContent("app.example.test");
    expect(row).toHaveTextContent("blog.example.test");
    expect(row).toHaveTextContent("wayline-detector");
    expect(row).toHaveTextContent("scanner");
    expect(screen.getAllByTestId("incident-row")).toHaveLength(2); // open only
  });

  it("renders each incident on one compact row with the expected columns", async () => {
    at(<Security />);
    const table = await screen.findByRole("table", { name: "Incidents" });
    for (const h of ["Target", "Severity", "Status", "Category / Rule", "Impacted", "Summary", "Hits", "Last seen", "Actions"]) {
      expect(within(table).getByRole("columnheader", { name: h })).toBeInTheDocument();
    }
    const row = rowFor("incident-row", "198.51.100.23");
    expect(row.tagName).toBe("TR");
    expect(row.className).not.toContain("flex-col");
    expect(within(row).getAllByRole("cell")).toHaveLength(9);
  });

  it("shows a compact single-line impacted summary on every incident row", async () => {
    at(<Security />);
    const multi = await waitFor(() => rowFor("incident-row", "198.51.100.23"));
    const impacted = within(multi).getByTestId("impacted");
    expect(impacted.className).toContain("whitespace-nowrap");
    const domains = within(multi).getByRole("group", { name: "Domains" });
    expect(domains).toHaveTextContent("app.example.test");
    expect(domains).toHaveTextContent("blog.example.test");
    expect(domains).not.toHaveTextContent("api.example.test");
    expect(domains).toHaveAttribute("title", expect.stringContaining("api.example.test"));
    expect(within(domains).getByText("+1")).toHaveAttribute("title", "app.example.test, blog.example.test, api.example.test");
    expect(within(domains).getByRole("link", { name: "app.example.test" })).toHaveAttribute("href", "/domains?host=app.example.test");
    expect(within(multi).getByRole("group", { name: "Hosts / Edges" })).toHaveTextContent("edge-01");
    const single = rowFor("incident-row", "203.0.113.200");
    expect(within(single).getByRole("group", { name: "Hosts / Edges" })).toHaveTextContent("app-01");
    expect(screen.queryByTestId("incident-drawer")).toBeNull();
  });

  it("truncates the summary to one line with the full text in a tooltip", async () => {
    at(<Security />);
    const row = await waitFor(() => rowFor("incident-row", "198.51.100.23"));
    const cell = within(row).getAllByRole("cell")[5]!;
    expect(cell.className).toContain("truncate");
    expect(cell.className).toContain("max-w-[260px]");
    expect(cell.getAttribute("title")).toBeTruthy();
  });

  it("opens the drawer when the row is clicked, but not when an action is clicked", async () => {
    at(<Security />);
    const row = await waitFor(() => rowFor("incident-row", "198.51.100.23"));
    await userEvent.click(within(row).getAllByRole("cell")[5]!);
    const drawer = await screen.findByTestId("incident-drawer");
    expect(within(drawer).getByText("/wp-login.php")).toBeInTheDocument();
    expect(within(drawer).getByRole("link", { name: "api.example.test" })).toBeInTheDocument();
  });

  it("does not open the drawer from the inline Dismiss action", async () => {
    at(<Security />);
    const row = await waitFor(() => rowFor("incident-row", "203.0.113.200"));
    await userEvent.click(within(row).getByRole("button", { name: "Dismiss 203.0.113.200" }));
    await waitFor(() => expect(screen.getAllByTestId("incident-row")).toHaveLength(1));
    expect(screen.queryByTestId("incident-drawer")).toBeNull();
  });

  it("flags multi-domain incidents and sorts them above single-domain ones", async () => {
    at(<Security />);
    const rows = await screen.findAllByTestId("incident-row");
    expect(rows[0]).toHaveTextContent("198.51.100.23");
    expect(within(rows[0]!).getByTestId("multi-domain-badge")).toHaveTextContent("Multi-domain (3)");
    expect(rows[0]).toHaveTextContent("critical");
    expect(rows[1]).toHaveTextContent("203.0.113.200");
    expect(rows[1]).toHaveTextContent("medium");
    expect(within(rows[1]!).queryByTestId("multi-domain-badge")).toBeNull();
    // Severity beats recency: the older critical incident outranks the newer medium one.
    expect(Date.parse((await api.security.incidents()).incidents.find((i) => i.id === "inc-2")!.last_seen)).toBeLessThan(Date.now());
  });

  it("orders by severity, then last seen", () => {
    const mk = (id: string, severity: "low" | "medium" | "high" | "critical", last: string) => ({ id, severity, last_seen: last }) as never;
    const list = [mk("a", "low", "2026-01-03T00:00:00Z"), mk("b", "high", "2026-01-01T00:00:00Z"), mk("c", "high", "2026-01-02T00:00:00Z"), mk("d", "critical", "2025-12-01T00:00:00Z"), mk("e", "medium", "2026-01-04T00:00:00Z")];
    expect([...list].sort(bySeverityThenRecent).map((i: { id: string }) => i.id)).toEqual(["d", "c", "b", "e", "a"]);
  });

  it("summarises impact above the incident list", async () => {
    at(<Security />);
    const strip = await screen.findByTestId("impact-summary");
    expect(strip).toHaveTextContent("Critical / High1");
    expect(strip).toHaveTextContent("Multi-domain1");
    expect(strip).toHaveTextContent("Impacted domains3");
    expect(strip).toHaveTextContent("Impacted hosts2");
    expect(strip).toHaveTextContent("Auto-unblock: Off (manual revoke)");
  });

  it("caps the inline chips and keeps the rest in a +N tooltip", async () => {
    const real = api.security.incidents;
    const domains = ["a", "b", "c", "d", "e", "f"].map((x) => `${x}.example.test`);
    vi.spyOn(api.security, "incidents").mockImplementation(async (o) => {
      const r = await real(o);
      return { incidents: r.incidents.map((i) => (i.id === "inc-1" ? { ...i, domains } : i)) };
    });
    at(<Security />);
    const row = await waitFor(() => rowFor("incident-row", "198.51.100.23"));
    const more = within(row).getByText("+4");
    expect(more).toHaveAttribute("title", domains.join(", "));
    expect(within(row).queryByText("c.example.test")).toBeNull();
  });

  it("filters by status and search", async () => {
    at(<Security />);
    await screen.findAllByTestId("incident-row");
    await userEvent.click(screen.getByRole("button", { name: "all" }));
    expect(screen.getAllByTestId("incident-row")).toHaveLength(4);
    await userEvent.click(screen.getByRole("button", { name: "dismissed" }));
    expect(screen.getAllByTestId("incident-row")).toHaveLength(1);
    await userEvent.click(screen.getByRole("button", { name: "all" }));
    await userEvent.type(screen.getByLabelText("Search incidents"), "blog");
    expect(screen.getAllByTestId("incident-row").every((r) => r.textContent?.includes("blog.example.test"))).toBe(true);
    await userEvent.clear(screen.getByLabelText("Search incidents"));
    await userEvent.type(screen.getByLabelText("Search incidents"), "zzz-nothing");
    expect(await screen.findByText("No incidents")).toBeInTheDocument();
  });

  it("blocks for a chosen time: records the decision and approves the incident", async () => {
    at(<Security />);
    await userEvent.click(await screen.findByRole("button", { name: "Inspect incident 198.51.100.23" }));
    await userEvent.click(await within(await screen.findByTestId("incident-drawer")).findByRole("button", { name: "Block 198.51.100.23 for 4h" }));
    await waitFor(() => expect(screen.getAllByTestId("incident-row")).toHaveLength(1));
    const { decisions } = await api.security.decisions({ status: "active" });
    const d = decisions.find((x) => x.target === "198.51.100.23")!;
    expect(d).toBeDefined();
    const ttl = Date.parse(d.expires_at ?? "") - Date.parse(d.created_at);
    expect(Math.round(ttl / 3_600_000)).toBe(4);
    const { incidents } = await api.security.incidents({ status: "approved" });
    expect(incidents.map((i) => i.target)).toContain("198.51.100.23");
  });

  it("blocks permanently with one click: ttl 0, no expiry, impact carried over", async () => {
    const create = vi.spyOn(api.security, "createDecision");
    at(<Security />);
    await userEvent.click(await screen.findByRole("button", { name: "Block 198.51.100.23 permanently" }));
    await waitFor(() => expect(screen.getAllByTestId("incident-row")).toHaveLength(1));
    expect(create).toHaveBeenCalledWith(expect.objectContaining({ target: "198.51.100.23", ttl_sec: 0 }));
    const { decisions } = await api.security.decisions({ status: "active" });
    const d = decisions.find((x) => x.target === "198.51.100.23")!;
    expect(d.expires_at).toBeUndefined();
    expect(d.domains).toEqual(["app.example.test", "blog.example.test", "api.example.test"]);
    expect(d.hosts).toEqual(["edge-01", "app-01"]);
  });

  it("dismisses and allowlists incidents", async () => {
    at(<Security />);
    const row = await waitFor(() => rowFor("incident-row", "203.0.113.200"));
    await userEvent.click(within(row).getByRole("button", { name: /^Dismiss 203/ }));
    await waitFor(() => expect(screen.getAllByTestId("incident-row")).toHaveLength(1));
    const second = screen.getByTestId("incident-row");
    await userEvent.click(within(second).getByRole("button", { name: /^Allow 198/ }));
    expect(await screen.findByText("No open incidents")).toBeInTheDocument();
    const { allowlist } = await api.security.allowlist();
    expect(allowlist.map((e) => e.cidr)).toContain("198.51.100.23");
    const { incidents } = await api.security.incidents();
    expect(incidents.find((i) => i.id === "inc-1")?.status).toBe("allowlisted");
    expect(incidents.find((i) => i.id === "inc-2")?.status).toBe("dismissed");
  });

  it("opens an inspect drawer with evidence and a flows link", async () => {
    at(<Security />);
    await userEvent.click(await screen.findByRole("button", { name: "Inspect incident 198.51.100.23" }));
    const drawer = await screen.findByTestId("incident-drawer");
    expect(within(drawer).getByText("/wp-login.php")).toBeInTheDocument();
    expect(within(drawer).getByText("/.git/config")).toBeInTheDocument();
    expect(within(drawer).getByRole("link", { name: "app.example.test" })).toHaveAttribute("href", "/domains?host=app.example.test");
    expect(within(drawer).getByRole("link", { name: /View flows for 198.51.100.23/ })).toHaveAttribute("href", "/flows?ip=198.51.100.23");
    expect(within(drawer).getByRole("button", { name: "Block 198.51.100.23 for 24h" })).toBeInTheDocument();
    expect(within(drawer).getByTestId("multi-domain-badge")).toHaveTextContent("Multi-domain (3)");
    expect(within(drawer).getByRole("region", { name: "Affected hosts" })).toHaveTextContent("edge-01");
    expect(within(drawer).getByRole("region", { name: "Affected hosts" })).toHaveTextContent("app-01");
    expect(within(drawer).getByRole("link", { name: "api.example.test" })).toBeInTheDocument();
  });
});

describe("decisions", () => {
  const open = async () => {
    at(<Security />);
    await tab("Active Decisions");
    await screen.findAllByTestId("decision-row");
  };

  it("lists the unified blocklist with sources, countdown and receipt pills", async () => {
    await open();
    expect(screen.getAllByTestId("decision-row")).toHaveLength(4); // active only
    const manual = rowFor("decision-row", "203.0.113.150");
    expect(manual).toHaveTextContent("operator");
    expect(manual).toHaveTextContent(/\d+m left/);
    expect(within(manual).getByTestId("receipt-pill")).toHaveTextContent("edge-waf: applied");
    const feed = rowFor("decision-row", "198.51.100.8");
    expect(feed).toHaveTextContent("intel-feed");
    expect(within(feed).getByTestId("receipt-pill")).toHaveTextContent("edge-waf: failed");
    const sim = rowFor("decision-row", "203.0.113.48/28");
    expect(sim).toHaveTextContent("simulated");
    expect(within(sim).getByTestId("receipt-pill")).toHaveTextContent("edge-waf: dry_run");
  });

  it("shows impacted domains and hosts on decision rows", async () => {
    await open();
    const manual = rowFor("decision-row", "203.0.113.150");
    expect(within(manual).getByRole("group", { name: "Domains" })).toHaveTextContent("app.example.test");
    expect(within(manual).getByRole("group", { name: "Hosts / Edges" })).toHaveTextContent("app-01");
    const perm = rowFor("decision-row", "203.0.113.61");
    expect(perm).toHaveTextContent("Multi-domain (3)");
    expect(perm).toHaveTextContent("edge-01");
  });

  it("marks a decision without an expiry as permanent, never invalid or expired", async () => {
    await open();
    const perm = rowFor("decision-row", "203.0.113.61");
    expect(within(perm).getByTestId("permanent-badge")).toHaveTextContent("Permanent · manual revoke");
    expect(perm).not.toHaveTextContent(/Invalid Date|expired/i);
    expect(within(perm).getByRole("button", { name: "Revoke 203.0.113.61" })).toBeInTheDocument();
    expect(within(rowFor("decision-row", "203.0.113.150")).queryByTestId("permanent-badge")).toBeNull();
  });

  it("toggles to all decisions including expired ones", async () => {
    await open();
    await userEvent.click(screen.getByRole("button", { name: "All" }));
    expect(screen.getAllByTestId("decision-row")).toHaveLength(5);
    expect(rowFor("decision-row", "203.0.113.9")).toHaveTextContent("expired");
  });

  it("only links external URLs that are http(s)", async () => {
    await open();
    expect(within(rowFor("decision-row", "198.51.100.8")).getByRole("link", { name: /Details/ })).toHaveAttribute("href", "https://intel.example.test/ip/198.51.100.8");
    expect(safeHttpUrl("javascript:alert(1)")).toBeUndefined();
    expect(safeHttpUrl("data:text/html,x")).toBeUndefined();
    expect(safeHttpUrl("https://ok.example.test/a")).toBe("https://ok.example.test/a");
  });

  it("revokes a decision", async () => {
    await open();
    await userEvent.click(screen.getByRole("button", { name: "Revoke 203.0.113.150" }));
    await waitFor(() => expect(screen.getAllByTestId("decision-row")).toHaveLength(3));
    const { decisions } = await api.security.decisions({ status: "revoked" });
    expect(decisions.map((d) => d.target)).toEqual(["203.0.113.150"]);
    expect(decisions[0]!.receipts[0]!.status).toBe("revoked");
  });

  it("defaults the manual block to Permanent and sends ttl_sec 0", async () => {
    const create = vi.spyOn(api.security, "createDecision");
    await open();
    await userEvent.click(screen.getByRole("button", { name: /Block IP \/ CIDR/ }));
    const duration = await screen.findByLabelText("Duration");
    expect(duration).toHaveValue("0");
    expect(within(duration).getByRole("option", { name: "Permanent (no auto-unblock)" })).toBeInTheDocument();
    expect(within(duration).getByRole("option", { name: "24h" })).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Target IP or CIDR"), "203.0.113.200");
    await userEvent.click(screen.getByRole("button", { name: "Create decision" }));
    await waitFor(() => expect(create).toHaveBeenCalledWith(expect.objectContaining({ target: "203.0.113.200", ttl_sec: 0 })));
    await waitFor(() => expect(within(rowFor("decision-row", "203.0.113.200")).getByTestId("permanent-badge")).toBeInTheDocument());
  });

  it("still creates timed decisions from the dialog", async () => {
    await open();
    await userEvent.click(screen.getByRole("button", { name: /Block IP \/ CIDR/ }));
    await userEvent.selectOptions(await screen.findByLabelText("Duration"), "24h");
    await userEvent.type(screen.getByLabelText("Target IP or CIDR"), "203.0.113.201");
    await userEvent.click(screen.getByRole("button", { name: "Create decision" }));
    await waitFor(() => expect(rowFor("decision-row", "203.0.113.201")).toHaveTextContent(/23h|1d/));
    expect(within(rowFor("decision-row", "203.0.113.201")).queryByTestId("permanent-badge")).toBeNull();
  });

  it("blocks a manual IP through the dialog", async () => {
    await open();
    await userEvent.click(screen.getByRole("button", { name: /Block IP \/ CIDR/ }));
    await userEvent.type(await screen.findByLabelText("Target IP or CIDR"), "203.0.113.64/26");
    await userEvent.type(screen.getByLabelText("Reason"), "abuse report");
    await userEvent.click(screen.getByRole("button", { name: "Create decision" }));
    await waitFor(() => expect(rowFor("decision-row", "203.0.113.64/26")).toBeDefined());
    expect(rowFor("decision-row", "203.0.113.64/26")).toHaveTextContent("abuse report");
    await waitFor(() => expect(screen.queryByLabelText("Target IP or CIDR")).toBeNull());
  });

  it.each([
    ["10.1.2.3", /allowlist entry 10\.0\.0\.0\/8/],
    ["198.51.100.7", /allowlist entry 198\.51\.100\.7/],
    ["127.0.0.1", /reserved range/],
    ["192.0.2.21", /address of this estate/],
  ])("shows the safety gate's 409 refusal for %s and keeps the dialog open", async (target, msg) => {
    await open();
    await userEvent.click(screen.getByRole("button", { name: /Block IP \/ CIDR/ }));
    await userEvent.type(await screen.findByLabelText("Target IP or CIDR"), target);
    await userEvent.click(screen.getByRole("button", { name: "Create decision" }));
    expect(await screen.findByTestId("block-error")).toHaveTextContent(msg);
    expect(screen.getByLabelText("Target IP or CIDR")).toBeInTheDocument();
  });

  it("surfaces a malformed target as an error too", async () => {
    await open();
    await userEvent.click(screen.getByRole("button", { name: /Block IP \/ CIDR/ }));
    await userEvent.type(await screen.findByLabelText("Target IP or CIDR"), "not-an-ip");
    await userEvent.click(screen.getByRole("button", { name: "Create decision" }));
    expect(await screen.findByTestId("block-error")).toHaveTextContent("not a valid IP or CIDR");
  });
});

describe("rules & enforcers", () => {
  it("switches a rule's mode and toggles it", async () => {
    at(<Security />);
    await tab("Rules & Enforcers");
    const select = await screen.findByLabelText("Mode for Auth failure burst");
    expect(select).toHaveValue("observe");
    await userEvent.selectOptions(select, "enforce");
    await waitFor(() => expect(screen.getByLabelText("Mode for Auth failure burst")).toHaveValue("enforce"));
    const sw = screen.getByLabelText("Enable 5xx storm");
    expect(sw).not.toBeChecked();
    await userEvent.click(sw);
    await waitFor(() => expect(screen.getByLabelText("Enable 5xx storm")).toBeChecked());
    const { rules } = await api.security.rules();
    expect(rules.find((r) => r.id === "auth-burst")?.mode).toBe("enforce");
    expect(rules.find((r) => r.id === "error-storm")?.enabled).toBe(true);
  });

  it("shows Permanent for a rule with ttl 0 and lets the duration change", async () => {
    at(<Security />);
    await tab("Rules & Enforcers");
    const storm = await waitFor(() => rowFor("rule-row", "5xx storm"));
    expect(storm).toHaveTextContent("Permanent");
    expect(within(storm).getByRole("combobox", { name: "Duration for 5xx storm" })).toHaveValue("0");
    const scan = rowFor("rule-row", "Multi-domain scanner");
    expect(scan).toHaveTextContent("60m");
    const select = within(scan).getByLabelText("Duration for Multi-domain scanner");
    expect(within(select).getByRole("option", { name: "Permanent (no auto-unblock)" })).toBeInTheDocument();
    await userEvent.selectOptions(select, "Permanent (no auto-unblock)");
    await waitFor(() => expect(rowFor("rule-row", "Multi-domain scanner")).toHaveTextContent("Permanent"));
    expect((await api.security.rules()).rules.find((r) => r.id === "multi-domain-scan")?.ttl_sec).toBe(0);
  });

  it("lists registered enforcers", async () => {
    at(<Security />);
    await tab("Rules & Enforcers");
    const row = await screen.findByTestId("enforcer-row");
    expect(row).toHaveTextContent("edge-waf");
    expect(row).toHaveTextContent("healthy");
    expect(row).toHaveTextContent("ip, cidr");
    expect(row).toHaveTextContent("block, challenge");
  });
});

describe("allowlist", () => {
  it("protects built-in ranges and lets operators add and remove entries", async () => {
    at(<Security />);
    await tab("Allowlist");
    const builtin = await waitFor(() => rowFor("allowlist-row", "10.0.0.0/8"));
    expect(builtin).toHaveTextContent("protected");
    expect(within(builtin).queryByRole("button")).toBeNull();
    const mine = rowFor("allowlist-row", "198.51.100.7");
    expect(within(mine).getByRole("button", { name: "Remove 198.51.100.7" })).toBeInTheDocument();

    await userEvent.type(screen.getByLabelText("Allowlist IP or CIDR"), "203.0.113.0/24");
    await userEvent.type(screen.getByLabelText("Allowlist comment"), "partner egress");
    await userEvent.click(screen.getByRole("button", { name: "Add to allowlist" }));
    await waitFor(() => expect(rowFor("allowlist-row", "203.0.113.0/24")).toHaveTextContent("partner egress"));

    await userEvent.click(screen.getByRole("button", { name: "Remove 203.0.113.0/24" }));
    await waitFor(() => expect(screen.queryByText("203.0.113.0/24")).toBeNull());
  });

  it("revokes overlapping active blocks when an address is allowlisted", async () => {
    await api.security.addAllowlist("203.0.113.150", "oops");
    const { decisions } = await api.security.decisions({ status: "active" });
    expect(decisions.map((d) => d.target)).not.toContain("203.0.113.150");
  });
});

describe("api mock", () => {
  it("reports safety refusals as ApiError 409", async () => {
    await expect(api.security.createDecision({ target: "10.0.0.5", action: "block" })).rejects.toMatchObject({ status: 409 });
    await expect(api.security.deleteAllowlist("al-1")).rejects.toBeInstanceOf(ApiError);
    await expect(api.security.revokeDecision("nope")).rejects.toMatchObject({ status: 404 });
  });
});

describe("helpers", () => {
  it("formats the time left", () => {
    const now = Date.parse("2026-01-01T00:00:00Z");
    expect(ttlLeft("2025-12-31T23:00:00Z", now)).toBe("expired");
    expect(ttlLeft("2026-01-01T00:42:10Z", now)).toBe("42m left");
    expect(ttlLeft("2026-01-01T03:05:00Z", now)).toBe("3h 05m left");
    expect(ttlLeft("2026-01-03T05:00:00Z", now)).toBe("2d 5h left");
  });

  it("matches an address to the strongest active decision", () => {
    expect(targetCovers("203.0.113.48/28", "203.0.113.50")).toBe(true);
    expect(targetCovers("203.0.113.48/28", "203.0.113.99")).toBe(false);
    const mk = (target: string, action: "block" | "challenge" | "watch", status = "active") =>
      ({ id: target + action, target, action, status, receipts: [] }) as never;
    const ds = [mk("1.2.3.0/24", "challenge"), mk("1.2.3.4", "block"), mk("1.2.3.5", "block", "revoked")];
    expect(decisionFor(ds, "1.2.3.4")?.action).toBe("block");
    expect(decisionFor(ds, "1.2.3.5")?.action).toBe("challenge");
    expect(decisionFor(ds, "9.9.9.9")).toBeUndefined();
  });

  it("never hardcodes a vendor name in the UI", () => {
    // The sources shown come from the data; the fixtures use generic names.
    expect(JSON.stringify(NAV).toLowerCase()).not.toMatch(/crowdsec|fail2ban/);
    const src = import.meta.glob(["../**/*.{ts,tsx}", "!../__tests__/**"], { query: "?raw", import: "default", eager: true }) as Record<string, string>;
    expect(Object.keys(src).length).toBeGreaterThan(10);
    for (const [file, text] of Object.entries(src)) expect([file, text.toLowerCase()].join(":")).not.toMatch(/crowdsec|fail2ban/);
  });
});

describe("external plugin rules", () => {
  it("groups reported rules by source and collapsible collection", async () => {
    at(<Security />);
    await tab("Rules & Enforcers");
    const region = await screen.findByRole("region", { name: "External plugin rules" });
    expect(within(region).getByRole("heading", { level: 3, name: "intel-feed" })).toBeInTheDocument();
    const cols = within(region).getAllByTestId("external-collection");
    expect(cols).toHaveLength(2);
    expect(cols[0]).toHaveTextContent("acme/remote-login");
    expect(cols[0]).toHaveTextContent("1 enabled scenario");
    expect(cols[1]).toHaveTextContent("acme/web-scenarios");
    expect(cols[1]).toHaveTextContent("2 enabled scenarios");
    expect(cols[1]).toHaveTextContent("enabled");
    // Collapsed: no scenario rows yet.
    expect(within(region).queryAllByTestId("external-rule")).toHaveLength(0);
  });

  it("expands and collapses a collection to show its scenarios", async () => {
    at(<Security />);
    await tab("Rules & Enforcers");
    const region = await screen.findByRole("region", { name: "External plugin rules" });
    const btn = within(region).getByRole("button", { name: /acme\/web-scenarios/ });
    expect(btn).toHaveAttribute("aria-expanded", "false");
    await userEvent.click(btn);
    expect(btn).toHaveAttribute("aria-expanded", "true");
    const rows = within(region).getAllByTestId("external-rule");
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent("acme/http-probing");
    expect(rows[0]).toHaveTextContent("Detect URL probing");
    await userEvent.click(btn);
    expect(within(region).queryAllByTestId("external-rule")).toHaveLength(0);
  });

  it("keeps built-in rules editable and shows no section when none are reported", async () => {
    resetSecurityMock({ externalRules: [] });
    at(<Security />);
    await tab("Rules & Enforcers");
    expect((await screen.findAllByTestId("rule-row")).length).toBeGreaterThan(0);
    expect(screen.queryByRole("region", { name: "External plugin rules" })).toBeNull();
  });

  it("the mock refuses to edit an externally managed rule", async () => {
    await expect(api.security.updateRule("collection:acme/web-scenarios", { enabled: false })).rejects.toThrow(/read-only/);
  });
});

describe("auto-block policy", () => {
  it("renders the severity selector with the current threshold and the auto-unblock state", async () => {
    at(<Security />);
    const bar = await screen.findByTestId("policy-bar");
    const group = within(bar).getByRole("group", { name: "Auto-block severity" });
    expect(within(group).getAllByRole("button").map((b) => b.textContent)).toEqual(["Off", "Low+", "Medium+", "High+", "Critical"]);
    expect(within(group).getByRole("button", { name: "Medium+" })).toHaveAttribute("aria-pressed", "true");
    expect(within(bar).getByText(/Auto-unblock off · permanent until revoked/)).toBeInTheDocument();
  });

  it("PATCHes the policy when a threshold is picked and reflects it", async () => {
    const spy = vi.spyOn(api.security, "updatePolicy");
    at(<Security />);
    const bar = await screen.findByTestId("policy-bar");
    await userEvent.click(within(bar).getByRole("button", { name: "High+" }));
    expect(spy).toHaveBeenCalledWith({ auto_block_min_severity: "high" });
    await waitFor(() => expect(within(screen.getByTestId("policy-bar")).getByRole("button", { name: "High+" })).toHaveAttribute("aria-pressed", "true"));
    expect(within(screen.getByTestId("policy-bar")).getByRole("button", { name: "Medium+" })).toHaveAttribute("aria-pressed", "false");
  });

  it("PATCHes auto_unblock from the toggle", async () => {
    const spy = vi.spyOn(api.security, "updatePolicy");
    at(<Security />);
    const bar = await screen.findByTestId("policy-bar");
    await userEvent.click(within(bar).getByRole("switch", { name: "Auto-unblock" }));
    expect(spy).toHaveBeenCalledWith({ auto_unblock: true });
    expect(await within(screen.getByTestId("policy-bar")).findByText(/Auto-unblock on · expire by TTL/)).toBeInTheDocument();
  });
});

const STAMP = /\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}/;

describe("date-times", () => {
  it("formats a compact local date-time and rejects garbage", () => {
    const d = new Date(2026, 11, 16, 9, 5, 7);
    expect(dateTime(d.toISOString())).toBe("2026-12-16 09:05:07");
    expect(dateTime("not a date")).toBe("–");
  });

  it("shows the date-time, the age and the ISO tooltip on incident rows and the drawer", async () => {
    at(<Security />);
    const row = await waitFor(() => rowFor("incident-row", "198.51.100.23"));
    const cell = within(row).getAllByRole("cell")[7]!;
    expect(cell).toHaveTextContent(STAMP);
    expect(cell).toHaveTextContent(/ago/);
    expect(cell.querySelector("[title]")?.getAttribute("title")).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    await userEvent.click(within(row).getByRole("button", { name: "Inspect incident 198.51.100.23" }));
    const drawer = await screen.findByTestId("incident-drawer");
    for (const label of ["First seen", "Last seen"]) {
      const card = within(drawer).getByText(label).closest("div")!;
      expect(card).toHaveTextContent(STAMP);
      expect(card).toHaveTextContent(/ago/);
    }
  });

  it("shows Created and explicit Expires / Revoked date-times on decisions", async () => {
    at(<Security />);
    await tab("Active Decisions");
    const table = await screen.findByRole("table", { name: "Decisions" });
    expect(within(table).getByRole("columnheader", { name: "Created" })).toBeInTheDocument();
    const row = within(table).getAllByTestId("decision-row")[0]!;
    expect(row).toHaveTextContent(STAMP);
    await userEvent.click(screen.getByRole("button", { name: "All" }));
    const timed = screen.getAllByTestId("decision-row").find((r) => /left/.test(r.textContent ?? ""));
    expect(timed).toBeTruthy();
    expect(timed!.textContent!.match(new RegExp(STAMP, "g"))!.length).toBeGreaterThanOrEqual(2); // created + expires
    expect(screen.getAllByTestId("permanent-badge").length).toBeGreaterThan(0);
    await userEvent.click(within(screen.getAllByTestId("decision-row")[0]!).getByRole("button", { name: /Revoke/ }));
    await waitFor(() => expect(screen.getAllByTestId("decision-row").some((r) => /revoked/.test(r.textContent ?? "") && STAMP.test(r.textContent ?? ""))).toBe(true));
  });

  it("shows the date-time on allowlist rows and enforcer last check", async () => {
    at(<Security />);
    await tab("Allowlist");
    expect(await screen.findAllByTestId("allowlist-row")).not.toHaveLength(0);
    for (const r of screen.getAllByTestId("allowlist-row")) expect(r).toHaveTextContent(STAMP);
    await tab("Rules & Enforcers");
    const card = await screen.findByTestId("enforcer-row");
    expect(card).toHaveTextContent(STAMP);
    expect(card).toHaveTextContent(/ago/);
  });
});

describe("instant updates", () => {
  const deferred = <T,>() => {
    let resolve!: (v: T) => void;
    const promise = new Promise<T>((r) => (resolve = r));
    return { promise, resolve };
  };

  it("changes a rule's mode immediately while the background reload is still pending", async () => {
    at(<Security />);
    await tab("Rules & Enforcers");
    const select = await screen.findByLabelText("Mode for Auth failure burst");
    const real = api.security.rules.bind(api.security);
    const slow = deferred<Awaited<ReturnType<typeof real>>>();
    vi.spyOn(api.security, "rules").mockImplementation(() => slow.promise);
    await userEvent.selectOptions(select, "enforce");
    // The reload (api.security.rules) has not resolved, yet the control already shows the new mode.
    expect(screen.getByLabelText("Mode for Auth failure burst")).toHaveValue("enforce");
    await waitFor(() => expect(api.security.rules).toHaveBeenCalled());
    expect(screen.getByLabelText("Mode for Auth failure burst")).toHaveValue("enforce");
    const sw = screen.getByLabelText("Enable 5xx storm");
    await userEvent.click(sw);
    expect(screen.getByLabelText("Enable 5xx storm")).toBeChecked();
    slow.resolve(await real());
    await waitFor(() => expect(screen.getByLabelText("Mode for Auth failure burst")).toHaveValue("enforce"));
  });

  it("puts a rule back when the update is refused", async () => {
    at(<Security />);
    await tab("Rules & Enforcers");
    const select = await screen.findByLabelText("Mode for Auth failure burst");
    const fail = deferred<never>();
    vi.spyOn(api.security, "updateRule").mockImplementation(() => fail.promise);
    await userEvent.selectOptions(select, "enforce");
    expect(screen.getByLabelText("Mode for Auth failure burst")).toHaveValue("enforce");
    fail.promise.catch(() => undefined);
    await act(async () => fail.resolve(Promise.reject(new Error("nope")) as never));
    await waitFor(() => expect(screen.getByLabelText("Mode for Auth failure burst")).toHaveValue("observe"));
  });

  it("updates the auto-block policy immediately while the reload is pending", async () => {
    at(<Security />);
    const bar = await screen.findByTestId("policy-bar");
    const slow = deferred<never>();
    vi.spyOn(api.security, "overview").mockImplementation(() => slow.promise);
    await userEvent.click(within(bar).getByRole("button", { name: "High+" }));
    expect(within(screen.getByTestId("policy-bar")).getByRole("button", { name: "High+" })).toHaveAttribute("aria-pressed", "true");
  });

  it("dismisses an incident without waiting for the reload", async () => {
    at(<Security />);
    const row = await waitFor(() => rowFor("incident-row", "203.0.113.200"));
    const slow = deferred<never>();
    vi.spyOn(api.security, "incidents").mockImplementation(() => slow.promise);
    await userEvent.click(within(row).getByRole("button", { name: "Dismiss 203.0.113.200" }));
    await waitFor(() => expect(screen.getAllByTestId("incident-row")).toHaveLength(1));
  });

  it("never lets a poll that started before a mutation overwrite it", async () => {
    const first = deferred<{ n: number }>();
    const second = deferred<{ n: number }>();
    const calls = [first, second];
    let i = 0;
    const { result } = renderHook(() => useLoad(() => calls[Math.min(i++, 1)]!.promise, [], 0));
    await act(async () => first.resolve({ n: 1 }));
    expect(result.current.data).toEqual({ n: 1 });
    act(() => result.current.reload()); // poll in flight
    act(() => result.current.mutate((p) => ({ n: p.n + 10 })));
    expect(result.current.data).toEqual({ n: 11 });
    await act(async () => second.resolve({ n: 1 })); // stale answer lands late
    expect(result.current.data).toEqual({ n: 11 });
  });
});

describe("deep links", () => {
  it("pre-filters incidents from ?q= and ?status=", async () => {
    at(<Security />, "/security?q=blog.example.test&status=all");
    const rows = await screen.findAllByTestId("incident-row");
    expect(rows).toHaveLength(2);
    expect(rows.map((r) => r.textContent).join(" ")).toContain("198.51.100.8");
    expect(screen.getByLabelText("Search incidents")).toHaveValue("blog.example.test");
    expect(screen.getByRole("button", { name: "all" })).toHaveAttribute("aria-pressed", "true");
  });

  it("selects the tab from ?tab=", async () => {
    at(<Security />, "/security?tab=allowlist");
    expect(await screen.findByRole("table", { name: "Allowlist" })).toBeInTheDocument();
    expect(screen.queryByRole("table", { name: "Incidents" })).toBeNull();
  });

  it("ignores unknown values", async () => {
    at(<Security />, "/security?tab=bogus&status=bogus");
    expect(await screen.findByRole("table", { name: "Incidents" })).toBeInTheDocument();
    expect(screen.getAllByTestId("incident-row")).toHaveLength(2);
  });
});

describe("external rules panel", () => {
  const open = async () => {
    at(<Security />);
    await tab("Rules & Enforcers");
    return screen.findByRole("region", { name: "External plugin rules" });
  };

  it("lists enforcers first, then built-in rules, then external rules", async () => {
    const region = await open();
    const order = ["Enforcers", "Detection rules", "External plugin rules"].map((n) => screen.getByRole("region", { name: n }));
    expect(order[0]!.compareDocumentPosition(order[1]!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(order[1]!.compareDocumentPosition(region) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(within(region).getByTestId("external-summary")).toHaveTextContent("3 rules · 2 collections · 1 source");
  });

  it("searches by rule name, id and collection and expands what matched", async () => {
    const region = await open();
    await userEvent.type(within(region).getByLabelText("Search external rules"), "login-bf");
    const cols = within(region).getAllByTestId("external-collection");
    expect(cols).toHaveLength(1);
    expect(cols[0]).toHaveTextContent("acme/remote-login");
    await userEvent.click(within(region).getByRole("button", { name: "Expand all" }));
    expect(within(region).getAllByTestId("external-rule")).toHaveLength(1);
    await userEvent.clear(within(region).getByLabelText("Search external rules"));
    await userEvent.type(within(region).getByLabelText("Search external rules"), "crawlers");
    expect(within(region).getAllByTestId("external-collection")).toHaveLength(1);
    await userEvent.click(within(region).getByRole("button", { name: "Expand all" }));
    expect(within(region).getAllByTestId("external-rule")).toHaveLength(1);
    await userEvent.clear(within(region).getByLabelText("Search external rules"));
    await userEvent.type(within(region).getByLabelText("Search external rules"), "zzz-nothing");
    expect(within(region).queryAllByTestId("external-collection")).toHaveLength(0);
    expect(within(region).getByText("No matching rules")).toBeInTheDocument();
  });

  it("keeps every scenario when the collection itself matches", async () => {
    const region = await open();
    await userEvent.type(within(region).getByLabelText("Search external rules"), "web-scenarios");
    await userEvent.click(within(region).getByRole("button", { name: "Expand all" }));
    expect(within(region).getAllByTestId("external-rule")).toHaveLength(2);
  });

  it("filters by source pill and expands / collapses all", async () => {
    resetSecurityMock({
      externalRules: [
        { id: "a1", source: "feed-a", collection: "a/one", name: "a/scenario-1", enabled: true, read_only: true, updated_at: "2026-01-01T00:00:00Z" },
        { id: "a2", source: "feed-a", collection: "a/one", name: "a/scenario-2", enabled: true, read_only: true, updated_at: "2026-01-01T00:00:00Z" },
        { id: "b1", source: "feed-b", collection: "b/two", name: "b/scenario-1", enabled: true, read_only: true, updated_at: "2026-01-01T00:00:00Z" },
      ],
    });
    const region = await open();
    const pills = within(region).getByRole("group", { name: "Rule source" });
    expect(within(pills).getByRole("button", { name: /^All\s*3$/ })).toHaveAttribute("aria-pressed", "true");
    expect(within(pills).getByRole("button", { name: /^feed-a\s*2$/ })).toBeInTheDocument();
    await userEvent.click(within(pills).getByRole("button", { name: /^feed-b/ }));
    expect(within(region).queryByRole("heading", { level: 3, name: "feed-a" })).toBeNull();
    expect(within(region).getByRole("heading", { level: 3, name: "feed-b" })).toBeInTheDocument();
    expect(within(region).getAllByTestId("external-collection")).toHaveLength(1);
    await userEvent.click(within(pills).getByRole("button", { name: /^All/ }));
    expect(within(region).getAllByTestId("external-collection")).toHaveLength(2);
    await userEvent.click(within(region).getByRole("button", { name: "Expand all" }));
    expect(within(region).getAllByTestId("external-rule")).toHaveLength(3);
    await userEvent.click(within(region).getByRole("button", { name: "Collapse all" }));
    expect(within(region).queryAllByTestId("external-rule")).toHaveLength(0);
  });
});
