import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App, NAV } from "../App";
import { api } from "../api";
import { Logs } from "../pages/Logs";

const at = (ui: React.ReactElement, path = "/logs") => render(<MemoryRouter initialEntries={[path]}>{ui}</MemoryRouter>);
const lines = () => screen.queryAllByTestId("log-line");
const ready = async () => {
  await waitFor(() => expect(lines().length).toBeGreaterThan(0));
};

beforeEach(() => vi.stubEnv("MODE", "mock"));
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe("shell", () => {
  it("adds a Live Logs nav item under System and a /logs route", async () => {
    expect(NAV.map((g) => g.label)).toEqual(["Observe", "Traffic", "Estate", "System"]);
    const system = NAV.find((g) => g.label === "System")!;
    expect(system.items.some((i) => i.href === "/logs" && i.label === "Live Logs")).toBe(true);
    at(<App />);
    expect(await screen.findByRole("heading", { level: 1, name: "Live Logs" })).toBeInTheDocument();
  });

  it("renders inside a PageContainer scroll wrapper", async () => {
    const { container } = at(<Logs />);
    await screen.findByRole("heading", { level: 1 });
    expect(container.querySelector(".app-scroll")).not.toBeNull();
  });

  it("never hardcodes vendor names", () => {
    expect(JSON.stringify(NAV).toLowerCase()).not.toMatch(/crowdsec|fail2ban/);
  });
});

describe("server logs", () => {
  it("renders lines with date-time, level badge, message and attribute pills", async () => {
    at(<Logs />);
    await ready();
    expect(screen.getByText("enforcer unreachable")).toBeInTheDocument();
    expect(screen.getByText("ERROR")).toBeInTheDocument();
    expect(screen.getByText("err=connection refused")).toBeInTheDocument();
    expect(screen.getAllByText(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/).length).toBeGreaterThan(0);
  });

  it("renders the entries key returned by api.logs()", async () => {
    const spy = vi.spyOn(api, "logs").mockResolvedValue({
      entries: [{ seq: 99, time: new Date().toISOString(), level: "warn", msg: "from entries key" }],
    });
    at(<Logs />);
    expect(await screen.findByText("from entries key")).toBeInTheDocument();
    expect(spy).toHaveBeenCalled();
    expect(Object.keys(await api.logs())).toEqual(["entries"]);
  });

  it("hides ingest chatter by default and shows it when toggled off", async () => {
    at(<Logs />);
    await ready();
    expect(screen.queryByText(/ingest\/flows/)).toBeNull();
    await userEvent.click(screen.getByLabelText("Hide ingest"));
    expect(await screen.findByText(/ingest\/flows/)).toBeInTheDocument();
  });

  it("filters by level", async () => {
    at(<Logs />);
    await ready();
    await userEvent.click(screen.getByRole("button", { name: "Warn+" }));
    expect(screen.getByText("connector slow")).toBeInTheDocument();
    expect(screen.getByText("enforcer unreachable")).toBeInTheDocument();
    expect(screen.queryByText("incident opened")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Error" }));
    expect(screen.queryByText("connector slow")).toBeNull();
    expect(screen.getByText("enforcer unreachable")).toBeInTheDocument();
  });

  it("filters by search text", async () => {
    at(<Logs />);
    await ready();
    await userEvent.type(screen.getByLabelText("Search logs"), "bruteforce");
    expect(lines()).toHaveLength(1);
    expect(screen.getByText("incident opened")).toBeInTheDocument();
  });

  it("pauses and resumes polling", async () => {
    const spy = vi.spyOn(api, "logs");
    at(<Logs />);
    await ready();
    await userEvent.click(screen.getByRole("button", { name: "Pause" }));
    expect(screen.getByTestId("conn-status")).toHaveTextContent("Paused");
    const calls = spy.mock.calls.length;
    await userEvent.click(screen.getByRole("button", { name: "Resume" }));
    await waitFor(() => expect(spy.mock.calls.length).toBeGreaterThan(calls));
    expect(screen.getByTestId("conn-status")).toHaveTextContent("Polling");
  });

  it("clears the console", async () => {
    at(<Logs />);
    await ready();
    await userEvent.click(screen.getByRole("button", { name: "Pause" }));
    await userEvent.click(screen.getByRole("button", { name: "Clear" }));
    expect(lines()).toHaveLength(0);
  });
});

describe("http access logs", () => {
  const open = async () => {
    at(<Logs />);
    await userEvent.click(await screen.findByRole("tab", { name: "HTTP access logs" }));
    await waitFor(() => expect(screen.getAllByTestId("http-row").length).toBeGreaterThan(0));
  };

  it("renders requests with status badge, method, host, path, client IP, duration and observer", async () => {
    await open();
    const rows = screen.getAllByTestId("http-row");
    expect(rows).toHaveLength(2);
    expect(screen.getByText("/api/items")).toBeInTheDocument();
    expect(screen.getByText("198.51.100.23")).toBeInTheDocument();
    expect(screen.getByText("42 ms")).toBeInTheDocument();
    expect(screen.getAllByText("caddy").length).toBe(2);
  });

  it("filters by status class and by search", async () => {
    await open();
    await userEvent.selectOptions(screen.getByLabelText("Filter status"), "5xx");
    expect(screen.getAllByTestId("http-row")).toHaveLength(1);
    expect(screen.getByText("/login")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Filter status"), "all");
    await userEvent.type(screen.getByLabelText("Search requests"), "items");
    expect(screen.getAllByTestId("http-row")).toHaveLength(1);
    expect(screen.getByText("/api/items")).toBeInTheDocument();
  });
});
