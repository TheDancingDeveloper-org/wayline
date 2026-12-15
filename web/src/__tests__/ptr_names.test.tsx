import { render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../api";
import { HostIp } from "../components/HostIp";
import { overview as overviewFixture } from "../mock/fixtures";
import { resetSecurityMock } from "../mock/security";
import { Flows } from "../pages/Flows";
import { Overview } from "../pages/Overview";
import { Security } from "../pages/Security";
import type { SecurityIncident } from "../types";

const at = (ui: React.ReactElement, path = "/") => render(<MemoryRouter initialEntries={[path]}>{ui}</MemoryRouter>);
const HOST = "aus-1.frugalusenet.com";
const IP = "45.125.247.108";

beforeEach(() => {
  vi.stubEnv("MODE", "mock");
  resetSecurityMock();
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe("HostIp", () => {
  it("shows the name with the raw address beside it, truncating long names", () => {
    render(<HostIp ip={IP} host={HOST} />);
    const name = screen.getByTestId("ptr-host");
    expect(name).toHaveTextContent(HOST);
    expect(name.className).toContain("truncate");
    expect(name).toHaveAttribute("title", HOST);
    expect(screen.getByTestId("host-ip")).toHaveTextContent(IP);
    expect(screen.getByTestId("host-ip").className).toContain("max-w-full");
  });

  it("falls back to the bare monospace address with no name", () => {
    render(<HostIp ip={IP} />);
    expect(screen.queryByTestId("ptr-host")).toBeNull();
    expect(screen.getByText(IP)).toHaveClass("font-mono");
  });
});

describe("PTR names in views", () => {
  it("renders flow endpoints with a name and finds them by hostname or IP", async () => {
    vi.spyOn(api, "entities").mockResolvedValue({ entities: [], edges: [], bindings: [] });
    vi.spyOn(api.security, "decisions").mockResolvedValue({ decisions: [] });
    vi.spyOn(api, "flows").mockResolvedValue({
      flows: [
        { time: "2026-03-10T11:00:00Z", observer: "fw", src_ip: IP, dst_ip: "192.0.2.5", src_host: HOST, protocol: "tcp", bytes: 10, packets: 1 },
        { time: "2026-03-10T11:00:00Z", observer: "fw", src_ip: "203.0.113.9", dst_ip: "192.0.2.5", protocol: "tcp", bytes: 10, packets: 1 },
      ],
    });
    at(<Flows />, "/flows");
    const rows = await screen.findAllByTestId("flow-row");
    expect(rows).toHaveLength(2);
    expect(within(rows[0]!).getByTestId("ptr-host")).toHaveTextContent(HOST);
    expect(within(rows[0]!).getByText(IP)).toBeInTheDocument();
    expect(within(rows[1]!).queryByTestId("ptr-host")).toBeNull();
    const box = screen.getByRole("textbox");
    const { default: userEvent } = await import("@testing-library/user-event");
    await userEvent.type(box, "frugalusenet");
    await waitFor(() => expect(screen.getAllByTestId("flow-row")).toHaveLength(1));
    await userEvent.clear(box);
    await userEvent.type(box, "203.0.113.9");
    await waitFor(() => expect(screen.getAllByTestId("flow-row")).toHaveLength(1));
  });

  it("shows a top talker's PTR name over its IP, keeping the IP visible", async () => {
    const o = overviewFixture("1h");
    o.top_talkers = [
      { ip: IP, hostname: HOST, direction: "ingress", bytes: 1000, flows: 3, targets: [{ ip: "203.0.113.7", hostname: "peer.example.net", bytes: 5, flows: 1 }], top_ports: [] },
    ];
    vi.spyOn(api, "overview").mockResolvedValue(o);
    at(<Overview />);
    const row = await screen.findByTestId("talker-row");
    expect(within(row).getByRole("link", { name: HOST })).toBeInTheDocument();
    expect(within(row).getByTestId("talker-ip")).toHaveTextContent(IP);
    expect(within(row).getByTestId("talker-target")).toHaveTextContent("peer.example.net");
    expect(within(row).getByTestId("talker-target")).toHaveTextContent("203.0.113.7");
  });

  it("keeps an incident row on one line with the name beside the target", async () => {
    const real = await api.security.incidents();
    const incidents: SecurityIncident[] = real.incidents.map((i, n) => (n === 0 ? { ...i, target: IP, target_host: HOST } : i));
    vi.spyOn(api.security, "incidents").mockResolvedValue({ incidents });
    at(<Security />, "/security");
    const row = (await screen.findAllByTestId("incident-row")).find((r) => r.textContent?.includes(IP))!;
    expect(within(row).getByTestId("ptr-host")).toHaveTextContent(HOST);
    expect(row.className).not.toContain("flex-col");
    expect(within(row).getAllByRole("cell")).toHaveLength(9);
  });
});
