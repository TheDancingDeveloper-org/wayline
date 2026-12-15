import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { SparkChart, tickIndices } from "../components/SparkChart";
import { axisTime } from "../pages/Overview";

const fmt = (n: number) => `${n}u`;
const texts = (axis: string) => [...screen.getByTestId("spark-chart").querySelectorAll(`text[data-axis="${axis}"]`)].map((e) => e.textContent);

describe("SparkChart axes", () => {
  const series = [{ label: "a", color: "primary" as const, values: [0, 10, 20, 40, 30, 10, 0, 20, 40] }];
  const xLabels = series[0]!.values.map((_, i) => `T${i}`);

  it("renders peak / half / zero Y labels using the formatter", () => {
    render(<SparkChart title="t" series={series} format={fmt} xLabels={xLabels} />);
    expect(texts("y")).toEqual(["40u", "20u", "0u"]);
  });

  it("renders evenly spaced X ticks including first and last", () => {
    render(<SparkChart title="t" series={series} format={fmt} xLabels={xLabels} />);
    expect(texts("x")).toEqual(["T0", "T2", "T4", "T6", "T8"]);
  });

  it("falls back to labels when xLabels is absent", () => {
    render(<SparkChart title="t" series={series} labels={xLabels.map((l) => `L${l}`)} />);
    expect(texts("x")[0]).toBe("LT0");
  });

  it("shows a readout and cursor on hover and focus, clearing on leave", () => {
    render(<SparkChart title="t" series={[...series, { label: "b", color: "danger", values: [1, 2, 3, 4, 5, 6, 7, 8, 9] }]} labels={xLabels} format={fmt} />);
    const readout = screen.getByTestId("chart-readout");
    expect(readout).toHaveTextContent("Hover or focus");
    const rects = screen.getByTestId("spark-chart").querySelectorAll("rect[data-bucket]");
    fireEvent.mouseEnter(rects[3]!);
    expect(within(readout).getByText("T3")).toBeInTheDocument();
    expect(readout).toHaveTextContent("a 40u");
    expect(readout).toHaveTextContent("b 4u");
    expect(screen.getByTestId("chart-cursor")).toBeInTheDocument();
    fireEvent.mouseLeave(rects[3]!);
    expect(screen.queryByTestId("chart-cursor")).toBeNull();
    fireEvent.focus(rects[8]!);
    expect(readout).toHaveTextContent("T8");
    fireEvent.blur(rects[8]!);
    expect(readout).toHaveTextContent("Hover or focus");
  });

  it("handles single-bucket and empty series without NaN or duplicate ticks", () => {
    const { rerender } = render(<SparkChart title="t" series={[{ label: "a", color: "primary", values: [7] }]} xLabels={["only"]} format={fmt} />);
    expect(texts("x")).toEqual(["only"]);
    expect(texts("y")).toEqual(["7u", "3.5u", "0u"]);
    expect(screen.getByTestId("spark-chart").innerHTML).not.toContain("NaN");
    rerender(<SparkChart title="t" series={[{ label: "a", color: "primary", values: [] }]} />);
    expect(screen.getByTestId("spark-chart")).toHaveTextContent("No data in this range");
    rerender(<SparkChart title="t" series={[{ label: "a", color: "primary", values: [0, 0] }]} />);
    expect(screen.getByTestId("spark-chart")).toHaveTextContent("No data in this range");
  });

  it("tickIndices dedupes for small n", () => {
    expect(tickIndices(0)).toEqual([]);
    expect(tickIndices(1)).toEqual([0]);
    expect(tickIndices(2)).toEqual([0, 1]);
    expect(tickIndices(3)).toEqual([0, 1, 2]);
    expect(tickIndices(100)).toEqual([0, 25, 50, 74, 99].map((v, i) => (i === 3 ? 74 : v)));
  });

  it("axisTime formats HH:MM for short ranges and MMM D for 7d", () => {
    const iso = "2026-03-05T14:07:00Z";
    expect(axisTime(iso, "1h")).toMatch(/^\d{2}:\d{2}$/);
    expect(axisTime(iso, "24h")).toMatch(/^\d{2}:\d{2}$/);
    expect(axisTime(iso, "7d")).toMatch(/^Mar [45]$/);
    expect(axisTime("garbage", "7d")).toBe("");
  });
});
