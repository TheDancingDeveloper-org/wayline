import type { RangeKey } from "./types";

export const RANGES: RangeKey[] = ["15m", "1h", "24h", "7d"];

export const rangeSeconds: Record<RangeKey, number> = {
  "15m": 900,
  "1h": 3600,
  "24h": 86_400,
  "7d": 604_800,
};

export function bytes(n: number): string {
  if (!Number.isFinite(n)) return "–";
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let v = Math.abs(n);
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${n < 0 ? "-" : ""}${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
}

export function bps(bytesPerSec: number): string {
  const bits = bytesPerSec * 8;
  const units = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"];
  let v = bits;
  let i = 0;
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000;
    i++;
  }
  return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
}

export function num(n: number): string {
  return new Intl.NumberFormat("en-US").format(Math.round(n));
}

export function rate(perSec: number): string {
  return perSec >= 10 ? perSec.toFixed(0) : perSec.toFixed(1);
}

export function pct(n: number): string {
  return `${n.toFixed(n >= 10 ? 0 : 1)}%`;
}

export function ago(iso: string, now = Date.now()): string {
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86_400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86_400)}d ago`;
}

export function time(iso: string): string {
  return new Date(iso).toLocaleTimeString([], { hour12: false });
}

const pad2 = (n: number) => String(n).padStart(2, "0");

/** Compact local date and 24h time, `YYYY-MM-DD HH:mm:ss`; "–" when the input is not a date. */
export function dateTime(iso: string): string {
  const d = new Date(iso);
  if (!iso || Number.isNaN(d.getTime())) return "–";
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}
