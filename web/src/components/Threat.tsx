import { Badge } from "@braedonsaunders/appkit-ui";
import { ShieldAlert } from "lucide-react";
import type { SecurityDecision } from "../types";

/** Time left until an ISO expiry, e.g. "42m left", "3h 05m left" or "expired". */
export function ttlLeft(iso: string, now = Date.now()): string {
  const s = Math.floor((Date.parse(iso) - now) / 1000);
  if (!Number.isFinite(s)) return "–";
  if (s <= 0) return "expired";
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h left`;
  if (h > 0) return `${h}h ${String(m).padStart(2, "0")}m left`;
  if (m > 0) return `${m}m left`;
  return `${s}s left`;
}

const ipv4 = (ip: string): number | undefined => {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return undefined;
  const o = m.slice(1).map(Number);
  return o.some((x) => x > 255) ? undefined : ((o[0]! << 24) | (o[1]! << 16) | (o[2]! << 8) | o[3]!) >>> 0;
};

/** Whether an address falls inside a decision target (an IP or an IPv4 CIDR). */
export function targetCovers(target: string, ip: string): boolean {
  if (target === ip) return true;
  const [base, bitsRaw] = target.split("/");
  if (bitsRaw === undefined) return false;
  const a = ipv4(base ?? "");
  const b = ipv4(ip);
  const bits = Number(bitsRaw);
  if (a === undefined || b === undefined || !(bits >= 0 && bits <= 32)) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (a & mask) >>> 0 === (b & mask) >>> 0;
}

/** The active decision (if any) that covers an address; block outranks challenge outranks watch. */
export function decisionFor(decisions: SecurityDecision[], ip: string): SecurityDecision | undefined {
  const rank = { block: 3, challenge: 2, watch: 1 } as const;
  return decisions
    .filter((d) => d.status === "active" && targetCovers(d.target, ip))
    .sort((a, b) => rank[b.action] - rank[a.action])[0];
}

/** Compact, vendor-neutral threat marker: the verdict and whoever reported it. */
export function ThreatBadge({ action, source, title }: { action?: string; source?: string; title?: string }) {
  const label = action ?? "flagged";
  return (
    <Badge variant="destructive" title={title ?? `${label}${source ? ` · ${source}` : ""}`}>
      <span className="inline-flex items-center gap-1" data-testid="threat-badge">
        <ShieldAlert size={12} aria-hidden />
        {label}
        {source ? <span className="opacity-80">· {source}</span> : null}
      </span>
    </Badge>
  );
}
