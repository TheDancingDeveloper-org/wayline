import { Badge } from "@braedonsaunders/appkit-ui";
import { Globe, Server } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import type { SecurityIncident, Severity } from "../types";

export const severityVariant = (s: Severity): "destructive" | "warning" | "secondary" =>
  s === "critical" || s === "high" ? "destructive" : s === "medium" ? "warning" : "secondary";

const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const severityRank = (s: Severity): number => SEVERITY_RANK[s] ?? 4;

/** Critical first, then high, medium, low; newest activity first within a severity. */
export const bySeverityThenRecent = (a: SecurityIncident, b: SecurityIncident): number =>
  severityRank(a.severity) - severityRank(b.severity) || Date.parse(b.last_seen) - Date.parse(a.last_seen);

export const isMultiDomain = (domains?: string[]): boolean => (domains?.length ?? 0) >= 2;
const MAX_CHIPS = 4;

/** Severity pill plus, when two or more domains are hit, the escalation chip. */
export function SeverityBadges({ severity, domains }: { severity?: Severity; domains?: string[] }) {
  return (
    <>
      {severity && <Badge variant={severityVariant(severity)}>{severity}</Badge>}
      {isMultiDomain(domains) && (
        <Badge variant="destructive" title={`Seen across ${domains!.length} domains: ${domains!.join(", ")}`}>
          <span data-testid="multi-domain-badge">Multi-domain ({domains!.length})</span>
        </Badge>
      )}
    </>
  );
}

/** Domains and hosts/edges a verdict touches, always on the row, never only in a drawer. */
export function Impacted({
  domains,
  hosts,
  linkDomains = true,
  compact = false,
}: {
  domains?: string[];
  hosts?: string[];
  linkDomains?: boolean;
  /** One non-wrapping line: at most two domain chips and one host chip, the rest behind a +N badge. */
  compact?: boolean;
}) {
  const ds = domains ?? [];
  const hs = hosts ?? [];
  if (compact) {
    const row = (label: string, icon: ReactNode, items: string[], max: number, href?: (v: string) => string) => (
      <span className="inline-flex items-center gap-1" role="group" aria-label={label} title={items.length ? `${label}: ${items.join(", ")}` : undefined}>
        <span className="text-muted-foreground" aria-hidden>
          {icon}
        </span>
        {items.length === 0 && <span className="text-xs text-muted-foreground">–</span>}
        {items.slice(0, max).map((v) =>
          href ? (
            <Link key={v} to={href(v)} className="rounded-full focus-visible:outline focus-visible:outline-2 focus-visible:outline-[rgb(var(--ch-ring))]">
              <Badge variant="outline">{v}</Badge>
            </Link>
          ) : (
            <Badge key={v} variant="outline">
              {v}
            </Badge>
          ),
        )}
        {items.length > max && (
          <Badge variant="secondary" title={items.join(", ")}>
            +{items.length - max}
          </Badge>
        )}
      </span>
    );
    return (
      <span className="inline-flex items-center gap-2 whitespace-nowrap" data-testid="impacted">
        {row("Domains", <Globe size={12} />, ds, 2, linkDomains ? (d) => `/domains?host=${encodeURIComponent(d)}` : undefined)}
        {row("Hosts / Edges", <Server size={12} />, hs, 1)}
      </span>
    );
  }
  const group = (label: string, icon: ReactNode, items: string[], href?: (v: string) => string) => (
    <span className="flex flex-wrap items-center gap-1" role="group" aria-label={label}>
      <span className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground">
        {icon}
        {label}
      </span>
      {items.length === 0 && <span className="text-xs text-muted-foreground">none observed</span>}
      {items.slice(0, MAX_CHIPS).map((v) =>
        href ? (
          <Link key={v} to={href(v)} className="rounded-full focus-visible:outline focus-visible:outline-2 focus-visible:outline-[rgb(var(--ch-ring))]">
            <Badge variant="outline">{v}</Badge>
          </Link>
        ) : (
          <Badge key={v} variant="outline">
            {v}
          </Badge>
        ),
      )}
      {items.length > MAX_CHIPS && (
        <Badge variant="secondary" title={items.join(", ")}>
          +{items.length - MAX_CHIPS} more
        </Badge>
      )}
    </span>
  );
  return (
    <span className="flex flex-col gap-1" data-testid="impacted">
      {group("Domains", <Globe size={12} aria-hidden />, ds, linkDomains ? (d) => `/domains?host=${encodeURIComponent(d)}` : undefined)}
      {group("Hosts / Edges", <Server size={12} aria-hidden />, hs)}
    </span>
  );
}
