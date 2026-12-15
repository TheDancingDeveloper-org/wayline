/**
 * An address with its reverse-DNS name beside it. The raw address always stays
 * visible and selectable; the name truncates (full text in the tooltip) so a
 * compact single-line table row never grows wider.
 */
export function HostIp({
  ip,
  host,
  stacked = false,
  className,
}: {
  ip: string;
  host?: string;
  /** Put the address under the name instead of beside it. */
  stacked?: boolean;
  className?: string;
}) {
  if (!host) return <span className={["font-mono", className].filter(Boolean).join(" ")}>{ip}</span>;
  return (
    <span
      className={["inline-flex min-w-0 max-w-full", stacked ? "flex-col" : "items-baseline gap-1.5", className].filter(Boolean).join(" ")}
      data-testid="host-ip"
    >
      <span className="min-w-0 max-w-[18rem] truncate" title={host} data-testid="ptr-host">
        {host}
      </span>
      <span className="shrink-0 font-mono text-xs text-muted-foreground">{ip}</span>
    </span>
  );
}
