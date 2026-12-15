import { Badge } from "@braedonsaunders/appkit-ui";
import { ExternalLink } from "lucide-react";

/** Only http(s) URLs from an untrusted agent or plugin payload may become links. */
export function safeHttpUrl(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  try {
    const u = new URL(raw);
    return u.protocol === "http:" || u.protocol === "https:" ? u.href : undefined;
  } catch {
    return undefined;
  }
}

export const ANNOTATION_PREFIX = "annotation.";
export const LINK_PREFIX = "link.";

/** Splits plugin-supplied labels into annotations and safe http(s) links. */
export function pluginLabels(labels: Record<string, string> | undefined) {
  const annotations: [string, string][] = [];
  const links: { label: string; href: string }[] = [];
  for (const [k, v] of Object.entries(labels ?? {}).sort(([a], [b]) => a.localeCompare(b))) {
    if (k.startsWith(ANNOTATION_PREFIX) && k.length > ANNOTATION_PREFIX.length) {
      annotations.push([k.slice(ANNOTATION_PREFIX.length), v]);
    } else if (k.startsWith(LINK_PREFIX) && k.length > LINK_PREFIX.length) {
      const href = safeHttpUrl(v);
      if (href) links.push({ label: k.slice(LINK_PREFIX.length), href });
    }
  }
  return { annotations, links };
}

/**
 * Renders annotation.* labels as key/value rows and link.* labels as
 * external link badges. Links that are not http(s) are never rendered.
 */
export function EntityAnnotations({ labels }: { labels?: Record<string, string> }) {
  const { annotations, links } = pluginLabels(labels);
  if (annotations.length === 0 && links.length === 0) {
    return <p className="text-sm text-muted-foreground">No plugin annotations.</p>;
  }
  return (
    <div className="flex flex-col gap-3" data-testid="entity-annotations">
      {annotations.length > 0 && (
        <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm" aria-label="Annotations">
          {annotations.map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="text-muted-foreground">{k}</dt>
              <dd className="break-all">{v}</dd>
            </div>
          ))}
        </dl>
      )}
      {links.length > 0 && (
        <ul className="flex flex-wrap gap-2" aria-label="External links">
          {links.map((l) => (
            <li key={l.label}>
              <Badge variant="secondary">
                <a href={l.href} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1">
                  {l.label}
                  <ExternalLink size={12} aria-hidden />
                </a>
              </Badge>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
