import { Badge, Button, EmptyState, Input, PageContainer, PageHeader, Switch, Tabs } from "@braedonsaunders/appkit-ui";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, getToken, isMock } from "../api";
import { Async } from "../components/Async";
import { useLoad } from "../hooks";
import type { HttpEvent, LogEntry, LogLevel } from "../types";

const MAX_LINES = 2000;
const POLL_LOGS_MS = 2000;
const POLL_HTTP_MS = 3000;
const BACKFILL = 500;

type Conn = "live" | "paused" | "reconnecting" | "polling";
type LevelFilter = "all" | "info" | "warn" | "error";

const RANK: Record<LogLevel, number> = { debug: 0, info: 1, warn: 2, error: 3 };
const MIN_RANK: Record<LevelFilter, number> = { all: 0, info: 1, warn: 2, error: 3 };
const LEVELS: { value: LevelFilter; label: string }[] = [
  { value: "all", label: "All" },
  { value: "info", label: "Info+" },
  { value: "warn", label: "Warn+" },
  { value: "error", label: "Error" },
];
const INGEST_RE = /\/api\/v1\/ingest\/|\/readyz|\/api\/v1\/agents\/heartbeat/;

const isIngest = (e: LogEntry): boolean => INGEST_RE.test(e.msg) || INGEST_RE.test(JSON.stringify(e.attrs ?? {}));

const pad = (n: number) => String(n).padStart(2, "0");
export function stamp(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function levelVariant(l: LogLevel): "destructive" | "warning" | "info" | "outline" {
  return l === "error" ? "destructive" : l === "warn" ? "warning" : l === "info" ? "info" : "outline";
}

function statusVariant(s: number): "success" | "info" | "warning" | "destructive" | "secondary" {
  if (s >= 500) return "destructive";
  if (s >= 400) return "warning";
  if (s >= 300) return "info";
  if (s >= 200) return "success";
  return "secondary";
}

function merge(prev: LogEntry[], incoming: LogEntry[]): LogEntry[] {
  if (incoming.length === 0) return prev;
  const seen = new Set(prev.map((e) => e.seq));
  const fresh = incoming.filter((e) => !seen.has(e.seq));
  if (fresh.length === 0) return prev;
  const all = [...prev, ...fresh].sort((a, b) => a.seq - b.seq);
  return all.length > MAX_LINES ? all.slice(all.length - MAX_LINES) : all;
}

function download(name: string, text: string) {
  if (typeof URL.createObjectURL !== "function") return;
  const url = URL.createObjectURL(new Blob([text], { type: "application/x-ndjson" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

const toJsonl = (rows: unknown[]): string => rows.map((r) => JSON.stringify(r)).join("\n") + "\n";

/**
 * Keeps a bounded, de-duplicated buffer of server log lines. Uses SSE when the
 * browser can (EventSource cannot send an Authorization header, so an operator
 * token or a missing EventSource means polling) and falls back to polling when
 * the stream keeps failing.
 */
function useServerLogs(paused: boolean) {
  const [lines, setLines] = useState<LogEntry[]>([]);
  const [conn, setConn] = useState<Conn>("reconnecting");
  const [error, setError] = useState<string>();

  const add = useCallback((rows: LogEntry[]) => setLines((p) => merge(p, rows)), []);
  const clear = useCallback(() => setLines([]), []);

  useEffect(() => {
    if (paused) {
      setConn("paused");
      return;
    }
    let dead = false;
    let es: EventSource | undefined;
    let timer: ReturnType<typeof setInterval> | undefined;

    const poll = () => {
      setConn("polling");
      const run = () =>
        api
          .logs({ limit: BACKFILL })
          .then((r) => {
            if (dead) return;
            add(r.entries);
            setError(undefined);
          })
          .catch((e: unknown) => {
            if (!dead) setError(e instanceof Error ? e.message : String(e));
          });
      void run();
      timer = setInterval(() => void run(), POLL_LOGS_MS);
    };

    const canStream = !isMock() && !getToken() && typeof EventSource !== "undefined";
    if (!canStream) {
      poll();
    } else {
      setConn("reconnecting");
      // Backfill first so the console isn't empty while the stream connects.
      api
        .logs({ limit: BACKFILL })
        .then((r) => !dead && add(r.entries))
        .catch(() => undefined);
      let failures = 0;
      try {
        es = new EventSource(api.logsStreamUrl({ tail: 0 }));
        es.onopen = () => {
          failures = 0;
          if (!dead) {
            setConn("live");
            setError(undefined);
          }
        };
        es.addEventListener("log", (ev) => {
          try {
            add([JSON.parse((ev as MessageEvent<string>).data) as LogEntry]);
          } catch {
            /* ignore a malformed frame */
          }
        });
        es.onerror = () => {
          if (dead) return;
          failures += 1;
          if (failures >= 3) {
            es?.close();
            es = undefined;
            poll();
          } else {
            setConn("reconnecting"); // EventSource retries on its own
          }
        };
      } catch {
        poll();
      }
    }
    return () => {
      dead = true;
      es?.close();
      if (timer) clearInterval(timer);
    };
  }, [paused, add]);

  return { lines, conn, error, clear };
}

function ConnBadge({ conn }: { conn: Conn }) {
  const label = { live: "Live", paused: "Paused", reconnecting: "Reconnecting", polling: "Polling" }[conn];
  const tone = { live: "bg-success", paused: "bg-muted-foreground", reconnecting: "bg-warning", polling: "bg-info" }[conn];
  return (
    <Badge variant={conn === "live" ? "success" : conn === "reconnecting" ? "warning" : "secondary"} data-testid="conn-status">
      <span className={`mr-1.5 inline-block h-2 w-2 rounded-full ${tone} ${conn === "live" ? "animate-pulse" : ""}`} aria-hidden />
      {label}
    </Badge>
  );
}

function ServerLogs({ lines, error }: { lines: LogEntry[]; error?: string }) {
  const [level, setLevel] = useState<LevelFilter>("all");
  const [hideIngest, setHideIngest] = useState(true);
  const [query, setQuery] = useState("");
  const [autoScroll, setAutoScroll] = useState(true);
  const box = useRef<HTMLDivElement>(null);

  const shown = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return lines.filter(
      (e) =>
        RANK[e.level] >= MIN_RANK[level] &&
        !(hideIngest && isIngest(e)) &&
        (!needle || `${e.msg} ${JSON.stringify(e.attrs ?? {})}`.toLowerCase().includes(needle)),
    );
  }, [lines, level, hideIngest, query]);

  useEffect(() => {
    if (autoScroll && box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [shown, autoScroll]);

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-3">
        <div role="group" aria-label="Level filter" className="flex gap-1">
          {LEVELS.map((l) => (
            <Button key={l.value} size="sm" variant={level === l.value ? "default" : "outline"} aria-pressed={level === l.value} onClick={() => setLevel(l.value)}>
              {l.label}
            </Button>
          ))}
        </div>
        <label className="flex items-center gap-2 text-sm">
          <Switch aria-label="Hide ingest" checked={hideIngest} onChange={(e) => setHideIngest(e.target.checked)} />
          <span>Hide ingest</span>
        </label>
        <Input aria-label="Search logs" placeholder="Search logs…" value={query} onChange={(e) => setQuery(e.target.value)} className="max-w-xs" />
        <label className="flex items-center gap-2 text-sm">
          <Switch aria-label="Auto-scroll" checked={autoScroll} onChange={(e) => setAutoScroll(e.target.checked)} />
          <span>Auto-scroll</span>
        </label>
        <Button size="sm" variant="outline" onClick={() => void navigator.clipboard?.writeText(toJsonl(shown))}>
          Copy JSONL
        </Button>
        <span className="text-xs text-muted-foreground" data-testid="log-count">
          {shown.length} of {lines.length} lines
        </span>
      </div>
      {error && (
        <div role="alert" className="rounded-lg border border-destructive/40 p-2 text-sm">
          Could not load logs: {error}
        </div>
      )}
      <div
        ref={box}
        role="log"
        aria-label="Server logs"
        className="h-[60vh] overflow-auto rounded-lg border bg-muted/30 p-2 font-mono text-xs"
      >
        {shown.length === 0 ? (
          <EmptyState title="No log lines" description="Nothing matches the current filters yet." />
        ) : (
          shown.map((e) => (
            <div key={e.seq} data-testid="log-line" className="flex flex-wrap items-baseline gap-2 py-0.5">
              <time className="text-muted-foreground tabular-nums" dateTime={e.time}>
                {stamp(e.time)}
              </time>
              <Badge variant={levelVariant(e.level)}>{e.level.toUpperCase()}</Badge>
              <span>{e.msg}</span>
              {Object.entries(e.attrs ?? {}).map(([k, v]) => (
                <span key={k} className="rounded bg-muted px-1.5 py-0.5 text-muted-foreground">
                  {k}={typeof v === "string" ? v : JSON.stringify(v)}
                </span>
              ))}
            </div>
          ))
        )}
      </div>
    </div>
  );
}

function HttpLogs({ paused, onRows }: { paused: boolean; onRows: (rows: HttpEvent[]) => void }) {
  const state = useLoad(() => api.http("1h"), [], paused ? 0 : POLL_HTTP_MS);
  const [host, setHost] = useState("");
  const [status, setStatus] = useState("all");
  const [query, setQuery] = useState("");

  const rows = useMemo(() => {
    const events = state.data?.events ?? [];
    const needle = query.trim().toLowerCase();
    const h = host.trim().toLowerCase();
    return events
      .filter(
        (e) =>
          (!h || e.host.toLowerCase().includes(h)) &&
          (status === "all" || Math.floor(e.status / 100) === Number(status[0])) &&
          (!needle || `${e.method} ${e.host} ${e.path} ${e.client_ip ?? ""} ${e.observer}`.toLowerCase().includes(needle)),
      )
      .sort((a, b) => b.time.localeCompare(a.time));
  }, [state.data, host, status, query]);

  useEffect(() => onRows(rows), [rows, onRows]);

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-3">
        <Input aria-label="Filter host" placeholder="Host…" value={host} onChange={(e) => setHost(e.target.value)} className="max-w-[12rem]" />
        <select
          aria-label="Filter status"
          className="h-9 rounded-md border bg-background px-2 text-sm"
          value={status}
          onChange={(e) => setStatus(e.target.value)}
        >
          <option value="all">All statuses</option>
          <option value="2xx">2xx</option>
          <option value="3xx">3xx</option>
          <option value="4xx">4xx</option>
          <option value="5xx">5xx</option>
        </select>
        <Input aria-label="Search requests" placeholder="Search path, IP, observer…" value={query} onChange={(e) => setQuery(e.target.value)} className="max-w-xs" />
      </div>
      <Async state={state}>
        {() =>
          rows.length === 0 ? (
            <EmptyState title="No HTTP requests" description="No edge or proxy requests match the current filters." />
          ) : (
            <div className="overflow-x-auto rounded-lg border">
              <table className="w-full text-sm" aria-label="HTTP access logs">
                <thead>
                  <tr className="text-left text-muted-foreground">
                    <th className="p-2 font-medium">Time</th>
                    <th className="p-2 font-medium">Status</th>
                    <th className="p-2 font-medium">Method</th>
                    <th className="p-2 font-medium">Host</th>
                    <th className="p-2 font-medium">Path</th>
                    <th className="p-2 font-medium">Client IP</th>
                    <th className="p-2 text-right font-medium">Duration</th>
                    <th className="p-2 font-medium">Observer</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((e, i) => (
                    <tr key={`${e.time}-${e.request_id ?? i}-${i}`} className="border-t" data-testid="http-row">
                      <td className="p-2 font-mono text-xs tabular-nums">{stamp(e.time)}</td>
                      <td className="p-2">
                        <Badge variant={statusVariant(e.status)}>{e.status}</Badge>
                      </td>
                      <td className="p-2 font-mono text-xs">{e.method}</td>
                      <td className="p-2">{e.host}</td>
                      <td className="max-w-[24rem] truncate p-2 font-mono text-xs" title={e.path}>
                        {e.path}
                      </td>
                      <td className="p-2 font-mono text-xs">{e.client_ip ?? "–"}</td>
                      <td className="p-2 text-right tabular-nums">{e.duration_ms !== undefined ? `${e.duration_ms} ms` : "–"}</td>
                      <td className="p-2 text-muted-foreground">{e.observer}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        }
      </Async>
    </div>
  );
}

export function Logs() {
  const [tab, setTab] = useState<"server" | "http">("server");
  const [paused, setPaused] = useState(false);
  const server = useServerLogs(paused);
  const httpRows = useRef<HttpEvent[]>([]);
  const onRows = useCallback((r: HttpEvent[]) => {
    httpRows.current = r;
  }, []);
  const conn: Conn = paused ? "paused" : tab === "http" ? "polling" : server.conn;

  return (
    <PageContainer className="flex flex-col gap-4">
      <PageHeader
        title="Live Logs"
        description="Real-time server logs and edge HTTP requests"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <ConnBadge conn={conn} />
            <Button size="sm" variant="outline" onClick={() => setPaused((p) => !p)}>
              {paused ? "Resume" : "Pause"}
            </Button>
            <Button size="sm" variant="outline" onClick={server.clear}>
              Clear
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() => download(tab === "server" ? "server-logs.jsonl" : "http-logs.jsonl", toJsonl(tab === "server" ? server.lines : httpRows.current))}
            >
              Download JSONL
            </Button>
          </div>
        }
      />
      <Tabs
        tabs={[
          { value: "server", label: "Server logs" },
          { value: "http", label: "HTTP access logs" },
        ]}
        value={tab}
        onValueChange={(v) => setTab(v as "server" | "http")}
      />
      {tab === "server" ? <ServerLogs lines={server.lines} error={server.error} /> : <HttpLogs paused={paused} onRows={onRows} />}
    </PageContainer>
  );
}
