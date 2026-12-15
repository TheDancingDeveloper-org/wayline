import { useCallback, useEffect, useRef, useState } from "react";
import { AuthRequiredError } from "./api";

export interface Loaded<T> {
  data: T | undefined;
  error: Error | undefined;
  authRequired: boolean;
  loading: boolean;
  reload: () => void;
}

/** Runs a fetcher on mount and whenever deps change; polls when pollMs > 0. */
export function useLoad<T>(fetcher: () => Promise<T>, deps: unknown[], pollMs = 0): Loaded<T> {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<Error>();
  const [authRequired, setAuthRequired] = useState(false);
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  const fetchRef = useRef(fetcher);
  fetchRef.current = fetcher;

  const key = JSON.stringify(deps);
  useEffect(() => {
    let live = true;
    setLoading(true);
    fetchRef
      .current()
      .then((d) => {
        if (!live) return;
        setData(d);
        setError(undefined);
        setAuthRequired(false);
      })
      .catch((e: unknown) => {
        if (!live) return;
        if (e instanceof AuthRequiredError) setAuthRequired(true);
        else setError(e instanceof Error ? e : new Error(String(e)));
      })
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
  }, [key, tick]);

  useEffect(() => {
    if (pollMs <= 0) return;
    const id = setInterval(() => setTick((t) => t + 1), pollMs);
    return () => clearInterval(id);
  }, [pollMs]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { data, error, authRequired, loading, reload };
}
