import { useCallback, useEffect, useRef, useState } from "react";
import { AuthRequiredError } from "./api";

export interface Loaded<T> {
  data: T | undefined;
  error: Error | undefined;
  authRequired: boolean;
  loading: boolean;
  reload: () => void;
  /**
   * Applies a change to the loaded data at once. Any fetch that started before
   * the call is discarded when it resolves, so a slow poll can never put
   * older server state back over a newer change.
   */
  mutate: (updater: (prev: T) => T) => void;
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
  /** Bumped by every mutate(); a fetch only lands if it started in the current generation. */
  const genRef = useRef(0);
  const hasData = useRef(false);

  const key = JSON.stringify(deps);
  useEffect(() => {
    let live = true;
    const gen = genRef.current;
    setLoading(true);
    fetchRef
      .current()
      .then((d) => {
        if (!live || gen !== genRef.current) return;
        hasData.current = true;
        setData(d);
        setError(undefined);
        setAuthRequired(false);
      })
      .catch((e: unknown) => {
        if (!live || gen !== genRef.current) return;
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
  const mutate = useCallback((updater: (prev: T) => T) => {
    // Nothing loaded yet: there is nothing to change, and an in-flight first load must still land.
    if (!hasData.current) return;
    genRef.current += 1;
    setData((prev) => (prev === undefined ? prev : updater(prev)));
  }, []);
  return { data, error, authRequired, loading, reload, mutate };
}
