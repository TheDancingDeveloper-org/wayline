import { Button, Input, Spinner } from "@braedonsaunders/appkit-ui";
import { KeyRound } from "lucide-react";
import { useState, type ReactNode } from "react";
import { setToken } from "../api";
import type { Loaded } from "../hooks";

function TokenPrompt({ onDone }: { onDone: () => void }) {
  const [value, setValue] = useState("");
  return (
    <form
      className="mx-auto flex max-w-md flex-col gap-3 rounded-lg border p-6"
      onSubmit={(e) => {
        e.preventDefault();
        if (!value.trim()) return;
        setToken(value.trim());
        onDone();
      }}
    >
      <div className="flex items-center gap-2 font-medium">
        <KeyRound size={18} /> Operator token required
      </div>
      <p className="text-sm text-muted-foreground">
        This Wayline server is not behind a trusted proxy. Enter the operator token; it is kept
        for this browser tab only (sessionStorage).
      </p>
      <label className="text-sm" htmlFor="operator-token">
        Operator token
      </label>
      <Input
        id="operator-token"
        type="password"
        autoComplete="off"
        value={value}
        onChange={(e) => setValue(e.target.value)}
      />
      <Button type="submit">Continue</Button>
    </form>
  );
}

/** Renders loading, error and 401 token-prompt states around a loaded value. */
export function Async<T>({
  state,
  children,
}: {
  state: Loaded<T>;
  children: (data: T) => ReactNode;
}) {
  if (state.authRequired) return <TokenPrompt onDone={state.reload} />;
  if (state.error) {
    return (
      <div role="alert" className="rounded-lg border border-destructive/40 p-4 text-sm">
        Could not load data: {state.error.message}{" "}
        <Button size="sm" variant="outline" onClick={state.reload}>
          Retry
        </Button>
      </div>
    );
  }
  if (state.data === undefined) {
    return (
      <div className="flex items-center gap-2 p-6 text-sm text-muted-foreground">
        <Spinner /> Loading…
      </div>
    );
  }
  return <>{children(state.data)}</>;
}
