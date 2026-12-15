import { Tabs } from "@braedonsaunders/appkit-ui";
import { RANGES } from "../format";
import type { RangeKey } from "../types";

export function RangeSelect({ value, onChange }: { value: RangeKey; onChange: (r: RangeKey) => void }) {
  return (
    <Tabs
      tabs={RANGES.map((r) => ({ value: r, label: r }))}
      value={value}
      onValueChange={(v) => onChange(v as RangeKey)}
    />
  );
}
