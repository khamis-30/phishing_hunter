import { Link } from "react-router";
import { ago, plural } from "@/lib/format";
import type { Scan } from "@/lib/types";
import { isActive, ScanBadge } from "./domain";
import { cn, Table, Td, Th } from "./ui";

/** Finished stages count as whole steps, the current one by its share of finished lookups. */
export function progressOf(scan: Scan) {
  const stage = scan.stages.findIndex((s) => s.key === scan.stage);
  if (stage < 0) return 0;
  const current = scan.stages[stage]!;
  const part = current.total ? current.done / current.total : 0;
  return Math.min(100, Math.round(((stage + part) / scan.stages.length) * 100));
}
export function ProgressBar({ value, label }: { value: number; label: string }) {
  return (
    <div
      role="progressbar"
      aria-label={label}
      aria-valuenow={value}
      aria-valuemin={0}
      aria-valuemax={100}
      className="h-1.5 w-full overflow-hidden rounded-full bg-raised"
    >
      <div
        className="h-full rounded-full bg-accent transition-[width] duration-300"
        style={{ width: `${value}%` }}
      />
    </div>
  );
}

export function ScanTable({ scans, compact }: { scans: Scan[]; compact?: boolean }) {
  return (
    <Table label="Scans">
      <thead>
        <tr>
          <Th>Brand</Th>
          <Th>Status</Th>
          <Th>Result</Th>
          {!compact && <Th>Started by</Th>}
          <Th>When</Th>
        </tr>
      </thead>
      <tbody>
        {scans.map((s) => (
          <tr key={s.id} className="hover:bg-raised/50">
            <Td>
              <Link to={`/scans/${s.id}`} className="font-medium hover:text-accent">
                {s.brand.name}
              </Link>
              {!compact && <div className="font-mono text-[13px] text-ink-dim">{s.brand.primary_domain}</div>}
            </Td>
            <Td>
              <ScanBadge status={s.status} />
            </Td>
            <Td className={cn("text-ink-dim", isActive(s.status) && "min-w-40")}>
              {s.status === "running" ? (
                <>
                  <ProgressBar value={progressOf(s)} label="Scan progress" />
                  <span className="mt-1 block text-[13px]">
                    {s.stages.find((x) => x.key === s.stage)?.label}
                  </span>
                </>
              ) : s.counts.live !== undefined ? (
                `${plural(s.counts.live, "domain")}, ${s.counts.high} high, ${s.counts.new} new`
              ) : (
                s.error || "No result yet"
              )}
            </Td>
            {!compact && (
              <Td className="text-ink-dim">
                {s.trigger === "scheduled" ? "Monitoring" : (s.requested_by ?? "Former member")}
              </Td>
            )}
            <Td className="whitespace-nowrap text-ink-dim">{ago(s.finished_at ?? s.queued_at)}</Td>
          </tr>
        ))}
      </tbody>
    </Table>
  );
}
