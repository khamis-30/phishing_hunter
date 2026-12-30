/** Pieces that show threat data the same way on every page. */
import { Fragment } from "react";
import { CircleAlert, CircleCheck, CircleDot, CircleSlash, Loader2, TriangleAlert } from "lucide-react";
import { diffName, CASE_LABELS, sentence, type NamePart } from "@/lib/format";
import type { CaseStatus, Level, ScanStatus } from "@/lib/types";
import { cn, Hint } from "./ui";

export function Logo({ className }: { className?: string }) {
  return (
    <span className={cn("inline-flex items-center gap-2.5", className)}>
      <svg viewBox="3 7 26 18" className="h-5 w-7" aria-hidden>
        <circle cx="12.5" cy="16" r="6.8" fill="none" stroke="currentColor" strokeWidth="2.6" />
        <circle
          cx="19.5"
          cy="16"
          r="6.8"
          fill="none"
          stroke="var(--color-high)"
          strokeWidth="2.6"
          strokeDasharray="3.6 2.5"
        />
      </svg>
      <span className="text-[15px] font-semibold tracking-[0.12em]">PHISH-HUNTER</span>
    </span>
  );
}

/** Lets a long name wrap after a dot instead of in the middle of a word. */
export const Breakable = ({ text }: { text: string }) =>
  text.split(/(?<=\.(?!\]))/).map((part, i) => (
    <Fragment key={i}>
      {i > 0 && <wbr />}
      {part}
    </Fragment>
  ));

/** A lookalike name. Characters that differ from the official name are marked. */
export function DomainName({
  name,
  official,
  className,
}: {
  name: string;
  official?: string | null;
  className?: string;
}) {
  const parts: NamePart[] = official ? diffName(name, official) : [{ text: name, changed: false }];
  return (
    <span className={cn("font-mono wrap-break-word", className)}>
      {parts.map((p, i) =>
        p.missing ? (
          <span
            key={i}
            title={`Missing: ${p.missing}`}
            className="mx-px inline-block h-[1.1em] w-[5px] border-b-2 border-medium bg-medium/15 align-text-bottom"
          >
            <span className="sr-only">(missing {p.missing})</span>
          </span>
        ) : p.changed ? (
          <mark key={i} className="rounded-[2px] border-b-2 border-medium bg-medium/15 text-medium-ink">
            <Breakable text={p.text} />
          </mark>
        ) : (
          <span key={i}>
            <Breakable text={p.text} />
          </span>
        ),
      )}
    </span>
  );
}

const TONE: Record<Level, string> = {
  high: "text-high-ink border-high/50 bg-high/10",
  medium: "text-medium-ink border-medium/50 bg-medium/10",
  low: "text-low-ink border-low/50 bg-low/10",
};
export const Risk = ({ score, level }: { score: number; level: Level }) => (
  <span
    className={cn(
      "inline-flex items-center gap-1.5 rounded border px-1.5 py-0.5 text-[13px] font-medium whitespace-nowrap tabular-nums",
      TONE[level],
    )}
  >
    <b className="min-w-5 text-right font-semibold">{score}</b> {sentence(level)}
  </span>
);

export const Confidence = ({ level }: { level: Level }) => (
  <Hint text="How much of the evidence could be collected. It does not say whether the site is harmful.">
    <span tabIndex={0} className="whitespace-nowrap text-ink-dim">
      {sentence(level)}
    </span>
  </Hint>
);

const CASE_DOT: Record<CaseStatus, string> = {
  new: "bg-accent",
  investigating: "bg-medium",
  monitoring: "bg-ink-faint",
  confirmed: "bg-high",
  dismissed: "bg-line-strong",
  resolved: "bg-low",
};
export const CaseBadge = ({ status }: { status: CaseStatus }) => (
  <span className="inline-flex items-center gap-2 whitespace-nowrap">
    <span className={cn("size-2 rounded-full", CASE_DOT[status])} aria-hidden />
    {CASE_LABELS[status]}
  </span>
);

const SCAN: Record<ScanStatus, { label: string; tone: string; icon: typeof CircleDot }> = {
  queued: { label: "Waiting", tone: "text-ink-dim", icon: CircleDot },
  running: { label: "Running", tone: "text-accent", icon: Loader2 },
  cancelling: { label: "Cancelling", tone: "text-ink-dim", icon: Loader2 },
  completed: { label: "Completed", tone: "text-low-ink", icon: CircleCheck },
  partial: { label: "Partial", tone: "text-medium-ink", icon: TriangleAlert },
  failed: { label: "Failed", tone: "text-high-ink", icon: CircleAlert },
  cancelled: { label: "Cancelled", tone: "text-ink-dim", icon: CircleSlash },
};
export function ScanBadge({ status }: { status: ScanStatus }) {
  const { label, tone, icon: Icon } = SCAN[status];
  return (
    <span className={cn("inline-flex items-center gap-1.5 whitespace-nowrap", tone)}>
      <Icon
        className={cn("size-4", (status === "running" || status === "cancelling") && "animate-spin")}
        aria-hidden
      />
      {label}
    </span>
  );
}
export const isActive = (s: ScanStatus) => s === "queued" || s === "running" || s === "cancelling";
