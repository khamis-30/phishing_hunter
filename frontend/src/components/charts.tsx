import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { date, dateTime, sentence } from "@/lib/format";
import type { Level, Overview } from "@/lib/types";
import { cn } from "./ui";

export const LEVELS: Level[] = ["high", "medium", "low"];
const FILL: Record<Level, string> = {
  high: "var(--color-high)",
  medium: "var(--color-medium)",
  low: "var(--color-low)",
};
const tick = { fill: "var(--color-ink-dim)", fontSize: 12 };
const box = "rounded-md border border-line-strong bg-raised px-3 py-2 text-[13px] shadow-lg";
const shortDay = (d: string) =>
  new Date(`${d}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });

const Key = ({ level }: { level: Level }) => (
  <span className="inline-flex items-center gap-1.5">
    <span className="size-2.5 rounded-[2px]" style={{ background: FILL[level] }} aria-hidden />
    {sentence(level)}
  </span>
);
export const RiskLegend = () => (
  <span className="flex gap-4">
    {LEVELS.map((l) => (
      <Key key={l} level={l} />
    ))}
  </span>
);

/** Newly discovered domains per day, stacked by their current risk. */
export function ActivityChart({ data }: { data: Overview["activity"] }) {
  const total = data.reduce((n, d) => n + d.high + d.medium + d.low, 0);
  return (
    <figure>
      <div className="h-56" aria-hidden>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 8, right: 0, left: -22, bottom: 0 }} barCategoryGap="25%">
            <CartesianGrid vertical={false} stroke="var(--color-line)" />
            <XAxis
              dataKey="date"
              tickFormatter={shortDay}
              tick={tick}
              tickLine={false}
              axisLine={{ stroke: "var(--color-line-strong)" }}
              minTickGap={36}
            />
            <YAxis allowDecimals={false} tick={tick} tickLine={false} axisLine={false} />
            <Tooltip
              cursor={{ fill: "var(--color-raised)" }}
              isAnimationActive={false}
              content={({ active, payload }) => {
                const d = payload?.[0]?.payload as Overview["activity"][number] | undefined;
                if (!active || !d) return null;
                return (
                  <div className={box}>
                    <p className="mb-1 font-medium">{shortDay(d.date)}</p>
                    {LEVELS.map((l) => (
                      <p key={l} className="flex justify-between gap-6 text-ink-dim">
                        <Key level={l} /> <b className="text-ink tabular-nums">{d[l]}</b>
                      </p>
                    ))}
                  </div>
                );
              }}
            />
            {(["low", "medium", "high"] as const).map((l) => (
              <Bar
                key={l}
                dataKey={l}
                stackId="risk"
                fill={FILL[l]}
                maxBarSize={24}
                stroke="var(--color-surface)"
                strokeWidth={1}
                isAnimationActive={false}
              />
            ))}
          </BarChart>
        </ResponsiveContainer>
      </div>
      <figcaption className="sr-only">
        {total} domains were first seen in this period.{" "}
        {data
          .filter((d) => d.high + d.medium + d.low > 0)
          .map((d) => `${shortDay(d.date)}: ${d.high} high, ${d.medium} medium, ${d.low} low.`)
          .join(" ")}
      </figcaption>
    </figure>
  );
}

/** One bar split by risk level, with the numbers written out. */
export function RiskSplit({ counts }: { counts: Record<Level, number> }) {
  const total = counts.high + counts.medium + counts.low;
  return (
    <div>
      <div className="flex h-3 gap-[2px] overflow-hidden rounded" aria-hidden>
        {total === 0 && <span className="flex-1 bg-raised" />}
        {LEVELS.map(
          (l) => counts[l] > 0 && <span key={l} style={{ flex: counts[l], background: FILL[l] }} />,
        )}
      </div>
      <dl className="mt-4 grid gap-2.5">
        {LEVELS.map((l) => (
          <div key={l} className="flex items-center justify-between">
            <dt>
              <Key level={l} />
            </dt>
            <dd className="tabular-nums">
              {counts[l]}
              <span className="ml-3 inline-block w-10 text-right text-ink-dim">
                {total ? Math.round((counts[l] / total) * 100) : 0}%
              </span>
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export function CountBars({ rows }: { rows: { label: string; count: number }[] }) {
  const most = Math.max(1, ...rows.map((r) => r.count));
  return (
    <dl className="grid gap-3">
      {rows.map((r) => (
        <div key={r.label} className="grid grid-cols-[minmax(0,11rem)_1fr_2rem] items-center gap-3">
          <dt className="truncate" title={sentence(r.label)}>
            {sentence(r.label)}
          </dt>
          <dd className="contents">
            <span className="h-2.5" aria-hidden>
              <span
                className="block h-full rounded-r-[4px] bg-accent-strong"
                style={{ width: `${(r.count / most) * 100}%` }}
              />
            </span>
            <span className="text-right tabular-nums">{r.count}</span>
          </dd>
        </div>
      ))}
    </dl>
  );
}

export function ScoreHistory({
  points,
  className,
}: {
  points: { observed_at: string; score: number; level: Level }[];
  className?: string;
}) {
  const data = points.map((p) => ({ ...p, t: new Date(p.observed_at).getTime() })).sort((a, b) => a.t - b.t);
  return (
    <figure className={cn("h-44", className)}>
      <div className="h-full" aria-hidden>
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={data} margin={{ top: 8, right: 12, left: -22, bottom: 0 }}>
            <CartesianGrid vertical={false} stroke="var(--color-line)" />
            <XAxis
              dataKey="t"
              type="number"
              scale="time"
              domain={["dataMin", "dataMax"]}
              tickFormatter={(t: number) => date(new Date(t).toISOString())}
              tick={tick}
              tickLine={false}
              axisLine={{ stroke: "var(--color-line-strong)" }}
              minTickGap={60}
            />
            <YAxis domain={[0, 100]} ticks={[0, 40, 70, 100]} tick={tick} tickLine={false} axisLine={false} />
            <ReferenceLine y={70} stroke="var(--color-ink-faint)" strokeDasharray="6 4" />
            <ReferenceLine y={40} stroke="var(--color-ink-faint)" strokeDasharray="6 4" />
            <Tooltip
              isAnimationActive={false}
              content={({ active, payload }) => {
                const p = payload?.[0]?.payload as (typeof data)[number] | undefined;
                if (!active || !p) return null;
                return (
                  <div className={box}>
                    <b className="tabular-nums">{p.score}</b> {sentence(p.level)}
                    <p className="text-ink-dim">{dateTime(p.observed_at)}</p>
                  </div>
                );
              }}
            />
            <Line
              dataKey="score"
              type="linear"
              stroke="var(--color-accent)"
              strokeWidth={2}
              dot={{ r: 4, fill: "var(--color-accent)", stroke: "var(--color-surface)", strokeWidth: 2 }}
              isAnimationActive={false}
            />
          </LineChart>
        </ResponsiveContainer>
      </div>
      <figcaption className="sr-only">
        {data.map((p) => `${dateTime(p.observed_at)}: ${p.score}, ${p.level}.`).join(" ")}
      </figcaption>
    </figure>
  );
}
