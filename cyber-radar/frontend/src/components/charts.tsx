import { useId, useState, type ReactNode } from 'react'
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Line, LineChart, ReferenceDot, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Table, Td, Th } from '@/components/ui'
import { CATEGORY, CATEGORY_COLOR, compact, day, utc } from '@/lib/format'
import type { Breakdown, Category, Finding, Series, TimelineRow } from '@/lib/types'

const AXIS = { stroke: '#98a5ba', fontSize: 12, tickLine: false, axisLine: false } as const
const GRID = <CartesianGrid vertical={false} stroke="#223049" />
const SURFACE = '#111a2b'

interface TipRow { name?: string; value?: number | string; color?: string }
function ChartTip({ active, payload, label, format }: { active?: boolean; payload?: TipRow[]; label?: string | number; format: (v: string) => string }) {
  if (!active || !payload?.length) return null
  return (
    <div className="rounded-md border bg-raised px-2.5 py-2 text-[13px] shadow-lg shadow-black/40">
      <p className="mb-1 text-muted">{format(String(label))}</p>
      {payload.filter((p) => p.value !== undefined).map((p) => (
        <p key={p.name} className="flex items-center gap-2">
          <span className="size-2 rounded-sm" style={{ background: p.color }} />
          <span className="flex-1 pr-3">{p.name}</span>
          <span className="font-medium tabular-nums">{compact(Number(p.value))}</span>
        </p>
      ))}
    </div>
  )
}

/** Every chart can be read as a table too. */
function WithTable({ chart, head, rows }: { chart: ReactNode; head: string[]; rows: (string | number)[][] }) {
  const [open, setOpen] = useState(false)
  return (
    <div>
      {open ? (
        <div className="max-h-72 overflow-y-auto">
          <Table>
            <thead className="sticky top-0 bg-card"><tr>{head.map((h) => <Th key={h}>{h}</Th>)}</tr></thead>
            <tbody>{rows.map((r, i) => <tr key={i}>{r.map((c, j) => <Td key={j} className="tabular-nums">{typeof c === 'number' ? compact(c) : c}</Td>)}</tr>)}</tbody>
          </Table>
        </div>
      ) : chart}
      <button type="button" className="mt-1 text-xs text-muted underline-offset-2 hover:text-foreground hover:underline" onClick={() => setOpen(!open)}>
        {open ? 'Show chart' : 'Show as table'}
      </button>
    </div>
  )
}

const monthLabel = (v: string) => new Date(v).toLocaleDateString('en-GB', { month: 'short', year: '2-digit', timeZone: 'UTC' })
const dayLabel = (v: string) => new Date(v).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' })

/** Fill the buckets without events, so quiet periods show as gaps and not as neighbours. */
function fill(rows: TimelineRow[], bucket: 'day' | 'week' | 'month'): TimelineRow[] {
  const first = rows[0], last = rows.at(-1)
  if (!first || !last) return rows
  const known = new Map(rows.map((r) => [new Date(r.at).getTime(), r]))
  const out: TimelineRow[] = []
  for (const at = new Date(first.at); at <= new Date(last.at) && out.length < 800; ) {
    out.push(known.get(at.getTime()) ?? { at: at.toISOString() })
    if (bucket === 'month') at.setUTCMonth(at.getUTCMonth() + 1)
    else at.setUTCDate(at.getUTCDate() + (bucket === 'week' ? 7 : 1))
  }
  return out
}

export function EventTimeline({ rows, bucket = 'day', height = 220 }: { rows: TimelineRow[]; bucket?: 'day' | 'week' | 'month'; height?: number }) {
  const data = fill(rows, bucket)
  const present = (Object.keys(CATEGORY) as Category[]).filter((c) => rows.some((r) => r[c]))
  const label = bucket === 'month' ? monthLabel : day
  return (
    <WithTable
      head={['Period', ...present.map((c) => CATEGORY[c])]}
      rows={rows.map((r) => [label(r.at), ...present.map((c) => r[c] ?? 0)])}
      chart={
        <>
          <ResponsiveContainer width="100%" height={height}>
            <BarChart data={data} margin={{ top: 8, right: 4, left: -12, bottom: 0 }} accessibilityLayer>
              {GRID}
              <XAxis dataKey="at" tickFormatter={bucket === 'month' ? monthLabel : dayLabel} minTickGap={32} {...AXIS} />
              <YAxis allowDecimals={false} tickFormatter={compact} {...AXIS} />
              <Tooltip cursor={{ fill: '#ffffff0a' }} content={<ChartTip format={label} />} isAnimationActive={false} />
              {present.map((c) => (
                <Bar key={c} dataKey={c} name={CATEGORY[c]} stackId="a" fill={CATEGORY_COLOR[c]} stroke={SURFACE} strokeWidth={1} maxBarSize={24} isAnimationActive={false} />
              ))}
            </BarChart>
          </ResponsiveContainer>
          <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[13px] text-muted">
            {present.map((c) => <li key={c} className="flex items-center gap-1.5"><span className="size-2.5 rounded-sm" style={{ background: CATEGORY_COLOR[c] }} />{CATEGORY[c]}</li>)}
          </ul>
        </>
      }
    />
  )
}

export function SeriesChart({ series, findings = [], height = 220 }: { series: Series; findings?: Finding[]; height?: number }) {
  const id = useId()
  const daily = series.interval_seconds >= 86_400
  const format = daily ? day : utc
  // One label per day at most: the first point of each day.
  const days = daily ? undefined : series.points.filter((p, i, all) => i > 0 && p.at.slice(0, 10) !== all[i - 1]!.at.slice(0, 10)).map((p) => p.at)
  return (
    <WithTable
      head={['Time', series.unit]}
      rows={series.points.toReversed().map((p) => [format(p.at), p.value])}
      chart={
        <ResponsiveContainer width="100%" height={height}>
          <AreaChart data={series.points} margin={{ top: 8, right: 8, left: -8, bottom: 0 }} accessibilityLayer>
            <defs><linearGradient id={id} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#338ced" stopOpacity={0.22} /><stop offset="1" stopColor="#338ced" stopOpacity={0} /></linearGradient></defs>
            {GRID}
            <XAxis dataKey="at" tickFormatter={dayLabel} ticks={days?.length ? days : undefined} minTickGap={24} {...AXIS} />
            <YAxis tickFormatter={compact} domain={[0, 'auto']} {...AXIS} />
            <Tooltip content={<ChartTip format={format} />} isAnimationActive={false} />
            <Area dataKey="value" name={series.unit} stroke="#338ced" strokeWidth={2} fill={`url(#${id})`} isAnimationActive={false} activeDot={{ r: 4, stroke: SURFACE, strokeWidth: 2 }} />
            {findings.map((f) => <ReferenceDot key={f.id} x={f.at} y={f.observed} r={5} fill="#fbb315" stroke={SURFACE} strokeWidth={2} />)}
          </AreaChart>
        </ResponsiveContainer>
      }
    />
  )
}

export function UpdatesChart({ rows }: { rows: { at: string; announcements: number; withdrawals: number }[] }) {
  return (
    <WithTable
      head={['Hour', 'Announcements', 'Withdrawals']}
      rows={rows.map((r) => [utc(r.at), r.announcements, r.withdrawals])}
      chart={
        <>
          <ResponsiveContainer width="100%" height={200}>
            <LineChart data={rows} margin={{ top: 8, right: 8, left: -8, bottom: 0 }} accessibilityLayer>
              {GRID}
              <XAxis dataKey="at" tickFormatter={(v: string) => `${v.slice(11, 13)}:00`} minTickGap={32} {...AXIS} />
              <YAxis allowDecimals={false} tickFormatter={compact} {...AXIS} />
              <Tooltip content={<ChartTip format={utc} />} isAnimationActive={false} />
              <Line dataKey="announcements" name="Announcements" stroke="#338ced" strokeWidth={2} dot={rows.length < 3} isAnimationActive={false} />
              <Line dataKey="withdrawals" name="Withdrawals" stroke="#e76624" strokeWidth={2} dot={rows.length < 3} isAnimationActive={false} />
            </LineChart>
          </ResponsiveContainer>
          <p className="mt-2 flex gap-4 text-[13px] text-muted">
            <span className="flex items-center gap-1.5"><span className="h-0.5 w-3 bg-[#338ced]" />Announcements</span>
            <span className="flex items-center gap-1.5"><span className="h-0.5 w-3 bg-[#e76624]" />Withdrawals</span>
          </p>
        </>
      }
    />
  )
}

/** Ranked horizontal bars with the value written at the end of each row. */
export function RankedBars({ rows, suffix = '', limit = 10 }: { rows: { key: string; label: ReactNode; value: number }[]; suffix?: string; limit?: number }) {
  // A share is drawn against the whole, a count against the largest row.
  const max = suffix === '%' ? 100 : Math.max(...rows.map((r) => r.value), 0) || 1
  const [all, setAll] = useState(false)
  return (
    <>
      <ul className="space-y-2">
        {(all ? rows : rows.slice(0, limit)).map((r) => (
          <li key={r.key}>
            <div className="flex justify-between gap-3 text-[13px]"><span className="min-w-0 truncate">{r.label}</span><span className="tabular-nums">{compact(r.value)}{suffix}</span></div>
            <div className="mt-1 h-1.5 rounded-sm bg-raised"><div className="h-full rounded-sm bg-primary" style={{ width: `${(r.value / max) * 100}%` }} /></div>
          </li>
        ))}
      </ul>
      {rows.length > limit && (
        <button type="button" onClick={() => setAll(!all)} className="mt-2 text-xs text-muted underline-offset-2 hover:text-foreground hover:underline">
          {all ? 'Show fewer' : `Show all ${rows.length}`}
        </button>
      )}
    </>
  )
}
export const BreakdownBars = ({ data, limit }: { data: Breakdown; limit?: number }) => <RankedBars rows={data.rows} suffix={data.unit === 'percent' ? '%' : ''} limit={limit} />
