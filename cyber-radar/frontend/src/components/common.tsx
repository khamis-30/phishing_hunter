import type { UseQueryResult } from '@tanstack/react-query'
import { AlertTriangle, CheckCircle2, ChevronLeft, ChevronRight, CircleDashed, CircleSlash, Info, KeyRound, OctagonAlert, RefreshCw, TriangleAlert } from 'lucide-react'
import { useEffect, useState, type ComponentProps, type ReactNode } from 'react'
import { Link } from 'react-router'
import { Badge, Button, Tip } from '@/components/ui'
import type { ApiError } from '@/lib/api'
import { ago, ASSERTION, duration, number, TIMELINESS, utc, words } from '@/lib/format'
import type { Assertion, EventLocation, Health, Severity } from '@/lib/types'
import { cn } from '@/lib/utils'

export function PageHeader({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  useEffect(() => {
    document.title = `${title} | Cyber Radar`
  }, [title])
  return (
    <header className="mb-4 flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0 flex-1 basis-80">
        <h1 className="text-xl font-semibold tracking-tight [overflow-wrap:anywhere]">{title}</h1>
        {children && <div className="mt-1 max-w-3xl text-muted">{children}</div>}
      </div>
      {action && <div className="flex flex-wrap items-center gap-2">{action}</div>}
    </header>
  )
}

const SEVERITY_STYLE: Record<Severity, { className: string; icon: ReactNode }> = {
  critical: { className: 'border-critical/60 bg-critical/10 text-critical', icon: <OctagonAlert /> },
  high: { className: 'border-serious/60 bg-serious/10 text-serious', icon: <TriangleAlert /> },
  medium: { className: 'border-warning/50 bg-warning/10 text-warning', icon: <AlertTriangle /> },
  low: { className: 'text-foreground/80', icon: <Info /> },
  info: { className: '', icon: <Info /> },
}
export const SeverityBadge = ({ value }: { value: Severity }) => (
  <Badge className={SEVERITY_STYLE[value].className}>{SEVERITY_STYLE[value].icon}{words(value)}</Badge>
)

export function AssertionBadge({ value, note }: { value: Assertion; note?: string }) {
  const style: Partial<Record<Assertion, string>> = { confirmed: 'border-foreground/50 text-foreground', unverified: 'border-dashed', detected_anomaly: 'border-dashed' }
  return (
    <Tip text={<>{ASSERTION[value].help}{note && <span className="mt-1 block text-muted">{note}</span>}</>}>
      <Badge tabIndex={0} className={style[value]}>{ASSERTION[value].label}</Badge>
    </Tip>
  )
}

export function Locations({ items, limit = 2 }: { items: EventLocation[]; limit?: number }) {
  if (!items.length) return <span className="text-muted">Not reported</span>
  const text = (l: EventLocation) => (l.role === 'affected' ? l.name : `${l.name} (${words(l.role).toLowerCase()})`)
  const rest = items.length - limit
  return (
    <Tip text={items.slice(0, 12).map((l, i) => <span key={i} className="block">{text(l)}. {l.method}. Confidence {l.confidence}.</span>)}>
      <span tabIndex={0}>{items.slice(0, limit).map(text).join(', ')}{rest > 0 && ` +${rest}`}</span>
    </Tip>
  )
}

export const AsnLink = ({ asn, name }: { asn: number; name?: string }) => (
  <Link className="text-primary hover:underline" to={`/bgp/asn/${asn}`}>AS{asn}{name && <span className="text-muted"> {name}</span>}</Link>
)
export const PrefixLink = ({ prefix }: { prefix: string }) => (
  <Link className="font-mono text-[12.5px] text-primary hover:underline" to={`/bgp/prefix?prefix=${encodeURIComponent(prefix)}`}>{prefix}</Link>
)
export const Ext = ({ className, ...props }: ComponentProps<'a'>) => (
  <a target="_blank" rel="noopener noreferrer" className={cn('text-primary hover:underline', className)} {...props} />
)

/** Re-render often enough that ages stay true. It changes the clock on screen, never the data. */
export function Ago({ at }: { at: string | null | undefined }) {
  const [, tick] = useState(0)
  useEffect(() => {
    const id = window.setInterval(() => tick((n) => n + 1), 30_000)
    return () => window.clearInterval(id)
  }, [])
  return <time dateTime={at ?? undefined} title={utc(at)}>{ago(at)}</time>
}

const STATUS: Record<string, { label: string; className: string; icon: ReactNode }> = {
  ok: { label: 'Working', className: 'text-good', icon: <CheckCircle2 /> },
  stale: { label: 'Out of date', className: 'text-warning', icon: <AlertTriangle /> },
  degraded: { label: 'Partly working', className: 'text-warning', icon: <AlertTriangle /> },
  error: { label: 'Failing', className: 'text-critical', icon: <OctagonAlert /> },
  not_configured: { label: 'Needs an API key', className: '', icon: <KeyRound /> },
  disabled: { label: 'Turned off', className: '', icon: <CircleSlash /> },
  pending: { label: 'Waiting for first run', className: '', icon: <CircleDashed /> },
  running: { label: 'Collecting', className: 'text-primary', icon: <RefreshCw className="animate-spin" /> },
}
export const healthState = (h: Health) => (h.status === 'ok' && h.stale ? 'stale' : h.status)
export function StatusBadge({ status }: { status: string }) {
  const s = STATUS[status] ?? STATUS.pending!
  return <Badge className={s.className}>{s.icon}{s.label}</Badge>
}

/** When a dataset was last collected and how often that happens, stated next to the data itself. */
export function Freshness({ items }: { items: Health[] }) {
  if (!items.length) return null
  return (
    <div className="flex flex-wrap gap-x-5 gap-y-1 text-[13px] text-muted">
      {items.map((h) => (
        <span key={h.provider + h.dataset} className="inline-flex flex-wrap items-center gap-1.5">
          <StatusBadge status={healthState(h)} />
          <span className="text-foreground/90">{h.label}</span>
          <span>
            {TIMELINESS[h.timeliness]}{h.timeliness !== 'live' && `, every ${duration(h.interval_seconds)}`}.{' '}
            {h.last_success_at ? <>Updated <Ago at={h.last_success_at} /></> : 'No data yet'}
          </span>
        </span>
      ))}
    </div>
  )
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="px-4 py-8 text-center">
      <p className="font-medium">{title}</p>
      {children && <div className="mx-auto mt-1 max-w-md text-muted">{children}</div>}
    </div>
  )
}

/** Says why there is nothing to show, using the real state of the dataset. */
export function NoData({ health, what }: { health?: Health; what: string }) {
  if (health?.status === 'not_configured')
    return (
      <Empty title={`${what} needs an API key`}>
        This data comes from a source that is not connected. <Link className="text-primary hover:underline" to="/sources">See what to add</Link>
      </Empty>
    )
  if (health?.status === 'error')
    return <Empty title={`${what} could not be collected`}>{health.last_error}. It is retried automatically.</Empty>
  if (health?.status === 'pending') return <Empty title={`${what} has not been collected yet`}>The first run has not finished.</Empty>
  if (health?.status === 'disabled') return <Empty title={`${what} is turned off`}>An administrator disabled this source.</Empty>
  return <Empty title={`No ${what.charAt(0).toLowerCase()}${what.slice(1)} in this selection`}>Change the filters or the time range to see more.</Empty>
}

export const Loading = ({ className }: { className?: string }) => (
  <div role="status" className={cn('flex min-h-40 items-center justify-center text-muted', className)}>
    <RefreshCw className="mr-2 size-4 animate-spin" />Loading
  </div>
)
export function Failure({ error, retry }: { error: ApiError; retry?: () => void }) {
  return (
    <div role="alert" className="m-4 flex flex-wrap items-center justify-between gap-3 rounded-md border border-critical/50 bg-critical/10 px-3 py-2">
      <span>{error.message}</span>
      {retry && <Button size="sm" variant="outline" onClick={retry}>Try again</Button>}
    </div>
  )
}
export function Async<T>({ of, children }: { of: UseQueryResult<T, ApiError>; children: (data: T) => ReactNode }) {
  if (of.data !== undefined) return <>{children(of.data)}</>
  return of.error ? <Failure error={of.error} retry={() => void of.refetch()} /> : <Loading />
}

export function Pager({ total, limit, offset, onChange }: { total: number; limit: number; offset: number; onChange: (offset: number) => void }) {
  if (total <= limit && !offset) return <p className="px-4 py-2.5 text-[13px] text-muted">{number(total)} in total</p>
  return (
    <div className="flex items-center justify-between px-4 py-2.5 text-[13px] text-muted">
      <span>{number(Math.min(offset + 1, total))} to {number(Math.min(offset + limit, total))} of {number(total)}</span>
      <span className="flex gap-1">
        <Button size="sm" variant="ghost" disabled={!offset} onClick={() => onChange(Math.max(0, offset - limit))}><ChevronLeft />Previous</Button>
        <Button size="sm" variant="ghost" disabled={offset + limit >= total} onClick={() => onChange(offset + limit)}>Next<ChevronRight /></Button>
      </span>
    </div>
  )
}

export function Stat({ label, value, note, to }: { label: string; value: ReactNode; note?: ReactNode; to?: string }) {
  const body = (
    <>
      <p className="text-[13px] text-muted">{label}</p>
      <p className="mt-1 text-2xl font-semibold tracking-tight">{value}</p>
      {note && <p className="mt-0.5 text-xs text-muted">{note}</p>}
    </>
  )
  const style = 'block rounded-lg border bg-card px-4 py-3'
  return to ? <Link to={to} className={cn(style, 'transition-colors hover:border-input hover:bg-raised')}>{body}</Link> : <div className={style}>{body}</div>
}

export function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(7rem,auto)_1fr] gap-x-4 gap-y-2">
      {rows.map(([k, v]) => (
        <div key={k} className="contents"><dt className="text-muted">{k}</dt><dd className="min-w-0 [overflow-wrap:anywhere]">{v}</dd></div>
      ))}
    </dl>
  )
}
