import { ArrowDown, ArrowUp, Flag } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { AssertionBadge, Async, AsnLink, Locations, NoData, Pager, SeverityBadge } from '@/components/common'
import { Button, Input, Select, Table, Td, Th } from '@/components/ui'
import { useApi, type Params } from '@/lib/api'
import { ASSERTION, CATEGORY, SEVERITIES, when, words } from '@/lib/format'
import type { Health, IntelEvent, Page, Provider } from '@/lib/types'
import { cn } from '@/lib/utils'

/** Filters live in the address bar, so a filtered view can be bookmarked and shared. */
export function useFilters(defaults: Record<string, string> = {}) {
  const [search, setSearch] = useSearchParams()
  const get = (key: string) => search.get(key) ?? defaults[key] ?? ''
  const set = (changes: Record<string, string>) =>
    setSearch(
      (old) => {
        const next = new URLSearchParams(old)
        if (!('offset' in changes)) next.delete('offset')
        for (const [k, v] of Object.entries(changes)) {
          if (v === (defaults[k] ?? '')) next.delete(k)
          else next.set(k, v)
        }
        return next
      },
      { replace: true },
    )
  return { get, set, active: [...search.keys()].some((k) => !['offset', 'sort', 'order', 'tab'].includes(k)), clear: () => setSearch({}, { replace: true }) }
}
export type Filters = ReturnType<typeof useFilters>

export const DAYS: [string, string][] = [['1', 'Last 24 hours'], ['7', 'Last 7 days'], ['30', 'Last 30 days'], ['90', 'Last 90 days'], ['365', 'Last year'], ['', 'All time']]

export function SearchInput({ value, onChange, placeholder, className }: { value: string; onChange: (v: string) => void; placeholder: string; className?: string }) {
  const [text, setText] = useState(value)
  useEffect(() => setText(value), [value])
  useEffect(() => {
    if (text === value) return
    const id = window.setTimeout(() => onChange(text), 300)
    return () => window.clearTimeout(id)
  })
  return <Input type="search" aria-label={placeholder} placeholder={placeholder} value={text} maxLength={200} onChange={(e) => setText(e.target.value)} className={className} />
}

export function Picker({ label, name, filters, options }: { label: string; name: string; filters: Filters; options: [string, string][] }) {
  return (
    <Select aria-label={label} value={filters.get(name)} onChange={(e) => filters.set({ [name]: e.target.value })}>
      {options.map(([v, t]) => <option key={v} value={v}>{t}</option>)}
    </Select>
  )
}

type FilterName = 'q' | 'category' | 'assertion' | 'severity' | 'provider' | 'country' | 'days' | 'ongoing'
export function FilterBar({ filters, show, categories, countries }: { filters: Filters; show: FilterName[]; categories?: (keyof typeof CATEGORY)[]; countries?: [string, string][] }) {
  const providers = useApi<Provider[]>('/providers')
  const has = (n: FilterName) => show.includes(n)
  return (
    <div className="mb-4 flex flex-wrap gap-2">
      {has('q') && <SearchInput className="w-64" value={filters.get('q')} onChange={(q) => filters.set({ q })} placeholder="Search title or source ID" />}
      {has('category') && <Picker label="Event type" name="category" filters={filters} options={[['', 'All event types'], ...(categories ?? (Object.keys(CATEGORY) as (keyof typeof CATEGORY)[])).map((c): [string, string] => [c, CATEGORY[c]])]} />}
      {has('assertion') && <Picker label="Kind of statement" name="assertion" filters={filters} options={[['', 'All statements'], ...Object.entries(ASSERTION).map(([k, v]): [string, string] => [k, v.label])]} />}
      {has('severity') && <Picker label="Severity" name="severity" filters={filters} options={[['', 'All severities'], ...SEVERITIES.map((s): [string, string] => [s, words(s)])]} />}
      {has('provider') && <Picker label="Source" name="provider" filters={filters} options={[['', 'All sources'], ...(providers.data ?? []).map((p): [string, string] => [p.id, p.name])]} />}
      {has('country') && countries && <Picker label="Country" name="country" filters={filters} options={[['', 'All countries'], ...countries]} />}
      {has('ongoing') && <Picker label="State" name="ongoing" filters={filters} options={[['', 'Ongoing and ended'], ['true', 'Ongoing'], ['false', 'Ended or not applicable']]} />}
      {has('days') && <Picker label="Time range" name="days" filters={filters} options={DAYS} />}
      {filters.active && <Button variant="ghost" onClick={filters.clear}>Clear filters</Button>}
    </div>
  )
}

export function eventParams(filters: Filters, fixed: Params = {}): Params {
  const out: Params = {}
  for (const k of ['q', 'category', 'assertion', 'severity', 'provider', 'country', 'days', 'ongoing', 'asn']) out[k] = filters.get(k)
  return { ...out, ...Object.fromEntries(Object.entries(fixed).filter(([k]) => !out[k])) }
}

export const Lifecycle = ({ e }: { e: IntelEvent }) =>
  e.is_ongoing ? <span className="text-warning">Ongoing</span> : <span className="text-muted">{e.ended_at ? 'Ended' : ''}{e.is_historical ? `${e.ended_at ? ', h' : 'H'}istorical` : ''}</span>

export function EventRows({ items, compact = false }: { items: IntelEvent[]; compact?: boolean }) {
  return items.map((e) => (
    <tr key={e.id} className="hover:bg-raised/50">
      <Td className="whitespace-nowrap">{when(e.started_at)}<span className="block"><Lifecycle e={e} /></span></Td>
      <Td className="min-w-64 max-w-xl">
        <Link to={`/events/${e.id}`} className="font-medium hover:text-primary hover:underline">{e.title}</Link>
        <span className="block text-muted">
          {CATEGORY[e.category]} from {e.provider_name}
          {e.investigation && e.investigation.status !== 'new' && `. ${words(e.investigation.status)}`}
          {e.investigation?.needs_review && <span className="ml-1.5 inline-flex items-center gap-1 text-warning"><Flag className="size-3" />For review</span>}
        </span>
      </Td>
      <Td><SeverityBadge value={e.severity} /></Td>
      <Td><AssertionBadge value={e.assertion} note={e.verification} /></Td>
      {!compact && <Td><Locations items={e.locations} /></Td>}
      {!compact && <Td>{e.asns[0] ? <><AsnLink asn={e.asns[0].asn} name={e.asns[0].name.slice(0, 28)} />{e.asns.length > 1 && <span className="text-muted"> +{e.asns.length - 1}</span>}</> : <span className="text-muted">Not reported</span>}</Td>}
    </tr>
  ))
}

function SortHead({ name, label, filters }: { name: string; label: string; filters: Filters }) {
  const current = filters.get('sort') || 'started_at'
  const asc = filters.get('order') === 'asc'
  const active = current === name
  return (
    <Th aria-sort={active ? (asc ? 'ascending' : 'descending') : 'none'}>
      <button type="button" className={cn('inline-flex items-center gap-1 hover:text-foreground', active && 'text-foreground')} onClick={() => filters.set({ sort: name, order: active && !asc ? 'asc' : '' })}>
        {label}{active && (asc ? <ArrowUp className="size-3" /> : <ArrowDown className="size-3" />)}
      </button>
    </Th>
  )
}

export function EventTable({ filters, fixed, health, what = 'Events' }: { filters: Filters; fixed?: Params; health?: Health; what?: string }) {
  const offset = Number(filters.get('offset')) || 0
  const list = useApi<Page<IntelEvent>>('/events', { ...eventParams(filters, fixed), limit: 25, offset, sort: filters.get('sort'), order: filters.get('order') })
  return (
    <Async of={list}>
      {(data) =>
        data.items.length ? (
          <>
            <Table>
              <thead><tr>
                <SortHead name="started_at" label="Started" filters={filters} />
                <SortHead name="title" label="Event" filters={filters} />
                <SortHead name="severity" label="Severity" filters={filters} />
                <Th>Statement</Th><Th>Location</Th><Th>Network</Th>
              </tr></thead>
              <tbody><EventRows items={data.items} /></tbody>
            </Table>
            <Pager total={data.total} limit={25} offset={offset} onChange={(o) => filters.set({ offset: o ? String(o) : '' })} />
          </>
        ) : <NoData health={health} what={what} />
      }
    </Async>
  )
}
