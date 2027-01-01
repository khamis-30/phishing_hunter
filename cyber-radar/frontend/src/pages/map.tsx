import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { AssertionBadge, Async, Empty, PageHeader, SeverityBadge } from '@/components/common'
import { EventTimeline } from '@/components/charts'
import { DAYS, eventParams, FilterBar, Lifecycle, useFilters } from '@/components/events'
import { Button, Card, CardBody, CardHeader, Select, Table, Td, Th } from '@/components/ui'
import { GROUPS, RAMP, steps, WorldMap, type Selection } from '@/components/world-map'
import { useApi } from '@/lib/api'
import { country, CATEGORY, number, when, words } from '@/lib/format'
import type { Category, MapData, TimelineRow } from '@/lib/types'

type Shade = 'events' | 'affected' | 'origin_infrastructure' | 'targeted' | 'indicators'
const SHADES: [Shade, string][] = [
  ['events', 'All located events'],
  ['affected', 'Affected location'],
  ['origin_infrastructure', 'Origin infrastructure'],
  ['targeted', 'Named as targeted'],
  ['indicators', 'Reported IP addresses'],
]
const MAPPED: Category[] = ['outage', 'traffic_anomaly', 'bgp_hijack', 'bgp_leak', 'bgp_origin_change', 'statistical_anomaly', 'threat_report']

export default function ThreatMap() {
  const filters = useFilters({ days: '30' })
  const [selection, setSelection] = useState<Selection | null>(null)
  const params = eventParams(filters)
  const data = useApi<MapData>('/map', params)
  const timeline = useApi<TimelineRow[]>('/events/timeline', { ...params, located: true, bucket: filters.get('days') === '1' ? 'hour' : 'day' })
  const shade = (filters.get('shade') || 'events') as Shade
  const shading = useMemo(() => {
    const d = data.data
    if (!d) return new Map<string, number>()
    return shade === 'indicators' ? new Map(d.indicator_countries.map((c) => [c.country, c.indicators])) : new Map(d.countries.map((c) => [c.country, c[shade]]))
  }, [data.data, shade])
  const d = data.data
  const names = new Map([...(d?.indicator_countries ?? []), ...(d?.countries ?? [])].map((c) => [c.country, c.name]))
  const inCountry = selection && d ? d.events.filter((e) => e.locations.some((l) => l.country === selection.country) && (!selection.ids.length || selection.ids.includes(e.id))) : []
  const stops = steps(shading)
  return (
    <>
      <PageHeader title="Global Threat Map">
        Every position is a country, because that is the most the sources report. A marker sits inside the country and does not show an exact place or an attacker.
      </PageHeader>
      <FilterBar filters={filters} show={['category', 'severity', 'assertion', 'provider', 'country', 'ongoing', 'days']} categories={MAPPED} countries={[...names].sort((a, b) => a[1].localeCompare(b[1]))} />
      <div className="grid gap-4 xl:grid-cols-[1fr_22rem]">
        <Card className="overflow-hidden">
          <WorldMap events={d?.events ?? []} points={d?.reference_points ?? {}} shading={shading} selected={selection?.country ?? null} onSelect={setSelection} />
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-t px-4 py-3 text-[13px] text-muted">
            {GROUPS.map((g) => <span key={g.id} className="flex items-center gap-1.5"><span className="size-3 rounded-full" style={{ background: g.color }} />{g.label}</span>)}
            <span className="flex items-center gap-1.5"><span className="flex size-4 items-center justify-center rounded-full bg-foreground text-[10px] font-semibold text-background">n</span>Several events</span>
            <label className="flex items-center gap-2">Shading
              <Select className="w-48" value={shade} onChange={(e) => filters.set({ shade: e.target.value === 'events' ? '' : e.target.value })}>{SHADES.map(([v, t]) => <option key={v} value={v}>{t}</option>)}</Select>
            </label>
            {shading.size > 0 && (
              <span className="flex items-center gap-2">
                {stops.map((s, i) => <span key={s} className="flex items-center gap-1"><span className="size-3 rounded-sm" style={{ background: RAMP[Math.max(1, RAMP.length - stops.length + i)] }} />{number(s)}+</span>)}
              </span>
            )}
          </div>
        </Card>
        <Card className="flex max-h-[70vh] flex-col">
          {selection ? (
            <>
              <CardHeader title={names.get(selection.country) ?? country(selection.country)} note={`${number(inCountry.length)} events in this selection`} action={<Button size="sm" variant="ghost" onClick={() => setSelection(null)}>Close</Button>} />
              <ul className="divide-y divide-border/60 overflow-y-auto">
                {inCountry.map((e) => (
                  <li key={e.id} className="px-4 py-2.5">
                    <Link to={`/events/${e.id}`} className="font-medium hover:text-primary hover:underline">{e.title}</Link>
                    <p className="text-[13px] text-muted">{when(e.started_at)}. <Lifecycle e={e} /></p>
                    {e.locations.filter((l) => l.country === selection.country).map((l) => <p key={l.role} className="text-[13px] text-muted">{words(l.role)}. {l.method}. {words(l.confidence)} confidence.</p>)}
                    <p className="mt-1 flex gap-1.5"><SeverityBadge value={e.severity} /><AssertionBadge value={e.assertion} note={e.verification} /></p>
                  </li>
                ))}
                {!inCountry.length && <li><Empty title="No events here in this selection" /></li>}
              </ul>
            </>
          ) : (
            <>
              <CardHeader title="Countries" note="Select a marker or a country for its events" />
              <div className="overflow-y-auto">
                {d?.countries.length ? (
                  <Table>
                    <thead><tr><Th>Country</Th><Th className="text-right">Affected</Th><Th className="text-right">Origin</Th><Th className="text-right">Targeted</Th></tr></thead>
                    <tbody>{d.countries.map((c) => (
                      <tr key={c.country} className="hover:bg-raised/50">
                        <Td><button type="button" className="text-left hover:text-primary" onClick={() => setSelection({ country: c.country, ids: [] })}>{c.name}</button></Td>
                        <Td className="text-right tabular-nums">{c.affected}</Td><Td className="text-right tabular-nums">{c.origin_infrastructure}</Td><Td className="text-right tabular-nums">{c.targeted}</Td>
                      </tr>
                    ))}</tbody>
                  </Table>
                ) : d ? (
                  <Empty title="No located events">Outages and anomalies come from Cloudflare Radar and RIPE RIS. Check that they are working under <Link className="text-primary hover:underline" to="/sources">Data Sources</Link>.</Empty>
                ) : null}
              </div>
            </>
          )}
        </Card>
      </div>
      {d && (
        <p className="mt-3 text-[13px] text-muted">
          {number(d.located)} events have a country{d.shown < d.located && ` (newest ${number(d.shown)} drawn)`}. {number(d.without_location)} have no reported location and are not on the map.
        </p>
      )}
      <Card className="mt-4">
        <CardHeader title="Timeline of located events" note={DAYS.find(([v]) => v === filters.get('days'))?.[1]} />
        <CardBody><Async of={timeline}>{(rows) => (rows.length ? <EventTimeline rows={rows} /> : <Empty title={`No ${filters.get('category') ? CATEGORY[filters.get('category') as Category].toLowerCase() : 'located'} events in this range`} />)}</Async></CardBody>
      </Card>
    </>
  )
}
