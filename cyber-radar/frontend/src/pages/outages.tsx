import { useMemo } from 'react'
import { Async, Freshness, NoData, PageHeader, Stat } from '@/components/common'
import { EventTimeline, RankedBars } from '@/components/charts'
import { EventTable, FilterBar, useFilters } from '@/components/events'
import { Card, CardBody, CardHeader } from '@/components/ui'
import { WorldMap } from '@/components/world-map'
import { useApi } from '@/lib/api'
import { number, words } from '@/lib/format'
import type { CountryCount, IntelEvent, MapData, Page, Provider, TimelineRow } from '@/lib/types'

interface Summary { causes: { cause: string; count: number }[]; countries: CountryCount[]; timeline: TimelineRow[]; ongoing: number; total: number }

export default function Outages() {
  const filters = useFilters({ days: '365' })
  const days = filters.get('days')
  const data = useApi<Summary>('/outages/summary', { days: days || 3650 })
  const map = useApi<MapData>('/map', { category: 'outage', days, country: filters.get('country') })
  const visibility = useApi<Page<IntelEvent>>('/events', { category: 'statistical_anomaly', q: 'visible in global routing', limit: 1, days })
  const providers = useApi<Provider[]>('/providers')
  const sets = providers.data?.flatMap((p) => p.datasets).filter((d) => ['outages', 'country_visibility'].includes(d.dataset)) ?? []
  const health = sets.find((s) => s.dataset === 'outages')
  const shading = useMemo(() => new Map(map.data?.countries.map((c) => [c.country, c.events])), [map.data])
  return (
    <>
      <PageHeader title="Internet Outages">
        Losses of connectivity, with the cause its source gives. Most outages come from cable cuts, power failures, weather or government orders. Only a stated cause links one to an attack.
      </PageHeader>
      <div className="mb-4"><Freshness items={sets} /></div>
      <FilterBar filters={filters} show={['q', 'severity', 'country', 'ongoing', 'days']} countries={map.data?.countries.map((c): [string, string] => [c.country, c.name])} />
      <Async of={data}>
        {(d) => d.total || d.ongoing ? (
          <div className="mb-4 space-y-4">
            <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
              <Stat label="Outages in range" value={number(d.total)} />
              <Stat label="Ongoing" value={number(d.ongoing)} note="No end time reported" />
              <Stat label="Countries" value={number(d.countries.length)} />
              <Stat label="Attack named as cause" value={number(d.causes.find((c) => c.cause === 'CYBERATTACK')?.count ?? 0)} note="By the source" />
            </div>
            <div className="grid gap-4 xl:grid-cols-[1fr_22rem]">
              <Card className="overflow-hidden">
                <WorldMap events={map.data?.events ?? []} points={map.data?.reference_points ?? {}} shading={shading} selected={filters.get('country') || null} onSelect={(s) => filters.set({ country: s.country === filters.get('country') ? '' : s.country })} />
                <p className="border-t px-4 py-2 text-[13px] text-muted">Select a country to filter the archive below.</p>
              </Card>
              <Card><CardHeader title="Reported causes" /><CardBody><RankedBars rows={d.causes.map((c) => ({ key: c.cause, label: words(c.cause), value: c.count }))} /></CardBody></Card>
            </div>
            <Card><CardHeader title="Outage timeline" /><CardBody><EventTimeline rows={d.timeline} bucket={days && Number(days) <= 60 ? 'day' : 'month'} /></CardBody></Card>
          </div>
        ) : null}
      </Async>
      <Card>
        <CardHeader title="Outage archive" note={visibility.data?.total ? `${number(visibility.data.total)} drops or rises in country routing visibility were also found. They are listed under Live Attack Intelligence` : undefined} />
        {health?.status === 'not_configured' && !data.data?.total ? <NoData health={health} what="Outage reports" /> : <EventTable filters={filters} fixed={{ category: 'outage' }} health={health} what="Outages" />}
      </Card>
    </>
  )
}
