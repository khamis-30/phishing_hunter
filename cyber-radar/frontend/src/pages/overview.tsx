import { Link } from 'react-router'
import { Async, Ago, Empty, healthState, NoData, PageHeader, Stat, StatusBadge } from '@/components/common'
import { BreakdownBars, EventTimeline, RankedBars, SeriesChart } from '@/components/charts'
import { EventRows, Picker, useFilters } from '@/components/events'
import { Card, CardBody, CardHeader, Table, Th, Tip } from '@/components/ui'
import { useApi } from '@/lib/api'
import { ASSERTION, CATEGORY, duration, number, TIMELINESS } from '@/lib/format'
import type { Assertion, Category, Overview as Data, Provider } from '@/lib/types'

export default function Overview() {
  const filters = useFilters({ days: '30' })
  const days = filters.get('days')
  const data = useApi<Data>('/overview', { days })
  const providers = useApi<Provider[]>('/providers')
  const names = new Map(providers.data?.map((p) => [p.id, p.name]))
  return (
    <>
      <PageHeader title="Overview" action={<Picker label="Time range" name="days" filters={filters} options={[['7', 'Last 7 days'], ['30', 'Last 30 days'], ['90', 'Last 90 days'], ['365', 'Last year']]} />}>
        What connected sources reported, and what this platform calculated from their data.
      </PageHeader>
      <Async of={data}>
        {(d) => {
          const t = d.totals
          const health = (dataset: string) => d.health.find((h) => h.dataset === dataset)
          const off = (dataset: string) => ['not_configured', 'disabled', 'pending'].includes(health(dataset)?.status ?? '')
          // A dash, not a zero, when a source is not connected: nothing was measured.
          const shown = (value: number, dataset: string) => (off(dataset) && !value ? '–' : number(value))
          const note = (text: string, dataset: string) => (off(dataset) ? 'Source not connected' : text)
          const ready = d.health.filter((h) => h.status === 'ok' || h.status === 'degraded').length
          return (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
                <Stat label="Reported events" value={number(t.reported_events)} note={`Last ${d.days} days, all sources`} to={`/investigation?tab=all&days=${d.days}`} />
                <Stat label="Platform findings" value={number(t.platform_findings)} note="Calculated here, unconfirmed" to="/attacks" />
                <Stat label="Active anomalies" value={shown(t.active_anomalies, 'traffic_anomalies')} note={note('Reported or calculated, ongoing', 'traffic_anomalies')} to="/attacks" />
                <Stat label="BGP anomalies" value={shown(t.bgp_anomalies, 'bgp_hijacks')} note={note(`Last ${d.days} days`, 'bgp_hijacks')} to="/bgp" />
                <Stat label="Internet outages" value={shown(t.outages, 'outages')} note={note(`${number(t.ongoing_outages)} ongoing`, 'outages')} to="/outages" />
                <Stat label="Threat indicators" value={number(t.indicators)} note={`${number(t.corroborated_indicators)} seen by 2 or more sources`} to="/threats" />
                <Stat label="Datasets collecting" value={`${ready} of ${d.health.length}`} note="See what is missing" to="/sources" />
                <Stat label="Last collection" value={<Ago at={d.last_success_at} />} note="Any source" to="/sources" />
              </div>
              <div className="grid gap-4 xl:grid-cols-3">
                <Card className="xl:col-span-2">
                  <CardHeader title="Events over time" note="By the start time the source gave, in UTC" />
                  <CardBody>{d.timeline.length ? <EventTimeline rows={d.timeline} bucket={d.days > 90 ? 'week' : 'day'} /> : <Empty title="No events in this range" />}</CardBody>
                </Card>
                <Card>
                  <CardHeader title="Kinds of statement" note="How sure the source is matters as much as the count" />
                  <CardBody>
                    <ul className="space-y-3">
                      {(Object.keys(ASSERTION) as Assertion[]).map((a) => (
                        <li key={a} className="flex items-start justify-between gap-3">
                          <Link to={`/investigation?tab=all&assertion=${a}&days=${d.days}`} className="hover:text-primary">
                            {ASSERTION[a].label}<span className="block text-xs text-muted">{ASSERTION[a].help}</span>
                          </Link>
                          <span className="font-medium tabular-nums">{number(d.by_assertion[a] ?? 0)}</span>
                        </li>
                      ))}
                    </ul>
                  </CardBody>
                </Card>
              </div>
              <div className="grid gap-4 md:grid-cols-2">
                {(['layer3', 'layer7'] as const).map((layer) => {
                  const s = layer === 'layer3' ? d.layer3_series : d.layer7_series
                  const name = layer === 'layer3' ? 'Network-layer attack activity' : 'Application-layer attack activity'
                  return (
                    <Card key={layer}>
                      <CardHeader title={name} note={s ? 'Share of the 7-day peak, as seen by Cloudflare. Not a count of attacks' : undefined} action={s && <Link className="text-[13px] text-primary hover:underline" to={layer === 'layer3' ? '/attacks/network' : '/attacks/application'}>Details</Link>} />
                      <CardBody>{s ? <SeriesChart series={s} height={180} /> : <NoData health={health(`${layer}_attacks`)} what={name} />}</CardBody>
                    </Card>
                  )
                })}
              </div>
              <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
                <Card><CardHeader title="Attack protocols" note="Network layer, last 7 days" /><CardBody>{d.layer3_protocols ? <BreakdownBars data={d.layer3_protocols} /> : <NoData health={health('layer3_attacks')} what="Protocol data" />}</CardBody></Card>
                <Card><CardHeader title="Attack methods" note="Network layer, last 7 days" /><CardBody>{d.layer3_vectors ? <BreakdownBars data={d.layer3_vectors} limit={6} /> : <NoData health={health('layer3_attacks')} what="Attack method data" />}</CardBody></Card>
                <Card><CardHeader title="Countries in events" note="Affected, targeted or origin infrastructure" /><CardBody>{d.countries.length ? <RankedBars limit={6} rows={d.countries.map((c) => ({ key: c.country, label: c.name, value: c.events }))} /> : <Empty title="No located events">Security advisories have no location. Outage and traffic data adds countries.</Empty>}</CardBody></Card>
                <Card><CardHeader title="Events by source" /><CardBody>{Object.keys(d.by_provider).length ? <RankedBars rows={Object.entries(d.by_provider).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ key: k, label: names.get(k) ?? k, value: v }))} /> : <Empty title="No events yet" />}</CardBody></Card>
              </div>
              <div className="grid items-start gap-4 xl:grid-cols-3">
                <Card className="xl:col-span-2">
                  <CardHeader title="Recent events" action={<Link className="text-[13px] text-primary hover:underline" to="/investigation?tab=all">All events</Link>} />
                  {d.recent.length ? <Table><thead><tr><Th>Started</Th><Th>Event</Th><Th>Severity</Th><Th>Statement</Th></tr></thead><tbody><EventRows items={d.recent} compact /></tbody></Table> : <Empty title="No events yet">They appear here as soon as the first source is collected.</Empty>}
                </Card>
                <div className="space-y-4">
                  <Card>
                    <CardHeader title="Event types" />
                    <CardBody><RankedBars rows={Object.entries(d.by_category).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ key: k, label: CATEGORY[k as Category], value: v }))} /></CardBody>
                  </Card>
                </div>
              </div>
              <Card>
                <CardHeader title="Source status" action={<Link className="text-[13px] text-primary hover:underline" to="/sources">Manage</Link>} />
                <CardBody>
                  <ul className="grid gap-x-8 gap-y-3 md:grid-cols-2 xl:grid-cols-3">
                    {d.health.map((h) => (
                      <li key={h.provider + h.dataset} className="flex items-start justify-between gap-3">
                        <span>{h.label}<span className="block text-xs text-muted">{names.get(h.provider)}. {TIMELINESS[h.timeliness]}{h.timeliness !== 'live' && `, every ${duration(h.interval_seconds)}`}</span></span>
                        <Tip text={h.last_error || (h.last_success_at ? <>Updated <Ago at={h.last_success_at} /></> : 'No data yet')}><span tabIndex={0} className="shrink-0"><StatusBadge status={healthState(h)} /></span></Tip>
                      </li>
                    ))}
                  </ul>
                </CardBody>
              </Card>
              {d.history.length > 1 && (
                <Card><CardHeader title="Two-year history" note="All stored events by month. Each source starts at a different date, so early months are incomplete" /><CardBody><EventTimeline rows={d.history} bucket="month" /></CardBody></Card>
              )}
            </div>
          )
        }}
      </Async>
    </>
  )
}
