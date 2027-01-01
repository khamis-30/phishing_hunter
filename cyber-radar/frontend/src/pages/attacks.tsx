import { Link } from 'react-router'
import { Async, Empty, Freshness, NoData, PageHeader } from '@/components/common'
import { BreakdownBars, SeriesChart } from '@/components/charts'
import { EventTable, FilterBar, useFilters } from '@/components/events'
import { FindingsTable } from '@/components/findings'
import { Card, CardBody, CardHeader } from '@/components/ui'
import { useApi } from '@/lib/api'
import { number, words } from '@/lib/format'
import type { Attacks as Data, Breakdown, Finding, Page, Provider, Series } from '@/lib/types'

export default function Attacks() {
  const filters = useFilters({ days: '30' })
  const l3 = useApi<Data>('/attacks/layer3')
  const l7 = useApi<Data>('/attacks/layer7')
  const traffic = useApi<{ series: Series[]; breakdowns: Breakdown[] }>('/traffic')
  const anomalies = useApi<Page<Finding> & { series_monitored: number }>('/anomalies', { days: filters.get('days') || 365, limit: 20 })
  const providers = useApi<Provider[]>('/providers')
  const health = providers.data?.find((p) => p.id === 'cloudflare_radar')?.datasets ?? []
  const of = (id: string) => health.find((h) => h.dataset === id)
  return (
    <>
      <PageHeader title="Live Attack Intelligence">
        Attack activity, traffic anomalies and statistical findings are separate things. An anomaly is a change in traffic and often has a harmless cause.
      </PageHeader>
      <div className="mb-4"><Freshness items={health.filter((h) => ['traffic_anomalies', 'layer3_attacks', 'layer7_attacks', 'traffic'].includes(h.dataset))} /></div>
      <div className="grid gap-4 md:grid-cols-2">
        {[{ q: l3, title: 'Network-layer attacks', to: '/attacks/network' }, { q: l7, title: 'Application-layer attacks', to: '/attacks/application' }].map(({ q, title, to }) => (
          <Card key={to}>
            <CardHeader title={title} note="Share of the 7-day peak, as seen by Cloudflare. Not a count" action={<Link to={to} className="text-[13px] text-primary hover:underline">Details</Link>} />
            <CardBody><Async of={q}>{(d) => (d.series ? <SeriesChart series={d.series} height={190} /> : <NoData health={d.health} what={title} />)}</Async></CardBody>
          </Card>
        ))}
      </div>
      <h2 className="mt-6 mb-2 text-base font-semibold">Traffic anomalies</h2>
      <FilterBar filters={filters} show={['q', 'severity', 'assertion', 'ongoing', 'days']} />
      <Card><EventTable filters={filters} fixed={{ category: 'traffic_anomaly' }} health={of('traffic_anomalies')} what="Traffic anomalies" /></Card>
      <Card className="mt-4">
        <CardHeader title="Statistical findings" note={anomalies.data && `Calculated by this platform over ${number(anomalies.data.series_monitored)} stored series. Each finding shows its arithmetic`} />
        <Async of={anomalies}>{(d) => (d.items.length ? <FindingsTable items={d.items} /> : <Empty title="Nothing unusual found">No stored series moved past the detection thresholds in this range.</Empty>)}</Async>
      </Card>
      <h2 className="mt-6 mb-2 text-base font-semibold">Global Internet activity</h2>
      <Async of={traffic}>
        {(d) =>
          d.series.length ? (
            <div className="grid gap-4 md:grid-cols-2">
              {d.series.map((s) => <Card key={s.key}><CardHeader title={s.title} note={s.unit} /><CardBody><SeriesChart series={s} height={170} /></CardBody></Card>)}
              {d.breakdowns.map((b) => <Card key={b.dimension}><CardHeader title={words(b.dimension)} note="Share over the last 7 days" /><CardBody><BreakdownBars data={b} limit={6} /></CardBody></Card>)}
            </div>
          ) : <Card><NoData health={of('traffic')} what="Internet activity" /></Card>
        }
      </Async>
    </>
  )
}
