import type { ReactNode } from 'react'
import { Link, useParams, useSearchParams } from 'react-router'
import { AsnLink, Async, Empty, Facts, PageHeader, PrefixLink } from '@/components/common'
import { SeriesChart } from '@/components/charts'
import { EventRows } from '@/components/events'
import { Card, CardBody, CardHeader, Table, Td, Th } from '@/components/ui'
import { useApi } from '@/lib/api'
import { country, number, utc } from '@/lib/format'
import type { BgpUpdate, Indicator, IntelEvent, Series } from '@/lib/types'
import { RpkiBadge, UpdateRows } from './bgp'

interface Routing {
  first_seen?: { time?: string; origin?: string; prefix?: string }; last_seen?: { time?: string; origin?: string }
  visibility?: Record<'v4' | 'v6', { ris_peers_seeing?: number; total_ris_peers?: number }>
  announced_space?: { v4?: { prefixes?: number; ips?: number }; v6?: { prefixes?: number } }
  observed_neighbours?: number; query_time?: string
}
interface Live<T> { status: string; message?: string; fetched_at?: string; data?: T }
interface AsnData {
  asn: number; name: string; country: string | null; country_note: string; live: Live<{ announced: boolean; routing: Routing }>
  events: IntelEvent[]; events_total: number; prefixes: { prefix: string; rpki_status: string | null }[]; indicators: number; series: Series[]; updates: BgpUpdate[]
}
interface PrefixData {
  prefix: string; known: { origins: number[]; rpki_status: string | null; checked_at: string | null } | null
  live: Live<{ routing: Routing; rpki: Record<string, string> }>; events: IntelEvent[]; indicators: Indicator[]; series: Series[]; updates: BgpUpdate[]
}

const seen = (v?: { ris_peers_seeing?: number; total_ris_peers?: number }) =>
  v?.total_ris_peers ? `${number(v.ris_peers_seeing ?? 0)} of ${number(v.total_ris_peers)} route collectors' peers` : 'Not seen'

function LivePanel<T>({ live, children }: { live: Live<T>; children: (data: T) => ReactNode }) {
  return (
    <Card>
      <CardHeader title="Current routing" note={live.fetched_at ? `RIPEstat, read ${utc(live.fetched_at)}` : 'RIPEstat'} />
      <CardBody>{live.status === 'ok' && live.data ? children(live.data) : <Empty title="Current routing could not be read">{live.message ?? 'RIPE RIS is turned off.'}</Empty>}</CardBody>
    </Card>
  )
}
function Shared({ d }: { d: { events: IntelEvent[]; series: Series[]; updates: BgpUpdate[] } }) {
  return (
    <>
      {d.series.map((s) => <Card key={s.key}><CardHeader title={s.title} note={s.unit} /><CardBody><SeriesChart series={s} height={180} /></CardBody></Card>)}
      <Card><CardHeader title="Events" />{d.events.length ? <Table><thead><tr><Th>Started</Th><Th>Event</Th><Th>Severity</Th><Th>Statement</Th></tr></thead><tbody><EventRows items={d.events} compact /></tbody></Table> : <Empty title="No stored events involve this network" />}</Card>
      <Card><CardHeader title="Recent updates" note="Stored only for networks on the watch list" />{d.updates.length ? <UpdateRows items={d.updates} /> : <Empty title="No stored updates" />}</Card>
    </>
  )
}

export function AsnPage() {
  const { asn = '' } = useParams()
  const data = useApi<AsnData>(`/bgp/asn/${asn}`, {}, { placeholderData: undefined })
  return (
    <Async of={data}>
      {(d) => (
        <div className="space-y-4">
          <PageHeader title={`AS${d.asn} ${d.name}`}>{d.country ? `Registered in ${country(d.country)}. Its equipment may be elsewhere.` : 'Network investigation'}</PageHeader>
          <div className="grid gap-4 lg:grid-cols-2">
            <LivePanel live={d.live}>{({ announced, routing: r }) => (
              <Facts rows={[
                ['Announced', announced ? 'Yes' : 'No'],
                ['IPv4 visibility', seen(r.visibility?.v4)],
                ['IPv6 visibility', seen(r.visibility?.v6)],
                ['IPv4 prefixes', `${number(r.announced_space?.v4?.prefixes ?? 0)} (${number(r.announced_space?.v4?.ips ?? 0)} addresses)`],
                ['IPv6 prefixes', number(r.announced_space?.v6?.prefixes ?? 0)],
                ['Neighbours', number(r.observed_neighbours ?? 0)],
                ['First seen', r.first_seen?.time ? utc(`${r.first_seen.time}Z`) : 'Unknown'],
              ]} />
            )}</LivePanel>
            <Card>
              <CardHeader title="Known here" />
              <CardBody><Facts rows={[
                ['Events', number(d.events_total)],
                ['Indicators', d.indicators ? <Link className="text-primary hover:underline" to={`/threats?asn=${d.asn}`}>{number(d.indicators)} reported addresses</Link> : 'None'],
                ['Watched prefixes', d.prefixes.length ? <span className="flex flex-wrap gap-x-3">{d.prefixes.map((p) => <PrefixLink key={p.prefix} prefix={p.prefix} />)}</span> : 'None'],
              ]} /><p className="mt-3 text-[13px] text-muted">Reported addresses in a network say nothing about its operator. Large hosting networks always have some.</p></CardBody>
            </Card>
          </div>
          <Shared d={d} />
        </div>
      )}
    </Async>
  )
}

export function PrefixPage() {
  const [search] = useSearchParams()
  const data = useApi<PrefixData>('/bgp/prefix', { prefix: search.get('prefix') ?? '' }, { placeholderData: undefined })
  return (
    <Async of={data}>
      {(d) => (
        <div className="space-y-4">
          <PageHeader title={d.prefix}>Prefix investigation</PageHeader>
          <div className="grid gap-4 lg:grid-cols-2">
            <LivePanel live={d.live}>{({ routing: r, rpki }) => (
              <Facts rows={[
                ['Visibility', seen(r.visibility?.[d.prefix.includes(':') ? 'v6' : 'v4'])],
                ['Origins', Object.keys(rpki).length ? Object.entries(rpki).map(([a, s]) => <span key={a} className="mb-1 flex flex-wrap items-center gap-2"><AsnLink asn={Number(a)} /><RpkiBadge status={s} /></span>) : 'Not announced'],
                ['First seen', r.first_seen?.time ? `${utc(`${r.first_seen.time}Z`)} from AS${r.first_seen.origin}` : 'Unknown'],
                ['Last seen', r.last_seen?.time ? utc(`${r.last_seen.time}Z`) : 'Unknown'],
              ]} />
            )}</LivePanel>
            <Card>
              <CardHeader title="Known here" />
              <CardBody>
                {d.known ? <Facts rows={[['Normal origins', d.known.origins.length ? d.known.origins.map((a) => <span key={a} className="mr-2"><AsnLink asn={a} /></span>) : 'Not known yet'], ['RPKI', <RpkiBadge key="r" status={d.known.rpki_status} />], ['Checked', utc(d.known.checked_at)]]} /> : <p className="text-muted">This prefix is not on the watch list, so its history is not stored.</p>}
                {d.indicators.length > 0 && <Table className="mt-4"><thead><tr><Th>Reported address</Th><Th>Confidence</Th></tr></thead><tbody>{d.indicators.map((i) => <tr key={i.id}><Td><Link className="text-primary hover:underline" to={`/threats/${i.id}`}>{i.value}</Link></Td><Td>{i.confidence}%</Td></tr>)}</tbody></Table>}
              </CardBody>
            </Card>
          </div>
          <Shared d={d} />
        </div>
      )}
    </Async>
  )
}
