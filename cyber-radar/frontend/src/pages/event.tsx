import { Download, Flag } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link, useParams } from 'react-router'
import { AssertionBadge, AsnLink, Async, Empty, Ext, Facts, Failure, PageHeader, PrefixLink, SeverityBadge } from '@/components/common'
import { SeriesChart } from '@/components/charts'
import { FindingsTable } from '@/components/findings'
import { Notes } from '@/components/notes'
import { Badge, Card, CardBody, CardHeader, LinkButton, Select, Switch, Table, Td, Th } from '@/components/ui'
import { api, useAction, useApi } from '@/lib/api'
import { CATEGORY, day, number, utc, when, words } from '@/lib/format'
import { useCan } from '@/lib/session'
import type { EventDetail } from '@/lib/types'
import { IndicatorRows } from './threats'

function plain(v: unknown): ReactNode {
  if (v === null || v === undefined || v === '') return 'Not given'
  if (typeof v === 'boolean') return v ? 'Yes' : 'No'
  if (Array.isArray(v)) {
    const items = v.map((x) => (typeof x === 'object' && x ? Object.values(x as object).join(' ') : String(x)))
    return items.length > 12 ? `${items.slice(0, 12).join(', ')} and ${items.length - 12} more` : items.join(', ')
  }
  if (typeof v === 'object') return Object.entries(v).map(([k, x]) => `${words(k)}: ${String(x)}`).join(', ')
  const text = String(v)
  return /^\d{4}-\d\d-\d\dT/.test(text) ? utc(text) : /^\d{4}-\d\d-\d\d$/.test(text) ? day(text) : text
}
const HIDDEN = new Set(['series_key', 'start_date_meaning', 'listed_at'])

function State({ d }: { d: EventDetail }) {
  const can = useCan('analyst')
  const change = useAction((body: object) => api(`/events/${d.id}/investigation`, 'PATCH', body), ['events', 'investigations'])
  return (
    <Card>
      <CardHeader title="Investigation" note={d.investigation.updated_by ? `Changed by ${d.investigation.updated_by}, ${utc(d.investigation.updated_at)}` : 'Not started'} />
      <CardBody className="space-y-3">
        <div className="flex items-center justify-between gap-3"><label htmlFor="status">Status</label>
          <Select id="status" className="w-44" disabled={!can || change.isPending} value={d.investigation.status} onChange={(e) => change.mutate({ status: e.target.value })}>{['new', 'investigating', 'resolved', 'dismissed'].map((s) => <option key={s} value={s}>{words(s)}</option>)}</Select>
        </div>
        <div className="flex items-center justify-between gap-3"><label htmlFor="review" className="flex items-center gap-1.5"><Flag className="size-4 text-muted" />Mark for review</label>
          <Switch id="review" disabled={!can || change.isPending} checked={d.investigation.needs_review} onCheckedChange={(v) => change.mutate({ needs_review: v })} />
        </div>
        {change.error && <div className="-mx-4"><Failure error={change.error} /></div>}
        {!can && <p className="text-[13px] text-muted">Changing this needs the analyst role.</p>}
      </CardBody>
    </Card>
  )
}

export default function EventPage() {
  const { id = '' } = useParams()
  const data = useApi<EventDetail>(`/events/${id}`, {}, { placeholderData: undefined })
  return (
    <Async of={data}>
      {(d) => {
        const a = d.analysis
        const extra = Object.entries(d.attributes).filter(([k, v]) => !HIDDEN.has(k) && v !== null && v !== '' && !(Array.isArray(v) && !v.length))
        const platform = d.provider === 'platform'
        return (
          <div className="space-y-4">
            <PageHeader title={d.title} action={(['pdf', 'html', 'csv', 'json'] as const).map((f) => <LinkButton key={f} size="sm" href={`/api/v1/reports/event/${d.id}?format=${f}`} download><Download />{f.toUpperCase()}</LinkButton>)}>
              <span className="flex flex-wrap items-center gap-2"><Badge>{CATEGORY[d.category]}</Badge><SeverityBadge value={d.severity} /><AssertionBadge value={d.assertion} note={d.verification} />{d.is_ongoing && <Badge className="text-warning">Ongoing</Badge>}{d.is_historical && <Badge>Historical</Badge>}</span>
            </PageHeader>
            <div className="grid gap-4 lg:grid-cols-3">
              <div className="space-y-4 lg:col-span-2">
                <Card>
                  <CardHeader title={platform ? 'Calculated by this platform' : `What ${d.provider_name} reported`} note={platform ? 'From source data. No provider confirmed it' : 'Kept apart from the analysis of this platform below'} />
                  <CardBody className="space-y-4">
                    <p className="max-w-3xl whitespace-pre-line [overflow-wrap:anywhere]">{d.description || 'The source gave no description.'}</p>
                    <Facts rows={[
                      ['Source ID', <span key="x" className="font-mono text-[12.5px]">{d.external_id}</span>],
                      ['Started', <>{when(d.started_at)}{typeof d.attributes.start_date_meaning === 'string' && <span className="block text-[13px] text-muted">{d.attributes.start_date_meaning}</span>}</>],
                      ['Ended', d.ended_at ? utc(d.ended_at) : d.is_ongoing ? 'Ongoing' : 'Not applicable'],
                      ['Verification', d.verification],
                      ['Confidence', d.confidence === null ? 'The source gives none' : `${d.confidence}%. ${d.confidence_basis}`],
                      ['Severity', d.severity_basis],
                      ...(d.outage ? ([['Cause', words(d.outage.cause)], ['Extent', [words(d.outage.type), d.outage.scope].filter(Boolean).join(', ')]] as [string, ReactNode][]) : []),
                      ...(d.bgp ? ([
                        ['Prefixes', d.bgp.prefixes.length ? <span key="p" className="flex flex-wrap gap-x-3">{d.bgp.prefixes.slice(0, 20).map((p) => <PrefixLink key={p} prefix={p} />)}{d.bgp.prefixes.length > 20 && `and ${d.bgp.prefixes.length - 20} more`}</span> : `${number(d.bgp.prefix_count ?? 0)}, not listed by the source`],
                        ['Evidence', [d.bgp.peer_count && `${d.bgp.peer_count} peers`, d.bgp.message_count && `${number(d.bgp.message_count)} messages`].filter(Boolean).join(', ') || 'Not given'],
                        ['RPKI', plain(d.bgp.rpki.status ?? d.bgp.rpki.provider_tags)],
                      ] as [string, ReactNode][]) : []),
                      ...extra.map(([k, v]): [string, ReactNode] => [words(k), plain(v)]),
                    ]} />
                  </CardBody>
                </Card>
                {d.indicators.length > 0 && <Card><CardHeader title="Indicators in this record" note={`${number(d.indicators.length)}${d.indicators.length === 200 ? ' with the highest confidence' : ''}`} /><div className="max-h-96 overflow-y-auto"><IndicatorRows items={d.indicators} /></div></Card>}
                <h2 className="pt-2 text-base font-semibold">Analysis by this platform</h2>
                {a.series && <Card><CardHeader title={a.series.title} note={`${a.series.unit}. Yellow points are outside the expected range`} /><CardBody><SeriesChart series={a.series} findings={a.findings} /></CardBody></Card>}
                {a.findings.length > 0 && <Card><CardHeader title="Statistical evidence" /><FindingsTable items={a.findings} link={false} /></Card>}
                <Card>
                  <CardHeader title="Related events" note="Each link states its reason. A shared country alone is never used" />
                  {a.correlations.length ? (
                    <Table>
                      <thead><tr><Th>Event</Th><Th>Why it is related</Th><Th>Confidence</Th></tr></thead>
                      <tbody>{a.correlations.map((c) => (
                        <tr key={c.rule + c.event.id}>
                          <Td className="min-w-56"><Link to={`/events/${c.event.id}`} className="font-medium hover:text-primary hover:underline">{c.event.title}</Link><span className="block text-muted">{CATEGORY[c.event.category]} from {c.event.provider_name}, {when(c.event.started_at)}</span></Td>
                          <Td className="min-w-56">{c.reason}<span className="block text-muted">{c.rule_text}</span></Td><Td className="tabular-nums">{c.confidence}%</Td>
                        </tr>
                      ))}</tbody>
                    </Table>
                  ) : <Empty title="No related events found" />}
                </Card>
                <Card>
                  <CardHeader title="Observation history" note={`Every change of the source's record. Raw copies are kept for ${d.raw_retention_days} days`} />
                  <Table>
                    <thead><tr><Th>Observed</Th><Th>What changed</Th><Th>Stored source</Th></tr></thead>
                    <tbody>{d.observations.map((o) => (
                      <tr key={o.observed_at}>
                        <Td className="whitespace-nowrap">{utc(o.observed_at)}</Td>
                        <Td>{Object.keys(o.changes).length ? Object.entries(o.changes).map(([k, [before, after]]) => <span key={k} className="block">{words(k)}: {String(plain(before)).slice(0, 120)} → {String(plain(after)).slice(0, 120)}</span>) : o === d.observations.at(-1) ? 'First observation' : 'Details revised'}</Td>
                        <Td className="max-w-64">{o.raw ? <><Ext href={o.raw.url} className="break-all">{new URL(o.raw.url).hostname}</Ext><span className="block truncate font-mono text-xs text-muted" title={`SHA-256 ${o.raw.sha256}`}>{o.raw.sha256.slice(0, 16)}</span></> : <span className="text-muted">{platform ? 'Calculated' : 'Expired'}</span>}</Td>
                      </tr>
                    ))}</tbody>
                  </Table>
                </Card>
              </div>
              <div className="space-y-4">
                <State d={d} />
                <Notes notes={d.notes} path={`/events/${d.id}/notes`} refresh="events" />
                <Card><CardHeader title="Places" /><CardBody>{d.locations.length ? <ul className="space-y-2">{d.locations.map((l) => <li key={l.country + l.role}>{l.name}: {words(l.role).toLowerCase()}<span className="block text-[13px] text-muted">{l.method}. {words(l.confidence)} confidence.</span></li>)}</ul> : <p className="text-muted">The source gives no location, so this event is not on the map.</p>}</CardBody></Card>
                <Card><CardHeader title="Networks" /><CardBody>{d.asns.length ? <ul className="space-y-2">{d.asns.map((n) => <li key={n.asn + n.role}><AsnLink asn={n.asn} name={n.name} /><span className="block text-[13px] text-muted">{words(n.role)}</span></li>)}</ul> : <p className="text-muted">None named.</p>}</CardBody></Card>
                <Card><CardHeader title="Source" /><CardBody className="space-y-2"><p>{d.provider_attribution}</p><p className="text-[13px] text-muted">{d.provider_limitations}</p>{d.references.length > 0 && <ul className="space-y-1">{d.references.slice(0, 20).map((r) => <li key={r}><Ext href={r} className="break-all">{r}</Ext></li>)}</ul>}<p className="text-[13px] text-muted">First observed here {utc(d.first_observed_at)}. Last seen in the source {utc(d.last_observed_at)}.</p></CardBody></Card>
              </div>
            </div>
          </div>
        )
      }}
    </Async>
  )
}
