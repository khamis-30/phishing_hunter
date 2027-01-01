import { Link, useParams } from 'react-router'
import { AsnLink, Async, Empty, Facts, Failure, PageHeader, PrefixLink } from '@/components/common'
import { Notes } from '@/components/notes'
import { Button, Card, CardBody, CardHeader, Table, Td, Th } from '@/components/ui'
import { api, useAction, useApi } from '@/lib/api'
import { country, CATEGORY, defang, utc, when, words } from '@/lib/format'
import { useCan } from '@/lib/session'
import type { Category, Indicator, Note } from '@/lib/types'
import { Assessment, IndicatorRows, TYPES } from './threats'

interface Detail extends Indicator {
  enriched_at: string | null; notes: Note[]; related: (Indicator & { reason: string })[]
  sightings: { provider: string; provider_name: string; first_seen: string; last_seen: string; score: number | null; context: Record<string, unknown>; event: { id: string; title: string; category: Category } | null }[]
}
interface Answer { provider: string; name: string; status: string; message?: string; data?: Record<string, unknown> }

const show = (v: unknown): string => (Array.isArray(v) ? (v.length ? v.map((x) => (typeof x === 'object' && x ? String((x as { name?: string }).name ?? JSON.stringify(x)) : String(x))).join(', ') : 'None') : v === null || v === undefined || v === '' ? 'Not given' : typeof v === 'boolean' ? (v ? 'Yes' : 'No') : String(v))
const label = (k: string) => words(k.replace(/([a-z])([A-Z])/g, '$1_$2'))

export default function IndicatorPage() {
  const { id = '' } = useParams()
  const can = useCan('analyst')
  const data = useApi<Detail>(`/indicators/${id}`, {}, { placeholderData: undefined })
  const lookup = useAction<void, Answer[]>(() => api(`/indicators/${id}/lookup`, 'POST'), ['indicators'])
  return (
    <Async of={data}>
      {(d) => (
        <div className="space-y-4">
          <PageHeader title={defang(d.type, d.value)} action={can && d.type !== 'prefix' && <Button disabled={lookup.isPending} onClick={() => lookup.mutate()}>{lookup.isPending ? 'Asking sources' : 'Check sources now'}</Button>}>
            {TYPES[d.type]}. Written so that it cannot be clicked by mistake.
          </PageHeader>
          {lookup.error && <Failure error={lookup.error} />}
          {lookup.data && (
            <div className="grid gap-4 md:grid-cols-3">
              {lookup.data.map((a) => (
                <Card key={a.provider}><CardHeader title={a.name} note="Answer from just now" /><CardBody>{a.status === 'ok' ? <Facts rows={Object.entries(a.data ?? {}).map(([k, v]) => [label(k), show(v)])} /> : <p className="text-muted">{a.message}</p>}</CardBody></Card>
              ))}
            </div>
          )}
          <div className="grid gap-4 lg:grid-cols-3">
            <div className="space-y-4 lg:col-span-2">
              <Card>
                <CardHeader title="Who reported it" note="Statements of the sources, unchanged" />
                <Table>
                  <thead><tr><Th>Source</Th><Th>Report</Th><Th>First seen</Th><Th>Last seen</Th><Th>Source score</Th></tr></thead>
                  <tbody>{d.sightings.map((s, i) => (
                    <tr key={i}>
                      <Td>{s.provider_name}</Td>
                      <Td className="min-w-56">{s.event ? <><Link className="hover:text-primary hover:underline" to={`/events/${s.event.id}`}>{s.event.title}</Link><span className="block text-muted">{CATEGORY[s.event.category]}{typeof s.context.author === 'string' && s.context.author && ` by ${s.context.author}`}</span></> : words(String(s.context.list ?? 'Listed'))}</Td>
                      <Td className="whitespace-nowrap">{when(s.first_seen)}</Td><Td className="whitespace-nowrap">{when(s.last_seen)}</Td><Td>{s.score ?? <span className="text-muted">None</span>}</Td>
                    </tr>
                  ))}</tbody>
                </Table>
              </Card>
              <Card><CardHeader title="Related indicators" note="Each one states why it is related" />{d.related.length ? <IndicatorRows items={d.related} /> : <Empty title="No related indicators" />}</Card>
            </div>
            <div className="space-y-4">
              <Card><CardHeader title="Assessment by this platform" /><CardBody><Facts rows={[
                ['Assessment', <Assessment key="a" i={d} />],
                ['Confidence', <>{d.confidence}%<span className="block text-[13px] text-muted">{d.confidence_basis}</span></>],
                ['First observed', when(d.first_observed)],
                ['Last observed', when(d.last_observed)],
                ['Country', d.country ? <>{country(d.country)}<span className="block text-[13px] text-muted">{d.geo_method}</span></> : 'Not known'],
                ...(d.type.startsWith('ip') ? ([['Network', d.asn ? <AsnLink key="n" asn={d.asn} name={d.asn_name} /> : 'Not looked up yet'], ['Prefix', d.network ? <PrefixLink key="p" prefix={d.network} /> : 'Not looked up yet'], ['Looked up', utc(d.enriched_at)]] as [string, React.ReactNode][]) : []),
              ]} /></CardBody></Card>
              <Notes notes={d.notes} path={`/indicators/${d.id}/notes`} refresh="indicators" />
            </div>
          </div>
        </div>
      )}
    </Async>
  )
}
