import { Link } from 'react-router'
import { AsnLink, Async, Empty, Freshness, NoData, Pager, PageHeader, PrefixLink } from '@/components/common'
import { RankedBars } from '@/components/charts'
import { DAYS, EventTable, FilterBar, Picker, SearchInput, useFilters } from '@/components/events'
import { Badge, Button, Card, CardBody, CardHeader, Table, Tabs, TabsContent, TabsList, TabsTrigger, Td, Th, Tip } from '@/components/ui'
import { useApi } from '@/lib/api'
import { country, defang, number, when } from '@/lib/format'
import type { Indicator, Page, Provider } from '@/lib/types'

export const TYPES: Record<string, string> = { ipv4: 'IPv4 address', ipv6: 'IPv6 address', domain: 'Domain', url: 'URL', prefix: 'Prefix', cve: 'Vulnerability', hash: 'File hash' }
interface Summary {
  types: { key: string; count: number }[]; countries: { key: string; count: number }[]
  networks: { asn: number; name: string; country: string | null; count: number }[]; prefixes: { prefix: string; count: number }[]
}
type Filters = ReturnType<typeof useFilters>

export const Assessment = ({ i }: { i: Pick<Indicator, 'assessment' | 'source_count'> }) => (
  <Tip text={i.assessment === 'corroborated' ? 'Two or more independent sources reported it.' : 'One source reported it. That is a lead and not a verdict.'}>
    <Badge tabIndex={0} className={i.assessment === 'corroborated' ? 'border-foreground/50 text-foreground' : ''}>{i.assessment === 'corroborated' ? `Corroborated, ${i.source_count} sources` : 'Reported'}</Badge>
  </Tip>
)
export function IndicatorRows({ items }: { items: (Indicator & { reason?: string })[] }) {
  const reasons = items.some((i) => i.reason)
  return (
    <Table>
      <thead><tr><Th>Indicator</Th><Th>Assessment</Th><Th>Confidence</Th>{reasons ? <Th>Why it is related</Th> : <><Th>Network</Th><Th>Country</Th><Th>First observed</Th><Th>Last observed</Th></>}</tr></thead>
      <tbody>{items.map((i) => (
        <tr key={`${i.id}${i.reason ?? ''}`} className="hover:bg-raised/50">
          <Td className="max-w-md min-w-48"><Link to={`/threats/${i.id}`} className="font-mono text-[12.5px] break-all hover:text-primary hover:underline">{defang(i.type, i.value)}</Link><span className="block text-muted">{TYPES[i.type] ?? i.type}</span></Td>
          <Td><Assessment i={i} /></Td>
          <Td><Tip text={i.confidence_basis}><span tabIndex={0} className="tabular-nums">{i.confidence}%</span></Tip></Td>
          {reasons ? <Td>{i.reason}</Td> : (
            <>
              <Td>{i.asn ? <AsnLink asn={i.asn} name={i.asn_name.slice(0, 24)} /> : <span className="text-muted">{i.type.startsWith('ip') ? 'Not looked up' : 'Not applicable'}</span>}</Td>
              <Td>{i.country ? <Tip text={i.geo_method}><span tabIndex={0}>{country(i.country)}</span></Tip> : <span className="text-muted">Not known</span>}</Td>
              <Td className="whitespace-nowrap">{when(i.first_observed)}</Td><Td className="whitespace-nowrap">{when(i.last_observed)}</Td>
            </>
          )}
        </tr>
      ))}</tbody>
    </Table>
  )
}

function Indicators({ filters }: { filters: Filters }) {
  const offset = Number(filters.get('offset')) || 0
  const names = ['q', 'type', 'provider', 'assessment', 'country', 'asn', 'min_confidence', 'days', 'sort']
  const list = useApi<Page<Indicator>>('/indicators', { ...Object.fromEntries(names.map((k) => [k, filters.get(k)])), limit: 25, offset })
  const summary = useApi<Summary>('/indicators/summary')
  const providers = useApi<Provider[]>('/providers')
  return (
    <>
      <div className="mb-4 flex flex-wrap gap-2">
        <SearchInput className="w-64" value={filters.get('q')} onChange={(q) => filters.set({ q })} placeholder="Address, domain, URL, hash or CVE" />
        <Picker label="Type" name="type" filters={filters} options={[['', 'All types'], ...Object.entries(TYPES)]} />
        <Picker label="Source" name="provider" filters={filters} options={[['', 'All sources'], ...(providers.data ?? []).filter((p) => ['cisa', 'otx', 'abuseipdb'].includes(p.id)).map((p): [string, string] => [p.id, p.name])]} />
        <Picker label="Assessment" name="assessment" filters={filters} options={[['', 'Any assessment'], ['reported', 'Reported by one source'], ['corroborated', 'Corroborated']]} />
        <Picker label="Country" name="country" filters={filters} options={[['', 'All countries'], ...(summary.data?.countries ?? []).map((c): [string, string] => [c.key, `${c.key} (${number(c.count)})`])]} />
        <Picker label="Confidence" name="min_confidence" filters={filters} options={[['', 'Any confidence'], ['30', '30% or more'], ['50', '50% or more'], ['70', '70% or more']]} />
        <Picker label="Last observed" name="days" filters={filters} options={DAYS} />
        <Picker label="Order" name="sort" filters={filters} options={[['', 'Newest first'], ['confidence', 'Highest confidence'], ['source_count', 'Most sources']]} />
        {filters.active && <Button variant="ghost" onClick={filters.clear}>Clear filters</Button>}
      </div>
      {filters.get('asn') && <p className="mb-3 text-muted">Showing addresses in AS{filters.get('asn')}.</p>}
      <Card><Async of={list}>{(d) => d.items.length ? <><IndicatorRows items={d.items} /><Pager total={d.total} limit={25} offset={offset} onChange={(o) => filters.set({ offset: o ? String(o) : '' })} /></> : <NoData what="Indicators" />}</Async></Card>
    </>
  )
}

function Networks() {
  const data = useApi<Summary>('/indicators/summary')
  return (
    <Async of={data}>{(d) => (
      <div className="grid gap-4 lg:grid-cols-2">
        <Card><CardHeader title="Networks with the most reported addresses" note="A large hosting network always has some. This is not a ranking of bad operators" />{d.networks.length ? <Table><thead><tr><Th>Network</Th><Th>Registered in</Th><Th className="text-right">Addresses</Th></tr></thead><tbody>{d.networks.map((n) => <tr key={n.asn}><Td><AsnLink asn={n.asn} name={n.name} /></Td><Td>{n.country ?? 'Not known'}</Td><Td className="text-right tabular-nums">{number(n.count)}</Td></tr>)}</tbody></Table> : <Empty title="No networks looked up yet">Addresses from OTX and AbuseIPDB are matched to their network every hour.</Empty>}</Card>
        <div className="space-y-4">
          <Card><CardHeader title="Prefixes with the most reported addresses" />{d.prefixes.length ? <Table><thead><tr><Th>Prefix</Th><Th className="text-right">Addresses</Th></tr></thead><tbody>{d.prefixes.map((p) => <tr key={p.prefix}><Td><PrefixLink prefix={p.prefix} /></Td><Td className="text-right tabular-nums">{p.count}</Td></tr>)}</tbody></Table> : <Empty title="No prefixes yet" />}</Card>
          <Card><CardHeader title="Indicators by type" /><CardBody><RankedBars rows={d.types.map((t) => ({ key: t.key, label: TYPES[t.key] ?? t.key, value: t.count }))} /></CardBody></Card>
        </div>
      </div>
    )}</Async>
  )
}

export default function Threats() {
  const filters = useFilters({ tab: 'indicators' })
  const providers = useApi<Provider[]>('/providers')
  const sets = providers.data?.filter((p) => ['cisa', 'otx', 'abuseipdb'].includes(p.id)).flatMap((p) => p.datasets) ?? []
  const otx = sets.find((s) => s.provider === 'otx')
  return (
    <>
      <PageHeader title="Threat Intelligence">Addresses, domains, files and vulnerabilities that sources reported. One report is a lead. Agreement between independent sources raises confidence.</PageHeader>
      <div className="mb-4"><Freshness items={sets} /></div>
      <Tabs value={filters.get('tab')} onValueChange={(tab) => { filters.clear(); filters.set({ tab }) }}>
        <TabsList className="mb-4"><TabsTrigger value="indicators">Indicators</TabsTrigger><TabsTrigger value="networks">Networks and prefixes</TabsTrigger><TabsTrigger value="vulnerabilities">Exploited vulnerabilities</TabsTrigger><TabsTrigger value="advisories">Advisories</TabsTrigger><TabsTrigger value="reports">Threat reports</TabsTrigger></TabsList>
        <TabsContent value="indicators"><Indicators filters={filters} /></TabsContent>
        <TabsContent value="networks"><Networks /></TabsContent>
        {([['vulnerabilities', 'exploited_vulnerability', 'Exploited vulnerabilities'], ['advisories', 'advisory', 'Advisories'], ['reports', 'threat_report', 'Threat reports']] as const).map(([tab, category, what]) => (
          <TabsContent key={tab} value={tab}>
            <FilterBar filters={filters} show={['q', 'severity', 'days']} />
            <Card><EventTable filters={filters} fixed={{ category }} what={what} health={tab === 'reports' ? otx : undefined} /></Card>
          </TabsContent>
        ))}
      </Tabs>
    </>
  )
}
