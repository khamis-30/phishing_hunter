import { Trash2 } from 'lucide-react'
import { useState } from 'react'
import { useNavigate } from 'react-router'
import { Ago, AsnLink, Async, Empty, Failure, Freshness, Pager, PageHeader, PrefixLink, Stat } from '@/components/common'
import { SeriesChart, UpdatesChart } from '@/components/charts'
import { EventTable, FilterBar, Picker, SearchInput, useFilters } from '@/components/events'
import { Badge, Button, Card, CardBody, CardHeader, Dialog, Field, Input, Select, Table, Tabs, TabsContent, TabsList, TabsTrigger, Td, Th, Tip } from '@/components/ui'
import { api, useAction, useApi } from '@/lib/api'
import { number, utc, words } from '@/lib/format'
import { useCan } from '@/lib/session'
import type { BgpUpdate, Health, Page, Series, Watch } from '@/lib/types'

interface Summary { events_30d: Record<string, number>; live_activity: { at: string; announcements: number; withdrawals: number }[]; global_series: Series | null; health: Health[] }
const ROUTING = ['bgp_hijack', 'bgp_leak', 'bgp_origin_change'] as const

export const RpkiBadge = ({ status }: { status: string | null | undefined }) => {
  const help: Record<string, string> = {
    valid: 'The owner authorised this network to announce the prefix.',
    invalid_asn: 'The owner authorised a different network.',
    invalid_length: 'The announcement is more specific than the owner allowed.',
    unknown: 'The owner published no authorisation, so it cannot be checked.',
  }
  if (!status) return <span className="text-muted">Not checked</span>
  return <Tip text={help[status] ?? 'The RPKI state could not be read.'}><Badge tabIndex={0} className={status === 'valid' ? 'text-good' : status.startsWith('invalid') ? 'text-critical' : ''}>RPKI {words(status).toLowerCase()}</Badge></Tip>
}

export function UpdateRows({ items }: { items: BgpUpdate[] }) {
  return (
    <Table>
      <thead><tr><Th>Time</Th><Th>Type</Th><Th>Prefix</Th><Th>Origin</Th><Th>AS path</Th><Th>Seen by</Th></tr></thead>
      <tbody>{items.map((u) => (
        <tr key={u.id}>
          <Td className="whitespace-nowrap">{utc(u.at)}</Td>
          <Td>{u.kind === 'A' ? 'Announcement' : 'Withdrawal'}</Td>
          <Td><PrefixLink prefix={u.prefix} /></Td>
          <Td>{u.origin_asn ? <AsnLink asn={u.origin_asn} /> : <span className="text-muted">None</span>}</Td>
          <Td className="min-w-48 font-mono text-[12.5px]">{u.path.join(' ') || <span className="font-sans text-muted">None</span>}</Td>
          <Td>AS{u.peer_asn}<span className="block text-muted">{u.collector}</span></Td>
        </tr>
      ))}</tbody>
    </Table>
  )
}

function Lookup() {
  const [text, setText] = useState('')
  const [error, setError] = useState('')
  const navigate = useNavigate()
  const go = () => {
    const value = text.trim()
    const asn = /^(?:as)?(\d{1,10})$/i.exec(value)?.[1]
    if (asn) void navigate(`/bgp/asn/${asn}`)
    else if (value.includes('/')) void navigate(`/bgp/prefix?prefix=${encodeURIComponent(value)}`)
    else setError('Enter AS3333 or 193.0.0.0/21')
  }
  return (
    <form className="flex items-start gap-2" onSubmit={(e) => { e.preventDefault(); go() }}>
      <span><Input className="w-52" aria-label="ASN or prefix" placeholder="AS3333 or 193.0.0.0/21" value={text} onChange={(e) => { setText(e.target.value); setError('') }} />{error && <span role="alert" className="mt-1 block text-xs text-critical">{error}</span>}</span>
      <Button type="submit">Look up</Button>
    </form>
  )
}

function Watches() {
  const can = useCan('analyst')
  const list = useApi<Watch[]>('/bgp/watches')
  const [open, setOpen] = useState(false)
  const [form, setForm] = useState({ kind: 'prefix', value: '', label: '' })
  const add = useAction(() => api('/bgp/watches', 'POST', form), ['bgp'], () => { setOpen(false); setForm({ kind: 'prefix', value: '', label: '' }) })
  const remove = useAction((id: number) => api(`/bgp/watches/${id}`, 'DELETE'), ['bgp'])
  return (
    <Card>
      <CardHeader title="Watch list" note="Networks followed live and checked for unusual changes" action={can && <Button size="sm" variant="outline" onClick={() => { add.reset(); setOpen(true) }}>Add network</Button>} />
      {remove.error && <Failure error={remove.error} />}
      <Async of={list}>{(rows) => rows.length ? (
        <Table>
          <thead><tr><Th>Network</Th><Th>Normal origin</Th><Th>RPKI</Th><Th className="text-right">Updates, 24 h</Th><Th>Last update</Th>{can && <Th><span className="sr-only">Actions</span></Th>}</tr></thead>
          <tbody>{rows.map((w) => (
            <tr key={w.id}>
              <Td>{w.kind === 'prefix' ? <PrefixLink prefix={w.value} /> : <AsnLink asn={Number(w.value.slice(2))} />}<span className="block text-muted">{w.label}</span></Td>
              <Td>{w.kind === 'asn' ? <span className="text-muted">Not applicable</span> : w.origins.length ? w.origins.map((a) => <span key={a} className="mr-1.5"><AsnLink asn={a} /></span>) : <span className="text-muted">Not known yet</span>}</Td>
              <Td>{w.kind === 'asn' ? <span className="text-muted">Not applicable</span> : <RpkiBadge status={w.rpki_status} />}</Td>
              <Td className="text-right tabular-nums">{w.updates_24h === null ? 'See page' : number(w.updates_24h)}</Td>
              <Td><Ago at={w.last_update_at} /></Td>
              {can && <Td className="text-right"><Button size="icon" variant="ghost" aria-label={`Remove ${w.value}`} disabled={remove.isPending} onClick={() => remove.mutate(w.id)}><Trash2 /></Button></Td>}
            </tr>
          ))}</tbody>
        </Table>
      ) : <Empty title="Nothing is being watched">Add a prefix or ASN to follow it live.</Empty>}</Async>
      <Dialog open={open} onClose={() => setOpen(false)} title="Add a network">
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); add.mutate(undefined) }}>
          <Field label="Type"><Select className="w-full" value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}><option value="prefix">Prefix</option><option value="asn">ASN</option></Select></Field>
          <Field label={form.kind === 'prefix' ? 'Prefix' : 'ASN'} hint={form.kind === 'asn' ? 'Large networks can produce thousands of updates an hour' : undefined}><Input required value={form.value} placeholder={form.kind === 'prefix' ? '193.0.0.0/21' : 'AS3333'} onChange={(e) => setForm({ ...form, value: e.target.value })} /></Field>
          <Field label="Label"><Input value={form.label} maxLength={200} onChange={(e) => setForm({ ...form, label: e.target.value })} /></Field>
          {add.error && <div className="-mx-4"><Failure error={add.error} /></div>}
          <Button type="submit" disabled={add.isPending}>Add network</Button>
        </form>
      </Dialog>
    </Card>
  )
}

function Updates() {
  const filters = useFilters()
  const offset = Number(filters.get('offset')) || 0
  const list = useApi<Page<BgpUpdate>>('/bgp/updates', { kind: filters.get('kind'), prefix: filters.get('prefix'), offset, limit: 50 })
  return (
    <>
      <div className="flex flex-wrap gap-2 p-4">
        <SearchInput className="w-56" value={filters.get('prefix')} onChange={(prefix) => filters.set({ prefix })} placeholder="Prefix, such as 193.0.0.0/21" />
        <Picker label="Update type" name="kind" filters={filters} options={[['', 'All updates'], ['A', 'Announcements'], ['W', 'Withdrawals']]} />
      </div>
      {list.error ? <Failure error={list.error} /> : (
        <Async of={list}>{(d) => d.items.length ? <><UpdateRows items={d.items} /><Pager total={d.total} limit={50} offset={offset} onChange={(o) => filters.set({ offset: o ? String(o) : '' })} /></> : <Empty title="No updates stored">Stable networks can be quiet for hours. Updates appear when RIPE RIS sees a change for a watched network.</Empty>}</Async>
      )}
    </>
  )
}

export default function Bgp() {
  const filters = useFilters({ days: '30', tab: 'events' })
  const data = useApi<Summary>('/bgp/summary')
  return (
    <>
      <PageHeader title="BGP Intelligence" action={<Lookup />}>
        Routing changes all the time. Ordinary updates are listed apart from events, and a possible hijack is only called that when its source says so.
      </PageHeader>
      <Async of={data}>
        {(d) => {
          const events = d.health.find((h) => h.dataset === 'bgp_hijacks')
          const off = events?.status === 'not_configured'
          const stat = (k: string) => (off && !d.events_30d[k] ? '–' : number(d.events_30d[k] ?? 0))
          const live = d.live_activity.reduce((n, r) => n + r.announcements + r.withdrawals, 0)
          return (
            <div className="space-y-4">
              <Freshness items={d.health} />
              <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
                <Stat label="Possible hijacks, 30 days" value={stat('origin_hijack')} note={off ? 'Source not connected' : 'Reported by Cloudflare Radar'} />
                <Stat label="Route leaks, 30 days" value={stat('route_leak')} note={off ? 'Source not connected' : 'Reported by Cloudflare Radar'} />
                <Stat label="Origin changes, 30 days" value={number(d.events_30d.origin_change ?? 0)} note="Detected here on watched networks" />
                <Stat label="Live updates, 24 h" value={number(live)} note="For watched networks" />
              </div>
              <div className="grid gap-4 xl:grid-cols-2">
                <Card><CardHeader title="Updates of watched networks" note="Per hour over the last 24 hours, from RIS Live" /><CardBody>{d.live_activity.length ? <UpdatesChart rows={d.live_activity} /> : <Empty title="No live updates in the last 24 hours" />}</CardBody></Card>
                <Card><CardHeader title="Global BGP updates" note={d.global_series?.unit ?? 'From Cloudflare Radar'} /><CardBody>{d.global_series ? <SeriesChart series={d.global_series} height={200} /> : <Empty title={off ? 'Needs an API key' : 'No data yet'}>{off && 'Connect Cloudflare Radar to see worldwide routing activity.'}</Empty>}</CardBody></Card>
              </div>
              <Watches />
              <Tabs value={filters.get('tab')} onValueChange={(tab) => filters.set({ tab, kind: '', prefix: '' })}>
                <TabsList><TabsTrigger value="events">Routing events</TabsTrigger><TabsTrigger value="updates">Ordinary updates</TabsTrigger></TabsList>
                <TabsContent value="events" className="pt-4">
                  <FilterBar filters={filters} show={['q', 'category', 'severity', 'assertion', 'ongoing', 'days']} categories={[...ROUTING]} />
                  <Card><EventTable filters={filters} fixed={{ category: [...ROUTING] }} health={events} what="Routing event data" /></Card>
                </TabsContent>
                <TabsContent value="updates" className="pt-4"><Card><Updates /></Card></TabsContent>
              </Tabs>
            </div>
          )
        }}
      </Async>
    </>
  )
}
