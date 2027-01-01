import { RefreshCw } from 'lucide-react'
import { Ago, Async, Empty, Ext, Failure, healthState, PageHeader, StatusBadge } from '@/components/common'
import { Button, Card, CardBody, CardHeader, Table, Td, Th } from '@/components/ui'
import { api, useAction, useApi } from '@/lib/api'
import { duration, number, TIMELINESS, utc } from '@/lib/format'
import { useCan, useLive } from '@/lib/session'
import type { Provider, Run } from '@/lib/types'

const GET_KEY: Record<string, { url: string; text: string }> = {
  cloudflare_radar: { url: 'https://dash.cloudflare.com/profile/api-tokens', text: 'Create a free custom token with the permission Account, Radar, Read' },
  otx: { url: 'https://otx.alienvault.com/api', text: 'Create a free account and copy the OTX key' },
  abuseipdb: { url: 'https://www.abuseipdb.com/account/api', text: 'Create a free account and an API v2 key' },
}

export default function Sources() {
  const admin = useCan('admin')
  const { running } = useLive()
  const data = useApi<Provider[]>('/providers')
  const runs = useApi<Run[]>('/providers/runs', { limit: 40 })
  const collect = useAction((path: string) => api(`/providers/${path}/collect`, 'POST'), ['providers'])
  return (
    <>
      <PageHeader title="Data Sources">What is connected, how fresh it is and what each source cannot show.</PageHeader>
      {collect.error && <Failure error={collect.error} />}
      <Async of={data}>{(providers) => (
        <div className="space-y-4">
          {providers.filter((p) => !p.internal).map((p) => {
            const key = GET_KEY[p.id]
            return (
              <Card key={p.id}>
                <CardHeader title={p.name} note={p.description} action={<Ext href={p.homepage} className="text-[13px]">Website</Ext>} />
                {p.state === 'not_configured' && key && (
                  <div className="mx-4 mb-3 rounded-md border border-primary/40 bg-primary/10 px-3 py-2">
                    <Ext href={key.url}>{key.text}</Ext>. Then set <code className="font-mono text-[12.5px]">{p.credential_env}</code> in the <code className="font-mono text-[12.5px]">.env</code> file and restart. Nothing is collected from this source until then.
                  </div>
                )}
                <Table>
                  <thead><tr><Th>Dataset</Th><Th>Status</Th><Th>Updates</Th><Th>Last success</Th><Th>Data as of</Th><Th className="text-right">Records</Th>{admin && <Th><span className="sr-only">Actions</span></Th>}</tr></thead>
                  <tbody>{p.datasets.map((h) => {
                    const path = `${h.provider}/${h.dataset}`
                    const busy = running.has(path)
                    return (
                      <tr key={h.dataset}>
                        <Td>{h.label}{h.last_error && <span className="block max-w-md text-muted">{h.last_error}{h.consecutive_failures > 1 && `. Failed ${h.consecutive_failures} times in a row`}</span>}</Td>
                        <Td><StatusBadge status={busy ? 'running' : healthState(h)} /></Td>
                        <Td>{TIMELINESS[h.timeliness]}{h.timeliness !== 'live' && <span className="block text-muted">Every {duration(h.interval_seconds)}</span>}</Td>
                        <Td><Ago at={h.last_success_at} /></Td><Td className="whitespace-nowrap">{h.data_as_of ? utc(h.data_as_of) : <span className="text-muted">None</span>}</Td>
                        <Td className="text-right tabular-nums">{number(h.records_last_run)}</Td>
                        {admin && <Td className="text-right">{h.timeliness !== 'live' && p.state === 'ready' && <Button size="sm" variant="outline" disabled={busy || collect.isPending} onClick={() => collect.mutate(path)}><RefreshCw />Collect now</Button>}</Td>}
                      </tr>
                    )
                  })}</tbody>
                </Table>
                <CardBody className="pt-3 text-[13px] text-muted"><p>{p.limitations}</p><p className="mt-1">{p.attribution}. Stored: {number(p.counts.events)} events, {number(p.counts.indicators)} indicators.</p></CardBody>
              </Card>
            )
          })}
          <Card>
            <CardHeader title="Recent collections" />
            <Async of={runs}>{(rows) => rows.length ? (
              <Table>
                <thead><tr><Th>Started</Th><Th>Dataset</Th><Th>Result</Th><Th className="text-right">Time</Th><Th className="text-right">New</Th><Th className="text-right">Changed</Th><Th className="text-right">Rejected</Th><Th>Message</Th></tr></thead>
                <tbody>{rows.map((r) => (
                  <tr key={r.id}><Td className="whitespace-nowrap">{utc(r.started_at)}</Td><Td>{r.provider} / {r.dataset}</Td><Td><StatusBadge status={r.status} /></Td><Td className="text-right whitespace-nowrap">{r.finished_at ? duration((Date.parse(r.finished_at) - Date.parse(r.started_at)) / 1000) : ''}</Td><Td className="text-right tabular-nums">{number(r.created)}</Td><Td className="text-right tabular-nums">{number(r.updated)}</Td><Td className="text-right tabular-nums">{number(r.rejected)}</Td><Td className="min-w-48 text-muted">{r.error}</Td></tr>
                ))}</tbody>
              </Table>
            ) : <Empty title="No collection has run yet" />}</Async>
          </Card>
        </div>
      )}</Async>
    </>
  )
}
