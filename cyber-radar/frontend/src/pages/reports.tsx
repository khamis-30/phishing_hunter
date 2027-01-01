import { Download } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { Async, PageHeader } from '@/components/common'
import { Card, CardBody, CardHeader, LinkButton, Select } from '@/components/ui'
import { useApi } from '@/lib/api'

const ABOUT: Record<string, string> = {
  summary: 'All events by type, severity, country and source, with the newest events listed.',
  attacks: 'Latest shares of network and application attacks by protocol, method and location.',
  bgp: 'Possible hijacks, route leaks and origin changes, with how each one was detected.',
  outages: 'Outages with cause, extent, duration, country and network.',
  indicators: 'Indicators with the highest confidence, with sources and dates.',
}
const RANGES = [['7', 'Last 7 days'], ['30', 'Last 30 days'], ['90', 'Last 90 days'], ['365', 'Last year']]

export default function Reports() {
  const kinds = useApi<{ id: string; title: string }[]>('/reports')
  const [days, setDays] = useState('30')
  return (
    <>
      <PageHeader title="Reports" action={<Select aria-label="Time range" value={days} onChange={(e) => setDays(e.target.value)}>{RANGES.map(([v, t]) => <option key={v} value={v}>{t}</option>)}</Select>}>
        Every report names its sources, times, method and limits. To export one event, <Link className="text-primary hover:underline" to="/investigation?tab=all">open it</Link> and choose a format.
      </PageHeader>
      <Async of={kinds}>{(rows) => (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {rows.map((r) => (
            <Card key={r.id} className="flex flex-col">
              <CardHeader title={r.title} />
              <CardBody className="flex flex-1 flex-col justify-between gap-4">
                <p className="text-muted">{ABOUT[r.id]}{r.id === 'attacks' && ' Always covers the last collected 7 days.'}</p>
                <div className="flex flex-wrap gap-2">{['pdf', 'html', 'csv', 'json'].map((f) => <LinkButton key={f} size="sm" download href={`/api/v1/reports/${r.id}?format=${f}&days=${days}`}><Download />{f.toUpperCase()}</LinkButton>)}</div>
              </CardBody>
            </Card>
          ))}
        </div>
      )}</Async>
    </>
  )
}
