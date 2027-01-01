import { useMemo, useState } from 'react'
import { Async, Freshness, NoData, PageHeader } from '@/components/common'
import { BreakdownBars, SeriesChart } from '@/components/charts'
import { Card, CardBody, CardHeader, Select } from '@/components/ui'
import { WorldMap } from '@/components/world-map'
import { useApi } from '@/lib/api'
import { when } from '@/lib/format'
import type { Attacks, Breakdown } from '@/lib/types'

const TEXT = {
  layer3: {
    title: 'Network Layer Attacks',
    intro: 'Attacks on network and transport protocols such as TCP, UDP and ICMP, as mitigated by Cloudflare. Shares and relative activity, never a count of attacks on the whole Internet.',
    names: { protocol: 'Protocol', vector: 'Attack method', bitrate: 'Size by bit rate', duration: 'Duration', industry: 'Targeted industry' },
  },
  layer7: {
    title: 'Application Layer Attacks',
    intro: 'HTTP requests that Cloudflare mitigated. Shares and relative activity, never a count of attacks on the whole Internet.',
    names: { http_method: 'HTTP method', mitigation_product: 'Mitigated by', http_version: 'HTTP version', managed_rules: 'Attack classification', industry: 'Targeted industry' },
  },
} as const

function Places({ origins, targets }: { origins: Breakdown | null; targets: Breakdown | null }) {
  const [side, setSide] = useState<'origins' | 'targets'>('targets')
  const data = side === 'origins' ? origins : targets
  const shading = useMemo(() => new Map(data?.rows.map((r) => [r.key, r.value])), [data])
  const [selected, setSelected] = useState<string | null>(null)
  const chosen = data?.rows.find((r) => r.key === selected)
  return (
    <Card className="overflow-hidden">
      <CardHeader
        title="Where attacks are seen"
        note={side === 'origins' ? 'Country of the source addresses. Attack traffic often comes from hijacked machines, so this does not show who is behind it' : 'Country of the targeted network'}
        action={<Select className="w-44" aria-label="Side" value={side} onChange={(e) => setSide(e.target.value as 'origins')}><option value="targets">Target locations</option><option value="origins">Source locations</option></Select>}
      />
      {data ? (
        <div className="grid xl:grid-cols-[1fr_20rem]">
          <div>
            <WorldMap events={[]} points={{}} shading={shading} selected={selected} onSelect={(s) => setSelected(s.country)} />
            <p className="border-t px-4 py-2 text-[13px] text-muted">{selected ? (chosen ? `${chosen.label}: ${chosen.value.toFixed(2)}% of attack activity` : 'Not among the reported locations') : 'Select a country for its share. Brighter means a larger share'}</p>
          </div>
          <CardBody className="max-h-[62vh] overflow-y-auto pt-2"><BreakdownBars data={data} limit={15} /></CardBody>
        </div>
      ) : <NoData what="Location data" />}
    </Card>
  )
}

export default function Layer({ layer }: { layer: 'layer3' | 'layer7' }) {
  const data = useApi<Attacks>(`/attacks/${layer}`)
  const t = TEXT[layer]
  return (
    <>
      <PageHeader title={t.title}>{t.intro}</PageHeader>
      <Async of={data}>
        {(d) => {
          const shown = Object.entries(t.names).filter(([k]) => d.breakdowns[k])
          const window = Object.values(d.breakdowns).find(Boolean)
          if (!d.series && !shown.length && !d.origins) return <Card><NoData health={d.health} what={t.title} /></Card>
          return (
            <div className="space-y-4">
              <Freshness items={[d.health]} />
              {d.series && <Card><CardHeader title="Activity over time" note={d.series.unit} /><CardBody><SeriesChart series={d.series} height={260} /></CardBody></Card>}
              {window && <p className="text-[13px] text-muted">The figures below cover {when(window.window_start)} to {when(window.window_end)}.</p>}
              <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
                {shown.map(([k, name]) => <Card key={k}><CardHeader title={name} note="Share of attack activity" /><CardBody><BreakdownBars data={d.breakdowns[k]!} limit={8} /></CardBody></Card>)}
              </div>
              {(d.origins ?? d.targets) && <Places origins={d.origins} targets={d.targets} />}
            </div>
          )
        }}
      </Async>
    </>
  )
}
