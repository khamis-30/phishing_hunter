import { Link } from 'react-router'
import { Table, Td, Th } from '@/components/ui'
import { compact, when, words } from '@/lib/format'
import type { Finding } from '@/lib/types'

const METHOD: Record<string, string> = { rolling: 'Rolling baseline', seasonal: 'Same hour on earlier days', shift: 'Level change' }

/** The full arithmetic of each statistical finding. */
export function FindingsTable({ items, link = true }: { items: Finding[]; link?: boolean }) {
  return (
    <Table>
      <thead><tr><Th>Time</Th>{link && <Th>Dataset</Th>}<Th className="text-right">Baseline</Th><Th className="text-right">Observed</Th><Th className="text-right">Difference</Th><Th className="text-right">Deviations</Th><Th>Method</Th><Th>Confidence</Th></tr></thead>
      <tbody>{items.map((f) => (
        <tr key={f.id}>
          <Td className="whitespace-nowrap">{when(f.at)}</Td>
          {link && <Td className="min-w-56">{f.event_id ? <Link className="hover:text-primary hover:underline" to={`/events/${f.event_id}`}>{f.series_title}</Link> : f.series_title}<span className="block text-muted">{f.unit}</span></Td>}
          <Td className="text-right tabular-nums">{compact(f.baseline)}</Td>
          <Td className="text-right tabular-nums">{compact(f.observed)}</Td>
          <Td className="text-right tabular-nums">{f.difference > 0 && '+'}{compact(f.difference)}</Td>
          <Td className="text-right tabular-nums">{f.score.toFixed(1)}<span className="text-muted"> / {f.threshold}</span></Td>
          <Td>{METHOD[f.method] ?? f.method}<span className="block text-muted">{f.sample_size} samples</span></Td>
          <Td>{words(f.confidence)}</Td>
        </tr>
      ))}</tbody>
    </Table>
  )
}
