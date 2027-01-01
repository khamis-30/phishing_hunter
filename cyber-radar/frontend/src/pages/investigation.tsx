import { Async, Empty, PageHeader, Pager } from '@/components/common'
import { EventRows, EventTable, FilterBar, Picker, useFilters } from '@/components/events'
import { Card, Table, Tabs, TabsContent, TabsList, TabsTrigger, Th } from '@/components/ui'
import { useApi } from '@/lib/api'
import type { IntelEvent, Page } from '@/lib/types'

function Queue() {
  const filters = useFilters()
  const offset = Number(filters.get('offset')) || 0
  const list = useApi<Page<IntelEvent>>('/investigations', { status: filters.get('status'), needs_review: filters.get('review'), limit: 25, offset })
  return (
    <>
      <div className="mb-4 flex flex-wrap gap-2">
        <Picker label="Status" name="status" filters={filters} options={[['', 'Any status'], ['new', 'New'], ['investigating', 'Investigating'], ['resolved', 'Resolved'], ['dismissed', 'Dismissed']]} />
        <Picker label="Review" name="review" filters={filters} options={[['', 'Marked or not'], ['true', 'Marked for review'], ['false', 'Not marked']]} />
      </div>
      <Card>
        <Async of={list}>{(d) => d.items.length ? (
          <><Table><thead><tr><Th>Started</Th><Th>Event</Th><Th>Severity</Th><Th>Statement</Th><Th>Location</Th><Th>Network</Th></tr></thead><tbody><EventRows items={d.items} /></tbody></Table><Pager total={d.total} limit={25} offset={offset} onChange={(o) => filters.set({ offset: o ? String(o) : '' })} /></>
        ) : <Empty title="No investigations here">Open an event, then mark it for review or change its status. It appears here for your organization.</Empty>}</Async>
      </Card>
    </>
  )
}

export default function Investigation() {
  const filters = useFilters({ tab: 'queue' })
  return (
    <>
      <PageHeader title="Event Investigation">Work through events your organization is looking into, or search everything that was collected.</PageHeader>
      <Tabs value={filters.get('tab')} onValueChange={(tab) => { filters.clear(); filters.set({ tab }) }}>
        <TabsList className="mb-4"><TabsTrigger value="queue">Our investigations</TabsTrigger><TabsTrigger value="all">All events</TabsTrigger></TabsList>
        <TabsContent value="queue"><Queue /></TabsContent>
        <TabsContent value="all">
          <FilterBar filters={filters} show={['q', 'category', 'assertion', 'severity', 'provider', 'ongoing', 'days']} />
          <Card><EventTable filters={filters} /></Card>
        </TabsContent>
      </Tabs>
    </>
  )
}
