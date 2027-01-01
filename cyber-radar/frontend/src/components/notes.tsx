import { Trash2 } from 'lucide-react'
import { useState } from 'react'
import { Failure } from '@/components/common'
import { Button, Card, CardBody, CardHeader, Textarea } from '@/components/ui'
import { api, useAction } from '@/lib/api'
import { utc } from '@/lib/format'
import { useCan, useUser } from '@/lib/session'
import type { Note } from '@/lib/types'

export function Notes({ notes, path, refresh }: { notes: Note[]; path: string; refresh: string }) {
  const can = useCan('analyst')
  const { organization } = useUser()
  const [body, setBody] = useState('')
  const add = useAction(() => api(path, 'POST', { body: body.trim() }), [refresh], () => setBody(''))
  const remove = useAction((id: number) => api(`/notes/${id}`, 'DELETE'), [refresh])
  const error = add.error ?? remove.error
  return (
    <Card>
      <CardHeader title="Investigation notes" note={`Visible only to ${organization}`} />
      <CardBody>
        <ul className="space-y-3">
          {notes.map((n) => (
            <li key={n.id} className="rounded-md border bg-background/50 p-3">
              <div className="mb-1 flex items-center justify-between gap-2 text-[13px] text-muted">
                <span>{n.author}, {utc(n.created_at)}</span>
                {n.can_delete && <button type="button" aria-label="Delete note" className="hover:text-critical" disabled={remove.isPending} onClick={() => remove.mutate(n.id)}><Trash2 className="size-4" /></button>}
              </div>
              <p className="whitespace-pre-wrap [overflow-wrap:anywhere]">{n.body}</p>
            </li>
          ))}
          {!notes.length && <li className="text-muted">No notes yet.</li>}
        </ul>
        {error && <div className="-mx-4"><Failure error={error} /></div>}
        {can && (
          <form className="mt-3 space-y-2" onSubmit={(e) => { e.preventDefault(); add.mutate(undefined) }}>
            <Textarea aria-label="New note" placeholder="What did you find?" maxLength={10000} value={body} onChange={(e) => setBody(e.target.value)} />
            <Button type="submit" size="sm" disabled={!body.trim() || add.isPending}>Add note</Button>
          </form>
        )}
      </CardBody>
    </Card>
  )
}
