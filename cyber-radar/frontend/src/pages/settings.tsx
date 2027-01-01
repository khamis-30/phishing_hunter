import { useState } from 'react'
import { Async, Failure, PageHeader, Pager } from '@/components/common'
import { Button, Card, CardBody, CardHeader, Field, Input, Select, Table, Tabs, TabsContent, TabsList, TabsTrigger, Td, Th } from '@/components/ui'
import { api, useAction, useApi } from '@/lib/api'
import { utc, words } from '@/lib/format'
import { useCan, useUser } from '@/lib/session'
import type { Page, Role, User } from '@/lib/types'

interface Detection { z: number; min_change: number; window: number; min_samples: number; shift_points: number }
interface Data { version: string; environment: string; detection: Detection; retention: { raw_days: number; bgp_update_days: number; observation_days: number } }
const FIELDS: [keyof Detection, string, string, number, number, number][] = [
  ['z', 'Deviation threshold', 'Standard deviations from the baseline before something counts as unusual. Higher means fewer findings', 2, 20, 0.5],
  ['min_change', 'Smallest change', 'Relative change needed as well. 0.2 means 20%', 0, 10, 0.05],
  ['window', 'Baseline length', 'Number of earlier points in a rolling baseline', 12, 720, 1],
  ['min_samples', 'Fewest samples', 'Points needed before anything is judged', 7, 720, 1],
  ['shift_points', 'Level change length', 'Newest points that must stay on one side to count as a level change', 3, 48, 1],
]
const Done = ({ show }: { show: boolean }) => (show ? <span role="status" className="text-good">Saved</span> : null)

function Account() {
  const user = useUser()
  const [form, setForm] = useState({ current: '', next: '' })
  const change = useAction(() => api('/auth/password', 'POST', { current: form.current, new: form.next }), ['audit'], () => setForm({ current: '', next: '' }))
  return (
    <div className="grid gap-4 md:grid-cols-2">
      <Card><CardHeader title="Your account" /><CardBody><p>{user.email}</p><p className="text-muted">{words(user.role)} in {user.organization}</p></CardBody></Card>
      <Card><CardHeader title="Change password" note="Signs you out everywhere else" /><CardBody>
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); change.mutate(undefined) }}>
          <input type="hidden" autoComplete="username" value={user.email} readOnly />
          <Field label="Current password"><Input type="password" autoComplete="current-password" required value={form.current} onChange={(e) => setForm({ ...form, current: e.target.value })} /></Field>
          <Field label="New password" hint="At least 12 characters"><Input type="password" autoComplete="new-password" required minLength={12} value={form.next} onChange={(e) => setForm({ ...form, next: e.target.value })} /></Field>
          {change.error && <div className="-mx-4"><Failure error={change.error} /></div>}
          <div className="flex items-center gap-3"><Button type="submit" disabled={change.isPending}>Change password</Button><Done show={change.isSuccess} /></div>
        </form>
      </CardBody></Card>
    </div>
  )
}

function DetectionForm({ initial }: { initial: Detection }) {
  const admin = useCan('admin')
  const [form, setForm] = useState(initial)
  const save = useAction(() => api('/settings/detection', 'PUT', form), ['settings'])
  return (
    <form className="grid gap-4 md:grid-cols-2" onSubmit={(e) => { e.preventDefault(); save.mutate(undefined) }}>
      {FIELDS.map(([k, label, hint, min, max, step]) => <Field key={k} label={label} hint={hint}><Input type="number" required disabled={!admin} min={min} max={max} step={step} value={Number.isNaN(form[k]) ? '' : form[k]} onChange={(e) => { save.reset(); setForm({ ...form, [k]: e.target.valueAsNumber }) }} /></Field>)}
      {save.error && <div className="-mx-4 md:col-span-2"><Failure error={save.error} /></div>}
      <div className="flex items-center gap-3 md:col-span-2">{admin ? <Button type="submit" disabled={save.isPending}>Save</Button> : <span className="text-muted">Only an administrator can change these.</span>}<Done show={save.isSuccess} /></div>
    </form>
  )
}

function Users() {
  const me = useUser()
  const users = useApi<User[]>('/users')
  const empty = { email: '', name: '', role: 'viewer' as Role, password: '' }
  const [form, setForm] = useState(empty)
  const add = useAction(() => api('/users', 'POST', form), ['users', 'audit'], () => setForm(empty))
  const change = useAction(({ id, ...body }: { id: number; role?: string; is_active?: boolean }) => api(`/users/${id}`, 'PATCH', body), ['users', 'audit'])
  return (
    <div className="grid gap-4 xl:grid-cols-[1fr_22rem]">
      <Card>
        <CardHeader title="People" note="Viewers read. Analysts also investigate. Administrators also manage people and settings" />
        {change.error && <Failure error={change.error} />}
        <Async of={users}>{(rows) => <Table>
          <thead><tr><Th>Person</Th><Th>Role</Th><Th>Last sign-in</Th><Th>Access</Th></tr></thead>
          <tbody>{rows.map((u) => <tr key={u.id}>
            <Td>{u.email}<span className="block text-muted">{u.name}</span></Td>
            <Td><Select className="w-40" aria-label={`Role of ${u.email}`} disabled={u.id === me.id || change.isPending} value={u.role} onChange={(e) => change.mutate({ id: u.id, role: e.target.value })}><option value="viewer">Viewer</option><option value="analyst">Analyst</option><option value="admin">Administrator</option></Select></Td>
            <Td>{utc(u.last_login_at)}</Td>
            <Td>{u.id === me.id ? <span className="text-muted">You</span> : <Button size="sm" variant={u.is_active ? 'destructive' : 'outline'} disabled={change.isPending} onClick={() => change.mutate({ id: u.id, is_active: !u.is_active })}>{u.is_active ? 'Turn off' : 'Turn on'}</Button>}</Td>
          </tr>)}</tbody>
        </Table>}</Async>
      </Card>
      <Card><CardHeader title="Add a person" /><CardBody>
        <form className="space-y-3" autoComplete="off" onSubmit={(e) => { e.preventDefault(); add.mutate(undefined) }}>
          <Field label="Email"><Input type="email" required value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} /></Field>
          <Field label="Name"><Input value={form.name} maxLength={200} onChange={(e) => setForm({ ...form, name: e.target.value })} /></Field>
          <Field label="Role"><Select className="w-full" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value as Role })}><option value="viewer">Viewer</option><option value="analyst">Analyst</option><option value="admin">Administrator</option></Select></Field>
          <Field label="First password" hint="At least 12 characters. They can change it here"><Input type="password" autoComplete="new-password" required minLength={12} value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} /></Field>
          {add.error && <div className="-mx-4"><Failure error={add.error} /></div>}
          <div className="flex items-center gap-3"><Button type="submit" disabled={add.isPending}>Add person</Button><Done show={add.isSuccess} /></div>
        </form>
      </CardBody></Card>
    </div>
  )
}

interface Entry { at: string; actor: string; action: string; target: string; detail: Record<string, unknown>; ip: string }
function Audit() {
  const [offset, setOffset] = useState(0)
  const list = useApi<Page<Entry>>('/audit', { limit: 50, offset })
  return <Card><CardHeader title="Audit log" note="Sign-ins, changes and exports in your organization" /><Async of={list}>{(d) => <>
    <Table><thead><tr><Th>Time</Th><Th>Person</Th><Th>Action</Th><Th>Target</Th><Th>Address</Th></tr></thead><tbody>{d.items.map((a, i) => <tr key={i}><Td className="whitespace-nowrap">{utc(a.at)}</Td><Td>{a.actor}</Td><Td>{words(a.action)}{Object.keys(a.detail).length > 0 && <span className="block text-muted">{Object.entries(a.detail).map(([k, v]) => `${words(k)}: ${String(v)}`).join(', ')}</span>}</Td><Td className="break-all">{a.target}</Td><Td>{a.ip}</Td></tr>)}</tbody></Table>
    <Pager total={d.total} limit={50} offset={offset} onChange={setOffset} /></>}</Async></Card>
}

export default function Settings() {
  const admin = useCan('admin')
  const data = useApi<Data>('/settings')
  return (
    <>
      <PageHeader title="Settings" />
      <Tabs defaultValue="account">
        <TabsList className="mb-4"><TabsTrigger value="account">Account</TabsTrigger><TabsTrigger value="detection">Detection</TabsTrigger>{admin && <TabsTrigger value="users">People</TabsTrigger>}{admin && <TabsTrigger value="audit">Audit log</TabsTrigger>}<TabsTrigger value="system">System</TabsTrigger></TabsList>
        <TabsContent value="account"><Account /></TabsContent>
        <TabsContent value="detection"><Card><CardHeader title="Anomaly detection" note="Applies to the next analysis. Findings already stored do not change" /><CardBody><Async of={data}>{(d) => <DetectionForm initial={d.detection} />}</Async></CardBody></Card></TabsContent>
        {admin && <TabsContent value="users"><Users /></TabsContent>}
        {admin && <TabsContent value="audit"><Audit /></TabsContent>}
        <TabsContent value="system"><Card><CardHeader title="System" note="Set through environment variables" /><CardBody><Async of={data}>{(d) => <ul className="space-y-1"><li>Version {d.version}, {d.environment}</li><li>Raw source copies are kept for {d.retention.raw_days} days</li><li>BGP updates are kept for {d.retention.bgp_update_days} days</li><li>Attack measurements and change history are kept for {d.retention.observation_days} days</li><li>Events and indicators are kept without limit</li></ul>}</Async></CardBody></Card></TabsContent>
      </Tabs>
    </>
  )
}
