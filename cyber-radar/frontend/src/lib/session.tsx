import { useQueryClient } from '@tanstack/react-query'
import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { useApi } from './api'
import type { IntelEvent, Role, User } from './types'

const SessionContext = createContext<User | null>(null)
const RANK: Record<Role, number> = { viewer: 0, analyst: 1, admin: 2 }

export function useUser(): User {
  const user = useContext(SessionContext)
  if (!user) throw new Error('No signed-in user')
  return user
}
export const useCan = (role: Role) => RANK[useUser().role] >= RANK[role]
export const SessionProvider = SessionContext.Provider

/** The signed-in user, or null when nobody is. */
export function useSession() {
  const client = useQueryClient()
  const me = useApi<User>('/auth/me', {}, { retry: false, staleTime: 60_000, placeholderData: undefined })
  useEffect(() => {
    const clear = () => client.setQueryData(['auth', '/auth/me'], null)
    window.addEventListener('radar:signed-out', clear)
    return () => window.removeEventListener('radar:signed-out', clear)
  }, [client])
  const failure = me.error && me.error.status !== 401 ? me.error : null
  return { user: me.error ? null : (me.data ?? null), loading: me.isPending, failure }
}

// --- Live updates ------------------------------------------------------------

type State = 'connecting' | 'open' | 'closed'
interface Notice { id: number; count: number; sample: Pick<IntelEvent, 'id' | 'title'>[] }
interface Live { state: State; running: Set<string>; notices: Notice[]; dismiss: (id: number) => void }
const LiveContext = createContext<Live>({ state: 'connecting', running: new Set(), notices: [], dismiss: () => {} })
export const useLive = () => useContext(LiveContext)

const AFTER_EVENTS = ['overview', 'events', 'map', 'outages', 'anomalies', 'indicators', 'investigations', 'attacks', 'traffic', 'bgp']
const AFTER: Record<string, string[]> = { events: AFTER_EVENTS, correlations: ['events'], bgp: ['bgp'], collection: ['providers', 'attacks', 'traffic'] }

/** Keeps one WebSocket open. The server sends something only when the pipeline did something. */
export function LiveProvider({ children }: { children: ReactNode }) {
  const client = useQueryClient()
  const [state, setState] = useState<State>('connecting')
  const [running, setRunning] = useState<Set<string>>(new Set())
  const [notices, setNotices] = useState<Notice[]>([])

  useEffect(() => {
    let socket: WebSocket | undefined
    let retry: number | undefined
    let flush: number | undefined
    let failures = 0
    let stopped = false
    const stale = new Set<string>()
    // Messages arrive in bursts during a collection, so refreshes are grouped.
    const refresh = (keys: string[]) => {
      keys.forEach((k) => stale.add(k))
      flush ??= window.setTimeout(() => {
        flush = undefined
        for (const key of stale) void client.invalidateQueries({ queryKey: [key] })
        stale.clear()
      }, 1500)
    }
    const connect = () => {
      const scheme = location.protocol === 'https:' ? 'wss' : 'ws'
      socket = new WebSocket(`${scheme}://${location.host}/api/v1/ws`)
      socket.onmessage = (message) => {
        const data = JSON.parse(message.data as string) as Record<string, unknown> & { type: string }
        if (data.type === 'ready') {
          if (failures) refresh(AFTER_EVENTS.concat('providers'))
          failures = 0
          setState('open')
        }
        refresh(AFTER[data.type] ?? [])
        if (data.type === 'collection') {
          const key = `${data.provider}/${data.dataset}`
          setRunning((old) => {
            const next = new Set(old)
            if (data.status === 'running') next.add(key)
            else next.delete(key)
            return next
          })
        }
        if (data.type === 'events' && Number(data.created) > 0) {
          const notice = { id: Date.now() + Math.random(), count: Number(data.created), sample: data.sample as Notice['sample'] }
          setNotices((old) => [...old.slice(-2), notice])
          window.setTimeout(() => setNotices((old) => old.filter((n) => n.id !== notice.id)), 12_000)
        }
      }
      socket.onclose = () => {
        if (stopped) return
        setState('closed')
        setRunning(new Set())
        failures += 1
        retry = window.setTimeout(connect, Math.min(60_000, 1000 * 2 ** Math.min(failures, 6)))
      }
    }
    connect()
    return () => {
      stopped = true
      window.clearTimeout(retry)
      window.clearTimeout(flush)
      socket?.close()
    }
  }, [client])

  const dismiss = (id: number) => setNotices((old) => old.filter((n) => n.id !== id))
  return <LiveContext value={{ state, running, notices, dismiss }}>{children}</LiveContext>
}

export function Notices() {
  const { notices, dismiss } = useLive()
  return (
    <div aria-live="polite" className="pointer-events-none fixed right-4 bottom-4 z-50 flex w-80 max-w-[calc(100vw-2rem)] flex-col gap-2">
      {notices.map((n) => (
        <div key={n.id} className="pointer-events-auto rounded-lg border bg-raised p-3 shadow-xl shadow-black/40">
          <div className="flex items-start justify-between gap-2">
            <p className="font-medium">{n.count === 1 ? '1 new event' : `${n.count.toLocaleString('en-US')} new events`}</p>
            <button type="button" className="text-muted hover:text-foreground" onClick={() => dismiss(n.id)}>Dismiss</button>
          </div>
          {n.sample.slice(0, 2).map((e) => (
            <Link key={e.id} to={`/events/${e.id}`} onClick={() => dismiss(n.id)} className="mt-1 block truncate text-muted hover:text-foreground">
              {e.title}
            </Link>
          ))}
        </div>
      ))}
    </div>
  )
}
