import {
  Activity, ClipboardList, Database, FileText, Globe, LayoutDashboard, LogOut, Menu, Network, Search, Settings, ShieldAlert, Unplug, Waypoints, X, Zap,
} from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Link, NavLink, useLocation, useNavigate } from 'react-router'
import { Ago } from '@/components/common'
import { Button, Dialog, Input, Tip } from '@/components/ui'
import { api, useAction, useApi } from '@/lib/api'
import { CATEGORY, words } from '@/lib/format'
import { Notices, useLive, useUser } from '@/lib/session'
import type { Category, Provider } from '@/lib/types'
import { cn } from '@/lib/utils'

const NAV = [
  { to: '/', label: 'Overview', icon: LayoutDashboard },
  { to: '/map', label: 'Global Threat Map', icon: Globe },
  { to: '/attacks', label: 'Live Attack Intelligence', icon: Activity, end: true },
  { to: '/attacks/network', label: 'Network Layer Attacks', icon: Network },
  { to: '/attacks/application', label: 'Application Layer Attacks', icon: Zap },
  { to: '/bgp', label: 'BGP Intelligence', icon: Waypoints },
  { to: '/outages', label: 'Internet Outages', icon: Unplug },
  { to: '/threats', label: 'Threat Intelligence', icon: ShieldAlert },
  { to: '/investigation', label: 'Event Investigation', icon: ClipboardList },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/sources', label: 'Data Sources', icon: Database },
  { to: '/settings', label: 'Settings', icon: Settings },
]

interface Results {
  events: { id: string; title: string; category: Category }[]
  indicators: { id: number; type: string; value: string }[]
  networks: { asn: number; name: string }[]
  prefix: string | null
}

function SearchDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [term, setTerm] = useState('')
  const [asked, setAsked] = useState('')
  const navigate = useNavigate()
  useEffect(() => {
    const id = window.setTimeout(() => setAsked(term.trim()), 200)
    return () => window.clearTimeout(id)
  }, [term])
  const found = useApi<Results>('/search', { term: asked }, { enabled: open && asked.length >= 2 })
  const go = (to: string) => {
    onClose()
    setTerm('')
    void navigate(to)
  }
  const r = asked.length >= 2 ? found.data : undefined
  const groups: [string, { key: string; text: string; note: string; to: string }[]][] = r
    ? [
        ['Networks', [
          ...(r.prefix ? [{ key: r.prefix, text: r.prefix, note: 'Open prefix', to: `/bgp/prefix?prefix=${encodeURIComponent(r.prefix)}` }] : []),
          ...r.networks.map((n) => ({ key: `a${n.asn}`, text: `AS${n.asn}`, note: n.name, to: `/bgp/asn/${n.asn}` })),
        ]],
        ['Events', r.events.map((e) => ({ key: e.id, text: e.title, note: CATEGORY[e.category], to: `/events/${e.id}` }))],
        ['Indicators', r.indicators.map((i) => ({ key: `i${i.id}`, text: i.value, note: i.type, to: `/threats/${i.id}` }))],
      ]
    : []
  const first = groups.flatMap(([, items]) => items)[0]
  const asn = /^as\d+$/i.test(asked) && !r?.networks.length ? asked.slice(2) : null
  return (
    <Dialog open={open} onClose={onClose} title="Search">
      <form onSubmit={(e) => { e.preventDefault(); if (first) go(first.to); else if (asn) go(`/bgp/asn/${asn}`) }}>
        <Input autoFocus type="search" value={term} onChange={(e) => setTerm(e.target.value)} placeholder="CVE, address, domain, AS3333, 193.0.0.0/21" aria-label="Search" maxLength={200} />
      </form>
      <div className="mt-3 space-y-3">
        {groups.filter(([, items]) => items.length).map(([name, items]) => (
          <div key={name}>
            <p className="mb-1 text-xs text-muted">{name}</p>
            {items.map((i) => (
              <button key={i.key} type="button" onClick={() => go(i.to)} className="flex w-full items-baseline justify-between gap-3 rounded px-2 py-1.5 text-left hover:bg-raised">
                <span className="truncate">{i.text}</span><span className="shrink-0 truncate text-xs text-muted">{i.note}</span>
              </button>
            ))}
          </div>
        ))}
        {asn && <button type="button" className="text-primary hover:underline" onClick={() => go(`/bgp/asn/${asn}`)}>Look up AS{asn}</button>}
        {r && !first && !asn && <p className="text-muted">Nothing found for “{asked}”.</p>}
      </div>
    </Dialog>
  )
}

function LiveState() {
  const { state, running } = useLive()
  const providers = useApi<Provider[]>('/providers')
  const sets = providers.data?.flatMap((p) => p.datasets) ?? []
  const last = sets.map((d) => d.last_success_at).filter((x): x is string => !!x).sort().at(-1)
  const failing = sets.filter((d) => d.status === 'error').length
  const text = state === 'open' ? 'Connected. New data appears as soon as it is collected.' : 'Not connected. Reconnecting automatically. Shown data may be out of date.'
  return (
    <Tip text={text}>
      <Link to="/sources" className="flex items-center gap-2 text-[13px] text-muted hover:text-foreground">
        <span className={cn('size-2 rounded-full', state === 'open' ? 'bg-good' : 'bg-warning')} />
        <span className="hidden sm:inline">
          {state !== 'open' ? 'Reconnecting' : running.size ? `Collecting ${running.size} ${running.size === 1 ? 'dataset' : 'datasets'}` : <>Last collection <Ago at={last} /></>}
          {failing > 0 && <span className="text-critical"> ({failing} failing)</span>}
        </span>
      </Link>
    </Tip>
  )
}

export function Layout({ children }: { children: ReactNode }) {
  const user = useUser()
  const [menu, setMenu] = useState(false)
  const [search, setSearch] = useState(false)
  const { pathname } = useLocation()
  const main = useRef<HTMLElement>(null)
  const logout = useAction(() => api('/auth/logout', 'POST'), [], () => location.assign('/'))
  useEffect(() => {
    setMenu(false)
    window.scrollTo(0, 0)
  }, [pathname])
  useEffect(() => {
    const open = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
        e.preventDefault()
        setSearch(true)
      }
    }
    window.addEventListener('keydown', open)
    return () => window.removeEventListener('keydown', open)
  }, [])
  return (
    <div className="min-h-screen lg:pl-60">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded focus:bg-raised focus:p-2">Skip to content</a>
      {menu && <button type="button" aria-label="Close menu" className="fixed inset-0 z-30 bg-black/60 lg:hidden" onClick={() => setMenu(false)} />}
      <aside className={cn('fixed inset-y-0 left-0 z-30 flex w-60 flex-col border-r bg-sidebar transition-transform lg:visible lg:translate-x-0', !menu && 'invisible -translate-x-full')}>
        <Link to="/" className="flex h-14 items-center gap-2.5 px-4">
          <img src="/icon.svg" alt="" className="size-7" />
          <span className="leading-tight"><span className="block font-semibold tracking-wide">CYBER RADAR</span><span className="block text-[11px] text-muted">Global Cyber Threat Radar</span></span>
        </Link>
        <nav aria-label="Main" className="flex-1 space-y-0.5 overflow-y-auto px-2 py-2">
          {NAV.map(({ to, label, icon: Icon, end }) => (
            <NavLink key={to} to={to} end={end ?? to === '/'} className={({ isActive }) => cn('flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13px] font-medium text-muted hover:bg-raised hover:text-foreground', isActive && 'bg-raised text-foreground')}>
              <Icon className="size-4 shrink-0" />{label}
            </NavLink>
          ))}
        </nav>
        <div className="flex items-center justify-between gap-2 border-t p-3">
          <span className="min-w-0 leading-tight"><span className="block truncate text-[13px]">{user.name || user.email}</span><span className="text-xs text-muted">{words(user.role)}, {user.organization}</span></span>
          <Button size="icon" variant="ghost" aria-label="Sign out" title="Sign out" disabled={logout.isPending} onClick={() => logout.mutate(undefined)}><LogOut /></Button>
        </div>
      </aside>
      <div className="sticky top-0 z-20 flex h-14 items-center gap-3 border-b bg-background/95 px-4 backdrop-blur">
        <Button size="icon" variant="ghost" className="lg:hidden" aria-label={menu ? 'Close menu' : 'Open menu'} onClick={() => setMenu(!menu)}>{menu ? <X /> : <Menu />}</Button>
        <button type="button" onClick={() => setSearch(true)} className="flex h-9 w-full max-w-md items-center gap-2 rounded-md border border-input px-3 text-muted hover:bg-raised">
          <Search className="size-4 shrink-0" /><span className="truncate">Search events, indicators, networks</span><kbd className="ml-auto hidden text-xs whitespace-nowrap sm:inline">Ctrl K</kbd>
        </button>
        <span className="ml-auto"><LiveState /></span>
      </div>
      <main id="main" ref={main} className="mx-auto max-w-[1500px] p-4 md:p-6">{children}</main>
      <SearchDialog open={search} onClose={() => setSearch(false)} />
      <Notices />
    </div>
  )
}
