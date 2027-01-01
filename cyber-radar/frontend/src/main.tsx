import '@fontsource/ibm-plex-sans/latin-400.css'
import '@fontsource/ibm-plex-sans/latin-500.css'
import '@fontsource/ibm-plex-sans/latin-600.css'
import '@fontsource/ibm-plex-mono/latin-400.css'
import './index.css'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { Component, lazy, StrictMode, Suspense, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Route, Routes } from 'react-router'
import { Failure, Loading } from '@/components/common'
import { Layout } from '@/components/layout'
import { Button, TipProvider } from '@/components/ui'
import { ApiError } from '@/lib/api'
import { LiveProvider, SessionProvider, useSession } from '@/lib/session'
import { Login } from '@/pages/login'

const Overview = lazy(() => import('@/pages/overview'))
const ThreatMap = lazy(() => import('@/pages/map'))
const Attacks = lazy(() => import('@/pages/attacks'))
const Layer = lazy(() => import('@/pages/layer'))
const Bgp = lazy(() => import('@/pages/bgp'))
const AsnPage = lazy(() => import('@/pages/network').then((m) => ({ default: m.AsnPage })))
const PrefixPage = lazy(() => import('@/pages/network').then((m) => ({ default: m.PrefixPage })))
const Outages = lazy(() => import('@/pages/outages'))
const Threats = lazy(() => import('@/pages/threats'))
const IndicatorPage = lazy(() => import('@/pages/indicator'))
const Investigation = lazy(() => import('@/pages/investigation'))
const EventPage = lazy(() => import('@/pages/event'))
const Reports = lazy(() => import('@/pages/reports'))
const Sources = lazy(() => import('@/pages/sources'))
const Settings = lazy(() => import('@/pages/settings'))

const client = new QueryClient({
  defaultOptions: { queries: { staleTime: 15_000, retry: (n, e) => n < 2 && !(e instanceof ApiError && e.status >= 400 && e.status < 500) } },
})

class Boundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  override state = { failed: false }
  static getDerivedStateFromError = () => ({ failed: true })
  override render() {
    if (!this.state.failed) return this.props.children
    return (
      <main className="mx-auto max-w-md p-8 text-center">
        <h1 className="text-lg font-semibold">This page stopped working</h1>
        <p className="mt-1 mb-4 text-muted">Reload to try again. Your data is safe on the server.</p>
        <Button onClick={() => location.reload()}>Reload</Button>
      </main>
    )
  }
}

function App() {
  const { user, loading, failure } = useSession()
  if (failure) return <main className="mx-auto max-w-lg p-8"><Failure error={failure} retry={() => location.reload()} /></main>
  if (loading) return <Loading className="min-h-screen" />
  if (!user) return <Login />
  return (
    <SessionProvider value={user}>
      <LiveProvider>
        <Layout>
          <Suspense fallback={<Loading className="min-h-96" />}>
            <Routes>
              <Route index element={<Overview />} />
              <Route path="map" element={<ThreatMap />} />
              <Route path="attacks" element={<Attacks />} />
              <Route path="attacks/network" element={<Layer key="l3" layer="layer3" />} />
              <Route path="attacks/application" element={<Layer key="l7" layer="layer7" />} />
              <Route path="bgp" element={<Bgp />} />
              <Route path="bgp/asn/:asn" element={<AsnPage />} />
              <Route path="bgp/prefix" element={<PrefixPage />} />
              <Route path="outages" element={<Outages />} />
              <Route path="threats" element={<Threats />} />
              <Route path="threats/:id" element={<IndicatorPage />} />
              <Route path="investigation" element={<Investigation />} />
              <Route path="events/:id" element={<EventPage />} />
              <Route path="reports" element={<Reports />} />
              <Route path="sources" element={<Sources />} />
              <Route path="settings" element={<Settings />} />
              <Route path="*" element={<p className="py-16 text-center text-muted">There is no page at this address.</p>} />
            </Routes>
          </Suspense>
        </Layout>
      </LiveProvider>
    </SessionProvider>
  )
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Boundary>
      <QueryClientProvider client={client}>
        <TipProvider delayDuration={250}>
          <BrowserRouter><App /></BrowserRouter>
        </TipProvider>
      </QueryClientProvider>
    </Boundary>
  </StrictMode>,
)
