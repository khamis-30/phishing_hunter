import { useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Failure } from '@/components/common'
import { Button, Card, Field, Input } from '@/components/ui'
import { api, useAction } from '@/lib/api'
import type { User } from '@/lib/types'

export function Login() {
  const client = useQueryClient()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const login = useAction<void, User>(() => api('/auth/login', 'POST', { email, password }), [], (user) => {
    // Drop another user's cached data. The session query itself stays: the screen is watching it.
    client.removeQueries({ predicate: (q) => q.queryKey[0] !== 'auth' })
    client.setQueryData(['auth', '/auth/me'], user)
  })
  return (
    <main className="flex min-h-screen items-center justify-center p-4">
      <div className="w-full max-w-sm">
        <div className="mb-6 flex items-center gap-3">
          <img src="/icon.svg" alt="" className="size-11" />
          <div><h1 className="text-lg font-semibold tracking-wide">GLOBAL CYBER THREAT RADAR</h1><p className="text-[13px] text-muted">Global Visibility. Real-Time Intelligence. Cyber Threat Awareness.</p></div>
        </div>
        <Card className="p-5">
          <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); login.mutate() }}>
            <Field label="Email"><Input type="email" autoComplete="username" required autoFocus value={email} onChange={(e) => setEmail(e.target.value)} /></Field>
            <Field label="Password"><Input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} /></Field>
            {login.error && <div className="-mx-4"><Failure error={login.error} /></div>}
            <Button type="submit" className="w-full" disabled={login.isPending}>{login.isPending ? 'Signing in' : 'Sign in'}</Button>
          </form>
        </Card>
      </div>
    </main>
  )
}
