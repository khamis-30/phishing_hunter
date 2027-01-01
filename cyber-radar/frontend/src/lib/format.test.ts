import { describe, expect, it } from 'vitest'
import { query } from './api'
import { ago, defang, duration, when, words } from './format'

describe('format', () => {
  it('shows only a date when the source gave only a date', () => {
    expect(when('2026-12-31T00:00:00Z')).toBe('31 Dec 2026')
    expect(when('2026-12-31T14:05:00Z')).toBe('31 Dec 2026, 14:05 UTC')
  })
  it('describes ages', () => {
    const now = Date.parse('2027-01-01T12:00:00Z')
    expect(ago('2027-01-01T11:30:00Z', now)).toBe('30 min ago')
    expect(ago(null)).toBe('never')
    expect(duration(7200)).toBe('2 h')
  })
  it('makes indicators unclickable', () => {
    expect(defang('url', 'http://a.test/x')).toBe('hxxp://a[.]test/x')
    expect(defang('ipv6', '2001:db8::1')).toBe('2001:db8::1')
  })
  it('keeps acronyms readable', () => expect(words('bgp_origin_change')).toBe('BGP origin change'))
  it('builds queries without empty values', () => expect(query({ a: '', b: ['x', 'y'], c: 0 })).toBe('?b=x&b=y&c=0'))
})
