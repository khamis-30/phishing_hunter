import type { Assertion, Category, Severity } from './types'

export const CATEGORY: Record<Category, string> = {
  traffic_anomaly: 'Traffic anomaly',
  outage: 'Internet outage',
  bgp_hijack: 'Possible BGP hijack',
  bgp_leak: 'BGP route leak',
  bgp_origin_change: 'BGP origin change',
  statistical_anomaly: 'Statistical anomaly',
  exploited_vulnerability: 'Exploited vulnerability',
  advisory: 'Security advisory',
  threat_report: 'Threat report',
}

/** Chart colors follow the category everywhere. Findings made by this platform share one color. */
export const CATEGORY_COLOR: Record<Category, string> = {
  traffic_anomaly: '#338ced',
  outage: '#e76624',
  bgp_hijack: '#00a888',
  bgp_leak: '#d28e05',
  threat_report: '#e24d8b',
  exploited_vulnerability: '#0aac23',
  advisory: '#9887ef',
  bgp_origin_change: '#eb6263',
  statistical_anomaly: '#eb6263',
}

export const ASSERTION: Record<Assertion, { label: string; help: string }> = {
  confirmed: { label: 'Confirmed', help: 'The source states this as an established fact.' },
  provider_reported: { label: 'Provider reported', help: 'A provider published this. This platform did not check it.' },
  detected_anomaly: { label: 'Detected anomaly', help: 'Calculated by this platform from source data. Not evidence of an attack.' },
  indicator: { label: 'Indicator', help: 'Shared threat intelligence. A lead to investigate, not a verdict.' },
  unverified: { label: 'Unverified', help: 'Detected automatically and not checked, or reported with low confidence.' },
}

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

const ACRONYMS: Record<string, string> = {
  bgp: 'BGP', rpki: 'RPKI', http: 'HTTP', dns: 'DNS', ip: 'IP', cve: 'CVE', cves: 'CVEs', tlp: 'TLP', asn: 'ASN', cvss: 'CVSS',
  cwes: 'CWEs', ids: 'IDs', url: 'URL', id: 'ID',
}

export function words(value: string): string {
  const parts = value.replaceAll('_', ' ').split(' ').map((w) => ACRONYMS[w.toLowerCase()] ?? w.toLowerCase())
  const text = parts.join(' ')
  return text.charAt(0).toUpperCase() + text.slice(1)
}

const dateTime = new Intl.DateTimeFormat('en-GB', {
  timeZone: 'UTC', year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false,
})
const dateOnly = new Intl.DateTimeFormat('en-GB', { timeZone: 'UTC', year: 'numeric', month: 'short', day: '2-digit' })

export const utc = (value: string | null | undefined) => (value ? `${dateTime.format(new Date(value))} UTC` : 'Never')
export const day = (value: string) => dateOnly.format(new Date(value))

/** A source that gives only a date is stored as midnight, and showing 00:00 would claim more than we know. */
export const when = (value: string) => (/T00:00:00(\.0+)?(Z|\+00:00)$/.test(value) ? day(value) : utc(value))

export function duration(seconds: number): string {
  if (seconds < 90) return `${Math.round(seconds)} sec`
  if (seconds < 5400) return `${Math.round(seconds / 60)} min`
  if (seconds < 129_600) return `${Math.round(seconds / 3600)} h`
  return `${Math.round(seconds / 86_400)} days`
}

export function ago(value: string | null | undefined, now = Date.now()): string {
  if (!value) return 'never'
  const seconds = (now - new Date(value).getTime()) / 1000
  if (seconds < 0) return `in ${duration(-seconds)}`
  return seconds < 10 ? 'just now' : `${duration(seconds)} ago`
}

export const number = (value: number) => value.toLocaleString('en-US')
export const compact = (value: number) =>
  Math.abs(value) >= 10_000
    ? value.toLocaleString('en-US', { notation: 'compact', maximumFractionDigits: 1 })
    : value.toLocaleString('en-US', { maximumFractionDigits: 2 })

/** Written so that it cannot be clicked or auto-linked by mistake. */
export function defang(type: string, value: string): string {
  if (type === 'url') return value.replace(/^http/, 'hxxp').replaceAll('.', '[.]')
  return type === 'domain' || type === 'ipv4' ? value.replaceAll('.', '[.]') : value
}

export const TIMELINESS = { live: 'Live stream', near_real_time: 'Near real time', periodic: 'Periodic' } as const

const regions = new Intl.DisplayNames('en', { type: 'region', fallback: 'code' })
export function country(code: string): string {
  try {
    return regions.of(code) ?? code
  } catch {
    return code
  }
}
