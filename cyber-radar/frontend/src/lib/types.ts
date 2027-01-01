export type Category =
  | 'traffic_anomaly' | 'outage' | 'bgp_hijack' | 'bgp_leak' | 'bgp_origin_change'
  | 'statistical_anomaly' | 'exploited_vulnerability' | 'advisory' | 'threat_report'
export type Assertion = 'confirmed' | 'provider_reported' | 'detected_anomaly' | 'indicator' | 'unverified'
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type LocationRole = 'affected' | 'origin_infrastructure' | 'targeted'
export type Role = 'viewer' | 'analyst' | 'admin'

export interface User {
  id: number; email: string; name: string; role: Role; is_active: boolean
  organization: string; created_at: string; last_login_at: string | null
}
export interface EventLocation { country: string; name: string; role: LocationRole; method: string; confidence: string }
export interface EventAsn { asn: number; name: string; country: string | null; role: string }
export interface Bgp {
  kind: string; prefixes: string[]; expected_origins: number[]; observed_origins: number[]
  peer_count: number | null; message_count: number | null; prefix_count: number | null; rpki: Record<string, unknown>
}
export interface IntelEvent {
  id: string; external_id: string; provider: string; provider_name: string; dataset: string
  category: Category; assertion: Assertion; verification: string; title: string; severity: Severity
  confidence: number | null; started_at: string; ended_at: string | null; is_ongoing: boolean; is_historical: boolean
  first_observed_at: string; last_observed_at: string; source_url: string
  locations: EventLocation[]; asns: EventAsn[]; bgp: Bgp | null
  outage: { cause: string; type: string; scope: string } | null
  investigation?: { status: string; needs_review: boolean; updated_at?: string; updated_by?: string } | null
}
export interface Page<T> { total: number; items: T[] }
export interface Note { id: number; author: string; body: string; created_at: string; can_delete: boolean }
export interface Series {
  key: string; title: string; unit: string; normalization: string; interval_seconds: number
  provider: string; source_url: string; updated_at: string; points: { at: string; value: number }[]
}
export interface Breakdown {
  dimension: string; direction: string; unit: string; window_start: string; window_end: string
  provider: string; collected_at: string; rows: { key: string; label: string; value: number }[]
}
export interface Finding {
  id: number; event_id: string | null; at: string; method: string; baseline: number; observed: number; difference: number
  score: number; threshold: number; sample_size: number; confidence: string; explanation: string
  series_key: string; series_title: string; provider: string; unit: string
}
export interface Health {
  provider: string; dataset: string; label: string; timeliness: 'live' | 'near_real_time' | 'periodic'
  interval_seconds: number; status: string; stale: boolean; last_attempt_at: string | null
  last_success_at: string | null; data_as_of: string | null; last_error: string
  consecutive_failures: number; records_last_run: number
}
export interface Provider {
  id: string; name: string; description: string; homepage: string; attribution: string; limitations: string
  credential_env: string | null; state: string; internal: boolean
  counts: { events: number; indicators: number }; datasets: Health[]
}
export interface Run {
  id: number; provider: string; dataset: string; started_at: string; finished_at: string | null; status: string
  fetched: number; created: number; updated: number; rejected: number; error: string
}
export interface Indicator {
  id: number; type: string; value: string; first_observed: string; last_observed: string; source_count: number
  assessment: 'reported' | 'corroborated'; confidence: number; confidence_basis: string; country: string | null
  geo_method: string; asn: number | null; asn_name: string; network: string | null
}
export interface CountryCount {
  country: string; name: string; events: number; affected: number; origin_infrastructure: number; targeted: number
}
export type TimelineRow = { at: string } & Partial<Record<Category, number>>
export interface Overview {
  days: number; generated_at: string; last_success_at: string | null
  totals: Record<
    'reported_events' | 'platform_findings' | 'active_anomalies' | 'ongoing_outages' | 'outages' | 'bgp_anomalies'
    | 'indicators' | 'corroborated_indicators', number>
  by_category: Partial<Record<Category, number>>; by_assertion: Partial<Record<Assertion, number>>
  by_severity: Partial<Record<Severity, number>>; by_provider: Record<string, number>
  timeline: TimelineRow[]; history: TimelineRow[]; countries: CountryCount[]
  layer3_protocols: Breakdown | null; layer3_vectors: Breakdown | null
  layer3_series: Series | null; layer7_series: Series | null; recent: IntelEvent[]; health: Health[]
}
export interface MapData {
  events: IntelEvent[]; located: number; shown: number; without_location: number; countries: CountryCount[]
  indicator_countries: { country: string; name: string; indicators: number }[]
  reference_points: Record<string, [number, number]>
}
export interface Attacks {
  layer: string; series: Series | null; breakdowns: Record<string, Breakdown | null>
  origins: Breakdown | null; targets: Breakdown | null; health: Health
}
export interface BgpUpdate {
  id: number; at: string; kind: 'A' | 'W'; prefix: string; origin_asn: number | null; path: number[]
  peer_asn: number; peer_ip: string; collector: string
}
export interface Watch {
  id: number; kind: 'prefix' | 'asn'; value: string; label: string; origins: number[]; rpki_status: string | null
  rpki_checked_at: string | null; updates_24h: number | null; last_update_at: string | null
}
export interface EventDetail extends IntelEvent {
  description: string; references: string[]; attributes: Record<string, unknown>
  severity_basis: string; confidence_basis: string; provider_attribution: string; provider_limitations: string
  observations: {
    observed_at: string; changes: Record<string, [unknown, unknown]>; content_hash: string
    raw: { url: string; sha256: string; fetched_at: string } | null
  }[]
  indicators: Indicator[]
  analysis: {
    correlations: {
      rule: string; rule_text: string; reason: string; evidence: Record<string, unknown>
      sources: string[]; confidence: number; event: IntelEvent
    }[]
    findings: Finding[]; series: Series | null
  }
  investigation: { status: string; needs_review: boolean; updated_at: string; updated_by: string }
  notes: Note[]; raw_retention_days: number
}
