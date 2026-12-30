export type Level = "high" | "medium" | "low";
export type Role = "viewer" | "analyst" | "admin";
export type CaseStatus = "new" | "investigating" | "monitoring" | "confirmed" | "dismissed" | "resolved";
export type ScanStatus =
  "queued" | "running" | "cancelling" | "completed" | "partial" | "failed" | "cancelled";

export interface Org {
  id: string;
  name: string;
  is_demo: boolean;
  role: Role;
}
export interface Me {
  user: { id: string; email: string; name: string };
  organization: Org;
  organizations: Org[];
  csrf_token: string;
}
export interface OwnedDomain {
  domain: string;
  kind: "official" | "owned";
}
export interface BrandInput {
  name: string;
  primary_domain: string;
  description: string;
  keywords: string[];
  domains: OwnedDomain[];
  monitoring: boolean;
  interval_hours: number;
  use_ct: boolean;
  fetch_pages: boolean;
  techniques: string[] | null;
  tlds: string[] | null;
}
export interface Brand extends BrandInput {
  id: string;
  next_scan_at: string | null;
  created_at: string;
  stats: Record<Level, number> & {
    open_cases: number;
    active_scan: string | null;
    last_scan: { id: string; status: ScanStatus; queued_at: string; finished_at: string | null } | null;
  };
}
export interface Stage {
  key: string;
  label: string;
  done: number;
  total: number | null;
  started_at: string | null;
  finished_at: string | null;
}
export interface Source {
  name: string;
  label: string;
  status: string;
  requests: number;
  failures: number;
  cached: number;
  last_error: string;
  last_used: string;
  skipped: string;
}
export type Counts = Partial<
  Record<"names_checked" | "live" | "new" | "changed" | "inactive" | Level, number>
>;
export interface Scan {
  id: string;
  brand: { id: string; name: string; primary_domain: string };
  status: ScanStatus;
  trigger: string;
  requested_by: string | null;
  retry_of: string | null;
  options: { use_ct?: boolean; fetch_pages?: boolean };
  stage: string;
  stages: Stage[];
  attempts: number;
  queued_at: string;
  started_at: string | null;
  finished_at: string | null;
  error: string;
  warnings: string[];
  sources: Source[];
  counts: Counts;
  previous_scan_id?: string | null;
}
export interface ScanFinding {
  domain: string;
  displayed_as: string;
  score: number;
  level: Level;
  confidence: Level;
  technique: string;
  source: string;
  new: boolean;
  registered_days_ago: number | null;
  page_title: string | null;
}
export interface DomainRow {
  id: string;
  domain: string;
  unicode: string;
  brand: { id: string; name: string };
  official_domain: string;
  score: number;
  level: Level;
  confidence: Level;
  technique: string;
  source: string;
  registered_at: string | null;
  certificate_at: string | null;
  active: boolean;
  dns_status: string;
  first_seen: string;
  last_seen: string;
  status: CaseStatus;
  assignee: { id: string; name: string } | null;
}
export interface Page<T> {
  total: number;
  page: number;
  size: number;
  items: T[];
}
export interface Contribution {
  key: string;
  category: string;
  category_label: string;
  kind: "observed" | "inferred";
  points: number;
  label: string;
  explanation: string;
}
export interface Website {
  url: string;
  status: number;
  title: string;
  server: string;
  content_type: string;
  redirects: { url: string; status: number }[];
  text_similarity: number;
  structure_similarity: number;
  password_fields: number;
  asks_for_card: boolean;
  asks_for_code: boolean;
  forms: { host: string; method: string; has_password: boolean; insecure: boolean }[];
  external_hosts: string[];
  icon_url: string;
  icon_hash: string;
  hidden_frames: number;
  refresh_url: string;
  obfuscated_script: boolean;
  noindex: boolean;
  parked: boolean;
  truncated: boolean;
}
export interface Certificate {
  source: "log" | "site";
  issuer: string;
  subject: string;
  serial: string;
  not_before: string | null;
  not_after: string | null;
  names: string[];
  valid: boolean | null;
  error: string;
}
export interface Observation {
  id: string;
  scan_id: string | null;
  observed_at: string;
  dns_status: string;
  dns: Record<string, string[]>;
  registration: {
    found: boolean;
    registered: string;
    updated: string;
    expires: string;
    registrar: string;
    statuses: string[];
    nameservers: string[];
    source: string;
  } | null;
  registration_error: string;
  page_checked: boolean;
  page_error: string;
  website: Website | null;
  reputation: {
    known: boolean;
    malicious?: number;
    suspicious?: number;
    harmless?: number;
    undetected?: number;
    checked_at: string;
  } | null;
  certificates: Certificate[];
  risk: {
    score: number;
    level: Level;
    confidence: Level;
    confidence_value: number;
    checks: { name: string; weight: number; done: boolean; note: string }[];
    scoring_version: string;
    contributions: Contribution[];
  };
}
export type Json = Record<string, unknown> | null;
export interface TimelineEvent {
  id: number;
  at: string;
  kind: string;
  before: Json;
  after: Json;
  scan_id?: string | null;
  user: string | null;
}
export interface DomainCase extends DomainRow {
  registrable: string;
  technique_detail: string;
  idn: {
    is_idn: boolean;
    scripts: string[];
    mixed_scripts: boolean;
    confusables: { character: string; code_point: string; name: string; looks_like: string }[];
    reads_as: string;
  };
  observation: Observation | null;
  recommendations: string[];
  history: { id: string; observed_at: string; scan_id: string | null; score: number; level: Level }[];
  timeline: TimelineEvent[];
  notes: { id: string; body: string; created_at: string; author: string; can_delete: boolean }[];
}
export interface Overview {
  totals: Record<
    | "brands"
    | "monitored"
    | "domains"
    | "active"
    | Level
    | "new_this_week"
    | "needs_investigation"
    | "active_scans",
    number
  >;
  activity: ({ date: string } & Record<Level, number>)[];
  techniques: { technique: string; count: number }[];
  suspicious: DomainRow[];
  scans: Scan[];
  events: (TimelineEvent & { domain: { id: string; name: string } })[];
}
export interface Meta {
  stages: Record<string, string>;
  lure_words: string[];
  tlds: string[];
  scoring: { version: string; techniques: Record<string, { family: string; description: string }> };
  sources: { virustotal: boolean };
}
export interface Member {
  user_id: string;
  name: string;
  role: Role;
  joined_at: string;
  email?: string;
  last_login_at?: string | null;
}
export interface Change {
  domain: string;
  change: string;
  before: Json;
  after: Json;
}
export interface Comparison {
  older: { id: string; finished_at: string; counts: Counts; status: ScanStatus };
  newer: Comparison["older"];
  labels: Record<string, string>;
  changes: Change[];
  counts: Record<string, number>;
  unknown: string[];
  unchanged: number;
}
