export type ThreatSeverity = "High" | "Medium" | "Low";

export type ThreatType =
  | "Ransomware"
  | "Spyware"
  | "Phishing"
  | "Malware"
  | "Zero-Day"
  | "CVE"
  | "Data Breach"
  | "Informational";

export type FeedMode = "live" | "offline_sample";

export type NavTab =
  | "overview"
  | "feed"
  | "campaigns"
  | "ioc-explorer"
  | "alerts"
  | "bookmarks"
  | "analytics"
  | "about";

export interface ThreatAlert {
  id: number;
  external_id: string;
  title: string;
  summary: string;
  url: string;
  source: string;
  threat_type: ThreatType | string;
  severity: ThreatSeverity | string;
  matched_keyword: string;
  classification_reason: string;
  severity_keyword: string;
  severity_reason: string;
  recommended_triage?: string;
  is_bookmarked: boolean;
  is_sample: boolean;
  published_at: string;
  created_at: string;
}

export interface ThreatListResponse {
  items: ThreatAlert[];
  total: number;
  page: number;
  page_size: number;
  mode: FeedMode | string;
}

export interface SyncStatusResponse {
  mode: FeedMode | string;
  last_synced_at: string;
  feeds_attempted: number;
  feeds_succeeded: number;
  total_ingested: number;
  status_message: string;
  new_alerts: number;
}

export interface BookmarkToggleResponse {
  id: number;
  is_bookmarked: boolean;
  message: string;
}

export interface ChartDatum {
  name: string;
  value: number;
  color: string;
}

export interface DailyTrendPoint {
  date: string;
  label: string;
  total: number;
  high: number;
  medium: number;
  low: number;
}

export interface SourceCount {
  name: string;
  value: number;
}

export interface AnalyticsResponse {
  total_threats: number;
  high_risk: number;
  medium_risk: number;
  low_risk: number;
  bookmarked: number;
  active_sources: number;
  mode: FeedMode | string;
  last_synced_at: string | null;
  by_type: ChartDatum[];
  by_severity: ChartDatum[];
  trend_7d: DailyTrendPoint[];
  top_sources: SourceCount[];
}

export interface ThreatFilters {
  q: string;
  severity: string;
  threat_type: string;
  source: string;
  sort: "newest" | "oldest" | "severity";
  bookmarked_only?: boolean;
}

export interface UserProfile {
  id: number;
  email: string;
  username: string;
  role: string;
  created_at: string;
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  user: UserProfile;
}

export interface AssistantReferencedAlert {
  id: number;
  title: string;
  threat_type: string;
  severity: string;
  source: string;
}

export interface AssistantChatMessage {
  role: "user" | "assistant";
  content: string;
  image_preview?: string;
  image_previews?: string[];
  engine?: "gemini" | "local_intel";
  referenced_alerts?: AssistantReferencedAlert[];
}

export interface AssistantChatResponse {
  reply: string;
  engine: "gemini" | "local_intel";
  model: string;
  referenced_alerts: AssistantReferencedAlert[];
}

export interface AssistantStatusResponse {
  gemini_enabled: boolean;
  model: string;
}

export interface MitreTactic {
  id: string;
  name: string;
}

export interface MitreTechnique {
  id: string;
  name: string;
  reason: string;
}

export interface MitreSigmaResponse {
  engine: "gemini" | "local_fallback";
  mitre_tactics: MitreTactic[];
  mitre_techniques: MitreTechnique[];
  sigma_rule: string;
  kql_query: string;
  analyst_note: string;
}

export type AlertRuleChannel = "in_app" | "webhook" | "email";

export interface AlertRule {
  id: number;
  name: string;
  keyword: string;
  min_severity: ThreatSeverity | string;
  threat_type: string;
  match_my_stack: boolean;
  channel: AlertRuleChannel;
  webhook_url: string;
  email_address: string;
  is_active: boolean;
  match_count: number;
  last_triggered_at: string | null;
  created_at: string;
}

export interface AlertRuleInput {
  name: string;
  keyword: string;
  min_severity: ThreatSeverity | string;
  threat_type: string;
  match_my_stack: boolean;
  channel: AlertRuleChannel;
  webhook_url: string;
  email_address: string;
  is_active: boolean;
}

export interface AlertNotification {
  id: number;
  rule_id: number;
  threat_id: number;
  rule_name: string;
  threat_title: string;
  severity: string;
  threat_type: string;
  source: string;
  matched_reason: string;
  channel: AlertRuleChannel | string;
  delivery_status: string;
  is_read: boolean;
  created_at: string;
}

export interface AlertNotificationsResponse {
  items: AlertNotification[];
  unread_count: number;
}

export interface CisaKevEntry {
  cve_id: string;
  vendor_project: string;
  product: string;
  vulnerability_name: string;
  date_added: string;
  due_date: string;
  short_description: string;
  required_action: string;
  known_ransomware_campaign_use: string;
}

export interface CveEnrichmentResponse {
  cve_id: string;
  in_cisa_kev: boolean;
  kev_catalog_available: boolean;
  kev: CisaKevEntry | null;
  epss_score: number | null;
  epss_percentile: number | null;
  epss_date: string | null;
  nvd_url: string;
}
