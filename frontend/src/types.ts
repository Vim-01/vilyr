export const UNCHANGED_SENTINEL = '__UNCHANGED__';

export type EngineKind = 'xray_core' | 'xray_rust';
export type CoreStatus = 'stopped' | 'starting' | 'running' | 'safe_mode';
export type TproxyMode = 'auto' | 'redirect' | 'tproxy';
export type RoutingPreset = 'selective_refilter' | 'all_proxy' | 'bypass_ru' | 'direct_only';
export type DeviceMode = 'default' | 'proxy_all' | 'direct_all';
export type RuleAction = 'proxy' | 'direct' | 'block';
export type RuleKind = 'domain_suffix' | 'domain_exact' | 'cidr';
export type ProtocolKind = 'vless' | 'hysteria2';
export type TransportKind = 'raw' | 'xhttp' | 'ws' | 'grpc';
export type XhttpMode = 'auto' | 'stream-one' | 'packet-up' | 'stream-up';
export type GuardrailSeverity = 'info' | 'warning' | 'critical';
export type ThemeMode = 'auto' | 'light' | 'dark';
export type ThemeSeed = 'system' | 'ocean' | 'indigo' | 'sage' | 'terracotta' | 'iris' | 'amber';
export type Language = 'ru' | 'en';
export type AppTab = 'overview' | 'nodes' | 'routing' | 'engine' | 'diagnostics';

export interface XmuxSettings {
  maxConcurrency?: string;
  maxConnections?: string;
  cMaxReuseTimes?: string;
  hMaxRequestTimes?: string;
  hMaxReusableSecs?: string;
  hKeepAlivePeriod?: number;
}

export interface DownloadSettings {
  address: string;
  port: number;
  network?: string;
  security?: string;
  path?: string;
  host?: string;
  sni?: string;
  fingerprint?: string;
  publicKey?: string;
  shortId?: string;
}

export interface XhttpExtra {
  headers?: Record<string, string>;
  xPaddingBytes?: string;
  xPaddingObfsMode?: boolean;
  xPaddingHeader?: string;
  xPaddingKey?: string;
  xPaddingMethod?: string;
  xPaddingPlacement?: string;
  uplinkDataPlacement?: string;
  uplinkDataKey?: string;
  uplinkDataHeader?: string;
  uplinkChunkSize?: number;
  noGRPCHeader?: boolean;
  noSSEHeader?: boolean;
  scMaxEachPostBytes?: number;
  scMinPostsIntervalMs?: number;
  scMaxBufferedPosts?: number;
  scStreamUpServerSecs?: string;
  xmux?: XmuxSettings;
  downloadSettings?: DownloadSettings;
}

export interface TlsSettings {
  security: string;
  sni: string;
  fingerprint: string;
  alpn: string[];
  public_key?: string;
  short_id?: string;
  spider_x?: string;
  flow?: string;
  allow_insecure: boolean;
  pq_mldsa65_verify?: string;
  pin_sha256?: string;
}

export interface GuardrailWarning {
  code: string;
  severity: GuardrailSeverity;
  message: string;
  recommendation?: string;
}

export interface NodeConfig {
  id: string;
  name: string;
  protocol: ProtocolKind;
  address: string;
  port: number;
  secret: string;
  transport: TransportKind;
  xhttp_mode?: XhttpMode;
  path?: string;
  host?: string;
  xhttp_extra?: XhttpExtra;
  tls: TlsSettings;
  hy2_obfs?: string;
  hy2_obfs_password?: string;
  hy2_up_mbps?: number;
  hy2_down_mbps?: number;
  subscription_id?: string;
  latency_ms?: number;
  last_probe_ok?: boolean;
  last_probe_error?: string;
  guardrail_warnings: GuardrailWarning[];
}

export interface ParseOutcome {
  nodes: NodeConfig[];
  skipped_lines: number;
  errors: string[];
}

export interface SubscriptionConfig {
  id: string;
  name: string;
  url: string;
  last_sync_ts?: number;
  last_error?: string;
  node_count: number;
  auto_sync_hours: number;
}

export interface CustomRule {
  id: string;
  kind: RuleKind;
  pattern: string;
  action: RuleAction;
  comment?: string;
}

export interface DeviceRule {
  mac: string;
  name?: string;
  ip?: string;
  mode: DeviceMode;
}

export interface RoutingConfig {
  preset: RoutingPreset;
  refilter_domains_url: string;
  refilter_cidr_url: string;
  refilter_last_sync_ts?: number;
  refilter_domain_count: number;
  refilter_cidr_count: number;
  refilter_auto_sync_hours?: number;
  custom_rules: CustomRule[];
  devices: Record<string, DeviceRule>;
}

export interface LanDevice {
  mac: string;
  ip: string;
  hostname?: string;
  online: boolean;
}

export interface EngineTuning {
  engine: EngineKind;
  xray_bin_path: string;
  xray_rust_bin_path: string;
  go_mem_limit_mib: number;
  go_gc_percent: number;
  go_max_procs: number;
  buffer_size_kib: number;
  socks_port: number;
  redir_port: number;
  dns_listen_port: number;
  upstream_dns: string;
  upstream_dns_fallback: string;
  tproxy_mode: TproxyMode;
  low_ram_sysctl: boolean;
  block_client_doh_dot: boolean;
}

export interface AccessSettings {
  listen_addr: string;
  lan_cidr: string;
  ui_language: string;
  theme_seed: string;
  theme_mode: string;
}

export interface SessionStatusView {
  initialized: boolean;
  authenticated: boolean;
  username?: string;
  csrf_token?: string;
}

export interface SupervisorSnapshot {
  status: CoreStatus;
  active_engine: EngineKind;
  pid?: number;
  uptime_secs?: number;
  crash_count_60s: number;
  last_error?: string;
}

export interface RollbackStatusView {
  pending: boolean;
  remaining_secs: number;
  reason?: string;
}

export interface KernelCapabilitiesView {
  backend: 'nftables' | 'iptables';
  has_nft_core: boolean;
  has_nft_redir: boolean;
  has_nft_tproxy: boolean;
  has_nft_socket: boolean;
  has_nft_fib: boolean;
  has_iptables: boolean;
  has_ipset: boolean;
  has_xt_tproxy: boolean;
  has_xt_socket: boolean;
  has_xt_addrtype: boolean;
}

export interface StatusResponse {
  bypass_enabled: boolean;
  active_node_id?: string;
  active_node?: NodeConfig;
  supervisor: SupervisorSnapshot;
  rollback: RollbackStatusView;
  effective_tproxy_mode: TproxyMode;
  kernel_caps: KernelCapabilitiesView;
  access: AccessSettings;
}

export interface NodesListResponse {
  active_node_id?: string;
  nodes: NodeConfig[];
  subscriptions: SubscriptionConfig[];
}

export interface RoutingViewResponse {
  routing: RoutingConfig;
  discovered_devices: LanDevice[];
}

export interface TraceStage {
  stage: string;
  matched: boolean;
  detail: string;
}

export interface RouteTraceResult {
  query: string;
  decision: RuleAction;
  matched_rule?: string;
  stages: TraceStage[];
  duration_us: number;
}

export interface EngineViewResponse {
  tuning: EngineTuning;
  supervisor: SupervisorSnapshot;
  effective_tproxy_mode: TproxyMode;
  kernel_caps: KernelCapabilitiesView;
  available_binaries: {
    xray_core_exists: boolean;
    xray_rust_exists: boolean;
  };
}

export interface SysctlState {
  tcp_rmem: string;
  tcp_wmem: string;
  low_ram_active: boolean;
  original_tcp_rmem?: string;
  original_tcp_wmem?: string;
}

export interface SnapshotMeta {
  id: string;
  created_ts: number;
  size_bytes: number;
  label?: string;
}

export interface SystemTelemetry {
  mem_total_kib: number;
  mem_available_kib: number;
  mem_free_kib: number;
  vilyrd_rss_kib: number;
  core_rss_kib: number;
  conntrack_count: number;
  conntrack_max: number;
  tcp_inuse: number;
  soc_temp_mc?: number;
  flash_free_kib: number;
  flash_total_kib: number;
  loadavg_1m: string;
  uptime_secs: number;
  swap_total_kib?: number;
  swap_used_kib?: number;
  slab_kib?: number;
  cpu_usage_pct?: number;
  cpu_softirq_pct?: number;
  loadavg_5m?: string;
  loadavg_15m?: string;
  wan_iface?: string;
  wan_rx_kbps?: number;
  wan_tx_kbps?: number;
  wan_rx_pps?: number;
  wan_tx_pps?: number;
  sockets_used?: number;
  tcp_time_wait?: number;
  tcp_orphan?: number;
  udp_inuse?: number;
  vilyrd_fds?: number;
  core_fds?: number;
}

export type TelemetryWindowKey = 'live' | 'm1' | 'm5' | 'm15' | 'all_avg' | 'peak';

export interface TelemetryWindowStats {
  cpu_usage_pct: number;
  cpu_softirq_pct: number;
  mem_available_kib: number;
  mem_used_kib: number;
  vilyrd_rss_kib: number;
  core_rss_kib: number;
  swap_used_kib: number;
  conntrack_count: number;
  sockets_used: number;
  core_fds: number;
  vilyrd_fds: number;
  wan_rx_kbps: number;
  wan_tx_kbps: number;
  wan_rx_pps: number;
  wan_tx_pps: number;
  soc_temp_mc?: number;
}

export interface TelemetryPoint {
  cpu_pct: number;
  softirq_pct: number;
  mem_used_pct: number;
  wan_rx_kbps: number;
  wan_tx_kbps: number;
  conntrack: number;
}

export interface TelemetrySummary {
  live: SystemTelemetry;
  sample_count: number;
  m1: TelemetryWindowStats;
  m5: TelemetryWindowStats;
  m15: TelemetryWindowStats;
  all_avg: TelemetryWindowStats;
  peak: TelemetryWindowStats;
  series_1m?: TelemetryPoint[];
  series_15m?: TelemetryPoint[];
}

export interface ProxyProbeResult {
  ok: boolean;
  target: string;
  http_status?: number;
  ttfb_ms: number;
  total_ms: number;
  bytes_read: number;
  speed_mbps: number;
  error?: string;
}

export interface ActivationProbeReport {
  ok: boolean;
  checks: ProxyProbeResult[];
  summary_ttfb_ms: number;
  summary_bytes: number;
  summary_speed_mbps: number;
  error?: string;
}

export interface SelfCheckItem {
  name: string;
  ok: boolean;
  detail: string;
}

export interface SelfCheckReport {
  all_ok: boolean;
  checks: SelfCheckItem[];
}
