import type {
  AccessSettings,
  ActivationProbeReport,
  CustomRule,
  DeviceMode,
  DeviceRule,
  EngineKind,
  EngineTuning,
  EngineViewResponse,
  NodeConfig,
  NodesListResponse,
  ParseOutcome,
  RollbackStatusView,
  RouteTraceResult,
  RoutingConfig,
  RoutingPreset,
  RoutingViewResponse,
  RuleAction,
  RuleKind,
  SelfCheckReport,
  SessionStatusView,
  SnapshotMeta,
  StatusResponse,
  SubscriptionConfig,
  SupervisorSnapshot,
  SysctlState,
  SystemTelemetry,
  TelemetrySummary,
} from './types';

let csrfToken: string | null = null;
let onUnauthorized: (() => void) | null = null;

export function setCsrfToken(token: string | null | undefined): void {
  csrfToken = token ?? null;
}

export function setUnauthorizedHandler(fn: () => void): void {
  onUnauthorized = fn;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  const isMutating = method !== 'GET' && method !== 'HEAD';
  const hasJsonBody = method === 'POST' || method === 'PUT' || method === 'PATCH';
  if (isMutating && csrfToken) {
    headers['X-CSRF-Token'] = csrfToken;
  }
  if (hasJsonBody) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(`/api/v1${path}`, {
    method,
    credentials: 'same-origin',
    headers,
    body: hasJsonBody ? JSON.stringify(body ?? {}) : undefined,
  });

  const ctype = res.headers.get('content-type') ?? '';
  if (!ctype.includes('application/json')) {
    throw new ApiError(res.status, `Unexpected non-JSON response (${res.status}) from ${path}`);
  }

  const data = await res.json();
  if (!res.ok) {
    if (res.status === 401 && onUnauthorized && path !== '/auth/login' && path !== '/auth/session') {
      onUnauthorized();
    }
    throw new ApiError(res.status, data?.error ?? `HTTP ${res.status}`);
  }
  return data as T;
}

export const api = {
  getSession: () => request<SessionStatusView>('GET', '/auth/session'),
  setup: (username: string, password: string) =>
    request<SessionStatusView>('POST', '/auth/setup', { username, password }),
  login: (username: string, password: string) =>
    request<SessionStatusView>('POST', '/auth/login', { username, password }),
  logout: () => request<{ ok: boolean }>('POST', '/auth/logout', {}),
  changePassword: (current_password: string, new_password: string) =>
    request<{ ok: boolean }>('PUT', '/auth/password', { current_password, new_password }),

  getStatus: () => request<StatusResponse>('GET', '/status'),
  setBypass: (enabled: boolean) => request<{ bypass_enabled: boolean }>('POST', '/bypass', { enabled }),
  confirmActivation: () => request<RollbackStatusView>('POST', '/activation/confirm', {}),
  revertActivation: () => request<{ reverted: boolean }>('POST', '/activation/revert', {}),
  probeActivation: () => request<ActivationProbeReport>('POST', '/activation/probe', {}),
  restartCore: () => request<SupervisorSnapshot>('POST', '/core/restart', {}),

  getNodes: () => request<NodesListResponse>('GET', '/nodes'),
  parseNodes: (raw: string) => request<ParseOutcome>('POST', '/nodes/parse', { raw }),
  importUri: (raw: string) => request<ParseOutcome>('POST', '/nodes/import-uri', { raw }),
  addNode: (node: NodeConfig) => request<NodeConfig>('POST', '/nodes', node),
  updateNode: (id: string, node: NodeConfig) => request<NodeConfig>('PUT', `/nodes/${encodeURIComponent(id)}`, node),
  deleteNode: (id: string) => request<{ deleted: string }>('DELETE', `/nodes/${encodeURIComponent(id)}`),
  probeNode: (id: string) => request<NodeConfig>('POST', `/nodes/${encodeURIComponent(id)}/probe`, {}),
  probeAll: () => request<NodeConfig[]>('POST', '/nodes/probe-all', {}),
  activateNode: (id: string, skip_rollback = false) =>
    request<RollbackStatusView>('POST', `/nodes/${encodeURIComponent(id)}/activate`, { skip_rollback }),

  addSubscription: (name: string, url: string, auto_sync_hours = 24) =>
    request<SubscriptionConfig>('POST', '/subscriptions', { name, url, auto_sync_hours }),
  updateSubscription: (id: string, auto_sync_hours: number, name?: string) =>
    request<SubscriptionConfig>('PUT', `/subscriptions/${encodeURIComponent(id)}`, { name, auto_sync_hours }),
  syncSubscription: (id: string, via_proxy = false) =>
    request<{ synced_nodes: number; parse_errors?: string[] }>('POST', `/subscriptions/${encodeURIComponent(id)}/sync`, { via_proxy }),
  deleteSubscription: (id: string) =>
    request<{ deleted: string }>('DELETE', `/subscriptions/${encodeURIComponent(id)}`),

  getRouting: () => request<RoutingViewResponse>('GET', '/routing'),
  updatePreset: (preset: RoutingPreset) => request<RoutingConfig>('PUT', '/routing/preset', { preset }),
  syncRefilter: (via_proxy = false) =>
    request<RoutingConfig>('POST', '/routing/refilter/sync', { via_proxy }),
  updateRefilterSchedule: (auto_sync_hours: number) =>
    request<RoutingConfig>('PUT', '/routing/refilter/schedule', { auto_sync_hours }),
  addCustomRule: (kind: RuleKind, pattern: string, action: RuleAction, comment?: string) =>
    request<CustomRule>('POST', '/routing/rules', { kind, pattern, action, comment }),
  deleteCustomRule: (id: string) =>
    request<{ deleted: string }>('DELETE', `/routing/rules/${encodeURIComponent(id)}`),
  updateDevice: (mac: string, mode: DeviceMode, name?: string, ip?: string) =>
    request<DeviceRule>('PUT', `/routing/devices/${encodeURIComponent(mac)}`, { name: name ?? null, ip: ip ?? null, mode }),
  traceRoute: (query: string, device_mac?: string) =>
    request<RouteTraceResult>('POST', '/routing/trace', { query, device_mac: device_mac || undefined }),

  getEngine: () => request<EngineViewResponse>('GET', '/engine'),
  switchEngine: (engine: EngineKind, skip_rollback = false) =>
    request<RollbackStatusView>('POST', '/engine/switch', { engine, skip_rollback }),
  updateTuning: (tuning: EngineTuning) => request<EngineTuning>('PUT', '/engine/tuning', tuning),

  getSysctl: () => request<SysctlState>('GET', '/system/sysctl'),
  updateSysctl: (low_ram_sysctl: boolean) => request<SysctlState>('PUT', '/system/sysctl', { low_ram_sysctl }),
  listSnapshots: () => request<SnapshotMeta[]>('GET', '/system/snapshots'),
  createSnapshot: (label?: string) => request<SnapshotMeta>('POST', '/system/snapshots', { label }),
  restoreSnapshot: (id: string) =>
    request<{ restored: string }>('POST', `/system/snapshots/${encodeURIComponent(id)}/restore`, {}),
  exportConfig: async () => {
    const res = await fetch('/api/v1/system/export', { credentials: 'same-origin' });
    if (res.status === 401 && onUnauthorized) {
      onUnauthorized();
    }
    if (!res.ok) throw new ApiError(res.status, `Export failed (${res.status})`);
    return res.text();
  },
  importConfig: (config_json: string) =>
    request<Record<string, unknown>>('POST', '/system/import', { config_json }),
  updateAccess: (access: AccessSettings) => request<AccessSettings>('PUT', '/system/access', access),

  getTelemetry: () => request<SystemTelemetry>('GET', '/diagnostics/telemetry'),
  getTelemetrySummary: () => request<TelemetrySummary>('GET', '/diagnostics/telemetry/summary'),
  runSelfCheck: () => request<SelfCheckReport>('POST', '/diagnostics/self-check', {}),
  getBundle: () => request<Record<string, unknown>>('GET', '/diagnostics/bundle'),
  getLogs: (limit = 200) => request<{ lines: string[] }>('GET', `/logs?limit=${limit}`),
};

export interface SseHandlers {
  onStatus: (ev: { bypass_enabled: boolean; active_node_id?: string | null; core_status: string }) => void;
  onRollback: (ev: RollbackStatusView) => void;
  onLog: (ev: { line: string }) => void;
  onTelemetry: (ev: {
    mem_available_kib: number;
    vilyrd_rss_kib: number;
    core_rss_kib: number;
    conntrack_count: number;
    cpu_usage_pct?: number;
    cpu_softirq_pct?: number;
    swap_used_kib?: number;
    sockets_used?: number;
    wan_rx_kbps?: number;
    wan_tx_kbps?: number;
    core_fds?: number;
    soc_temp_mc?: number | null;
  }) => void;
}

export function connectSse(handlers: SseHandlers): () => void {
  let es: EventSource | null = null;
  let retryTimer: number | null = null;
  let closed = false;
  let backoffMs = 1500;

  const open = () => {
    if (closed) return;
    es = new EventSource('/api/v1/events?topics=status,rollback,logs,telemetry');

    es.addEventListener('status', (e) => {
      backoffMs = 1500;
      try {
        handlers.onStatus(JSON.parse((e as MessageEvent).data));
      } catch {
        /* ignore malformed event */
      }
    });
    es.addEventListener('rollback', (e) => {
      try {
        handlers.onRollback(JSON.parse((e as MessageEvent).data));
      } catch {
        /* ignore */
      }
    });
    es.addEventListener('logs', (e) => {
      try {
        handlers.onLog(JSON.parse((e as MessageEvent).data));
      } catch {
        /* ignore */
      }
    });
    es.addEventListener('telemetry', (e) => {
      try {
        handlers.onTelemetry(JSON.parse((e as MessageEvent).data));
      } catch {
        /* ignore */
      }
    });
    es.onerror = () => {
      if (es) {
        es.close();
        es = null;
      }
      if (!closed && retryTimer === null) {
        retryTimer = window.setTimeout(() => {
          retryTimer = null;
          backoffMs = Math.min(15000, Math.round(backoffMs * 1.6));
          open();
        }, backoffMs);
      }
    };
  };

  open();

  return () => {
    closed = true;
    if (retryTimer !== null) {
      clearTimeout(retryTimer);
      retryTimer = null;
    }
    if (es) {
      es.close();
      es = null;
    }
  };
}
