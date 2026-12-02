import { signal } from '@preact/signals';
import { api, connectSse, setCsrfToken, setUnauthorizedHandler } from './api';
import { setLanguage } from './i18n';
import { applyMaterialYouTheme, loadSavedTheme, saveThemeLocal, SEED_PRESETS } from './theme/m3Theme';
import type {
  AccessSettings,
  AppTab,
  CoreStatus,
  EngineViewResponse,
  Language,
  LanDevice,
  NodeConfig,
  RollbackStatusView,
  RoutingConfig,
  SessionStatusView,
  SnapshotMeta,
  StatusResponse,
  SubscriptionConfig,
  SysctlState,
  SystemTelemetry,
  TelemetrySummary,
  ThemeMode,
  ThemeSeed,
} from './types';

export interface ToastItem {
  id: number;
  message: string;
  isError: boolean;
}

const savedTheme = loadSavedTheme();

export const activeTab = signal<AppTab>('overview');
export const sessionState = signal<SessionStatusView | null>(null);
export const statusState = signal<StatusResponse | null>(null);
export const nodesState = signal<NodeConfig[]>([]);
export const subsState = signal<SubscriptionConfig[]>([]);
export const routingState = signal<RoutingConfig | null>(null);
export const devicesState = signal<LanDevice[]>([]);
export const engineState = signal<EngineViewResponse | null>(null);
export const sysctlState = signal<SysctlState | null>(null);
export const snapshotsState = signal<SnapshotMeta[]>([]);
export const telemetryState = signal<SystemTelemetry | null>(null);
export const telemetrySummaryState = signal<TelemetrySummary | null>(null);
export const logLines = signal<string[]>([]);
export const rollbackBanner = signal<RollbackStatusView>({ pending: false, remaining_secs: 0 });
export const themeSeed = signal<ThemeSeed>(savedTheme.seed);
export const themeMode = signal<ThemeMode>(savedTheme.mode);
export const systemAccentDetected = signal<boolean>(false);
export const toasts = signal<ToastItem[]>([]);

let toastSeq = 1;
let stopSse: (() => void) | null = null;
let countdownTimer: number | null = null;

export function notify(message: string, isError = false): void {
  if (toasts.value.some((t) => t.message === message && t.isError === isError)) {
    return;
  }
  const id = toastSeq++;
  toasts.value = [...toasts.value.slice(-3), { id, message, isError }];
  window.setTimeout(() => {
    toasts.value = toasts.value.filter((t) => t.id !== id);
  }, isError ? 5200 : 3200);
}

export function applyThemePreference(seed: ThemeSeed, mode: ThemeMode): void {
  themeSeed.value = seed;
  themeMode.value = mode;
  saveThemeLocal(seed, mode);
  const res = applyMaterialYouTheme(seed, mode);
  systemAccentDetected.value = res.systemDetected;
}

export async function syncAccessPreference(patch: Partial<AccessSettings>): Promise<void> {
  const cur = statusState.value?.access;
  if (!cur) return;
  const merged: AccessSettings = { ...cur, ...patch };
  try {
    const saved = await api.updateAccess(merged);
    if (statusState.value) {
      statusState.value = { ...statusState.value, access: saved };
    }
  } catch (err) {
    notify(err instanceof Error ? err.message : String(err), true);
  }
}

function startRollbackCountdown(rb: RollbackStatusView): void {
  rollbackBanner.value = rb;
  if (countdownTimer !== null) {
    clearInterval(countdownTimer);
    countdownTimer = null;
  }
  if (!rb.pending) return;

  countdownTimer = window.setInterval(() => {
    const cur = rollbackBanner.value;
    if (!cur.pending) {
      if (countdownTimer !== null) clearInterval(countdownTimer);
      countdownTimer = null;
      return;
    }
    if (cur.remaining_secs <= 1) {
      rollbackBanner.value = { pending: false, remaining_secs: 0, reason: cur.reason };
      if (countdownTimer !== null) clearInterval(countdownTimer);
      countdownTimer = null;
      void refreshAll();
    } else {
      rollbackBanner.value = { ...cur, remaining_secs: cur.remaining_secs - 1 };
    }
  }, 1000);
}

export function applyRollbackUpdate(rb: RollbackStatusView): void {
  startRollbackCountdown(rb);
}

export function disconnectRealtime(): void {
  if (stopSse) {
    stopSse();
    stopSse = null;
  }
  if (countdownTimer !== null) {
    clearInterval(countdownTimer);
    countdownTimer = null;
  }
}

export function startRealtime(): void {
  disconnectRealtime();
  stopSse = connectSse({
    onStatus: (ev) => {
      const nextId = ev.active_node_id ?? undefined;
      const prevId = statusState.value?.active_node_id;
      if (statusState.value) {
        const resolvedNode = nextId ? nodesState.value.find((n) => n.id === nextId) : undefined;
        statusState.value = {
          ...statusState.value,
          bypass_enabled: ev.bypass_enabled,
          active_node_id: nextId,
          active_node: resolvedNode,
          supervisor: {
            ...statusState.value.supervisor,
            status: ev.core_status as CoreStatus,
          },
        };
      }
      if (ev.core_status === 'safe_mode' || nextId !== prevId) {
        void refreshAll();
      }
    },
    onRollback: (ev) => {
      startRollbackCountdown(ev);
      if (!ev.pending) {
        void refreshAll();
      }
    },
    onLog: (ev) => {
      logLines.value = [...logLines.value.slice(-299), ev.line];
    },
    onTelemetry: (ev) => {
      if (telemetryState.value) {
        const nextTel: SystemTelemetry = {
          ...telemetryState.value,
          mem_available_kib: ev.mem_available_kib,
          vilyrd_rss_kib: ev.vilyrd_rss_kib,
          core_rss_kib: ev.core_rss_kib,
          conntrack_count: ev.conntrack_count,
          cpu_usage_pct: ev.cpu_usage_pct ?? telemetryState.value.cpu_usage_pct,
          cpu_softirq_pct: ev.cpu_softirq_pct ?? telemetryState.value.cpu_softirq_pct,
          swap_used_kib: ev.swap_used_kib ?? telemetryState.value.swap_used_kib,
          sockets_used: ev.sockets_used ?? telemetryState.value.sockets_used,
          wan_rx_kbps: ev.wan_rx_kbps ?? telemetryState.value.wan_rx_kbps,
          wan_tx_kbps: ev.wan_tx_kbps ?? telemetryState.value.wan_tx_kbps,
          core_fds: ev.core_fds ?? telemetryState.value.core_fds,
          soc_temp_mc: ev.soc_temp_mc ?? telemetryState.value.soc_temp_mc,
        };
        telemetryState.value = nextTel;
        if (telemetrySummaryState.value) {
          telemetrySummaryState.value = {
            ...telemetrySummaryState.value,
            live: nextTel,
          };
        }
      }
    },
  });
}

export async function refreshAll(): Promise<void> {
  const [st, nd, rt, eng, sys, snaps, telSum, logs] = await Promise.all([
    api.getStatus(),
    api.getNodes(),
    api.getRouting(),
    api.getEngine(),
    api.getSysctl().catch(() => null),
    api.listSnapshots(),
    api.getTelemetrySummary(),
    api.getLogs(200),
  ]);

  statusState.value = st;
  nodesState.value = nd.nodes;
  subsState.value = nd.subscriptions;
  routingState.value = rt.routing;
  devicesState.value = rt.discovered_devices;
  engineState.value = eng;
  sysctlState.value = sys;
  snapshotsState.value = snaps;
  telemetrySummaryState.value = telSum;
  telemetryState.value = telSum.live;
  logLines.value = logs.lines;
  startRollbackCountdown(st.rollback);

  if (st.access.ui_language === 'ru' || st.access.ui_language === 'en') {
    setLanguage(st.access.ui_language as Language);
  }
  const sValid = SEED_PRESETS.some((p) => p.id === st.access.theme_seed)
    ? (st.access.theme_seed as ThemeSeed)
    : null;
  const mValid =
    st.access.theme_mode === 'auto' || st.access.theme_mode === 'light' || st.access.theme_mode === 'dark'
      ? (st.access.theme_mode as ThemeMode)
      : null;
  if (sValid && mValid && (sValid !== themeSeed.value || mValid !== themeMode.value)) {
    applyThemePreference(sValid, mValid);
  }
}

export async function bootstrapApp(): Promise<void> {
  applyThemePreference(themeSeed.value, themeMode.value);

  if (typeof window !== 'undefined' && window.matchMedia) {
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    mq.addEventListener('change', () => {
      applyThemePreference(themeSeed.value, themeMode.value);
    });
  }

  setUnauthorizedHandler(() => {
    setCsrfToken(null);
    disconnectRealtime();
    sessionState.value = { initialized: true, authenticated: false };
  });

  try {
    const sess = await api.getSession();
    sessionState.value = sess;
    setCsrfToken(sess.csrf_token);
    if (sess.authenticated) {
      await refreshAll();
      startRealtime();
    }
  } catch (err) {
    notify(err instanceof Error ? err.message : String(err), true);
  }
}
