import type { JSX } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import { api } from '../api';
import { IconPlay, IconPlus, IconRefresh, IconWarning } from '../components/Icons';
import { CoreStatusChip, M3Switch, RippleButton, SegmentedControl } from '../components/M3Controls';
import { t } from '../i18n';
import {
  activeTab,
  applyRollbackUpdate,
  nodesState,
  notify,
  refreshAll,
  routingState,
  statusState,
  telemetryState,
  telemetrySummaryState,
} from '../store';
import type { RouteTraceResult, TelemetryWindowKey, TelemetryWindowStats } from '../types';

export function OverviewView(): JSX.Element {
  const st = statusState.value;
  const tel = telemetryState.value;
  const telSum = telemetrySummaryState.value;
  const nodes = nodesState.value;
  const routing = routingState.value;

  const [traceQuery, setTraceQuery] = useState('youtube.com');
  const [traceResult, setTraceResult] = useState<RouteTraceResult | null>(null);
  const [busyBypass, setBusyBypass] = useState(false);
  const [busySync, setBusySync] = useState(false);
  const [restarting, setRestarting] = useState(false);
  const [winKey, setWinKey] = useState<TelemetryWindowKey>('live');

  useEffect(() => {
    let cancelled = false;
    const poll = async () => {
      try {
        const s = await api.getTelemetrySummary();
        if (!cancelled) {
          telemetrySummaryState.value = s;
          telemetryState.value = s.live;
        }
      } catch {
        /* ignore transient polling error */
      }
    };
    const timer = window.setInterval(() => void poll(), 6000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, []);

  const toggleBypass = async (enabled: boolean) => {
    setBusyBypass(true);
    try {
      await api.setBypass(enabled);
      applyRollbackUpdate({ pending: false, remaining_secs: 0 });
      await refreshAll();
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusyBypass(false);
    }
  };

  const handleRestart = async () => {
    setRestarting(true);
    try {
      await api.restartCore();
      await refreshAll();
      notify('Core restarted');
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setRestarting(false);
    }
  };

  const handleSyncRefilter = async () => {
    setBusySync(true);
    try {
      await api.syncRefilter(false);
      await refreshAll();
      notify('re:filter synced');
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusySync(false);
    }
  };

  const runQuickTrace = async (e: Event) => {
    e.preventDefault();
    if (!traceQuery.trim()) return;
    try {
      setTraceResult(await api.traceRoute(traceQuery.trim()));
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    }
  };

  const liveWin: TelemetryWindowStats = {
    cpu_usage_pct: tel?.cpu_usage_pct ?? 0,
    cpu_softirq_pct: tel?.cpu_softirq_pct ?? 0,
    mem_available_kib: tel?.mem_available_kib ?? 0,
    mem_used_kib: tel ? Math.max(0, tel.mem_total_kib - tel.mem_available_kib) : 0,
    vilyrd_rss_kib: tel?.vilyrd_rss_kib ?? 0,
    core_rss_kib: tel?.core_rss_kib ?? 0,
    swap_used_kib: tel?.swap_used_kib ?? 0,
    conntrack_count: tel?.conntrack_count ?? 0,
    sockets_used: tel?.sockets_used ?? 0,
    core_fds: tel?.core_fds ?? 0,
    vilyrd_fds: tel?.vilyrd_fds ?? 0,
    wan_rx_kbps: tel?.wan_rx_kbps ?? 0,
    wan_tx_kbps: tel?.wan_tx_kbps ?? 0,
    wan_rx_pps: tel?.wan_rx_pps ?? 0,
    wan_tx_pps: tel?.wan_tx_pps ?? 0,
    soc_temp_mc: tel?.soc_temp_mc,
  };
  const viewStats: TelemetryWindowStats =
    winKey === 'live' || !telSum ? liveWin : telSum[winKey];

  const memTotalMib = tel ? Math.max(1, Math.round(tel.mem_total_kib / 1024)) : 256;
  const memAvailMib = Math.round(viewStats.mem_available_kib / 1024);
  const memUsedPct = tel
    ? Math.min(100, Math.max(0, Math.round((viewStats.mem_used_kib / Math.max(1, tel.mem_total_kib)) * 100)))
    : 0;
  const fmtMbps = (kbps: number) => `${(kbps / 1000).toFixed(kbps >= 10_000 ? 1 : 2)} Mbps`;

  const activeNode = st?.active_node;
  const coreStatus = st?.supervisor.status ?? 'stopped';
  const heroClass = st?.bypass_enabled
    ? 'm3-hero hero-bypass'
    : coreStatus === 'safe_mode'
      ? 'm3-hero hero-safemode'
      : 'm3-hero';

  return (
    <div className="stack-sm">
      {/* Expressive Hero Card */}
      <section className={heroClass}>
        <div className="row-between">
          <div>
            <div className="chip-row" style={{ marginBottom: '8px' }}>
              <CoreStatusChip status={coreStatus} bypass={st?.bypass_enabled ?? false} />
              <span className="chip">
                {st?.supervisor.active_engine === 'xray_rust' ? 'xray-rust' : 'Xray-core'}
              </span>
              <span className="chip">nft: {st?.effective_tproxy_mode ?? 'redirect'}</span>
            </div>
            <h2 style={{ margin: '0 0 6px', fontSize: '1.45rem', letterSpacing: '-0.02em' }}>
              {activeNode ? activeNode.name : t('noActiveNode')}
            </h2>
            {activeNode && (
              <div className="chip-row">
                <span className="chip mono">
                  {activeNode.protocol.toUpperCase()} · {activeNode.address}:{activeNode.port}
                </span>
                <span className="chip">
                  {activeNode.transport === 'xhttp'
                    ? `XHTTP (${activeNode.xhttp_mode ?? 'auto'})`
                    : activeNode.transport.toUpperCase()}
                </span>
                <span className="chip">{activeNode.tls.security.toUpperCase()}</span>
              </div>
            )}
          </div>

          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '12px',
              background: 'color-mix(in oklch, var(--md-surface-lowest) 70%, transparent)',
              padding: '10px 14px',
              borderRadius: '18px',
            }}
          >
            <div>
              <div style={{ fontWeight: 700, fontSize: '0.9rem' }}>{t('bypassLabel')}</div>
              <div className="muted" style={{ fontSize: '0.76rem', maxWidth: '210px' }}>
                {t('bypassHint')}
              </div>
            </div>
            <M3Switch
              checked={st?.bypass_enabled ?? false}
              disabled={busyBypass}
              label={t('bypassLabel')}
              onChange={toggleBypass}
            />
          </div>
        </div>

        {(coreStatus === 'safe_mode' || (coreStatus === 'stopped' && activeNode && !st?.bypass_enabled)) && (
          <div style={{ marginTop: '14px' }} className="chip-row">
            <span className="chip chip-error">
              <IconWarning size={15} /> {st?.supervisor.last_error ?? 'Core stopped'}
            </span>
            <RippleButton size="sm" variant="filled" loading={restarting} onClick={handleRestart}>
              <IconPlay size={15} /> {t('restartCore')}
            </RippleButton>
          </div>
        )}
      </section>

      {/* First-Run Onboarding Card when empty */}
      {nodes.length === 0 && (
        <section className="m3-card m3-card-elevated">
          <div className="card-header">
            <h3 className="card-title">{t('onboardingTitle')}</h3>
            <span className="chip chip-primary">AX3000T Ready</span>
          </div>
          <div className="grid-3" style={{ marginBottom: '14px' }}>
            <div className="trace-stage hit">{t('onboardingStep1')}</div>
            <div className="trace-stage">{t('onboardingStep2')}</div>
            <div className="trace-stage">{t('onboardingStep3')}</div>
          </div>
          <div className="chip-row">
            <RippleButton variant="filled" onClick={() => (activeTab.value = 'nodes')}>
              <IconPlus size={16} /> {t('goToNodes')}
            </RippleButton>
            <RippleButton variant="tonal" loading={busySync} onClick={handleSyncRefilter}>
              <IconRefresh size={16} /> {busySync ? t('syncing') : t('syncRefilter')}
            </RippleButton>
          </div>
        </section>
      )}

      {/* Empty re:filter Warning Card when selective preset has 0 domains */}
      {nodes.length > 0 && routing?.preset === 'selective_refilter' && routing.refilter_domain_count === 0 && (
        <section className="m3-card m3-card-elevated" style={{ borderColor: 'var(--md-error)' }}>
          <div className="row-between">
            <div style={{ flex: '1 1 280px' }}>
              <div className="chip-row" style={{ marginBottom: '6px' }}>
                <span className="chip chip-warning">
                  <IconWarning size={14} /> re:filter = 0
                </span>
              </div>
              <div style={{ fontWeight: 700, marginBottom: '4px' }}>{t('refilterEmptyTitle')}</div>
              <div className="muted" style={{ fontSize: '0.84rem' }}>{t('refilterEmptyHint')}</div>
            </div>
            <RippleButton variant="filled" loading={busySync} onClick={handleSyncRefilter}>
              <IconRefresh size={16} /> {busySync ? t('syncing') : t('downloadRefilter')}
            </RippleButton>
          </div>
        </section>
      )}

      {/* Telemetry Window Switcher + Bento Grid */}
      <div className="row-between" style={{ marginBottom: '-4px' }}>
        <SegmentedControl<TelemetryWindowKey>
          value={winKey}
          options={[
            { value: 'live', label: t('winLive') },
            { value: 'm1', label: t('win1m') },
            { value: 'm5', label: t('win5m') },
            { value: 'm15', label: t('win15m') },
            { value: 'all_avg', label: t('winAvg') },
            { value: 'peak', label: t('winPeak') },
          ]}
          onChange={setWinKey}
        />
        <span className="muted" style={{ fontSize: '0.78rem' }}>
          {telSum ? `${telSum.sample_count} samples` : ''}
          {tel?.wan_iface ? ` · ${tel.wan_iface}` : ''}
        </span>
      </div>

      <section className="grid-3">
        <div className="m3-card">
          <div className="card-header">
            <h3 className="card-title">{t('ramTelemetry')}</h3>
            <span className="chip chip-primary">{memUsedPct}%</span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
            <svg width="64" height="64" viewBox="0 0 64 64" aria-hidden="true">
              <circle cx="32" cy="32" r="25" fill="none" stroke="var(--md-surface-highest)" stroke-width="7" />
              <circle
                cx="32"
                cy="32"
                r="25"
                fill="none"
                stroke="var(--md-primary)"
                stroke-width="7"
                stroke-dasharray="157"
                stroke-dashoffset={157 - (157 * memUsedPct) / 100}
                transform="rotate(-90 32 32)"
                stroke-linecap="round"
              />
              <text x="32" y="36" text-anchor="middle" fill="var(--md-on-surface)" font-size="12" font-weight="700">
                {memAvailMib >= 10240 ? `${(memAvailMib / 1024).toFixed(0)}G` : `${memAvailMib}M`}
              </text>
            </svg>
            <div style={{ fontSize: '0.84rem' }}>
              <div>
                {t('ramAvail')}: <strong>{memAvailMib} / {memTotalMib} MiB</strong>
              </div>
              <div className="muted">
                {t('ramDaemon')}: <strong>{(viewStats.vilyrd_rss_kib / 1024).toFixed(1)} MiB</strong> ({viewStats.vilyrd_fds} FD)
              </div>
              <div className="muted">
                {t('ramCore')}: <strong>{(viewStats.core_rss_kib / 1024).toFixed(1)} MiB</strong> ({viewStats.core_fds} FD)
              </div>
              <div className="muted">
                Swap (zram): <strong>{(viewStats.swap_used_kib / 1024).toFixed(1)}</strong> /{' '}
                {tel?.swap_total_kib ? `${Math.round(tel.swap_total_kib / 1024)} MiB` : '0 MiB'}
              </div>
            </div>
          </div>
        </div>

        <div className="m3-card">
          <div className="card-header">
            <h3 className="card-title">{t('netTelemetry')}</h3>
            <span className="chip">{routing?.preset ?? 'selective_refilter'}</span>
          </div>
          <div style={{ fontSize: '1.15rem', fontWeight: 700, marginBottom: '6px' }}>
            ↓ {fmtMbps(viewStats.wan_rx_kbps)} · ↑ {fmtMbps(viewStats.wan_tx_kbps)}
          </div>
          <div className="muted" style={{ fontSize: '0.82rem', marginBottom: '4px' }}>
            {viewStats.wan_rx_pps} / {viewStats.wan_tx_pps} pps ·{' '}
            <strong>{viewStats.conntrack_count}</strong>/{tel?.conntrack_max ?? 0} ct
          </div>
          <div className="muted" style={{ fontSize: '0.82rem' }}>
            {t('socketsLabel')}: <strong>{viewStats.sockets_used}</strong> (TCP {tel?.tcp_inuse ?? 0}, TW {tel?.tcp_time_wait ?? 0}, UDP {tel?.udp_inuse ?? 0}) ·{' '}
            {t('domainsCount')}: <strong>{routing?.refilter_domain_count ?? 0}</strong>
          </div>
        </div>

        <div className="m3-card">
          <div className="card-header">
            <h3 className="card-title">{t('hwTelemetry')}</h3>
            <span className="chip chip-primary">
              CPU {viewStats.cpu_usage_pct.toFixed(1)}% · softirq {viewStats.cpu_softirq_pct.toFixed(1)}%
            </span>
          </div>
          <div style={{ fontSize: '1.35rem', fontWeight: 700, marginBottom: '6px' }}>
            {viewStats.soc_temp_mc != null ? `${(viewStats.soc_temp_mc / 1000).toFixed(1)} °C` : '— °C'}
          </div>
          <div className="muted" style={{ fontSize: '0.82rem', marginBottom: '4px' }}>
            Load: <strong>{tel?.loadavg_1m ?? '0.00'}</strong> / {tel?.loadavg_5m ?? '0.00'} / {tel?.loadavg_15m ?? '0.00'}
          </div>
          <div className="muted" style={{ fontSize: '0.82rem' }}>
            Flash free: <strong>{tel ? `${Math.round(tel.flash_free_kib / 1024)} MiB` : '—'}</strong> ·
            Uptime: {tel ? `${Math.floor(tel.uptime_secs / 60)}m` : '—'}
          </div>
        </div>
      </section>

      {/* Quick Route Tracer */}
      <section className="m3-card">
        <div className="card-header">
          <h3 className="card-title">{t('quickTrace')}</h3>
          {traceResult && (
            <span
              className={`chip ${
                traceResult.decision === 'proxy'
                  ? 'chip-primary'
                  : traceResult.decision === 'block'
                    ? 'chip-error'
                    : 'chip-success'
              }`}
            >
              {traceResult.decision === 'proxy'
                ? t('decisionProxy')
                : traceResult.decision === 'block'
                  ? t('decisionBlock')
                  : t('decisionDirect')}{' '}
              ({traceResult.duration_us} µs)
            </span>
          )}
        </div>
        <form onSubmit={runQuickTrace} style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
          <input
            className="m3-input"
            style={{ flex: '1 1 240px' }}
            placeholder={t('tracePlaceholder')}
            value={traceQuery}
            onInput={(e) => setTraceQuery((e.target as HTMLInputElement).value)}
          />
          <RippleButton type="submit" variant="tonal">
            {t('traceBtn')}
          </RippleButton>
        </form>
        {traceResult && (
          <div className="trace-pipeline">
            {traceResult.stages.map((s) => (
              <div key={s.stage} className={`trace-stage ${s.matched ? 'hit' : ''}`}>
                <div className="mono" style={{ fontWeight: 700 }}>{s.stage}</div>
                <div style={{ fontSize: '0.8rem', marginTop: '4px' }}>{s.detail}</div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
