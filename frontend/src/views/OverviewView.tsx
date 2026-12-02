import type { JSX } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import { api } from '../api';
import { IconPlay, IconPlus, IconRefresh, IconWarning } from '../components/Icons';
import { M3ExpressiveChart } from '../components/M3Charts';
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
import type {
  RouteTraceResult,
  TelemetryPoint,
  TelemetryWindowKey,
  TelemetryWindowStats,
} from '../types';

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
  const [showMatrix, setShowMatrix] = useState(true);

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
  const ctMax = Math.max(1, tel?.conntrack_max ?? 1);
  const ctPct = tel ? Math.min(100, Math.round((viewStats.conntrack_count / ctMax) * 100)) : 0;
  const cpuPct = Math.min(100, Math.max(0, viewStats.cpu_usage_pct));
  const fmtMbps = (kbps: number) => `${(kbps / 1000).toFixed(kbps >= 10_000 ? 1 : 2)} Mbps`;
  const fmtMbpsNum = (kbps: number) => (kbps / 1000).toFixed(kbps >= 10_000 ? 1 : 2);
  const fmtSocTemp = (mc?: number) => (mc != null ? `${(mc / 1000).toFixed(1)} °C` : '—');
  const pctTone = (pct: number) => (pct >= 88 ? 'is-err' : pct >= 70 ? 'is-warn' : '');
  const memRingStroke =
    memUsedPct >= 88 ? 'var(--md-error)' : memUsedPct >= 75 ? 'var(--md-warning)' : 'var(--md-primary)';

  const fallbackPoint: TelemetryPoint = {
    cpu_pct: liveWin.cpu_usage_pct,
    softirq_pct: liveWin.cpu_softirq_pct,
    mem_used_pct: tel
      ? Math.min(100, Math.round((liveWin.mem_used_kib / Math.max(1, tel.mem_total_kib)) * 100))
      : 0,
    wan_rx_kbps: liveWin.wan_rx_kbps,
    wan_tx_kbps: liveWin.wan_tx_kbps,
    conntrack: liveWin.conntrack_count,
  };
  const series1m = telSum?.series_1m?.length ? telSum.series_1m : [fallbackPoint];
  const series15m = telSum?.series_15m?.length ? telSum.series_15m : [fallbackPoint];
  const chartPoints =
    winKey === 'live' || winKey === 'm1'
      ? series1m
      : winKey === 'm5'
        ? series15m.slice(-15)
        : series15m;

  const windowCols: { key: TelemetryWindowKey; label: string; stats: TelemetryWindowStats; isPeak?: boolean }[] = [
    { key: 'live', label: t('winLive'), stats: liveWin },
    { key: 'm1', label: t('win1m'), stats: telSum?.m1 ?? liveWin },
    { key: 'm5', label: t('win5m'), stats: telSum?.m5 ?? liveWin },
    { key: 'm15', label: t('win15m'), stats: telSum?.m15 ?? liveWin },
    { key: 'all_avg', label: t('winAvg'), stats: telSum?.all_avg ?? liveWin },
    { key: 'peak', label: t('winPeak'), stats: telSum?.peak ?? liveWin, isPeak: true },
  ];

  const matrixRows: { label: string; render: (w: TelemetryWindowStats) => string }[] = [
    {
      label: 'CPU / softirq',
      render: (w) => `${w.cpu_usage_pct.toFixed(1)}% / ${w.cpu_softirq_pct.toFixed(1)}%`,
    },
    {
      label: `${t('ramAvail')} (MiB)`,
      render: (w) => `${Math.round(w.mem_available_kib / 1024)} MiB`,
    },
    {
      label: 'Xray / vilyrd RSS',
      render: (w) => `${(w.core_rss_kib / 1024).toFixed(1)} / ${(w.vilyrd_rss_kib / 1024).toFixed(1)}`,
    },
    {
      label: 'WAN ↓ / ↑ (Mbps)',
      render: (w) => `${fmtMbpsNum(w.wan_rx_kbps)} / ${fmtMbpsNum(w.wan_tx_kbps)}`,
    },
    {
      label: 'Conntrack',
      render: (w) => `${w.conntrack_count}`,
    },
    {
      label: `${t('socketsLabel')} / FD`,
      render: (w) => `${w.sockets_used} / ${w.core_fds}`,
    },
    {
      label: t('socTempLabel'),
      render: (w) => fmtSocTemp(w.soc_temp_mc),
    },
  ];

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
              <span className="chip">
                {st?.kernel_caps.backend === 'iptables' ? 'iptables' : 'nft'}: {st?.effective_tproxy_mode ?? 'redirect'}
              </span>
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

      {/* M3 Expressive Connected Window Switcher + Bento KPI Grid */}
      <div className="row-between" style={{ marginBottom: '-2px' }}>
        <SegmentedControl<TelemetryWindowKey>
          value={winKey}
          options={[
            { value: 'live', label: t('winLive'), dot: true },
            { value: 'm1', label: t('win1m') },
            { value: 'm5', label: t('win5m') },
            { value: 'm15', label: t('win15m') },
            { value: 'all_avg', label: t('winAvg') },
            { value: 'peak', label: t('winPeak'), tone: 'tertiary' },
          ]}
          onChange={setWinKey}
        />
        <div className="chip-row">
          {telSum && (
            <span className="chip tabular">
              {telSum.sample_count} {t('samplesLabel')}
            </span>
          )}
          {tel?.wan_iface && <span className="chip mono">{tel.wan_iface}</span>}
        </div>
      </div>

      <section className="grid-3">
        {/* RAM Expressive KPI Card */}
        <div className="m3-card">
          <div className="card-header">
            <h3 className="card-title">{t('ramTelemetry')}</h3>
            <span className={`chip tabular ${memUsedPct >= 75 ? 'chip-warning' : 'chip-primary'}`}>
              {memUsedPct}%
            </span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '14px', marginBottom: '12px' }}>
            <svg width="64" height="64" viewBox="0 0 64 64" aria-hidden="true" style={{ flexShrink: 0 }}>
              <circle cx="32" cy="32" r="24" fill="none" stroke="var(--md-surface-highest)" stroke-width="8" />
              <circle
                cx="32"
                cy="32"
                r="24"
                fill="none"
                stroke={memRingStroke}
                stroke-width="8"
                stroke-dasharray="150.8"
                stroke-dashoffset={150.8 - (150.8 * memUsedPct) / 100}
                transform="rotate(-90 32 32)"
                stroke-linecap="round"
                style={{ transition: 'stroke-dashoffset 320ms var(--md-spring)' }}
              />
              <text x="32" y="36" text-anchor="middle" fill="var(--md-on-surface)" font-size="12" font-weight="800">
                {memAvailMib >= 10240 ? `${(memAvailMib / 1024).toFixed(0)}G` : `${memAvailMib}M`}
              </text>
            </svg>
            <div>
              <div className="kpi-hero">
                {memAvailMib}
                <span className="kpi-unit">/ {memTotalMib} MiB</span>
              </div>
              <div className="muted" style={{ fontSize: '0.78rem' }}>{t('ramAvail')}</div>
            </div>
          </div>
          <div className="seg-list">
            <div className="seg-list-row">
              <span className="seg-list-key">{t('ramDaemon')}</span>
              <span className="seg-list-val">
                {(viewStats.vilyrd_rss_kib / 1024).toFixed(1)} MiB · {viewStats.vilyrd_fds} FD
              </span>
            </div>
            <div className="seg-list-row">
              <span className="seg-list-key">{t('ramCore')}</span>
              <span className="seg-list-val">
                {(viewStats.core_rss_kib / 1024).toFixed(1)} MiB · {viewStats.core_fds} FD
              </span>
            </div>
            <div className="seg-list-row">
              <span className="seg-list-key">Swap (zram)</span>
              <span className="seg-list-val">
                {(viewStats.swap_used_kib / 1024).toFixed(1)} /{' '}
                {tel?.swap_total_kib ? `${Math.round(tel.swap_total_kib / 1024)} MiB` : '0 MiB'}
              </span>
            </div>
          </div>
        </div>

        {/* Network & Conntrack Expressive KPI Card */}
        <div className="m3-card">
          <div className="card-header">
            <h3 className="card-title">{t('netTelemetry')}</h3>
            <span className="chip">{routing?.preset ?? 'selective_refilter'}</span>
          </div>
          <div className="kpi-dual" style={{ marginBottom: '10px' }}>
            <div className="kpi-dual-cell">
              <div className="muted" style={{ fontSize: '0.74rem' }}>↓ RX</div>
              <div className="kpi-hero" style={{ fontSize: '1.25rem' }}>
                {fmtMbpsNum(viewStats.wan_rx_kbps)}
                <span className="kpi-unit">Mbps</span>
              </div>
            </div>
            <div className="kpi-dual-cell">
              <div className="muted" style={{ fontSize: '0.74rem' }}>↑ TX</div>
              <div className="kpi-hero" style={{ fontSize: '1.25rem' }}>
                {fmtMbpsNum(viewStats.wan_tx_kbps)}
                <span className="kpi-unit">Mbps</span>
              </div>
            </div>
          </div>
          <div style={{ marginBottom: '10px' }}>
            <div className="row-between" style={{ fontSize: '0.76rem', marginBottom: '4px' }}>
              <span className="muted">Conntrack</span>
              <span className="tabular" style={{ fontWeight: 700 }}>
                {viewStats.conntrack_count} / {tel?.conntrack_max ?? 0} ({ctPct}%)
              </span>
            </div>
            <div className="m3-progress">
              <div className={`m3-progress-fill ${pctTone(ctPct)}`} style={{ width: `${Math.max(4, ctPct)}%` }} />
              <div className="m3-progress-track" />
            </div>
          </div>
          <div className="seg-list">
            <div className="seg-list-row">
              <span className="seg-list-key">{t('ppsLabel')}</span>
              <span className="seg-list-val">
                {viewStats.wan_rx_pps} / {viewStats.wan_tx_pps}
              </span>
            </div>
            <div className="seg-list-row">
              <span className="seg-list-key">{t('socketsLabel')}</span>
              <span className="seg-list-val">
                {viewStats.sockets_used} (TCP {tel?.tcp_inuse ?? 0}, TW {tel?.tcp_time_wait ?? 0}, UDP {tel?.udp_inuse ?? 0})
              </span>
            </div>
            <div className="seg-list-row">
              <span className="seg-list-key">{t('domainsCount')}</span>
              <span className="seg-list-val">{routing?.refilter_domain_count ?? 0}</span>
            </div>
          </div>
        </div>

        {/* Hardware & CPU Expressive KPI Card */}
        <div className="m3-card">
          <div className="card-header">
            <h3 className="card-title">{t('hwTelemetry')}</h3>
            <span className={`chip tabular ${cpuPct >= 75 ? 'chip-warning' : 'chip-primary'}`}>
              softirq {viewStats.cpu_softirq_pct.toFixed(1)}%
            </span>
          </div>
          <div style={{ marginBottom: '12px' }}>
            <div className="row-between" style={{ alignItems: 'baseline', marginBottom: '6px' }}>
              <div className="kpi-hero">
                {cpuPct.toFixed(1)}
                <span className="kpi-unit">% CPU</span>
              </div>
              <span className="chip">{fmtSocTemp(viewStats.soc_temp_mc)}</span>
            </div>
            <div className="m3-progress">
              <div className={`m3-progress-fill ${pctTone(cpuPct)}`} style={{ width: `${Math.max(4, cpuPct)}%` }} />
              <div className="m3-progress-track" />
            </div>
          </div>
          <div className="seg-list">
            <div className="seg-list-row">
              <span className="seg-list-key">{t('loadLabel')}</span>
              <span className="seg-list-val">
                {tel?.loadavg_1m ?? '0.00'} / {tel?.loadavg_5m ?? '0.00'} / {tel?.loadavg_15m ?? '0.00'}
              </span>
            </div>
            <div className="seg-list-row">
              <span className="seg-list-key">{t('socTempLabel')}</span>
              <span className="seg-list-val">{fmtSocTemp(viewStats.soc_temp_mc)}</span>
            </div>
            <div className="seg-list-row">
              <span className="seg-list-key">{t('flashUptimeLabel')}</span>
              <span className="seg-list-val">
                {tel ? `${Math.round(tel.flash_free_kib / 1024)} MiB` : '—'} ·{' '}
                {tel ? `${Math.floor(tel.uptime_secs / 60)}m` : '—'}
              </span>
            </div>
          </div>
        </div>
      </section>

      {/* M3 Expressive Telemetry Trend Charts */}
      <section className="grid-3">
        <M3ExpressiveChart
          id="wan"
          title={t('chartWanTitle')}
          primary={chartPoints.map((p) => p.wan_rx_kbps)}
          primaryLabel="↓ RX"
          primaryColor="var(--md-primary)"
          secondary={chartPoints.map((p) => p.wan_tx_kbps)}
          secondaryLabel="↑ TX"
          secondaryColor="var(--md-success)"
          formatValue={fmtMbps}
          isLive={winKey === 'live'}
          emptyHint={t('chartEmptyHint')}
        />
        <M3ExpressiveChart
          id="cpu"
          title={t('chartCpuTitle')}
          primary={chartPoints.map((p) => p.cpu_pct)}
          primaryLabel="CPU %"
          primaryColor="var(--md-primary)"
          secondary={chartPoints.map((p) => p.softirq_pct)}
          secondaryLabel="softirq %"
          secondaryColor="var(--md-warning)"
          fixedMax={100}
          formatValue={(v) => `${v.toFixed(1)}%`}
          isLive={winKey === 'live'}
          emptyHint={t('chartEmptyHint')}
        />
        <M3ExpressiveChart
          id="mem"
          title={t('chartMemTitle')}
          primary={chartPoints.map((p) => p.mem_used_pct)}
          primaryLabel="RAM %"
          primaryColor="var(--md-primary)"
          secondary={chartPoints.map((p) =>
            Math.min(100, Math.round((p.conntrack / ctMax) * 100))
          )}
          secondaryLabel="CT %"
          secondaryColor="var(--md-warning)"
          fixedMax={100}
          formatValue={(v) => `${Math.round(v)}%`}
          isLive={winKey === 'live'}
          emptyHint={t('chartEmptyHint')}
        />
      </section>

      {/* M3 Expressive Multi-Window Comparison Matrix */}
      <section className="m3-card">
        <div className="card-header" style={{ marginBottom: showMatrix ? '12px' : 0 }}>
          <h3 className="card-title">{t('summaryMatrixTitle')}</h3>
          <RippleButton variant="text" size="sm" onClick={() => setShowMatrix(!showMatrix)}>
            {showMatrix ? t('summaryHide') : t('summaryShow')}
          </RippleButton>
        </div>
        {showMatrix && (
          <div className="matrix-scroll">
            <div className="metric-matrix" role="table" aria-label={t('summaryMatrixTitle')}>
              <div className="matrix-row" role="row">
                <div className="matrix-head" role="columnheader">{t('summaryMetricCol')}</div>
                {windowCols.map((col) => (
                  <div key={col.key} className="matrix-head" role="columnheader">
                    <button
                      type="button"
                      className={`matrix-win-pill ${col.key === winKey ? 'active' : ''} ${col.isPeak ? 'is-peak' : ''}`}
                      onClick={() => setWinKey(col.key)}
                    >
                      {col.label}
                    </button>
                  </div>
                ))}
              </div>
              {matrixRows.map((row, idx) => {
                const rowEdge =
                  idx === 0
                    ? 'matrix-row-first'
                    : idx === matrixRows.length - 1
                      ? 'matrix-row-last'
                      : '';
                return (
                  <div key={row.label} className={`matrix-row ${rowEdge}`} role="row">
                    <div className="matrix-cell matrix-label" role="rowheader">
                      {row.label}
                    </div>
                    {windowCols.map((col, colIdx) => {
                      const cls = [
                        'matrix-cell',
                        colIdx === windowCols.length - 1 ? 'matrix-last' : '',
                        col.key === winKey ? 'is-selected' : '',
                        col.isPeak ? 'is-peak-col' : '',
                      ]
                        .filter(Boolean)
                        .join(' ');
                      return (
                        <div key={col.key} className={cls} role="cell">
                          {row.render(col.stats)}
                        </div>
                      );
                    })}
                  </div>
                );
              })}
            </div>
          </div>
        )}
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
