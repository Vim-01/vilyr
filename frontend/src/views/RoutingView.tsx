import type { JSX } from 'preact';
import { useState } from 'preact/hooks';
import { api } from '../api';
import { IconRefresh, IconTrash } from '../components/Icons';
import { RippleButton, SegmentedControl } from '../components/M3Controls';
import { t } from '../i18n';
import { devicesState, notify, refreshAll, routingState } from '../store';
import type { DeviceMode, RouteTraceResult, RoutingPreset, RuleAction, RuleKind } from '../types';

export function RoutingView(): JSX.Element {
  const routing = routingState.value;
  const devices = devicesState.value;

  const [ruleKind, setRuleKind] = useState<RuleKind>('domain_suffix');
  const [rulePattern, setRulePattern] = useState('');
  const [ruleAction, setRuleAction] = useState<RuleAction>('proxy');
  const [traceInput, setTraceInput] = useState('youtube.com');
  const [traceMac, setTraceMac] = useState('');
  const [traceRes, setTraceRes] = useState<RouteTraceResult | null>(null);
  const [syncMode, setSyncMode] = useState<'direct' | 'proxy' | null>(null);
  const [busyPreset, setBusyPreset] = useState<RoutingPreset | null>(null);
  const [busyDevice, setBusyDevice] = useState<Record<string, DeviceMode | undefined>>({});
  const [addingRule, setAddingRule] = useState(false);
  const [deletingRuleId, setDeletingRuleId] = useState<string | null>(null);

  const changePreset = async (preset: RoutingPreset) => {
    setBusyPreset(preset);
    try {
      await api.updatePreset(preset);
      await refreshAll();
      notify(`Preset -> ${preset}`);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusyPreset(null);
    }
  };

  const handleSyncRefilter = async (viaProxy: boolean) => {
    setSyncMode(viaProxy ? 'proxy' : 'direct');
    try {
      await api.syncRefilter(viaProxy);
      await refreshAll();
      notify('re:filter synced');
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setSyncMode(null);
    }
  };

  const handleAddRule = async (e: Event) => {
    e.preventDefault();
    if (!rulePattern.trim()) return;
    setAddingRule(true);
    try {
      await api.addCustomRule(ruleKind, rulePattern.trim(), ruleAction);
      setRulePattern('');
      await refreshAll();
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setAddingRule(false);
    }
  };

  const handleDeleteRule = async (id: string) => {
    setDeletingRuleId(id);
    try {
      await api.deleteCustomRule(id);
      await refreshAll();
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setDeletingRuleId(null);
    }
  };

  const handleTrace = async (e: Event) => {
    e.preventDefault();
    if (!traceInput.trim()) return;
    try {
      setTraceRes(await api.traceRoute(traceInput.trim(), traceMac || undefined));
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    }
  };

  const setDevicePolicy = async (mac: string, mode: DeviceMode, name?: string, ip?: string) => {
    const key = mac.toLowerCase();
    setBusyDevice((prev) => ({ ...prev, [key]: mode }));
    try {
      await api.updateDevice(mac, mode, name, ip);
      await refreshAll();
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusyDevice((prev) => {
        const next = { ...prev };
        delete next[key];
        return next;
      });
    }
  };

  return (
    <div className="stack-sm">
      {/* Preset Selector */}
      <section className="m3-card">
        <div className="card-header">
          <h3 className="card-title">{t('routingPresets')}</h3>
        </div>
        <SegmentedControl<RoutingPreset>
          value={routing?.preset ?? 'selective_refilter'}
          loadingValue={busyPreset}
          options={[
            { value: 'selective_refilter', label: t('presetRefilter') },
            { value: 'bypass_ru', label: t('presetBypassRu') },
            { value: 'all_proxy', label: t('presetAllProxy') },
            { value: 'direct_only', label: t('presetDirectOnly') },
          ]}
          onChange={changePreset}
        />
      </section>

      {/* re:filter Zero-.dat card */}
      <section className="m3-card">
        <div className="card-header">
          <h3 className="card-title">{t('refilterTitle')}</h3>
          <div className="chip-row">
            <span className="chip chip-primary">
              {t('domainsCount')}: {routing?.refilter_domain_count ?? 0}
            </span>
            <span className="chip">
              {t('cidrsCount')}: {routing?.refilter_cidr_count ?? 0}
            </span>
          </div>
        </div>
        <div className="chip-row">
          <select
            className="m3-select"
            aria-label={t('subAutoSync')}
            style={{ width: 'auto', padding: '5px 10px', fontSize: '0.8rem' }}
            value={routing?.refilter_auto_sync_hours ?? 24}
            onChange={(e) =>
              api
                .updateRefilterSchedule(Number((e.target as HTMLSelectElement).value))
                .then(refreshAll)
                .catch((err) => notify(String(err), true))
            }
          >
            <option value={0}>{t('subAutoSync')}: {t('subSyncOff')}</option>
            <option value={12}>{t('subAutoSync')}: {t('subSyncEvery12h')}</option>
            <option value={24}>{t('subAutoSync')}: {t('subSyncEvery24h')}</option>
            <option value={72}>{t('subAutoSync')}: {t('subSyncEvery72h')}</option>
            <option value={168}>{t('subAutoSync')}: {t('subSyncEvery168h')}</option>
          </select>
          <RippleButton
            variant="filled"
            size="sm"
            loading={syncMode === 'direct'}
            disabled={syncMode !== null}
            onClick={() => handleSyncRefilter(false)}
          >
            <IconRefresh size={15} /> {syncMode === 'direct' ? t('syncing') : t('syncRefilter')}
          </RippleButton>
          <RippleButton
            variant="tonal"
            size="sm"
            loading={syncMode === 'proxy'}
            disabled={syncMode !== null}
            onClick={() => handleSyncRefilter(true)}
          >
            {syncMode === 'proxy' ? t('syncing') : t('syncViaProxy')}
          </RippleButton>
        </div>
      </section>

      {/* 4-Stage Route Tracer */}
      <section className="m3-card">
        <div className="card-header">
          <h3 className="card-title">{t('quickTrace')}</h3>
          {traceRes && (
            <span className="chip chip-primary">
              {traceRes.decision.toUpperCase()} ({traceRes.duration_us} µs)
            </span>
          )}
        </div>
        <form onSubmit={handleTrace} style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
          <input
            className="m3-input"
            style={{ flex: '2 1 220px' }}
            placeholder={t('tracePlaceholder')}
            value={traceInput}
            onInput={(e) => setTraceInput((e.target as HTMLInputElement).value)}
          />
          <input
            className="m3-input mono"
            style={{ flex: '1 1 140px' }}
            placeholder="MAC (optional)"
            value={traceMac}
            onInput={(e) => setTraceMac((e.target as HTMLInputElement).value)}
          />
          <RippleButton type="submit" variant="tonal">
            {t('traceBtn')}
          </RippleButton>
        </form>
        {traceRes && (
          <div className="trace-pipeline">
            {traceRes.stages.map((s) => (
              <div key={s.stage} className={`trace-stage ${s.matched ? 'hit' : ''}`}>
                <div className="mono" style={{ fontWeight: 700 }}>{s.stage}</div>
                <div style={{ fontSize: '0.8rem', marginTop: '4px' }}>{s.detail}</div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Custom Rules */}
      <section className="m3-card">
        <div className="card-header">
          <h3 className="card-title">{t('customRules')}</h3>
        </div>
        <form onSubmit={handleAddRule} style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', marginBottom: '12px' }}>
          <select className="m3-select" style={{ flex: '1 1 130px' }} value={ruleKind} onChange={(e) => setRuleKind((e.target as HTMLSelectElement).value as RuleKind)}>
            <option value="domain_suffix">Domain Suffix</option>
            <option value="domain_exact">Domain Exact</option>
            <option value="cidr">CIDR</option>
          </select>
          <input
            className="m3-input"
            style={{ flex: '2 1 200px' }}
            placeholder={t('patternPlaceholder')}
            value={rulePattern}
            onInput={(e) => setRulePattern((e.target as HTMLInputElement).value)}
          />
          <select className="m3-select" style={{ flex: '1 1 110px' }} value={ruleAction} onChange={(e) => setRuleAction((e.target as HTMLSelectElement).value as RuleAction)}>
            <option value="proxy">Proxy</option>
            <option value="direct">Direct</option>
            <option value="block">Block</option>
          </select>
          <RippleButton type="submit" variant="filled" size="sm" loading={addingRule}>
            {t('addRule')}
          </RippleButton>
        </form>

        {(routing?.custom_rules.length ?? 0) > 0 && (
          <div style={{ overflowX: 'auto' }}>
            <table className="m3-table">
              <thead>
                <tr>
                  <th>Kind</th>
                  <th>Pattern</th>
                  <th>Action</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {routing?.custom_rules.map((r) => (
                  <tr key={r.id}>
                    <td>{r.kind}</td>
                    <td className="mono">{r.pattern}</td>
                    <td>
                      <span className={`chip ${r.action === 'proxy' ? 'chip-primary' : r.action === 'block' ? 'chip-error' : 'chip-success'}`}>
                        {r.action}
                      </span>
                    </td>
                    <td>
                      <RippleButton
                        variant="danger"
                        size="sm"
                        loading={deletingRuleId === r.id}
                        disabled={deletingRuleId !== null}
                        onClick={() => handleDeleteRule(r.id)}
                      >
                        <IconTrash size={14} />
                      </RippleButton>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* LAN Devices (merge live discovered + offline saved policy MACs) */}
      {(() => {
        const mergedDevices = [...devices];
        const knownMacs = new Set(devices.map((d) => d.mac.toLowerCase()));
        for (const saved of Object.values(routing?.devices ?? {})) {
          if (!knownMacs.has(saved.mac.toLowerCase())) {
            mergedDevices.push({
              mac: saved.mac,
              ip: saved.ip ?? 'offline',
              hostname: saved.name,
              online: false,
            });
          }
        }
        return (
          <section className="m3-card">
            <div className="card-header">
              <h3 className="card-title">{t('lanDevices')}</h3>
              <span className="chip">{mergedDevices.length}</span>
            </div>
            {mergedDevices.length === 0 ? (
              <div className="muted">No DHCP/ARP LAN devices discovered yet.</div>
            ) : (
              <div className="stack-sm" style={{ gap: '10px' }}>
                {mergedDevices.map((dev) => {
                  const mode = routing?.devices[dev.mac.toLowerCase()]?.mode ?? 'default';
                  return (
                    <div key={dev.mac} className="row-between">
                      <div>
                        <strong>{dev.hostname ?? dev.ip}</strong>{' '}
                        <span className="mono muted">
                          {dev.ip} · {dev.mac}
                        </span>
                        {dev.online && <span className="chip chip-success" style={{ marginLeft: '6px' }}>online</span>}
                      </div>
                      <SegmentedControl<DeviceMode>
                        value={mode}
                        loadingValue={busyDevice[dev.mac.toLowerCase()] ?? null}
                        options={[
                          { value: 'default', label: t('deviceDefault') },
                          { value: 'proxy_all', label: t('deviceProxy') },
                          { value: 'direct_all', label: t('deviceDirect') },
                        ]}
                        onChange={(next) => setDevicePolicy(dev.mac, next, dev.hostname, dev.ip === 'offline' ? undefined : dev.ip)}
                      />
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        );
      })()}
    </div>
  );
}
