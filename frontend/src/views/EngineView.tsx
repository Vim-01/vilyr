import type { JSX } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import { api, setCsrfToken } from '../api';
import { IconDownload, IconRefresh } from '../components/Icons';
import { M3Switch, RippleButton, SegmentedControl } from '../components/M3Controls';
import { currentLang, seedLabel, setLanguage, t } from '../i18n';
import {
  applyRollbackUpdate,
  applyThemePreference,
  disconnectRealtime,
  engineState,
  notify,
  refreshAll,
  rollbackBanner,
  sessionState,
  snapshotsState,
  syncAccessPreference,
  sysctlState,
  systemAccentDetected,
  themeMode,
  themeSeed,
} from '../store';
import { SEED_PRESETS } from '../theme/m3Theme';
import type { EngineKind, EngineTuning, Language, ThemeMode, ThemeSeed, TproxyMode } from '../types';

export function EngineView(): JSX.Element {
  const eng = engineState.value;
  const sysctl = sysctlState.value;
  const snaps = snapshotsState.value;
  const rbPending = rollbackBanner.value.pending;

  const [tuningDraft, setTuningDraft] = useState<EngineTuning | null>(null);
  const [importText, setImportText] = useState('');
  const [curPass, setCurPass] = useState('');
  const [newPass, setNewPass] = useState('');
  const [busy, setBusy] = useState(false);
  const [switchingEngine, setSwitchingEngine] = useState<EngineKind | null>(null);

  useEffect(() => {
    if (eng?.tuning) {
      setTuningDraft({ ...eng.tuning });
    }
  }, [eng?.tuning]);

  const handleSwitchEngine = async (target: EngineKind) => {
    setSwitchingEngine(target);
    try {
      const rb = await api.switchEngine(target, false);
      applyRollbackUpdate(rb);
      await refreshAll();
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setSwitchingEngine(null);
    }
  };

  const handleSaveTuning = async (e: Event) => {
    e.preventDefault();
    if (!tuningDraft || !eng?.tuning) return;
    setBusy(true);
    try {
      await api.updateTuning({
        ...tuningDraft,
        // Keep sysctl toggle strictly decoupled under /api/v1/system/sysctl
        low_ram_sysctl: eng.tuning.low_ram_sysctl,
      });
      await refreshAll();
      notify('Tuning saved');
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  };

  const handleToggleSysctl = async (enable: boolean) => {
    try {
      await api.updateSysctl(enable);
      await refreshAll();
      notify(`Low-RAM sysctl ${enable ? 'enabled' : 'reverted'}`);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    }
  };

  const handleExport = async () => {
    try {
      const json = await api.exportConfig();
      const blob = new Blob([json], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'vilyr-config-redacted.json';
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    }
  };

  const handleImport = async () => {
    if (!importText.trim()) return;
    setBusy(true);
    try {
      await api.importConfig(importText.trim());
      setImportText('');
      await refreshAll();
      notify('Configuration imported');
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  };

  const handleThemeChange = async (seed: ThemeSeed, mode: ThemeMode) => {
    applyThemePreference(seed, mode);
    await syncAccessPreference({ theme_seed: seed, theme_mode: mode });
  };

  const handleLangChange = async (lang: Language) => {
    setLanguage(lang);
    await syncAccessPreference({ ui_language: lang });
  };

  const handlePasswordChange = async (e: Event) => {
    e.preventDefault();
    if (newPass.length < 8) {
      notify(t('passwordWeak'), true);
      return;
    }
    setBusy(true);
    try {
      await api.changePassword(curPass, newPass);
      disconnectRealtime();
      setCsrfToken(null);
      sessionState.value = { initialized: true, authenticated: false };
      notify('Password updated — please sign in again');
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack-sm">
      {/* Dual-Core Switcher */}
      <section className="m3-card">
        <div className="card-header">
          <h3 className="card-title">{t('dualCoreTitle')}</h3>
          <div className="chip-row">
            <span className="chip">
              backend: {eng?.kernel_caps.backend ?? 'nftables'}
            </span>
            {eng?.kernel_caps.backend === 'iptables' ? (
              <>
                <span className="chip">
                  iptables: {eng.kernel_caps.has_iptables ? 'yes' : 'no'}
                </span>
                <span className="chip">
                  ipset: {eng.kernel_caps.has_ipset ? 'yes' : 'no'}
                </span>
                <span className="chip">
                  xt_TPROXY: {eng.kernel_caps.has_xt_tproxy ? 'yes' : 'no'}
                </span>
                <span className="chip">
                  xt_socket: {eng.kernel_caps.has_xt_socket ? 'yes' : 'no'}
                </span>
                <span className="chip">
                  xt_addrtype: {eng.kernel_caps.has_xt_addrtype ? 'yes' : 'no'}
                </span>
              </>
            ) : (
              <>
                <span className="chip">
                  nft_redir: {eng?.kernel_caps.has_nft_redir ? 'yes' : 'no'}
                </span>
                <span className="chip">
                  nft_tproxy: {eng?.kernel_caps.has_nft_tproxy ? 'yes' : 'no'}
                </span>
                <span className="chip">
                  nft_socket: {eng?.kernel_caps.has_nft_socket ? 'yes' : 'no'}
                </span>
                <span className="chip">
                  nft_fib: {eng?.kernel_caps.has_nft_fib ? 'yes' : 'no'}
                </span>
              </>
            )}
          </div>
        </div>
        <div className="grid-2">
          {(['xray_core', 'xray_rust'] as EngineKind[]).map((kind) => {
            const isSelected = eng?.tuning.engine === kind;
            const needsTproxy = kind === 'xray_rust' && eng?.effective_tproxy_mode === 'redirect';
            const binOk =
              kind === 'xray_core'
                ? eng?.available_binaries.xray_core_exists
                : eng?.available_binaries.xray_rust_exists;
            return (
              <div
                key={kind}
                className="m3-card"
                style={{
                  background: isSelected ? 'var(--md-primary-container)' : 'var(--md-surface-low)',
                  color: isSelected ? 'var(--md-on-primary-container)' : undefined,
                }}
              >
                <div className="row-between">
                  <strong>{kind === 'xray_core' ? 'Xray-core (Go, 40 MiB cap)' : 'xray-rust (Rust low-mem)'}</strong>
                  <div className="chip-row">
                    {needsTproxy && <span className="chip chip-warning">{t('requiresTproxy')}</span>}
                    <span className={`chip ${binOk ? 'chip-success' : 'chip-warning'}`}>
                      {binOk ? 'binary ready' : 'missing binary'}
                    </span>
                  </div>
                </div>
                <p className="muted" style={{ fontSize: '0.8rem', margin: '8px 0 12px' }}>
                  {kind === 'xray_core'
                    ? 'Full XHTTP, VLESS+REALITY, Hysteria2, and Go GOMEMLIMIT=40MiB GC profile.'
                    : `Zero-GC Rust data plane (XRAY_TUN_PROFILE=low-memory); requires Linux TPROXY (${
                        eng?.kernel_caps.backend === 'iptables'
                          ? 'xt_TPROXY + xt_socket'
                          : 'kmod-nft-tproxy + kmod-nft-socket'
                      }), no Hysteria2 outbound.`}
                </p>
                <RippleButton
                  size="sm"
                  variant={isSelected ? 'tonal' : 'filled'}
                  loading={switchingEngine === kind}
                  disabled={isSelected || rbPending || busy || switchingEngine !== null || needsTproxy}
                  onClick={() => handleSwitchEngine(kind)}
                >
                  {isSelected ? t('activeCore') : t('switchEngine')}
                </RippleButton>
              </div>
            );
          })}
        </div>
      </section>

      {/* Memory & Low-RAM Sysctl */}
      <section className="m3-card">
        <div className="card-header">
          <h3 className="card-title">{t('memoryTuning')}</h3>
        </div>
        {sysctl && (
          <div
            className="row-between"
            style={{
              background: 'var(--md-surface-low)',
              padding: '12px 14px',
              borderRadius: '14px',
              marginBottom: '14px',
            }}
          >
            <div>
              <div style={{ fontWeight: 700 }}>{t('lowRamSysctl')}</div>
              <div className="muted" style={{ fontSize: '0.8rem' }}>
                {t('lowRamSysctlDesc')} · rmem: <span className="mono">{sysctl.tcp_rmem}</span>
              </div>
            </div>
            <M3Switch checked={sysctl.low_ram_active} label={t('lowRamSysctl')} onChange={handleToggleSysctl} />
          </div>
        )}

        {tuningDraft && (
          <form onSubmit={handleSaveTuning}>
            <div className="grid-3">
              <div className="field">
                <label>GOMEMLIMIT (MiB)</label>
                <input
                  className="m3-input"
                  type="number"
                  min={1}
                  value={tuningDraft.go_mem_limit_mib}
                  onInput={(e) =>
                    setTuningDraft({ ...tuningDraft, go_mem_limit_mib: Number((e.target as HTMLInputElement).value) })
                  }
                />
              </div>
              <div className="field">
                <label>GOGC (%)</label>
                <input
                  className="m3-input"
                  type="number"
                  min={1}
                  value={tuningDraft.go_gc_percent}
                  onInput={(e) =>
                    setTuningDraft({ ...tuningDraft, go_gc_percent: Number((e.target as HTMLInputElement).value) })
                  }
                />
              </div>
              <div className="field">
                <label>bufferSize (KiB)</label>
                <input
                  className="m3-input"
                  type="number"
                  min={1}
                  value={tuningDraft.buffer_size_kib}
                  onInput={(e) =>
                    setTuningDraft({ ...tuningDraft, buffer_size_kib: Number((e.target as HTMLInputElement).value) })
                  }
                />
              </div>
              <div className="field">
                <label>Intercept Mode</label>
                <select
                  className="m3-select"
                  value={tuningDraft.tproxy_mode}
                  onChange={(e) =>
                    setTuningDraft({ ...tuningDraft, tproxy_mode: (e.target as HTMLSelectElement).value as TproxyMode })
                  }
                >
                  <option value="auto">auto</option>
                  <option value="redirect">redirect</option>
                  <option value="tproxy">tproxy</option>
                </select>
              </div>
              <div className="field">
                <label>Upstream DNS</label>
                <input
                  className="m3-input mono"
                  value={tuningDraft.upstream_dns}
                  onInput={(e) =>
                    setTuningDraft({ ...tuningDraft, upstream_dns: (e.target as HTMLInputElement).value })
                  }
                />
              </div>
              <div className="field">
                <label>Fallback DNS</label>
                <input
                  className="m3-input mono"
                  value={tuningDraft.upstream_dns_fallback}
                  onInput={(e) =>
                    setTuningDraft({ ...tuningDraft, upstream_dns_fallback: (e.target as HTMLInputElement).value })
                  }
                />
              </div>
              <div className="field">
                <label>{t('xrayBinPathLabel')}</label>
                <input
                  className="m3-input mono"
                  placeholder="/usr/bin/xray"
                  value={tuningDraft.xray_bin_path}
                  onInput={(e) =>
                    setTuningDraft({ ...tuningDraft, xray_bin_path: (e.target as HTMLInputElement).value })
                  }
                />
              </div>
              <div className="field">
                <label>{t('xrayRustBinPathLabel')}</label>
                <input
                  className="m3-input mono"
                  placeholder="/usr/bin/xray-rust"
                  value={tuningDraft.xray_rust_bin_path}
                  onInput={(e) =>
                    setTuningDraft({ ...tuningDraft, xray_rust_bin_path: (e.target as HTMLInputElement).value })
                  }
                />
              </div>
            </div>
            <div
              className="row-between"
              style={{
                background: 'var(--md-surface-low)',
                padding: '12px 14px',
                borderRadius: '14px',
                margin: '12px 0 14px',
              }}
            >
              <div>
                <div style={{ fontWeight: 700 }}>{t('blockClientDohDot')}</div>
                <div className="muted" style={{ fontSize: '0.8rem' }}>
                  {t('blockClientDohDotDesc')}
                </div>
              </div>
              <M3Switch
                checked={Boolean(tuningDraft.block_client_doh_dot)}
                label={t('blockClientDohDot')}
                onChange={(checked) => setTuningDraft({ ...tuningDraft, block_client_doh_dot: checked })}
              />
            </div>
            <RippleButton type="submit" loading={busy} variant="filled" size="sm">
              {t('applyTuning')}
            </RippleButton>
          </form>
        )}
      </section>

      {/* Material You Appearance */}
      <section className="m3-card">
        <div className="card-header">
          <h3 className="card-title">{t('appearanceTitle')}</h3>
          {themeSeed.value === 'system' && (
            <span className="chip">{systemAccentDetected.value ? 'OS AccentColor active' : 'Default Ocean fallback'}</span>
          )}
        </div>
        <div className="grid-2">
          <div>
            <div className="muted" style={{ marginBottom: '8px' }}>{t('themeSeedLabel')}</div>
            <div className="swatch-row">
              {SEED_PRESETS.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  title={seedLabel(p.id)}
                  aria-label={seedLabel(p.id)}
                  aria-pressed={themeSeed.value === p.id}
                  className={`swatch ${themeSeed.value === p.id ? 'active' : ''}`}
                  style={{ background: p.swatch }}
                  onClick={() => handleThemeChange(p.id, themeMode.value)}
                />
              ))}
            </div>
          </div>
          <div className="stack-sm">
            <div>
              <div className="muted" style={{ marginBottom: '6px' }}>{t('themeModeLabel')}</div>
              <SegmentedControl<ThemeMode>
                value={themeMode.value}
                options={[
                  { value: 'auto', label: t('modeAuto') },
                  { value: 'light', label: t('modeLight') },
                  { value: 'dark', label: t('modeDark') },
                ]}
                onChange={(m) => handleThemeChange(themeSeed.value, m)}
              />
            </div>
            <div>
              <div className="muted" style={{ marginBottom: '6px' }}>{t('langLabel')}</div>
              <SegmentedControl<Language>
                value={currentLang.value}
                options={[
                  { value: 'ru', label: 'Русский' },
                  { value: 'en', label: 'English' },
                ]}
                onChange={handleLangChange}
              />
            </div>
          </div>
        </div>
      </section>

      {/* Snapshots & Backup */}
      <section className="m3-card">
        <div className="card-header">
          <h3 className="card-title">{t('snapshotsTitle')}</h3>
          <div className="chip-row">
            <RippleButton
              variant="tonal"
              size="sm"
              onClick={() => api.createSnapshot('manual').then(refreshAll).catch((e) => notify(String(e), true))}
            >
              <IconRefresh size={14} /> {t('createSnapshot')}
            </RippleButton>
            <RippleButton variant="outlined" size="sm" onClick={handleExport}>
              <IconDownload size={14} /> {t('exportConfig')}
            </RippleButton>
          </div>
        </div>
        {snaps.length > 0 && (
          <div className="stack-sm" style={{ gap: '8px', marginBottom: '12px' }}>
            {snaps.map((s) => (
              <div key={s.id} className="row-between">
                <span className="mono">{s.id} ({s.size_bytes} B)</span>
                <RippleButton
                  variant="outlined"
                  size="sm"
                  onClick={() => api.restoreSnapshot(s.id).then(refreshAll).catch((e) => notify(String(e), true))}
                >
                  {t('restore')}
                </RippleButton>
              </div>
            ))}
          </div>
        )}
        <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'flex-start' }}>
          <textarea
            rows={3}
            className="m3-textarea mono"
            style={{ flex: '1 1 260px' }}
            placeholder='{"schema_version": 1, ...}'
            value={importText}
            onInput={(e) => setImportText((e.target as HTMLTextAreaElement).value)}
          />
          <RippleButton variant="tonal" size="sm" disabled={busy || !importText.trim()} onClick={handleImport}>
            {t('importConfig')}
          </RippleButton>
        </div>
      </section>

      {/* Change Password */}
      <section className="m3-card">
        <div className="card-header">
          <h3 className="card-title">{t('changePassword')}</h3>
        </div>
        <form onSubmit={handlePasswordChange} style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
          <input
            type="password"
            className="m3-input"
            style={{ flex: '1 1 180px' }}
            placeholder={t('currentPass')}
            value={curPass}
            onInput={(e) => setCurPass((e.target as HTMLInputElement).value)}
            required
          />
          <input
            type="password"
            className="m3-input"
            style={{ flex: '1 1 180px' }}
            placeholder={t('newPass')}
            value={newPass}
            onInput={(e) => setNewPass((e.target as HTMLInputElement).value)}
            required
          />
          <RippleButton type="submit" disabled={busy} variant="tonal" size="sm">
            {t('updatePass')}
          </RippleButton>
        </form>
      </section>
    </div>
  );
}
