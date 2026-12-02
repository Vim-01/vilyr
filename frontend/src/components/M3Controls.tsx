import type { ComponentChildren, JSX } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import { api } from '../api';
import { t } from '../i18n';
import { applyRollbackUpdate, notify, refreshAll, rollbackBanner, toasts } from '../store';
import type { ActivationProbeReport, CoreStatus } from '../types';

export type ButtonVariant = 'filled' | 'tonal' | 'outlined' | 'text' | 'danger';

interface RippleButtonProps {
  children: ComponentChildren;
  variant?: ButtonVariant;
  size?: 'md' | 'sm';
  disabled?: boolean;
  loading?: boolean;
  type?: 'button' | 'submit';
  className?: string;
  onClick?: (e: MouseEvent) => void;
  title?: string;
}

export function RippleButton({
  children,
  variant = 'filled',
  size = 'md',
  disabled = false,
  loading = false,
  type = 'button',
  className = '',
  onClick,
  title,
}: RippleButtonProps): JSX.Element {
  const isBlocked = disabled || loading;
  const handleClick = (e: MouseEvent) => {
    if (isBlocked) return;
    const btn = e.currentTarget as HTMLButtonElement;
    const rect = btn.getBoundingClientRect();
    const d = Math.max(rect.width, rect.height);
    const wave = document.createElement('span');
    wave.className = 'ripple-wave';
    wave.style.width = `${d}px`;
    wave.style.height = `${d}px`;
    wave.style.left = `${(e.clientX || rect.left + rect.width / 2) - rect.left - d / 2}px`;
    wave.style.top = `${(e.clientY || rect.top + rect.height / 2) - rect.top - d / 2}px`;
    btn.appendChild(wave);
    window.setTimeout(() => wave.remove(), 500);
    onClick?.(e);
  };

  return (
    <button
      type={type}
      disabled={isBlocked}
      aria-busy={loading || undefined}
      title={title}
      className={`m3-btn m3-btn-${variant} ${size === 'sm' ? 'm3-btn-sm' : ''} ${loading ? 'is-loading' : ''} ${className}`}
      onClick={handleClick}
    >
      {loading && <span className="m3-spinner" aria-hidden="true" />}
      {children}
    </button>
  );
}

interface M3SwitchProps {
  checked: boolean;
  disabled?: boolean;
  label?: string;
  onChange: (next: boolean) => void;
}

export function M3Switch({ checked, disabled, label, onChange }: M3SwitchProps): JSX.Element {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      className={`m3-switch ${checked ? 'on' : ''}`}
      onClick={() => !disabled && onChange(!checked)}
    >
      <span className="m3-switch-thumb">{checked ? '✓' : '×'}</span>
    </button>
  );
}

export interface SegmentedOption<T extends string> {
  value: T;
  label: string;
  dot?: boolean;
  tone?: 'primary' | 'tertiary';
}

export function SegmentedControl<T extends string>({
  options,
  value,
  loadingValue = null,
  disabled = false,
  size = 'md',
  onChange,
}: {
  options: SegmentedOption<T>[];
  value: T;
  loadingValue?: T | null;
  disabled?: boolean;
  size?: 'sm' | 'md';
  onChange: (val: T) => void;
}): JSX.Element {
  const locked = disabled || loadingValue != null;
  return (
    <div
      className={`segmented ${size === 'sm' ? 'segmented-sm' : ''}`}
      role="group"
    >
      {options.map((opt) => {
        const isLoading = loadingValue === opt.value;
        const isActive = opt.value === value;
        const toneCls = opt.tone === 'tertiary' ? 'tone-tertiary' : '';
        return (
          <button
            key={opt.value}
            type="button"
            disabled={locked}
            aria-pressed={isActive}
            aria-busy={isLoading || undefined}
            className={`seg-btn ${toneCls} ${isActive ? 'active' : ''} ${isLoading ? 'is-loading' : ''}`}
            onClick={() => {
              if (!locked && opt.value !== value) {
                onChange(opt.value);
              }
            }}
          >
            {isLoading && <span className="m3-spinner" aria-hidden="true" />}
            {!isLoading && opt.dot && isActive && <span className="live-dot" aria-hidden="true" />}
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}

export function ModalSheet({
  open,
  title,
  onClose,
  children,
}: {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ComponentChildren;
}): JSX.Element | null {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div
      className="modal-backdrop"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="modal-sheet" role="dialog" aria-modal="true" aria-label={title}>
        <div className="card-header">
          <h3 className="card-title">{title}</h3>
          <RippleButton variant="text" size="sm" onClick={onClose} title="Close">
            ✕
          </RippleButton>
        </div>
        {children}
      </div>
    </div>
  );
}

export function CoreStatusChip({
  status,
  bypass,
}: {
  status: CoreStatus;
  bypass: boolean;
}): JSX.Element {
  if (bypass) {
    return <span className="chip chip-warning">{t('statusBypass')}</span>;
  }
  if (status === 'running') {
    return <span className="chip chip-success">{t('statusRunning')}</span>;
  }
  if (status === 'safe_mode') {
    return <span className="chip chip-error">{t('statusSafeMode')}</span>;
  }
  if (status === 'starting') {
    return <span className="chip chip-primary">{t('statusStarting')}</span>;
  }
  return <span className="chip">{t('statusStopped')}</span>;
}

export function RollbackBanner(): JSX.Element | null {
  const rb = rollbackBanner.value;
  const [busyAction, setBusyAction] = useState<'confirm' | 'revert' | null>(null);
  const [probeBusy, setProbeBusy] = useState(false);
  const [probeRes, setProbeRes] = useState<ActivationProbeReport | null>(null);

  const runProbe = async (cancelledRef?: { cancelled: boolean }) => {
    setProbeBusy(true);
    try {
      const res = await api.probeActivation();
      if (!cancelledRef?.cancelled) {
        setProbeRes(res);
      }
    } catch (err) {
      if (!cancelledRef?.cancelled) {
        setProbeRes({
          ok: false,
          checks: [],
          summary_ttfb_ms: 0,
          summary_bytes: 0,
          summary_speed_mbps: 0,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      if (!cancelledRef?.cancelled) {
        setProbeBusy(false);
      }
    }
  };

  useEffect(() => {
    if (!rb.pending) {
      setProbeRes(null);
      setProbeBusy(false);
      return;
    }
    const state = { cancelled: false };
    setProbeRes(null);
    const timer = window.setTimeout(() => {
      void runProbe(state);
    }, 600);
    return () => {
      state.cancelled = true;
      clearTimeout(timer);
    };
  }, [rb.pending, rb.reason]);

  if (!rb.pending) return null;

  const pct = Math.max(0, Math.min(100, (rb.remaining_secs / 30) * 100));
  const dash = 100.5;
  const offset = dash - (dash * pct) / 100;

  const confirmNow = async () => {
    setBusyAction('confirm');
    try {
      const next = await api.confirmActivation();
      applyRollbackUpdate(next);
      await refreshAll();
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusyAction(null);
    }
  };

  const revertNow = async () => {
    setBusyAction('revert');
    try {
      await api.revertActivation();
      applyRollbackUpdate({ pending: false, remaining_secs: 0 });
      await refreshAll();
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div className="rollback-banner" role="alert">
      <div style={{ display: 'flex', alignItems: 'center', gap: '12px', flex: '1 1 320px' }}>
        <svg width="40" height="40" viewBox="0 0 40 40" aria-hidden="true">
          <circle cx="20" cy="20" r="16" fill="none" stroke="currentColor" stroke-opacity="0.24" stroke-width="4" />
          <circle
            cx="20"
            cy="20"
            r="16"
            fill="none"
            stroke="currentColor"
            stroke-width="4"
            stroke-dasharray={dash}
            stroke-dashoffset={offset}
            transform="rotate(-90 20 20)"
          />
          <text x="20" y="24" text-anchor="middle" fill="currentColor" font-size="11" font-weight="700">
            {rb.remaining_secs}s
          </text>
        </svg>
        <div>
          <div style={{ fontWeight: 700 }}>{t('rollbackTitle')}</div>
          <div style={{ fontSize: '0.84rem' }}>
            {t('rollbackDesc')} <strong>{rb.remaining_secs}s</strong>
            {rb.reason ? ` (${rb.reason})` : ''}
          </div>
          <div className="chip-row" style={{ marginTop: '6px' }}>
            {probeBusy && (
              <span className="chip chip-primary">
                <span className="btn-spinner" aria-hidden="true" /> {t('probeRunning')}
              </span>
            )}
            {!probeBusy && probeRes?.ok && (
              <span className="chip chip-success">
                ✓ {t('probeOk')}: TTFB {probeRes.summary_ttfb_ms} ms ·{' '}
                {Math.round(probeRes.summary_bytes / 1024)} KiB ({probeRes.summary_speed_mbps.toFixed(1)} Mbps)
              </span>
            )}
            {!probeBusy && probeRes && !probeRes.ok && (
              <span className="chip chip-error">
                ⚠ {t('probeFail')}: {probeRes.error ?? 'error'}
              </span>
            )}
          </div>
        </div>
      </div>
      <div className="chip-row">
        <RippleButton
          variant="tonal"
          size="sm"
          loading={probeBusy}
          disabled={busyAction !== null || probeBusy}
          onClick={() => void runProbe()}
        >
          {t('probeRetest')}
        </RippleButton>
        <RippleButton
          variant="outlined"
          size="sm"
          loading={busyAction === 'revert'}
          disabled={busyAction !== null}
          onClick={revertNow}
        >
          {t('rollbackRevert')}
        </RippleButton>
        <RippleButton
          variant="filled"
          size="sm"
          loading={busyAction === 'confirm'}
          disabled={busyAction !== null}
          onClick={confirmNow}
        >
          {t('rollbackConfirm')}
        </RippleButton>
      </div>
    </div>
  );
}

export function ToastStack(): JSX.Element {
  return (
    <div className="toast-stack" aria-live="polite">
      {toasts.value.map((item) => (
        <div key={item.id} className={`toast ${item.isError ? 'toast-error' : ''}`}>
          {item.message}
        </div>
      ))}
    </div>
  );
}
