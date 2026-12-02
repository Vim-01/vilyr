import type { JSX } from 'preact';
import { useState } from 'preact/hooks';
import { api } from '../api';
import { IconDownload, IconPlay } from '../components/Icons';
import { RippleButton } from '../components/M3Controls';
import { t } from '../i18n';
import { logLines, notify } from '../store';
import type { SelfCheckReport } from '../types';

export function DiagnosticsView(): JSX.Element {
  const [report, setReport] = useState<SelfCheckReport | null>(null);
  const [filter, setFilter] = useState('');
  const [pausedLines, setPausedLines] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);

  const handleSelfCheck = async () => {
    setBusy(true);
    try {
      setReport(await api.runSelfCheck());
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  };

  const handleDownloadBundle = async () => {
    try {
      const bundle = await api.getBundle();
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'shunt-diagnostic-bundle.json';
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    }
  };

  const lines = pausedLines ?? logLines.value;
  const paused = pausedLines !== null;
  const visibleLogs = filter.trim()
    ? lines.filter((l) => l.toLowerCase().includes(filter.trim().toLowerCase()))
    : lines;

  const handleCopyLogs = async () => {
    const text = visibleLogs.join('\n');
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        notify('Copied');
        return;
      }
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.cssText = 'position:fixed;opacity:0;pointer-events:none';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      if (ok) notify('Copied');
      else notify('Copy not supported by browser', true);
    } catch {
      notify('Copy failed', true);
    }
  };

  return (
    <div className="stack-sm">
      <section className="m3-card">
        <div className="card-header">
          <h3 className="card-title">{t('selfCheckTitle')}</h3>
          <div className="chip-row">
            <RippleButton variant="filled" size="sm" disabled={busy} onClick={handleSelfCheck}>
              <IconPlay size={14} /> {t('runSelfCheck')}
            </RippleButton>
            <RippleButton variant="outlined" size="sm" onClick={handleDownloadBundle}>
              <IconDownload size={14} /> {t('downloadBundle')}
            </RippleButton>
          </div>
        </div>
        {report && (
          <div className="grid-2">
            {report.checks.map((c) => (
              <div
                key={c.name}
                className="m3-card"
                style={{
                  padding: '12px 14px',
                  background: c.ok ? 'var(--md-success-container)' : 'var(--md-error-container)',
                  color: c.ok ? 'var(--md-on-success-container)' : 'var(--md-on-error-container)',
                }}
              >
                <div className="row-between">
                  <strong className="mono">{c.name}</strong>
                  <span>{c.ok ? 'PASS' : 'FAIL'}</span>
                </div>
                <div style={{ fontSize: '0.82rem', marginTop: '4px' }}>{c.detail}</div>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="m3-card">
        <div className="card-header">
          <h3 className="card-title">{t('liveLogs')}</h3>
          <div className="chip-row">
            <RippleButton
              variant="tonal"
              size="sm"
              onClick={() => setPausedLines(paused ? null : [...logLines.value])}
            >
              {paused ? 'Resume' : 'Pause'}
            </RippleButton>
            <RippleButton variant="text" size="sm" onClick={handleCopyLogs}>
              Copy
            </RippleButton>
          </div>
        </div>
        <div style={{ display: 'flex', gap: '8px', marginBottom: '10px' }}>
          <input
            className="m3-input mono"
            placeholder="Filter logs..."
            value={filter}
            onInput={(e) => setFilter((e.target as HTMLInputElement).value)}
          />
          {filter && (
            <RippleButton variant="text" size="sm" onClick={() => setFilter('')}>
              {t('clearFilter')}
            </RippleButton>
          )}
        </div>
        <div className="log-box">
          {visibleLogs.length === 0 ? '— no redacted log lines yet —' : visibleLogs.join('\n')}
        </div>
      </section>
    </div>
  );
}
