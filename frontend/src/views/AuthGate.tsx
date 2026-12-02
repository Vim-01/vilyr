import type { JSX } from 'preact';
import { useState } from 'preact/hooks';
import { api, setCsrfToken } from '../api';
import { RippleButton, SegmentedControl } from '../components/M3Controls';
import { currentLang, seedLabel, setLanguage, t } from '../i18n';
import {
  applyThemePreference,
  notify,
  refreshAll,
  sessionState,
  startRealtime,
  syncAccessPreference,
  themeMode,
  themeSeed,
} from '../store';
import { SEED_PRESETS } from '../theme/m3Theme';
import type { Language, ThemeSeed } from '../types';

export function AuthGate({ initialized }: { initialized: boolean }): JSX.Element {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const strengthLabel = () => {
    if (password.length < 8) return t('passwordWeak');
    if (password.length < 12) return t('passwordFair');
    return t('passwordStrong');
  };

  const handleSubmit = async (e: Event) => {
    e.preventDefault();
    if (busy) return;
    setErrMsg(null);
    if (!initialized && password.length < 8) {
      setErrMsg(t('passwordWeak'));
      return;
    }
    setBusy(true);
    try {
      const sess = initialized
        ? await api.login(username.trim(), password)
        : await api.setup(username.trim(), password);
      setCsrfToken(sess.csrf_token);
      sessionState.value = sess;
      if (!initialized) {
        // Persist user's initial setup language & palette before refreshAll hydrates state
        await api
          .updateAccess({
            listen_addr: '0.0.0.0:18443',
            lan_cidr: '192.168.0.0/16',
            ui_language: currentLang.value,
            theme_seed: themeSeed.value,
            theme_mode: themeMode.value,
          })
          .catch(() => syncAccessPreference({}));
      }
      await refreshAll();
      startRealtime();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setErrMsg(msg);
      notify(msg, true);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'grid',
        placeItems: 'center',
        padding: '20px',
      }}
    >
      <div className="m3-card m3-card-elevated" style={{ maxWidth: '460px', width: '100%' }}>
        <div className="row-between" style={{ marginBottom: '12px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            <div className="brand-mark" style={{ marginBottom: 0 }}>
              S
            </div>
            <div>
              <h1 style={{ margin: 0, fontSize: '1.25rem' }}>
                {initialized ? t('loginTitle') : t('setupTitle')}
              </h1>
              <div className="muted">{t('appSubtitle')}</div>
            </div>
          </div>
          <SegmentedControl<Language>
            value={currentLang.value}
            options={[
              { value: 'ru', label: 'RU' },
              { value: 'en', label: 'EN' },
            ]}
            onChange={setLanguage}
          />
        </div>

        <p className="muted" style={{ marginTop: 0, marginBottom: '16px' }}>
          {initialized ? t('loginDesc') : t('setupDesc')}
        </p>

        <form onSubmit={handleSubmit}>
          <div className="field">
            <label for="auth-user">{t('username')}</label>
            <input
              id="auth-user"
              className="m3-input"
              value={username}
              onInput={(e) => setUsername((e.target as HTMLInputElement).value)}
              autocomplete="username"
              required
            />
          </div>

          <div className="field">
            <label for="auth-pass">{t('password')}</label>
            <div style={{ display: 'flex', gap: '8px' }}>
              <input
                id="auth-pass"
                type={showPass ? 'text' : 'password'}
                className="m3-input"
                value={password}
                onInput={(e) => setPassword((e.target as HTMLInputElement).value)}
                autocomplete={initialized ? 'current-password' : 'new-password'}
                required
              />
              <RippleButton variant="tonal" size="sm" onClick={() => setShowPass(!showPass)}>
                {showPass ? '🙈' : '👁'}
              </RippleButton>
            </div>
            {!initialized && (
              <div className="muted" style={{ fontSize: '0.78rem' }}>
                {strengthLabel()}
              </div>
            )}
          </div>

          {errMsg && (
            <div className="chip chip-error" style={{ width: '100%', padding: '8px 12px', marginBottom: '12px' }}>
              {errMsg}
            </div>
          )}

          <div className="field">
            <label>{t('themeSeedLabel')}</label>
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
                  onClick={() => applyThemePreference(p.id as ThemeSeed, themeMode.value)}
                />
              ))}
            </div>
          </div>

          <RippleButton type="submit" disabled={busy} className="" variant="filled">
            {busy ? '...' : initialized ? t('signIn') : t('createAdmin')}
          </RippleButton>
        </form>
      </div>
    </div>
  );
}
