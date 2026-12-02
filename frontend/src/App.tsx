import type { JSX } from 'preact';
import { useEffect } from 'preact/hooks';
import { api, setCsrfToken } from './api';
import {
  IconActivity,
  IconCpu,
  IconLogout,
  IconRoute,
  IconServer,
  IconShield,
} from './components/Icons';
import { RollbackBanner, RippleButton, SegmentedControl, ToastStack } from './components/M3Controls';
import { currentLang, setLanguage, t } from './i18n';
import {
  activeTab,
  bootstrapApp,
  disconnectRealtime,
  sessionState,
  syncAccessPreference,
} from './store';
import type { AppTab, Language } from './types';
import { AuthGate } from './views/AuthGate';
import { DiagnosticsView } from './views/DiagnosticsView';
import { EngineView } from './views/EngineView';
import { NodesView } from './views/NodesView';
import { OverviewView } from './views/OverviewView';
import { RoutingView } from './views/RoutingView';

export function App(): JSX.Element {
  useEffect(() => {
    void bootstrapApp();
  }, []);

  const sess = sessionState.value;

  const navItems: { id: AppTab; label: string; icon: JSX.Element }[] = [
    { id: 'overview', label: t('navOverview'), icon: <IconShield size={20} /> },
    { id: 'nodes', label: t('navNodes'), icon: <IconServer size={20} /> },
    { id: 'routing', label: t('navRouting'), icon: <IconRoute size={20} /> },
    { id: 'engine', label: t('navEngine'), icon: <IconCpu size={20} /> },
    { id: 'diagnostics', label: t('navDiagnostics'), icon: <IconActivity size={20} /> },
  ];

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch {
      /* ignore */
    }
    disconnectRealtime();
    setCsrfToken(null);
    sessionState.value = { initialized: true, authenticated: false };
  };

  if (!sess) {
    return (
      <div style={{ minHeight: '100vh', display: 'grid', placeItems: 'center' }}>
        <div className="chip chip-primary">Shunt…</div>
      </div>
    );
  }

  if (!sess.authenticated) {
    return (
      <>
        <AuthGate initialized={sess.initialized} />
        <ToastStack />
      </>
    );
  }

  const tab = activeTab.value;

  return (
    <div className="app-shell">
      <aside className="nav-rail" aria-label="Primary navigation">
        <div className="brand-mark" title={t('appName')}>
          S
        </div>
        {navItems.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`rail-item ${tab === item.id ? 'active' : ''}`}
            onClick={() => (activeTab.value = item.id)}
          >
            <span className="rail-pill">{item.icon}</span>
            <span className="rail-label">{item.label}</span>
          </button>
        ))}
        <div className="rail-spacer" />
        <button type="button" className="rail-item" onClick={handleLogout} title={t('logout')}>
          <span className="rail-pill">
            <IconLogout size={19} />
          </span>
          <span className="rail-label">{t('logout')}</span>
        </button>
      </aside>

      <div className="main-column">
        <header className="top-bar">
          <div className="top-title-group">
            <h1 className="top-title">{t('appName')}</h1>
            <span className="muted" style={{ fontSize: '0.82rem' }}>
              {t('appSubtitle')}
            </span>
          </div>
          <div className="top-actions">
            <SegmentedControl<Language>
              value={currentLang.value}
              options={[
                { value: 'ru', label: 'RU' },
                { value: 'en', label: 'EN' },
              ]}
              onChange={(lang) => {
                setLanguage(lang);
                void syncAccessPreference({ ui_language: lang });
              }}
            />
            <RippleButton
              variant="text"
              size="sm"
              className="mobile-only-logout"
              onClick={handleLogout}
              title={t('logout')}
            >
              <IconLogout size={18} />
            </RippleButton>
          </div>
        </header>

        <RollbackBanner />

        <main className="page-content" key={tab}>
          {tab === 'overview' && <OverviewView />}
          {tab === 'nodes' && <NodesView />}
          {tab === 'routing' && <RoutingView />}
          {tab === 'engine' && <EngineView />}
          {tab === 'diagnostics' && <DiagnosticsView />}
        </main>
      </div>

      <nav className="bottom-nav" aria-label="Mobile navigation">
        {navItems.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`rail-item ${tab === item.id ? 'active' : ''}`}
            style={{ width: 'auto', flex: 1 }}
            onClick={() => (activeTab.value = item.id)}
          >
            <span className="rail-pill">{item.icon}</span>
            <span className="rail-label">{item.label}</span>
          </button>
        ))}
      </nav>

      <ToastStack />
    </div>
  );
}
