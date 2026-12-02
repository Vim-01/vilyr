import type { JSX } from 'preact';
import { useState } from 'preact/hooks';
import { api } from '../api';
import { IconEdit, IconPlay, IconPlus, IconRefresh, IconTrash, IconWarning } from '../components/Icons';
import { ModalSheet, RippleButton, SegmentedControl } from '../components/M3Controls';
import { t } from '../i18n';
import {
  applyRollbackUpdate,
  nodesState,
  notify,
  refreshAll,
  rollbackBanner,
  statusState,
  subsState,
} from '../store';
import type { NodeConfig, ParseOutcome, ProtocolKind, TransportKind, XhttpMode } from '../types';
import { UNCHANGED_SENTINEL } from '../types';

type SheetMode = 'paste' | 'subs' | 'manual';

export function NodesView(): JSX.Element {
  const nodes = nodesState.value;
  const subs = subsState.value;
  const activeId = statusState.value?.active_node_id;
  const coreStatus = statusState.value?.supervisor.status ?? 'stopped';
  const bypassEnabled = statusState.value?.bypass_enabled ?? false;
  const rbPending = rollbackBanner.value.pending;

  const [sheetOpen, setSheetOpen] = useState(false);
  const [sheetTab, setSheetTab] = useState<SheetMode>('paste');
  const [rawLinks, setRawLinks] = useState('');
  const [preview, setPreview] = useState<ParseOutcome | null>(null);
  const [busy, setBusy] = useState(false);
  const [activatingId, setActivatingId] = useState<string | null>(null);
  const [probingTarget, setProbingTarget] = useState<string | null>(null);
  const [syncingSubKey, setSyncingSubKey] = useState<string | null>(null);

  const [subName, setSubName] = useState('');
  const [subUrl, setSubUrl] = useState('');
  const [subHours, setSubHours] = useState(24);

  // Manual form + Edit form share same modal structure cleanly
  const [editNode, setEditNode] = useState<NodeConfig | null>(null);
  const [mName, setMName] = useState('');
  const [mProto, setMProto] = useState<ProtocolKind>('vless');
  const [mAddr, setMAddr] = useState('');
  const [mPort, setMPort] = useState(443);
  const [mSecret, setMSecret] = useState('');
  const [mTransport, setMTransport] = useState<TransportKind>('xhttp');
  const [mXhttpMode, setMXhttpMode] = useState<XhttpMode>('auto');
  const [mPath, setMPath] = useState('/');
  const [mHost, setMHost] = useState('');
  const [mMaxPost, setMMaxPost] = useState<string>('');
  const [mSec, setMSec] = useState('reality');
  const [mSni, setMSni] = useState('www.google.com');
  const [mFp, setMFp] = useState('chrome');
  const [mPbk, setMPbk] = useState('');
  const [mSid, setMSid] = useState('');

  const openNewManual = () => {
    setEditNode(null);
    setMName('Edge Server');
    setMProto('vless');
    setMAddr('');
    setMPort(443);
    setMSecret('');
    setMTransport('xhttp');
    setMXhttpMode('packet-up');
    setMPath('/xhttp');
    setMHost('');
    setMMaxPost('65536');
    setMSec('reality');
    setMSni('www.google.com');
    setMFp('chrome');
    setMPbk('');
    setMSid('');
    setSheetTab('manual');
    setSheetOpen(true);
  };

  const openEditModal = (node: NodeConfig) => {
    setEditNode(node);
    setMName(node.name);
    setMProto(node.protocol);
    setMAddr(node.address);
    setMPort(node.port);
    setMSecret(node.secret);
    setMTransport(node.transport);
    setMXhttpMode(node.xhttp_mode ?? 'auto');
    setMPath(node.path ?? '');
    setMHost(node.host ?? '');
    setMMaxPost(node.xhttp_extra?.scMaxEachPostBytes ? String(node.xhttp_extra.scMaxEachPostBytes) : '');
    setMSec(node.tls.security);
    setMSni(node.tls.sni);
    setMFp(node.tls.fingerprint || 'chrome');
    setMPbk(node.tls.public_key ?? '');
    setMSid(node.tls.short_id ?? '');
    setSheetTab('manual');
    setSheetOpen(true);
  };

  const handlePreview = async () => {
    if (!rawLinks.trim()) return;
    setBusy(true);
    try {
      setPreview(await api.parseNodes(rawLinks));
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  };

  const handleImportUri = async () => {
    if (!rawLinks.trim()) return;
    setBusy(true);
    try {
      const outcome = await api.importUri(rawLinks);
      await refreshAll();
      notify(`Imported ${outcome.nodes.length} server(s)`);
      setRawLinks('');
      setPreview(null);
      setSheetOpen(false);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  };

  const handleSaveManual = async (e: Event) => {
    e.preventDefault();
    setBusy(true);
    try {
      const maxPostNum = mMaxPost.trim() ? Number(mMaxPost) : undefined;
      const mergedExtra =
        mProto === 'vless' && mTransport === 'xhttp'
          ? {
              ...(editNode?.xhttp_extra ?? {}),
              ...(maxPostNum !== undefined ? { scMaxEachPostBytes: maxPostNum } : {}),
            }
          : undefined;
      if (mergedExtra && maxPostNum === undefined) {
        delete mergedExtra.scMaxEachPostBytes;
      }
      const nextExtra =
        mergedExtra && Object.keys(mergedExtra).length > 0 ? mergedExtra : undefined;

      const effectiveSec = mProto === 'hysteria2' ? 'tls' : mSec;
      const payload: NodeConfig = {
        id: editNode?.id ?? '',
        name: mName.trim(),
        protocol: mProto,
        address: mAddr.trim(),
        port: Number(mPort),
        secret: mSecret.trim(),
        transport: mProto === 'hysteria2' ? 'raw' : mTransport,
        xhttp_mode: mProto === 'vless' && mTransport === 'xhttp' ? mXhttpMode : undefined,
        path: mPath.trim() || undefined,
        host: mHost.trim() || undefined,
        xhttp_extra: nextExtra,
        tls: {
          ...(editNode?.tls ?? {}),
          security: effectiveSec,
          sni: mSni.trim(),
          fingerprint: mFp.trim() || 'chrome',
          alpn: editNode?.tls.alpn ?? [],
          public_key: effectiveSec === 'reality' ? mPbk.trim() || undefined : undefined,
          short_id: effectiveSec === 'reality' ? mSid.trim() || undefined : undefined,
          allow_insecure: editNode?.tls.allow_insecure ?? false,
        },
        hy2_obfs: editNode?.hy2_obfs,
        hy2_obfs_password: editNode?.hy2_obfs_password,
        hy2_up_mbps: editNode?.hy2_up_mbps,
        hy2_down_mbps: editNode?.hy2_down_mbps,
        subscription_id: editNode?.subscription_id,
        latency_ms: editNode?.latency_ms,
        last_probe_ok: editNode?.last_probe_ok,
        last_probe_error: editNode?.last_probe_error,
        guardrail_warnings: [],
      };

      if (editNode) {
        await api.updateNode(editNode.id, payload);
      } else {
        await api.addNode(payload);
      }
      await refreshAll();
      setSheetOpen(false);
      notify(editNode ? 'Node updated' : 'Node created');
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  };

  const handleActivate = async (id: string) => {
    setActivatingId(id);
    try {
      const rb = await api.activateNode(id, false);
      applyRollbackUpdate(rb);
      await refreshAll();
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setActivatingId(null);
    }
  };

  const handleProbe = async (id?: string) => {
    setProbingTarget(id ?? '__all__');
    try {
      if (id) {
        await api.probeNode(id);
      } else {
        await api.probeAll();
      }
      await refreshAll();
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setProbingTarget(null);
    }
  };

  const handleSyncSub = async (id: string, viaProxy: boolean) => {
    setSyncingSubKey(`${id}:${viaProxy ? 'proxy' : 'direct'}`);
    try {
      const res = await api.syncSubscription(id, viaProxy);
      await refreshAll();
      if (res.parse_errors && res.parse_errors.length > 0) {
        notify(`Synced ${res.synced_nodes} node(s); warnings: ${res.parse_errors.join('; ')}`, true);
      } else {
        notify(`Synced ${res.synced_nodes} node(s)`);
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setSyncingSubKey(null);
    }
  };

  const handleAddSub = async (e: Event) => {
    e.preventDefault();
    if (!subName.trim() || !subUrl.trim()) return;
    setBusy(true);
    try {
      const sub = await api.addSubscription(subName.trim(), subUrl.trim(), subHours);
      setSubName('');
      setSubUrl('');
      setSubHours(24);
      await handleSyncSub(sub.id, false);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack-sm">
      <div className="row-between">
        <div className="chip-row">
          <RippleButton
            variant="tonal"
            size="sm"
            loading={probingTarget === '__all__'}
            disabled={probingTarget !== null || nodes.length === 0}
            onClick={() => handleProbe()}
          >
            <IconRefresh size={15} /> {probingTarget === '__all__' ? t('probing') : t('probeAll')}
          </RippleButton>
          <span className="chip">{nodes.length} nodes</span>
        </div>
        <RippleButton
          variant="filled"
          size="sm"
          onClick={() => {
            setEditNode(null);
            setSheetTab('paste');
            setSheetOpen(true);
          }}
        >
          <IconPlus size={15} /> {t('addServer')}
        </RippleButton>
      </div>

      {/* Subscriptions Strip */}
      {subs.length > 0 && (
        <div className="m3-card">
          <div className="card-header">
            <h3 className="card-title">{t('subscriptions')}</h3>
          </div>
          <div className="stack-sm">
            {subs.map((s) => (
              <div key={s.id} className="row-between">
                <div>
                  <strong>{s.name}</strong>{' '}
                  <span className="chip">{s.node_count} nodes</span>
                  {s.last_error && <span className="chip chip-error">{s.last_error}</span>}
                </div>
                <div className="chip-row">
                  <select
                    className="m3-select"
                    aria-label={t('subAutoSync')}
                    style={{ width: 'auto', padding: '5px 10px', fontSize: '0.8rem' }}
                    value={s.auto_sync_hours}
                    onChange={(e) =>
                      api
                        .updateSubscription(s.id, Number((e.target as HTMLSelectElement).value))
                        .then(refreshAll)
                        .catch((err) => notify(String(err), true))
                    }
                  >
                    <option value={0}>{t('subAutoSync')}: {t('subSyncOff')}</option>
                    <option value={6}>{t('subAutoSync')}: {t('subSyncEvery6h')}</option>
                    <option value={12}>{t('subAutoSync')}: {t('subSyncEvery12h')}</option>
                    <option value={24}>{t('subAutoSync')}: {t('subSyncEvery24h')}</option>
                    <option value={72}>{t('subAutoSync')}: {t('subSyncEvery72h')}</option>
                  </select>
                  <RippleButton
                    variant="tonal"
                    size="sm"
                    loading={syncingSubKey === `${s.id}:direct`}
                    disabled={syncingSubKey !== null}
                    onClick={() => handleSyncSub(s.id, false)}
                  >
                    {syncingSubKey === `${s.id}:direct` ? t('syncing') : t('syncSub')}
                  </RippleButton>
                  <RippleButton
                    variant="outlined"
                    size="sm"
                    loading={syncingSubKey === `${s.id}:proxy`}
                    disabled={syncingSubKey !== null}
                    onClick={() => handleSyncSub(s.id, true)}
                  >
                    {syncingSubKey === `${s.id}:proxy` ? t('syncing') : t('syncViaProxy')}
                  </RippleButton>
                  <RippleButton
                    variant="danger"
                    size="sm"
                    onClick={() => api.deleteSubscription(s.id).then(refreshAll).catch((e) => notify(String(e), true))}
                  >
                    <IconTrash size={14} />
                  </RippleButton>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Nodes Grid */}
      <div className="grid-2">
        {nodes.map((node) => {
          const isActive = node.id === activeId;
          const isRunningActive = isActive && !bypassEnabled && coreStatus === 'running';
          return (
            <article
              key={node.id}
              className={`m3-card ${isActive ? 'm3-card-elevated' : ''}`}
              style={isActive ? { borderColor: 'var(--md-primary)' } : undefined}
            >
              <div className="card-header">
                <div>
                  <div style={{ fontWeight: 700, fontSize: '1rem' }}>{node.name}</div>
                  <div className="muted mono">
                    {node.address}:{node.port}
                  </div>
                </div>
                <div className="chip-row">
                  {isActive && <span className="chip chip-primary">{t('activeBadge')}</span>}
                  {node.latency_ms != null && (
                    <span className="chip chip-success">{node.latency_ms} ms</span>
                  )}
                  {node.last_probe_ok === false && <span className="chip chip-error">Timeout</span>}
                </div>
              </div>

              <div className="chip-row" style={{ marginBottom: '10px' }}>
                <span className="chip">{node.protocol.toUpperCase()}</span>
                <span className="chip">
                  {node.transport === 'xhttp' ? `XHTTP:${node.xhttp_mode ?? 'auto'}` : node.transport}
                </span>
                <span className="chip">{node.tls.security}</span>
                {node.xhttp_extra?.scMaxEachPostBytes && (
                  <span className="chip">post={Math.round(node.xhttp_extra.scMaxEachPostBytes / 1024)}K</span>
                )}
              </div>

              {node.guardrail_warnings.length > 0 && (
                <div className="stack-sm" style={{ gap: '6px', marginBottom: '12px' }}>
                  {node.guardrail_warnings.map((w) => (
                    <div
                      key={w.code}
                      className={`chip ${w.severity === 'critical' ? 'chip-error' : 'chip-warning'}`}
                      style={{ whiteSpace: 'normal', alignItems: 'flex-start', padding: '6px 10px' }}
                    >
                      <IconWarning size={14} />
                      <span>
                        {w.message}
                        {w.recommendation ? ` — ${w.recommendation}` : ''}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              <div className="chip-row">
                <RippleButton
                  variant={isActive ? 'tonal' : 'filled'}
                  size="sm"
                  loading={activatingId === node.id}
                  disabled={rbPending || activatingId !== null || isRunningActive}
                  onClick={() => handleActivate(node.id)}
                >
                  {activatingId === node.id ? (
                    t('activating')
                  ) : isRunningActive ? (
                    `✓ ${t('activeBadge')}`
                  ) : (
                    <>
                      <IconPlay size={14} /> {t('activate')}
                    </>
                  )}
                </RippleButton>
                <RippleButton
                  variant="outlined"
                  size="sm"
                  loading={probingTarget === node.id}
                  disabled={probingTarget !== null}
                  onClick={() => handleProbe(node.id)}
                >
                  {probingTarget === node.id ? t('probing') : t('probe')}
                </RippleButton>
                <RippleButton variant="text" size="sm" onClick={() => openEditModal(node)}>
                  <IconEdit size={14} /> {t('edit')}
                </RippleButton>
                <RippleButton
                  variant="danger"
                  size="sm"
                  onClick={() => api.deleteNode(node.id).then(refreshAll).catch((e) => notify(String(e), true))}
                >
                  <IconTrash size={14} />
                </RippleButton>
              </div>
            </article>
          );
        })}
      </div>

      <RippleButton
        variant="filled"
        className="fab"
        onClick={() => {
          setEditNode(null);
          setSheetTab('paste');
          setSheetOpen(true);
        }}
      >
        <IconPlus size={18} /> {t('addServer')}
      </RippleButton>

      <ModalSheet
        open={sheetOpen}
        title={editNode ? `${t('edit')}: ${editNode.name}` : t('addServer')}
        onClose={() => setSheetOpen(false)}
      >
        {!editNode && (
          <div style={{ marginBottom: '14px' }}>
            <SegmentedControl<SheetMode>
              value={sheetTab}
              options={[
                { value: 'paste', label: t('pasteUri') },
                { value: 'subs', label: t('subscriptions') },
                { value: 'manual', label: t('manualEntry') },
              ]}
              onChange={(tab) => {
                if (tab === 'manual') openNewManual();
                else setSheetTab(tab);
              }}
            />
          </div>
        )}

        {sheetTab === 'paste' && (
          <div className="stack-sm">
            <div className="field">
              <label>vless:// · hy2:// · Base64</label>
              <textarea
                rows={5}
                className="m3-textarea mono"
                placeholder="vless://uuid@host:443?type=xhttp&mode=packet-up&security=reality&pbk=...#Edge"
                value={rawLinks}
                onInput={(e) => setRawLinks((e.target as HTMLTextAreaElement).value)}
              />
            </div>
            <div className="chip-row">
              <RippleButton variant="tonal" disabled={busy} onClick={handlePreview}>
                {t('parsePreview')}
              </RippleButton>
              <RippleButton variant="filled" disabled={busy || !rawLinks.trim()} onClick={handleImportUri}>
                {t('importSelected')}
              </RippleButton>
            </div>
            {preview && (
              <div className="m3-card" style={{ padding: '12px' }}>
                <div>
                  Found: <strong>{preview.nodes.length}</strong> (skipped {preview.skipped_lines})
                </div>
                {preview.nodes.map((n) => (
                  <div key={n.id} style={{ marginTop: '8px', borderTop: '1px solid var(--md-outline-variant)', paddingTop: '6px' }}>
                    <strong>{n.name}</strong> ({n.protocol} · {n.transport} · {n.address}:{n.port})
                    {n.guardrail_warnings.map((w) => (
                      <div key={w.code} className="chip chip-warning" style={{ marginTop: '4px', whiteSpace: 'normal' }}>
                        <IconWarning size={13} /> {w.message}
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {sheetTab === 'subs' && (
          <form onSubmit={handleAddSub}>
            <div className="field">
              <label>{t('subName')}</label>
              <input className="m3-input" value={subName} onInput={(e) => setSubName((e.target as HTMLInputElement).value)} required />
            </div>
            <div className="field">
              <label>{t('subUrl')}</label>
              <input className="m3-input" type="url" value={subUrl} onInput={(e) => setSubUrl((e.target as HTMLInputElement).value)} required />
            </div>
            <div className="field">
              <label>{t('subAutoSync')}</label>
              <select className="m3-select" value={subHours} onChange={(e) => setSubHours(Number((e.target as HTMLSelectElement).value))}>
                <option value={0}>{t('subSyncOff')}</option>
                <option value={6}>{t('subSyncEvery6h')}</option>
                <option value={12}>{t('subSyncEvery12h')}</option>
                <option value={24}>{t('subSyncEvery24h')}</option>
                <option value={72}>{t('subSyncEvery72h')}</option>
              </select>
            </div>
            <RippleButton type="submit" disabled={busy} variant="filled">
              {t('addSub')}
            </RippleButton>
          </form>
        )}

        {sheetTab === 'manual' && (
          <form onSubmit={handleSaveManual}>
            <div className="grid-2">
              <div className="field">
                <label>Name</label>
                <input className="m3-input" value={mName} onInput={(e) => setMName((e.target as HTMLInputElement).value)} required />
              </div>
              <div className="field">
                <label>Protocol</label>
                <select className="m3-select" value={mProto} onChange={(e) => setMProto((e.target as HTMLSelectElement).value as ProtocolKind)}>
                  <option value="vless">VLESS</option>
                  <option value="hysteria2">Hysteria2</option>
                </select>
              </div>
              <div className="field">
                <label>Address</label>
                <input className="m3-input" value={mAddr} onInput={(e) => setMAddr((e.target as HTMLInputElement).value)} required />
              </div>
              <div className="field">
                <label>Port</label>
                <input className="m3-input" type="number" min={1} max={65535} value={mPort} onInput={(e) => setMPort(Number((e.target as HTMLInputElement).value))} required />
              </div>
            </div>
            <div className="field">
              <label>{mProto === 'vless' ? 'UUID' : 'Auth Password'} {editNode && mSecret === UNCHANGED_SENTINEL ? '(unchanged)' : ''}</label>
              <input className="m3-input mono" value={mSecret} onInput={(e) => setMSecret((e.target as HTMLInputElement).value)} required />
            </div>
            {mProto === 'vless' && (
              <div className="grid-2">
                <div className="field">
                  <label>Transport</label>
                  <select className="m3-select" value={mTransport} onChange={(e) => setMTransport((e.target as HTMLSelectElement).value as TransportKind)}>
                    <option value="xhttp">XHTTP</option>
                    <option value="raw">Raw TCP</option>
                    <option value="ws">WebSocket</option>
                    <option value="grpc">gRPC</option>
                  </select>
                </div>
                {mTransport === 'xhttp' && (
                  <div className="field">
                    <label>XHTTP Mode</label>
                    <select className="m3-select" value={mXhttpMode} onChange={(e) => setMXhttpMode((e.target as HTMLSelectElement).value as XhttpMode)}>
                      <option value="auto">auto</option>
                      <option value="packet-up">packet-up</option>
                      <option value="stream-one">stream-one</option>
                      <option value="stream-up">stream-up</option>
                    </select>
                  </div>
                )}
                <div className="field">
                  <label>Path / ServiceName</label>
                  <input className="m3-input" value={mPath} onInput={(e) => setMPath((e.target as HTMLInputElement).value)} />
                </div>
                <div className="field">
                  <label>scMaxEachPostBytes</label>
                  <input className="m3-input" type="number" min={1} value={mMaxPost} onInput={(e) => setMMaxPost((e.target as HTMLInputElement).value)} />
                </div>
              </div>
            )}
            <div className="grid-2">
              <div className="field">
                <label>Security</label>
                <select className="m3-select" value={mSec} onChange={(e) => setMSec((e.target as HTMLSelectElement).value)}>
                  <option value="reality">REALITY</option>
                  <option value="tls">TLS</option>
                  <option value="none">None</option>
                </select>
              </div>
              <div className="field">
                <label>SNI</label>
                <input className="m3-input" value={mSni} onInput={(e) => setMSni((e.target as HTMLInputElement).value)} />
              </div>
              {mSec === 'reality' && (
                <>
                  <div className="field">
                    <label>Public Key (pbk)</label>
                    <input className="m3-input mono" value={mPbk} onInput={(e) => setMPbk((e.target as HTMLInputElement).value)} />
                  </div>
                  <div className="field">
                    <label>Short ID (sid)</label>
                    <input className="m3-input mono" value={mSid} onInput={(e) => setMSid((e.target as HTMLInputElement).value)} />
                  </div>
                </>
              )}
            </div>
            <div className="chip-row">
              <RippleButton type="submit" disabled={busy} variant="filled">
                {t('save')}
              </RippleButton>
              <RippleButton variant="text" onClick={() => setSheetOpen(false)}>
                {t('cancel')}
              </RippleButton>
            </div>
          </form>
        )}
      </ModalSheet>
    </div>
  );
}
