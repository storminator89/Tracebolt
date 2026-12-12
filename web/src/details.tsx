import { ReportTime } from './report-time';
import './case-detail.css';
import { useLinuxCVEUpdateReview } from './linux-cve-update-review';
import type { LinuxCVEUpdateReview } from './linux-cve-update-review';
import { WindowsHealthWorkspace } from './windows-health-workspace';
import { WindowsLogsPanel } from './windows-logs';
import { t, ui, useLocale } from './i18n';
import { useEffect, useRef, useState } from 'react';
import { Sparkles, ArrowLeft, ArrowRight, Check, CheckCircle2, ChevronRight, Clock3, Database, FileText, Info, LoaderCircle, Monitor, Play, RefreshCw, ShieldCheck, Terminal, TriangleAlert } from 'lucide-react';
import { mutate, request } from './api';
import { useDeviceMetadata } from './device-metadata-resource';
import { AIAnalysisPanel } from './ai';
import { DeviceEssentials } from './device-essentials';
import { WindowsDeviceOverview } from './windows-device-overview';
import { useWindowsInventory } from './windows-inventory-resource';
import { DeviceCapabilities } from './device-capabilities';
import { DeviceExplorer } from './device-explorer';
import { isDeviceRouteTab, isLinuxInventorySection, isMacInventorySection, isWindowsInventorySection } from './device-route';
import type { DeviceInventorySection, DeviceRouteTab, DeviceSelection } from './device-route';
import { DeviceDetailsRecord, DeviceEvidenceRecord } from './device-records';
import { HealthPanel } from './health';
import { JournalPanel } from './journal';
import { validJournalUnit } from './journal-types';
import { EndpointHostnameStatus } from './endpoint-identity';
import { useEndpointIdentity } from './endpoint-identity-resource';
import { DeviceSecurityWorkspace } from './device-security';
import { useOperator } from './auth';
import { ActivityList, CaseStatus, EvidenceCard, Loading, OSIcon, SectionHead, Severity, Source, Status } from './components';
import type { Case } from './types';
import { fullDate, relativeTime, noteBytes } from './utils';
import { RouteDetailBoundary, deferredPanel } from './route-details';

// Keep the device header, active tab and Back button available while loading
// only the inventory for this platform. Preserve each module's request guards.
const WindowsInventoryWorkspace = deferredPanel(() => import('./windows-inventory').then(module => module.WindowsInventoryWorkspace));
const DeviceInventoryWorkspace = deferredPanel(() => import('./device-inventory').then(module => module.DeviceInventoryWorkspace));
const MacInventoryWorkspace = deferredPanel(() => import('./macos-inventory').then(module => module.MacInventoryWorkspace));

export function DeviceDetail({ id, onClose, onCase, initialTab, initialInventorySection, initialUnit, onSelectRoute }: {
    initialTab?: DeviceRouteTab;
    initialInventorySection?: DeviceInventorySection;
    initialUnit?: string;
    onSelectRoute?: (deviceId: string, selection: DeviceSelection) => void;
    id: string;
    onClose: () => void;
    onCase: (id: string) => void;
}) {
    const operator = useOperator();
    const [locale] = useLocale();
    const scope = JSON.stringify([id, operator?.mode, operator?.authenticated, operator?.expiresAt]);
    const cveUpdateReview = useLinuxCVEUpdateReview(id, operator);
    const [requestedTab, setTab] = useState<DeviceRouteTab>(initialTab ?? 'overview');
    const { device, snapshot, metadataElapsed, refreshing, accessEnded, error, automaticState, refresh } = useDeviceMetadata(id, scope, operator?.mode === 'lan' && operator.authenticated);
    const [serviceSource, setServiceSource] = useState<'complete' | 'preview'>('complete');
    const [journalUnit, setJournalUnit] = useState(initialUnit && validJournalUnit(initialUnit) ? initialUnit : '');
    const [inventorySection, setInventorySection] = useState(initialInventorySection);
    const selectTab = (value: string) => {
        if (!isDeviceRouteTab(value) || value === tab) return;
        cveUpdateReview.clear(); setJournalUnit(''); setInventorySection(undefined); setTab(value);
        onSelectRoute?.(id, { tab: value });
    };
    const openServiceLogs = (unit: string) => {
        if (!validJournalUnit(unit)) return;
        setJournalUnit(unit); setTab('logs');
        onSelectRoute?.(id, { tab: 'logs' });
        document.getElementById('tab-logs')?.focus();
    };
    const recordInventorySection = (section: DeviceInventorySection) => onSelectRoute?.(id, { tab: 'inventory', section });
    const openInventory = (section: DeviceInventorySection) => {
        setInventorySection(section); setTab('inventory'); recordInventorySection(section);
        document.getElementById('tab-inventory')?.focus();
    };
    const openPackages = () => { cveUpdateReview.clear(); openInventory('packages'); };
    const openProcesses = () => { cveUpdateReview.clear(); openInventory('processes'); };
    const openUpdates = () => { cveUpdateReview.clear(); openInventory('updates'); };
    const reviewUpdates = (value: LinuxCVEUpdateReview) => { if (cveUpdateReview.open(value)) openInventory('updates'); };
    const openDetails = () => { selectTab('details'); document.getElementById('tab-details')?.focus(); };
    const openWindowsStorage = () => openInventory('storage');
    const openWindowsLogs = () => { selectTab('logs'); document.getElementById('tab-logs')?.focus(); };
    const openWarnings = () => { selectTab('health'); document.getElementById('tab-health')?.focus(); };
    const pageRef = useRef<HTMLElement>(null), closeRef = useRef(onClose);
    closeRef.current = onClose;
    useEffect(() => {
        pageRef.current?.focus();
        const key = (event: KeyboardEvent) => {
            // Escape still returns to the list, but an open modal owns its own dismissal.
            if (event.key === 'Escape' && !event.defaultPrevented && !document.querySelector('[role="dialog"]')) {
                event.preventDefault(); closeRef.current();
            }
        };
        document.addEventListener('keydown', key);
        return () => document.removeEventListener('keydown', key);
    }, [id]);

    useEffect(() => { setTab(initialTab ?? 'overview'); setServiceSource('complete'); setInventorySection(initialInventorySection); setJournalUnit(initialUnit && validJournalUnit(initialUnit) ? initialUnit : ''); }, [id, scope, initialTab, initialUnit, initialInventorySection]);
    const inventoryAvailable = Boolean(device && device.id === id && !device.synthetic && device.source === 'lan' && (device.platform === 'linux' || device.platform === 'unknown'));
    const macOSAvailable = Boolean(device && device.id === id && !device.synthetic && device.source === 'lan' && device.platform === 'macos');
    const windowsAvailable = Boolean(device && device.id === id && !device.synthetic && device.source === 'lan' && device.platform === 'windows' && operator?.mode === 'lan' && operator.authenticated);
    const windowsInventory = useWindowsInventory(id, windowsAvailable, operator?.expiresAt ?? null);
    const healthAvailable = Boolean(device && !device.synthetic && device.source === 'lan' && device.platform === 'linux' && operator?.mode === 'lan' && operator.authenticated);
    const securityAvailable = inventoryAvailable && operator?.mode === 'lan' && operator.authenticated;
    const endpoint = useEndpointIdentity(id, securityAvailable, operator?.expiresAt ?? null);
    const reportedHostname = windowsAvailable ? windowsInventory.snapshot?.hostname.rows[0]?.value : endpoint.snapshot?.reportedHostname.value;
    const securityTabLabel = locale === 'de' ? 'Sicherheitsabdeckung' : 'Security coverage';
    const tabs = device ? [
        { id: 'overview', name: t('Übersicht'), icon: Monitor },
        ...(inventoryAvailable || windowsAvailable || macOSAvailable ? [{ id: 'inventory', name: t('Inventar'), icon: Database }] : []),
        ...(securityAvailable ? [{ id: 'security', name: securityTabLabel, short: locale === 'de' ? 'Sicherheit' : 'Security', icon: ShieldCheck }] : []),
        ...(securityAvailable || windowsAvailable ? [{ id: 'logs', name: 'Logs', icon: Terminal }] : []),
        ...(healthAvailable || windowsAvailable ? [{ id: 'health', name: windowsAvailable ? 'Health' : t('Health & Verlauf'), short: 'Health', icon: TriangleAlert }] : []),
        { id: 'details', name: locale === 'de' ? 'Geräteprofil' : 'Device profile', short: locale === 'de' ? 'Profil' : 'Profile', icon: Info },
    ] : [];
    const tab = tabs.some(item => item.id === requestedTab) ? requestedTab : 'overview';

    const reportsAvailable = !error && !refreshing && !accessEnded;
    return <section ref={pageRef} tabIndex={-1} aria-label={device ? t("Gerät {0}", { "0": device.name }) : t("Gerätedetails")} className="device-page">
      <button className="back-link" onClick={onClose}><ArrowLeft size={15} aria-hidden="true"/>{locale === 'de' ? 'Zurück zu Geräten' : 'Back to devices'}</button>
      {!device && error ? <div className="detail-error" role="alert">
        <TriangleAlert size={25} aria-hidden="true"/><h2>{t("Gerät nicht verfügbar")}</h2><p>{ui(error)}</p>
        <button className="button" disabled={refreshing || accessEnded} onClick={refresh}>{t("Erneut versuchen")}</button>
      </div> : !device ? <Loading /> : <>
        <header className="device-page-header">
          <div className="device-detail-heading">
            <OSIcon platform={device.platform}/>
            <div>
              <h1>{reportedHostname ?? device.name}</h1>
              <div className="device-status-line detail-badges">
                <span>{device.os}</span>
                <Source synthetic={device.synthetic} source={device.source}/>
                <Status status={device.status} source={device.source} synthetic={device.synthetic}/>
                <span className="detail-time"><Clock3 size={13} aria-hidden="true"/><span className="sr-only">{locale === 'de' ? 'Letzte Meldung' : 'Last report'}</span><ReportTime device={device} available={reportsAvailable}/></span>
              </div>
              {!windowsAvailable && <EndpointHostnameStatus resource={endpoint}/>}
            </div>
          </div>
          <div className="device-metadata-refresh">
            {!accessEnded && <a className="button small" href={`#/ai/${encodeURIComponent(device.id)}`} aria-label={t('KI-Assistent')} title={t('KI-Assistent')}><Sparkles size={16}/></a>}
            <button type="button" className="button small" disabled={refreshing || accessEnded} onClick={refresh}
              aria-label={locale === 'de' ? 'Gerätedaten aktualisieren' : 'Refresh device metadata'} aria-describedby="device-metadata-status" title={locale === 'de' ? 'Gerätedaten prüfen' : 'Check device metadata'}>
              <RefreshCw size={14} className={refreshing ? 'spin' : undefined} aria-hidden="true"/>
            </button>
            <span className={`device-auto-refresh${automaticState === 'active' ? ' sr-only' : ''}`} aria-label={automaticState === 'off' ? undefined : locale === 'de' ? 'Automatische Geräteprüfung' : 'Automatic device checks'}
              title={automaticState === 'backoff' ? (locale === 'de' ? 'Erneuter Versuch mit bis zu zwei Minuten Abstand.' : 'Retrying with up to two minutes between checks.') : (locale === 'de' ? 'Gerätestatus alle 15 Sekunden prüfen, solange diese Seite sichtbar ist. Inventaransichten zeigen ihre eigenen Erfassungszeiten.' : 'Check device status every 15 seconds while this page is visible. Inventory views show their own collection times.')}>
              {automaticState === 'active' ? '↻ 15 s' : automaticState === 'backoff' ? (locale === 'de' ? '↻ Wartet' : '↻ Waiting') : null}
            </span>
            <p id="device-metadata-status" className={`device-check-meta${refreshing ? '' : ' sr-only'}`} role="status">
              {refreshing ? (locale === 'de' ? 'Gerätedaten werden geprüft …' : 'Checking device metadata…') : (locale === 'de' ? 'Zuletzt erfolgreich geprüft: ' : 'Last successful check: ')}
              {!refreshing && snapshot && <time dateTime={snapshot.checkedAt}>{fullDate(snapshot.checkedAt)}</time>}
            </p>
          </div>
        </header>
        {error && <div className="error-banner" role="alert"><TriangleAlert size={17} aria-hidden="true"/><p>{locale === 'de' ? 'Letzter bestätigter Stand. ' : 'Last confirmed data. '}{ui(error)}</p></div>}
        <DeviceExplorer tabs={tabs} selected={tab} onSelect={selectTab}
          platform={windowsAvailable ? 'windows' : securityAvailable ? 'linux' : macOSAvailable && reportsAvailable && operator?.authenticated && operator.mode === 'lan' && device.capabilities.some(item => item.id === 'macos_inventory') ? 'macos' : undefined}
          onOpen={section => { cveUpdateReview.clear(); setJournalUnit(''); openInventory(section); }}>
        <div className="drawer-content" role="tabpanel" id={`device-${tab}`} aria-labelledby={`tab-${tab}`}>
    {tab === 'overview' && <>
      {device.platform === 'windows'
        ? <WindowsDeviceOverview device={device} resource={windowsInventory} sessionKey={operator?.expiresAt ?? null} reportsAvailable={reportsAvailable}
            onInventory={windowsAvailable ? () => { selectTab('inventory'); document.getElementById('tab-inventory')?.focus(); } : undefined}/>
        : <DeviceEssentials reportsAvailable={reportsAvailable} device={device} sessionKey={operator?.expiresAt ?? null}
            readReady={!endpoint.loading && endpoint.error !== 'session' && Boolean(endpoint.view || endpoint.error)}
            onWarnings={healthAvailable ? openWarnings : undefined} onUpdates={securityAvailable ? openUpdates : undefined} onDetails={openDetails}/>}
      {healthAvailable && device.id === id && !accessEnded && <div className="device-quick-links">
        <button type="button" className="text-button" onClick={openProcesses}>{locale === 'de' ? 'Prozessüberwachung' : 'Process watches'}<ArrowRight size={14} aria-hidden="true"/></button>
        <a href="#/cases">{t("Alle Untersuchungen")}</a>
      </div>}
      {device.caseIds.length > 0 && <section className="detail-section">
        <SectionHead title={t("Verknüpfte Untersuchungen")} count={device.caseIds.length}/>
        {device.caseIds.map(caseId => <button className="linked-case" key={caseId} onClick={() => onCase(caseId)}><span><FileText size={16}/><strong>{caseId}</strong></span><span>{t("Untersuchen")}<ArrowRight size={15}/></span></button>)}
      </section>}
    </>}
    {tab === 'details' && <div className="device-profile-sections">
      <DeviceDetailsRecord device={device} endpoint={securityAvailable ? endpoint : undefined}
        reportsAvailable={reportsAvailable} showCertificate={device.source === 'lan' && !device.synthetic && operator?.mode === 'lan' && operator.authenticated} onOpenPackages={openPackages}/>
      <DeviceCapabilities key={`${device.id}:${operator?.expiresAt ?? ''}`} device={device} metadataElapsed={metadataElapsed}
        windowsInventory={windowsAvailable ? windowsInventory : undefined} onOpenLogs={windowsAvailable ? openWindowsLogs : undefined}/>
      {device.evidence.length > 0 && <DeviceEvidenceRecord evidence={device.evidence}/>}
    </div>}
    {tab === 'health' && windowsAvailable && <WindowsHealthWorkspace key={`${device.id}:${operator?.expiresAt ?? ''}`} device={device}
      inventory={windowsInventory} sessionKey={operator?.expiresAt ?? null} metadataReady={reportsAvailable}
      invalidateDraft={Boolean(error || accessEnded)} admin={operator?.loginMode === 'shared' && operator.hasExplicitMetadata === true}
      serviceSource={serviceSource} onServiceSource={setServiceSource} onOpenStorage={openWindowsStorage} onOpenLogs={openWindowsLogs}/>}
    {tab === 'health' && healthAvailable && <HealthPanel key={device.id} deviceId={device.id} device={device} sessionKey={operator?.expiresAt} onOpenLogs={openServiceLogs}/> }
    {tab === 'inventory' && <RouteDetailBoundary inline key={scope + device.platform} onBack={onClose}
      backLabel={locale === 'de' ? 'Zurück zu Geräten' : 'Back to devices'}>
      {windowsAvailable && <WindowsInventoryWorkspace key={`${device.id}:${operator?.expiresAt ?? ''}`} resource={windowsInventory} initialTab={isWindowsInventorySection(inventorySection) ? inventorySection : undefined} onSelectSection={recordInventorySection}
        accountUpdates={operator?.loginMode === 'shared' && operator.hasExplicitMetadata === true && operator.expiresAt && !operator.insecureTestMode && window.location.protocol === 'https:' && !error && !accessEnded
          ? { deviceId: device.id, sessionKey: operator.expiresAt, origin: window.location.origin } : undefined}
        fullServices={{ deviceId: device.id, sessionKey: operator?.expiresAt ?? null, enabled: !error && !accessEnded }}/> }
      {macOSAvailable && <MacInventoryWorkspace key={`${device.id}:${operator?.expiresAt ?? ''}`} deviceId={device.id} initialSection={isMacInventorySection(inventorySection) ? inventorySection : undefined} onSelectSection={recordInventorySection} configured={device.capabilities.some(item => item.id === 'macos_inventory')} enabled={Boolean(operator?.mode === 'lan' && operator.authenticated && !error && !accessEnded)} sessionKey={operator?.expiresAt ?? null} identityKey={JSON.stringify([device.agentCertificate?.renewal?.identityGeneration, device.agentCertificate?.renewal?.credentialGeneration, device.agentCertificate?.expiresAt])}/> }
      {inventoryAvailable && <DeviceInventoryWorkspace key={device.id} deviceId={device.id} initialSource={isLinuxInventorySection(inventorySection) ? inventorySection : undefined} onSelectSection={recordInventorySection} cveReview={cveUpdateReview.review} cveReviewExpired={cveUpdateReview.expired} onClearCVEReview={cveUpdateReview.clear} onOpenLogs={securityAvailable ? openServiceLogs : undefined}/> }
    </RouteDetailBoundary>}
    {tab === 'logs' && windowsAvailable && <WindowsLogsPanel key={`${device.id}:${operator?.expiresAt ?? ''}`} resource={windowsInventory} contentAccess={{ deviceId: device.id, admin: operator?.loginMode === 'shared' && operator.hasExplicitMetadata === true, insecure: operator?.insecureTestMode ?? false, sessionKey: operator?.expiresAt ?? null }}/> }
    {tab === 'logs' && securityAvailable && <JournalPanel key={device.id} deviceId={device.id} insecureTestMode={operator.insecureTestMode} sessionKey={operator.expiresAt} initialUnit={journalUnit}/> }
    {tab === 'security' && securityAvailable && <DeviceSecurityWorkspace deviceId={device.id} sessionKey={operator.expiresAt ?? undefined} onOpenPackages={openPackages} onOpenUpdates={openUpdates} onReviewUpdates={reviewUpdates}/>}
        </div>
        </DeviceExplorer>
      </>}
    </section>;
}
export function CaseDetail({ id, onBack, onDevice, onChanged, onSettings = () => { window.location.hash = "/settings"; } }: {
    id: string;
    onBack: () => void;
    onDevice: (id: string) => void;
    onChanged: () => void;
    onSettings?: () => void;
}) {
    const [locale] = useLocale();
    const [item, setItem] = useState<Case | null>(null);
    const [error, setError] = useState('');
    const [retry, setRetry] = useState(0);
    const [note, setNote] = useState('');
    const [saving, setSaving] = useState(false);
    const [saveError, setSaveError] = useState('');
    const [saved, setSaved] = useState('');
    useEffect(() => {
        let active = true;
        setItem(null);
        setError('');
        setNote('');
        setSaved('');
        request<Case>(`/cases/${encodeURIComponent(id)}`).then(value => {
            if (active)
                setItem(value);
        }).catch(err => {
            if (active)
                setError(err.message);
        });
        return () => { active = false; };
    }, [id, retry]);
    const changeStatus = async (status: Case['status']) => {
        if (!item || saving)
            return;
        setSaving(true);
        setSaveError('');
        setSaved('');
        try {
            const next = await mutate<Case>(`/cases/${encodeURIComponent(item.id)}/status`, { status });
            setItem(next);
            setSaved(t("Status gespeichert."));
            onChanged();
        }
        catch (err) {
            setSaveError(err instanceof Error ? err.message : t("Status konnte nicht gespeichert werden."));
        }
        finally {
            setSaving(false);
        }
    };
    const saveNote = async (event: React.SubmitEvent<HTMLFormElement>) => {
        event.preventDefault();
        if (!item || !note.trim() || noteBytes(note.trim()) > 2000 || saving)
            return;
        setSaving(true);
        setSaveError('');
        setSaved('');
        try {
            const next = await mutate<Case>(`/cases/${encodeURIComponent(item.id)}/notes`, { text: note.trim() });
            setItem(next);
            setNote('');
            setSaved(t("Notiz lokal gespeichert."));
            onChanged();
        }
        catch (err) {
            setSaveError(err instanceof Error ? err.message : t("Notiz konnte nicht gespeichert werden."));
        }
        finally {
            setSaving(false);
        }
    };
    return <article className="case-workspace">
        <button className="back-link" onClick={onBack}><ArrowLeft size={15}/>{t('Alle Untersuchungen')}</button>
        {error ? <div className="panel detail-error" role="alert">
            <TriangleAlert size={24}/><h2>{t('Untersuchung nicht verfügbar')}</h2><p>{ui(error)}</p>
            <button className="button" onClick={() => setRetry(v => v + 1)}>{t('Erneut versuchen')}</button>
        </div> : !item ? <Loading label={t('Untersuchung wird geladen …')}/> : <>
            <header className="case-detail-header">
                <div>
                    <h1>{item.title}</h1>
                    <div className="case-heading-device">
                        <button onClick={() => onDevice(item.deviceId)}><Monitor size={14}/>{item.deviceName}</button>
                        <Severity value={item.severity}/><CaseStatus status={item.status}/>
                        {item.synthetic && <Source synthetic compact/>}
                    </div>
                </div>
                <div className="case-status-actions">
                    <a className="button" href={`#/ai/${encodeURIComponent(item.deviceId)}/${encodeURIComponent(item.id)}`}><Sparkles size={15}/>{t('KI-Assistent')}</a>
                    {item.status === 'open' && <button className="button primary" disabled={saving} onClick={() => void changeStatus('investigating')}><Play size={14}/>{t('Untersuchung beginnen')}</button>}
                    {item.status === 'investigating' && <button className="button" disabled={saving} onClick={() => void changeStatus('resolved')}><CheckCircle2 size={16}/>{t('Fall abschließen')}</button>}
                    {item.status === 'resolved' && <button className="button" disabled={saving} onClick={() => void changeStatus('open')}>{t('Wieder öffnen')}</button>}
                </div>
            </header>
            {saveError && <div className="error-banner" role="alert"><TriangleAlert size={17}/><p>{ui(saveError)}</p></div>}
            {saved && <div className="success-banner" role="status"><Check size={15}/>{ui(saved)}</div>}
            <div className="case-detail-grid">
                <div className="case-content-column">
                    <section className="case-finding">
                        <div className="finding-label">
                            <h2>{t('Regelbefund')}</h2>
                            <span className={`confidence ${item.confidence === 'limited' ? 'limited' : ''}`}>{item.confidence === 'evidence-backed' ? t('Durch Belege gestützt') : t('Eingeschränkte Datenlage')}</span>
                        </div>
                        <p className="finding-summary">{item.summary}</p>
                    </section>
                    <section className="case-next-step">
                        <h2>{t('Nächster Schritt')}</h2>
                        {item.nextSteps.length > 0 ? <p className="case-recommendation">{ui(item.nextSteps[0])}</p>
                            : <p className="text-secondary">{locale === 'de' ? 'Keine Prüfschritte verfügbar.' : 'No checks available.'}</p>}
                        {item.nextSteps.length > 1 && <details className="additional-checks">
                            <summary>{t('Weitere Prüfschritte')}<span>{item.nextSteps.length - 1}</span><ChevronRight size={14}/></summary>
                            <ol start={2}>{item.nextSteps.slice(1).map((step, index) => <li key={`${index}-${step}`}>{ui(step)}</li>)}</ol>
                        </details>}
                    </section>
                    <section className="case-evidence">
                        <SectionHead title={t('Belege')} count={item.evidence.length}/>
                        {item.evidence.length ? <div className="evidence-list">{item.evidence.map((evidence, index) => <EvidenceCard evidence={evidence} key={evidence.id} index={index}/>)}</div>
                            : <p className="text-secondary">{t('Keine Belege verfügbar. Dieser Befund ist nicht bestätigt.')}</p>}
                    </section>
                    <section className="notes-panel">
                        <SectionHead title={t('Notizen')} count={item.notes.length}/>
                        {item.notes.length > 0 && <div className="notes-list">{item.notes.map(entry => <div className="note" key={entry.id}><div>
                            <div className="note-author"><strong>{entry.author}</strong><time dateTime={entry.createdAt} title={fullDate(entry.createdAt)}>{relativeTime(entry.createdAt)}</time></div><p>{entry.text}</p>
                        </div></div>)}</div>}
                        <form onSubmit={event => void saveNote(event)}>
                            <label htmlFor="case-note" className="sr-only">{t('Notiz zur Untersuchung')}</label>
                            <textarea id="case-note" maxLength={2000} rows={3} value={note} onChange={event => setNote(event.target.value)} placeholder={t('Beobachtung oder Entscheidung …')}/>
                            <div className="note-form-footer">
                                <span className={noteBytes(note) > 2000 ? 'text-warning' : ''}>{noteBytes(note)}{t('/2000 UTF-8 Bytes')}</span>
                                <button type="submit" className="button primary" disabled={!note.trim() || noteBytes(note.trim()) > 2000 || saving}>
                                    {saving ? <LoaderCircle className="spin" size={14}/> : <PlusIcon/>}{t('Notiz speichern')}
                                </button>
                            </div>
                        </form>
                    </section>
                    <AIAnalysisPanel item={item} onSettings={onSettings}/>
                </div>
                <aside className="case-side-column">
                    <section className="case-timeline">
                        <SectionHead title={t('Verlauf')} count={item.timeline.length}/>
                        <ActivityList items={item.timeline}/>
                    </section>
                    <details className="case-context-panel">
                        <summary>{t('Kontext')}</summary>
                        <dl>
                            <div><dt>ID</dt><dd><code>{item.id}</code></dd></div>
                            <div><dt>{t('Kategorie')}</dt><dd>{{ storage: t('Datenträger'), service: t('Dienst'), network: t('Netzwerk') }[item.category]}</dd></div>
                            <div><dt>{t('Datenquelle')}</dt><dd><Source synthetic={item.synthetic}/></dd></div>
                            <div><dt>{t('Erstellt')}</dt><dd><time dateTime={item.createdAt}>{fullDate(item.createdAt)}</time></dd></div>
                            <div><dt>{t('Aktualisiert')}</dt><dd><time dateTime={item.updatedAt}>{fullDate(item.updatedAt)}</time></dd></div>
                            <div><dt>{t('Regel')}</dt><dd><code>{item.ruleId}</code></dd></div>
                            <div><dt>Runbook</dt><dd><code>{item.runbookId}</code></dd></div>
                        </dl>
                    </details>
                </aside>
            </div>
        </>}
    </article>;
}
function PlusIcon() { return <span aria-hidden="true" className="plus-symbol">+</span>; }
