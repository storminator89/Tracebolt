import { useMobileNavigation } from './mobile-navigation';
import { useInvestigations } from './investigations-resource';
import { InvestigationList, InvestigationNotice } from './investigations';
import { IncidentWorkQueue } from './incident-work-queue';
import { queueSourceScopes } from './incident-work-queue-model';
import { useFleetIdentity } from './fleet-identity-resource';
import { FleetIdentityNotice } from './fleet-identity';
import { FleetGroupsControls, useFleetGroups } from './fleet-groups';
import { FleetGroupInventoryState } from './fleet-group-inventory';
import { WindowsIncidentInbox } from './windows-incident-inbox';
import { WindowsFleetManagedMSIWorklist } from './windows-fleet-managed-msi';
import { WindowsFleetUpdateWorklist } from './windows-fleet-update-worklist';
import { WindowsFleetSoftwareLookup } from './windows-fleet-software';
import { WindowsMaintenance } from './windows-maintenance';
import { WindowsNotifications } from './windows-notifications';
import { t, ui, useLocale } from './i18n';
import { EnrollmentSection } from './enrollment';
import { DevicesWorkspace } from './devices-workspace';
import { CustomerRecords } from './customer-records';
import { SettingsPage } from './settings-page';
import { FleetEmptyState } from './fleet-empty-state';
import { OverviewContext, OverviewWorkScope } from './overview-workspace';
import { ApplicationChecksPanel } from './application-checks';
import { applicationCheckSetupId } from './application-check-entry';
import { LanguageSelector } from './LanguageSelector';
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { ArrowDownToLine, Bookmark, Check, ChevronDown, Command, Filter, LayoutDashboard, ListFilter, Menu, Monitor, Moon, RefreshCw, Search, Settings2, Sun, TriangleAlert, X } from 'lucide-react';
import type { Activity as ActivityType, Case, Device, Overview, View } from './types';
import type { Filters } from './utils';
import { defaultFilters, filterDevices, fullDate, platformLabels, saveLocal, csvCell, decodeRouteId, savedFilters } from './utils';
import { request } from './api';
import { ActivityList, CaseList, CaseStatus, DeviceTable, Dialog, EmptyState, Loading, Logo, SectionHead } from './components';
import { CaseDetail, DeviceDetail, DetailLoadingLifecycle, RouteDetailBoundary } from './route-details';
import { deviceRouteSelection, deviceSelectionHash } from './device-route';
import type { DeviceSelection } from './device-route';
import { AuthBoundary, OperatorAccount, TransportWarning, useOperator } from './auth';
function useRoute() {
    const parse = () => {
        const [view, id, tab, detail] = window.location.hash.replace(/^#\/?/, '').split('/');
        return { view: (['overview', 'devices', 'cases', 'settings'].includes(view) ? view : 'overview') as View, rawHash: window.location.hash, id: decodeRouteId(id), ...deviceRouteSelection(tab, detail) };
    };
    const [route, setRoute] = useState(() => ({ ...parse(), revision: 0 })), committed = useRef(route), scroll = useRef(new Map<View, number>());
    useLayoutEffect(() => { committed.current = route; }, [route]);
    useEffect(() => {
        const change = () => {
            const main = document.getElementById('main-content');
            if (main && !committed.current.id) scroll.current.set(committed.current.view, main.scrollTop);
            const next = parse();
            // A batched away-and-back can retain the same parsed route. Private
            // device readers still canceled on hashchange and need a fresh mount.
            setRoute(previous => ({ ...next, revision: previous.revision + 1 }));
        };
        window.addEventListener('hashchange', change);
        return () => window.removeEventListener('hashchange', change);
    }, []);
    return { ...route, scrollTop: route.id ? 0 : scroll.current.get(route.view) ?? 0 };
}
const navigate = (view: View, id?: string) => { window.location.hash = `/${view}${id ? `/${encodeURIComponent(id)}` : ''}`; };
// Keep the current device mounted while its own controls change sections.
// Reload and browser traversal still load the selected route through useRoute.
function recordDeviceSelection(deviceId: string, selection: DeviceSelection) {
    const hash = deviceSelectionHash(deviceId, selection);
    if (hash !== window.location.hash) window.history.pushState(null, '', hash);
}
const nav = [
    { id: 'overview', label: t("Übersicht"), icon: LayoutDashboard },
    { id: 'devices', label: t("Geräte"), pictogram: 'devices' },
    { id: 'cases', label: t("Untersuchungen"), pictogram: 'investigations' },
] as const;
export default function App() { useLocale(); return <DetailLoadingLifecycle><AuthBoundary><WorkspaceApp /></AuthBoundary></DetailLoadingLifecycle>; }
function WorkspaceApp() {
    const [locale] = useLocale();
    const operator = useOperator()!;
    const route = useRoute();
    const previousRoute = useRef(route);
    const [data, setData] = useState<Overview | null>(null);
    const [fleetRevision, setFleetRevision] = useState(0);
    const [caseScope, setCaseScope] = useState('active');
    const [linuxIncidentOffset, setLinuxIncidentOffset] = useState(0);
    const queueScope = caseScope === 'all' ? 'all' : 'active';
    const queueKey = JSON.stringify([operator.actorId, operator.expiresAt, route.revision]);
    const [triageKey, setTriageKey] = useState<string | null>(null);
    const oldestUnseen = route.view === 'cases' && triageKey === queueKey;
    // One guarded Linux workspace reader owns counts, readiness and source pages.
    // The overview always uses open page one; the queue keeps its exact query.
    const investigations = useInvestigations(operator.mode === 'lan' && operator.authenticated && (route.view === 'overview' || route.view === 'cases'), operator.expiresAt ?? null, String(fleetRevision), route.view === 'cases' && !oldestUnseen ? queueSourceScopes(queueScope).linux : 'open', route.view === 'cases' && !oldestUnseen ? linuxIncidentOffset : 0, true, oldestUnseen);
    const showFleetIdentity = operator.mode === 'lan' && operator.authenticated && (route.view === 'settings' || !!data && (route.view === 'overview' || route.view === 'devices' && !route.id));
    const fleetIdentity = useFleetIdentity(showFleetIdentity, operator.expiresAt ?? null, String(fleetRevision), true);
    const [error, setError] = useState('');
    const [loading, setLoading] = useState(true);
    const groupsEnabled = operator.mode === 'lan' && operator.authenticated && route.view === 'devices' && !route.id && !!data && !error;
    const fleetGroups = useFleetGroups(groupsEnabled, operator.expiresAt ?? null, operator.hasExplicitMetadata === true && operator.loginMode === 'shared');
    const { theme, setTheme } = operator;
    const [shortcuts, setShortcuts] = useState(false);
    const mobileNavigation = useMobileNavigation(route.rawHash, shortcuts);
    const mobileNav = mobileNavigation.open;
    const [filters, setFilters] = useState<Filters>(defaultFilters);
    const [savedView, setSavedView] = useState<Filters | null>(() => savedFilters());
    const [savedNotice, setSavedNotice] = useState(false);
    const searchRef = useRef<HTMLInputElement>(null);
    const setupFocusRequested = useRef(false);
    const overviewRead = useRef<Promise<void> | null>(null);
    const load = useCallback((refreshEvidence = true): Promise<void> => {
        if (overviewRead.current) return overviewRead.current;
        const pending = (async () => {
            setLoading(true);
            if (refreshEvidence) setFleetRevision(value => value + 1);
            setError('');
            try {
                const next = await request<Overview>('/overview');
                if (!Array.isArray(next.devices) || !Array.isArray(next.cases) || !next.stats)
                    throw new Error(t("Die Antwort des Managers ist unvollst\u00E4ndig."));
                setData(next);
            }
            catch (err) {
                setError(err instanceof Error ? err.message : t("Daten konnten nicht geladen werden."));
            }
            finally {
                setLoading(false);
            }
        })();
        overviewRead.current = pending;
        void pending.finally(() => { if (overviewRead.current === pending) overviewRead.current = null; });
        return pending;
    }, []);
    useEffect(() => { void load(false); }, [load]);
    useLayoutEffect(() => { const main = document.getElementById("main-content"), previous = previousRoute.current; if(main) { main.scrollTop = route.scrollTop; if(previous.view === "devices" && previous.id && route.view === "devices" && !route.id) main.focus({preventScroll:true}); } previousRoute.current = route; }, [route.view, route.id]);
    useEffect(() => {
        const key = (event: KeyboardEvent) => {
            if (document.querySelector('[role="dialog"]'))
                return;
            const typing = event.target instanceof HTMLElement && ['INPUT', 'TEXTAREA', 'SELECT'].includes(event.target.tagName);
            if ((event.key === 'k' && (event.ctrlKey || event.metaKey)) || (event.key === '/' && !typing)) {
                event.preventDefault();
                navigate('devices');
                setTimeout(() => searchRef.current?.focus(), 80);
            }
            if (event.key === '?' && !typing) {
                event.preventDefault();
                setShortcuts(true);
            }
        };
        window.addEventListener('keydown', key);
        return () => window.removeEventListener('keydown', key);
    }, []);
    // Only this explicit entry moves focus. Ordinary navigation and Back keep
    // their existing behavior; entering setup never opens or submits a dialog.
    useLayoutEffect(() => {
        if (!setupFocusRequested.current) return;
        setupFocusRequested.current = false;
        if (route.view === 'devices' && !route.id)
            document.querySelector<HTMLElement>('.enrollment-panel')?.focus();
    }, [route.view, route.id, route.revision]);
    const changeView = (view: View) => { navigate(view); mobileNavigation.close(); };
    const reviewDeviceSetup = () => { setupFocusRequested.current = true; changeView('devices'); };
    const setupAdmin = operator.hasExplicitMetadata === true && operator.loginMode === 'shared';
    const emptyFleet = (withSetup = false) => <FleetEmptyState lan={operator.mode === 'lan'} loading={loading} failed={Boolean(error)} admin={setupAdmin} named={operator.loginMode === 'named'} onSetup={withSetup ? reviewDeviceSetup : undefined}/>;
    const openInvestigations = () => { setTriageKey(null); setCaseScope('active'); setLinuxIncidentOffset(0); changeView('cases'); };
    const openDevice = (device: Device) => navigate('devices', device.id);
    const openCase = (item: Case) => navigate('cases', item.id);
    const goActivity = (item: ActivityType) => {
        if (item.caseId)
            navigate('cases', item.caseId);
        else if (item.deviceId)
            navigate('devices', item.deviceId);
    };
    const activeCases = data?.cases.filter(item => item.status !== 'resolved') || [];
    const openInvestigationCount = operator.mode === 'lan' ? investigations.counts?.open : activeCases.length;
    const title = route.view === 'settings' ? t("Einstellungen") : nav.find(item => item.id === route.view)?.label;
    const sourceCount = data?.devices.filter(device => ['sandbox','local'].includes(device.source)).length || 0;
    const lanCount = data?.devices.filter(device => device.source === 'lan').length || 0;
    const demoCount = data?.devices.filter(device => device.synthetic).length || 0;
    const reportsAvailable = !loading && !error;
    const reportFilterAvailable = reportsAvailable && operator.mode === 'lan' && operator.authenticated;
    const reportFilterUnknown = filters.noReport && !reportFilterAvailable;
    const filtered = data ? filterDevices(data.devices, filters, fleetIdentity.identities, reportFilterAvailable).filter(device => !fleetGroups.memberIds || fleetGroups.memberIds.has(device.id)) : [];
    const groupMembershipUnknown = !!fleetGroups.selectedId && !fleetGroups.selected;
    const groupHasNoVisibleMembers = !!fleetGroups.selected && fleetGroups.selected.memberIds.length === 0;
    const activeFilters = [filters.platform, filters.status, filters.source].filter(v => v !== 'all').length + (filters.query ? 1 : 0) + Number(filters.noReport) + (fleetGroups.selectedId ? 1 : 0);
    const resetFilters = () => { setFilters(defaultFilters); fleetGroups.select(''); };
    const patchFilters = (patch: Partial<Filters>) => setFilters(previous => ({ ...previous, ...patch }));
    const saveView = () => { saveLocal('local-rmm-saved-view', filters); setSavedView({ ...filters }); setSavedNotice(true); setTimeout(() => setSavedNotice(false), 2200); };
    const exportCSV = () => { const rows = [[t("Ger\u00E4t"), t("Betriebssystem"), t("Status"), t("Quelle"), 'CPU %', t("Speicher %"), t("Datentr\u00E4ger %"), t("Zuletzt gesehen")], ...filtered.map(d => [d.name, d.os, d.status, d.synthetic ? t("Synthetische Demo") : d.source === "lan" ? t("LAN-Agent") : t("Lokale Quelle"), d.cpu.value, d.memory.value, d.disk.value, d.lastSeen])]; const url = URL.createObjectURL(new Blob(['\uFEFF' + rows.map(row => row.map(csvCell).join(';')).join('\r\n')], { type: 'text/csv;charset=utf-8;' })); const a = document.createElement('a'); a.href = url; a.download = t('Dateiname CSV'); a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000); };
    const attentionPanel = data && <section key="work" className="panel attention-panel" aria-label={t("Offene Fälle")}>
      <SectionHead title={t("Offene Fälle")} count={openInvestigationCount}
        action={<button className="text-button" onClick={openInvestigations}>{t("Alle ansehen")}</button>}/>
      <OverviewWorkScope lan={operator.mode === 'lan'} onDevices={() => changeView('devices')}/>
      {operator.mode === 'lan' ? <>
        <InvestigationNotice resource={investigations}/>
        {investigations.view && (investigations.view.items.length
          ? <InvestigationList view={investigations.view} devices={data.devices} concise onAll={openInvestigations}/>
          : <EmptyState title={t("Keine offenen Untersuchungen")} detail={t("Keine offenen Health-Vorfälle. Der Gerätezustand kann trotzdem unbekannt sein.")}/>)}
      </> : activeCases.length
        ? <CaseList cases={activeCases.slice(0, 4)} onSelect={openCase} concise/>
        : <EmptyState title={t("Keine offenen Untersuchungen")} detail={t("Die verfügbaren Regeln melden derzeit keinen offenen Fall.")}/>}
    </section>;
    const fleetPanel = data && (operator.mode !== 'lan' || data.devices.length > 0) ? <section key="fleet" className="panel fleet-panel" aria-label={t("Geräte im Überblick")}>
      <SectionHead title={t("Geräte im Überblick")}/>
      <div className="summary-strip">
        <button onClick={() => { setFilters(defaultFilters); changeView('devices'); }}>
          <span className="summary-label">{t("Geräte gesamt")}</span>
          <div><strong>{data.stats.totalDevices}</strong><span>{operator.mode === 'lan' ? t("LAN-Agenten: {0}", { 0: lanCount }) : <>{demoCount} {t("Demo")}, {sourceCount} {t("lokal")}</>}</span></div>
        </button>
        <button onClick={() => { setFilters({ ...defaultFilters, status: 'healthy' }); changeView('devices'); }}>
          <span className="summary-label">{t("Unauffällig")}</span><div><strong>{data.stats.healthyDevices}</strong></div>
        </button>
        <button onClick={() => { setFilters({ ...defaultFilters, status: 'needs-attention' }); changeView('devices'); }}>
          <span className="summary-label">{t("Aufmerksamkeit")}</span><div><strong>{data.stats.attentionDevices}</strong></div>
        </button>
      </div>
      {showFleetIdentity && <FleetIdentityNotice resource={fleetIdentity}/>}
      {data.devices.length ? <DeviceTable compactRows={mobileNavigation.mobile} reportsAvailable={reportsAvailable} identities={fleetIdentity.identities} devices={filterDevices(data.devices, defaultFilters, fleetIdentity.identities).slice(0, 6)} allDevices={data.devices} onSelect={openDevice} overview/> : emptyFleet()}
      <div className="table-footer"><span>{data.devices.length > 6 ? `${Math.min(6, data.devices.length)} ${t("von")} ${data.devices.length} ${locale === 'de' ? 'Geräten' : 'devices'}` : (locale === 'de' ? 'Nach Gerätestatus sortiert' : 'Sorted by device status')}</span></div>
    </section> : null;
    const workspaceMode = operator.mode === 'lan' ? (locale === 'de' ? 'LAN-Test' : 'LAN test')
        : !data ? t("Lokal")
        : data.demoOnly ? t("Demo")
        : (locale === 'de' ? 'Lokal mit Demo' : 'Local and demo');
    return <div className="app-shell workbench-shell">
    <a className="skip-link" inert={mobileNav} href="#main-content" onClick={event => { event.preventDefault(); document.getElementById("main-content")?.focus(); }}>{t("Zum Inhalt")}</a>
    {mobileNav && <button className="mobile-scrim" aria-label={t("Men\u00FC schlie\u00DFen")} tabIndex={-1} onClick={mobileNavigation.close}/>}
    <aside id="workspace-navigation" ref={mobileNavigation.sidebarRef} className={`sidebar ${mobileNav ? 'is-open' : ''}`} aria-label={t("Hauptnavigation")} role={mobileNav ? 'dialog' : undefined} aria-modal={mobileNav || undefined} inert={mobileNavigation.mobile && !mobileNav} aria-hidden={mobileNavigation.mobile && !mobileNav ? true : undefined}>
      <button ref={mobileNavigation.closeRef} className="icon-button mobile-nav-close" aria-label={t("Men\u00FC schlie\u00DFen")} onClick={mobileNavigation.close}><X size={20}/></button>
      <button className="brand" onClick={() => changeView('overview')}><Logo /><span>Tracebolt</span></button>
      <nav>{nav.map(item => <button key={item.id} className={`nav-item ${route.view === item.id ? 'active' : ''}`} aria-current={route.view === item.id ? 'page' : undefined} onClick={() => changeView(item.id)}>{'pictogram' in item ? <span className={`workbench-icon workbench-icon-${item.pictogram}`} aria-hidden="true"/> : <item.icon size={18} aria-hidden="true"/>}<span>{ui(item.label)}</span>{item.id === 'devices' && data && <span className="nav-number">{data.devices.length}</span>}{item.id === 'cases' && !!openInvestigationCount && <span className="nav-badge" title={operator.mode === 'lan' ? (locale === 'de' ? 'Offene Linux-Health-Vorfälle' : 'Open Linux Health incidents') : undefined} aria-label={operator.mode === 'lan' ? `${locale === 'de' ? 'Offene Linux-Health-Vorfälle' : 'Open Linux Health incidents'}: ${openInvestigationCount}` : undefined}>{openInvestigationCount}</span>}</button>)}</nav>
      <div className="sidebar-bottom">
        <button className={`nav-item ${route.view === 'settings' ? 'active' : ''}`} onClick={() => changeView('settings')} aria-current={route.view === 'settings' ? 'page' : undefined}><Settings2 size={18} aria-hidden="true"/><span>{t("Einstellungen")}</span></button>
        <button className="sidebar-help" aria-label={t("Tastenk\u00FCrzel")} title={t("Tastenk\u00FCrzel")} onClick={() => { mobileNavigation.close(); setShortcuts(true); }}><Command size={15} aria-hidden="true"/><span>{t("Tastenk\u00FCrzel")}</span><kbd>?</kbd></button>
      </div>
    </aside>
    <div className="main-shell" inert={mobileNav}>
      <header className="topbar">
        <div className="breadcrumb">
          <button ref={mobileNavigation.triggerRef} className="icon-button mobile-menu" aria-label={t("Men\u00FC \u00F6ffnen")} aria-expanded={mobileNav} aria-controls="workspace-navigation" onClick={mobileNavigation.toggle}><Menu size={20}/></button>
          <strong>{ui(title || "")}</strong>
        </div>
        <div className="topbar-actions">
          <button type="button" className="demo-banner workspace-mode" onClick={() => changeView('settings')} aria-label={`${workspaceMode}. ${t("\u00DCber Datenquellen und Grenzen")}`}>
            <span>{workspaceMode}</span>
            <span className="sr-only">{operator.mode === 'lan' ? t("Kein Produktivbetrieb.") : data?.demoOnly ? (locale === 'de' ? 'Nur Beispieldaten, keine lokale Erfassung.' : 'Example data only; no local collection.') : t("Keine angebundene Produktivflotte.")}</span>
          </button>
          <LanguageSelector />
          <button className="icon-button" onClick={() => setTheme(theme === 'light' ? 'dark' : 'light')} aria-label={theme === 'light' ? t("Dunkles Design aktivieren") : t("Helles Design aktivieren")} title={theme === 'light' ? t("Dunkles Design") : t("Helles Design")}>{theme === 'light' ? <Moon size={17}/> : <Sun size={17}/>}</button>
          <div className="topbar-account"><OperatorAccount /></div>
        </div>
      </header>
      {operator.insecureTestMode && <TransportWarning />}
      <main id="main-content" tabIndex={-1} className={`main-content ${route.view === 'cases' && route.id ? 'case-main' : route.view === 'devices' && route.id ? 'device-main' : ''}`}>
        {error && (route.view === 'overview' || route.view === 'devices' && !route.id) && <div className="error-banner" role="alert"><TriangleAlert size={20}/><div><strong>{data ? t("Aktualisierung fehlgeschlagen") : t("Keine Verbindung zum lokalen Manager")}</strong><p>{ui(error)} {data ? t("Die angezeigten Daten stammen aus dem letzten erfolgreichen Abruf.") : t("Es werden keine Ersatz-Demodaten eingeblendet.")}</p></div><button className="button small" onClick={() => void load()} disabled={loading}>{t("Erneut versuchen")}</button></div>}
        {route.view === 'settings' ? <SettingsPage theme={theme} onTheme={setTheme} fleetIdentity={fleetIdentity} investigationReadiness={investigations.readiness} applicationCheckEntry={route.id === applicationCheckSetupId}/>
        : route.view === 'cases' && operator.mode === 'lan' ? <IncidentWorkQueue key={queueKey} devices={data?.devices ?? []} sessionKey={operator.expiresAt ?? null} linux={investigations} scope={queueScope} onScope={setCaseScope} linuxOffset={linuxIncidentOffset} onLinuxPage={setLinuxIncidentOffset} oldestUnseen={oldestUnseen} onOldestUnseen={value => setTriageKey(value ? queueKey : null)}/>
        : route.view === 'cases' && route.id ? <RouteDetailBoundary key={route.id} onBack={() => navigate('cases')} backLabel={t("Alle Untersuchungen")}><CaseDetail id={route.id} onBack={() => navigate('cases')} onDevice={id => navigate('devices', id)} onChanged={() => void load()} onSettings={() => navigate('settings')}/></RouteDetailBoundary>
        : route.view === 'devices' && route.id ? <RouteDetailBoundary key={`${route.id}:${route.revision}`} onBack={() => navigate('devices')} backLabel={locale === 'de' ? 'Zurück zu Geräten' : 'Back to devices'}>
            <DeviceDetail id={route.id} initialTab={route.tab} initialInventorySection={route.inventorySection} initialUnit={route.unit} onSelectRoute={recordDeviceSelection} onClose={() => navigate('devices')} onCase={id => navigate('cases', id)}/>
          </RouteDetailBoundary>
        : !data && loading ? <div className="initial-loading"><Loading /><div className="skeleton-row"><i /><i /><i /></div><div className="skeleton-panel"/></div> : !data ? <EmptyState title={t("Keine Daten verfügbar")} detail={t("Manager starten und erneut laden.")}/> : <>
        {route.view === 'overview' && <div className="overview-workspace">
          <div className="page-heading">
            <h1>{t("Übersicht")}</h1>
          </div>
          <OverviewContext generatedAt={data.generatedAt} lan={operator.mode === 'lan'} demoOnly={data.demoOnly} loading={loading} failed={Boolean(error)}/>
          {operator.mode === 'lan' && !data.devices.length && <section className="panel first-device-panel">{emptyFleet(true)}</section>}
          {mobileNavigation.mobile ? [fleetPanel, attentionPanel] : [attentionPanel, fleetPanel]}
          <ApplicationChecksPanel />
          <section className="panel activity-panel">
            <SectionHead title={t("Letzte Änderungen")}/>
            {data.activity.length ? <ActivityList items={data.activity.slice(0, 4)} onNavigate={goActivity}/> : <p className="panel-empty">{t("Noch keine Änderungen erfasst.")}</p>}
          </section>
        </div>}
        {route.view === 'devices' && <>
          <DevicesWorkspace title={t("Geräte")} lan={operator.mode === 'lan'} toolsAvailable={groupsEnabled}
            exportAction={<button className="button small" type="button" onClick={exportCSV} disabled={!filtered.length}><ArrowDownToLine size={15} aria-hidden="true"/>{t("CSV exportieren")}</button>} inventory={<>
            <div className="inventory-tabs">
              <button className={!activeFilters ? 'selected' : ''} onClick={resetFilters}>{t("Alle Geräte")}<span>{data.devices.length}</span></button>
              {sourceCount > 0 && <button className={filters.source === 'local' ? 'selected' : ''} onClick={() => setFilters({ ...defaultFilters, source: 'local' })}>{t("Lokale Quellen")}<span>{sourceCount}</span></button>}
              {lanCount > 0 && <button className={filters.source === 'lan' ? 'selected' : ''} onClick={() => setFilters({ ...defaultFilters, source: 'lan' })}>{t("LAN-Agenten")}<span>{lanCount}</span></button>}
              {demoCount > 0 && <button className={filters.source === 'synthetic' ? 'selected' : ''} onClick={() => setFilters({ ...defaultFilters, source: 'synthetic' })}>{t("Demo-Geräte")}<span>{demoCount}</span></button>}
              {savedView && <button className="saved-tab" onClick={() => setFilters({ ...savedView })}><Bookmark size={14}/>{t("Gespeicherte Ansicht")}</button>}
            </div>
            <section className="panel inventory-panel">
              <div className="filter-toolbar">
                <div className="search-field"><Search size={17}/><input ref={searchRef} aria-label={t("Geräte durchsuchen")} placeholder={locale === 'de' ? 'Hostname, Standort oder IP' : 'Hostname, site or IP'} value={filters.query} onChange={event => patchFilters({ query: event.target.value })}/>{filters.query && <button type="button" aria-label={t("Suche leeren")} onClick={() => patchFilters({ query: '' })}><X size={14}/></button>}</div>
                <div className="select-wrap"><Monitor size={14}/><select aria-label={t("Nach Betriebssystem filtern")} value={filters.platform} onChange={event => patchFilters({ platform: event.target.value })}><option value="all">{t("Alle Systeme")}</option>{Object.entries(platformLabels).map(([value, label]) => <option value={value} key={value}>{label}</option>)}</select><ChevronDown size={12}/></div>
                <div className="select-wrap"><Filter size={14}/><select aria-label={t("Nach Status filtern")} value={filters.status} onChange={event => patchFilters({ status: event.target.value })}>
                  <option value="all">{t("Alle Status")}</option><option value="healthy">{t("Unauffällig")}</option><option value="needs-attention">{t("Aufmerksamkeit")}</option><option value="attention">{t("Prüfen")}</option><option value="critical">{t("Kritisch")}</option><option value="stale">{t("Veraltet")}</option><option value="unknown">{t("Unbekannt")}</option>
                </select><ChevronDown size={12}/></div>
                <button className="button save-view" aria-label={savedNotice ? t("Gespeichert") : t("Ansicht speichern")} onClick={saveView}>{savedNotice ? <Check size={15}/> : <Bookmark size={15}/>}<span>{savedNotice ? t("Gespeichert") : t("Ansicht speichern")}</span></button>
              </div>
              {groupsEnabled && <FleetGroupsControls key={fleetGroups.generation} resource={fleetGroups}/>}
              <div className="inventory-meta">
                <span>{(operator.mode === 'lan' || filters.noReport) && <label className="inventory-report-filter"><input type="checkbox" checked={filters.noReport} onChange={event => patchFilters({ noReport: event.target.checked })}/>{t('Noch keine Meldung')}</label>}
                  {groupMembershipUnknown || reportFilterUnknown ? <span>{locale === 'de' ? 'Gerätezahl unbekannt' : 'Device count unknown'}</span> : filtered.length === 0 && <span>0 {t('Geräte')}</span>}{activeFilters > 0 && <><span>{activeFilters}{" " + t("Filter")}</span><button className="inline-reset" onClick={resetFilters}>{t("Zurücksetzen")}<X size={12}/></button></>}</span>
                <label className="sort-select"><ListFilter size={14}/><select aria-label={t("Geräte sortieren")} value={filters.sort} onChange={event => patchFilters({ sort: event.target.value })}><option value="priority">{t("Aufmerksamkeit zuerst")}</option><option value="name">{t("Name A–Z")}</option><option value="seen">{t("Zuletzt gesehen")}</option><option value="oldest-report">{t("Ältester Bericht zuerst")}</option></select><ChevronDown size={12}/></label>
              </div>
              {showFleetIdentity && <FleetIdentityNotice resource={fleetIdentity}/>}
              {groupMembershipUnknown || groupHasNoVisibleMembers
                ? <FleetGroupInventoryState resource={fleetGroups} managerAvailable={groupsEnabled} managerLoading={loading} onRefreshOverview={() => void load()}/>
                : reportFilterUnknown ? <p role="status" className="panel-empty">{t("Meldungsstatus nicht verfügbar")}</p>
                : !data.devices.length ? emptyFleet() : filtered.length
                  ? <DeviceTable compactRows={mobileNavigation.mobile} reportsAvailable={reportsAvailable} identities={fleetIdentity.identities} devices={filtered} allDevices={data.devices} onSelect={openDevice}/>
                  : <EmptyState title={t("Keine passenden Geräte")} detail={t("Suche oder Filter anpassen.")} action={<button className="button" onClick={resetFilters}>{t("Filter zurücksetzen")}</button>}/>}
              {!groupMembershipUnknown && !reportFilterUnknown && <div className="table-footer"><span>{filtered.length}{" " + t("von") + " "}{data.devices.length}{" " + t("Geräten")}</span></div>}
            </section>
          </>} setup={onAttention => <>
            <EnrollmentSection key={`enrollment-${operator.mode}-${operator.insecureTestMode}`} onAttention={onAttention} onChanged={load} onRefreshReports={() => load(false)} onDevice={id => navigate('devices', id)} deviceIds={data.devices.map(device => device.id)} devices={data.devices} reportsAvailable={reportsAvailable}/>
            <CustomerRecords revision={route.revision}/>
          </>} tools={groupsEnabled && <>
            <WindowsIncidentInbox complete key={`windows-inbox:${operator.expiresAt}:${route.revision}`} devices={data.devices} sessionKey={operator.expiresAt ?? null} admin={operator.hasExplicitMetadata === true && operator.loginMode === 'shared'}/>
            <WindowsFleetSoftwareLookup key={`windows-software-lookup:${operator.actorId}:${operator.expiresAt}:${route.revision}`}/>
            <WindowsFleetUpdateWorklist key={`windows-updates:${operator.actorId}:${operator.expiresAt}:${route.revision}`} devices={filtered} allDevices={data.devices} group={fleetGroups.selected}/>
            <WindowsFleetManagedMSIWorklist key={`windows-msi:${operator.actorId}:${operator.expiresAt}:${route.revision}`} devices={filtered} allDevices={data.devices} group={fleetGroups.selected}/>
            <WindowsMaintenance key={`windows-maintenance:${operator.expiresAt}:${route.revision}`} devices={data.devices} sessionKey={operator.expiresAt ?? null} admin={operator.hasExplicitMetadata === true && operator.loginMode === 'shared'}/>
            <WindowsNotifications key={`windows-notifications:${operator.expiresAt}:${route.revision}`} devices={data.devices} sessionKey={operator.expiresAt ?? null} admin={operator.hasExplicitMetadata === true && operator.loginMode === 'shared'}/>
          </>}/>
        </>}
        {route.view === 'cases' && <CasesPage cases={data.cases} onSelect={openCase} scope={caseScope} onScope={setCaseScope}/>}
        </>}
        {data && !(route.view === 'devices' && route.id) && <footer className="page-footer"><span>{error ? t("Letzter erfolgreicher Abruf") : t("Manager verbunden")} <time dateTime={data.generatedAt} title={fullDate(data.generatedAt)}>{fullDate(data.generatedAt)}</time></span><button onClick={() => void load()} disabled={loading}><RefreshCw size={13} className={loading ? 'spin' : ''}/>{loading ? t("Wird aktualisiert") : t("Aktualisieren")}</button></footer>}
      </main>
    </div>
    {shortcuts && <Dialog title={t("Tastenk\u00FCrzel")} onClose={() => setShortcuts(false)} className="shortcuts-modal"><h2>{t("Tastenk\u00FCrzel")}</h2><dl><div><dt>{t("Ger\u00E4te suchen")}</dt><dd><kbd>{t("\u2318 / Strg")}</kbd> <kbd>K</kbd> {t("oder")} <kbd>/</kbd></dd></div><div><dt>{t("Dialog schlie\u00DFen")}</dt><dd><kbd>Esc</kbd></dd></div><div><dt>{t("Diese \u00DCbersicht")}</dt><dd><kbd>?</kbd></dd></div><div><dt>{t("Elemente ansteuern")}</dt><dd><kbd>Tab</kbd></dd></div></dl></Dialog>}
  </div>;
}
function CasesPage({ cases, onSelect, scope, onScope }: {
    cases: Case[];
    scope: string;
    onScope: (scope: string) => void;
    onSelect: (item: Case) => void;
}) {
    const operator = useOperator();
    const views = [
        { id: 'active', label: t('Offene Fälle'), rows: cases.filter(item => item.status !== 'resolved') },
        { id: 'resolved', label: t('Abgeschlossen'), rows: cases.filter(item => item.status === 'resolved') },
        { id: 'all', label: t('Alle Fälle'), rows: cases },
    ];
    const selected = views.find(view => view.id === scope) ?? views[0];

    return <div className="case-list-workspace">
        <header className="page-heading"><h1>{t('Untersuchungen')}</h1></header>
        <div className="inventory-tabs">{views.map(view => <button key={view.id} className={selected.id === view.id ? 'selected' : ''} aria-pressed={selected.id === view.id} onClick={() => onScope(view.id)}>{view.label}<span>{view.rows.length}</span></button>)}</div>
        <section className="panel">{selected.rows.length ? <div className="full-case-list">
            {selected.rows.map(item => <div className="full-case-item" key={item.id}>
                <CaseList cases={[item]} onSelect={onSelect} concise/>
                <div className="full-case-bottom">
                    <p>{item.summary}</p>
                    {(selected.id !== 'active' || item.status !== 'open') && <CaseStatus status={item.status}/>}
                </div>
            </div>)}
        </div> : <EmptyState title={t('Keine Untersuchungen')} detail={operator?.mode === 'lan'
            ? t('Noch keine automatische Gerätebewertung. Fehlende Befunde bedeuten keinen gesunden Zustand.')
            : t('Keine Fälle in dieser Ansicht.')}/>}</section>
    </div>;
}
