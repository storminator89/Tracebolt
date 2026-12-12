import { useMobileNavigation } from './mobile-navigation';
import { useInvestigations } from './investigations-resource';
import { InvestigationList, InvestigationNotice } from './investigations';
// Preserve stylesheet order when a route is loaded for the first time.
import './linux-monitoring-gaps.css';
import './linux-confirming-checks.css';
import './windows-local-time.css';
import './service-receipt-filter.css';
import './windows-service-action-history.css';
import './windows-incident-inbox.css';
import './application-incidents.css';
import './manager-readiness.css';
import './incident-work-queue.css';
import { queueSourceScopes } from './incident-work-queue-model';
import { useFleetIdentity } from './fleet-identity-resource';
import { FleetIdentityNotice } from './fleet-identity';
import { FleetGroupsControls, useFleetGroups } from './fleet-groups';
import { FleetGroupInventoryState } from './fleet-group-inventory';
import './windows-managed-msi.css';
import './windows-fleet-update-worklist.css';
import './windows-fleet-managed-msi.css';
import './windows-fleet-patch-evidence.css';
import './windows-fleet-patch-rule-preview.css';
import './windows-fleet-update-triage-filters.css';
import './windows-update-next-steps.css';
import './windows-update-jobs.css';
import './windows-fleet-software.css';
import './windows-maintenance.css';
import { t, ui, useLocale } from './i18n';
import { EnrollmentSection } from './enrollment';
import { DeviceFinder } from './device-finder';
import { DevicesWorkspace } from './devices-workspace';
import { CustomerRecords } from './customer-records';
import './ai-analysis.css';
import './journal-ai.css';
import './alarm-status.css';
import './alarm-settings.css';
import './application-check-settings.css';
import './security-coverage.css';
import './advisory-review.css';
import './settings-page.css';
import { FleetEmptyState } from './fleet-empty-state';
import { type FleetOrder, FleetOrderPicker, fleetOrderLabel, rankedDevices, FleetSummary, OverviewContext, OverviewWorkScope } from './overview-workspace';
import { ApplicationChecksPanel } from './application-checks';
import { applicationCheckSetupId } from './application-check-entry';
import { LanguageSelector } from './LanguageSelector';
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Sparkles, Columns3, List, ArrowDownToLine, ArrowRight, Bookmark, Check, ChevronDown, Command, PanelsTopLeft, ScanSearch, PanelLeft, Filter, LayoutDashboard, ListFilter, Menu, Monitor, Moon, RefreshCw, Search, Settings2, Sun, TriangleAlert, X } from 'lucide-react';
import type { Activity as ActivityType, Case, Device, Overview, View } from './types';
import type { Filters } from './utils';
import { defaultFilters, filterDevices, fullDate, platformLabels, saveLocal, csvCell, decodeRouteId, savedFilters } from './utils';
import { request } from './api';
import { ActivityList, CaseList, CaseStatus, DeviceTable, Dialog, EmptyState, Loading, Logo, OSIcon, SectionHead } from './components';
import { CaseDetail, DeviceDetail, DetailLoadingLifecycle, RouteDetailBoundary, deferredPanel } from './route-details';
import { deviceRouteSelection, deviceSelectionHash } from './device-route';
import type { DeviceSelection } from './device-route';
import { AuthBoundary, OperatorAccount, TransportWarning, useOperator } from './auth';
// Use a single stable module instance per route, including after navigation.
const FleetTools = deferredPanel(() => import('./route-fleet-tools').then(module => module.default));
const AIWorkspace = deferredPanel(() => import('./ai-workspace').then(module => module.AIWorkspace));
const SettingsPage = deferredPanel(() => import('./settings-page').then(module => module.SettingsPage));
const IncidentWorkQueue = deferredPanel(() => import('./incident-work-queue').then(module => module.IncidentWorkQueue));

function useRoute() {
    const parse = () => {
        const [view, id, tab, detail] = window.location.hash.replace(/^#\/?/, '').split('/');
        return { view: (['overview', 'devices', 'cases', 'ai', 'settings'].includes(view) ? view : 'overview') as View, rawHash: window.location.hash, aiCase: view === 'ai' ? decodeRouteId(tab) : undefined, id: decodeRouteId(id), ...deviceRouteSelection(tab, detail) };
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
    return { ...route, clearScroll: (view: View) => scroll.current.delete(view), scrollTop: route.id ? 0 : scroll.current.get(route.view) ?? 0 };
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
    { id: 'devices', label: t("Geräte"), icon: PanelsTopLeft },
    { id: 'cases', label: t("Untersuchungen"), icon: ScanSearch },
    { id: 'ai', label: t('KI-Assistent'), icon: Sparkles },
] as const;
export default function App() { useLocale(); return <DetailLoadingLifecycle><AuthBoundary><WorkspaceApp /></AuthBoundary></DetailLoadingLifecycle>; }
function WorkspaceApp() {
    const [locale] = useLocale();
    const operator = useOperator()!;
    const route = useRoute();
    const [fleetOrder, setFleetOrder] = useState<FleetOrder>('priority');
    const [collapsed, setCollapsed] = useState(false);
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
    const [finding, setFinding] = useState(false);
    const showFleetIdentity = operator.mode === 'lan' && operator.authenticated && (finding || route.view === 'settings' || !!data && (route.view === 'overview' || route.view === 'devices' && !route.id));
    const fleetIdentity = useFleetIdentity(showFleetIdentity, operator.expiresAt ?? null, String(fleetRevision), true);
    const [error, setError] = useState('');
    const [loading, setLoading] = useState(true);
    const groupsEnabled = operator.mode === 'lan' && operator.authenticated && route.view === 'devices' && !route.id && !!data && !error;
    const fleetGroups = useFleetGroups(groupsEnabled, operator.expiresAt ?? null, operator.hasExplicitMetadata === true && operator.loginMode === 'shared');
    const { theme, setTheme } = operator;
    const [shortcuts, setShortcuts] = useState(false);
    const closeFinder = useCallback(() => setFinding(false), []);
    const canFind = !!data?.devices.length && !error && !operator.checkingAccess
        && (operator.mode !== 'lan' || operator.authenticated);
    useEffect(() => { if (!canFind) closeFinder(); }, [canFind, closeFinder]);
    const mobileNavigation = useMobileNavigation(route.rawHash, shortcuts);
    const mobileNav = mobileNavigation.open;
    const [board, setBoard] = useState(false);
    const [filters, setFilters] = useState<Filters>(defaultFilters);
    const [savedView, setSavedView] = useState<Filters | null>(() => savedFilters());
    const [savedNotice, setSavedNotice] = useState(false);
    const searchRef = useRef<HTMLInputElement>(null);
    const searchRequested = useRef(false);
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
            if (event.defaultPrevented || event.isComposing || document.querySelector('[role="dialog"]'))
                return;
            const typing = event.target instanceof HTMLElement && (event.target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(event.target.tagName));
            if (event.key.toLowerCase() === 'k' && (event.ctrlKey || event.metaKey) && !event.altKey && canFind && !typing) {
                event.preventDefault();
                setFinding(true);
            }
            if (event.key === '/' && !typing && !event.ctrlKey && !event.metaKey && !event.altKey) {
                event.preventDefault();
                if (searchRef.current) searchRef.current.focus();
                else { searchRequested.current = true; navigate('devices'); }
            }
            if (event.key === '?' && !typing) {
                event.preventDefault();
                setShortcuts(true);
            }
        };
        window.addEventListener('keydown', key);
        return () => window.removeEventListener('keydown', key);
    }, [canFind]);
    useLayoutEffect(() => {
        if (!searchRequested.current) return;
        if (route.view === 'devices' && !route.id && !data && !error) return;
        searchRequested.current = false;
        searchRef.current?.focus();
    }, [route, data, error]);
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
    const activeCases = useMemo(() => data?.cases.filter(item => item.status !== 'resolved') || [], [data]);
    const openInvestigationCount = operator.mode === 'lan' ? investigations.counts?.open : activeCases.length;
    const title = route.view === 'settings' ? t("Einstellungen") : nav.find(item => item.id === route.view)?.label;
    const { sourceCount, lanCount, demoCount, staleCount, unknownCount, platforms } = useMemo(() => {
        const counts = { sourceCount: 0, lanCount: 0, demoCount: 0, staleCount: 0, unknownCount: 0, platforms: { windows: 0, linux: 0, macos: 0, unknown: 0 } };
        for (const device of data?.devices ?? []) {
            counts.platforms[device.platform]++;
            if (device.source === 'sandbox' || device.source === 'local') counts.sourceCount++;
            if (device.source === 'lan') counts.lanCount++;
            if (device.synthetic) counts.demoCount++;
            if (device.status === 'stale') counts.staleCount++;
            if (device.status === 'unknown') counts.unknownCount++;
        }
        return counts;
    }, [data]);
    const reportsAvailable = !loading && !error;
    const reportFilterAvailable = reportsAvailable && operator.mode === 'lan' && operator.authenticated;
    const reportFilterUnknown = filters.noReport && !reportFilterAvailable;
    // Never sort a hidden fleet. Keep the time-sensitive certificate filter
    // outside the cached path so its admission is recomputed on each render.
    const inventoryActive = route.view === 'devices' && !route.id;
    const identities = fleetIdentity.identities;
    const regularRows = useMemo(() => {
        if (!data) return [];
        if (route.view === 'overview') {
            const ordered = fleetOrder === 'priority' ? filterDevices(data.devices, defaultFilters, identities) : rankedDevices(data.devices, fleetOrder);
            return ordered.slice(0, 6);
        }
        if (!inventoryActive || filters.noReport) return [];
        return filterDevices(data.devices, filters, identities);
    }, [data, route.view, inventoryActive, filters, identities, locale, fleetOrder]);
    const rows = inventoryActive && filters.noReport && data ? filterDevices(data.devices, filters, identities, reportFilterAvailable) : regularRows;
    const memberIds = fleetGroups.memberIds;
    const filtered = memberIds ? rows.filter(device => memberIds.has(device.id)) : rows;
    const groupMembershipUnknown = !!fleetGroups.selectedId && !fleetGroups.selected;
    const groupHasNoVisibleMembers = !!fleetGroups.selected && fleetGroups.selected.memberIds.length === 0;
    const activeFilters = [filters.platform, filters.status, filters.source].filter(v => v !== 'all').length + (filters.query ? 1 : 0) + Number(filters.noReport) + (fleetGroups.selectedId ? 1 : 0);
    const resetFilters = () => { setFilters(defaultFilters); fleetGroups.select(''); };
    const openInventory = (filter: Partial<Filters>) => {
        // Explicit shortcuts start at the matching rows, even when the last
        // visit was scrolled down to enrollment. Back still restores its view.
        route.clearScroll('devices');
        const main = document.getElementById('main-content');
        if (inventoryActive && main) main.scrollTop = 0;
        if (fleetGroups.selectedId) fleetGroups.select('');
        setFilters({ ...defaultFilters, ...filter });
        changeView('devices');
    };
    const patchFilters = (patch: Partial<Filters>) => setFilters(previous => ({ ...previous, ...patch }));
    const saveView = () => { saveLocal('local-rmm-saved-view', filters); setSavedView({ ...filters }); setSavedNotice(true); setTimeout(() => setSavedNotice(false), 2200); };
    const exportCSV = () => { const rows = [[t("Ger\u00E4t"), t("Betriebssystem"), t("Status"), t("Quelle"), 'CPU %', t("Speicher %"), t("Datentr\u00E4ger %"), t("Zuletzt gesehen")], ...filtered.map(d => [d.name, d.os, d.status, d.synthetic ? t("Synthetische Demo") : d.source === "lan" ? t("LAN-Agent") : t("Lokale Quelle"), d.cpu.value, d.memory.value, d.disk.value, d.lastSeen])]; const url = URL.createObjectURL(new Blob(['\uFEFF' + rows.map(row => row.map(csvCell).join(';')).join('\r\n')], { type: 'text/csv;charset=utf-8;' })); const a = document.createElement('a'); a.href = url; a.download = t('Dateiname CSV'); a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000); };
    // A single page-level source is sufficient only in a pure demo. Mixed
    // fleets and authenticated LAN reports always retain individual sources.
    const demoOnly = operator.mode !== 'lan' && data?.demoOnly === true && data.devices.every(d => d.synthetic);
    const attentionPanel = data && <section key="work" className="panel attention-panel" aria-label={t("Offene Fälle")}>
      <SectionHead title={t("Offene Fälle")} count={openInvestigationCount}
        action={<button className="text-button" onClick={openInvestigations}>{t("Alle ansehen")}<ArrowRight size={15} aria-hidden="true"/></button>}/>
      <OverviewWorkScope lan={operator.mode === 'lan'} onDevices={() => changeView('devices')}/>
      {operator.mode === 'lan' ? <>
        <InvestigationNotice resource={investigations}/>
        {investigations.view && (investigations.view.items.length
          ? <InvestigationList view={investigations.view} devices={data.devices} concise onAll={openInvestigations}/>
          : <EmptyState title={t("Keine offenen Untersuchungen")} detail={t("Keine offenen Health-Vorfälle. Der Gerätezustand kann trotzdem unbekannt sein.")}/>)}
      </> : activeCases.length
        ? <CaseList cases={activeCases.slice(0, 4)} onSelect={openCase} concise demoOnly={demoOnly}/>
        : <EmptyState title={t("Keine offenen Untersuchungen")}/>}
    </section>;
    const showSummary = route.view === 'overview' && data && (operator.mode !== 'lan' || data.devices.length > 0);
    const summary = showSummary && <FleetSummary key="summary" total={data.stats.totalDevices}
      sources={demoOnly ? '' : operator.mode === 'lan' ? t("LAN-Agenten: {0}", { 0: lanCount }) : `${demoCount} ${t('Demo')}, ${sourceCount} ${t('lokal')}`}
      groups={[
        { status: 'healthy', label: t('Unauffällig'), count: data.stats.healthyDevices },
        { status: 'needs-attention', label: t('Aufmerksamkeit'), count: data.stats.attentionDevices },
        ...(staleCount ? [{ status: 'stale', label: t('Veraltet'), count: staleCount }] : []),
        ...(unknownCount ? [{ status: 'unknown', label: locale === 'de' ? 'Nicht bewertet' : 'Unassessed', count: unknownCount }] : []),
      ]} onFilter={status => openInventory({ status })}/>;
    const fleetPanel = showSummary ? <section className="panel fleet-panel" aria-label={t('Geräte')}>
      <div className="section-head">
        <h2>{t('Geräte')}</h2>
        {data.devices.length > 0 && <FleetOrderPicker order={fleetOrder} onChange={setFleetOrder}/>}
        <button type="button" className="text-button" onClick={() => openInventory({})}>
          {locale === 'de' ? 'Zum Geräteinventar' : 'View inventory'}<ArrowRight size={15} aria-hidden="true"/>
        </button>
      </div>
      {showFleetIdentity && <FleetIdentityNotice resource={fleetIdentity}/>}
      {!data.devices.length ? emptyFleet() : regularRows.length ? <DeviceTable compactRows={mobileNavigation.mobile}
        reportsAvailable={reportsAvailable} identities={fleetIdentity.identities} devices={regularRows} allDevices={data.devices}
        onSelect={openDevice} overview demoOnly={demoOnly} rankedBy={fleetOrder === 'priority' ? undefined : fleetOrder}/> :
        <p className="panel-empty">{locale === 'de' ? 'Keine vergleichbaren Prozentwerte vorhanden.' : 'No comparable percentage readings available.'}</p>}
      <div className="table-footer" aria-live="polite">
        <span>{regularRows.length} {t("von")} {data.devices.length} {locale === 'de' ? data.devices.length === 1 ? 'Gerät' : 'Geräten' : data.devices.length === 1 ? 'device' : 'devices'}</span>
        {fleetOrder !== 'priority' && <span>{fleetOrderLabel(fleetOrder)} · {locale === 'de' ? 'Höchste gültige Prozentwerte zuerst' : 'Highest valid percentages first'}</span>}
      </div>
    </section> : null;
    const refreshButton = <button className="button overview-refresh" aria-label={loading ? t("Wird aktualisiert") : t("Aktualisieren")} onClick={() => void load()} disabled={loading}><RefreshCw size={15} className={loading ? 'spin' : ''}/><span>{loading ? t("Wird aktualisiert") : t("Aktualisieren")}</span></button>;
    const workspaceMode = operator.mode === 'lan' ? (locale === 'de' ? 'LAN-Test' : 'LAN test')
        : !data ? t("Lokal")
        : data.demoOnly ? t("Demo")
        : (locale === 'de' ? 'Lokal mit Demo' : 'Local and demo');
    return <div className={`app-shell workbench-shell${collapsed ? ' rail-compact' : ''}`}>
    <a className="skip-link" inert={mobileNav} href="#main-content" onClick={event => { event.preventDefault(); document.getElementById("main-content")?.focus(); }}>{t("Zum Inhalt")}</a>
    {mobileNav && <button className="mobile-scrim" aria-label={t("Men\u00FC schlie\u00DFen")} tabIndex={-1} onClick={mobileNavigation.close}/>}
    <aside id="workspace-navigation" ref={mobileNavigation.sidebarRef} className={`sidebar ${mobileNav ? 'is-open' : ''}`} aria-label={t("Hauptnavigation")} role={mobileNav ? 'dialog' : undefined} aria-modal={mobileNav || undefined} inert={mobileNavigation.mobile && !mobileNav} aria-hidden={mobileNavigation.mobile && !mobileNav ? true : undefined}>
      <button ref={mobileNavigation.closeRef} className="icon-button mobile-nav-close" aria-label={t("Men\u00FC schlie\u00DFen")} onClick={mobileNavigation.close}><X size={20}/></button>
      <button className="brand" onClick={() => changeView('overview')}><Logo /><span>Tracebolt</span></button>
      <nav>{nav.map(item => <button key={item.id} className={`nav-item ${route.view === item.id ? 'active' : ''}`} aria-current={route.view === item.id ? 'page' : undefined} onClick={() => changeView(item.id)} title={ui(item.label)}><item.icon size={19} aria-hidden="true"/><span>{ui(item.label)}</span>{item.id === 'devices' && data && <span className="nav-number">{data.devices.length}</span>}{item.id === 'cases' && !!openInvestigationCount && <span className="nav-badge" title={operator.mode === 'lan' ? (locale === 'de' ? 'Offene Linux-Health-Vorfälle' : 'Open Linux Health incidents') : undefined} aria-label={operator.mode === 'lan' ? `${locale === 'de' ? 'Offene Linux-Health-Vorfälle' : 'Open Linux Health incidents'}: ${openInvestigationCount}` : undefined}>{openInvestigationCount}</span>}</button>)}</nav>
      {data && data.devices.length > 0 && <div className="platform-shortcuts" role="group" aria-label={locale === 'de' ? 'Betriebssysteme' : 'Operating systems'}>
        {(['windows', 'linux', 'macos', 'unknown'] as const).map(platform => platforms[platform] > 0 &&
          <button key={platform} className="nav-item" title={platformLabels[platform]}
            aria-pressed={inventoryActive && filters.platform === platform}
            aria-label={locale === 'de' ? `${platformLabels[platform]} im Inventar anzeigen (${platforms[platform]})` : `Show ${platformLabels[platform]} in inventory (${platforms[platform]})`}
            onClick={() => openInventory({ platform })}>
            <OSIcon platform={platform} small/><span>{platformLabels[platform]}</span><span className="nav-number">{platforms[platform]}</span>
          </button>)}
      </div>}
      <div className="sidebar-bottom">
        <button title={t("Einstellungen")} className={`nav-item ${route.view === 'settings' ? 'active' : ''}`} onClick={() => changeView('settings')} aria-current={route.view === 'settings' ? 'page' : undefined}><Settings2 size={18} aria-hidden="true"/><span>{t("Einstellungen")}</span></button>
        <button className="sidebar-help" aria-label={t("Tastenk\u00FCrzel")} title={t("Tastenk\u00FCrzel")} onClick={() => { mobileNavigation.close(); setShortcuts(true); }}><Command size={15} aria-hidden="true"/><span>{t("Tastenk\u00FCrzel")}</span><kbd>?</kbd></button>
      </div>
    </aside>
    <div className="main-shell" inert={mobileNav}>
      <header className="topbar">
        <div className="breadcrumb">
          <button ref={mobileNavigation.triggerRef} className="icon-button mobile-menu" aria-label={t("Men\u00FC \u00F6ffnen")} aria-expanded={mobileNav} aria-controls="workspace-navigation" onClick={mobileNavigation.toggle}><Menu size={20}/></button>
          <button type="button" className="icon-button rail-toggle" aria-controls="workspace-navigation"
            aria-expanded={!collapsed} aria-label={locale === 'de' ? 'Seitenleiste umschalten' : 'Toggle sidebar'} onClick={() => setCollapsed(value => !value)}>
            <PanelLeft size={18} aria-hidden="true"/>
          </button>
          <strong>{ui(title || "")}</strong>
        </div>
        <div className="topbar-actions">
          {canFind && <button className="finder-trigger" type="button" aria-label={locale === 'de' ? 'Schnellzugriff' : 'Quick access'} aria-haspopup="dialog"
            aria-keyshortcuts="Control+k Meta+k" title={locale === 'de' ? 'Gerät oder Bereich öffnen (Strg+K)' : 'Open device or section (Ctrl+K)'} onClick={() => setFinding(true)}>
            <Search size={16} aria-hidden="true"/><span>{locale === 'de' ? 'Gerät suchen' : 'Find device'}</span><kbd>{locale === 'de' ? 'Strg K' : 'Ctrl K'}</kbd>
          </button>}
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
        {route.view === 'settings' ? <RouteDetailBoundary key={JSON.stringify(['settings',operator.actorId,operator.expiresAt])} onBack={() => changeView('overview')} backLabel={t('Übersicht')} inline>
            <SettingsPage theme={theme} onTheme={setTheme} fleetIdentity={fleetIdentity} investigationReadiness={investigations.readiness} applicationCheckEntry={route.id === applicationCheckSetupId} aiEntry={route.id === 'ai'}/>
          </RouteDetailBoundary>
        : route.view === 'ai' ? <RouteDetailBoundary key={queueKey} onBack={() => changeView('overview')} backLabel={t('Übersicht')} inline>
            <AIWorkspace overview={error ? undefined : data ?? undefined} loading={loading} onRefresh={() => void load()} deviceId={route.id} caseId={route.aiCase}/>
          </RouteDetailBoundary>
        : route.view === 'cases' && operator.mode === 'lan' ? <RouteDetailBoundary key={queueKey} onBack={() => changeView('overview')} backLabel={t('Übersicht')} inline>
            <IncidentWorkQueue key={queueKey} devices={data?.devices ?? []} sessionKey={operator.expiresAt ?? null} linux={investigations} scope={queueScope} onScope={setCaseScope} linuxOffset={linuxIncidentOffset} onLinuxPage={setLinuxIncidentOffset} oldestUnseen={oldestUnseen} onOldestUnseen={value => setTriageKey(value ? queueKey : null)}/>
          </RouteDetailBoundary>
        : route.view === 'cases' && route.id ? <RouteDetailBoundary key={route.id} onBack={() => navigate('cases')} backLabel={t("Alle Untersuchungen")}><CaseDetail id={route.id} onBack={() => navigate('cases')} onDevice={id => navigate('devices', id)} onChanged={() => void load()} onSettings={() => navigate('settings')}/></RouteDetailBoundary>
        : route.view === 'devices' && route.id ? <RouteDetailBoundary key={`${route.id}:${route.revision}`} onBack={() => navigate('devices')} backLabel={locale === 'de' ? 'Zurück zu Geräten' : 'Back to devices'}>
            <DeviceDetail id={route.id} initialTab={route.tab} initialInventorySection={route.inventorySection} initialUnit={route.unit} onSelectRoute={recordDeviceSelection} onClose={() => navigate('devices')} onCase={id => navigate('cases', id)}/>
          </RouteDetailBoundary>
        : !data && loading ? <div className="initial-loading"><Loading /><div className="skeleton-row"><i /><i /><i /></div><div className="skeleton-panel"/></div> : !data ? <EmptyState title={t("Keine Daten verfügbar")} detail={t("Manager starten und erneut laden.")}/> : <>
        {route.view === 'overview' && <div className="overview-workspace">
          <header className="page-heading">
            <div>
              <h1>{t("Übersicht")}</h1>
              <OverviewContext generatedAt={data.generatedAt} lan={operator.mode === 'lan'} demoOnly={data.demoOnly} loading={loading} failed={Boolean(error)}/>
            </div>
            {refreshButton}
          </header>
          {operator.mode === 'lan' && !data.devices.length && <section className="panel first-device-panel">{emptyFleet(true)}</section>}
          {mobileNavigation.mobile ? [summary, attentionPanel] : [attentionPanel, summary]}
          {fleetPanel}
          <ApplicationChecksPanel />
          <section className="panel activity-panel">
            <SectionHead title={t("Letzte Änderungen")}/>
            {data.activity.length ? <ActivityList items={data.activity.slice(0, 4)} onNavigate={goActivity}/> : <p className="panel-empty">{t("Noch keine Änderungen erfasst.")}</p>}
          </section>
        </div>}
        {route.view === 'devices' && <>
          <DevicesWorkspace title={t("Geräte")} lan={operator.mode === 'lan'} toolsAvailable={groupsEnabled}
            exportAction={<div className="inventory-display">
              <div role="group" aria-label={locale === 'de' ? 'Darstellung' : 'Layout'}>
                {[{ value: false, Icon: List, label: locale === 'de' ? 'Liste' : 'List' }, { value: true, Icon: Columns3, label: locale === 'de' ? 'Nach Status gruppieren' : 'Group by status' }].map(({ value, Icon, label }) =>
                  <button type="button" key={label} aria-label={label} title={label} aria-pressed={value === board} onClick={() => setBoard(value)}><Icon size={17} aria-hidden="true"/></button>)}
              </div>
              <button className="button small" aria-label={t("CSV exportieren")} type="button" title={t("CSV exportieren")} onClick={exportCSV} disabled={!filtered.length}><ArrowDownToLine size={15} aria-hidden="true"/></button></div>} inventory={<>
            {(!demoOnly || savedView || filters.source !== 'all') && <div className="inventory-tabs">
              <button className={!activeFilters ? 'selected' : ''} onClick={resetFilters}>{t("Alle Geräte")}<span>{data.devices.length}</span></button>
              {sourceCount > 0 && <button className={filters.source === 'local' ? 'selected' : ''} onClick={() => setFilters({ ...defaultFilters, source: 'local' })}>{t("Lokale Quellen")}<span>{sourceCount}</span></button>}
              {lanCount > 0 && <button className={filters.source === 'lan' ? 'selected' : ''} onClick={() => setFilters({ ...defaultFilters, source: 'lan' })}>{t("LAN-Agenten")}<span>{lanCount}</span></button>}
              {demoCount > 0 && (!demoOnly || filters.source === 'synthetic') && <button className={filters.source === 'synthetic' ? 'selected' : ''} onClick={() => setFilters({ ...defaultFilters, source: 'synthetic' })}>{t("Demo-Geräte")}<span>{demoCount}</span></button>}
              {savedView && <button className="saved-tab" onClick={() => setFilters({ ...savedView })}><Bookmark size={14}/>{t("Gespeicherte Ansicht")}</button>}
            </div>}
            <section className={`panel inventory-panel${operator.mode !== 'lan' && !activeFilters && filtered.length ? ' inventory-simple' : ''}`}>
              <div className="filter-toolbar">
                <div className="search-field"><Search size={17}/><input ref={searchRef} aria-label={t("Geräte durchsuchen")} placeholder={locale === 'de' ? 'Hostname, Standort oder IP' : 'Hostname, site or IP'} value={filters.query} onChange={event => patchFilters({ query: event.target.value })}/>{filters.query && <button type="button" aria-label={t("Suche leeren")} onClick={() => patchFilters({ query: '' })}><X size={14}/></button>}</div>
                <div className="select-wrap"><Monitor size={14}/><select aria-label={t("Nach Betriebssystem filtern")} value={filters.platform} onChange={event => patchFilters({ platform: event.target.value })}><option value="all">{t("Alle Systeme")}</option>{Object.entries(platformLabels).map(([value, label]) => <option value={value} key={value}>{label}</option>)}</select><ChevronDown size={12}/></div>
                <div className="select-wrap"><Filter size={14}/><select aria-label={t("Nach Status filtern")} value={filters.status} onChange={event => patchFilters({ status: event.target.value })}>
                  <option value="all">{t("Alle Status")}</option><option value="healthy">{t("Unauffällig")}</option><option value="needs-attention">{t("Aufmerksamkeit")}</option><option value="attention">{t("Prüfen")}</option><option value="critical">{t("Kritisch")}</option><option value="stale">{t("Veraltet")}</option><option value="unknown">{t("Unbekannt")}</option>
                </select><ChevronDown size={12}/></div>
                <button className="button save-view" title={savedNotice ? t("Gespeichert") : t("Ansicht speichern")} aria-label={savedNotice ? t("Gespeichert") : t("Ansicht speichern")} onClick={saveView}>{savedNotice ? <Check size={15}/> : <Bookmark size={15}/>}<span className="sr-only">{savedNotice ? t("Gespeichert") : t("Ansicht speichern")}</span></button>
              </div>
              {groupsEnabled && <FleetGroupsControls key={fleetGroups.generation} resource={fleetGroups}/>}
              <div className="inventory-meta">
                <span>{!groupMembershipUnknown && !reportFilterUnknown && filtered.length > 0 && <span className={activeFilters ? "fleet-match-count" : "fleet-match-count sr-only"} role="status">{filtered.length} {locale === 'de' ? (filtered.length === 1 ? 'Gerät' : 'Geräte') : (filtered.length === 1 ? 'device' : 'devices')}</span>}
                  {(operator.mode === 'lan' || filters.noReport) && <label className="inventory-report-filter"><input type="checkbox" checked={filters.noReport} onChange={event => patchFilters({ noReport: event.target.checked })}/>{t('Noch keine Meldung')}</label>}
                  {groupMembershipUnknown || reportFilterUnknown ? <span>{locale === 'de' ? 'Gerätezahl unbekannt' : 'Device count unknown'}</span> : filtered.length === 0 && <span>0 {t('Geräte')}</span>}{activeFilters > 0 && <><span>{activeFilters}{" " + t("Filter")}</span><button className="inline-reset" onClick={resetFilters}>{t("Zurücksetzen")}<X size={12}/></button></>}</span>
                <label className="sort-select"><ListFilter size={14}/><select aria-label={t("Geräte sortieren")} value={filters.sort} onChange={event => patchFilters({ sort: event.target.value })}><option value="priority">{t("Aufmerksamkeit zuerst")}</option><option value="name">{t("Name A–Z")}</option><option value="seen">{t("Zuletzt gesehen")}</option><option value="oldest-report">{t("Ältester Bericht zuerst")}</option></select><ChevronDown size={12}/></label>
              </div>
              {showFleetIdentity && <FleetIdentityNotice resource={fleetIdentity}/>}
              {groupMembershipUnknown || groupHasNoVisibleMembers
                ? <FleetGroupInventoryState resource={fleetGroups} managerAvailable={groupsEnabled} managerLoading={loading} onRefreshOverview={() => void load()}/>
                : reportFilterUnknown ? <p role="status" className="panel-empty">{t("Meldungsstatus nicht verfügbar")}</p>
                : !data.devices.length ? emptyFleet() : filtered.length
                  ? <DeviceTable board={board} demoOnly={demoOnly} compactRows={mobileNavigation.mobile} reportsAvailable={reportsAvailable} identities={fleetIdentity.identities} devices={filtered} allDevices={data.devices} onSelect={openDevice}/>
                  : <EmptyState title={t("Keine passenden Geräte")} detail={t("Suche oder Filter anpassen.")} action={<button className="button" onClick={resetFilters}>{t("Filter zurücksetzen")}</button>}/>}
              {!groupMembershipUnknown && !reportFilterUnknown && <div className="table-footer sr-only"><span>{filtered.length}{" " + t("von") + " "}{data.devices.length}{" " + t("Geräten")}</span></div>}
            </section>
          </>} setup={onAttention => <>
            <EnrollmentSection key={`enrollment-${operator.mode}-${operator.insecureTestMode}`} onAttention={onAttention} onChanged={load} onRefreshReports={() => load(false)} onDevice={id => navigate('devices', id)} deviceIds={data.devices.map(device => device.id)} devices={data.devices} reportsAvailable={reportsAvailable}/>
            <CustomerRecords revision={route.revision}/>
          </>} tools={groupsEnabled && <>
            <RouteDetailBoundary key={queueKey} onBack={() => changeView('overview')} backLabel={t('Übersicht')} inline>
                <FleetTools devices={data.devices} filtered={filtered} group={fleetGroups.selected} revision={route.revision}/>
            </RouteDetailBoundary>
          </>}/>
        </>}
        {route.view === 'cases' && <CasesPage cases={data.cases} onSelect={openCase} scope={caseScope} onScope={setCaseScope}/>}
        </>}
        {data && !(route.view === 'devices' && route.id) && <footer className="page-footer"><span>{error ? t("Letzter erfolgreicher Abruf") : t("Manager verbunden")} <time dateTime={data.generatedAt} title={fullDate(data.generatedAt)}>{fullDate(data.generatedAt)}</time></span>{route.view !== 'overview' && refreshButton}</footer>}
      </main>
    </div>
    {finding && canFind && data && <DeviceFinder devices={data.devices} identities={identities} lan={operator.mode === 'lan'} onClose={closeFinder}/>}
    {shortcuts && <Dialog title={t("Tastenk\u00FCrzel")} onClose={() => setShortcuts(false)} className="shortcuts-modal"><h2>{t("Tastenk\u00FCrzel")}</h2><dl><div><dt>{locale === 'de' ? 'Schnellzugriff' : 'Quick access'}</dt><dd><kbd>{t("\u2318 / Strg")}</kbd> <kbd>K</kbd></dd></div><div><dt>{t("Geräte suchen")}</dt><dd><kbd>/</kbd></dd></div><div><dt>{t("Dialog schlie\u00DFen")}</dt><dd><kbd>Esc</kbd></dd></div><div><dt>{t("Diese \u00DCbersicht")}</dt><dd><kbd>?</kbd></dd></div><div><dt>{t("Elemente ansteuern")}</dt><dd><kbd>Tab</kbd></dd></div></dl></Dialog>}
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
