import { WindowsContextPanel } from './windows-retained-context';
import { WindowsUpdateSources } from './windows-account-updates';
import type { WindowsAccountUpdateAccess } from './windows-account-updates-resource';
import { WindowsServiceActionsPanel } from './windows-service-actions';
import { WindowsFullServicesPanel } from './windows-full-services';
import { WindowsSoftwareWorkspace } from './windows-software-history';
import { WindowsFullProcessesPanel } from './windows-full-processes';
import { WindowsServiceStartupNote } from './windows-service-startup';
import { WindowsInventoryTable, useWindowsInventoryTableControls } from './windows-inventory-tables';
import { WindowsNetworkPanel } from './windows-network';
import { WindowsProcessMetricsNote, WindowsProcessMetricsSummary } from './windows-process-metrics';
import { WindowsProcessTable, useWindowsProcessControls } from './windows-processes';
import { WindowsStoragePanel } from './windows-volumes';
import { useTabOverflow } from './device-tabs';
import { windowsInventorySections as tabs } from './device-route';
import type { WindowsInventoryRouteSection as TabKey } from './device-route';
import { useId, useLayoutEffect, useRef, useState } from 'react';
import { ArrowRight, ChevronLeft, ChevronRight, Clock3, HardDrive, MemoryStick, RefreshCw, Terminal } from 'lucide-react';
import { useLocale } from './i18n';
import { MetricValue } from './components';
import { ResourceHistoryCharts } from './resource-history';
import { fullDate } from './utils';
import type { Device } from './types';
import type { WindowsInventoryResource } from './windows-inventory-resource';
import type { WindowsInventorySection } from './windows-inventory-types';
import './windows-inventory.css';

const copy = {
    en: {
        title: 'Windows inventory', system: 'System', updates: 'Updates', connectivity: 'Network', storage: 'Storage', processes: 'Processes', services: 'Services', software: 'Software', hostname: 'Hostname', network: 'Interfaces', source: 'Inventory source', refresh: 'Refresh Windows inventory', loading: 'Checking Windows inventory…', captured: 'Captured', received: 'Accepted by manager', fresh: 'Recent observation', stale: 'Stale observation', awaiting: 'Waiting for the first Windows inventory report.', not_configured: 'Windows inventory is not configured for this identity.', unavailable: 'Windows inventory is unavailable.', revoked: 'This identity is no longer authorized or has expired. Inventory is hidden.', invalid: 'The Windows inventory response is inconsistent or unsupported.', timeout: 'The inventory request timed out. Refresh to try again.', session: 'Sign in again to view Windows inventory.', clock: 'The time reference changed. Refresh to verify inventory age.', healthy: 'Complete within collection scope', partial: 'Partial observation', denied: 'Permission denied', empty: 'No rows observed within this collection scope.', missing: 'No rows available. This does not establish an empty inventory.', bounds: 'Collection scope & limits', shown: 'shown', observed: 'observed', atLeast: 'at least', truncated: 'Rows omitted by collection or transfer limits', staleNote: 'Retained values describe the original capture. They do not establish current device state. Rows are hidden 24 hours after capture; this does not delete retained storage.', privacy: 'Names and local addresses may be sensitive. These are read-only, bounded Windows observations.', scope: 'Coverage depends on the local APIs and service permissions. The inventory report contains no process command lines, owners or event texts. Windows Logs and cached updates use separate local permissions.', counts: 'Counts apply to the stated collection scope. An exact count does not mean every process, service or application on the machine was visible.', search: 'Filter interface addresses', noMatches: 'No displayed rows match this filter.', name: 'Name', parent: 'Parent PID', threads: 'Threads', displayName: 'Display name', state: 'State', version: 'Version', publisher: 'Publisher', registry: 'Registry view', index: 'Index', address: 'Address', prefix: 'Prefix length', unknown: 'Not reported', resources: 'Resources', memory: 'Memory', disk: 'System volume', measured: 'Measured', lastReport: 'Last report', details: 'Sources & device details', open: 'Open Windows inventory', planned: 'Event content, online update scans, update installation, CVE matching, AI diagnostics and remote service actions are not available in this profile. The Updates tab can show separately approved cached observations.', stopped: 'Stopped', start_pending: 'Starting', stop_pending: 'Stopping', running: 'Running', continue_pending: 'Resuming', pause_pending: 'Pausing', paused: 'Paused', sourceLabel: 'Source', scopeLabel: 'Scope', about: 'About these measurements', measurementNote: 'CPU, physical memory and system-volume usage retain their own measurement times and quality. Missing data is not a healthy result. CPU collection covers one processor group only.'
    },
    de: {
        title: 'Windows-Inventar', system: 'System', updates: 'Updates', connectivity: 'Netzwerk', storage: 'Speicher', processes: 'Prozesse', services: 'Dienste', software: 'Software', hostname: 'Hostname', network: 'Schnittstellen', source: 'Inventarquelle', refresh: 'Windows-Inventar aktualisieren', loading: 'Windows-Inventar wird geprüft …', captured: 'Erfasst', received: 'Vom Manager akzeptiert', fresh: 'Aktuelle Beobachtung', stale: 'Veraltete Beobachtung', awaiting: 'Warten auf die erste Windows-Inventarmeldung.', not_configured: 'Windows-Inventar ist für diese Identität nicht eingerichtet.', unavailable: 'Windows-Inventar ist nicht verfügbar.', revoked: 'Diese Identität ist nicht mehr autorisiert oder abgelaufen. Inventar ist ausgeblendet.', invalid: 'Die Windows-Inventarantwort ist widersprüchlich oder wird nicht unterstützt.', timeout: 'Zeitüberschreitung beim Inventarabruf. Erneut aktualisieren.', session: 'Zum Anzeigen des Windows-Inventars erneut anmelden.', clock: 'Die Zeitreferenz hat sich geändert. Aktualisieren, um das Inventaralter zu prüfen.', healthy: 'Vollständig im Erfassungsumfang', partial: 'Teilweise erfasst', denied: 'Berechtigung verweigert', empty: 'Keine Zeilen innerhalb dieses Erfassungsumfangs beobachtet.', missing: 'Keine Zeilen verfügbar. Dies belegt kein leeres Inventar.', bounds: 'Erfassungsumfang & Grenzen', shown: 'angezeigt', observed: 'beobachtet', atLeast: 'mindestens', truncated: 'Zeilen durch Erfassungs- oder Übertragungsgrenzen ausgelassen', staleNote: 'Gespeicherte Werte beschreiben die ursprüngliche Erfassung. Sie belegen keinen aktuellen Gerätezustand. Zeilen werden 24 Stunden nach Erfassung ausgeblendet; gespeicherte Daten werden dadurch nicht gelöscht.', privacy: 'Namen und lokale Adressen können sensible Angaben enthalten. Dies sind lesende, begrenzte Windows-Beobachtungen.', scope: 'Die Abdeckung hängt von lokalen APIs und Dienstberechtigungen ab. Der Inventarbericht enthält keine Prozessbefehlszeilen, Besitzer oder Meldungstexte. Windows-Logs und der Update-Cache haben eigene lokale Freigaben.', counts: 'Zahlen gelten für den angegebenen Erfassungsumfang. Eine exakte Zahl bedeutet nicht, dass jeder Prozess, Dienst oder jedes Programm des Geräts sichtbar war.', search: 'Schnittstellenadressen filtern', noMatches: 'Keine angezeigten Zeilen entsprechen diesem Filter.', name: 'Name', parent: 'Übergeordnete PID', threads: 'Threads', displayName: 'Anzeigename', state: 'Zustand', version: 'Version', publisher: 'Herausgeber', registry: 'Registrierungsansicht', index: 'Index', address: 'Adresse', prefix: 'Präfixlänge', unknown: 'Nicht gemeldet', resources: 'Ressourcen', memory: 'Arbeitsspeicher', disk: 'Systemvolume', measured: 'Messung', lastReport: 'Letzte Meldung', details: 'Quellen & Gerätedetails', open: 'Windows-Inventar öffnen', planned: 'Ereignisinhalte, Online-Updatesuchen, Updateinstallation, CVE-Abgleich, KI-Diagnosen und entfernte Dienstaktionen sind in diesem Profil nicht verfügbar. Der Bereich Updates kann separat freigegebene Cache-Beobachtungen anzeigen.', stopped: 'Gestoppt', start_pending: 'Wird gestartet', stop_pending: 'Wird gestoppt', running: 'Läuft', continue_pending: 'Wird fortgesetzt', pause_pending: 'Wird pausiert', paused: 'Pausiert', sourceLabel: 'Quelle', scopeLabel: 'Umfang', about: 'Hinweise zu diesen Messungen', measurementNote: 'CPU, physischer Arbeitsspeicher und Systemvolume behalten ihre eigenen Messzeiten und Datenqualität. Fehlende Daten bedeuten keinen gesunden Zustand. Die CPU-Erfassung umfasst nur eine Prozessorgruppe.'
    },
};
function sectionCount(section: WindowsInventorySection<unknown>, locale: 'en' | 'de', captured = false): string {
    const c = copy[locale];
    if (section.quality === 'denied' || section.quality === 'unavailable') return c[section.quality];
    return `${section.rows.length} ${captured ? c.captured.toLocaleLowerCase(locale) : c.shown} · ${section.countExact ? '' : `${c.atLeast} `}${section.observedCount} ${c.observed}`;
}
function InventoryState({ resource, quiet = false, onOpen, showRefresh = true }: { resource: WindowsInventoryResource; quiet?: boolean; onOpen?: () => void; showRefresh?: boolean }) {
    const [locale] = useLocale(), c = copy[locale];
    const quietCapture = quiet && resource.snapshot && resource.status === 'fresh' && !resource.loading && !resource.error;
    return <div className={`windows-inventory-state${quietCapture ? ' windows-inventory-state-quiet' : ''}`} aria-busy={resource.loading}>
        <div className="windows-inventory-state-line">
            <div className="windows-inventory-state-copy">
                <strong className={quietCapture ? 'sr-only' : undefined} role={resource.error ? 'alert' : 'status'}>{resource.error ? c[resource.error] : resource.loading ? c.loading : resource.status ? c[resource.status] : c.unavailable}</strong>
                {resource.snapshot && !quietCapture && <span className="windows-inventory-capture"><Clock3 size={13} aria-hidden="true"/><time dateTime={resource.snapshot.collectedAt} title={c.captured}>{fullDate(resource.snapshot.collectedAt)}</time></span>}
            </div>
            {onOpen
                ? <button type="button" className="text-button" onClick={onOpen}>{c.open}<ArrowRight size={14} aria-hidden="true"/></button>
                : showRefresh && <button type="button" className="button small" disabled={resource.loading || resource.error === 'session'} onClick={resource.refresh}><RefreshCw size={14} aria-hidden="true" className={resource.loading ? 'spin' : undefined}/>{c.refresh}</button>}
        </div>
        {resource.status === 'stale' && <p className="windows-inventory-caution">{c.staleNote}</p>}
    </div>;
}
function SectionScope({ section, receivedAt }: { section: WindowsInventorySection<unknown>; receivedAt?: string | null }) {
    const [locale] = useLocale(), c = copy[locale];
    return <details className="windows-inventory-scope">
        <summary>{c.bounds}</summary>
        <dl><div><dt>{c.sourceLabel}</dt><dd>{section.source}</dd></div><div><dt>{c.scopeLabel}</dt><dd>{section.scope}</dd></div>
            {receivedAt && <div><dt>{c.received}</dt><dd><time dateTime={receivedAt}>{fullDate(receivedAt)}</time></dd></div>}
        </dl>
        <p>{c.counts}</p>
    </details>;
}

function WindowsHostname({ resource }: { resource: WindowsInventoryResource }) {
    const [locale] = useLocale(), c = copy[locale], hostname = resource.snapshot?.hostname;
    if (!hostname) return null;
    return <section aria-label={c.hostname} className="windows-hostname">
        <div className="windows-inventory-section-header">
            <h3>{c.hostname}</h3>
            {hostname.quality !== 'healthy' && <span className={`windows-inventory-quality quality-${hostname.quality}`}>{c[hostname.quality]}</span>}
        </div>
        <p>{hostname.rows[0]?.value ?? (hostname.quality === 'healthy' ? c.empty : c.unknown)}</p>
        <SectionScope section={hostname} receivedAt={resource.view?.receivedAt}/>
    </section>;
}

function WindowsInterfaceAddresses({ resource }: { resource: WindowsInventoryResource }) {
    const [locale] = useLocale(), c = copy[locale], id = useId(), [query, setQuery] = useState('');
    const section = resource.snapshot?.network;
    if (!section) return null;
    const headers = [c.name, c.index, c.address, c.prefix];
    const rows = section.rows.map(row => [row.name, String(row.index), row.address, String(row.prefixLength)]);
    const visible = rows.filter(row => row.some(value => value.toLocaleLowerCase(locale).includes(query.toLocaleLowerCase(locale))));
    return <section aria-label={c.network} className="windows-interface-addresses">
        <div className="windows-inventory-section-header">
            <h3>{c.network}</h3><span className={`windows-inventory-quality quality-${section.quality}`}>{c[section.quality]}</span>
        </div>
        {(section.quality === 'healthy' || section.quality === 'partial') && <p className="windows-inventory-count">{sectionCount(section, locale)}</p>}
        {section.truncated && <p className="windows-inventory-caution">{c.truncated}</p>}
        {rows.length ? <>
            {rows.length > 8 && <label className="windows-inventory-search" htmlFor={id}>{c.search}<input id={id} type="search" value={query} maxLength={256} onChange={event => setQuery(event.target.value)}/></label>}
            {visible.length ? <div className="windows-inventory-table-wrap"><table className="windows-inventory-table">
                <caption className="sr-only">{c.network}</caption>
                <thead><tr>{headers.map(header => <th key={header} scope="col">{header}</th>)}</tr></thead>
                <tbody>{visible.map((row, index) => <tr key={index}>{row.map((value, col) => <td key={col} data-label={headers[col]}>{value}</td>)}</tr>)}</tbody>
            </table></div> : <p>{c.noMatches}</p>}
        </> : <p className="windows-inventory-empty">{section.quality === 'healthy' ? c.empty : c.missing}</p>}
        <SectionScope section={section} receivedAt={resource.view?.receivedAt}/>
    </section>;
}

export function WindowsInventoryWorkspace({ resource, initialTab, onSelectSection, fullServices, accountUpdates }: { resource: WindowsInventoryResource; accountUpdates?: WindowsAccountUpdateAccess; initialTab?: TabKey; onSelectSection?: (section: TabKey) => void; fullServices?: { deviceId: string; sessionKey: string | null; enabled: boolean } }) {
    const [locale] = useLocale(), c = copy[locale], id = useId(), [selected, setSelected] = useState<TabKey>(initialTab ?? 'processes');
    const select = (section: TabKey) => {
        if (section === selected) return;
        setSelected(section);
        onSelectSection?.(section);
    };
    const landing = useRef<HTMLDivElement>(null);
    useLayoutEffect(() => {
        if (!initialTab || !landing.current) return;
        const destination = landing.current.querySelector<HTMLElement>('h3') ?? landing.current;
        destination.tabIndex = -1;
        destination.focus({ preventScroll: true });
    }, [initialTab]);
    const { listRef, overflow, browse, focus } = useTabOverflow(selected, locale);
    const [processControls, setProcessControls] = useWindowsProcessControls(resource, selected === 'processes');
    const tableKind = selected === 'services' || selected === 'software' ? selected : null;
    const [tableControls, setTableControls] = useWindowsInventoryTableControls(resource, tableKind);
    const snapshot = resource.snapshot;
    const section = tableKind ? snapshot?.[tableKind] : null;
    // Shared device/session context is not consent; every private generation API admits its independent grant.
    const fullSoftware = selected === 'software' && fullServices;
    const fullProcesses = selected === 'processes' && fullServices;
    const processSample = selected === 'processes' && (snapshot ? <div className="windows-process-sample">
        <div className="windows-process-sample-strip">
            <strong>{locale === 'de' ? 'Begrenzter Prozesssnapshot' : 'Bounded process snapshot'}</strong>
            {(snapshot.processes.quality === 'healthy' || snapshot.processes.quality === 'partial') && <span>{sectionCount(snapshot.processes, locale, true)}</span>}
            {snapshot.processes.quality !== 'healthy' && <span className={`windows-inventory-quality quality-${snapshot.processes.quality}`}>{c[snapshot.processes.quality]}</span>}
            {fullProcesses && <time dateTime={snapshot.collectedAt} title={c.captured}>{fullDate(snapshot.collectedAt)}</time>}
            {fullProcesses && resource.status === 'stale' && <span className="windows-inventory-quality quality-partial">{c.stale}</span>}
            <WindowsProcessMetricsSummary resource={resource} locale={locale}/>
        </div>
        {snapshot.processes.rows.length > 0
            ? <WindowsProcessTable key={`${resource.view?.deviceId}:${snapshot.generationId}:${snapshot.collectedAt}`} snapshot={snapshot} metrics={resource.processMetrics} locale={locale} controls={processControls} onChange={setProcessControls}/>
            : <p className="windows-inventory-empty">{snapshot.processes.quality === 'healthy' ? c.empty : c.missing}</p>}
        {snapshot.processes.truncated && <p className="windows-inventory-count">{c.truncated}</p>}
        <WindowsProcessMetricsNote resource={resource} locale={locale}/>
        <SectionScope section={snapshot.processes} receivedAt={resource.view?.receivedAt}/>
    </div> : <InventoryState resource={resource} showRefresh={false}/>);
    const fullServiceInventory = selected === 'services' && fullServices;
    const legacySection = section && <div>
                {(fullSoftware || fullServiceInventory) && <InventoryState resource={resource} showRefresh={!fullServiceInventory}/>}
                <div className="windows-inventory-section-header"><h3>{c[selected]}</h3><span className={`windows-inventory-quality quality-${section.quality}`}>{c[section.quality]}</span></div>
                {(section.quality === 'healthy' || section.quality === 'partial') && <p className="windows-inventory-count">{sectionCount(section, locale, true)}</p>}{section.truncated && <p className="windows-inventory-caution">{c.truncated}</p>}
                {selected === 'services' && <WindowsServiceStartupNote resource={resource} locale={locale}/>}
                {section.rows.length > 0 && snapshot && tableKind ? <WindowsInventoryTable snapshot={snapshot} serviceStartup={resource.serviceStartup} kind={tableKind} locale={locale} controls={tableControls} onChange={setTableControls}/> : <p className="windows-inventory-empty">{section.quality === 'healthy' ? c.empty : c.missing}</p>}
                <SectionScope section={section} receivedAt={resource.view?.receivedAt}/>
            </div>;
    return <section className="windows-inventory windows-inventory-workspace" aria-label={c.title}>
        <div className="windows-inventory-navigation">
            {overflow.visible && <button type="button" className="device-tab-scroll" disabled={!overflow.previous} onClick={() => browse(-1)} aria-label={locale === 'de' ? 'Vorherige Inventarbereiche anzeigen' : 'Show previous inventory sections'}><ChevronLeft size={17} aria-hidden="true"/></button>}
            <div className="windows-inventory-tabs" role="tablist" aria-label={c.source} ref={listRef}>
                {tabs.map((key, index) => <button type="button" key={key} id={`${id}-${key}`} role="tab" aria-selected={selected === key} aria-controls={`${id}-panel`} tabIndex={selected === key ? 0 : -1} onClick={() => select(key)} onKeyDown={event => {
                    const next = event.key === 'ArrowRight' || event.key === 'ArrowDown' ? (index + 1) % tabs.length : event.key === 'ArrowLeft' || event.key === 'ArrowUp' ? (index + tabs.length - 1) % tabs.length : event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 : null;
                    if (next !== null) { event.preventDefault(); select(tabs[next]); focus(document.getElementById(`${id}-${tabs[next]}`)); }
                }}>{c[key]}</button>)}
            </div>
            {overflow.visible && <button type="button" className="device-tab-scroll" disabled={!overflow.next} onClick={() => browse(1)} aria-label={locale === 'de' ? 'Weitere Inventarbereiche anzeigen' : 'Show more inventory sections'}><ChevronRight size={17} aria-hidden="true"/></button>}
        </div>
        <div className="windows-inventory-panel" role="tabpanel" tabIndex={-1} ref={landing} id={`${id}-panel`} aria-labelledby={`${id}-${selected}`}>
            {!fullSoftware && !fullProcesses && !fullServiceInventory && <InventoryState resource={resource} quiet={Boolean(fullServices)}/>}
            {fullServiceInventory && <WindowsFullServicesPanel {...fullServiceInventory} preview={legacySection ?? <InventoryState resource={resource} showRefresh={false}/>} refreshPreview={resource.refresh}/>}
            {fullSoftware && <WindowsSoftwareWorkspace key={`${fullSoftware.deviceId}:${fullSoftware.sessionKey}`} {...fullSoftware}/>}
            {fullProcesses ? <WindowsFullProcessesPanel {...fullProcesses} onRefreshPreview={resource.refresh} metricsSummary={<WindowsProcessMetricsSummary resource={resource} locale={locale}/>}>{processSample}</WindowsFullProcessesPanel>
                : selected === 'processes' && snapshot && processSample}
            {selected === 'system' && <div className="windows-inventory-source-stack">
                <WindowsHostname resource={resource}/>
                <WindowsContextPanel resource={resource} kind="resourceContext"/>
                <WindowsContextPanel resource={resource} kind="hardwareContext"/>
                <WindowsContextPanel resource={resource} kind="sessionContext"/>
                <WindowsContextPanel resource={resource} kind="securityPosture"/>
                <WindowsContextPanel resource={resource} kind="securityCoverage"/>
            </div>}
            {selected === 'updates' && <div className="windows-inventory-source-stack">
                <WindowsUpdateSources resource={resource} account={accountUpdates}/>
            </div>}
            {selected === 'connectivity' && <div className="windows-inventory-source-stack">
                <WindowsNetworkPanel key={`${fullServices?.deviceId}:${fullServices?.sessionKey}`} resource={resource} context={fullServices}
                    addresses={<WindowsInterfaceAddresses key={`${resource.view?.deviceId}:${snapshot?.generationId}:${snapshot?.collectedAt}`} resource={resource}/>}/>
            </div>}
            {selected === 'storage' && <div className="windows-inventory-source-stack"><WindowsStoragePanel resource={resource}/><WindowsContextPanel resource={resource} kind="storageContext"/><WindowsContextPanel resource={resource} kind="storageIO"/></div>}
            {!fullServiceInventory && (fullSoftware && legacySection ? <details className="windows-inventory-scope windows-inventory-preview">
                <summary>{locale === 'de' ? 'Begrenzte Softwarevorschau' : 'Bounded preview · separate source, up to 128 rows'}</summary>{legacySection}
            </details> : legacySection)}
            {selected === 'services' && fullServices && <WindowsServiceActionsPanel {...fullServices}/>}
        </div>
    </section>;
}
export function WindowsDeviceOverview({ device, resource, sessionKey, onInventory, reportsAvailable = true }: { device: Device; resource: WindowsInventoryResource; sessionKey: string | null; onInventory?: () => void; reportsAvailable?: boolean }) {
    const [locale] = useLocale(), c = copy[locale];
    return <div className="windows-device-overview">
        <section className="windows-overview-resources" aria-label={c.resources}>
            <header className="windows-inventory-section-header"><h2>{c.resources}</h2>{!reportsAvailable && <span>{locale === 'de' ? 'Letzte bestätigte Werte' : 'Last confirmed readings'}</span>}</header>
            <dl className="windows-overview-metrics">{[{ label: 'CPU', metric: device.cpu, icon: Terminal }, { label: c.memory, metric: device.memory, icon: MemoryStick }, { label: c.disk, metric: device.disk, icon: HardDrive }].map(({ label, metric, icon: Icon }) => <div key={label}>
                <dt><Icon size={16} aria-hidden="true"/>{label}</dt>
                <dd><MetricValue metric={metric} precision={1}/>{metric.collectedAt && <time className="device-metric-time" dateTime={metric.collectedAt}>{fullDate(metric.collectedAt)}</time>}</dd>
            </div>)}</dl>
            <ResourceHistoryCharts deviceId={device.id} sessionKey={sessionKey} ready={resource.error !== 'session'} platform="windows"/>
        </section>
        {onInventory && <section className="windows-overview-inventory" aria-label={c.title}>
            <header className="windows-inventory-section-header"><h2>{c.title}</h2></header>
            <InventoryState resource={resource} onOpen={onInventory}/>
        </section>}
    </div>;
}
export function WindowsObservationNotes() {
    const [locale] = useLocale(), c = copy[locale];
    return <div className="windows-inventory-scope"><p>{c.measurementNote}</p><p>{c.scope}</p></div>;
}
