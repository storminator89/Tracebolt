import { InventoryNavigation, SectionIcon } from './device-explorer';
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
import { ChevronLeft, ChevronRight } from 'lucide-react';
import { useLocale } from './i18n';
import { fullDate } from './utils';
import type { WindowsInventoryResource } from './windows-inventory-resource';
import type { WindowsInventorySection } from './windows-inventory-types';
import { InventoryState, inventoryCopy as copy } from './windows-device-overview';

function sectionCount(section: WindowsInventorySection<unknown>, locale: 'en' | 'de', captured = false): string {
    const c = copy[locale];
    if (section.quality === 'denied' || section.quality === 'unavailable') return c[section.quality];
    if (section.countExact && section.rows.length === section.observedCount) {
        return `${section.rows.length} ${captured ? c.captured.toLocaleLowerCase(locale) : c.shown}`;
    }
    return `${section.rows.length} ${captured ? c.captured.toLocaleLowerCase(locale) : c.shown} · ${section.countExact ? '' : `${c.atLeast} `}${section.observedCount} ${c.observed}`;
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

const contextGroups = {
    system: ['resourceContext', 'hardwareContext', 'sessionContext', 'securityPosture', 'securityCoverage'],
    storage: ['storageContext', 'storageIO'],
} as const;

function ContextSections({ resource, group }: { resource: WindowsInventoryResource; group: keyof typeof contextGroups }) {
    const [locale] = useLocale();
    // Only absent optional sources can collapse. Keep denied, expired and
    // partially collected sources in place, including their original times.
    const kinds = contextGroups[group];
    const visible = kinds.filter(kind => resource[kind] || resource.view?.[kind]);
    const absent = kinds.filter(kind => !resource[kind] && !resource.view?.[kind]);
    return <>
        {visible.map(kind => <WindowsContextPanel key={kind} resource={resource} kind={kind}/>)}
        {absent.length > 0 && !resource.loading && !resource.error && <details className="windows-inventory-scope">
            <summary>{locale === 'de' ? 'Nicht gemeldet' : 'Not reported'} · {absent.length}</summary>
            {absent.map(kind => <WindowsContextPanel key={kind} resource={resource} kind={kind}/>)}
        </details>}
    </>;
}

function WindowsHostname({ resource }: { resource: WindowsInventoryResource }) {
    const [locale] = useLocale(), c = copy[locale], hostname = resource.snapshot?.hostname;
    if (!hostname) return null;
    return <section aria-label={c.hostname} className="windows-hostname">
        <div className="windows-inventory-section-header">
            <h3>{c.hostname}</h3>
            {hostname.quality !== 'healthy' && <span className={`windows-inventory-quality quality-${hostname.quality}`}>{c[hostname.quality]}</span>}
        </div>
        {(hostname.rows.length > 0 || hostname.quality === 'healthy') && <p>{hostname.rows[0]?.value ?? c.empty}</p>}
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
            <h3>{c.network}</h3><span className={section.quality === 'healthy' ? 'sr-only' : `windows-inventory-quality quality-${section.quality}`}>{c[section.quality]}</span>
        </div>
        {(section.quality === 'healthy' || section.quality === 'partial') && <p className={section.countExact && !section.truncated ? "sr-only" : "windows-inventory-count"}>{sectionCount(section, locale)}</p>}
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
                <div className="windows-inventory-section-header"><h3>{c[selected]}</h3><span className={section.quality === 'healthy' ? 'sr-only' : `windows-inventory-quality quality-${section.quality}`}>{c[section.quality]}</span></div>
                {(section.quality === 'healthy' || section.quality === 'partial') && <p className="windows-inventory-count">{sectionCount(section, locale, true)}</p>}{section.truncated && <p className="windows-inventory-caution">{c.truncated}</p>}
                {selected === 'services' && <WindowsServiceStartupNote resource={resource} locale={locale}/>}
                {section.rows.length > 0 && snapshot && tableKind ? <WindowsInventoryTable snapshot={snapshot} serviceStartup={resource.serviceStartup} kind={tableKind} locale={locale} controls={tableControls} onChange={setTableControls}/> : <p className="windows-inventory-empty">{section.quality === 'healthy' ? c.empty : c.missing}</p>}
                <SectionScope section={section} receivedAt={resource.view?.receivedAt}/>
            </div>;
    return <section className="windows-inventory windows-inventory-workspace" aria-label={c.title}>
        <InventoryNavigation section={selected}><div className="windows-inventory-navigation">
            {overflow.visible && <button type="button" className="device-tab-scroll" disabled={!overflow.previous} onClick={() => browse(-1)} aria-label={locale === 'de' ? 'Vorherige Inventarbereiche anzeigen' : 'Show previous inventory sections'}><ChevronLeft size={17} aria-hidden="true"/></button>}
            <div className="windows-inventory-tabs" role="tablist" aria-label={c.source} ref={listRef}>
                {tabs.map((key, index) => <button type="button" key={key} id={`${id}-${key}`} role="tab" aria-selected={selected === key} aria-controls={`${id}-panel`} tabIndex={selected === key ? 0 : -1} onClick={() => select(key)} onKeyDown={event => {
                    const next = event.key === 'ArrowRight' || event.key === 'ArrowDown' ? (index + 1) % tabs.length : event.key === 'ArrowLeft' || event.key === 'ArrowUp' ? (index + tabs.length - 1) % tabs.length : event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 : null;
                    if (next !== null) { event.preventDefault(); select(tabs[next]); focus(document.getElementById(`${id}-${tabs[next]}`)); }
                }}><SectionIcon section={key}/>{c[key]}</button>)}
            </div>
            {overflow.visible && <button type="button" className="device-tab-scroll" disabled={!overflow.next} onClick={() => browse(1)} aria-label={locale === 'de' ? 'Weitere Inventarbereiche anzeigen' : 'Show more inventory sections'}><ChevronRight size={17} aria-hidden="true"/></button>}
        </div></InventoryNavigation>
        <div className="windows-inventory-panel" role="tabpanel" tabIndex={-1} ref={landing} id={`${id}-panel`} aria-labelledby={`${id}-${selected}`}>
            {!fullSoftware && !fullProcesses && !fullServiceInventory && <InventoryState resource={resource} quiet={Boolean(fullServices)}/>}
            {fullServiceInventory && <WindowsFullServicesPanel {...fullServiceInventory} preview={legacySection ?? <InventoryState resource={resource} showRefresh={false}/>} refreshPreview={resource.refresh}/>}
            {fullSoftware && <WindowsSoftwareWorkspace key={`${fullSoftware.deviceId}:${fullSoftware.sessionKey}`} {...fullSoftware}/>}
            {fullProcesses ? <WindowsFullProcessesPanel {...fullProcesses} onRefreshPreview={resource.refresh} metricsSummary={<WindowsProcessMetricsSummary resource={resource} locale={locale}/>}>{processSample}</WindowsFullProcessesPanel>
                : selected === 'processes' && snapshot && processSample}
            {selected === 'system' && <div className="windows-inventory-source-stack">
                <WindowsHostname resource={resource}/>
                <ContextSections resource={resource} group="system"/>
            </div>}
            {selected === 'updates' && <div className="windows-inventory-source-stack">
                <WindowsUpdateSources resource={resource} account={accountUpdates}/>
            </div>}
            {selected === 'connectivity' && <div className="windows-inventory-source-stack">
                <WindowsNetworkPanel key={`${fullServices?.deviceId}:${fullServices?.sessionKey}`} resource={resource} context={fullServices}
                    addresses={<WindowsInterfaceAddresses key={`${resource.view?.deviceId}:${snapshot?.generationId}:${snapshot?.collectedAt}`} resource={resource}/>}/>
            </div>}
            {selected === 'storage' && <div className="windows-inventory-source-stack"><WindowsStoragePanel resource={resource}/><ContextSections resource={resource} group="storage"/></div>}
            {!fullServiceInventory && (fullSoftware && legacySection ? <details className="windows-inventory-scope windows-inventory-preview">
                <summary>{locale === 'de' ? 'Begrenzte Softwarevorschau' : 'Bounded preview · separate source, up to 128 rows'}</summary>{legacySection}
            </details> : legacySection)}
            {selected === 'services' && fullServices && <WindowsServiceActionsPanel {...fullServices}/>}
        </div>
    </section>;
}
