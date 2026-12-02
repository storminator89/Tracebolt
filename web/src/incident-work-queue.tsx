import { useEffect, useState } from 'react';
import { Clock3, RefreshCw, Search, SlidersHorizontal } from 'lucide-react';
import { LinuxMonitoringGaps } from './linux-monitoring-gaps';
import { LinuxConfirmingChecks } from './linux-confirming-checks';
import { useLocale } from './i18n';
import { fullDate } from './utils';
import type { Device } from './types';
import type { InvestigationsResource } from './investigations-resource';
import { INVESTIGATIONS_PAGE_SIZE } from './investigations-types';
import { InvestigationList, InvestigationNotice } from './investigations';
import { useWindowsIncidentInbox } from './windows-incident-inbox-resource';
import { WindowsIncidentReadOnlyRow } from './windows-incident-inbox';
import { WINDOWS_INCIDENT_PAGE_SIZE } from './windows-incident-inbox-types';
import { windowsDeviceLabel } from './windows-device-label';
import { filterQueueCurrentCheck, type QueueCurrentCheck } from './incident-current-check-filter';
import { IncidentTimeline } from './incident-timeline';
import { IncidentComparison } from './incident-comparison';
import { comparisonEpisodes, comparisonSelection, MAX_COMPARISON_EPISODES, toggleComparison } from './incident-comparison-model';
import { ApplicationIncidentWorkspace } from './application-incidents';
import { ManagerReadinessPanel } from './manager-readiness-panel';
import { incidentTimeline } from './incident-timeline-model';
import { QUEUE_SEARCH_LIMIT, filterIncidentQueue, incidentQueueRows, incidentQueueLifecycleCounts, oldestUnseenIncident, queueSourceScopes } from './incident-work-queue-model';
import type { QueueLifecycle, QueuePlatform, QueueScope, QueueSeen, QueueSource } from './incident-work-queue-model';
import './incident-work-queue.css';

const copy = {
    en: {
        currentCheck: 'Current check', allCurrentChecks: 'All current checks', unknownCurrent: 'Missing or stale', attentionCurrent: 'Needs attention', pendingCurrent: 'Awaiting confirmation', inactiveCurrent: 'Monitoring disabled or removed',
        oldest: 'Oldest unseen', oldestHeading: 'Oldest open, unseen incident', oldestPending: 'Checking incident sources…', oldestPartial: 'Some incident sources are incomplete.', oldestNone: 'No open, unseen incident in the retained records.', oldestUnknown: 'No match in the available records. Some sources are incomplete.',
        compare: 'Compare episode', title: 'Investigations', refresh: 'Refresh work queue', areas: 'Investigation sections', deviceIncidents: 'Device incidents', applicationIncidents: 'Application incidents', sources: 'Sources & monitoring', moreFilters: 'More filters', clear: 'Clear',
        scope: 'Status', lifecycle: 'Episode outcome on loaded pages', allOutcomes: 'All episode outcomes', openOutcome: 'Still open', recoveredOutcome: 'Check recovery or reports resumed', stoppedOutcome: 'Closed without confirmed recovery', search: 'Search loaded incidents', searchHint: 'Search this page by device or check', reset: 'Clear page filters', active: 'Open', all: 'All retained', platform: 'Platform on loaded pages', source: 'Source on loaded pages', seen: 'Seen on loaded pages', allPlatforms: 'Linux and Windows', allSources: 'All sources', allSeen: 'Seen and unseen', acknowledged: 'Seen', unacknowledged: 'Not seen',
        'linux-health': 'Linux Health', 'windows-assessment': 'Windows assessment', 'windows-full-services': 'Windows complete service inventory',
        paging: 'Filters apply to the loaded pages. Seen is independent of recovery.',
        linux: 'Linux Health', windows: 'Windows incidents', previous: 'Previous', next: 'Next', first: 'First page', page: 'Source page', retained: 'retained', opened: 'open', recovered: 'recovered', stopped: 'monitoring stopped', closed: 'closed', readAt: 'Read at', devices: 'authorized devices', unknown: 'with incomplete current checks', unknownChecks: 'unknown checks', disabledChecks: 'disabled checks', unavailableDevices: 'unavailable devices',
        loading: 'Reading Windows incidents…', failed: 'Windows incidents unavailable or expired. Their counts and rows are unknown.', noLinux: 'No current Linux investigation data.', noWindows: 'No current Windows incident data.', queue: 'Incident work queue', shown: 'On loaded pages', partial: 'Some sources are unavailable. The list is incomplete.', empty: 'No matching incidents on the loaded pages.', incompleteEmpty: 'No matching rows from the available pages. Missing source rows and totals remain unknown.', changed: 'This live page is now empty although matching history remains. Return to its first page.', unavailableTime: 'Not available', unnamed: 'Windows device',
    },
    de: {
        currentCheck: 'Aktuelle Prüfung', allCurrentChecks: 'Alle aktuellen Prüfungen', unknownCurrent: 'Fehlend oder veraltet', attentionCurrent: 'Aktuell auffällig', pendingCurrent: 'Bestätigung ausstehend', inactiveCurrent: 'Überwachung deaktiviert oder entfernt',
        oldest: 'Ältester ungesehener Vorfall', oldestHeading: 'Ältester offener, ungesehener Vorfall', oldestPending: 'Vorfallquellen werden geprüft …', oldestPartial: 'Einige Vorfallquellen sind unvollständig.', oldestNone: 'Kein offener, ungesehener Vorfall gespeichert.', oldestUnknown: 'Kein Treffer in den verfügbaren Daten. Einige Quellen sind unvollständig.',
        compare: 'Episode vergleichen', title: 'Untersuchungen', refresh: 'Arbeitsliste aktualisieren', areas: 'Untersuchungsbereiche', deviceIncidents: 'Gerätevorfälle', applicationIncidents: 'Anwendungsvorfälle', sources: 'Quellen & Monitoring', moreFilters: 'Weitere Filter', clear: 'Leeren',
        scope: 'Status', lifecycle: 'Episodenausgang auf geladenen Seiten', allOutcomes: 'Alle Episodenausgänge', openOutcome: 'Weiter offen', recoveredOutcome: 'Prüfung erholt oder Berichte fortgesetzt', stoppedOutcome: 'Ohne bestätigte Erholung geschlossen', search: 'Geladene Vorfälle durchsuchen', searchHint: 'Diese Seite nach Gerät oder Prüfung durchsuchen', reset: 'Seitenfilter zurücksetzen', active: 'Offen', all: 'Alle gespeicherten', platform: 'Plattform auf geladenen Seiten', source: 'Quelle auf geladenen Seiten', seen: 'Kenntnisnahme auf geladenen Seiten', allPlatforms: 'Linux und Windows', allSources: 'Alle Quellen', allSeen: 'Gesehen und ungesehen', acknowledged: 'Gesehen', unacknowledged: 'Ungesehen',
        'linux-health': 'Linux Health', 'windows-assessment': 'Windows-Bewertung', 'windows-full-services': 'Vollständiges Windows-Dienstinventar',
        paging: 'Filter gelten für die geladenen Seiten. Kenntnisnahme und Erholung sind getrennt.',
        linux: 'Linux Health', windows: 'Windows-Vorfälle', previous: 'Zurück', next: 'Weiter', first: 'Erste Seite', page: 'Quellseite', retained: 'gespeichert', opened: 'offen', recovered: 'erholt', stopped: 'Überwachung beendet', closed: 'geschlossen', readAt: 'Abgerufen', devices: 'freigegebene Geräte', unknown: 'mit unvollständig bewertbaren Prüfungen', unknownChecks: 'unbekannte Prüfungen', disabledChecks: 'deaktivierte Prüfungen', unavailableDevices: 'nicht verfügbare Geräte',
        loading: 'Windows-Vorfälle werden gelesen …', failed: 'Windows-Vorfälle nicht verfügbar oder abgelaufen. Ihre Anzahlen und Zeilen sind unbekannt.', noLinux: 'Keine aktuellen Linux-Untersuchungsdaten.', noWindows: 'Keine aktuellen Windows-Vorfalldaten.', queue: 'Vorfall-Arbeitsliste', shown: 'Auf den geladenen Seiten', partial: 'Einige Quellen sind nicht verfügbar. Die Liste ist unvollständig.', empty: 'Keine passenden Vorfälle auf den geladenen Seiten.', incompleteEmpty: 'Keine passenden Zeilen der verfügbaren Seiten. Zeilen und Anzahlen fehlender Quellen bleiben unbekannt.', changed: 'Diese aktuelle Seite ist jetzt leer, obwohl passende Historie vorhanden ist. Zur ersten Seite zurückkehren.', unavailableTime: 'Nicht verfügbar', unnamed: 'Windows-Gerät',
    },
};
function QueueTime({ value, fallback }: { value: string | null; fallback: string }) {
    return value ? <time dateTime={value} title={value}>{fullDate(value)}</time> : <span>{fallback}</span>;
}

/** The workspace owns the guarded Linux reader; the private Windows reader
 * remounts by actor, session and route revision to end obsolete reads. */
export function IncidentWorkQueue({ devices, sessionKey, linux, scope, onScope, linuxOffset, onLinuxPage, oldestUnseen = false, onOldestUnseen }: { devices: Device[]; sessionKey: string | null; linux: InvestigationsResource; scope: QueueScope; onScope: (scope: QueueScope) => void; linuxOffset: number; onLinuxPage: (offset: number) => void; oldestUnseen?: boolean; onOldestUnseen?: (value: boolean) => void }) {
    const [locale] = useLocale(), c = copy[locale];
    const [platform, setPlatform] = useState<QueuePlatform>('all'), [source, setSource] = useState<QueueSource>('all'), [seen, setSeen] = useState<QueueSeen>('all');
    const [lifecycle, setLifecycle] = useState<QueueLifecycle>('all'), [query, setQuery] = useState('');
    const [currentCheck, setCurrentCheck] = useState<QueueCurrentCheck>('all');
    const [windowsOffset, setWindowsOffset] = useState(0), scopes = queueSourceScopes(scope);
    // Deliberately read-only even for shared administrators. Existing inbox owns writes.
    const windows = useWindowsIncidentInbox(true, sessionKey, false, oldestUnseen ? 'active' : scopes.windows, oldestUnseen ? 'unacknowledged' : 'all', oldestUnseen ? 0 : windowsOffset, true, oldestUnseen);
    const linuxView = linux.view, windowsView = windows.view, complete = !!linuxView && !!windowsView;
    const searchNames = new Map(devices.filter(device => device.source === 'lan' && !device.synthetic).map(device => [`${device.platform}:${device.id}`, device.name]));
    const sourceRows = incidentQueueRows(linuxView, windowsView);
    const rows = oldestUnseen ? oldestUnseenIncident(sourceRows) : filterQueueCurrentCheck(
        filterIncidentQueue(sourceRows, platform, source, seen, lifecycle, query, searchNames), currentCheck, linuxView, windowsView?.serverNow ?? null, windows.age,
    );
    const outcomes = incidentQueueLifecycleCounts(rows);
    // Store only opaque choices. Every render resolves them against the visible,
    // guarded live rows; scope/source loss cannot leave cached private content.
    const comparisonScope = JSON.stringify([sessionKey, scope, linuxOffset, windowsOffset, platform, source, seen, lifecycle, query, currentCheck, linux.locked, oldestUnseen]);
    const [selection, setSelection] = useState({ scope: comparisonScope, ids: [] as string[], expanded: false });
    const selected = comparisonSelection(selection.scope === comparisonScope && !linux.locked ? selection.ids : [], rows);
    const visibleIdentities = JSON.stringify(rows.map(row => row.identity));
    useEffect(() => {
        setSelection(current => {
            if (current.scope !== comparisonScope || linux.locked) return { scope: comparisonScope, ids: [], expanded: false };
            const ids = comparisonSelection(current.ids, rows);
            return ids.length === current.ids.length && ids.every((id, index) => id === current.ids[index]) ? current : { ...current, ids, expanded: current.expanded && ids.length >= 2 };
        });
    }, [comparisonScope, visibleIdentities, linux.locked]);
    const episodes = comparisonEpisodes(selected, rows, linuxView, windowsView?.serverNow ?? null, windows.age);
    const toggleEpisode = (identity: string) => setSelection(current => {
        const ids = toggleComparison(current.scope === comparisonScope ? current.ids : [], rows, identity);
        return { scope: comparisonScope, ids, expanded: current.scope === comparisonScope && current.expanded && ids.length >= 2 };
    });
    const resetFilters = () => { setPlatform('all'); setSource('all'); setSeen('all'); setLifecycle('all'); setQuery(''); setCurrentCheck('all'); };
    const names = new Map(devices.filter(device => device.platform === 'windows' && device.source === 'lan' && !device.synthetic).map(device => [device.id, device.name]));
    const comparisonNames = new Map(devices.filter(device => device.source === 'lan' && !device.synthetic).map(device => [device.id, device.name]));
    const deviceIds = [...names.keys(), ...(windowsView?.items.map(item => item.deviceId) ?? [])];
    const unknownLinux = linuxView?.devices.filter(device => device.evaluatedAt === null || device.checks.some(check => check.state === 'unknown')).length ?? 0;
    const oldestPending = oldestUnseen && (linux.pending || windows.loading);
    const oldestPartial = !complete || unknownLinux > 0 || (windowsView?.coverage.unavailableDevices ?? 0) > 0 || (windowsView?.coverage.unknownChecks ?? 0) > 0;
    const refresh = () => {
        if (oldestUnseen) { linux.refresh(); windows.refresh(); return; }
        if (linuxOffset) onLinuxPage(0); else linux.refresh();
        if (windowsOffset) setWindowsOffset(0); else windows.refresh();
    };
    const paging = (kind: 'linux' | 'windows') => {
        const view = kind === 'linux' ? linuxView : windowsView, offset = kind === 'linux' ? linuxOffset : windowsOffset;
        const pending = kind === 'linux' ? linux.pending : windows.loading, setOffset = kind === 'linux' ? onLinuxPage : setWindowsOffset;
        const size = kind === 'linux' ? INVESTIGATIONS_PAGE_SIZE : WINDOWS_INCIDENT_PAGE_SIZE;
        return view && <><div className="incident-queue-paging"><span>{c.page}: {view.items.length ? `${offset + 1}–${offset + view.items.length}` : '0'} / {view.total}</span><button className="button small" disabled={pending || offset === 0} aria-label={`${c[kind]}: ${c.previous}`} onClick={() => setOffset(Math.max(0, offset - size))}>{c.previous}</button><button className="button small" disabled={pending || offset + view.items.length >= view.total} aria-label={`${c[kind]}: ${c.next}`} onClick={() => setOffset(offset + size)}>{c.next}</button></div>{view.items.length === 0 && view.total > 0 && <p>{c.changed} <button className="text-button" onClick={() => setOffset(0)}>{c.first}</button></p>}</>;
    };
    const sections = [
        { id: 'device-incidents-heading', title: c.deviceIncidents, label: locale === 'de' ? 'Geräte' : 'Devices' },
        { id: 'application-incidents-heading', title: c.applicationIncidents, label: locale === 'de' ? 'Anwendungen' : 'Applications' },
        { id: 'incident-sources-heading', title: c.sources, label: locale === 'de' ? 'Quellen' : 'Sources' },
    ];
    const advancedCount = [source, seen, lifecycle, currentCheck].filter(value => value !== 'all').length;
    const focusSection = (id: string) => {
        const target = document.getElementById(id);
        target?.focus({ preventScroll: true });
        target?.scrollIntoView?.({ block: 'start', behavior: 'instant' });
    };
    const comparison = <IncidentComparison episodes={episodes} names={comparisonNames} expanded={selection.scope === comparisonScope && selection.expanded} onExpanded={expanded => setSelection(current => current.scope === comparisonScope ? { ...current, expanded } : current)} onClear={() => setSelection({ scope: comparisonScope, ids: [], expanded: false })} onRemove={toggleEpisode}/>;

    return <div className="incident-work-queue">
        <header className="page-heading"><h1>{c.title}</h1><button className="button small" aria-label={c.refresh} disabled={linux.pending || windows.loading || linux.locked} onClick={refresh}><RefreshCw size={14} aria-hidden="true"/>{locale === 'de' ? 'Aktualisieren' : 'Refresh'}</button></header>
        <nav className="incident-queue-index" aria-label={c.areas}>
            {sections.map(({ id, title, label }) => <button key={id} type="button" aria-label={title} aria-controls={id} onClick={() => focusSection(id)}>{label}</button>)}
        </nav>
        <section className="incident-queue-worklist" aria-labelledby="device-incidents-heading">
            <h2 id="device-incidents-heading" tabIndex={-1}>{c.deviceIncidents}</h2>
            {onOldestUnseen && <button type="button" className="button small incident-triage-toggle" aria-pressed={oldestUnseen} disabled={linux.locked} onClick={() => onOldestUnseen(!oldestUnseen)}><Clock3 size={16} aria-hidden="true"/>{c.oldest}</button>}
            {!oldestUnseen && <><div className="incident-queue-toolbar incident-queue-primary-filters">
                <label className="incident-queue-search"><span className="sr-only">{c.search}</span><Search size={16} aria-hidden="true"/><input type="search" value={query} maxLength={QUEUE_SEARCH_LIMIT} placeholder={c.searchHint} onChange={event => setQuery(event.target.value.slice(0, QUEUE_SEARCH_LIMIT))}/></label>
                <label>{c.scope}<select value={scope} onChange={event => { onScope(event.target.value as QueueScope); onLinuxPage(0); setWindowsOffset(0); }}><option value="active">{c.active}</option><option value="all">{c.all}</option></select></label>
                <label><span aria-hidden="true">{locale === 'de' ? 'System' : 'OS'}</span><select aria-label={c.platform} value={platform} onChange={event => setPlatform(event.target.value as QueuePlatform)}><option value="all">{c.allPlatforms}</option><option value="linux">Linux</option><option value="windows">Windows</option></select></label>
                {query && <button className="text-button" onClick={() => setQuery('')}>{c.clear}</button>}
            </div>
            <details className="incident-extra-filters">
                <summary><SlidersHorizontal size={15} aria-hidden="true"/>{c.moreFilters}{advancedCount > 0 && <span>({advancedCount})</span>}</summary>
                <div className="incident-queue-toolbar">
                    <label><span aria-hidden="true">{locale === 'de' ? 'Quelle' : 'Source'}</span><select aria-label={c.source} value={source} onChange={event => setSource(event.target.value as QueueSource)}><option value="all">{c.allSources}</option>{(['linux-health', 'windows-assessment', 'windows-full-services'] as const).map(value => <option value={value} key={value}>{c[value]}</option>)}</select></label>
                    <label><span aria-hidden="true">{locale === 'de' ? 'Kenntnisnahme' : 'Seen'}</span><select aria-label={c.seen} value={seen} onChange={event => setSeen(event.target.value as QueueSeen)}><option value="all">{c.allSeen}</option><option value="seen">{c.acknowledged}</option><option value="unseen">{c.unacknowledged}</option></select></label>
                    <label><span aria-hidden="true">{locale === 'de' ? 'Ausgang' : 'Outcome'}</span><select aria-label={c.lifecycle} value={lifecycle} onChange={event => setLifecycle(event.target.value as QueueLifecycle)}><option value="all">{c.allOutcomes}</option><option value="open">{c.openOutcome}</option><option value="recovered">{c.recoveredOutcome}</option><option value="stopped">{c.stoppedOutcome}</option></select></label>
                    <label>{c.currentCheck}<select value={currentCheck} onChange={event => setCurrentCheck(event.target.value as QueueCurrentCheck)}><option value="all">{c.allCurrentChecks}</option><option value="unknown">{c.unknownCurrent}</option><option value="attention">{c.attentionCurrent}</option><option value="pending">{c.pendingCurrent}</option><option value="inactive">{c.inactiveCurrent}</option></select></label>
                    <button className="text-button" onClick={resetFilters} disabled={advancedCount === 0 && platform === 'all' && query === ''}>{c.reset}</button>
                </div>
                <p className="incident-filter-scope">{c.paging}</p>
            </details>
            {!complete && !linux.pending && !windows.loading && <p className="investigation-failure" role="status">{c.partial}</p>}
            {comparison}</>}
            <section className="panel incident-queue-results" aria-label={c.queue}>
                <header className="incident-queue-result-summary">
                    <h3>{oldestUnseen ? c.oldestHeading : c.queue}</h3>
                    {!oldestUnseen && <p>{rows.length} <span>{c.shown}</span></p>}
                </header>
                {!oldestUnseen && rows.length > 0 && scope === 'all' && <dl className="incident-source-tallies queue-outcomes"><div><dt>{c.openOutcome}</dt><dd>{outcomes.open}</dd></div><div><dt>{c.recoveredOutcome}</dt><dd>{outcomes.recovered}</dd></div><div><dt>{c.stoppedOutcome}</dt><dd>{outcomes.stopped}</dd></div></dl>}
                {oldestUnseen && oldestPartial && !oldestPending && rows.length > 0 && <p className="incident-queue-empty" role="status">{c.oldestPartial}</p>}
                {oldestPending ? <p className="incident-queue-empty" role="status">{c.oldestPending}</p> : rows.length ? <ul className="incident-queue-list">{rows.map(row => <li key={row.identity} className="incident-queue-entry">
                    {row.platform === 'linux' && linuxView
                        ? <>
                            <div className="incident-queue-label"><span>{c[row.source]}</span><span>{row.seenAt ? c.acknowledged : c.unacknowledged}</span></div>
                            <InvestigationList view={{ ...linuxView, items: [row.item] }} devices={devices}/>
                        </>
                        : row.platform === 'windows' && windowsView
                            ? <WindowsIncidentReadOnlyRow item={row.item} name={windowsDeviceLabel(row.item.deviceId, names, deviceIds, c.unnamed)} serverNow={windowsView.serverNow} age={windows.age}/>
                            : null}
                    {!oldestUnseen && <label className="incident-comparison-toggle">
                        <input type="checkbox" checked={selected.includes(row.identity)} disabled={linux.locked || selected.length >= MAX_COMPARISON_EPISODES && !selected.includes(row.identity)} onChange={() => toggleEpisode(row.identity)}
                            aria-label={`${c.compare}: ${c[row.source]} · ${row.item.deviceId} · ${row.platform === 'linux' ? row.item.incident.id : row.item.incidentId} · ${row.platform === 'linux' ? row.item.incident.key : row.item.key}`}/>
                        {c.compare}
                    </label>}
                    <IncidentTimeline model={incidentTimeline(row, linuxView, windowsView?.serverNow ?? null, windows.age)} platform={row.platform}/>
                </li>)}</ul> : <p className="incident-queue-empty">{oldestUnseen ? oldestPartial ? c.oldestUnknown : c.oldestNone : complete ? c.empty : c.incompleteEmpty}</p>}
                {!oldestUnseen && <div className="incident-result-paging">
                    {linuxView && <div><strong>{c.linux}</strong>{paging('linux')}</div>}
                    {windowsView && <div><strong>{c.windows}</strong>{paging('windows')}</div>}
                </div>}
            </section>
        </section>
        <div className="incident-queue-area">
            <ApplicationIncidentWorkspace headingId="application-incidents-heading"/>
        </div>
        <section className="incident-queue-area" aria-labelledby="incident-sources-heading">
            <h2 id="incident-sources-heading" tabIndex={-1}>{c.sources}</h2>
            <div className="incident-queue-sources">
                <section className="incident-queue-source" aria-label={c.linux}>
                    <h3>{c.linux}</h3>
                    <InvestigationNotice resource={linux}/>
                    {linuxView ? <dl className="incident-source-tallies"><div><dt>{c.opened}</dt><dd>{linuxView.counts.open}</dd></div><div><dt>{c.recovered}</dt><dd>{linuxView.counts.recovered}</dd></div><div><dt>{c.stopped}</dt><dd>{linuxView.counts.closed}</dd></div></dl> : <p>{c.noLinux}</p>}
                </section>
                <section className="incident-queue-source" aria-label={c.windows}>
                    <h3>{c.windows}</h3>
                    {windows.loading && <p role="status">{c.loading}</p>}
                    {windows.error && <p role="alert">{c.failed}</p>}
                    {windowsView ? <dl className="incident-source-tallies"><div><dt>{c.opened}</dt><dd>{windowsView.counts.active}</dd></div><div><dt>{c.closed}</dt><dd>{windowsView.counts.resolved}</dd></div><div><dt>{c.unacknowledged}</dt><dd>{windowsView.counts.unacknowledged}</dd></div></dl> : !windows.loading && !windows.error && <p>{c.noWindows}</p>}
                </section>
            </div>
            <ManagerReadinessPanel sessionKey={sessionKey}/>
            <details className="incident-queue-coverage">
                <summary>{locale === 'de' ? 'Abrufzeit und Abdeckung je Quelle' : 'Read time and coverage by source'}</summary>
                {linuxView && <div>
                    <h3>{c.linux}</h3>
                    <dl className="incident-source-tallies"><div><dt>{c.retained}</dt><dd>{linuxView.counts.all}</dd></div><div><dt>{c.devices}</dt><dd>{linuxView.devices.length}</dd></div><div><dt>{c.unknown}</dt><dd>{unknownLinux}</dd></div></dl>
                    <p>{c.readAt} <QueueTime value={linuxView.serverNow} fallback={c.unavailableTime}/></p>
                </div>}
                {windowsView && <div>
                    <h3>{c.windows}</h3>
                    <dl className="incident-source-tallies">
                        <div><dt>{c.retained}</dt><dd>{windowsView.counts.total}</dd></div>
                        <div><dt>{c.acknowledged}</dt><dd>{windowsView.counts.acknowledged}</dd></div>
                        <div><dt>{c.devices}</dt><dd>{windowsView.coverage.devices}</dd></div>
                        <div><dt>{c.unavailableDevices}</dt><dd>{windowsView.coverage.unavailableDevices}</dd></div>
                        <div><dt>{c.unknownChecks}</dt><dd>{windowsView.coverage.unknownChecks}</dd></div>
                        <div><dt>{c.disabledChecks}</dt><dd>{windowsView.coverage.disabledChecks}</dd></div>
                    </dl>
                    <p>{c.readAt} <QueueTime value={windowsView.serverNow} fallback={c.unavailableTime}/></p>
                </div>}
            </details>
            {linuxView && !linux.locked && unknownLinux > 0 && <LinuxMonitoringGaps key={JSON.stringify([sessionKey, linuxView.devices.map(device => device.deviceId).sort()])} view={linuxView} devices={devices}/>}
            {linuxView && !linux.locked && linuxView.devices.some(device => device.checks.some(check => check.state === 'pending')) && <LinuxConfirmingChecks key={JSON.stringify(['linux-confirming-checks', sessionKey, linuxView.devices.map(device => device.deviceId).sort()])} view={linuxView} devices={devices}/>}
        </section>
    </div>;
}
