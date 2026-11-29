import { WindowsProcessWatches } from './windows-process-watches';
import { memo, useId, useRef, type ReactNode } from 'react';
import { ChevronLeft, ChevronRight, RefreshCw, Search } from 'lucide-react';
import { useOperator } from './auth';
import { useLocale } from './i18n';
import { fullDate } from './utils';
import { useWindowsFullProcesses } from './windows-full-processes-resource';
import { fullProcessesSorts, validFullProcessesSearch } from './windows-full-processes-types';
import type { FullProcessesPage, FullProcessesSort } from './windows-full-processes-types';
import './windows-inventory.css';
import './windows-inventory-tables.css';
import './windows-full-processes.css';

const copy = {
    en: {
        title: 'Process inventory', access: 'Sign in as a LAN operator to view processes.', refresh: 'Refresh process inventory', reload: 'Reload latest', restartButton: 'Reload latest process capture', loading: 'Loading processes…',
        ready: 'Complete visible snapshot', not_configured: 'Local consent required', disabled: 'Collection disabled', awaiting: 'Waiting for first complete capture', unavailable: 'Process inventory unavailable',
        invalid: 'Invalid response. Refresh to retry.', timeout: 'Request timed out. Refresh to retry.', session: 'Your session has ended. Sign in again.', clock: 'Time reference changed. Refresh to verify.', busy: 'Manager busy. Try again shortly.', restart: 'Capture or access changed. Reload latest to continue.', unauthorized: 'Device access ended.', expired: 'Capture or paging session expired. Reload latest.', searchInvalid: 'Search is limited to 256 UTF-8 bytes.',
        pending: 'New capture pending', source_failed: 'Latest capture failed', expiredAttempt: 'Latest attempt expired', complete: 'Latest capture complete', prior: 'Showing earlier capture', latest: 'Latest attempt',
        access_denied: 'Access denied', unsupported: 'Unsupported source', source_changed: 'Source changed', malformed_source: 'Invalid source', resource_limit: 'Capture limit reached', deadline: 'Capture timed out', canceled: 'Capture canceled',
        asOf: 'As of', captured: 'Captured', matching: 'Matching', visible: 'On page', start: 'Capture started', finish: 'Capture finished', received: 'Manager received', expiry: 'Capture expires', cursorExpiry: 'Paging expires', details: 'Scope & capture details', generation: 'Generation', sequence: 'Sequence', scope: 'Source',
        search: 'Search captured processes', placeholder: 'Name, PID, parent PID or threads', sort: 'Sort process inventory', apply: 'Apply', reset: 'Reset', resetLabel: 'Reset process search and sort', pendingSearch: 'Filters changed. Apply to read the saved process snapshot.',
        'pid-asc': 'PID · lowest first', 'pid-desc': 'PID · highest first', 'name-asc': 'Name · A–Z', 'name-desc': 'Name · Z–A', 'parentPid-asc': 'Parent PID · lowest first', 'parentPid-desc': 'Parent PID · highest first', 'threads-asc': 'Threads · lowest first', 'threads-desc': 'Threads · highest first',
        name: 'Name', pid: 'Snapshot PID', parentPid: 'Snapshot parent PID', threads: 'Threads', fieldUnavailable: 'Unavailable', emptyValue: 'Empty value',
        healthyEmpty: 'No caller-visible processes in this complete snapshot.', noMatches: 'No matches in this capture.', previous: 'Previous process page', next: 'Next process page', pages: 'Process inventory pages',
        preview: 'CPU and RAM by process', completeSource: 'Complete snapshot',
        page: (offset: number, count: number, total: number) => `${count ? offset + 1 : 0}–${offset + count} of ${total}`,
        coverage: 'Caller-visible Toolhelp snapshot. Failed or cut-off captures do not replace a completed one.',
        identifiers: 'Process identifiers', identity: 'PID and parent PID apply only to this snapshot. Literal, case-insensitive search keeps missing names last.',
        measurements: 'CPU and RAM', independent: 'The bounded snapshot has separate measurements. The two sources never join rows.',
        retention: 'Retention', lifetime: '24 hours from the original capture. Refresh reads saved reports.',
        exclusions: 'Excluded', excluded: 'Paths, command lines, owners and AI export.',
    },
    de: {
        title: 'Prozessinventar', access: 'Zum Anzeigen als LAN-Operator anmelden.', refresh: 'Prozessinventar aktualisieren', reload: 'Neueste laden', restartButton: 'Neueste Prozesserfassung laden', loading: 'Prozesse werden geladen …',
        ready: 'Sichtbarer Snapshot vollständig', not_configured: 'Lokale Zustimmung erforderlich', disabled: 'Erfassung deaktiviert', awaiting: 'Warten auf erste vollständige Erfassung', unavailable: 'Prozessinventar nicht verfügbar',
        invalid: 'Ungültige Antwort. Erneut aktualisieren.', timeout: 'Zeitlimit überschritten. Erneut aktualisieren.', session: 'Die Sitzung ist beendet. Erneut anmelden.', clock: 'Zeitreferenz geändert. Zur Prüfung aktualisieren.', busy: 'Manager ausgelastet. Gleich erneut versuchen.', restart: 'Erfassung oder Zugriff geändert. Neueste laden.', unauthorized: 'Gerätezugriff beendet.', expired: 'Erfassung oder Seitensitzung abgelaufen. Neueste laden.', searchInvalid: 'Suche auf 256 UTF-8-Bytes begrenzt.',
        pending: 'Neue Erfassung ausstehend', source_failed: 'Neueste Erfassung fehlgeschlagen', expiredAttempt: 'Neuester Versuch abgelaufen', complete: 'Neueste Erfassung vollständig', prior: 'Vorherige Erfassung angezeigt', latest: 'Neuester Versuch',
        access_denied: 'Zugriff verweigert', unsupported: 'Quelle nicht unterstützt', source_changed: 'Quelle geändert', malformed_source: 'Ungültige Quelle', resource_limit: 'Erfassungsgrenze erreicht', deadline: 'Erfassungsfrist erreicht', canceled: 'Erfassung abgebrochen',
        asOf: 'Stand', captured: 'Erfasst', matching: 'Treffer', visible: 'Auf Seite', start: 'Erfassung begonnen', finish: 'Erfassung beendet', received: 'Beim Manager empfangen', expiry: 'Erfassung läuft ab', cursorExpiry: 'Seitensitzung läuft ab', details: 'Umfang & Erfassungsdetails', generation: 'Generation', sequence: 'Sequenz', scope: 'Quelle',
        search: 'Erfasste Prozesse durchsuchen', placeholder: 'Name, PID, Eltern-PID oder Threads', sort: 'Prozessinventar sortieren', apply: 'Anwenden', reset: 'Zurücksetzen', resetLabel: 'Prozesssuche und Sortierung zurücksetzen', pendingSearch: 'Filter geändert. Mit „Anwenden“ den gespeicherten Prozesssnapshot lesen.',
        'pid-asc': 'PID · niedrigste zuerst', 'pid-desc': 'PID · höchste zuerst', 'name-asc': 'Name · A–Z', 'name-desc': 'Name · Z–A', 'parentPid-asc': 'Eltern-PID · niedrigste zuerst', 'parentPid-desc': 'Eltern-PID · höchste zuerst', 'threads-asc': 'Threads · niedrigste zuerst', 'threads-desc': 'Threads · höchste zuerst',
        name: 'Name', pid: 'Snapshot-PID', parentPid: 'Snapshot-Eltern-PID', threads: 'Threads', fieldUnavailable: 'Nicht verfügbar', emptyValue: 'Leerer Wert',
        healthyEmpty: 'Keine sichtbaren Prozesse in diesem vollständigen Snapshot.', noMatches: 'Keine Treffer in dieser Erfassung.', previous: 'Vorherige Prozessseite', next: 'Nächste Prozessseite', pages: 'Prozessinventarseiten',
        preview: 'CPU und RAM je Prozess', completeSource: 'Vollständiger Snapshot',
        page: (offset: number, count: number, total: number) => `${count ? offset + 1 : 0}–${offset + count} von ${total}`,
        coverage: 'Für den Dienst sichtbarer Toolhelp-Snapshot. Abgebrochene oder fehlgeschlagene Erfassungen ersetzen keine vollständige Erfassung.',
        identifiers: 'Prozesskennungen', identity: 'PID und Eltern-PID gelten nur für diesen Snapshot. Die Suche ist wörtlich, unabhängig von Groß- und Kleinschreibung. Fehlende Namen stehen zuletzt.',
        measurements: 'CPU und RAM', independent: 'Messwerte stammen aus dem separaten, begrenzten Snapshot. Die Quellen werden nicht verknüpft.',
        retention: 'Aufbewahrung', lifetime: '24 Stunden ab der ursprünglichen Erfassung. Aktualisieren liest gespeicherte Meldungen.',
        exclusions: 'Ausgeschlossen', excluded: 'Pfade, Befehlszeilen, Besitzer und KI-Export.',
    },
};

export const WindowsFullProcessesTable = memo(function WindowsFullProcessesTable({ page, locale }: { page: FullProcessesPage; locale: 'en' | 'de' }) {
    const c = copy[locale], headers = [c.name, c.pid, c.parentPid, c.threads];
    const sorted = page.sort.startsWith('pid') ? 1 : page.sort.startsWith('parentPid') ? 2 : page.sort.startsWith('threads') ? 3 : 0;
    const value = (field: string | null) => field === null ? <span className="windows-full-processes-missing">{c.fieldUnavailable}</span> : field === '' ? <span className="windows-full-processes-missing">{c.emptyValue}</span> : field;
    return <div className="windows-inventory-table-wrap"><table className="windows-inventory-table"><caption className="sr-only">{c.title}</caption><thead><tr>{headers.map((header, i) => <th key={header} scope="col" aria-sort={i === sorted ? page.sort.endsWith('desc') ? 'descending' : 'ascending' : undefined}>{header}</th>)}</tr></thead><tbody>{page.rows.map(row => <tr key={row.pid} data-snapshot-pid={row.pid}><td data-label={c.name}>{value(row.name)}</td><td data-label={c.pid}>{row.pid}</td><td data-label={c.parentPid}>{row.parentPid}</td><td data-label={c.threads}>{row.threads}</td></tr>)}</tbody></table></div>;
});

type FullProcessesProps = { deviceId: string; sessionKey: string | null; enabled?: boolean; children?: ReactNode; metricsSummary?: ReactNode; onRefreshPreview?: () => void };

export function WindowsFullProcessesPanel({ deviceId, sessionKey, enabled = true, children, metricsSummary, onRefreshPreview }: FullProcessesProps) {
    const operator = useOperator(), [locale] = useLocale();
    if (!operator || operator.mode !== 'lan' || !operator.authenticated) return <p>{copy[locale].access}</p>;
    return <FullProcesses key={`${deviceId}:${sessionKey ?? ''}:${operator.expiresAt ?? ''}`} deviceId={deviceId} sessionKey={sessionKey} enabled={enabled} metricsSummary={metricsSummary} onRefreshPreview={onRefreshPreview}>{children}</FullProcesses>;
}
function FullProcesses({ deviceId, sessionKey, enabled = true, children, metricsSummary, onRefreshPreview }: FullProcessesProps) {
    const [locale] = useLocale(), c = copy[locale], id = useId(), searchRef = useRef<HTMLInputElement>(null), resource = useWindowsFullProcesses(deviceId, enabled, sessionKey), { view, page } = resource;
    const headingRef = useRef<HTMLHeadingElement>(null);
    const complete = view?.complete, attempt = view?.latestAttempt, newerAttempt = complete && attempt && attempt.sequence !== complete.manifest.sequence;
    const restart = resource.error === 'restart' || resource.error === 'expired';
    const accessEnded = resource.error === 'session' || resource.error === 'unauthorized';
    const refresh = () => {
        if (resource.loading || accessEnded) return;
        if (restart) resource.restart(); else resource.refresh();
        onRefreshPreview?.();
    };
    const turnPage = (direction: 'previous' | 'next') => {
        headingRef.current?.focus();
        resource[direction]();
    };
    const time = (label: string, value: string) => <div><dt>{label}</dt><dd><time dateTime={value}>{fullDate(value)}</time></dd></div>;
    return <section className="windows-full-processes" aria-labelledby={`${id}-title`} aria-busy={resource.loading}>
        <header className="windows-full-processes-header"><div><h3 className="windows-inventory-page-heading" id={`${id}-title`} ref={headingRef} tabIndex={-1}>{c.title}</h3>{complete && <span className="windows-full-processes-complete">{c.ready}</span>}</div><button type="button" className="button small" aria-label={restart ? c.restartButton : c.refresh} disabled={!enabled || accessEnded} aria-disabled={resource.loading || undefined} onClick={refresh}><RefreshCw size={14} aria-hidden="true" className={resource.loading ? 'spin' : undefined}/>{restart ? c.reload : locale === 'de' ? 'Aktualisieren' : 'Refresh'}</button></header>
        {resource.loading && <p className="windows-full-processes-status" role="status">{c.loading}</p>}
        {resource.error && <p role="alert" className="windows-inventory-caution">{children && !accessEnded && <strong>{c.completeSource}: </strong>}{c[resource.error]}</p>}
        {view && !resource.loading && <>
            {!complete && <p className="windows-full-processes-status" role="status">{children && <strong>{c.completeSource}: </strong>}<span>{c[view.status]}</span></p>}
            {attempt && (newerAttempt || !complete && attempt.status !== 'complete') && <p className="windows-full-processes-attempt" role="status">{c[attempt.status === 'expired' ? 'expiredAttempt' : attempt.status]}{attempt.reason && <> · {c[attempt.reason]}</>}{newerAttempt && <> · {c.prior}</>}</p>}
            {complete && <>
                <div className="windows-full-processes-meta"><dl className="windows-full-processes-counts" aria-live="polite" aria-atomic="true"><div><dt>{c.captured}</dt><dd>{complete.manifest.rowCount}</dd></div><div><dt>{c.matching}</dt><dd>{page?.matchingCount ?? '—'}</dd></div><div><dt>{c.visible}</dt><dd>{page?.rows.length ?? '—'}</dd></div></dl><span className="windows-full-processes-age">{c.asOf} <time dateTime={complete.manifest.captureStartedAt}>{fullDate(complete.manifest.captureStartedAt)}</time></span></div>
                <form className="windows-full-processes-controls" onSubmit={event => {
                    event.preventDefault();
                    if (validFullProcessesSearch(resource.controls.search)) headingRef.current?.focus({ preventScroll: true });
                    resource.apply();
                }}><label className="windows-full-processes-search" htmlFor={`${id}-search`}><span className="sr-only">{c.search}</span><Search size={15} aria-hidden="true"/><input ref={searchRef} id={`${id}-search`} aria-describedby={!page && !resource.error ? `${id}-pending` : undefined} type="search" autoComplete="off" spellCheck={false} maxLength={256} placeholder={c.placeholder} value={resource.controls.search} onChange={event => resource.changeSearch(event.target.value)}/></label><label htmlFor={`${id}-sort`} className="sr-only">{c.sort}</label><select id={`${id}-sort`} aria-describedby={!page && !resource.error ? `${id}-pending` : undefined} value={resource.controls.sort} onChange={event => resource.changeSort(event.target.value as FullProcessesSort)}>{fullProcessesSorts.map(sort => <option key={sort} value={sort}>{c[sort]}</option>)}</select><button type="submit" className="button small">{c.apply}</button><button type="button" className="button small" aria-label={c.resetLabel} disabled={!resource.controls.search && resource.controls.sort === 'pid-asc'} onClick={() => { resource.changeSearch(''); resource.changeSort('pid-asc'); searchRef.current?.focus(); }}>{c.reset}</button></form>
                {!page && !resource.error && <p id={`${id}-pending`} className="windows-inventory-exclusions" role="status">{c.pendingSearch}</p>}
                {page && <>
                    <nav className="windows-inventory-page-nav" aria-label={c.pages}>
                        <span>{c.page(page.offset, page.rows.length, page.matchingCount)}</span>
                        <button type="button" className="button small" aria-label={c.previous} disabled={page.offset === 0} onClick={() => turnPage('previous')}><ChevronLeft size={16} aria-hidden="true"/></button>
                        <button type="button" className="button small" aria-label={c.next} disabled={!page.nextCursor} onClick={() => turnPage('next')}><ChevronRight size={16} aria-hidden="true"/></button>
                    </nav>
                    {page.rows.length ? <WindowsFullProcessesTable page={page} locale={locale}/> : <p className="windows-inventory-empty">{complete.manifest.rowCount === 0 ? c.healthyEmpty : c.noMatches}</p>}
                </>}
            </>}
        </>}
        {children && enabled && !resource.loading && !accessEnded && (complete
            ? <details className="windows-inventory-scope windows-full-processes-preview"><summary>{c.preview}{metricsSummary && <span className="windows-full-processes-coverage">{metricsSummary}</span>}</summary>{children}</details>
            : <section className="windows-full-processes-preview" aria-label={c.preview}>{children}</section>)}
        <WindowsProcessWatches deviceId={deviceId} sessionKey={sessionKey} page={page} enabled={enabled && !accessEnded} onRefreshInventory={resource.restart}/>
        <details className="windows-inventory-scope windows-full-processes-details">
            <summary>{c.details}</summary>
            <dl className="windows-process-source-notes">
                <div><dt>{c.scope}</dt><dd>{c.coverage}</dd></div>
                <div><dt>{c.identifiers}</dt><dd>{c.identity}</dd></div>
                <div><dt>{c.measurements}</dt><dd>{c.independent}</dd></div>
                <div><dt>{c.retention}</dt><dd>{c.lifetime}</dd></div>
                <div><dt>{c.exclusions}</dt><dd>{c.excluded}</dd></div>
            </dl>
            {complete && <dl>{time(c.start, complete.manifest.captureStartedAt)}{time(c.finish, complete.manifest.captureFinishedAt)}{time(c.received, complete.receivedAt)}{time(c.expiry, complete.manifest.expiresAt)}{view?.cursorExpiresAt && time(c.cursorExpiry, view.cursorExpiresAt)}<div><dt>{c.generation}</dt><dd>{complete.manifest.generationId}</dd></div><div><dt>{c.sequence}</dt><dd>{complete.manifest.sequence}</dd></div><div><dt>{c.scope}</dt><dd>{complete.manifest.scope} · {complete.manifest.source}</dd></div></dl>}
            {attempt && <dl>{time(c.latest, attempt.attemptedAt)}<div><dt>{c.sequence}</dt><dd>{attempt.sequence}</dd></div></dl>}
        </details>
    </section>;
}
