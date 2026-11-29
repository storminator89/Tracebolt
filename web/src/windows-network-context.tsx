import { memo, useEffect, useId, useRef } from 'react';
import { ChevronLeft, ChevronRight, RefreshCw, Search } from 'lucide-react';
import { useOperator } from './auth';
import { useLocale } from './i18n';
import { fullDate } from './utils';
import { useWindowsNetworkContext } from './windows-network-context-resource';
import { networkContextSorts } from './windows-network-context-types';
import type { NetworkContextKind, NetworkContextPage, NetworkContextSort } from './windows-network-context-types';
import './windows-inventory.css';
import './windows-inventory-tables.css';
import './windows-network-context.css';

const copy = {
    en: {
        route: 'Routes', interface: 'Interface counters', access: 'Sign in as a LAN operator to view routes and counters.', refresh: 'Refresh routes and counters', reload: 'Reload latest', restartButton: 'Reload latest network capture', loading: 'Loading routes and counters…',
        ready: 'Complete visible tables', not_configured: 'Local consent required', disabled: 'Collection disabled', awaiting: 'Waiting for first complete capture', unavailable: 'Routes and counters unavailable',
        invalid: 'Invalid response. Refresh to retry.', timeout: 'Request timed out. Refresh to retry.', session: 'Your session has ended. Sign in again.', clock: 'Time reference changed. Refresh to verify.', busy: 'Manager busy. Try again shortly.', restart: 'Capture or access changed. Reload latest to continue.', unauthorized: 'Device access ended.', expired: 'Capture or paging session expired. Reload latest.', searchInvalid: 'Search is limited to 256 UTF-8 bytes.',
        pending: 'New capture pending', source_failed: 'Latest capture failed', expiredAttempt: 'Latest attempt expired', complete: 'Latest capture complete', prior: 'Showing earlier capture', latest: 'Latest attempt',
        access_denied: 'Access denied', unsupported: 'Unsupported source', source_changed: 'Source changed', malformed_source: 'Invalid source', resource_limit: 'Capture limit reached', deadline: 'Capture timed out', canceled: 'Capture canceled',
        asOf: 'Captured', captured: 'Rows across both tables', start: 'Capture started', finish: 'Capture finished', received: 'Manager received', expiry: 'Capture expires', cursorExpiry: 'Paging expires', details: 'Source details', generation: 'Generation', sequence: 'Sequence', scope: 'Source',
        reset: 'Reset', resetLabel: 'Reset network search and sort', pendingSearch: 'Filters changed. Apply to read the saved network capture.', search: 'Search captured routes or counters', placeholder: 'Address, alias, index or value', sort: 'Sort network capture', apply: 'Apply',
        'source-asc': 'Source order', 'source-desc': 'Source order · reversed tables', 'interface-asc': 'Index ascending', 'interface-desc': 'Index descending',
        destinationScope: 'Destination scope ID', metricUnused: 'Not used', index: 'Index', destination: 'Destination', nextHop: 'Next hop', metric: 'Route metric', protocol: 'Protocol', origin: 'Origin', alias: 'Alias', inOctets: 'Bytes received', outOctets: 'Bytes sent', inErrors: 'Receive errors', outErrors: 'Send errors', inDiscards: 'Receive discards', outDiscards: 'Send discards', fieldUnavailable: 'Unavailable',
        healthyEmpty: 'No caller-visible rows in this table.', noMatches: 'No matches in this source and capture.', previous: 'Previous network page', next: 'Next network page', pages: 'Network capture pages',
        page: (offset: number, count: number, total: number) => `${count ? offset + 1 : 0}–${offset + count} of ${total}`,
        coverage: 'Complete caller-visible IP Helper route and interface tables, captured separately and non-atomically. Up to 4,096 routes and 256 interfaces. A cutoff fails the whole attempt; no prefix is presented as complete.',
        identity: 'Indices and aliases belong to their own source at capture time. Routes, counters and retained adapters are independent.',
        routeDetails: 'The metric is the route’s own offset. Interface cost and best-route selection are outside this capture. Scope IDs, protocol and origin are the numeric values reported by Windows. Metric 4294967295 means the route offset is unused.',
        rawNote: 'Raw counters can reset and may overlap across interfaces.',
        counters: 'Raw interface values from MibIfTableRaw: octet counters count successful data bytes; error and discard counters count packets. These are not top-of-filter-stack totals. All six counters retain their exact unsigned 64-bit decimal values. Raw counters may reset; they are not rates or guaranteed since-boot totals. Logical, filter and physical interface counters may overlap. Do not sum them across interfaces.',
        lifetime: 'Original capture age and 24-hour lifetime are preserved. A failed attempt leaves the earlier complete capture unchanged. Search and paging are private operator reads and grant no local consent. No probes, DNS resolution, packets, process joins, network changes or AI export.',
    },
    de: {
        route: 'Routen', interface: 'Schnittstellenzähler', access: 'Zum Anzeigen von Routen und Zählern als LAN-Operator anmelden.', refresh: 'Routen und Zähler aktualisieren', reload: 'Neueste laden', restartButton: 'Neueste Netzwerkerfassung laden', loading: 'Routen und Zähler werden geladen …',
        ready: 'Sichtbare Tabellen vollständig', not_configured: 'Lokale Zustimmung erforderlich', disabled: 'Erfassung deaktiviert', awaiting: 'Warten auf erste vollständige Erfassung', unavailable: 'Routen und Zähler nicht verfügbar',
        invalid: 'Ungültige Antwort. Erneut aktualisieren.', timeout: 'Zeitlimit überschritten. Erneut aktualisieren.', session: 'Die Sitzung ist beendet. Erneut anmelden.', clock: 'Zeitreferenz geändert. Zur Prüfung aktualisieren.', busy: 'Manager ausgelastet. Gleich erneut versuchen.', restart: 'Erfassung oder Zugriff geändert. Neueste laden.', unauthorized: 'Gerätezugriff beendet.', expired: 'Erfassung oder Seitensitzung abgelaufen. Neueste laden.', searchInvalid: 'Suche auf 256 UTF-8-Bytes begrenzt.',
        pending: 'Neue Erfassung ausstehend', source_failed: 'Neueste Erfassung fehlgeschlagen', expiredAttempt: 'Neuester Versuch abgelaufen', complete: 'Neueste Erfassung vollständig', prior: 'Vorherige Erfassung angezeigt', latest: 'Neuester Versuch',
        access_denied: 'Zugriff verweigert', unsupported: 'Quelle nicht unterstützt', source_changed: 'Quelle geändert', malformed_source: 'Ungültige Quelle', resource_limit: 'Erfassungsgrenze erreicht', deadline: 'Erfassungsfrist erreicht', canceled: 'Erfassung abgebrochen',
        asOf: 'Erfasst', captured: 'Zeilen in beiden Tabellen', start: 'Erfassung begonnen', finish: 'Erfassung beendet', received: 'Beim Manager empfangen', expiry: 'Erfassung läuft ab', cursorExpiry: 'Seitensitzung läuft ab', details: 'Quellendetails', generation: 'Generation', sequence: 'Sequenz', scope: 'Quelle',
        reset: 'Zurücksetzen', resetLabel: 'Netzwerksuche und Sortierung zurücksetzen', pendingSearch: 'Filter geändert. Mit „Anwenden“ die gespeicherte Netzwerkerfassung lesen.', search: 'Erfasste Routen oder Zähler durchsuchen', placeholder: 'Adresse, Alias, Index oder Wert', sort: 'Netzwerkerfassung sortieren', apply: 'Anwenden',
        'source-asc': 'Quellenreihenfolge', 'source-desc': 'Quellen · umgekehrte Tabellen', 'interface-asc': 'Index aufsteigend', 'interface-desc': 'Index absteigend',
        destinationScope: 'Ziel-Scope-ID', metricUnused: 'Nicht verwendet', index: 'Index', destination: 'Zielpräfix', nextHop: 'Nächster Hop', metric: 'Routenmetrik', protocol: 'Protokoll', origin: 'Ursprung', alias: 'Alias', inOctets: 'Bytes empfangen', outOctets: 'Bytes gesendet', inErrors: 'Empfangsfehler', outErrors: 'Sendefehler', inDiscards: 'Empfang verworfen', outDiscards: 'Versand verworfen', fieldUnavailable: 'Nicht verfügbar',
        healthyEmpty: 'Keine sichtbaren Zeilen in dieser Tabelle.', noMatches: 'Keine Treffer in dieser Quelle und Erfassung.', previous: 'Vorherige Netzwerkseite', next: 'Nächste Netzwerkseite', pages: 'Netzwerkerfassungsseiten',
        page: (offset: number, count: number, total: number) => `${count ? offset + 1 : 0}–${offset + count} von ${total}`,
        coverage: 'Vollständige, für den Dienst sichtbare IP-Helper-Routen- und Schnittstellentabellen, getrennt und nicht atomar erfasst. Höchstens 4.096 Routen und 256 Schnittstellen. Ein Abbruch verwirft den ganzen Versuch; kein Teilbestand gilt als vollständig.',
        identity: 'Indizes und Aliasse gehören zu ihrer jeweiligen Quelle zum Erfassungszeitpunkt. Routen, Zähler und gespeicherte Adapter werden getrennt angezeigt.',
        routeDetails: 'Die Metrik ist der einzelne Routenwert. Schnittstellenkosten und die Wahl der besten Route liegen außerhalb dieser Erfassung. Scope-ID, Protokoll und Ursprung erscheinen als numerische Windows-Werte. Metrik 4294967295 kennzeichnet einen ungenutzten Routenwert.',
        rawNote: 'Rohe Zähler können zurückgesetzt werden und sich über Schnittstellen hinweg überschneiden.',
        counters: 'Rohe Schnittstellenwerte aus MibIfTableRaw: Oktettzähler zählen erfolgreich empfangene bzw. gesendete Datenbytes; Fehler- und Verwerfungszähler zählen Pakete. Dies sind keine Gesamtsummen der obersten Filterstapelebene. Alle sechs Zähler behalten ihre exakten vorzeichenlosen 64-Bit-Dezimalwerte. Rohe Zähler können zurückgesetzt werden; sie sind keine Raten oder garantierten Summen seit dem Systemstart. Logische, Filter- und physische Schnittstellen können sich überschneiden. Zähler nicht über Schnittstellen summieren.',
        lifetime: 'Ursprüngliches Erfassungsalter und 24 Stunden Gültigkeit bleiben erhalten. Ein fehlgeschlagener Versuch lässt die frühere vollständige Erfassung unverändert. Suche und Seitenabruf sind private Operator-Lesezugriffe und erteilen keine lokale Zustimmung. Keine Probes, DNS-Auflösung, Pakete, Prozessverknüpfungen, Netzwerkänderungen oder KI-Exporte.',
    },
};
export const WindowsNetworkContextTable = memo(function WindowsNetworkContextTable({ page, locale }: { page: NetworkContextPage; locale: 'en' | 'de' }) {
    const c = copy[locale], isRoute = page.kind === 'route';
    const headers = isRoute ? [c.destination, c.nextHop, c.index, c.metric, c.protocol, c.origin] : [c.alias, c.index, c.inOctets, c.outOctets, c.inErrors, c.outErrors, c.inDiscards, c.outDiscards];
    return <div className="windows-inventory-table-wrap" tabIndex={isRoute ? undefined : 0} role={isRoute ? undefined : 'group'} aria-label={isRoute ? undefined : c.interface}><table className={`windows-inventory-table windows-network-context-table-${page.kind}`}><caption className="sr-only">{isRoute ? c.route : c.interface}</caption><thead><tr>{headers.map((header, i) => <th key={header} scope="col" aria-sort={page.sort.startsWith('interface') && i === (isRoute ? 2 : 1) ? page.sort.endsWith('desc') ? 'descending' : 'ascending' : undefined}>{header}</th>)}</tr></thead><tbody>{page.rows.map(row => {
        const cells = row.kind === 'route' ? [row.route.destination, row.route.nextHop, row.interfaceIndex, row.route.metric, row.route.protocol, row.route.origin] : [row.counters.alias, row.interfaceIndex, row.counters.inOctets, row.counters.outOctets, row.counters.inErrors, row.counters.outErrors, row.counters.inDiscards, row.counters.outDiscards];
        return <tr key={row.id} data-network-row={row.id}>{cells.map((value, i) => <td key={i} data-label={headers[i]}>{row.kind === 'route' && i === 0 && row.route.destinationScopeId > 0 ? <details className="windows-network-context-row-details"><summary>{value}</summary><p>{c.destinationScope}: {row.route.destinationScopeId}</p></details> : row.kind === 'route' && i === 3 && value === 0xffffffff ? <span className="windows-network-context-missing">{c.metricUnused}</span> : value === null ? <span className="windows-network-context-missing">{c.fieldUnavailable}</span> : value}</td>)}</tr>;
    })}</tbody></table></div>;
});
export function WindowsNetworkContextPanel({ deviceId, sessionKey, enabled = true, kind = 'route' }: { deviceId: string; sessionKey: string | null; enabled?: boolean; kind?: Exclude<NetworkContextKind, 'all'> }) {
    const operator = useOperator(), [locale] = useLocale();
    if (!operator || operator.mode !== 'lan' || !operator.authenticated) return <p>{copy[locale].access}</p>;
    return <NetworkContext key={`${deviceId}:${kind}:${sessionKey ?? ''}:${operator.expiresAt ?? ''}`} deviceId={deviceId} sessionKey={sessionKey} enabled={enabled} kind={kind}/>;
}
function NetworkContext({ deviceId, sessionKey, enabled, kind }: { deviceId: string; sessionKey: string | null; enabled: boolean; kind: 'route' | 'interface' }) {
    const [locale] = useLocale(), c = copy[locale], id = useId(), resource = useWindowsNetworkContext(deviceId, enabled, sessionKey, kind), { view, page } = resource;
    const complete = view?.complete, attempt = view?.latestAttempt, newerAttempt = complete && attempt && attempt.sequence !== complete.manifest.sequence;
    const searchRef = useRef<HTMLInputElement>(null), previousRef = useRef<HTMLButtonElement>(null), nextRef = useRef<HTMLButtonElement>(null);
    const pagerFocus = useRef<'previous' | 'next' | null>(null);
    const hasFilters = resource.controls.search !== '' || resource.controls.sort !== 'source-asc', pendingSearch = !!complete && !page && !resource.loading && !resource.error;
    const resetFilters = () => { resource.changeSearch(''); resource.changeSort('source-asc'); searchRef.current?.focus(); };
    const turnPage = (direction: 'previous' | 'next') => {
        pagerFocus.current = direction;
        resource[direction]();
    };
    // Protected page reads clear the rows and unmount the pager until verified results arrive.
    useEffect(() => {
        if (resource.loading) return;
        const direction = pagerFocus.current;
        pagerFocus.current = null;
        if (!page || !direction || document.activeElement !== document.body) return;
        const preferred = (direction === 'next' ? nextRef : previousRef).current;
        const other = (direction === 'next' ? previousRef : nextRef).current;
        (preferred?.disabled ? other : preferred)?.focus();
    }, [page, resource.loading]);
    const restart = resource.error === 'restart' || resource.error === 'expired';
    const time = (label: string, value: string) => <div><dt>{label}</dt><dd><time dateTime={value}>{fullDate(value)}</time></dd></div>;
    return <section className="windows-network-context" aria-labelledby={`${id}-title`} aria-busy={resource.loading}>
        <header className="windows-network-context-header">
            <div>
                <h3 id={`${id}-title`}>{c[kind]}</h3>
                {complete && <span className="windows-network-context-age">{c.asOf} <time dateTime={complete.manifest.captureStartedAt}>{fullDate(complete.manifest.captureStartedAt)}</time></span>}
            </div>
            <button type="button" className="button small" aria-label={restart ? c.restartButton : c.refresh} disabled={!enabled || resource.loading || resource.error === 'session'} onClick={restart ? resource.restart : resource.refresh}>
                <RefreshCw size={14} aria-hidden="true" className={resource.loading ? 'spin' : undefined}/>{restart ? c.reload : locale === 'de' ? 'Aktualisieren' : 'Refresh'}
            </button>
        </header>
        {resource.loading && <p className="windows-network-context-status" role="status">{c.loading}</p>}
        {resource.error && <p role="alert" className="windows-inventory-caution">{c[resource.error]}</p>}
        {view && !resource.loading && <>
            {!complete && <p className="windows-network-context-status" role="status">{c[view.status]}</p>}
            {attempt && (newerAttempt || !complete && attempt.status !== 'complete') && <p className="windows-network-context-attempt" role="status">{c[attempt.status === 'expired' ? 'expiredAttempt' : attempt.status]}{attempt.reason && <> · {c[attempt.reason]}</>}{newerAttempt && <> · {c.prior}</>}</p>}
            {complete && <>
                {kind === 'interface' && <p className="windows-network-context-note">{c.rawNote}</p>}
                <div className="windows-network-context-toolbar">
                    <form className="windows-network-context-controls" onSubmit={event => { event.preventDefault(); resource.apply(); }}>
                        <label className="windows-network-context-search" htmlFor={`${id}-search`}>
                            <span className="sr-only">{c.search}</span><Search size={15} aria-hidden="true"/>
                            <input id={`${id}-search`} ref={searchRef} type="search" aria-describedby={pendingSearch ? `${id}-pending-search` : undefined} autoComplete="off" spellCheck={false} maxLength={256} placeholder={c.placeholder} value={resource.controls.search} onChange={event => resource.changeSearch(event.target.value)}/>
                        </label>
                        <label htmlFor={`${id}-sort`} className="sr-only">{c.sort}</label>
                        <select id={`${id}-sort`} aria-describedby={pendingSearch ? `${id}-pending-search` : undefined} value={resource.controls.sort} onChange={event => resource.changeSort(event.target.value as NetworkContextSort)}>
                            {networkContextSorts.filter(sort => sort !== 'source-desc').map(sort => <option key={sort} value={sort}>{c[sort]}</option>)}
                        </select>
                        <button type="submit" className="button small">{c.apply}</button>
                        <button type="button" className="text-button" aria-label={c.resetLabel} disabled={!hasFilters} onClick={resetFilters}>{c.reset}</button>
                    </form>
                    {page && page.rows.length > 0 && <div className="windows-network-context-results">
                        <span role="status">{c.page(page.offset, page.rows.length, page.matchingCount)}</span>
                        {(page.offset > 0 || page.nextCursor) && <nav className="windows-network-context-pagination" aria-label={c.pages}>
                            <button ref={previousRef} type="button" className="button small" aria-label={c.previous} disabled={page.offset === 0} onClick={() => turnPage('previous')}><ChevronLeft size={16} aria-hidden="true"/></button>
                            <button ref={nextRef} type="button" className="button small" aria-label={c.next} disabled={!page.nextCursor} onClick={() => turnPage('next')}><ChevronRight size={16} aria-hidden="true"/></button>
                        </nav>}
                    </div>}
                </div>
                {pendingSearch && <p id={`${id}-pending-search`} className="windows-network-context-status" role="status">{c.pendingSearch}</p>}
                {page && (page.rows.length ? <WindowsNetworkContextTable page={page} locale={locale}/> : <p className="windows-inventory-empty" role="status">{!page.search ? c.healthyEmpty : c.noMatches}</p>)}
            </>}
        </>}
        <details className="windows-inventory-scope windows-network-context-details">
            <summary>{c.details}</summary>
            <p>{c.coverage}</p>
            <p>{c.identity}</p>
            <p>{kind === 'route' ? c.routeDetails : c.counters}</p>
            <p>{c.lifetime}</p>
            {complete && <dl>
                <div><dt>{c.captured}</dt><dd>{complete.manifest.rowCount}</dd></div>
                {time(c.start, complete.manifest.captureStartedAt)}
                {time(c.finish, complete.manifest.captureFinishedAt)}
                {time(c.received, complete.receivedAt)}
                {time(c.expiry, complete.manifest.expiresAt)}
                {view?.cursorExpiresAt && time(c.cursorExpiry, view.cursorExpiresAt)}
                <div><dt>{c.generation}</dt><dd>{complete.manifest.generationId}</dd></div>
                <div><dt>{c.sequence}</dt><dd>{complete.manifest.sequence}</dd></div>
                <div><dt>{c.scope}</dt><dd>{complete.manifest.scope} · {complete.manifest.source}</dd></div>
            </dl>}
            {attempt && <dl>{time(c.latest, attempt.attemptedAt)}<div><dt>{c.sequence}</dt><dd>{attempt.sequence}</dd></div></dl>}
        </details>
    </section>;
}
