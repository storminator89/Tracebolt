import { useEffect, useId, useRef, useState } from 'react';
import { ChevronRight, List, RefreshCw, Search } from 'lucide-react';
import { AUTH_REQUIRED_EVENT } from './api';
import { useLocale } from './i18n';
import { fullDate } from './utils';
import type { WindowsInventoryResource } from './windows-inventory-resource';
import type { WindowsEvent, WindowsEventChannel } from './windows-events-types';
import './windows-logs.css';
import { useWindowsEventContent } from './windows-event-content-resource';
import { WindowsEventContentPanel } from './windows-event-content';
import { WindowsEventHistoryPanel } from './windows-event-history';
import { sameSelectedEvent, validSelectedEvent } from './windows-event-content-types';

const PAGE_SIZE = 10;
type Header = WindowsEvent & { channel: WindowsEventChannel['channel'] };
const initialFilters = { channel: '', level: '', provider: '', eventId: '' };
// This exact header identifies a historical failure; it cannot tell whether a later attempt recovered.
function isUpdateInstallationFailure(row: Header): boolean {
    return row.channel === 'System' && row.provider === 'Microsoft-Windows-WindowsUpdateClient' && row.eventId === 20 && row.level === 2;
}

function emptySampleMessage(channels: WindowsEventChannel[], de: boolean): string {
    if (channels.some(channel => channel.rows.length > 0)) return de ? 'Keine Köpfe dieser Stichprobe passen zu den Filtern.' : 'No headers in this sample match these filters.';
    if (channels.every(channel => channel.quality === 'denied' || channel.quality === 'unavailable')) return de ? 'Keines der beiden Ereignisprotokolle konnte gelesen werden.' : 'Neither event channel could be read.';
    if (channels.some(channel => !channel.complete)) return de ? 'Keine Ereignisköpfe gemeldet. Die Stichprobe ist unvollständig.' : 'No event headers reported. The sample is incomplete.';
    return de ? 'Keine Ereignisköpfe in dieser Stichprobe. Das belegt keinen fehlerfreien Zustand.' : 'No event headers in this sample. This does not establish a healthy system.';
}

// Preserve full uint64 record IDs and sub-millisecond timestamp order. Record IDs
// only break ties within a channel; they are not a cross-channel source cursor.
function newestFirst(a: Header, b: Header): number {
    const stamp = (value: string) => value.slice(0, 19) + (value.split('.')[1]?.slice(0, -1) ?? '').padEnd(9, '0');
    const left = stamp(a.timestamp), right = stamp(b.timestamp);
    if (left !== right) return left > right ? -1 : 1;
    if (a.channel !== b.channel) return a.channel < b.channel ? -1 : 1;
    return BigInt(a.recordId) > BigInt(b.recordId) ? -1 : BigInt(a.recordId) < BigInt(b.recordId) ? 1 : 0;
}

type WindowsLogsProps = { resource: WindowsInventoryResource; contentAccess?: { deviceId: string; admin: boolean; insecure: boolean; sessionKey: string | null } };

export function WindowsLogsPanel({ resource, contentAccess }: WindowsLogsProps) {
    const [locale] = useLocale(), de = locale === 'de';
    const [mode, setMode] = useState<'recent' | 'history'>('recent');
    const historyButton = useRef<HTMLButtonElement>(null);
    return <section className="windows-inventory windows-logs" aria-label={de ? 'Windows-Logs' : 'Windows logs'}>
        {contentAccess && <div className="windows-logs-modes" role="group" aria-label={de ? 'Ereignisansicht' : 'Event view'}>
            <button type="button" aria-pressed={mode === 'recent'} onClick={() => setMode('recent')}><List size={16} aria-hidden="true"/>{de ? 'Letzte Meldung' : 'Latest report'}</button>
            <button type="button" ref={historyButton} aria-pressed={mode === 'history'} onClick={() => setMode('history')}><Search size={16} aria-hidden="true"/>{de ? 'Verlauf durchsuchen' : 'Search event history'}</button>
        </div>}
        {mode === 'history' && contentAccess
            ? <WindowsEventHistoryPanel key={`${contentAccess.deviceId}:${contentAccess.sessionKey}`} {...contentAccess}/>
            : <WindowsLogSample resource={resource} contentAccess={contentAccess} onOpenHistory={() => { setMode('history'); historyButton.current?.focus(); }}/>}
    </section>;
}

/** Browse the already accepted header sample only. No source query, retained
 * history, grant, export or private row cache is added. */
function WindowsLogSample({ resource, contentAccess, onOpenHistory }: WindowsLogsProps & { onOpenHistory: () => void }) {
    const [locale] = useLocale(), de = locale === 'de', filterId = useId();
    const [savedFilters, setFilters] = useState(initialFilters);
    const [page, setPage] = useState({ generation: '', index: 0 });
    const content = useWindowsEventContent(contentAccess?.deviceId ?? '', Boolean(contentAccess?.admin), contentAccess?.insecure ?? false, contentAccess?.sessionKey ?? null);
    const [selection, setSelection] = useState<{ key: string; rows: Header[] }>({ key: '', rows: [] });
    const [bulk, setBulk] = useState(false);
    const [directTarget, setDirectTarget] = useState<Header | null>(null);
    const [inspected, setInspected] = useState<{ key: string; row: Header } | null>(null);
    const returnRowId = useRef<string | null>(null);
    const refreshButton = useRef<HTMLButtonElement>(null);
    const channelFilter = useRef<HTMLSelectElement>(null);
    const priorHeader = useRef('');
    const priorHadHeaders = useRef(false);
    const clear = () => { setFilters(initialFilters); setPage({ generation: '', index: 0 }); };
    useEffect(() => {
        const discardView = () => { clear(); setInspected(null); returnRowId.current = null; };
        const hide = () => { if (document.visibilityState === 'hidden') discardView(); };
        window.addEventListener(AUTH_REQUIRED_EVENT, discardView); window.addEventListener('blur', discardView); window.addEventListener('pagehide', discardView); window.addEventListener('hashchange', discardView); document.addEventListener('visibilitychange', hide);
        return () => { window.removeEventListener(AUTH_REQUIRED_EVENT, discardView); window.removeEventListener('blur', discardView); window.removeEventListener('pagehide', discardView); window.removeEventListener('hashchange', discardView); document.removeEventListener('visibilitychange', hide); };
    }, []);
    const events = !resource.error && (resource.status === 'fresh' || resource.status === 'stale') ? resource.events : null;
    const hasHeaders = Boolean(events?.channels.some(channel => channel.rows.length));
    const hasFilters = hasHeaders || !events && !resource.error && resource.loading && priorHadHeaders.current;
    useEffect(() => { if (events || !resource.loading) priorHadHeaders.current = hasHeaders; }, [events, hasHeaders, resource.loading]);
    // A provider filter can itself contain private header text. Hide it in the
    // same render as terminal sample loss, and discard it after that render.
    const filters = events || resource.loading ? savedFilters : initialFilters;
    useEffect(() => { if (!events && !resource.loading) clear(); }, [events, resource.loading]);
    const headerKey = events ? `${events.grantId}:${events.generationId}:${events.collectedAt}` : resource.loading ? priorHeader.current : '';
    const selectionKey = `${headerKey}:${content.reset}`;
    const selected = selection.key === selectionKey ? selection.rows : [];
    const clearSelection = () => { setSelection({ key: selectionKey, rows: [] }); setDirectTarget(null); setInspected(null); };
    const requestState = content.view?.request?.state;
    const activeRequest = requestState === 'pending' || requestState === 'claimed' || requestState === 'accepted';
    const activeContent = content.busy === 'create' || content.uncertain || activeRequest;
    useEffect(() => {
        if (headerKey === priorHeader.current) return;
        const hadSample = Boolean(priorHeader.current);
        priorHeader.current = headerKey;
        setSelection({ key: '', rows: [] });
        setInspected(null);
        if (hadSample && !events && !resource.loading) content.discard();
        else if (events && !activeContent && !content.paused && content.busy !== 'cancel') content.refresh();
    }, [headerKey]);
    useEffect(() => { setSelection({ key: '', rows: [] }); setDirectTarget(null); if (!inspected) returnRowId.current = null; }, [content.reset]);
    const canSelect = Boolean(contentAccess?.admin && events && !resource.loading && content.view?.configured && content.view.localStatus === 'enabled' && content.view.capability?.enabled && content.view.headers?.generationId === events.generationId && content.view.headers.collectedAt === events.collectedAt && !content.busy && !content.uncertain && !activeRequest);
    const toggle = (row: Header) => {
        if (!canSelect || !validSelectedEvent(row)) return;
        setSelection(current => {
            const rows = current.key === selectionKey ? current.rows : [];
            const alreadySelected = rows.some(event => event.channel === row.channel && event.recordId === row.recordId);
            return { key: selectionKey, rows: alreadySelected ? rows.filter(event => event.channel !== row.channel || event.recordId !== row.recordId) : rows.length < 16 ? [...rows, row] : rows };
        });
    };
    const readMessage = (row: Header) => {
        if (!canSelect || !events) return;
        setInspected(null);
        if (contentAccess?.insecure) setSelection({ key: selectionKey, rows: [row] });
        else { setDirectTarget(row); void content.create([row], events, true, false); }
    };
    const openMessage = (row: Header, trigger: HTMLButtonElement) => {
        if (!events || !validSelectedEvent(row) || activeContent || content.paused || content.busy === 'cancel') return;
        returnRowId.current = trigger.closest('tr')?.id ?? null;
        if (canSelect) readMessage(row);
        else setInspected({ key: headerKey, row });
    };
    const expired = !resource.loading && !resource.error && !events && Boolean(resource.view?.events);
    const state = resource.error === 'forbidden' ? (de ? 'Manager verweigert den Inventarzugriff.' : 'Manager denied inventory access.') : resource.error === 'session' ? (de ? 'Sitzung beendet. Erneut anmelden.' : 'Session ended. Sign in again.') : resource.error ? (de ? 'Ereignisstichprobe nicht verfügbar.' : 'Event sample unavailable.') : resource.loading ? (de ? 'Stichprobe wird geprüft …' : 'Checking sample…') : resource.status === 'revoked' ? (de ? 'Gerätefreigabe beendet.' : 'Device access ended.') : expired ? (de ? 'Ereignisstichprobe abgelaufen.' : 'Event sample expired.') : !events ? (de ? 'Keine Meldung mit Ereignissen.' : 'No event sample reported.') : resource.eventsStale ? (de ? 'Veraltete Stichprobe' : 'Stale sample') : (de ? 'Erfasst am' : 'Captured');
    const levels = [de ? 'Unbekannt / reserviert' : 'Unknown / reserved', de ? 'Kritisch' : 'Critical', de ? 'Fehler' : 'Error', de ? 'Warnung' : 'Warning', 'Information', de ? 'Ausführlich' : 'Verbose'];
    const qualities = { observed: de ? 'Erfasst' : 'Observed', bounded: de ? 'Begrenzt' : 'Bounded', partial: de ? 'Unvollständig' : 'Partial', denied: de ? 'Zugriff verweigert' : 'Access denied', unavailable: de ? 'Nicht verfügbar' : 'Unavailable' };
    const validId = filters.eventId === '' || /^\d{1,5}$/.test(filters.eventId) && Number(filters.eventId) <= 65535;
    const rows = (events?.channels.flatMap(channel => channel.rows.map(row => ({ ...row, channel: channel.channel }))) ?? []).filter(row =>
        (!filters.channel || row.channel === filters.channel) &&
        (!filters.level || (filters.level === 'unknown' ? row.level === 0 || row.level > 5 : row.level === Number(filters.level))) &&
        row.provider.toLowerCase().includes(filters.provider.trim().toLowerCase()) &&
        validId && (!filters.eventId || row.eventId === Number(filters.eventId))).sort(newestFirst);
    const pageCount = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
    const index = events && page.generation === events.generationId ? Math.min(page.index, pageCount - 1) : 0;
    const update = (name: keyof typeof filters, value: string) => { setFilters(current => ({ ...current, [name]: value })); setPage({ generation: '', index: 0 }); };
    const canPrevious = Boolean(events && rows.length > 0 && index > 0 && !resource.loading), canNext = Boolean(events && rows.length > 0 && index + 1 < pageCount && !resource.loading);
    const columns = [de ? 'Ereigniszeit' : 'Event time', de ? 'Kanal' : 'Channel', de ? 'Stufe' : 'Level', 'Provider', de ? 'Ereignis-ID' : 'Event ID', de ? 'Datensatz-ID' : 'Record ID'];
    const showActions = Boolean(contentAccess);
    const showSelection = Boolean(contentAccess?.admin && bulk);
    const actionHeading = showSelection ? (de ? 'Auswahl' : 'Select') : contentAccess?.admin ? (de ? 'Meldung' : 'Message') : 'Details';
    const messageAction = contentAccess?.admin ? (de ? 'Meldung öffnen' : 'Open message') : (de ? 'Ereignisdetails' : 'Event details');
    const current = events || resource.loading;
    const inspecting = inspected?.key === headerKey && !content.uncertain && !content.paused && content.failure !== 'session' ? inspected.row : null;
    const viewerTarget = current && !bulk ? inspecting ?? directTarget ?? content.report?.events[0]?.event ?? null : null;
    const reviewing = !bulk && selected.length > 0;
    const contentFailure = content.failure && content.failure !== 'status-unavailable';
    const showContent = viewerTarget || activeContent || reviewing || content.paused || content.busy === 'cancel' || contentFailure || hasFilters && bulk;
    const showMessagesFirst = !viewerTarget && (reviewing || !bulk && activeContent);
    const viewerId = `${filterId}-message`;
    const returnToEvent = () => {
        const row = returnRowId.current ? document.getElementById(returnRowId.current) : null;
        (row ?? channelFilter.current ?? refreshButton.current)?.focus();
        returnRowId.current = null;
    };
    const statusHeaders = content.view?.headers;
    const refreshInspection = () => {
        if (resource.eventsStale || statusHeaders && (statusHeaders.generationId !== events?.generationId || statusHeaders.collectedAt !== events?.collectedAt)) resource.refresh();
        content.refresh();
    };
    const inspection = inspecting ? {
        read: canSelect ? () => readMessage(inspecting) : undefined,
        checking: resource.loading || content.busy === 'status',
        refresh: refreshInspection,
    } : undefined;
    const messages = contentAccess && showContent && <WindowsEventContentPanel id={viewerId} key={activeContent ? `request:${content.reset}` : `${selectionKey}:${bulk}`} resource={current ? content : { ...content, view: null, report: null }} selected={current ? selected : []} headers={events} activeRequest={activeRequest} admin={contentAccess.admin} insecure={contentAccess.insecure} bulk={bulk} directTarget={viewerTarget} directReview={reviewing} inspection={inspection} clearSelection={clearSelection} returnToEvent={returnToEvent} onOpenHistory={onOpenHistory}/>;
    return <section className="windows-log-sample" aria-labelledby={`${filterId}-heading`}>
        <div className="windows-log-toolbar">
            <h2 id={`${filterId}-heading`}>{de ? 'Windows-Ereignisse' : 'Windows events'}</h2>
            <p className="windows-log-status" data-stale={resource.eventsStale || undefined} role={resource.error ? 'alert' : 'status'}>
                <span>{state}</span>{events && <time dateTime={events.collectedAt}>{fullDate(events.collectedAt)}</time>}
            </p>
            <button ref={refreshButton} type="button" className="button small windows-log-refresh" aria-label={de ? 'Stichprobe aktualisieren' : 'Refresh sample'} title={de ? 'Stichprobe aktualisieren' : 'Refresh sample'} disabled={resource.loading || resource.error === 'session' || resource.status === 'revoked'} onClick={resource.refresh}>
                <RefreshCw size={16} aria-hidden="true"/><span aria-hidden="true">{de ? 'Aktualisieren' : 'Refresh'}</span>
            </button>
        </div>
        {showMessagesFirst && messages}
        {hasFilters && <><fieldset className="windows-logs-filters" aria-describedby={`${filterId}-scope`}><legend className="sr-only">{de ? 'Stichprobe filtern' : 'Filter sample'}</legend>
            <select ref={channelFilter} aria-label={de ? 'Kanal' : 'Channel'} value={filters.channel} onChange={event => update('channel', event.target.value)}><option value="">{de ? 'Alle Kanäle' : 'All channels'}</option><option>Application</option><option>System</option></select>
            <select aria-label={de ? 'Stufe' : 'Level'} value={filters.level} onChange={event => update('level', event.target.value)}><option value="">{de ? 'Alle Stufen' : 'All levels'}</option>{levels.slice(1).map((label, i) => <option key={i} value={i + 1}>{label}</option>)}<option value="unknown">{levels[0]}</option></select>
            <input aria-label="Provider" placeholder="Provider" type="search" autoComplete="off" spellCheck={false} maxLength={256} value={filters.provider} onChange={event => update('provider', event.target.value)}/>
            <input aria-label={de ? 'Ereignis-ID' : 'Event ID'} placeholder={de ? 'Ereignis-ID' : 'Event ID'} type="text" autoComplete="off" inputMode="numeric" maxLength={5} aria-invalid={!validId} aria-describedby={!validId ? `${filterId}-error` : undefined} value={filters.eventId} onChange={event => update('eventId', event.target.value)}/>
            {Object.values(filters).some(Boolean) && <button type="button" className="button small" onClick={() => { clear(); channelFilter.current?.focus(); }}>{de ? 'Filter zurücksetzen' : 'Reset filters'}</button>}
            {events && rows.length > 0 && contentAccess?.admin && (canSelect || bulk) && <button type="button" className="text-button windows-log-bulk" aria-pressed={bulk} disabled={activeContent} onClick={() => { setBulk(!bulk); clearSelection(); }}>{de ? 'Mehrere auswählen' : 'Select multiple'}</button>}
        </fieldset>
        <p id={`${filterId}-scope`} className="sr-only">{de ? 'Provider: wörtlicher Teiltext. Ereignis-ID: exakter Wert. Neueste Ereignisse zuerst.' : 'Provider: literal text match. Event ID: exact value. Newest event time first.'}</p>
        {!validId && <p id={`${filterId}-error`} role="alert">{de ? 'Ereignis-ID von 0 bis 65535 eingeben.' : 'Enter an event ID from 0 to 65535.'}</p>}</>}
        <p id={`${filterId}-read-notice`} className="sr-only">{de ? 'Meldungen können sensible Daten enthalten.' : 'Messages may contain sensitive data.'}</p>
        <div className="windows-log-workspace" data-message-open={Boolean(viewerTarget)}>
        <div className="windows-log-list">
        {events && (rows.length === 0 ? <p className="windows-inventory-empty">{emptySampleMessage(events.channels, de)}</p> : <>
            <div className="windows-inventory-table-wrap"><table className="windows-inventory-table"><caption className="sr-only">{de ? 'Gefilterte Ereigniskopf-Stichprobe' : 'Filtered event-header sample'}</caption><thead><tr>{showActions && <th scope="col">{actionHeading}</th>}{columns.map(label => <th scope="col" key={label}>{label}</th>)}</tr></thead><tbody>{rows.slice(index * PAGE_SIZE, (index + 1) * PAGE_SIZE).map(row => {
                const isOpen = Boolean(viewerTarget && sameSelectedEvent(viewerTarget, row));
                return <tr key={`${row.channel}:${row.recordId}`} id={`${filterId}-row-${row.channel}-${row.recordId}`} tabIndex={-1} data-message-open={isOpen || undefined}>
                {showSelection && <td data-label={de ? 'Auswahl' : 'Select'}><input type="checkbox" aria-label={`${de ? 'Auswählen' : 'Select'} ${row.channel} ${row.recordId}`} checked={selected.some(e => e.channel === row.channel && e.recordId === row.recordId)} disabled={!canSelect || !validSelectedEvent(row) || selected.length >= 16 && !selected.some(e => e.channel === row.channel && e.recordId === row.recordId)} onChange={() => toggle(row)}/></td>}
                {showActions && !showSelection && <td data-label={actionHeading}><button type="button" className="windows-log-read-button" aria-describedby={contentAccess?.admin ? `${filterId}-read-notice` : undefined} aria-expanded={isOpen} aria-controls={isOpen ? viewerId : undefined} aria-label={`${messageAction} · ${row.channel} ${row.recordId}`} disabled={activeContent || content.paused || content.busy === 'cancel' || !validSelectedEvent(row)} onClick={event => openMessage(row, event.currentTarget)}>{contentAccess?.admin ? (de ? 'Öffnen' : 'Open') : 'Details'}<ChevronRight size={16} aria-hidden="true"/></button></td>}
                <td data-label={columns[0]}><time dateTime={row.timestamp}>{fullDate(row.timestamp)}</time></td><td data-label={columns[1]}>{row.channel}</td><td data-label={columns[2]}><span className="windows-log-level" data-level={row.level}>{levels[row.level] ?? levels[0]} ({row.level})</span></td><td data-label={columns[3]}>{row.provider}</td><td data-label={columns[4]}>{row.eventId}{isUpdateInstallationFailure(row) && <> · {de ? 'Update-Installation fehlgeschlagen' : 'Update installation failed'}</>}</td><td data-label={columns[5]}>{row.recordId}</td>
            </tr>; })}</tbody></table></div>
        </>)}
        <nav className="windows-logs-pages" hidden={!hasFilters || !resource.loading && rows.length === 0} aria-label={de ? 'Stichprobenseiten' : 'Sample pages'}>
            <button type="button" className="button small" disabled={!resource.loading && !canPrevious} aria-disabled={!canPrevious} onClick={() => { if (canPrevious && events) setPage({ generation: events.generationId, index: index - 1 }); }}>{de ? 'Zurück' : 'Previous'}</button>
            <span aria-live="polite">{resource.loading ? (de ? 'Stichprobe wird geprüft …' : 'Checking sample…') : de ? `Seite ${index + 1} von ${pageCount} · ${rows.length} passende Köpfe` : `Page ${index + 1} of ${pageCount} · ${rows.length} matching headers`}</span>
            <button type="button" className="button small" disabled={!resource.loading && !canNext} aria-disabled={!canNext} onClick={() => { if (canNext && events) setPage({ generation: events.generationId, index: index + 1 }); }}>{de ? 'Weiter' : 'Next'}</button>
        </nav>
        </div>
        {viewerTarget && messages}
        </div>
        {!showMessagesFirst && !viewerTarget && messages}
        <details className="windows-inventory-scope"><summary>{de ? 'Quelle und Grenzen' : 'Source and limits'}</summary>
            {events && <><p className="windows-logs-boundary">{de ? 'Bis zu 16 gemeldete Ereignisse je Kanal.' : 'Up to 16 reported headers per channel. Filters and pages do not retrieve older events.'}</p>
                <ul className="windows-logs-channels" aria-label={de ? 'Kanalstatus' : 'Channel status'}>{events.channels.map(channel => <li key={channel.channel}>
                    <strong>{channel.channel}</strong><span>{de ? `${channel.rows.length} Ereignisse (${qualities[channel.quality]})` : `${qualities[channel.quality]} · ${channel.rows.length} sample headers`}</span>
                    {(channel.quality === 'denied' || channel.quality === 'unavailable') && <span>{de ? 'Keine auswertbare Beobachtung.' : 'No usable observation.'}</span>}
                    {channel.truncated && <span>{de ? 'Weitere Ereignisse fehlen.' : 'More events are omitted.'}</span>}
                    {channel.quality === 'partial' && <span>{de ? 'Quellabfrage unvollständig.' : 'Source read incomplete.'}</span>}
                </li>)}</ul></>}
            <p>{de ? 'Aktualisieren prüft die letzte Application-/System-Meldung. Ereignisse können älter als ihre Erfassung sein. Die Stichprobe erlaubt keine Bewertung des Gesamtzustands.' : 'Refresh checks the last Application/System report. Events can predate their capture. The sample does not assess overall health.'}</p>
            {contentAccess && <p>{de ? 'Meldungstexte können sensible Daten enthalten und brauchen eine lokale Inhaltsfreigabe und eine Administratorsitzung. Bis zu 16 Texte, jeweils 16 KiB, insgesamt 64 KiB. Das Zeitfenster bleibt unverändert. Kein XML, Security-Protokoll oder KI-Export.' : 'Messages can contain sensitive data and require a local content grant and an administrator session. Up to 16 messages, 16 KiB each and 64 KiB total. The original window stays fixed. No XML, Security log or AI export.'}</p>}
        </details>
    </section>;
}
