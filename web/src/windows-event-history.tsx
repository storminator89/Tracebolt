import { useEffect, useId, useRef, useState } from 'react';
import { ChevronRight, FileText, LoaderCircle, Search } from 'lucide-react';
import { useLocale } from './i18n';
import { fullDate } from './utils';
import { useWindowsEventHistory } from './windows-event-history-resource';
import type { EventHistoryFailure } from './windows-event-history-resource';
import { validHistorySearch } from './windows-event-history-types';
import type { EventHistoryReport, HistorySearch, SelectedEvent } from './windows-event-history-types';
import './windows-event-history.css';

const utcInput = (ms: number) => new Date(ms).toISOString().slice(0, 16);
const historyRanges = [
    { hours: 1, en: 'Last hour', de: 'Letzte Stunde' },
    { hours: 24, en: 'Last 24 hours', de: 'Letzte 24 Std.' },
    { hours: 168, en: 'Last 7 days', de: 'Letzte 7 Tage' },
] as const;
const historyFailure: Record<EventHistoryFailure, [string, string]> = {
    invalid: ['The manager response could not be verified.', 'Die Antwort des Managers konnte nicht bestätigt werden.'],
    session: ['The administrator session ended. Sign in again.', 'Die Administratorsitzung ist beendet. Erneut anmelden.'],
    unavailable: ['The history status is unavailable. Check status again.', 'Der Verlaufsstatus ist nicht verfügbar. Status erneut prüfen.'],
    timeout: ['The request timed out. Check status before continuing.', 'Die Anfrage hat das Zeitlimit erreicht. Prüfe den Status, bevor du fortfährst.'],
    uncertain: ['The request outcome is uncertain. Check status before continuing.', 'Das Ergebnis der Anfrage ist unklar. Prüfe den Status, bevor du fortfährst.'],
    conflict: ['The request or permission changed. Check status again.', 'Die Anfrage oder Freigabe hat sich geändert. Status erneut prüfen.'],
    clock: ['The time reference changed. Private results were cleared.', 'Die Zeitreferenz hat sich geändert. Private Ergebnisse wurden verworfen.'],
    expired: ['The original request window expired.', 'Das ursprüngliche Zeitfenster ist abgelaufen.'],
};

const historySourceReasons: Record<string, [string, string]> = {
    'context canceled': ['Source read canceled', 'Quellenabruf abgebrochen'],
    'context deadline exceeded': ['Time budget reached', 'Zeitbudget erreicht'],
    windows_event_history_unsupported_platform: ['Windows event source unsupported', 'Windows-Ereignisquelle wird nicht unterstützt'],
    windows_event_history_access_denied: ['Access denied', 'Zugriff verweigert'],
    windows_event_history_source_unavailable: ['Windows event source unavailable', 'Windows-Ereignisquelle nicht verfügbar'],
    windows_event_history_read_failed: ['Source read failed', 'Quellenabruf fehlgeschlagen'],
    windows_event_history_invalid_metadata: ['Event metadata could not be verified', 'Ereignisdaten konnten nicht geprüft werden'],
    windows_event_history_metadata_buffer_limit: ['Event metadata exceeded the read limit', 'Ereignisdaten überschreiten die Erfassungsgrenze'],
    windows_event_history_result_limit: ['Row/byte limit', 'Zeilen-/Bytegrenze'],
};
const historyEndpointReasons = {
    disabled: ['Local permission for this history read is disabled.', 'Die lokale Freigabe für diesen Verlaufsabruf ist deaktiviert.'],
    denied: ['Windows denied access to this query.', 'Windows hat den Zugriff auf diese Abfrage verweigert.'],
    reader_unavailable: ['Windows could not complete this event read.', 'Windows konnte diese Abfrage nicht vollständig lesen.'],
    budget_exhausted: ['Time budget reached. No automatic reread.', 'Zeitbudget erreicht. Keine automatische Wiederholung.'],
    result_lost: ['Result lost. No automatic reread.', 'Ergebnis verloren. Keine automatische Wiederholung.'],
    expired: ['Original request window expired.', 'Ursprüngliches Zeitfenster abgelaufen.'],
    canceled: ['Request ended.', 'Anfrage beendet.'],
} as const;

function unavailableMessage(reason: string | undefined, de: boolean): string {
    switch (reason) {
        case 'windows_event_content_access_denied':
            return de ? 'Windows hat dem Agenten den Zugriff auf diese Meldung verweigert.' : 'Windows denied the agent access to this message.';
        case 'windows_event_content_identity_mismatch':
            return de ? 'Der Ereigniseintrag hat sich seit der Suche geändert.' : 'The event record changed after the search.';
        case 'windows_event_content_record_not_found':
            return de ? 'Der Ereigniseintrag ist nicht mehr vorhanden.' : 'The event record is no longer available.';
        case 'windows_event_content_publisher_unavailable':
            return de ? 'Windows konnte die Vorlagen des Ereignisanbieters nicht laden.' : 'Windows could not load the event provider’s message templates.';
        case 'windows_event_content_message_unavailable':
            return de ? 'Windows konnte für dieses Ereignis keinen Meldungstext erzeugen.' : 'Windows could not format the message for this event.';
        case 'windows_event_content_invalid_data':
            return de ? 'Die Windows-Antwort konnte nicht verarbeitet werden.' : 'The Windows response could not be processed.';
        case 'windows_event_content_native_buffer_limit':
            return de ? 'Windows benötigt mehr Speicher für diese Meldung als erlaubt.' : 'Formatting this message requires more space than allowed.';
        case 'context deadline exceeded':
            return de ? 'Der Meldungsabruf hat das Zeitlimit erreicht.' : 'Reading this message reached the time limit.';
        default:
            return de ? 'Die Meldung konnte nicht gelesen werden.' : 'The message could not be read.';
    }
}

export function WindowsEventHistoryPanel({ deviceId, admin, insecure, sessionKey }: { deviceId: string; admin: boolean; insecure: boolean; sessionKey: string | null }) {
    const [locale] = useLocale(), de = locale === 'de', id = useId();
    const resource = useWindowsEventHistory(deviceId, admin, insecure, sessionKey);
    const qualityLabel = (quality: EventHistoryReport['quality']) => ({ observed: de ? 'Gelesen' : 'Read', bounded: de ? 'Gekürzt' : 'Truncated', partial: de ? 'Teilweise' : 'Partial', unavailable: de ? 'Nicht verfügbar' : 'Unavailable' })[quality];
    const levelLabels = de ? ['Keine Stufe', 'Kritisch', 'Fehler', 'Warnung', 'Information', 'Ausführlich'] : ['Not specified', 'Critical', 'Error', 'Warning', 'Information', 'Verbose'];
    const [channel, setChannel] = useState<'Application' | 'System'>('Application');
    const [start, setStart] = useState(() => utcInput(Date.now() - 86400000)), [end, setEnd] = useState(() => utcInput(Date.now()));
    const [rangeHours, setRangeHours] = useState<number | null>(24);
    const [level, setLevel] = useState(''), [eventId, setEventId] = useState('');
    const [plaintextSearch, setPlaintextSearch] = useState(false);
    const [plaintextMessage, setPlaintextMessage] = useState(false);
    const [pendingMessage, setPendingMessage] = useState<SelectedEvent | null>(null);
    const [filter, setFilter] = useState(''), [page, setPage] = useState(0);
    const messageHeading = useRef<HTMLHeadingElement>(null);
    const plaintextInput = useRef<HTMLInputElement>(null);
    const { messageTarget } = resource;
    useEffect(() => { setFilter(''); setPage(0); setPlaintextSearch(false); setPlaintextMessage(false); setPendingMessage(null); }, [resource.reset]);
    useEffect(() => { if (messageTarget) messageHeading.current?.focus(); }, [messageTarget]);
    useEffect(() => { if (pendingMessage) plaintextInput.current?.focus(); }, [pendingMessage]);
    const view = resource.view, report = resource.report, request = view?.request;
    const chooseRange = (hours: number) => {
        if (!view) return;
        const serverAt = Date.parse(view.serverNow);
        setStart(utcInput(serverAt - hours * 3600000));
        setEnd(utcInput(serverAt));
        setRangeHours(hours);
        setPlaintextSearch(false);
    };
    const endpointStatus = view?.endpointStatus;
    const readerFailure = endpointStatus && endpointStatus !== 'checking' ? historyEndpointReasons[endpointStatus][de ? 1 : 0] : null;
    const reading = request?.state === 'pending'
        ? (de ? 'Windows hat die Abfrage noch nicht abgeholt.' : 'Waiting for Windows to pick up the query.')
        : request?.state === 'claimed' ? (de ? 'Windows liest die Abfrage …' : 'Windows is reading this query…') : null;
    const active = Boolean(request && ['pending', 'claimed', 'accepted'].includes(request.state));
    const validDates = /^\d{4}-\d\d-\d\dT\d\d:\d\d$/.test(start) && /^\d{4}-\d\d-\d\dT\d\d:\d\d$/.test(end);
    const search: HistorySearch = { channel, start: `${start}:00Z`, end: `${end}:00Z`, ...(level !== '' ? { level: Number(level) } : {}), ...(eventId !== '' ? { eventId: Number(eventId) } : {}) };
    const valid = validDates && (eventId === '' || /^(0|[1-9]\d{0,4})$/.test(eventId)) && validHistorySearch(search, view?.serverNow ?? new Date().toISOString());
    const ready = Boolean(admin && view?.localStatus === 'enabled' && view.capability?.enabled && !resource.busy && !resource.uncertain && !resource.paused);
    const searchRows = report?.search ? report.events : [];
    const rows = searchRows.filter(row => `${row.event.provider} ${row.event.eventId} ${row.event.recordId}`.toLocaleLowerCase().includes(filter.toLocaleLowerCase()));
    const pages = Math.max(1, Math.ceil(rows.length / 10)), index = Math.min(page, pages - 1);
    const readable = ready && Boolean(report?.search && resource.requestOwned && request?.state === 'accepted' && request.receipt);
    const canClose = active || resource.uncertain || resource.busy === 'create' || resource.busy === 'query';
    const readMessage = (event: SelectedEvent) => {
        if (!readable) return;
        if (insecure) { setPendingMessage(event); setPlaintextMessage(false); }
        else void resource.messages([event], true, false);
    };
    const resultCount = report?.events.length ?? 0;
    const resultState = report?.search && ({
        observed: de ? `${resultCount} Ereignisse gefunden` : `${resultCount} events found`,
        bounded: de ? `${resultCount} Ereignisse · begrenzt` : `${resultCount} events · capped`,
        partial: de ? `${resultCount} Ereignisse · teilweise erfasst` : `${resultCount} events · partial`,
        unavailable: report.reason ? historySourceReasons[report.reason]?.[de ? 1 : 0] ?? qualityLabel(report.quality) : qualityLabel(report.quality),
    })[report.quality];
    const status = resource.failure ? historyFailure[resource.failure][de ? 1 : 0] : resource.paused ? (de ? 'Private Ansicht pausiert.' : 'Private view paused.') : !admin ? (de ? 'Administratorsitzung erforderlich.' : 'Administrator session required.')
        : resource.busy === 'create' ? (de ? 'Einmalige Anfrage wird erstellt …' : 'Creating one-time request…')
        : resource.busy === 'query' ? (de ? 'Ergebnis wird geladen …' : 'Loading result…')
        : resource.busy === 'cancel' ? (de ? 'Anfrage wird geschlossen …' : 'Closing request…')
        : resource.busy === 'status' && !view ? (de ? 'Status wird geprüft …' : 'Checking status…')
        : readerFailure && active ? readerFailure
        : view?.localStatus === 'disabled' ? (de ? 'Der Verlauf ist auf diesem Gerät deaktiviert.' : 'Event history is disabled on this device.')
        : view?.localStatus === 'unavailable' ? (de ? 'Für den Verlauf wurde keine lokale Freigabe gemeldet.' : 'No local permission has been reported for event history.')
        : view?.localStatus === 'stale' ? (de ? 'Das Gerät hat länger keinen Verlaufsstatus gesendet. Prüfe die Geräteverbindung.' : 'The device hasn’t reported its history status recently. Check its connection.')
        : view?.contentStatus === 'result_lost' ? (de ? 'Ergebnis verloren. Keine automatische Wiederholung.' : 'Result lost. No automatic reread.')
        : readerFailure || reading || resultState || (report ? qualityLabel(report.quality) : request?.state === 'expired' ? (de ? 'Ursprüngliches Zeitfenster abgelaufen.' : 'Original request window expired.') : request?.state === 'canceled' ? (de ? 'Anfrage beendet.' : 'Request ended.') : '');
    return <section className="windows-event-history" data-failure={resource.failure ?? undefined} aria-label={de ? 'Ältere Windows-Ereignisse' : 'Older Windows events'}>
        <div className="windows-inventory-section-header"><h2>{de ? 'Ältere Ereignisse suchen' : 'Search older events'}</h2><button type="button" className="button small" disabled={Boolean(resource.busy)} onClick={resource.refresh}>{de ? 'Status prüfen' : 'Check status'}</button></div>
        <form className="history-search" hidden={active || !ready} onSubmit={event => { event.preventDefault(); if (ready && !active && valid && (!insecure || plaintextSearch)) void resource.create(search, true, insecure); }}>
            <div className="history-ranges" role="group" aria-label={de ? 'Zeitraum wählen' : 'Choose a time range'}>
                {historyRanges.map(range => <button key={range.hours} type="button" className="button small" disabled={!ready || active} aria-pressed={rangeHours === range.hours} onClick={() => chooseRange(range.hours)}>{de ? range.de : range.en}</button>)}
            </div>
            <fieldset className="history-search-row" disabled={!ready || active}><legend className="sr-only">{de ? 'Suchkriterien' : 'Search criteria'}</legend>
                <label>{de ? 'Kanal' : 'Channel'}<select value={channel} onChange={e => { setChannel(e.target.value as 'Application' | 'System'); setPlaintextSearch(false); }}><option>Application</option><option>System</option></select></label>
                <label>{de ? 'Von (UTC)' : 'From (UTC)'}<input type="datetime-local" value={start} onChange={e => { setStart(e.target.value); setRangeHours(null); setPlaintextSearch(false); }}/></label>
                <label>{de ? 'Bis (UTC)' : 'Until (UTC)'}<input type="datetime-local" value={end} onChange={e => { setEnd(e.target.value); setRangeHours(null); setPlaintextSearch(false); }}/></label>
                <label>{de ? 'Stufe' : 'Level'}<select value={level} onChange={e => { setLevel(e.target.value); setPlaintextSearch(false); }}><option value="">{de ? 'Alle' : 'Any'}</option>{[0, 1, 2, 3, 4, 5].map(n => <option key={n} value={n}>{levelLabels[n]}</option>)}</select></label>
                <label>{de ? 'Ereignis-ID' : 'Event ID'}<input inputMode="numeric" maxLength={5} value={eventId} onChange={e => { setEventId(e.target.value); setPlaintextSearch(false); }} placeholder="0–65535"/></label>
            </fieldset>
            <div className="history-consent">
                <p className="sr-only" id={`${id}-search-notice`}>{de ? 'Die Suche liest dieses Zeitfenster einmalig für deine private Sitzung.' : 'Search reads this time window once for your private session.'}</p>
                {insecure && <label><input type="checkbox" checked={plaintextSearch} disabled={!ready || active} onChange={e => setPlaintextSearch(e.target.checked)}/>{de ? 'Ich bestätige die unverschlüsselte Übertragung für diese Suche.' : 'I acknowledge plaintext transmission for this search.'}</label>}
                <button type="submit" className="button primary" aria-describedby={`${id}-search-notice`} disabled={!ready || active || !valid || insecure && !plaintextSearch}><Search size={15} aria-hidden="true"/>{de ? 'Einmal suchen' : 'Search once'}</button>
            </div>
            {!valid && !active && <p role="alert">{de ? 'Gültigen UTC-Zeitraum (max. 7 Tage innerhalb der letzten 30 Tage) und numerische Filter wählen.' : 'Choose a valid UTC window (up to 7 days within the last 30 days) and numeric filters.'}</p>}
        </form>
        {!messageTarget && (status || canClose) && <div className="history-status"><p role="status">{status}</p>{canClose && <button type="button" className="button small" onClick={resource.cancel}>{de ? 'Schließen / neue Suche' : 'Close / new search'}</button>}</div>}
        {report?.search && <>
            {searchRows.length > 0 && <div className="history-result-tools"><label htmlFor={`${id}-filter`}>{de ? 'Erfasste Ereignisse filtern' : 'Filter captured headers'}</label><input id={`${id}-filter`} type="search" value={filter} autoComplete="off" maxLength={256} onChange={e => { setFilter(e.target.value); setPage(0); }}/>{filter && <span>{rows.length} / {searchRows.length}</span>}</div>}
            {rows.length > 0 && <p id={`${id}-message-notice`} className="history-read-notice">{de ? 'Meldungen können sensible Daten enthalten.' : 'Messages can contain sensitive data.'}</p>}
            {rows.length === 0 ? report.quality !== 'unavailable' && <p>{report.complete && searchRows.length === 0 ? (de ? 'Keine passenden Datensätze in dieser Abfrage.' : 'No matching records in this query.') : searchRows.length === 0 ? (de ? 'Keine verwertbaren Ereignisse erfasst.' : 'No usable headers captured.') : (de ? 'Keine erfassten Ereignisse passen zum Filter.' : 'No captured headers match the filter.')}</p> : <ul className="history-event-list" aria-label={de ? 'Suchergebnisse' : 'Search results'}>
                {rows.slice(index * 10, (index + 1) * 10).map(({ event }) => <li key={event.recordId}>
                    <button type="button" className="history-event-row" aria-describedby={`${id}-event-${event.recordId} ${id}-time-${event.recordId} ${id}-message-notice`} aria-label={`${de ? 'Meldung öffnen' : 'Open message'} · ${event.channel} ${event.recordId}`} disabled={!readable} onClick={() => readMessage(event)}>
                        <span className="history-event-summary" id={`${id}-event-${event.recordId}`}><strong>{event.provider}</strong><span>{event.channel} · {de ? 'Ereignis' : 'Event'} {event.eventId} · {levelLabels[event.level] ?? event.level}</span></span>
                        <time dateTime={event.timestamp} id={`${id}-time-${event.recordId}`}>{fullDate(event.timestamp)}</time>
                        <span className="history-event-open" aria-hidden="true">{de ? 'Öffnen' : 'Open'}<ChevronRight size={16}/></span>
                    </button>
                </li>)}
            </ul>}
            {pages > 1 && <nav className="windows-logs-pages" aria-label={de ? 'Erfasste Seiten' : 'Captured pages'}><button className="button small" disabled={index === 0} onClick={() => setPage(index - 1)}>{de ? 'Zurück' : 'Previous'}</button><span>{index + 1} / {pages}</span><button className="button small" disabled={index + 1 >= pages} onClick={() => setPage(index + 1)}>{de ? 'Weiter' : 'Next'}</button></nav>}
            {insecure && pendingMessage && <div className="history-message-action" role="group" aria-label={de ? 'HTTP-Meldung lesen' : 'Read message over HTTP'}>
                <div><strong>{pendingMessage.provider} · {pendingMessage.channel} {pendingMessage.recordId}</strong><label><input ref={plaintextInput} type="checkbox" checked={plaintextMessage} onChange={e => setPlaintextMessage(e.target.checked)}/>{de ? 'Ich bestätige die unverschlüsselte Übertragung dieser Meldung.' : 'I acknowledge plaintext transmission of this message.'}</label></div>
                <button type="button" className="button primary" disabled={!readable || !plaintextMessage} onClick={() => void resource.messages([pendingMessage], true, true)}>{de ? 'Meldung über HTTP lesen' : 'Read message over HTTP'}</button>
            </div>}
        </>}
        {messageTarget && <section className="history-messages windows-event-viewer" aria-labelledby={`${id}-message-heading`} onKeyDown={event => {
            if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); resource.cancel(); }
        }}>
            <div className="windows-inventory-section-header"><h3 id={`${id}-message-heading`} tabIndex={-1} ref={messageHeading}><FileText size={17} aria-hidden="true"/>{de ? 'Ereignismeldung' : 'Event message'}</h3><button type="button" className="button small" onClick={resource.cancel}>{de ? 'Schließen / neue Suche' : 'Close / new search'}</button></div>
            <div className="windows-event-direct-target"><strong>{messageTarget.provider}</strong><span>{messageTarget.channel} · {de ? 'Ereignis' : 'Event'} {messageTarget.eventId}</span><time dateTime={messageTarget.timestamp}>{fullDate(messageTarget.timestamp)}</time></div>
            {!report && <p className="windows-event-viewer-progress" role="status">{!resource.failure && !readerFailure && (reading || resource.busy === 'create' || resource.busy === 'query') && <LoaderCircle size={16} aria-hidden="true"/>}{status}</p>}
            {report && !report.search && report.events.map(row => <article key={`${row.event.channel}:${row.event.recordId}`}>
            {row.quality === 'unavailable' ? <p role="status">{unavailableMessage(row.reason, de)}</p> : <>
                <pre tabIndex={0} className="windows-event-message" aria-label={de ? 'Meldungstext' : 'Message text'}>{row.message || (de ? '(Leere formatierte Nachricht)' : '(Empty formatted message)')}</pre>
                {row.truncated && <p>{de ? 'Nachricht gekürzt.' : 'Message truncated.'}</p>}
            </>}
        </article>)}</section>}
        <details className="windows-inventory-scope"><summary>{de ? 'Quelle und Grenzen' : 'Source and limits'}</summary>
            {report && <p>{de ? 'Erfasst am' : 'Captured'} <time dateTime={report.collectedAt}>{fullDate(report.collectedAt)}</time> · {de ? 'Privat bis' : 'Private until'} <time dateTime={resource.resultExpiresAt ?? request!.description.expiresAt}>{fullDate(resource.resultExpiresAt ?? request!.description.expiresAt)}</time>{report.reason && report.quality !== 'unavailable' && <span> · {historySourceReasons[report.reason]?.[de ? 1 : 0] ?? (de ? 'Quellenabruf unvollständig' : 'Source read incomplete')}</span>}</p>}
            <p>{de ? 'Bis zu 7 Tage aus den letzten 30 Tagen, maximal 100 Ereignisse pro Suche. Löschen oder Überschreiben kann Lücken verursachen.' : 'Search up to 7 days within the last 30 days, with at most 100 events per search. Clearing or overwriting can cause gaps.'}</p>
            <p>{de ? 'Pro Suche lässt sich eine Meldung öffnen. Sie bleibt privat und verfällt mit der ursprünglichen 15-Minuten-Anfrage.' : 'Open one message per search. It stays private and expires with the original 15-minute request.'}</p>
        </details>
    </section>;
}
