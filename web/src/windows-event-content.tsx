import { useEffect, useRef, useState } from 'react';
import { FileText, LoaderCircle } from 'lucide-react';
import { useLocale } from './i18n';
import { fullDate } from './utils';
import type { WindowsEventContentResource } from './windows-event-content-resource';
import type { SelectedEvent } from './windows-event-content-types';
import type { WindowsEvents } from './windows-events-types';
import './windows-event-content.css';

const reasons: Record<string, [string, string]> = {
    windows_event_content_record_not_found: ['Selected record is missing. It may have been removed since the header capture.', 'Der ausgewählte Datensatz fehlt. Er wurde möglicherweise seit der Kopferfassung entfernt.'],
    windows_event_content_identity_mismatch: ['Record identity changed. No message was released.', 'Die Datensatzidentität hat sich geändert. Keine Nachricht wurde freigegeben.'],
    windows_event_content_access_denied: ['Access to the selected record or publisher was denied.', 'Zugriff auf den ausgewählten Datensatz oder Publisher verweigert.'],
    windows_event_content_publisher_unavailable: ['Publisher resources are unavailable.', 'Publisher-Ressourcen sind nicht verfügbar.'],
    windows_event_content_message_unavailable: ['The publisher could not format this message.', 'Der Publisher konnte diese Nachricht nicht formatieren.'],
    windows_event_content_source_unavailable: ['The local event source is unavailable.', 'Die lokale Ereignisquelle ist nicht verfügbar.'],
    windows_event_content_unsupported_platform: ['Event messages are unsupported on this endpoint.', 'Ereignisnachrichten werden auf diesem Endpunkt nicht unterstützt.'],
    windows_event_content_invalid_data: ['Source metadata could not be verified.', 'Quellmetadaten konnten nicht geprüft werden.'],
    windows_event_content_native_buffer_limit: ['The native formatting buffer limit was reached.', 'Die Puffergrenze der nativen Formatierung wurde erreicht.'],
    windows_event_content_read_failed: ['The selected message could not be read.', 'Die ausgewählte Nachricht konnte nicht gelesen werden.'],
    windows_event_content_message_limit: ['Message shortened at the 16 KiB limit.', 'Nachricht an der Grenze von 16 KiB gekürzt.'],
    windows_event_content_total_limit: ['The 64 KiB total message limit was reached.', 'Die Gesamtgrenze von 64 KiB für Nachrichten wurde erreicht.'],
    'context canceled': ['Capture was canceled.', 'Erfassung abgebrochen.'], 'context deadline exceeded': ['The cooperative collection budget was exhausted.', 'Das kooperative Zeitbudget für die Erfassung wurde aufgebraucht.'],
};
const failures = {
    invalid: ['The response was inconsistent. No event messages are displayed.', 'Die Antwort war widersprüchlich. Es werden keine Ereignisnachrichten angezeigt.'],
    session: ['Administrative session ended or access was denied. Sign in again.', 'Die administrative Sitzung ist beendet oder der Zugriff wurde verweigert. Erneut anmelden.'],
    unavailable: ['Event messages are unavailable. Check status to try again.', 'Ereignisnachrichten sind nicht verfügbar. Status erneut prüfen.'],
    'status-unavailable': ['Event message status is unavailable. Check status to try again.', 'Der Status für Meldungstexte ist nicht verfügbar. Status erneut prüfen.'],
    timeout: ['The request timed out. Private content has been discarded.', 'Die Anfrage hat das Zeitlimit erreicht. Private Inhalte wurden verworfen.'],
    uncertain: ['The request outcome is uncertain. Checking status; the create request will not be sent again. Cancellation may still need verification.', 'Das Ergebnis der Anfrage ist ungewiss. Der Status wird geprüft; die Erstellung wird nicht erneut gesendet. Ein Abbruch muss möglicherweise noch bestätigt werden.'],
    conflict: ['The selected sample, grant or request changed. Review a new selection.', 'Die ausgewählte Stichprobe, Freigabe oder Anfrage hat sich geändert. Eine neue Auswahl prüfen.'],
    clock: ['The time reference changed. Private content has been discarded.', 'Die Zeitreferenz hat sich geändert. Private Inhalte wurden verworfen.'],
    expired: ['The original content window expired. The messages and selection have been discarded.', 'Das ursprüngliche Inhaltsfenster ist abgelaufen. Nachrichten und Auswahl wurden verworfen.'],
};
const endpointMessages = {
    checking: ['Windows is checking this request.', 'Windows prüft diese Anfrage.'],
    disabled: ['Local permission to read messages is disabled.', 'Die lokale Freigabe für Meldungstexte ist deaktiviert.'],
    denied: ['Windows denied access to this message.', 'Windows hat den Zugriff auf diese Meldung verweigert.'],
    reader_unavailable: ['Windows could not complete the message read.', 'Windows konnte die Meldung nicht vollständig lesen.'],
    result_lost: ['The result is no longer available.', 'Das Ergebnis ist nicht mehr verfügbar.'],
    expired: ['The request expired on the device.', 'Die Anfrage ist auf dem Gerät abgelaufen.'],
    canceled: ['The request was canceled on the device.', 'Die Anfrage wurde auf dem Gerät abgebrochen.'],
} as const;
const requestProgress = {
    create: ['Creating one-time request…', 'Einmalige Anfrage wird erstellt …'],
    query: ['Loading bounded result…', 'Begrenztes Ergebnis wird geladen …'],
    cancel: ['Checking cancellation…', 'Abbruch wird geprüft …'],
    status: ['Checking content status…', 'Inhaltsstatus wird geprüft …'],
} as const;

export function WindowsEventContentPanel({ id, resource, selected, headers, activeRequest, admin, insecure, bulk, directTarget, directReview, inspection, clearSelection, returnToEvent, onOpenHistory }: {
    id: string;
    resource: WindowsEventContentResource; selected: SelectedEvent[]; headers: WindowsEvents | null; activeRequest: boolean; admin: boolean; insecure: boolean;
    bulk: boolean; directTarget?: SelectedEvent | null; directReview: boolean;
    inspection?: { read?: () => void; refresh: () => void; checking: boolean };
    clearSelection: () => void; returnToEvent: () => void; onOpenHistory: () => void;
}) {
    const [locale] = useLocale(), de = locale === 'de';
    const [bulkReview, setBulkReview] = useState(false), [acknowledgedSelection, setAcknowledgedSelection] = useState(''), [plaintextSelection, setPlaintextSelection] = useState(''), [search, setSearch] = useState('');
    const selectionKey = JSON.stringify(selected);
    const review = directReview || bulk && bulkReview && selected.length > 0;
    const acknowledge = directReview || acknowledgedSelection === selectionKey, plaintext = plaintextSelection === selectionKey;
    const heading = useRef<HTMLHeadingElement>(null);
    const plaintextInput = useRef<HTMLInputElement>(null);
    useEffect(() => {
        if (!directTarget || !heading.current) return;
        const title = heading.current;
        const viewer = title.closest('.windows-event-viewer');
        title.focus({ preventScroll: true });
        if (viewer && getComputedStyle(viewer).position !== 'sticky') viewer.scrollIntoView?.({ block: 'start' });
    }, [directTarget]);
    useEffect(() => { if (directReview) plaintextInput.current?.focus(); }, [directReview, selectionKey]);
    const v = resource.view, r = v?.request;
    const open = activeRequest;
    const direct = !bulk && (directTarget || resource.report?.events[0]?.event);
    const eligible = admin && v?.configured && v.localStatus === 'enabled' && v.capability?.enabled && v.headers && headers && v.headers.generationId === headers.generationId && v.headers.collectedAt === headers.collectedAt;
    const canReview = Boolean(eligible && selected.length && !resource.busy && !resource.uncertain && !open);
    const canClose = open || resource.busy === 'create' || resource.busy === 'query' || resource.uncertain;
    const endpointStatus = v?.endpointStatus;
    const lost = v?.contentStatus === 'result_lost';
    const finished = Boolean(resource.report || lost || endpointStatus && endpointStatus !== 'checking');
    const requestStatus = r?.state === 'pending'
        ? (de ? 'Windows hat die Anfrage noch nicht abgeholt.' : 'Waiting for Windows to pick up the request.')
        : r?.state === 'claimed' ? (de ? 'Windows liest die ausgewählte Meldung …' : 'Windows is reading the selected message…')
            : null;
    const historyAlternative = v?.localStatus === 'unavailable' || v?.localStatus === 'disabled';
    const rowState = (quality: string) => ({ observed: de ? 'Vollständig für diese Auswahl' : 'Complete for this selection', bounded: de ? 'Gekürzt / begrenzt' : 'Truncated / bounded', partial: de ? 'Teilweise verfügbar' : 'Partially available', unavailable: de ? 'Nicht verfügbar' : 'Unavailable' }[quality]);
    const dismiss = () => { if (directReview) clearSelection(); setBulkReview(false); setAcknowledgedSelection(''); setPlaintextSelection(''); };
    const close = () => { if (direct) returnToEvent(); dismiss(); clearSelection(); if (!inspection) resource.cancel(); };
    const progress = resource.busy && resource.busy !== 'status' ? requestProgress[resource.busy][de ? 1 : 0] : null;
    const directPhase = resource.failure || resource.uncertain || resource.report ? null : progress
        ?? (lost ? endpointMessages.result_lost[de ? 1 : 0] : endpointStatus ? endpointMessages[endpointStatus][de ? 1 : 0] : requestStatus);
    const inspectionStatus = !admin ? (de ? 'Meldungstexte sind mit einer Administratorsitzung verfügbar.' : 'Sign in as an administrator to read message text.')
        : inspection?.checking ? (de ? 'Abrufstatus wird geprüft …' : 'Checking message availability…')
        : inspection?.read ? (de ? 'Meldung kann abgerufen werden.' : 'The message is ready to read.')
        : v?.localStatus === 'stale' ? (de ? 'Das Gerät hat länger keinen Meldungsstatus gesendet. Prüfe die Geräteverbindung.' : 'The device hasn’t reported its message status recently. Check its connection.')
        : v?.localStatus === 'disabled' ? (de ? 'Der Meldungsabruf ist auf diesem Gerät deaktiviert.' : 'Message reads are disabled on this device.')
        : v?.localStatus === 'unavailable' ? (de ? 'Für dieses Gerät fehlt die lokale Freigabe zum Lesen von Meldungen.' : 'No local permission to read messages has been confirmed for this device.')
        : v?.localStatus === 'enabled' ? (de ? 'Für diese Stichprobe fehlt eine aktuelle Abrufbestätigung.' : 'Message access has not been confirmed for this sample.')
        : (de ? 'Abrufstatus nicht verfügbar. Prüfe die Verbindung des Geräts und aktualisiere den Status.' : 'Message access status is unavailable. Check the device connection and refresh the status.');
    const rows = resource.report?.events.filter(row => `${row.event.channel}\n${row.event.recordId}\n${row.event.provider}\n${row.message}`.toLocaleLowerCase().includes(search.toLocaleLowerCase())) ?? [];
    return <section id={id} className={`windows-event-content${direct ? ' windows-event-viewer' : ''}`} aria-labelledby={`${id}-title`} onKeyDown={event => {
        if (direct && event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); close(); }
    }}>
        <div className="windows-inventory-section-header">
            <h2 id={`${id}-title`} ref={heading} tabIndex={-1}>{direct && <FileText size={17} aria-hidden="true"/>}{direct ? de ? 'Ereignismeldung' : 'Event message' : de ? 'Ausgewählte Ereignisnachrichten' : 'Selected event messages'}</h2>
            {direct ? <button type="button" className="button small" onClick={close}>{!finished && canClose ? de ? 'Abruf abbrechen' : 'Cancel read' : de ? 'Schließen' : 'Close'}</button>
                : admin && <button type="button" className="button small" disabled={Boolean(resource.busy) || resource.failure === 'session'} onClick={resource.refresh}>{de ? 'Inhaltsstatus prüfen' : 'Check content status'}</button>}
        </div>
        {direct && <div className="windows-event-direct-target"><strong>{direct.provider}</strong><span>{direct.channel} · {de ? 'Ereignis' : 'Event'} {direct.eventId} · {de ? 'Datensatz' : 'Record'} {direct.recordId}</span><time dateTime={direct.timestamp}>{fullDate(direct.timestamp)}</time></div>}
        {inspection ? <>
            <p role="status">{inspectionStatus}</p>
            {admin && <div className="windows-event-content-actions">
                {inspection.read ? <button type="button" className="button primary" onClick={inspection.read}>{de ? 'Meldung abrufen' : 'Read message'}</button>
                    : <button type="button" className="button small" disabled={inspection.checking} onClick={inspection.refresh}>{de ? 'Status aktualisieren' : 'Refresh status'}</button>}
                {historyAlternative && <button type="button" className="text-button" onClick={onOpenHistory}>{de ? 'Verlauf öffnen' : 'Open event history'}</button>}
            </div>}
        </> : <>
        {eligible && bulk && !selected.length && !open && <p>{de ? 'Ereignisse oben auswählen.' : 'Select events above.'}</p>}
        {!admin ? <p>{de ? 'Meldungstexte sind Administratoren vorbehalten.' : 'An administrator session is required to read messages.'}</p> : !eligible && !resource.busy && !resource.failure && !open && !resource.uncertain && !resource.paused && <div className="windows-event-content-availability">
            <p>{v?.localStatus === 'disabled'
                ? (de ? 'Meldungstexte dieser Stichprobe sind auf dem Gerät deaktiviert.' : 'Message text for this sample is disabled on the device.')
                : v?.localStatus === 'unavailable'
                    ? (de ? 'Für Meldungstexte dieser Stichprobe liegt keine bestätigte lokale Freigabe vor.' : 'No local permission is confirmed for message text from this sample.')
                    : v?.localStatus === 'stale'
                        ? (de ? 'Die gemeldete Freigabe ist veraltet.' : 'The reported permission is stale.')
                        : (de ? 'Für den Meldungsabruf fehlt eine passende aktuelle Stichprobe.' : 'A matching current sample is unavailable for message reads.')}</p>
            {historyAlternative && <button type="button" className="text-button" onClick={onOpenHistory}>{de ? 'Meldung im Verlauf suchen' : 'Find message in history'}</button>}
        </div>}
        {(review || resource.report && !direct) && <p className="windows-event-content-warning">{de ? 'Nachrichten können Zugangsdaten, personenbezogene Daten und andere Geheimnisse enthalten. Nur für den berechtigten Operator; nicht an KI-Anbieter senden oder exportieren. Inhalte bleiben nur im Arbeitsspeicher, höchstens bis 15 Minuten nach der ursprünglichen Anfrage.' : 'Messages may contain credentials, personal data and other secrets. Authorized operator only; do not send to AI providers or export. Content stays only in memory, at most until 15 minutes after the original request.'}</p>}
        {insecure && (review || resource.report) && <p className="windows-event-content-warning">{de ? 'HTTP-Test: Nachrichten werden im Klartext übertragen. Netzwerkbeobachter können Geheimnisse mitlesen. Signaturen verschlüsseln Inhalte nicht und authentifizieren keine Manager-Antworten. Produktion benötigt HTTPS.' : 'HTTP-test: messages travel in plaintext. Network observers can read secrets. Signatures do not encrypt content or authenticate manager responses. Production requires HTTPS.'}</p>}
        {resource.failure && <p role="alert">{failures[resource.failure][de ? 1 : 0]}</p>}
        {resource.uncertain && resource.failure !== 'uncertain' && <p role="status">{failures.uncertain[de ? 1 : 0]}</p>}
        {resource.paused && <p>{de ? 'Private Ansicht pausiert und geleert. Zum Fortfahren den Inhaltsstatus prüfen.' : 'Private view paused and cleared. Check content status to continue.'}</p>}
        {direct && directPhase && <p className="windows-event-viewer-progress" role="status">{!finished && <LoaderCircle size={16} aria-hidden="true"/>}{directPhase}</p>}
        {!direct && resource.busy && (resource.busy !== 'status' || !r) && <p role="status">{requestProgress[resource.busy][de ? 1 : 0]}</p>}
        {!direct && open && !r && <p role="status">{de ? 'Eine Anfrage für Meldungstexte ist noch offen.' : 'An event message request is still open.'}</p>}
        {r && !direct && <div className="windows-event-content-window"><p>{de ? 'Anfragestatus' : 'Request status'}: {({ pending: de ? 'Wartet auf Endpunkt' : 'Waiting for endpoint', claimed: de ? 'Einmalige Erfassung beansprucht' : 'One-time capture claimed', accepted: de ? 'Ergebnis angenommen' : 'Result accepted', canceled: de ? 'Abgebrochen' : 'Canceled', expired: de ? 'Abgelaufen' : 'Expired' })[r.state]}</p><p>{de ? 'Ursprüngliche Anfrage' : 'Original request'}: <time dateTime={r.description.createdAt}>{fullDate(r.description.createdAt)}</time> · {de ? 'Läuft ab' : 'Expires'}: <time dateTime={r.description.expiresAt}>{fullDate(r.description.expiresAt)}</time></p><p>{de ? 'Kopf erfasst' : 'Headers captured'}: <time dateTime={r.description.headerCollectedAt}>{fullDate(r.description.headerCollectedAt)}</time></p></div>}
        {!direct && endpointStatus && !lost && <p role="status">{endpointMessages[endpointStatus][de ? 1 : 0]}</p>}
        {!direct && lost && <p role="status">{de ? 'Das angenommene Ergebnis ist nicht mehr im Arbeitsspeicher verfügbar. Es wird nicht erneut gelesen und ist kein erfolgreiches leeres Ergebnis.' : 'The accepted result is no longer available in memory. It will not be read again and is not a successful empty result.'}</p>}
        {r?.state === 'accepted' && !resource.report && !resource.requestOwned && v?.contentStatus === 'available' && <p>{de ? 'Dieses Ergebnis gehört zu einer früheren Ansicht. Es wird hier nicht automatisch wieder geöffnet.' : 'This result belongs to an earlier view. It is not reopened automatically here.'}</p>}
        {!direct && (bulk && selected.length > 0 || canClose) && <div className="windows-event-content-actions">
            {bulk && selected.length > 0 && <><span aria-live="polite">{de ? `${selected.length} von höchstens 16 Ereignissen ausgewählt` : `${selected.length} of at most 16 headers selected`}</span><button type="button" className="button small" disabled={!canReview} onClick={() => { dismiss(); setBulkReview(true); }}>{de ? 'Auswahl prüfen' : 'Review selection'}</button></>}
            {bulk && selected.length > 0 && !open && !resource.busy && <button type="button" className="button small" onClick={() => { dismiss(); clearSelection(); }}>{de ? 'Auswahl löschen' : 'Clear selection'}</button>}
            {canClose && <button type="button" className="button small" onClick={close}>{de ? 'Abbrechen und Inhalte verwerfen' : 'Cancel and discard content'}</button>}
        </div>}
        {review && <fieldset className="windows-event-content-review" onKeyDown={event => { if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); dismiss(); } }}><legend>{de ? 'Genau diese Auswahl bestätigen' : 'Confirm this exact selection'}</legend>
            <ol>{selected.map(event => <li key={`${event.channel}:${event.recordId}`}><strong>{event.channel} · {event.recordId}</strong><span>{de ? 'Ereignis-ID' : 'Event ID'} {event.eventId} · {de ? 'Stufe' : 'Level'} {event.level} · {event.provider}</span><time dateTime={event.timestamp}>{event.timestamp}</time></li>)}</ol>
            {!directReview && <label><input type="checkbox" checked={acknowledge} onChange={event => setAcknowledgedSelection(event.target.checked ? selectionKey : '')} disabled={Boolean(resource.busy) || open}/>{de ? 'Ich bestätige die genaue Auswahl und die Risiken sensibler Nachrichteninhalte.' : 'I acknowledge this exact selection and the sensitive-message risks.'}</label>}
            {insecure && <label><input ref={plaintextInput} type="checkbox" checked={plaintext} onChange={event => setPlaintextSelection(event.target.checked ? selectionKey : '')} disabled={Boolean(resource.busy) || open}/>{de ? 'Ich bestätige die Klartextübertragung dieser Nachrichten im HTTP-Test.' : 'I acknowledge plaintext transmission of these messages in HTTP-test.'}</label>}
            <div className="windows-event-content-actions"><button type="button" className="button primary" disabled={!canReview || !acknowledge || insecure && !plaintext} onClick={() => { if (headers) { void resource.create(selected, headers, acknowledge, plaintext); dismiss(); } }}>{directReview ? de ? 'Meldung über HTTP lesen' : 'Read message over HTTP' : de ? 'Einmalig Nachrichten anfordern' : 'Request messages once'}</button><button type="button" className="button small" onClick={dismiss}>{de ? 'Prüfung schließen' : 'Close review'}</button></div>
        </fieldset>}
        {resource.report && <div className={direct ? 'windows-event-content-result windows-event-direct-result' : 'windows-event-content-result'}>
            {!direct && <><h3>{rowState(resource.report.quality)}</h3>{resource.resultExpiresAt && <p>{de ? 'Sichtbar bis spätestens' : 'Visible until at most'}: <time dateTime={resource.resultExpiresAt}>{fullDate(resource.resultExpiresAt)}</time></p>}
                <p>{de ? 'Nachrichten erfasst' : 'Messages captured'}: <time dateTime={resource.report.collectedAt}>{fullDate(resource.report.collectedAt)}</time> · {resource.report.events.length} {de ? 'ausgewählte Datensätze' : 'selected records'}</p></>}
            {bulk && <label>{de ? 'Nur erfasste Auswahl durchsuchen' : 'Search captured selection only'}<input type="search" autoComplete="off" spellCheck={false} maxLength={256} value={search} onChange={event => setSearch(event.target.value)}/></label>}
            {rows.length === 0 && <p>{de ? 'Keine erfasste Nachricht passt zu diesem Filter.' : 'No captured messages match this filter.'}</p>}
            {rows.map(row => <article key={`${row.event.channel}:${row.event.recordId}`}>
                {!direct && <><h4>{row.event.channel} · {row.event.recordId}</h4><p>{row.event.provider} · {de ? 'Ereignis-ID' : 'Event ID'} {row.event.eventId} · <time dateTime={row.event.timestamp}>{row.event.timestamp}</time></p></>}
                {(!direct || row.quality !== 'observed') && <p>{rowState(row.quality)}{row.reason ? ` · ${reasons[row.reason]?.[de ? 1 : 0] ?? ''}` : ''}</p>}
                {row.message ? <pre className="windows-event-message" tabIndex={0} aria-label={de ? 'Meldungstext' : 'Message text'}>{row.message}</pre> : row.quality === 'observed' ? <p>{de ? 'Erfolgreich formatierte, leere Nachricht.' : 'Successfully formatted empty message.'}</p> : null}
            </article>)}
            {direct && <p className="windows-event-direct-footnote">{de ? 'Private Ansicht' : 'Private view'}{resource.resultExpiresAt && <> · {de ? 'Sichtbar bis' : 'Visible until'} <time dateTime={resource.resultExpiresAt}>{fullDate(resource.resultExpiresAt)}</time></>}</p>}
        </div>}
        </>}
    </section>;
}
