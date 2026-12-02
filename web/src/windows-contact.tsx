import { Radio, RefreshCw } from 'lucide-react';
import { inventoryAge } from './complete-packages-types';
import { useLocale } from './i18n';
import type { Device } from './types';
import { windowsHealthBusyCopy } from './windows-health-policy-row';
import type { WindowsHealthEditorControl } from './windows-health-policy-row';
import { fullDate } from './utils';
import type { WindowsContactFailure, WindowsContactResource } from './windows-contact-resource';
import { windowsContactDeviceEligible, windowsContactStatus } from './windows-contact-types';
import './windows-contact.css';

const readFailure = {
    en: { session: 'Sign in again', authority: 'Device access unverified', timeout: 'Request timed out', clock: 'Time reference unverified', invalid: 'Invalid manager response', busy: windowsHealthBusyCopy.en, unavailable: 'Contact history unavailable' },
    de: { session: 'Erneut anmelden', authority: 'Gerätezugriff ungeprüft', timeout: 'Zeitüberschreitung', clock: 'Zeitbezug ungeprüft', invalid: 'Ungültige Manager-Antwort', busy: windowsHealthBusyCopy.de, unavailable: 'Meldungsverlauf nicht verfügbar' },
} satisfies Record<'en' | 'de', Record<WindowsContactFailure, string>>;

const copy = {
    en: { title: 'Accepted-contact history', scope: 'Manager-accepted Windows reports. Live reachability is not checked.', status: 'Current assessment', unknown: 'Unknown', recent: 'Recent report', pending: 'Report overdue · confirmation pending', overdue: 'Report overdue · incident open', receipt: 'Last report accepted', sequence: 'Sequence', evaluated: 'Evaluated by manager', never: 'No accepted report recorded.', checking: 'Checking…', openRecent: 'Recent report · incident still open', stillOpen: 'Incident still open', refreshing: 'Refreshing contact history…', noAuthority: 'Current device access could not be verified. Contact history is hidden.', refresh: 'Refresh contact history', history: 'Recent contact incidents', empty: 'No retained contact incidents.', open: 'Open', recovered: 'Recovered', opened: 'Opened', confirmed: 'Last confirmed overdue', incidentReceipt: 'Report accepted before opening', resolved: 'Recovered at', recoveryReceipt: 'Recovery report accepted', id: 'Incident ID', details: 'Contact rules & limits', rules: 'An accepted report more than 120 seconds old starts a pending period. After 60 seconds of continuous manager confirmation, an overdue-report incident opens. Reports at most 120 seconds old must remain recent for 60 seconds to recover. Interrupted evaluation resets these waiting periods.', limits: 'Unknown means the current assessment cannot be established. An unknown assessment does not close an existing incident. This history does not determine whether the endpoint is offline. No automatic notification, AI analysis or remediation is started.', retention: 'Up to 100 incidents are retained. Recovered incidents are kept for 30 days; open incidents remain until recovery. Original acceptance and evaluation times are shown separately.', stale: 'The current assessment needs a newer manager evaluation. Retained history is shown below.' },
    de: { title: 'Verlauf akzeptierter Meldungen', scope: 'Vom Manager akzeptierte Windows-Meldungen. Die aktuelle Erreichbarkeit wird nicht geprüft.', status: 'Aktuelle Bewertung', unknown: 'Unbekannt', recent: 'Aktuelle Meldung', pending: 'Meldung überfällig · Bestätigung ausstehend', overdue: 'Meldung überfällig · Vorfall offen', receipt: 'Letzte Meldung akzeptiert', sequence: 'Sequenz', evaluated: 'Vom Manager bewertet', never: 'Noch keine akzeptierte Meldung erfasst.', checking: 'Wird geprüft …', openRecent: 'Aktuelle Meldung · Vorfall weiter offen', stillOpen: 'Vorfall weiter offen', refreshing: 'Meldungsverlauf wird aktualisiert …', noAuthority: 'Die aktuelle Gerätefreigabe konnte nicht bestätigt werden. Der Meldungsverlauf ist ausgeblendet.', refresh: 'Meldungsverlauf aktualisieren', history: 'Letzte Kontaktvorfälle', empty: 'Keine gespeicherten Kontaktvorfälle.', open: 'Offen', recovered: 'Erholt', opened: 'Geöffnet', confirmed: 'Zuletzt als überfällig bestätigt', incidentReceipt: 'Vor Öffnung akzeptierte Meldung', resolved: 'Erholt am', recoveryReceipt: 'Erholungsmeldung akzeptiert', id: 'Vorfall-ID', details: 'Kontaktregeln & Grenzen', rules: 'Ist eine akzeptierte Meldung älter als 120 Sekunden, beginnt eine Wartezeit. Nach 60 Sekunden fortlaufender Bestätigung durch den Manager wird ein Vorfall wegen überfälliger Meldungen geöffnet. Für die Erholung müssen Meldungen 60 Sekunden lang höchstens 120 Sekunden alt bleiben. Eine unterbrochene Bewertung setzt diese Wartezeiten zurück.', limits: 'Unbekannt bedeutet, dass die aktuelle Bewertung nicht feststeht. Das schließt einen bestehenden Vorfall nicht. Dieser Verlauf stellt nicht fest, ob das Gerät offline ist. Es werden keine automatische Benachrichtigung, KI-Analyse oder Behebung gestartet.', retention: 'Bis zu 100 Vorfälle werden gespeichert. Erholte Vorfälle bleiben 30 Tage erhalten, offene bis zur Erholung. Ursprüngliche Annahme- und Bewertungszeiten werden getrennt angezeigt.', stale: 'Für die aktuelle Bewertung ist eine neuere Manager-Bewertung nötig. Der gespeicherte Verlauf wird unten angezeigt.' },
};
function Timestamp({ label, value }: { label: string; value: string }) { return <div><dt>{label}</dt><dd><time dateTime={value}>{fullDate(value)}</time></dd></div>; }
export function WindowsContactPanel({ device, resource, sessionKey, metadataReady, control, embedded = false }: { device: Device; resource: WindowsContactResource; sessionKey: string | null; metadataReady: boolean; control?: WindowsHealthEditorControl; embedded?: boolean }) {
    const [locale] = useLocale(), c = copy[locale], { elapsedMS } = resource;
    const candidate = resource.view;
    const authority = metadataReady && windowsContactDeviceEligible(device, device.id) && candidate?.deviceId === device.id && sessionKey && Number.isFinite(elapsedMS) && elapsedMS >= 0 && inventoryAge(sessionKey, candidate.serverNow) > elapsedMS && inventoryAge(candidate.certificateExpiresAt, candidate.serverNow) > elapsedMS && device.agentCertificate?.expiresAt && inventoryAge(device.agentCertificate.expiresAt, candidate.serverNow) > elapsedMS && inventoryAge(candidate.serverNow, device.agentCertificate.checkedAt) + elapsedMS >= 0 && inventoryAge(candidate.serverNow, device.agentCertificate.checkedAt) + elapsedMS <= 120000;
    const view = authority && !resource.error && !resource.loading ? candidate : null;
    const status = view ? windowsContactStatus(view, elapsedMS) : 'unknown';
    // The evaluator keeps an incident open while it confirms recovery. The
    // incident and the most recent receipt are different facts; local aging
    // must not assert a new overdue evaluation or manufacture a recovery.
    let assessment = c[status];
    if (status === 'overdue' && view?.lastAcceptedAt && view.evaluatedAt) {
        const receiptAge = inventoryAge(view.serverNow, view.lastAcceptedAt) + elapsedMS;
        if (receiptAge <= 120000) assessment = c.openRecent;
        else if (inventoryAge(view.evaluatedAt, view.lastAcceptedAt) <= 120000) assessment = c.stillOpen;
    }
    const failure = resource.error ? readFailure[locale][resource.error] : null;
    const noReceipt = view !== null && view.lastAcceptedAt === null && view.incidents.length === 0;
    const de = locale === 'de';
    if (control) return <section className="windows-health-contact-tile" aria-label={c.title} data-state={status}>
        <h3><Radio size={16} aria-hidden="true"/>{de ? 'Letzte Meldung' : 'Last report'}</h3>
        <strong>{resource.loading ? c.checking : failure ?? (!view ? readFailure[locale].authority : noReceipt ? c.never : assessment)}</strong>
        {view?.lastAcceptedAt && <time dateTime={view.lastAcceptedAt}>{fullDate(view.lastAcceptedAt)}</time>}
        <button type="button" className="text-button" aria-expanded={control.expanded} aria-controls={control.id} onClick={control.toggle}>{de ? 'Meldungsverlauf' : 'Report history'}</button>
    </section>;
    return <section className="windows-contact" aria-label={c.title}>
        <header><h2><Radio size={16} aria-hidden="true"/>{c.title}</h2>{!embedded && <button type="button" className="text-button" disabled={resource.loading || !metadataReady || !sessionKey || !windowsContactDeviceEligible(device, device.id) || resource.error === 'session'} onClick={resource.refresh}><RefreshCw size={14} aria-hidden="true"/>{c.refresh}</button>}</header>
        <div className="windows-contact-assessment" data-state={status}><span className="sr-only">{c.status}</span><strong>{assessment}</strong></div>
        {!view && <p role="status">{resource.loading ? c.refreshing : failure ?? c.noAuthority}</p>}
        {view && <>
            <dl className="windows-contact-times">{view.lastAcceptedAt ? <><Timestamp label={c.receipt} value={view.lastAcceptedAt}/><div><dt>{c.sequence}</dt><dd>{view.sequence}</dd></div></> : <div><dt>{c.receipt}</dt><dd>{noReceipt ? c.never : c.unknown}</dd></div>}{view.evaluatedAt && <Timestamp label={c.evaluated} value={view.evaluatedAt}/>}</dl>
            {status === 'unknown' && view.lastAcceptedAt && view.evaluatedAt && <p role="status">{c.stale}</p>}
            {view.incidents.length === 0 ? <p>{c.empty}</p> : <><h3>{c.history}</h3><ol className="windows-contact-incidents">{[...view.incidents].sort((a, b) => inventoryAge(b.openedAt, a.openedAt)).map(row => <li key={row.id}>
                <div className="windows-contact-incident-heading"><strong>{row.resolvedAt ? c.recovered : c.open}</strong><span>{c.id}: <code>{row.id}</code></span></div>
                <dl className="windows-contact-times"><Timestamp label={c.opened} value={row.openedAt}/><Timestamp label={c.confirmed} value={row.lastConfirmedAt}/><Timestamp label={c.incidentReceipt} value={row.lastAcceptedAt}/><div><dt>{c.sequence}</dt><dd>{row.sequence}</dd></div>{row.resolvedAt && <Timestamp label={c.resolved} value={row.resolvedAt}/>} {row.recoveryAcceptedAt && <><Timestamp label={c.recoveryReceipt} value={row.recoveryAcceptedAt}/><div><dt>{c.sequence}</dt><dd>{row.recoverySequence}</dd></div></>}</dl>
            </li>)}</ol></>}
        </>}
        <details className="windows-inventory-scope"><summary>{c.details}</summary><div className="windows-health-explanation"><p>{c.scope}</p><p>{c.rules}</p><p>{c.limits}</p><p>{c.retention}</p></div></details>
    </section>;
}
