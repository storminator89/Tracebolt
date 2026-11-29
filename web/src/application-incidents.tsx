import { useEffect, useId, useState } from 'react';
import { getProtectedRequestEpoch } from './api';
import { useOperator } from './auth';
import { useLocale } from './i18n';
import { useApplicationIncidents } from './application-incidents-resource';
import { incidentRequestId, incidentTime } from './application-incidents-types';
import type { ApplicationIncident, ApplicationIncidentsView, IncidentCheck, IncidentOperation, IncidentRequest } from './application-incidents-types';
import { fullDate } from './utils';
import './application-incidents.css';

const copy = {
    en: {
        workspaceTitle: 'Manager application incidents', workspaceScope: 'Independent, read-only HTTP/HTTPS, DNS and TCP incident history for this manager. Device filters, the Linux/Windows work queue, its refresh and episode comparison do not apply here. Reload this section separately. Monitoring and seen controls remain in Application checks.', retained: 'Retained incidents',
        title: 'Local application incidents', scope: 'Opt-in local incident metadata for selected existing manager checks. Retained for 30 days, up to 128 incidents; open incidents are preserved. No new probes, response content, destination addresses, external notifications or AI transmission. No uptime or continuous-coverage claim.',
        loading: 'Loading local incidents…', writing: 'Submitting this exact change…', refresh: 'Reload local incidents', unavailable: 'Local incidents unavailable. Reload to verify saved state.', session: 'Session ended. Sign in again.', interrupted: 'Private view cleared. Reload in the visible window.', clock: 'Local clock changed. Reload saved state.', confirmed: 'The manager confirmed this exact request.', snapshot: 'Saved snapshot as of', managed: 'Managed configuration', external: 'External startup configuration', source: 'Current source', revision: 'Revision', readOnly: 'Read only. Changes require the existing application-check administration permission.',
        disabled: 'Checks disabled. No incident evaluation is running. Retained incidents remain visible.', off: 'Local incident monitoring is disabled.', on: 'Local incident monitoring is enabled for the selected targets.', mismatch: 'The saved policy belongs to a previous configuration. It is not automatically applied to current targets. Review a new selection to opt in again.', clockUnreliable: 'Manager clock is unreliable. Current results remain unknown; original incident and seen times are preserved. No recovery is inferred.', empty: 'No retained incidents.', omitted: 'Earlier closed incidents were omitted by the retention or capacity limit.', targets: 'Targets in this configuration', threshold: 'Consecutive completed failures to open an incident', two: '2 failures', three: '3 failures', recoveryRule: 'Recovery always requires 2 consecutive completed successes. Unknown, stale or missing observations never count as recovery.', selected: 'Selected targets', enabledAt: 'Monitoring enabled at', review: 'Review local monitoring', disableReview: 'Review disabling monitoring', reviewTitle: 'Review this exact local change', enable: 'Enable this reviewed policy', disable: 'Disable this policy', acknowledge: 'Mark as seen', acknowledgeReview: 'Review marking as seen', discard: 'Discard review', retentionConsent: 'I approve local retention for 30 days for exactly these targets and the displayed failure threshold. Any existing monitoring period ends, its open incidents become monitoring stopped, and a new period starts with fresh samples; no recovery is inferred.', disableConsent: 'I approve stopping this local monitoring. Open incidents become monitoring stopped, not recovered.', seenConsent: 'I approve marking exactly this incident as seen. This does not close it or establish recovery.', retention: 'Local retention', days: '30 days · maximum 128 incidents · open incidents preserved', noTargets: 'Enable application checks first using the existing configuration controls. This panel never enables probes.', noSelection: 'Select at least one current target.', maxRevision: 'The saved revision limit is reached. Changes are unavailable.',
        uncertain: 'Outcome unconfirmed. This request may already be saved. It will not be sent again. Reload saved state to reconcile this exact request.', unresolved: 'This read does not confirm the request. A delayed submission may still arrive; further changes remain blocked.', previous: 'An earlier outcome remains unconfirmed. A verified later revision or changed source prevents its delayed first submission from changing current state. A new, distinct review is possible and does not repeat or confirm that earlier request.', earlier: 'Earlier unconfirmed requests', full: 'The session limit of 128 retained unconfirmed requests is reached. Further changes are blocked; saved state remains readable.', request: 'Request', operation: 'Operation', id: 'Incident ID', previousSource: 'Previous configuration', currentSource: 'Current configuration',
        current: 'Current selected checks', ok: 'Success observed', pending: 'Failure sequence pending', incident: 'Open incident retained', unknown: 'Current outcome unknown', failures: 'Consecutive failures', successes: 'Consecutive successes', observed: 'Observed', completed: 'Completed', open: 'Open', recovered: 'Recovery confirmed', monitoring_stopped: 'Monitoring stopped', first: 'First opening failure observed', opening: 'Opening failure observed', opened: 'Opening confirmed', samples: 'Qualifying samples', lastObserved: 'Last observation', lastCompleted: 'Last completion', closed: 'Closed', closedUnknown: 'Close time unknown after clock change.', firstRecovery: 'First recovery success observed', recoveryObserved: 'Second recovery success observed', recoveryCompleted: 'Recovery confirmed at', seen: 'Seen', unseen: 'Not seen', note: 'Times are original UTC observations and manager confirmations. A retained open incident is not proof of a current outage. Seen is an operator marker, not recovery.', fresh: 'Snapshot expires after at most one minute. Reloading never starts a check.',
    },
    de: {
        workspaceTitle: 'Anwendungsvorfälle des Managers', workspaceScope: 'Eigenständige, rein lesende HTTP/HTTPS-, DNS- und TCP-Vorfallshistorie dieses Managers. Gerätefilter, die Linux-/Windows-Arbeitsliste, deren Aktualisierung und Episodenvergleich gelten hier nicht. Diesen Abschnitt separat neu laden. Überwachung und Gesehen-Markierungen bleiben bei den Anwendungsprüfungen.', retained: 'Gespeicherte Vorfälle',
        title: 'Lokale Anwendungsvorfälle', scope: 'Optionale lokale Vorfallsdaten für ausgewählte bestehende Manager-Prüfungen. Speicherung für 30 Tage, höchstens 128 Vorfälle; offene Vorfälle bleiben erhalten. Keine neuen Prüfungen, Antwortinhalte, Zieladressen, externen Benachrichtigungen oder KI-Übertragung. Keine Verfügbarkeitsquote oder lückenlose Abdeckung.',
        loading: 'Lokale Vorfälle werden geladen…', writing: 'Genau diese Änderung wird gesendet…', refresh: 'Lokale Vorfälle neu laden', unavailable: 'Lokale Vorfälle nicht verfügbar. Gespeicherten Zustand erneut lesen.', session: 'Sitzung beendet. Bitte erneut anmelden.', interrupted: 'Private Ansicht gelöscht. Im sichtbaren Fenster neu laden.', clock: 'Lokale Uhr geändert. Gespeicherten Zustand neu laden.', confirmed: 'Der Manager hat genau diese Anfrage bestätigt.', snapshot: 'Gespeicherter Stand vom', managed: 'Verwaltete Konfiguration', external: 'Externe Startkonfiguration', source: 'Aktuelle Quelle', revision: 'Version', readOnly: 'Nur Lesezugriff. Änderungen benötigen die bestehende Administration der Anwendungsprüfungen.',
        disabled: 'Prüfungen deaktiviert. Keine Vorfallsauswertung aktiv. Gespeicherte Vorfälle bleiben sichtbar.', off: 'Lokale Vorfallsüberwachung ist deaktiviert.', on: 'Lokale Vorfallsüberwachung für die ausgewählten Ziele ist aktiviert.', mismatch: 'Die gespeicherte Richtlinie gehört zu einer früheren Konfiguration. Sie gilt nicht automatisch für aktuelle Ziele. Für eine erneute Aktivierung eine neue Auswahl prüfen.', clockUnreliable: 'Manager-Uhr unzuverlässig. Aktuelle Ergebnisse bleiben unbekannt; ursprüngliche Vorfalls- und Gesehen-Zeiten bleiben erhalten. Keine Erholung wird abgeleitet.', empty: 'Keine Vorfälle gespeichert.', omitted: 'Frühere geschlossene Vorfälle wurden wegen Speicherfrist oder Kapazitätsgrenze ausgelassen.', targets: 'Ziele dieser Konfiguration', threshold: 'Aufeinanderfolgende abgeschlossene Fehler bis zum Vorfall', two: '2 Fehler', three: '3 Fehler', recoveryRule: 'Erholung benötigt immer 2 aufeinanderfolgende abgeschlossene Erfolge. Unbekannte, veraltete oder fehlende Beobachtungen gelten nie als Erholung.', selected: 'Ausgewählte Ziele', enabledAt: 'Überwachung aktiviert am', review: 'Lokale Überwachung prüfen', disableReview: 'Deaktivierung prüfen', reviewTitle: 'Genau diese lokale Änderung prüfen', enable: 'Geprüfte Richtlinie aktivieren', disable: 'Diese Richtlinie deaktivieren', acknowledge: 'Als gesehen markieren', acknowledgeReview: 'Gesehen-Markierung prüfen', discard: 'Prüfung verwerfen', retentionConsent: 'Ich genehmige die lokale Speicherung für 30 Tage für genau diese Ziele und die angezeigte Fehlerschwelle. Eine bestehende Überwachung endet, ihre offenen Vorfälle werden als Überwachung beendet geschlossen, und ein neuer Zeitraum beginnt mit frischen Beobachtungen; keine Erholung wird abgeleitet.', disableConsent: 'Ich genehmige das Ende dieser lokalen Überwachung. Offene Vorfälle werden als Überwachung beendet geschlossen, nicht als erholt.', seenConsent: 'Ich genehmige die Gesehen-Markierung für genau diesen Vorfall. Sie schließt ihn nicht und bestätigt keine Erholung.', retention: 'Lokale Speicherung', days: '30 Tage · höchstens 128 Vorfälle · offene Vorfälle bleiben erhalten', noTargets: 'Zuerst die Anwendungsprüfungen über die bestehenden Einstellungen aktivieren. Diese Ansicht aktiviert keine Prüfungen.', noSelection: 'Mindestens ein aktuelles Ziel auswählen.', maxRevision: 'Die gespeicherte Versionsgrenze ist erreicht. Änderungen sind nicht verfügbar.',
        uncertain: 'Ausgang unbestätigt. Diese Anfrage kann bereits gespeichert sein. Sie wird nicht erneut gesendet. Gespeicherten Zustand lesen, um genau diese Anfrage zu prüfen.', unresolved: 'Diese Antwort bestätigt die Anfrage nicht. Eine verzögerte Übermittlung kann noch eintreffen; weitere Änderungen bleiben gesperrt.', previous: 'Der Ausgang einer früheren Anfrage bleibt unbestätigt. Eine geprüfte neuere Version oder geänderte Quelle verhindert Änderungen durch ihre verzögerte erste Übermittlung. Eine neue, eigenständige Prüfung ist möglich und wiederholt oder bestätigt die frühere Anfrage nicht.', earlier: 'Frühere unbestätigte Anfragen', full: 'Die Sitzungsgrenze von 128 gespeicherten unbestätigten Anfragen ist erreicht. Weitere Änderungen sind gesperrt; gespeicherter Zustand bleibt lesbar.', request: 'Anfrage', operation: 'Aktion', id: 'Vorfalls-ID', previousSource: 'Frühere Konfiguration', currentSource: 'Aktuelle Konfiguration',
        current: 'Aktuelle ausgewählte Prüfungen', ok: 'Erfolg beobachtet', pending: 'Fehlerfolge noch nicht bestätigt', incident: 'Offener Vorfall gespeichert', unknown: 'Aktuelles Ergebnis unbekannt', failures: 'Aufeinanderfolgende Fehler', successes: 'Aufeinanderfolgende Erfolge', observed: 'Beobachtet', completed: 'Abgeschlossen', open: 'Offen', recovered: 'Erholung bestätigt', monitoring_stopped: 'Überwachung beendet', first: 'Ersten Öffnungsfehler beobachtet', opening: 'Öffnungsfehler beobachtet', opened: 'Öffnung bestätigt', samples: 'Qualifizierte Beobachtungen', lastObserved: 'Letzte Beobachtung', lastCompleted: 'Letzter Abschluss', closed: 'Geschlossen', closedUnknown: 'Schließzeit nach Uhränderung unbekannt.', firstRecovery: 'Ersten Erholungserfolg beobachtet', recoveryObserved: 'Zweiten Erholungserfolg beobachtet', recoveryCompleted: 'Erholung bestätigt am', seen: 'Gesehen', unseen: 'Nicht gesehen', note: 'Zeiten zeigen ursprüngliche UTC-Beobachtungen und Manager-Bestätigungen. Ein gespeicherter offener Vorfall belegt keinen aktuellen Ausfall. Gesehen ist eine Bedienermarkierung, keine Erholung.', fresh: 'Die Ansicht läuft nach höchstens einer Minute ab. Neu laden startet keine Prüfung.',
    },
};
const reasons = {
    en: { http_status: 'HTTP failure', redirect_blocked: 'Redirect blocked', dns_failed: 'DNS failed', timeout: 'Timeout', request_failed: 'Request failed', tls_verification_failed: 'TLS verification failed', tls_handshake_failed: 'TLS handshake failed', tcp_failed: 'TCP connection failed', http_2xx: 'HTTP 2xx observed', dns_resolved: 'DNS resolved', tcp_connected: 'TCP connected', not_checked: 'Not observed', stale: 'Stale', cancelled: 'Cancelled', destination_blocked: 'Destination blocked', invalid_configuration: 'Invalid configuration' },
    de: { http_status: 'HTTP-Fehler', redirect_blocked: 'Weiterleitung gesperrt', dns_failed: 'DNS fehlgeschlagen', timeout: 'Zeitüberschreitung', request_failed: 'Anfrage fehlgeschlagen', tls_verification_failed: 'TLS-Verifizierung fehlgeschlagen', tls_handshake_failed: 'TLS-Verbindung fehlgeschlagen', tcp_failed: 'TCP-Verbindung fehlgeschlagen', http_2xx: 'HTTP 2xx beobachtet', dns_resolved: 'DNS aufgelöst', tcp_connected: 'TCP verbunden', not_checked: 'Noch nicht beobachtet', stale: 'Veraltet', cancelled: 'Abgebrochen', destination_blocked: 'Ziel gesperrt', invalid_configuration: 'Ungültige Konfiguration' },
};
const workspaceLabels = {
    en: { evidence: 'Evidence and times', scope: 'Source, scope and retention', openingReason: 'Opening reason', unavailable: 'Local incidents unavailable.' },
    de: { evidence: 'Evidenz und Zeiten', scope: 'Quelle, Umfang und Aufbewahrung', openingReason: 'Auslöser', unavailable: 'Lokale Vorfälle nicht verfügbar.' },
};
function UTC({ value }: { value: string }) { return <time dateTime={value}>{value.replace('T', ' ').replace(/Z$/, ' UTC')}</time>; }
function ShortTime({ value }: { value: string }) { return <time dateTime={value} title={value}>{fullDate(value)}</time>; }
function kind(target: { kind: string; targetScheme: string | null }) { return target.targetScheme?.toUpperCase() ?? target.kind.toUpperCase(); }
type Review = { body: IncidentRequest; generation: number };

export function currentIncidentCondition(view: ApplicationIncidentsView, check: IncidentCheck, elapsed: number): IncidentCheck['condition'] {
    if (!view.clockReliable || check.observedAt === null || check.completedAt === null || !Number.isFinite(elapsed)) return 'unknown';
    const age = Number(incidentTime(view.serverNow)! - incidentTime(check.observedAt)!) / 1000000 + elapsed;
    return age < 0 || age >= view.currentSource.maxAgeSeconds * 1000 ? 'unknown' : check.condition;
}
export function ApplicationIncidents() { return <ApplicationIncidentSurface readOnly={false}/>; }

/** Manager-scoped history remains separate from device incident rows and actions. */
export function ApplicationIncidentWorkspace({ headingId }: { headingId?: string }) { return <ApplicationIncidentSurface readOnly headingId={headingId}/>; }

function ApplicationIncidentSurface({ readOnly, headingId }: { readOnly: boolean; headingId?: string }) {
    const operator = useOperator();
    if (operator?.mode !== 'lan' || !operator.authenticated) return null;
    const scope = JSON.stringify([operator.expiresAt, operator.loginMode, operator.actorId, operator.capabilities]);
    return <Incidents key={JSON.stringify([scope, getProtectedRequestEpoch(), readOnly])} scope={scope} sessionKey={operator.expiresAt ?? null} readOnly={readOnly} headingId={headingId} checkingAccess={Boolean(operator.checkingAccess)}/>;
}
function Incidents({ scope, sessionKey, readOnly, headingId, checkingAccess }: { scope: string; sessionKey: string | null; readOnly: boolean; headingId?: string; checkingAccess: boolean }) {
    const [locale] = useLocale(), c = copy[locale], uid = useId();
    const [open, setOpen] = useState(false), [selection, setSelection] = useState<{ generation: number; ids: string[] } | null>(null), [failures, setFailures] = useState(2), [retainedReview, setReview] = useState<Review | null>(null), [consent, setConsent] = useState(false);
    const resource = useApplicationIncidents(readOnly || open, scope, sessionKey, readOnly, checkingAccess), { view } = resource;
    const selected = selection?.generation === resource.generation ? selection.ids : [];
    const review = retainedReview?.generation === resource.generation ? retainedReview : null;
    useEffect(() => { setReview(previous => previous?.generation === resource.generation ? previous : null); setSelection(previous => previous?.generation === resource.generation ? previous : null); }, [resource.generation]);
    useEffect(() => { if (!view && !resource.busy) { setSelection(null); setFailures(2); setConsent(false); } }, [view, resource.busy]);
    const editable = Boolean(!readOnly && view?.canManage && view.revision !== '18446744073709551615' && !resource.busy && !resource.uncertain && !resource.full);
    const reset = () => { setReview(null); setConsent(false); };
    const prepare = (operation: IncidentOperation, incidentId: string | null = null) => {
        if (!view || !editable || operation !== 'disable' && !view.clockReliable || operation === 'enable' && (!view.currentSource.checksEnabled || selected.length === 0 || ![2, 3].includes(failures) || selected.some(id => !view.currentSource.targets.some(t => t.id === id))) || operation === 'disable' && !view.policy.enabled || operation === 'acknowledge' && !view.incidents.some(i => i.id === incidentId && i.acknowledgedAt === null)) return;
        const body: IncidentRequest = { requestId: incidentRequestId(), expectedRevision: view.revision, operation, sourceToken: view.currentSource.token, targetIds: operation === 'enable' ? [...selected].sort() : [], consecutiveFailures: operation === 'enable' ? failures : 0, incidentId, retentionAcknowledged: operation === 'enable' };
        setReview({ body, generation: resource.generation }); setConsent(false);
    };
    const apply = () => { if (!review || !view || !editable || review.body.operation !== 'disable' && !view.clockReliable || !consent || review.body.expectedRevision !== view.revision || review.body.sourceToken !== view.currentSource.token) return; const body = review.body; reset(); void resource.write(body); };
    const result = (reason: string | null, httpStatus: number | null) => `${httpStatus === null ? '' : `${httpStatus} · `}${reason ? (reasons[locale] as Record<string, string>)[reason] ?? c.unknown : c.unknown}`;
    const operation = (op: IncidentOperation) => op === 'acknowledge' ? c.acknowledge : op === 'enable' ? c.enable : c.disable;
    const evidence = (incident: ApplicationIncident) => <>
        <dl><div><dt>{c.first}</dt><dd><UTC value={incident.opening.firstObservedAt}/></dd></div><div><dt>{c.opening}</dt><dd><UTC value={incident.opening.observedAt}/></dd></div><div><dt>{c.opened}</dt><dd><UTC value={incident.opening.completedAt}/></dd></div><div><dt>{c.lastObserved}</dt><dd><UTC value={incident.lastObservedAt}/></dd></div><div><dt>{c.lastCompleted}</dt><dd><UTC value={incident.lastCompletedAt}/></dd></div>
        {incident.recovery && <><div><dt>{c.firstRecovery}</dt><dd><UTC value={incident.recovery.firstObservedAt}/></dd></div><div><dt>{c.recoveryObserved}</dt><dd><UTC value={incident.recovery.observedAt}/></dd></div><div><dt>{c.recoveryCompleted}</dt><dd><UTC value={incident.recovery.completedAt}/></dd></div></>}
        {incident.closedAt && <div><dt>{c.closed}</dt><dd><UTC value={incident.closedAt}/></dd></div>}<div><dt>{c.seen}</dt><dd>{incident.acknowledgedAt ? <UTC value={incident.acknowledgedAt}/> : c.unseen}</dd></div></dl>
        {incident.state === 'monitoring_stopped' && incident.closedAt === null && <p>{c.closedUnknown}</p>}
    </>;
    const incidentCard = (incident: ApplicationIncident) => <li key={incident.id} className={`application-incident-card application-incident-${incident.state}`}>
        <h4>{incident.targetId} · {kind(incident)} · {c[incident.state]}</h4><p className="application-incident-binding">{incident.sourceCurrent ? c.currentSource : c.previousSource}</p><p>{c.id}: {incident.id}</p>
        <p>{result(incident.opening.reason, incident.opening.httpStatus)} · {c.samples}: {incident.opening.samples}</p>
        {evidence(incident)}
        {editable && view?.clockReliable && !review && incident.acknowledgedAt === null && <button type="button" className="text-button" onClick={() => prepare('acknowledge', incident.id)}>{c.acknowledgeReview} · {incident.id}</button>}
    </li>;
    const reload = <button type="button" className={readOnly ? 'button small' : 'text-button'} disabled={checkingAccess || resource.busy !== null || resource.failure === 'session'} onClick={() => { reset(); resource.read(); }}>{c.refresh}</button>;
    if (readOnly) {
        const labels = workspaceLabels[locale], titleId = headingId ?? `${uid}-title`;
        return <section className="panel application-incidents application-incidents-workspace" aria-labelledby={titleId}>
            <header className="application-incidents-workspace-header"><h2 id={titleId} tabIndex={headingId ? -1 : undefined}>{c.workspaceTitle}</h2>{reload}</header>
            {resource.busy && <p role="status">{c.loading}</p>}
            {resource.failure && <p role="alert">{resource.failure === 'unavailable' ? labels.unavailable : c[resource.failure]}</p>}
            {view && <>
                {!view.clockReliable && <p role="alert">{c.clockUnreliable}</p>}
                {!view.currentSource.checksEnabled && <p role="status">{c.disabled}</p>}
                {view.currentSource.checksEnabled && view.policy.enabled && !view.policy.sourceMatches && <p role="status">{c.mismatch}</p>}
                <h3>{c.retained}: {view.incidents.length}</h3>
                {view.incidents.length === 0 ? <p>{c.empty}</p> : <ol className="application-incident-list">{view.incidents.map(incident =>
                    <li key={incident.id} className={`application-incident-card application-incident-${incident.state}`}>
                        <div className="application-incident-row-heading">
                            <h4>{incident.targetId} · {kind(incident)}</h4>
                            <span className="application-incident-state">{c[incident.state]}</span>
                        </div>
                        <p className="application-incident-row-result"><span>{labels.openingReason} · </span>{result(incident.opening.reason, incident.opening.httpStatus)}</p>
                        <ul className="application-incident-row-context">
                            <li>{incident.sourceCurrent ? c.currentSource : c.previousSource}</li>
                            <li>{incident.acknowledgedAt ? c.seen : c.unseen}</li>
                            <li>{c.lastObserved} <ShortTime value={incident.lastObservedAt}/></li>
                        </ul>
                        <details className="application-incident-disclosure">
                            <summary>{labels.evidence}</summary>
                            <dl>
                                <div><dt>{c.id}</dt><dd>{incident.id}</dd></div>
                                <div><dt>{c.samples}</dt><dd>{incident.opening.samples}</dd></div>
                            </dl>
                            {evidence(incident)}
                        </details>
                    </li>)}</ol>}
                {view.earlierOmitted && <p role="status">{c.omitted}</p>}
                {view.checks.length > 0 && <section aria-labelledby={`${uid}-current`}>
                    <h3 id={`${uid}-current`}>{c.current}</h3>
                    <ul className="application-incident-checks">{view.checks.map(check => {
                        const condition = currentIncidentCondition(view, check, resource.elapsed);
                        return <li key={check.id}>
                            <div className="application-incident-row-heading"><strong>{check.id} · {kind(check)}</strong><span>{c[condition]}</span></div>
                            {condition !== 'unknown' && <>
                                <p className="application-incident-row-result">{result(check.reason, check.httpStatus)}</p>
                                <details className="application-incident-disclosure">
                                    <summary>{labels.evidence}</summary>
                                    <dl><div><dt>{c.failures}</dt><dd>{check.failureCount}/{view.policy.consecutiveFailures}</dd></div>
                                        <div><dt>{c.successes}</dt><dd>{check.successCount}/2</dd></div>
                                        <div><dt>{c.observed}</dt><dd><UTC value={check.observedAt!}/></dd></div>
                                        <div><dt>{c.completed}</dt><dd><UTC value={check.completedAt!}/></dd></div></dl>
                                </details>
                            </>}
                        </li>;
                    })}</ul>
                </section>}
            </>}
            <details className="application-incident-disclosure application-incident-scope">
                <summary>{labels.scope}</summary>
                <p>{c.workspaceScope}</p>
                {view && <dl>
                    <div><dt>{c.source}</dt><dd>{view.currentSource.mode === 'managed' ? c.managed : c.external}</dd></div>
                    <div><dt>{c.snapshot}</dt><dd><UTC value={view.serverNow}/></dd></div>
                    <div><dt>{c.revision}</dt><dd>{view.revision}</dd></div>
                    {view.policy.enabledAt && <div><dt>{c.enabledAt}</dt><dd><UTC value={view.policy.enabledAt}/></dd></div>}
                    {view.policy.enabled && <>
                        <div><dt>{c.selected}</dt><dd>{view.policy.targetIds.join(', ')}</dd></div>
                        <div><dt>{c.threshold}</dt><dd>{view.policy.consecutiveFailures}</dd></div>
                    </>}
                </dl>}
                {view && !view.policy.enabled && <p>{c.off}</p>}
                {view?.policy.enabled && view.policy.sourceMatches && view.currentSource.checksEnabled && <p>{c.on}</p>}
                {view?.policy.enabled && !view.policy.sourceMatches && !view.currentSource.checksEnabled && <p>{c.mismatch}</p>}
                <p>{c.scope}</p><p>{c.recoveryRule}</p><p>{c.note}</p><p>{c.fresh}</p>
            </details>
        </section>;
    }
    const content = <><p>{c.scope}</p><p>{c.recoveryRule}</p><p>{c.note}</p><p>{c.fresh}</p>
            {reload}
            {resource.busy && <p role="status">{resource.busy === 'write' ? c.writing : c.loading}</p>}{resource.failure && <p role="alert">{c[resource.failure]}</p>}{!readOnly && resource.confirmed && <p role="status">{c.confirmed}</p>}
            {!readOnly && resource.full && <p role="alert">{c.full}</p>}
            {!readOnly && resource.previous.length > 0 && <div role="alert" className="application-incidents-notice"><p>{c.previous}</p><details><summary>{c.earlier} ({resource.previous.length})</summary><ul>{resource.previous.map(body => <li key={body.requestId}>{body.requestId} · {operation(body.operation)} · {body.incidentId ?? body.targetIds.join(', ')}</li>)}</ul></details></div>}
            {!readOnly && resource.uncertain && resource.busy !== 'write' && <div role="alert" className="application-incidents-notice"><p>{c.uncertain}</p>{view && <p>{c.unresolved}</p>}<p>{c.request}: {resource.uncertain.requestId} · {operation(resource.uncertain.operation)}</p></div>}
            {view && <><p>{c.snapshot}: <UTC value={view.serverNow}/> · {c.revision}: {view.revision}</p><p>{view.currentSource.mode === 'managed' ? c.managed : c.external}</p>
                {!view.currentSource.checksEnabled && <p role="status">{c.disabled}</p>}
                <p>{view.policy.enabled ? c.on : c.off}</p>{view.policy.enabledAt && <p>{c.enabledAt}: <UTC value={view.policy.enabledAt}/></p>}
                {view.policy.enabled && <p>{c.selected}: {view.policy.targetIds.join(', ')} · {c.threshold}: {view.policy.consecutiveFailures}</p>}
                {!view.policy.sourceMatches && view.policy.enabled && <p role="status">{c.mismatch}</p>}{!view.clockReliable && <p role="alert">{c.clockUnreliable}</p>}{!readOnly && !view.canManage && <p>{c.readOnly}</p>}{!readOnly && view.revision === '18446744073709551615' && <p role="status">{c.maxRevision}</p>}
                {view.checks.length > 0 && <section aria-labelledby={`${uid}-current`}><h3 id={`${uid}-current`}>{c.current}</h3><ul className="application-incident-checks">{view.checks.map(check => { const condition = currentIncidentCondition(view, check, resource.elapsed); return <li key={check.id}><strong>{check.id} · {kind(check)} · {c[condition]}</strong>{condition !== 'unknown' && <><p>{result(check.reason, check.httpStatus)}</p><p>{c.failures}: {check.failureCount}/{view.policy.consecutiveFailures} · {c.successes}: {check.successCount}/2</p><p>{c.observed}: <UTC value={check.observedAt!}/> · {c.completed}: <UTC value={check.completedAt!}/></p></>}</li>; })}</ul></section>}
                {editable && !review && <>{view.clockReliable && <form onSubmit={event => { event.preventDefault(); prepare('enable'); }}><fieldset disabled={!view.currentSource.checksEnabled}><legend>{c.targets}</legend>{view.currentSource.targets.map(target => <label key={target.id}><input type="checkbox" checked={selected.includes(target.id)} onChange={event => { reset(); setSelection({ generation: resource.generation, ids: event.target.checked ? [...selected, target.id] : selected.filter(id => id !== target.id) }); }}/>{target.id} · {kind(target)}</label>)}<label htmlFor={`${uid}-failures`}>{c.threshold}<select id={`${uid}-failures`} value={failures} onChange={event => { reset(); setFailures(Number(event.target.value)); }}><option value={2}>{c.two}</option><option value={3}>{c.three}</option></select></label><button type="submit" className="button small" disabled={selected.length === 0}>{c.review}</button></fieldset></form>}{!view.currentSource.checksEnabled && <p>{c.noTargets}</p>}{view.policy.enabled && <button type="button" className="text-button" onClick={() => prepare('disable')}>{c.disableReview}</button>}</>}
                {!readOnly && review && <section className="application-incidents-review" aria-labelledby={`${uid}-review`}><h3 id={`${uid}-review`}>{c.reviewTitle}</h3><dl><div><dt>{c.operation}</dt><dd>{operation(review.body.operation)}</dd></div><div><dt>{c.source}</dt><dd>{review.body.sourceToken}</dd></div><div><dt>{c.revision}</dt><dd>{review.body.expectedRevision}</dd></div>{review.body.incidentId && <div><dt>{c.id}</dt><dd>{review.body.incidentId}</dd></div>}{review.body.operation === 'enable' && <><div><dt>{c.selected}</dt><dd>{review.body.targetIds.join(', ')}</dd></div><div><dt>{c.threshold}</dt><dd>{review.body.consecutiveFailures}</dd></div><div><dt>{c.retention}</dt><dd>{c.days}</dd></div></>}</dl><p>{c.recoveryRule}</p><label><input type="checkbox" checked={consent} disabled={!editable} onChange={event => setConsent(event.target.checked)}/>{review.body.operation === 'enable' ? c.retentionConsent : review.body.operation === 'disable' ? c.disableConsent : c.seenConsent}</label><div className="application-incidents-actions"><button type="button" className="button small" disabled={!consent || !editable} onClick={apply}>{operation(review.body.operation)}</button><button type="button" className="text-button" onClick={reset}>{c.discard}</button></div></section>}
                {view.earlierOmitted && <p role="status">{c.omitted}</p>}{view.incidents.length === 0 ? <p>{c.empty}</p> : <ol className="application-incident-list">{view.incidents.map(incidentCard)}</ol>}
            </>}
        </>;
    return <details className="application-checks-details application-incidents" onToggle={event => { const next = event.currentTarget.open; setOpen(next); if (!next) { reset(); setSelection(null); setFailures(2); } }}>
        <summary>{c.title}</summary>
        {open && content}
    </details>;
}
