import { WindowsCompleteServiceIncidentReview } from './windows-complete-service-incident-review';
import { WindowsServiceIncidentReview } from './windows-service-incident-review';
import { AUTH_REQUIRED_EVENT } from './api';
import { useEffect, useState } from 'react';
import { ChevronDown, ChevronRight, Inbox, RefreshCw } from 'lucide-react';
import { useLocale } from './i18n';
import type { Device } from './types';
import { useWindowsIncidentInbox } from './windows-incident-inbox-resource';
import { WINDOWS_INCIDENT_PAGE_SIZE } from './windows-incident-inbox-types';
import { windowsInboxSourceStatus } from './windows-complete-incident-inbox-types';
import type { WindowsInboxItem } from './windows-complete-incident-inbox-types';
import type { WindowsServiceHealthSource } from './windows-service-health-complete-types';
import type { WindowsIncidentAckFilter, WindowsIncidentScope } from './windows-incident-inbox-types';
import { windowsDeviceLabel } from './windows-device-label';
import { WindowsLocalTime } from './windows-local-time';
import './windows-incident-inbox.css';

const copy = {
    en: {
        title: 'Windows incidents', 'service-complete': 'Selected service', source: 'Source', completeSource: 'Complete service inventory', legacySource: 'Existing assessment', openingSource: 'Opening source', lastBadSource: 'Last bad source', recoverySource: 'Recovery source', currentSource: 'Qualified source when read', noCurrentSource: 'No qualified current source. Retained history stays visible.', grantId: 'Grant ID', grantRevision: 'Grant revision', generationId: 'Generation ID', manifestSha256: 'Manifest SHA-256', sequence: 'Capture sequence', rowCount: 'Complete generation rows', capturedAt: 'Capture started', captureFinishedAt: 'Capture finished', sourceReceivedAt: 'Final manager receipt', expiresAt: 'Inventory retention expires', reviewService: 'Review service', scope: 'Status', active: 'Active', recent: 'Last 7 days', resolved: 'Closed', all: 'All retained', ackFilter: 'Acknowledgement', allAcknowledgements: 'Seen and unseen', acknowledged: 'Seen', unacknowledged: 'Not seen', markSeen: 'Mark seen', seenOnly: 'Marking seen leaves incident status unchanged.', historical: 'Retained incidents from existing Windows checks. Capture, manager receipt and evaluation times stay separate. Unknown checks do not establish recovery; an empty inbox is not a fleet-health assessment.', recentMeaning: 'Opened or closed in the last 7 days.', fleetScope: 'Fleet-wide; the device table’s search and group filters do not narrow this inbox.', readOnly: 'Only the shared administrator can mark incidents seen. Your access is read-only.', refresh: 'Refresh incidents', loading: 'Loading incidents…', failed: 'Incidents are unavailable or expired. Refresh to check again.', empty: 'No retained incidents match these filters.', uncertain: 'Acknowledgement could not be confirmed. Only the current state is read again; the write is not retried.', saved: 'Marked seen. Incident status unchanged.', unsureRow: 'Acknowledgement unconfirmed', device: 'Device ID', about: 'About this inbox', unnamed: 'Windows device', health: 'Health details', evidence: 'Times and evidence', openedAt: 'Opened', lastConfirmedAt: 'Last incident confirmation', collectedAt: 'Historical source capture', receivedAt: 'Historical manager receipt', evaluatedAt: 'Source status evaluated', resolvedAt: 'Closed', recoveryCollectedAt: 'Recovery source capture', recoveryReceivedAt: 'Recovery manager receipt', acknowledgedAt: 'Seen at', unavailableTime: 'Not available', contactCapture: 'No endpoint capture for contact checks', sourceStatus: 'Source status', contact: 'Contact', disk: 'System-volume capacity', cpu: 'CPU percentage', memory: 'Physical RAM percentage', service: 'Selected service', disabled: 'Disabled', unknown: 'Unknown', pending: 'Pending confirmation', overdue: 'Report overdue', pressure: 'Above threshold', 'within-policy': 'Within policy', attention: 'Needs attention', running: 'Running', reportsRecent: 'Report recent', recovered: 'Recovered', reportsResumed: 'Reports resumed', policyChanged: 'Closed: policy changed; no recovery established', previous: 'Previous incidents', next: 'Next incidents', total: 'Retained', matching: 'Matching', coverage: 'Coverage when read', devices: 'devices', unavailableDevices: 'unavailable devices', unknownChecks: 'unknown checks', disabledChecks: 'disabled checks', counts: 'Retained incidents',
    },
    de: {
        title: 'Windows-Vorfälle', 'service-complete': 'Ausgewählter Dienst', source: 'Quelle', completeSource: 'Vollständiges Dienstinventar', legacySource: 'Bestehende Bewertung', openingSource: 'Quelle bei Eröffnung', lastBadSource: 'Letzte fehlerhafte Quelle', recoverySource: 'Quelle der Erholung', currentSource: 'Qualifizierte Quelle beim Abruf', noCurrentSource: 'Keine qualifizierte aktuelle Quelle. Gespeicherte Historie bleibt sichtbar.', grantId: 'Freigabe-ID', grantRevision: 'Freigaberevision', generationId: 'Generations-ID', manifestSha256: 'Manifest-SHA-256', sequence: 'Erfassungssequenz', rowCount: 'Zeilen der vollständigen Generation', capturedAt: 'Erfassung begonnen', captureFinishedAt: 'Erfassung beendet', sourceReceivedAt: 'Finaler Manager-Empfang', expiresAt: 'Inventaraufbewahrung endet', reviewService: 'Dienst prüfen', scope: 'Status', active: 'Aktiv', recent: 'Letzte 7 Tage', resolved: 'Geschlossen', all: 'Alle gespeicherten', ackFilter: 'Kenntnisnahme', allAcknowledgements: 'Gesehen und ungesehen', acknowledged: 'Gesehen', unacknowledged: 'Ungesehen', markSeen: 'Als gesehen markieren', seenOnly: 'Als gesehen markieren lässt den Vorfallsstatus unverändert.', historical: 'Gespeicherte Vorfälle vorhandener Windows-Prüfungen. Erfassungs-, Manager-Empfangs- und Auswertungszeiten bleiben getrennt. Unbekannte Prüfungen belegen keine Erholung; ein leerer Eingang ist keine Flottenbewertung.', recentMeaning: 'In den letzten 7 Tagen geöffnet oder geschlossen.', fleetScope: 'Flottenweit; Suche und Gruppenfilter der Gerätetabelle grenzen diesen Eingang nicht ein.', readOnly: 'Nur der gemeinsame Administrator kann Vorfälle als gesehen markieren. Dein Zugriff ist nur lesend.', refresh: 'Vorfälle aktualisieren', loading: 'Vorfälle werden geladen …', failed: 'Vorfälle sind nicht verfügbar oder abgelaufen. Zum erneuten Prüfen aktualisieren.', empty: 'Keine gespeicherten Vorfälle passen zu diesen Filtern.', uncertain: 'Die Kenntnisnahme konnte nicht bestätigt werden. Nur der aktuelle Stand wird erneut gelesen; der Schreibvorgang wird nicht wiederholt.', saved: 'Als gesehen markiert. Vorfallsstatus unverändert.', unsureRow: 'Kenntnisnahme unbestätigt', device: 'Geräte-ID', about: 'Über diesen Eingang', unnamed: 'Windows-Gerät', health: 'Health-Details', evidence: 'Zeiten und Evidenz', openedAt: 'Geöffnet', lastConfirmedAt: 'Letzte Vorfallsbestätigung', collectedAt: 'Historische Quellerfassung', receivedAt: 'Historischer Manager-Empfang', evaluatedAt: 'Quellstatus ausgewertet', resolvedAt: 'Geschlossen', recoveryCollectedAt: 'Quellerfassung der Erholung', recoveryReceivedAt: 'Manager-Empfang der Erholung', acknowledgedAt: 'Gesehen am', unavailableTime: 'Nicht verfügbar', contactCapture: 'Keine Endpunkterfassung für Kontaktprüfungen', sourceStatus: 'Quellstatus', contact: 'Kontakt', disk: 'Kapazität des Systemvolumes', cpu: 'CPU-Prozentwert', memory: 'Physischer RAM-Prozentwert', service: 'Ausgewählter Dienst', disabled: 'Deaktiviert', unknown: 'Unbekannt', pending: 'Bestätigung ausstehend', overdue: 'Bericht überfällig', pressure: 'Über Schwellenwert', 'within-policy': 'Innerhalb der Richtlinie', attention: 'Prüfen', running: 'Läuft', reportsRecent: 'Bericht aktuell', recovered: 'Erholt', reportsResumed: 'Berichte wieder eingegangen', policyChanged: 'Geschlossen: Richtlinie geändert; keine Erholung belegt', previous: 'Vorherige Vorfälle', next: 'Weitere Vorfälle', total: 'Gespeichert', matching: 'Treffer', coverage: 'Abdeckung beim Abruf', devices: 'Geräte', unavailableDevices: 'nicht verfügbare Geräte', unknownChecks: 'unbekannte Prüfungen', disabledChecks: 'deaktivierte Prüfungen', counts: 'Gespeicherte Vorfälle',
    },
};
type Copy = typeof copy.en;
function IncidentTime({ value, locale, fallback, exact = false }: { value: string | null; locale: string; fallback: string; exact?: boolean }) {
    return value ? <WindowsLocalTime value={value} locale={locale} exact={exact}/> : <span>{fallback}</span>;
}
function IncidentSource({ value, label, c, locale }: { value: WindowsServiceHealthSource; label: string; c: Copy; locale: string }) {
    return <details className="windows-incident-provenance"><summary>{label}</summary><dl><div><dt>{c.source}</dt><dd>{c.completeSource} · {value.kind}</dd></div>{(['grantId', 'grantRevision', 'generationId', 'manifestSha256', 'sequence', 'rowCount'] as const).map(field => <div key={field}><dt>{c[field]}</dt><dd className="windows-incident-identity">{value[field]}</dd></div>)}{(['capturedAt', 'captureFinishedAt', 'receivedAt', 'expiresAt'] as const).map(field => <div key={field}><dt>{field === 'receivedAt' ? c.sourceReceivedAt : c[field]}</dt><dd><IncidentTime value={value[field]} locale={locale} exact fallback={c.unavailableTime}/></dd></div>)}</dl></details>;
}
function IncidentRow({ item, name, c, locale, serverNow, age, admin, writing, uncertain, onAcknowledge, reviewing, onReview, sessionKey, readOnly = false }: { item: WindowsInboxItem; name: string; c: Copy; locale: string; serverNow: string; age: number; admin: boolean; writing: boolean; uncertain: boolean; onAcknowledge: () => void; reviewing: boolean; onReview: () => void; sessionKey: string | null; readOnly?: boolean }) {
    const status = windowsInboxSourceStatus(item, serverNow, age);
    const lifecycle = item.resolvedAt === null ? c.active : item.closedReason === 'policy-changed' ? c.policyChanged : item.closedReason === 'reports-resumed' ? c.reportsResumed : c.recovered;
    const complete = 'sourceKind' in item && item.sourceKind === 'windows_full_services';
    const times = ['openedAt', 'lastConfirmedAt', 'collectedAt', 'receivedAt', 'evaluatedAt', ...(item.resolvedAt ? ['resolvedAt', 'recoveryCollectedAt', 'recoveryReceivedAt'] as const : []), 'acknowledgedAt'] as const;
    const Row = readOnly ? 'article' : 'li';
    return <Row className="windows-incident-row">
        <div className="windows-incident-main">
            <a className="windows-incident-device" href={`#/devices/${encodeURIComponent(item.deviceId)}/health`} aria-label={`${name} · ${c.health}`}>{name}<ChevronRight size={13}/></a>
            <strong>{c[item.domain]}{item.serviceName && <> · <span className="windows-incident-service">{item.serviceName}</span></>}</strong>
            <div className="windows-incident-badges">
                <span className={item.resolvedAt ? 'is-closed' : 'is-active'}>{lifecycle}</span>
                <span>{item.acknowledgedAt ? c.acknowledged : uncertain ? c.unsureRow : c.unacknowledged}</span>
            </div>
            <div className="windows-incident-source-summary">
                {(readOnly || 'sourceKind' in item) && <p className="windows-incident-source-label">{c.source}: {complete ? c.completeSource : c.legacySource}</p>}
                <p>{c.sourceStatus}: {status === 'recent' ? c.reportsRecent : c[status]}</p>
            </div>
        </div>
        <div className="windows-incident-meta"><span>{c.openedAt}: <IncidentTime value={item.openedAt} locale={locale} fallback={c.unavailableTime}/></span>{readOnly && <span>{c.lastConfirmedAt}: <IncidentTime value={item.lastConfirmedAt} locale={locale} fallback={c.unavailableTime}/></span>}<details><summary>{c.evidence}</summary><dl><div><dt>{c.device}</dt><dd className="windows-incident-identity">{item.deviceId}</dd></div>{times.map(field => <div key={field}><dt>{c[field]}</dt><dd><IncidentTime value={item[field]} locale={locale} exact fallback={field === 'collectedAt' && item.domain === 'contact' ? c.contactCapture : c.unavailableTime}/></dd></div>)}</dl>{'sourceKind' in item && item.sourceKind === 'windows_full_services' && <>{!item.currentSource && <p>{c.noCurrentSource}</p>}{(['openingSource', 'lastBadSource', 'recoverySource', 'currentSource'] as const).map(field => item[field] && <IncidentSource key={field} value={item[field]} label={c[field]} c={c} locale={locale}/>)}</>}</details></div>
        {!readOnly && <div className="windows-incident-action">{(item.domain === 'service' || item.domain === 'service-complete') && <button type="button" className="button small" disabled={writing} aria-expanded={reviewing} aria-label={`${c.reviewService}: ${name} · ${item.serviceName}`} onClick={onReview}>{c.reviewService}</button>}{admin && item.acknowledgedAt === null && <button className="button small" disabled={writing || uncertain} aria-label={`${c.markSeen}: ${name} · ${c[item.domain]}${item.serviceName ? ` · ${item.serviceName}` : ''}`} onClick={onAcknowledge}>{uncertain ? c.unsureRow : c.markSeen}</button>}</div>}
        {!readOnly && reviewing && item.domain === 'service-complete' && <WindowsCompleteServiceIncidentReview incidentKey={item.key} deviceId={item.deviceId} serviceName={item.serviceName} sessionKey={sessionKey} onClose={onReview}/>}
        {!readOnly && reviewing && item.domain === 'service' && <WindowsServiceIncidentReview incidentKey={item.key} deviceId={item.deviceId} serviceName={item.serviceName} sessionKey={sessionKey} onClose={onReview}/>}
    </Row>;
}

/** Queue presentation only: no acknowledgement or service-review controls. */
export function WindowsIncidentReadOnlyRow({ item, name, serverNow, age }: { item: WindowsInboxItem; name: string; serverNow: string; age: number }) {
    const [locale] = useLocale();
    return <IncidentRow item={item} name={name} c={copy[locale]} locale={locale} serverNow={serverNow} age={age} admin={false} writing={false} uncertain={false} onAcknowledge={() => {}} reviewing={false} onReview={() => {}} sessionKey={null} readOnly/>;
}

/** Starts collapsed: opening the inbox is the only initial read. */
export function WindowsIncidentInbox({ devices, sessionKey, admin, complete = false }: { devices: Device[]; sessionKey: string | null; admin: boolean; complete?: boolean }) {
    const [locale] = useLocale(), c = copy[locale];
    const [opened, setOpened] = useState(false), [scope, setScope] = useState<WindowsIncidentScope>('active'), [ack, setAck] = useState<WindowsIncidentAckFilter>('all'), [offset, setOffset] = useState(0), [reviewKey, setReviewKey] = useState<string | null>(null);
    const resource = useWindowsIncidentInbox(opened, sessionKey, admin, scope, ack, offset, complete), view = resource.view;
    useEffect(() => { if (!view) setReviewKey(null); }, [view]);
    useEffect(() => {
        setReviewKey(null);
        const clear = () => setReviewKey(null), visibility = () => { if (document.visibilityState === 'hidden') clear(); };
        const events = [AUTH_REQUIRED_EVENT, 'blur', 'pagehide', 'hashchange', 'popstate'];
        for (const event of events) window.addEventListener(event, clear);
        document.addEventListener('visibilitychange', visibility);
        return () => { for (const event of events) window.removeEventListener(event, clear); document.removeEventListener('visibilitychange', visibility); };
    }, [sessionKey, admin]);
    const names = new Map(devices.filter(device => device.platform === 'windows' && device.source === 'lan' && !device.synthetic).map(device => [device.id, device.name]));
    const deviceIds = [...names.keys(), ...(view?.items.map(item => item.deviceId) ?? [])];
    return <section className="windows-incident-inbox" aria-label={c.title}>
        <button className="text-button windows-incident-toggle" aria-expanded={opened} onClick={() => { setReviewKey(null); setOpened(value => !value); }}><Inbox size={15}/><span>{c.title}</span>{view && <span className="windows-incident-count">{view.counts.active} {c.active.toLocaleLowerCase(locale)}</span>}{opened ? <ChevronDown size={14}/> : <ChevronRight size={14}/>}</button>
        {opened && <div className="windows-incident-content">
            <p>{c.seenOnly}</p>
            <div className="windows-incident-toolbar"><label>{c.scope}<select aria-label={c.scope} value={scope} disabled={resource.writing} onChange={event => { setReviewKey(null); setScope(event.target.value as WindowsIncidentScope); setOffset(0); }}>{(['active', 'recent', 'resolved', 'all'] as const).map(value => <option value={value} key={value}>{c[value]}</option>)}</select></label><label>{c.ackFilter}<select aria-label={c.ackFilter} value={ack} disabled={resource.writing} onChange={event => { setReviewKey(null); setAck(event.target.value as WindowsIncidentAckFilter); setOffset(0); }}><option value="all">{c.allAcknowledgements}</option><option value="unacknowledged">{c.unacknowledged}</option><option value="acknowledged">{c.acknowledged}</option></select></label><button className="text-button" disabled={resource.loading || resource.writing} onClick={() => { setReviewKey(null); resource.refresh(); }}><RefreshCw size={14}/>{c.refresh}</button></div>
            {scope === 'recent' && <p>{c.recentMeaning}</p>}
            {!admin && <p>{c.readOnly}</p>}
            {resource.notice && <p role="status">{resource.notice === 'uncertain' ? c.uncertain : c.saved}</p>}
            {resource.loading && <p role="status">{c.loading}</p>}
            {resource.error && <p role="alert">{c.failed}</p>}
            {view && <><p className="windows-incident-summary">{c.counts}: {view.counts.active} {c.active.toLocaleLowerCase(locale)} · {view.counts.resolved} {c.resolved.toLocaleLowerCase(locale)} · {view.counts.acknowledged} {c.acknowledged.toLocaleLowerCase(locale)} · {view.counts.unacknowledged} {c.unacknowledged.toLocaleLowerCase(locale)}</p><p>{c.coverage}: {view.coverage.devices} {c.devices} · {view.coverage.unavailableDevices} {c.unavailableDevices} · {view.coverage.unknownChecks} {c.unknownChecks} · {view.coverage.disabledChecks} {c.disabledChecks}</p>
                {view.items.length ? <ul className="windows-incident-list">{view.items.map(item => <IncidentRow key={item.key} item={item} name={windowsDeviceLabel(item.deviceId, names, deviceIds, c.unnamed)} c={c} locale={locale} serverNow={view.serverNow} age={resource.age} admin={admin} writing={resource.writing} uncertain={resource.isUncertain(item.key)} onAcknowledge={() => { setReviewKey(null); void resource.acknowledge(item.key); }} reviewing={reviewKey === item.key} onReview={() => setReviewKey(value => value === item.key ? null : item.key)} sessionKey={sessionKey}/>)}</ul> : <p>{c.empty}</p>}
                <div className="windows-incident-pagination"><span>{c.matching}: {view.total}{view.items.length > 0 && <> · {offset + 1}–{offset + view.items.length}</>}</span><button className="text-button" disabled={offset === 0 || resource.writing} onClick={() => { setReviewKey(null); setOffset(Math.max(0, offset - WINDOWS_INCIDENT_PAGE_SIZE)); }}>{c.previous}</button><button className="text-button" disabled={view.nextOffset === null || resource.writing} onClick={() => { setReviewKey(null); if (view.nextOffset !== null) setOffset(view.nextOffset); }}>{c.next}</button></div>
            </>}
            <details className="windows-incident-scope"><summary>{c.about}</summary><p>{c.historical}</p><p>{c.fleetScope}</p></details>
        </div>}
    </section>;
}
