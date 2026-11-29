import { useLayoutEffect, useState } from 'react';
import type { ReactNode } from 'react';
import { Cpu, HardDrive, MemoryStick, Radio } from 'lucide-react';
import { getProtectedRequestEpoch } from './api';
import { hasLogoutIntent } from './auth';
import { inventoryAge } from './complete-packages-types';
import { useLocale } from './i18n';
import { fullDate } from './utils';
import { acceptWindowsHealthClock, windowsHealthElapsed } from './windows-health-clock';
import type { WindowsInventoryResource } from './windows-inventory-resource';
import type { Device, Metric } from './types';
import './windows-health.css';

type Reason = 'available' | 'loading' | 'unavailable' | 'awaiting' | 'not_configured' | 'authority' | 'clock';
type Reading = { state: 'current' | 'stale' | 'denied' | 'missing' | 'unknown'; value: number | null; at: string | null; source: string | null };
const emptyReading = (): Reading => ({ state: 'unknown', value: null, at: null, source: null });
const timestamp = (value: unknown): value is string => typeof value === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(value) && Number.isFinite(Date.parse(value)) && Number(value.slice(0, 4)) >= 1970 && new Date(Date.parse(value)).toISOString().slice(0, 19) === value.slice(0, 19);
function percentageReading(metric: Metric | undefined, serverNow: string, elapsed: number, lastSeen: string, checkedAt: string): Reading {
    const reading = emptyReading();
    if (!metric) return reading;
    const age = timestamp(metric.collectedAt) ? inventoryAge(serverNow, metric.collectedAt) + elapsed : Infinity;
    if (metric.quality === 'denied') reading.state = 'denied';
    else if (metric.quality === 'stale' || Number.isFinite(age) && age > 120000) reading.state = 'stale';
    else if (metric.quality !== 'healthy' || !Number.isFinite(age) || age < 0 || inventoryAge(serverNow, metric.collectedAt) < 0 || inventoryAge(checkedAt, metric.collectedAt) < 0 || metric.value === null || !Number.isFinite(metric.value) || metric.value < 0 || metric.value > 100 || metric.unit !== '%' || !timestamp(lastSeen) || inventoryAge(lastSeen, metric.collectedAt) < 0 || inventoryAge(serverNow, lastSeen) + elapsed < 0 || typeof metric.source !== 'string' || !metric.source.trim() || metric.source.length > 512) reading.state = 'missing';
    else { reading.state = 'current'; reading.value = metric.value; }
    if (timestamp(metric.collectedAt) && age >= 0 && age < 86400000) {
        reading.at = metric.collectedAt;
        reading.source = typeof metric.source === 'string' && metric.source.length <= 512 ? metric.source : null;
    }
    return reading;
}
/** Operator-only display adapter. No durable evaluation, thresholds or AI input. */
export function windowsHealthSummary(device: Device | undefined, resource: WindowsInventoryResource, elapsed: number, metadataReady: boolean) {
    let reason: Reason = 'available';
    const view = resource.view, certificate = device?.agentCertificate;
    const identities = device?.capabilities?.filter(item => item.id === 'agent_identity') ?? [];
    if (resource.loading) reason = 'loading';
    else if (resource.error || !view) reason = 'unavailable';
    else if (resource.status === 'unavailable') reason = 'unavailable';
    else if (view.deviceId === device?.id && resource.status === 'awaiting') reason = 'awaiting';
    else if (view.deviceId === device?.id && resource.status === 'not_configured') reason = 'not_configured';
    else if (!device || device.id !== view.deviceId || device.platform !== 'windows' || device.source !== 'lan' || device.synthetic || identities.length !== 1 || identities[0].status !== 'supported' || view.collectionProfile !== 'windows-inventory-v1' || !['fresh', 'stale'].includes(resource.status ?? '') || !resource.snapshot || !certificate || certificate.source !== 'guided-enrollment') reason = 'authority';
    else if (!Number.isFinite(elapsed) || elapsed < 0) reason = 'clock';
    else if (!timestamp(certificate.checkedAt) || !timestamp(certificate.expiresAt) || inventoryAge(view.serverNow, certificate.checkedAt) + elapsed < 0 || inventoryAge(view.serverNow, certificate.checkedAt) + elapsed > 120000 || inventoryAge(certificate.expiresAt, view.serverNow) <= elapsed) reason = 'authority';
    if (reason !== 'available' || !view || !device || !certificate) return { reason, contact: 'unknown' as const, receivedAt: null, disk: emptyReading(), cpu: emptyReading(), memory: emptyReading() };
    const receiptAge = view.receivedAt ? inventoryAge(view.serverNow, view.receivedAt) + elapsed : Infinity;
    const contact = !Number.isFinite(receiptAge) || receiptAge < 0 ? 'unknown' : receiptAge > 120000 ? 'stale' : 'recent';
    const reading = (metric: Metric) => metadataReady ? percentageReading(metric, view.serverNow, elapsed, device.lastSeen, certificate.checkedAt) : emptyReading();
    return { reason, contact, receivedAt: contact === 'unknown' ? null : view.receivedAt, disk: reading(device.disk), cpu: reading(device.cpu), memory: reading(device.memory) };
}
const copy = {
    en: { title: 'Windows health observations', contact: 'Agent contact', recent: 'Recent report', staleContact: 'Report is stale', unknown: 'Unknown', receipt: 'Accepted by manager', contactNote: 'Report age only. Live reachability is not checked.', disk: 'System volume', stale: 'Stale reading', denied: 'Access denied', missing: 'No usable reading', captured: 'Measured', storage: 'Inspect storage', details: 'Sources & assessment limits', diskScope: 'Caller-visible, quota-aware usage of the Windows system volume. It does not describe all volumes or physical-disk condition. This neutral reading applies no threshold. The separate system-volume capacity policy has its own assessment.', available: '', loading: 'Refreshing observations…', unavailable: 'Observations unavailable. Current state is unknown.', awaiting: 'Waiting for the first accepted report.', not_configured: 'Windows inventory has not been configured for this enrollment.', authority: 'Current device access could not be verified. Readings are hidden.', clock: 'Observation age could not be verified. Readings are hidden.', metadata: 'Device metadata is being refreshed or could not be read.' },
    de: { title: 'Windows-Health-Beobachtungen', contact: 'Agent-Kontakt', recent: 'Aktuelle Meldung', staleContact: 'Meldung veraltet', unknown: 'Unbekannt', receipt: 'Vom Manager akzeptiert', contactNote: 'Nur das Meldungsalter. Die aktuelle Erreichbarkeit wird nicht geprüft.', disk: 'Systemvolume', stale: 'Messung veraltet', denied: 'Zugriff verweigert', missing: 'Keine verwertbare Messung', captured: 'Gemessen', storage: 'Speicher ansehen', details: 'Quellen & Bewertungsgrenzen', diskScope: 'Für den Aufrufer sichtbare, kontingentabhängige Belegung des Windows-Systemvolumes. Sie beschreibt weder alle Volumes noch den Zustand physischer Datenträger. Diese neutrale Messung wendet keinen Schwellenwert an. Die separate Kapazitätsrichtlinie des Systemvolumes hat ihre eigene Bewertung.', available: '', loading: 'Beobachtungen werden aktualisiert …', unavailable: 'Beobachtungen nicht verfügbar. Der aktuelle Zustand ist unbekannt.', awaiting: 'Die erste akzeptierte Meldung steht aus.', not_configured: 'Das Windows-Inventar ist für diese Registrierung nicht eingerichtet.', authority: 'Die aktuelle Gerätefreigabe konnte nicht bestätigt werden. Messungen sind ausgeblendet.', clock: 'Das Beobachtungsalter konnte nicht bestätigt werden. Messungen sind ausgeblendet.', metadata: 'Gerätemetadaten werden aktualisiert oder konnten nicht gelesen werden.' },
};
export function WindowsHealthSummary({ device, resource, sessionKey, metadataReady, onOpenStorage, showContact = true, contact, actions }: { device: Device; resource: WindowsInventoryResource; sessionKey: string | null; metadataReady: boolean; onOpenStorage: () => void; showContact?: boolean; contact?: ReactNode; actions?: ReactNode }) {
    const [locale] = useLocale(), c = copy[locale], epoch = getProtectedRequestEpoch();
    const key = JSON.stringify([device.id, sessionKey]), view = resource.view;
    const [accepted, setAccepted] = useState<{ key: string; epoch: number; view: typeof view } | null>(null);
    useLayoutEffect(() => {
        if (!view || resource.error || resource.loading || hasLogoutIntent()) { setAccepted(null); return; }
        const ok = acceptWindowsHealthClock(key, epoch, view.serverNow, resource.elapsedMS);
        setAccepted(ok ? { key, epoch, view } : null);
    }, [key, epoch, view, resource.error, resource.loading]); // elapsedMS advances; only a new response accepts a clock.
    const elapsed = accepted?.key === key && accepted.epoch === epoch && accepted.view === view && view && !hasLogoutIntent() ? windowsHealthElapsed(key, epoch, view.serverNow, resource.elapsedMS) : Infinity;
    const summary = windowsHealthSummary(device, resource, elapsed, metadataReady), de = locale === 'de';
    const title = showContact ? c.title : contact ? (de ? 'Aktueller Stand' : 'Current status') : (de ? 'Ressourcen' : 'Resource usage');
    const readings = [
        { key: 'cpu', label: 'CPU', Icon: Cpu, value: summary.cpu },
        { key: 'memory', label: de ? 'Arbeitsspeicher' : 'Physical memory', Icon: MemoryStick, value: summary.memory },
        { key: 'disk', label: c.disk, Icon: HardDrive, value: summary.disk },
    ];
    const percentage = new Intl.NumberFormat(locale, { minimumFractionDigits: 1, maximumFractionDigits: 1 });
    return <section className={`windows-health-summary${showContact ? '' : ' windows-health-readings'}`} aria-label={title}>
        <header className="windows-health-toolbar"><h2>{title}</h2>{actions}</header>{showContact && <p className="windows-health-scope">{de ? 'Gemeldete Messwerte und Kontakt.' : 'Reported readings and contact.'}</p>}
        {summary.reason !== 'available' && <p role="status" className="windows-health-note">{c[summary.reason]}</p>}
        <div className="windows-health-cards">
            {contact}
            {showContact && <section aria-label={c.contact}><h3><Radio size={16} aria-hidden="true"/>{c.contact}</h3><strong>{summary.contact === 'recent' ? c.recent : summary.contact === 'stale' ? c.staleContact : c.unknown}</strong>{summary.receivedAt && <p>{c.receipt} · <time dateTime={summary.receivedAt}>{fullDate(summary.receivedAt)}</time></p>}<p>{c.contactNote}</p></section>}
            {readings.map(({ key, label, Icon, value }) => <section key={key} aria-label={label}>
                <h3><Icon size={16} aria-hidden="true"/>{label}</h3>
                <strong>{value.value === null ? '—' : `${percentage.format(value.value)} %`}</strong>
                {value.state !== 'current' && <span>{c[value.state]}</span>}
                {value.at && <p>{c.captured} <time dateTime={value.at}>{fullDate(value.at)}</time></p>}
                {key === 'disk' && <button type="button" className="text-button" onClick={onOpenStorage}>{c.storage}</button>}
            </section>)}
        </div>
        {summary.reason === 'available' && !metadataReady && <p className="windows-health-note" role="status">{c.metadata}</p>}
        <details className="windows-inventory-scope"><summary>{c.details}</summary>
            <p>{de ? 'Die CPU-Messung umfasst eine Prozessorgruppe. Arbeitsspeicher bezieht sich auf den nutzbaren physischen RAM. Die Prüfregeln werden darunter separat angezeigt.' : 'CPU covers one processor group. Memory refers to usable physical RAM. Check policies are shown separately below.'}</p>
            <p>{c.diskScope}</p>
            <dl>{readings.map(({key, label, value}) => value.source && <div key={key}><dt>{label}</dt><dd>{value.source}</dd></div>)}</dl>
        </details>
    </section>;
}
