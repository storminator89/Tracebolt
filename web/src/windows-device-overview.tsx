import { ArrowRight, Clock3, HardDrive, MemoryStick, RefreshCw, Terminal } from 'lucide-react';
import { useLocale } from './i18n';
import { MetricValue } from './components';
import { ResourceHistoryCharts } from './resource-history';
import { fullDate } from './utils';
import type { Device } from './types';
import type { WindowsInventoryResource } from './windows-inventory-resource';
import './windows-inventory.css';

export const inventoryCopy = {
    en: {
        title: 'Windows inventory', system: 'System', updates: 'Updates', connectivity: 'Network', storage: 'Storage', processes: 'Processes', services: 'Services', software: 'Software', hostname: 'Hostname', network: 'Interfaces', source: 'Inventory source', refresh: 'Refresh Windows inventory', loading: 'Checking Windows inventory…', captured: 'Captured', received: 'Accepted by manager', fresh: 'Recent observation', stale: 'Stale observation', awaiting: 'Waiting for the first Windows inventory report.', not_configured: 'Windows inventory is not configured for this identity.', unavailable: 'Windows inventory is unavailable.', revoked: 'This identity is no longer authorized or has expired. Inventory is hidden.', invalid: 'The Windows inventory response is inconsistent or unsupported.', timeout: 'The inventory request timed out. Refresh to try again.', session: 'Sign in again to view Windows inventory.', clock: 'The time reference changed. Refresh to verify inventory age.', healthy: 'Complete within collection scope', partial: 'Partial observation', denied: 'Permission denied', empty: 'No rows observed within this collection scope.', missing: 'No rows available. This does not establish an empty inventory.', bounds: 'Collection scope & limits', shown: 'shown', observed: 'observed', atLeast: 'at least', truncated: 'Rows omitted by collection or transfer limits', staleNote: 'Retained values describe the original capture. They do not establish current device state. Rows are hidden 24 hours after capture; this does not delete retained storage.', privacy: 'Names and local addresses may be sensitive. These are read-only, bounded Windows observations.', scope: 'Coverage depends on the local APIs and service permissions. The inventory report contains no process command lines, owners or event texts. Windows Logs and cached updates use separate local permissions.', counts: 'Counts apply to the stated collection scope. An exact count does not mean every process, service or application on the machine was visible.', search: 'Filter interface addresses', noMatches: 'No displayed rows match this filter.', name: 'Name', parent: 'Parent PID', threads: 'Threads', displayName: 'Display name', state: 'State', version: 'Version', publisher: 'Publisher', registry: 'Registry view', index: 'Index', address: 'Address', prefix: 'Prefix length', unknown: 'Not reported', resources: 'Resources', memory: 'Memory', disk: 'System volume', measured: 'Measured', lastReport: 'Last report', details: 'Sources & device details', open: 'Open Windows inventory', planned: 'Event content, online update scans, update installation, CVE matching, AI diagnostics and remote service actions are not available in this profile. The Updates tab can show separately approved cached observations.', stopped: 'Stopped', start_pending: 'Starting', stop_pending: 'Stopping', running: 'Running', continue_pending: 'Resuming', pause_pending: 'Pausing', paused: 'Paused', sourceLabel: 'Source', scopeLabel: 'Scope', about: 'About these measurements', measurementNote: 'CPU, physical memory and system-volume usage retain their own measurement times and quality. Missing data is not a healthy result. CPU collection covers one processor group only.'
    },
    de: {
        title: 'Windows-Inventar', system: 'System', updates: 'Updates', connectivity: 'Netzwerk', storage: 'Speicher', processes: 'Prozesse', services: 'Dienste', software: 'Software', hostname: 'Hostname', network: 'Schnittstellen', source: 'Inventarquelle', refresh: 'Windows-Inventar aktualisieren', loading: 'Windows-Inventar wird geprüft …', captured: 'Erfasst', received: 'Vom Manager akzeptiert', fresh: 'Aktuelle Beobachtung', stale: 'Veraltete Beobachtung', awaiting: 'Warten auf die erste Windows-Inventarmeldung.', not_configured: 'Windows-Inventar ist für diese Identität nicht eingerichtet.', unavailable: 'Windows-Inventar ist nicht verfügbar.', revoked: 'Diese Identität ist nicht mehr autorisiert oder abgelaufen. Inventar ist ausgeblendet.', invalid: 'Die Windows-Inventarantwort ist widersprüchlich oder wird nicht unterstützt.', timeout: 'Zeitüberschreitung beim Inventarabruf. Erneut aktualisieren.', session: 'Zum Anzeigen des Windows-Inventars erneut anmelden.', clock: 'Die Zeitreferenz hat sich geändert. Aktualisieren, um das Inventaralter zu prüfen.', healthy: 'Vollständig im Erfassungsumfang', partial: 'Teilweise erfasst', denied: 'Berechtigung verweigert', empty: 'Keine Zeilen innerhalb dieses Erfassungsumfangs beobachtet.', missing: 'Keine Zeilen verfügbar. Dies belegt kein leeres Inventar.', bounds: 'Erfassungsumfang & Grenzen', shown: 'angezeigt', observed: 'beobachtet', atLeast: 'mindestens', truncated: 'Zeilen durch Erfassungs- oder Übertragungsgrenzen ausgelassen', staleNote: 'Gespeicherte Werte beschreiben die ursprüngliche Erfassung. Sie belegen keinen aktuellen Gerätezustand. Zeilen werden 24 Stunden nach Erfassung ausgeblendet; gespeicherte Daten werden dadurch nicht gelöscht.', privacy: 'Namen und lokale Adressen können sensible Angaben enthalten. Dies sind lesende, begrenzte Windows-Beobachtungen.', scope: 'Die Abdeckung hängt von lokalen APIs und Dienstberechtigungen ab. Der Inventarbericht enthält keine Prozessbefehlszeilen, Besitzer oder Meldungstexte. Windows-Logs und der Update-Cache haben eigene lokale Freigaben.', counts: 'Zahlen gelten für den angegebenen Erfassungsumfang. Eine exakte Zahl bedeutet nicht, dass jeder Prozess, Dienst oder jedes Programm des Geräts sichtbar war.', search: 'Schnittstellenadressen filtern', noMatches: 'Keine angezeigten Zeilen entsprechen diesem Filter.', name: 'Name', parent: 'Übergeordnete PID', threads: 'Threads', displayName: 'Anzeigename', state: 'Zustand', version: 'Version', publisher: 'Herausgeber', registry: 'Registrierungsansicht', index: 'Index', address: 'Adresse', prefix: 'Präfixlänge', unknown: 'Nicht gemeldet', resources: 'Ressourcen', memory: 'Arbeitsspeicher', disk: 'Systemvolume', measured: 'Messung', lastReport: 'Letzte Meldung', details: 'Quellen & Gerätedetails', open: 'Windows-Inventar öffnen', planned: 'Ereignisinhalte, Online-Updatesuchen, Updateinstallation, CVE-Abgleich, KI-Diagnosen und entfernte Dienstaktionen sind in diesem Profil nicht verfügbar. Der Bereich Updates kann separat freigegebene Cache-Beobachtungen anzeigen.', stopped: 'Gestoppt', start_pending: 'Wird gestartet', stop_pending: 'Wird gestoppt', running: 'Läuft', continue_pending: 'Wird fortgesetzt', pause_pending: 'Wird pausiert', paused: 'Pausiert', sourceLabel: 'Quelle', scopeLabel: 'Umfang', about: 'Hinweise zu diesen Messungen', measurementNote: 'CPU, physischer Arbeitsspeicher und Systemvolume behalten ihre eigenen Messzeiten und Datenqualität. Fehlende Daten bedeuten keinen gesunden Zustand. Die CPU-Erfassung umfasst nur eine Prozessorgruppe.'
    },
};

export function InventoryState({ resource, quiet = false, onOpen, showRefresh = true }: { resource: WindowsInventoryResource; quiet?: boolean; onOpen?: () => void; showRefresh?: boolean }) {
    const [locale] = useLocale(), c = inventoryCopy[locale];
    const quietCapture = quiet && resource.snapshot && resource.status === 'fresh' && !resource.loading && !resource.error;
    return <div className={`windows-inventory-state${quietCapture ? ' windows-inventory-state-quiet' : ''}`} aria-busy={resource.loading}>
        <div className="windows-inventory-state-line">
            <div className="windows-inventory-state-copy">
                <strong className={quietCapture ? 'sr-only' : undefined} role={resource.error ? 'alert' : 'status'}>{resource.error ? c[resource.error] : resource.loading ? c.loading : resource.status ? c[resource.status] : c.unavailable}</strong>
                {resource.snapshot && !quietCapture && <span className="windows-inventory-capture"><Clock3 size={13} aria-hidden="true"/><time dateTime={resource.snapshot.collectedAt} title={c.captured}>{fullDate(resource.snapshot.collectedAt)}</time></span>}
            </div>
            {onOpen
                ? <button type="button" className="text-button" onClick={onOpen}>{c.open}<ArrowRight size={14} aria-hidden="true"/></button>
                : showRefresh && <button type="button" className="button small" disabled={resource.loading || resource.error === 'session'} onClick={resource.refresh}><RefreshCw size={14} aria-hidden="true" className={resource.loading ? 'spin' : undefined}/>{c.refresh}</button>}
        </div>
        {resource.status === 'stale' && <p className="windows-inventory-caution">{c.staleNote}</p>}
    </div>;
}

export function WindowsDeviceOverview({ device, resource, sessionKey, onInventory, reportsAvailable = true }: { device: Device; resource: WindowsInventoryResource; sessionKey: string | null; onInventory?: () => void; reportsAvailable?: boolean }) {
    const [locale] = useLocale(), c = inventoryCopy[locale];
    return <div className="windows-device-overview">
        <section className="windows-overview-resources" aria-label={c.resources}>
            <header className="windows-inventory-section-header"><h2>{c.resources}</h2>{!reportsAvailable && <span>{locale === 'de' ? 'Letzte bestätigte Werte' : 'Last confirmed readings'}</span>}</header>
            <dl className="windows-overview-metrics">{[{ label: 'CPU', metric: device.cpu, icon: Terminal }, { label: c.memory, metric: device.memory, icon: MemoryStick }, { label: c.disk, metric: device.disk, icon: HardDrive }].map(({ label, metric, icon: Icon }) => <div key={label}>
                <dt><Icon size={16} aria-hidden="true"/>{label}</dt>
                <dd><MetricValue metric={metric} precision={1}/>{metric.collectedAt && <time className="device-metric-time" dateTime={metric.collectedAt}>{fullDate(metric.collectedAt)}</time>}</dd>
            </div>)}</dl>
            <ResourceHistoryCharts deviceId={device.id} sessionKey={sessionKey} ready={resource.error !== 'session'} platform="windows"/>
        </section>
        {onInventory && <section className="windows-overview-inventory" aria-label={c.title}>
            <header className="windows-inventory-section-header"><h2>{c.title}</h2></header>
            <InventoryState resource={resource} onOpen={onInventory}/>
        </section>}
    </div>;
}
export function WindowsObservationNotes() {
    const [locale] = useLocale(), c = inventoryCopy[locale];
    return <div className="windows-inventory-scope"><p>{c.measurementNote}</p><p>{c.scope}</p></div>;
}
