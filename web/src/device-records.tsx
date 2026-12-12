import { ChevronRight } from 'lucide-react';
import { AgentCertificatePanel } from './agent-certificate';
import { MetricValue, Source } from './components';
import { DeviceObservationNotes } from './device-essentials';
import { EndpointIdentityPanel } from './endpoint-identity';
import type { EndpointIdentityResource } from './endpoint-identity-resource';
import { t, ui, useLocale } from './i18n';
import { reportTimestamp, ReportTime } from './report-time';
import { SoftwareOverview } from './software-overview';
import type { Device } from './types';
import { fullDate, platformLabels, qualityLabels } from './utils';
import { WindowsObservationNotes } from './windows-device-overview';
import './device-records.css';

export function DeviceDetailsRecord({ device, endpoint, reportsAvailable, showCertificate, onOpenPackages }: {
    device: Device;
    endpoint?: EndpointIdentityResource;
    reportsAvailable: boolean;
    showCertificate: boolean;
    onOpenPackages: () => void;
}) {
    const [locale] = useLocale(), de = locale === 'de';
    const isLAN = device.source === 'lan' && !device.synthetic;
    const provenance = device.synthetic ? t('Demodaten ohne Geräteverbindung.') : isLAN ? t('Nur akzeptierte Agentenmeldungen.') : t('Nur vom {0}-Collector erfasste Daten.', { '0': platformLabels[device.platform] });
    return <div className="device-records">
        <section className="device-record-facts" aria-labelledby="device-record-heading">
            <header><h2 id="device-record-heading">{de ? 'Geräteprofil' : 'Device profile'}</h2><p className="provenance-notice">{provenance}</p></header>
            <dl>
                {device.platform === 'windows' && <div><dt>{de ? 'Gemeldetes Betriebssystem' : 'Reported operating system'}</dt><dd>{!isLAN || reportTimestamp(device.lastSeen) ? device.os : (de ? 'Nicht gemeldet' : 'Not reported')}</dd></div>}
                <div><dt>{t('Laufzeit')}</dt><dd>{device.uptime ? ui(device.uptime) : t('Nicht verfügbar')}</dd></div>
                <div><dt>{de ? 'Agent-Version' : 'Agent version'}</dt><dd>{device.agentVersion && device.agentVersion !== 'unknown' ? device.agentVersion : t('Nicht verfügbar')}</dd></div>
                <div><dt>{isLAN ? (de ? 'Letzte Erfassung' : 'Last report captured') : t('Letzter Kontakt')}</dt><dd><ReportTime device={device} full available={reportsAvailable}/></dd></div>
            </dl>
        </section>
        {showCertificate && <AgentCertificatePanel value={device.agentCertificate}/>}
        {endpoint && <EndpointIdentityPanel resource={endpoint}/>}
        {endpoint && <SoftwareOverview deviceId={device.id} onOpenPackages={onOpenPackages}/>}
        <details className="device-technical device-record-disclosure">
            <summary>{de ? 'Geräteprofil & technische Details' : 'Device profile & technical details'}<ChevronRight size={15} aria-hidden="true"/></summary>
            <dl className="device-record-grid">
                <div><dt>{t('Gerätename')}</dt><dd>{device.name}</dd></div>
                <div><dt>{t('Standort')}</dt><dd>{device.site}</dd></div>
                <div><dt>{t('Gruppe')}</dt><dd>{device.group}</dd></div>
                {device.source !== 'lan' && <div><dt>{t('IP-Adresse')}</dt><dd>{device.ip || t('Nicht erfasst')}</dd></div>}
                {isLAN && <div><dt>{de ? 'Geräte-ID' : 'Device ID'}</dt><dd><code>{device.id}</code></dd></div>}
            </dl>
            {device.tags.length > 0 && <ul className="device-record-tags">{device.tags.map(tag => <li key={tag}>{tag}</li>)}</ul>}
            <div className="device-observation-record">
                <h3>{reportsAvailable ? (de ? 'Messwerte und Quellen' : 'Readings and sources') : (de ? 'Letzte bestätigte Werte' : 'Last confirmed readings')}</h3>
                <dl className="device-record-grid device-metrics">
                    {[{ label: 'CPU', metric: device.cpu }, { label: t('Arbeitsspeicher'), metric: device.memory }, { label: device.platform === 'windows' ? (de ? 'Systemvolume' : 'System volume') : t('Datenträger'), metric: device.disk }].map(({ label, metric }) => <div key={label}><dt>{label}</dt><dd><MetricValue precision={1} metric={metric}/><span className="device-record-source">{metric.source}</span></dd></div>)}
                </dl>
                <p className="quality-explainer">{t('Fehlende Daten bedeuten nicht, dass das Gerät gesund ist.')}</p>
                {device.platform === 'windows' ? <WindowsObservationNotes/> : <DeviceObservationNotes platform={device.platform}/>}
            </div>
        </details>
    </div>;
}

export function DeviceEvidenceRecord({ evidence }: { evidence: Device['evidence'] }) {
    const [locale] = useLocale(), de = locale === 'de';
    return <section className="device-evidence-record" aria-labelledby="device-evidence-heading">
        <h2 id="device-evidence-heading">{de ? 'Belege' : 'Evidence'}</h2>
        {evidence.length === 0 ? <p className="quiet-empty">{t('Für dieses Gerät sind keine Belege verfügbar.')}</p> : <ul>
            {evidence.map(item => <li id={`evidence-${item.id}`} key={item.id}>
                <div className="device-evidence-heading"><strong>{item.title}</strong><span className={`quality-pill quality-${item.quality}`}>{qualityLabels[item.quality]}</span><time dateTime={item.collectedAt}>{fullDate(item.collectedAt)}</time></div>
                <div className="device-evidence-body"><div><code>{item.value || t('Kein Wert vorhanden')}</code>{item.synthetic && <Source synthetic/>}</div>{item.detail && <p>{item.detail}</p>}<p>{item.source}</p></div>
            </li>)}
        </ul>}
    </section>;
}
