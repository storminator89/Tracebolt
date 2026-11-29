import { fullDate } from './utils';
import type { WindowsInventoryResource } from './windows-inventory-resource';
import type { WindowsProcessMetric, WindowsProcessMetrics } from './windows-process-metrics-types';
export const processMetricsCopy = {
    en: { cpu: 'CPU (% of one logical processor)', ram: 'Working-set RAM (bytes)', missing: 'No process CPU or RAM values in this report. These measurements require separate local consent.', expired: 'The process CPU and RAM capture has expired.', note: 'CPU is a percentage of one logical processor and may exceed 100%. RAM is the working set in bytes, not private or committed memory. Values are matched only within this inventory generation.', stale: 'Stale process metrics. These values describe the original capture, not current usage.', captured: 'Process metrics captured', received: 'Accepted by manager', count: (rows: number, selected: number) => `${rows} of ${selected} selected process metric rows reported`, readings: (cpu: number, ram: number) => `CPU measured for ${cpu} · RAM measured for ${ram}`, deniedRows: (count: number) => `Access denied for ${count}`, truncated: 'Process metric rows omitted by collection or transfer limits.', unavailable: 'Unavailable', denied: 'Access denied', 'first-sample': 'First sample; waiting for CPU interval', reset: 'CPU interval reset; waiting for next sample' },
    de: { cpu: 'CPU (% eines logischen Prozessors)', ram: 'RAM-Arbeitssatz (Bytes)', missing: 'Dieser Bericht enthält keine Messwerte für Prozess-CPU oder RAM. Diese Messung erfordert eine eigene Zustimmung am Gerät.', expired: 'Die Erfassung von Prozess-CPU und RAM ist abgelaufen.', note: 'CPU ist der Prozentanteil eines logischen Prozessors und kann 100 % überschreiten. RAM ist der Arbeitssatz in Bytes, nicht privater oder zugesicherter Speicher. Werte werden nur innerhalb dieser Inventargeneration zugeordnet.', stale: 'Veraltete Prozessmesswerte. Diese Werte beschreiben die ursprüngliche Erfassung, nicht den aktuellen Verbrauch.', captured: 'Prozessmesswerte erfasst', received: 'Vom Manager akzeptiert', count: (rows: number, selected: number) => `${rows} von ${selected} ausgewählten Prozessmesszeilen gemeldet`, readings: (cpu: number, ram: number) => `CPU bei ${cpu} gemessen · RAM bei ${ram} gemessen`, deniedRows: (count: number) => `Zugriff bei ${count} verweigert`, truncated: 'Prozessmesszeilen durch Erfassungs- oder Übertragungsgrenzen ausgelassen.', unavailable: 'Nicht verfügbar', denied: 'Zugriff verweigert', 'first-sample': 'Erste Messung; CPU-Intervall ausstehend', reset: 'CPU-Intervall zurückgesetzt; nächste Messung ausstehend' },
};
export function processMetricCells(row: WindowsProcessMetric | undefined, locale: 'en' | 'de'): string[] {
    const c = processMetricsCopy[locale];
    return [row?.cpuQuality === 'observed' && row.cpuPercent !== null ? `${row.cpuPercent.toLocaleString(locale, { maximumSignificantDigits: 15 })} %` : c[row?.cpuQuality && row.cpuQuality !== 'observed' ? row.cpuQuality : 'unavailable'], row?.memoryQuality === 'observed' && row.memoryBytes !== null ? BigInt(row.memoryBytes).toLocaleString(locale) : c[row?.memoryQuality && row.memoryQuality !== 'observed' ? row.memoryQuality : 'unavailable']];
}
function metricCoverage({ rows }: WindowsProcessMetrics) {
    return {
        cpu: rows.filter(row => row.cpuQuality === 'observed').length,
        ram: rows.filter(row => row.memoryQuality === 'observed').length,
        denied: rows.filter(row => row.cpuQuality === 'denied' || row.memoryQuality === 'denied').length,
    };
}
export function WindowsProcessMetricsSummary({ resource, locale }: { resource: WindowsInventoryResource; locale: 'en' | 'de' }) {
    const c = processMetricsCopy[locale], metrics = resource.processMetrics;
    if (!metrics) {
        if (resource.loading) return null;
        return <span>{resource.view?.processMetrics ? c.expired : locale === 'de' ? 'Keine Messwerte verfügbar' : 'No measurements available'}</span>;
    }
    const { cpu, ram, denied } = metricCoverage(metrics);
    const selected = metrics.observedCount;
    if (selected === 0) return <span>{locale === 'de' ? 'Keine Prozesse für die Messung erfasst' : 'No processes selected for measurement'}</span>;
    return <>
        <span>{`CPU ${cpu}/${selected}`}</span>
        <span>{`RAM ${ram}/${selected}`}</span>
        {denied > 0 && <span>{c.deniedRows(denied)}</span>}
        {resource.processMetricsStale && <span>{locale === 'de' ? 'Messwerte veraltet' : 'Stale measurements'}</span>}
    </>;
}
export function WindowsProcessMetricsNote({ resource, locale }: { resource: WindowsInventoryResource; locale: 'en' | 'de' }) {
    const c = processMetricsCopy[locale], metrics = resource.processMetrics;
    if (!metrics) return resource.view?.processMetrics ? null : <p className="windows-inventory-exclusions">{c.missing}</p>;
    const { cpu, ram, denied } = metricCoverage(metrics);
    return <div className="windows-process-metrics-note">
        <dl>
            <div><dt>{c.captured}</dt><dd><time dateTime={metrics.collectedAt}>{fullDate(metrics.collectedAt)}</time></dd></div>
            {resource.view?.receivedAt && <div><dt>{c.received}</dt><dd><time dateTime={resource.view.receivedAt}>{fullDate(resource.view.receivedAt)}</time></dd></div>}
            <div><dt>{locale === 'de' ? 'Messumfang' : 'Measurement coverage'}</dt><dd><span>{c.count(metrics.rows.length, metrics.observedCount)}</span><span>{c.readings(cpu, ram)}{denied > 0 && <> · {c.deniedRows(denied)}</>}</span></dd></div>
        </dl>
        {metrics.truncated && <p>{c.truncated}</p>}
        {resource.processMetricsStale && <p className="windows-inventory-caution">{c.stale}</p>}
        <p>{c.note}</p>
    </div>;
}
