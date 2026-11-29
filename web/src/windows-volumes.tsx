import type { ReactNode } from 'react';
import { inventoryAge } from './complete-packages-types';
import { useLocale } from './i18n';
import { fullDate } from './utils';
import type { WindowsInventoryResource } from './windows-inventory-resource';
const copy = {
    en: { title: 'Volumes', missing: 'No volume report available.', observed: 'Enumeration complete within scope', bounded: 'Bounded enumeration', partial: 'Partial enumeration', denied: 'Access denied', unavailable: 'Unavailable', rowObserved: 'Capacity observed', captured: 'Storage captured', stale: 'Stale storage observation. Values describe the original capture.', shown: 'shown', observedCount: 'observed', atLeast: 'at least', omitted: 'Limited by collection or report size', empty: 'No local volumes were visible to the agent.', volume: 'Volume GUID', type: 'Type', quality: 'Capacity quality', total: 'Caller total', free: 'Physical free', available: 'Caller available', unknown: 'Not available', scope: 'Caller-visible local volume GUIDs only. No labels, mount paths, serial numbers or network drives. Capacity failures are per volume; enumeration completeness does not imply every capacity was readable.', quota: 'Physical free can exceed caller total. IEC units are abbreviated; exact bytes are available on each value. No used-space total is inferred.', fixed: 'Fixed', removable: 'Removable', cdrom: 'Optical', ramdisk: 'RAM disk', unknownType: 'Unknown' },
    de: { title: 'Volumes', missing: 'Keine Volume-Meldung verfügbar.', observed: 'Auflistung im Umfang vollständig', bounded: 'Begrenzte Auflistung', partial: 'Teilweise aufgelistet', denied: 'Zugriff verweigert', unavailable: 'Nicht verfügbar', rowObserved: 'Kapazität erfasst', captured: 'Speicher erfasst', stale: 'Veraltete Speicherbeobachtung. Werte beschreiben die ursprüngliche Erfassung.', shown: 'angezeigt', observedCount: 'beobachtet', atLeast: 'mindestens', omitted: 'Durch Erfassung oder Berichtsgröße begrenzt', empty: 'Für den Agenten waren keine lokalen Volumes sichtbar.', volume: 'Volume-GUID', type: 'Typ', quality: 'Kapazitätsqualität', total: 'Aufrufer-Gesamt', free: 'Physisch frei', available: 'Aufrufer-verfügbar', unknown: 'Nicht verfügbar', scope: 'Nur für den Aufrufer sichtbare lokale Volume-GUIDs. Keine Namen, Einhängepfade, Seriennummern oder Netzlaufwerke. Kapazitätsfehler gelten pro Volume; eine vollständige Auflistung bedeutet nicht, dass jede Kapazität lesbar war.', quota: 'Physisch frei kann das Aufrufer-Gesamt übersteigen. IEC-Einheiten sind abgekürzt; exakte Bytes stehen an jedem Wert bereit. Daraus wird kein belegter Gesamtspeicher abgeleitet.', fixed: 'Fest', removable: 'Wechselmedium', cdrom: 'Optisch', ramdisk: 'RAM-Disk', unknownType: 'Unbekannt' },
};
/** BigInt throughout: presentation never rounds a uint64 through Number. */
export function volumeBytes(bytes: string, locale: 'en' | 'de'): string {
    const value = BigInt(bytes), units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'];
    let unit = 0, scale = 1n;
    while (unit < units.length - 1 && value >= scale * 1024n) { scale *= 1024n; unit++; }
    const whole = value / scale, tenth = value % scale * 10n / scale;
    return `${value % scale ? '≈ ' : ''}${whole}${tenth ? `${locale === 'de' ? ',' : '.'}${tenth}` : ''} ${units[unit]}`;
}
export function WindowsStoragePanel({ resource }: { resource: WindowsInventoryResource }) {
    const [locale] = useLocale(), c = copy[locale], volumes = resource.volumes;
    if (!volumes) {
        const { view, elapsedMS } = resource;
        const expired = view?.volumes && Number.isFinite(elapsedMS) && inventoryAge(view.serverNow, view.volumes.collectedAt) + elapsedMS >= 86400000;
        return <p role="status" className="windows-inventory-empty">{expired ? locale === 'de' ? 'Die Volume-Erfassung ist abgelaufen.' : 'The volume capture expired.' : c.missing}</p>;
    }
    const headers = [c.volume, c.type, c.total, c.available, c.free, c.quality];
    const count = `${volumes.rows.length} ${c.shown} · ${volumes.countExact ? '' : `${c.atLeast} `}${volumes.observedCount} ${c.observedCount}`;
    const showCount = volumes.quality === 'observed' || volumes.quality === 'bounded' || volumes.quality === 'partial';
    const state = [
        showCount && !volumes.rows.length && volumes.quality === 'observed' ? c.empty : showCount ? count : c[volumes.quality],
        volumes.truncated ? c.omitted : volumes.quality === 'partial' ? c.partial : null,
        resource.volumesStale ? c.stale : null,
    ].filter(Boolean).join(' · ');
    const bytes = (value: string | undefined): ReactNode => value === undefined ? c.unknown : <span title={`${value} ${locale === 'de' ? 'Bytes' : 'bytes'}`} aria-label={`${value} ${locale === 'de' ? 'Bytes' : 'bytes'}`}>{volumeBytes(value, locale)}</span>;
    return <section aria-label={c.title}>
        <div className="windows-inventory-section-header"><h3>{c.title}</h3><span className="windows-inventory-times"><time dateTime={volumes.collectedAt} title={c.captured}>{fullDate(volumes.collectedAt)}</time></span></div>
        <p role="status" className="windows-inventory-count">{state}</p>
        {volumes.rows.length ? <div className="windows-inventory-table-wrap"><table className="windows-inventory-table"><caption className="sr-only">{c.title}</caption><thead><tr>{headers.map(h => <th key={h} scope="col">{h}</th>)}</tr></thead><tbody>{volumes.rows.map(row => {
            const cells = [row.volumeId, row.driveType === 'unknown' ? c.unknownType : c[row.driveType], bytes(row.capacity?.totalBytes), bytes(row.capacity?.availableBytes), bytes(row.capacity?.freeBytes), row.quality === 'observed' ? c.rowObserved : c[row.quality]];
            return <tr key={row.volumeId}>{cells.map((cell, index) => <td key={index} data-label={headers[index]}>{cell}</td>)}</tr>;
        })}</tbody></table></div> : null}
        {volumes.rows.length > 0
            ? <p className="windows-inventory-exclusions">{locale === 'de' ? 'Gesamt und verfügbar können durch Benutzerkontingente begrenzt sein.' : 'Caller total and available can be quota-limited.'}</p>
            : volumes.quality !== 'observed' && <p className="windows-inventory-empty">{locale === 'de' ? 'Keine Volume-Zeilen in dieser Erfassung verfügbar.' : 'No volume rows are available from this capture.'}</p>}
        <details className="windows-inventory-scope"><summary>{locale === 'de' ? 'Quelle & Kapazitätsgrenzen' : 'Source & capacity limits'}</summary><p>{c.scope}</p><p>{c.quota}</p></details>
    </section>;
}
