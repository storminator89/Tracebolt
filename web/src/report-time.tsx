import type { Device } from './types';
import { useLocale } from './i18n';
import { fullDate, relativeTime } from './utils';

import { noReportTimestamp, reportTimestamp } from './report-timestamps';
export { noReportTimestamp, reportTimestamp } from './report-timestamps';

export function ReportTime({ device, full = false, className, available = true }: { device: Device; full?: boolean; className?: string; available?: boolean }) {
    const [locale] = useLocale();
    if (device.source === 'lan' && !device.synthetic && !reportTimestamp(device.lastSeen)) return <span className={className}>{available && noReportTimestamp(device.lastSeen) ? locale === 'de' ? 'Noch keine Meldung erfasst' : 'No report recorded yet' : locale === 'de' ? 'Meldungsstatus nicht verfügbar' : 'Report status unavailable'}</span>;
    return <time dateTime={device.lastSeen} title={fullDate(device.lastSeen)} className={className}>{full ? fullDate(device.lastSeen) : relativeTime(device.lastSeen)}</time>;
}
