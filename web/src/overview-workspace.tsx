import type { Device } from './types';
import { t, useLocale } from './i18n';
import { ChevronRight, Clock3, Database } from 'lucide-react';
import { SectionHead } from './components';
import { reportTimestamp } from './report-time';
import { fullDate } from './utils';
import './overview-workspace.css';

const copy = {
    en: {
        context: 'Data context', snapshot: 'Overview as of', unknown: 'Time unavailable',
        lan: 'LAN agent reports', local: 'Demo and local sources', demo: 'Synthetic examples only',
        refreshing: 'Refreshing overview… Previous snapshot shown.',
        failed: 'Refresh unavailable. Previous snapshot shown.',
        linux: 'Linux Health incidents', windows: 'Windows incidents in Devices',
    },
    de: {
        context: 'Datenkontext', snapshot: 'Stand der Übersicht', unknown: 'Zeit nicht verfügbar',
        lan: 'Meldungen der LAN-Agenten', local: 'Demo und lokale Quellen', demo: 'Nur synthetische Beispiele',
        refreshing: 'Übersicht wird aktualisiert … Vorheriger Stand wird angezeigt.',
        failed: 'Aktualisierung nicht verfügbar. Vorheriger Stand wird angezeigt.',
        linux: 'Linux-Health-Vorfälle', windows: 'Windows-Vorfälle unter Geräte',
    },
} as const;

/** Presentation only. generatedAt describes this overview, never the age of
 * device, Health or application-check evidence. Each owner retains its clock. */
export function OverviewContext({ generatedAt, lan, demoOnly = false, loading, failed }: {
    generatedAt: string; lan: boolean; demoOnly?: boolean; loading: boolean; failed: boolean;
}) {
    const [locale] = useLocale(), c = copy[locale];
    return <section className="overview-context" aria-label={c.context}>
        <div className="overview-context-line">
            <strong><Database size={14} aria-hidden="true"/>{lan ? c.lan : demoOnly ? c.demo : c.local}</strong>
            <span><Clock3 size={14} aria-hidden="true"/><span className="sr-only">{c.snapshot}</span> {reportTimestamp(generatedAt) ? <time dateTime={generatedAt}>{fullDate(generatedAt)}</time> : c.unknown}</span>
        </div>
        {(loading || failed) && <p className="overview-context-notice" role="status">{loading ? c.refreshing : c.failed}</p>}
    </section>;
}

export function OverviewWorkScope({ lan, onDevices }: { lan: boolean; onDevices: () => void }) {
    const [locale] = useLocale(), c = copy[locale];
    if (!lan) return null;
    return <div className="overview-work-scope"><p>{c.linux}</p><button className="text-button" onClick={onDevices}>{c.windows}</button></div>;
}

type StatusGroup = { status: string; label: string; count: number };

// The manager combines stale and unknown in unknownDevices. Use separate
// device counts for both so every arc matches its inventory filter.
export function FleetSummary({ total, sources, groups, onFilter }: {
    total: number; sources: string; groups: StatusGroup[]; onFilter: (status: string) => void;
}) {
    const [locale] = useLocale();
    const complete = total > 0 && groups.reduce((sum, group) => sum + group.count, 0) === total;
    const percent = new Intl.NumberFormat(locale, { style: 'percent', maximumFractionDigits: 1 });
    const segments = groups.filter(group => group.count > 0);
    let offset = 0;
    return <section className="panel fleet-summary" aria-label={t('Geräte im Überblick')}>
        <SectionHead title={t('Geräte im Überblick')}/>
        <div className="summary-strip">
            <div className="fleet-ring">
                <svg viewBox="0 0 200 200" aria-hidden="true" focusable="false">
                    <circle cx="100" cy="100" r="85" fill="none" stroke="var(--line)" strokeWidth="17"/>
                    {complete && segments.map(({ count, status, label }) => {
                        const length = count / total * 100;
                        const gap = segments.length > 1 ? Math.min(0.65, length / 5) : 0;
                        const start = offset + gap / 2;
                        offset += length;
                        return <circle key={status} className={status} cx="100" cy="100" r="85" pathLength="100"
                            fill="none" stroke="var(--segment)" strokeWidth="18" transform="rotate(-90 100 100)"
                            strokeDasharray={`${length - gap} 100`} strokeDashoffset={-start} onClick={() => onFilter(status)}>
                            <title>{label} · {count}</title>
                        </circle>;
                    })}
                </svg>
                <button className="fleet-total" onClick={() => onFilter('all')}>
                    <span>{t('Geräte gesamt')}</span>
                    <div><strong>{total}</strong>{sources && <span>{sources}</span>}</div>
                </button>
            </div>
            <div className="fleet-legend">
                {groups.map(({ status, label, count }) => <button key={status} className={status} aria-label={`${label} ${count}`} onClick={() => onFilter(status)}>
                    <i aria-hidden="true"/><span>{label}</span><strong>{count}</strong>
                    {complete && <small aria-hidden="true">{percent.format(count / total)}</small>}
                    <ChevronRight size={15} aria-hidden="true"/>
                </button>)}
            </div>
        </div>
    </section>;
}

export type FleetOrder = 'priority' | 'cpu' | 'memory' | 'disk';

export function fleetOrderLabel(order: FleetOrder) {
    return { priority: t('Status'), cpu: 'CPU', memory: t('Arbeitsspeicher'), disk: t('Datenträger') }[order];
}

export function FleetOrderPicker({ order, onChange }: { order: FleetOrder; onChange: (value: FleetOrder) => void }) {
    const [locale] = useLocale();
    return <div className="fleet-order" role="group" aria-label={locale === 'de' ? 'Geräte nach Status oder Auslastung' : 'Devices by status or utilization'}>
        {(['priority', 'cpu', 'memory', 'disk'] as const).map(value =>
            <button type="button" key={value} aria-pressed={order === value} onClick={() => onChange(value)}>
                {fleetOrderLabel(value)}
            </button>)}
    </div>;
}

// Rank the full snapshot before limiting the table. A missing, stale or
// untrusted observation must never compete with a real zero.
export function rankedDevices(devices: Device[], order: Exclude<FleetOrder, 'priority'>) {
    return devices.filter(device => {
        const { value, quality, unit, collectedAt } = device[order];
        return device.status !== 'stale' && quality === 'healthy' && unit === '%' && reportTimestamp(collectedAt)
            && value !== null && Number.isFinite(value) && value >= 0 && value <= 100;
    }).sort((a, b) => b[order].value! - a[order].value! || a.id.localeCompare(b.id));
}
