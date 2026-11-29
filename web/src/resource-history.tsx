import { memo, useId, useMemo, useState } from 'react';
import { useOperator } from './auth';
import { useLocale } from './i18n';
import { fullDate } from './utils';
import { useResourceHistory } from './resource-history-resource';
import { resourceSegments, type ResourceHistory, type ResourceKey, type ResourceMetric } from './resource-history-types';
import { historyHours, historyIntervals, inHistoryInterval, type HistoryHours, type HistoryInterval } from './resource-history-analysis';
import { ResourceHistorySummary } from './resource-history-summary';
import './resource-history.css';

const copy = {
    en: { title: 'Resource history', memory: 'Memory', disk: 'Root filesystem', empty: 'History will appear as reports arrive.', unknown: 'No valid measurements', loading: 'Loading history…', unavailable: 'History is unavailable.', invalid: 'History could not be verified. Refresh to try again.', session: 'Sign in again to view history.', retry: 'Retry', revoked: 'Device revoked', expired: 'Device certificate expired', not_configured: 'History is unavailable for this enrollment.', detail: 'About this history', note: 'The last accepted sample per minute is plotted. Gaps show missing measurements.', comparison: 'Choose 1, 6 or 12 hours to compare. History is retained for 24 hours.', diskNote: 'Usage of the root filesystem.', keyboard: 'Use the left and right arrow keys to inspect measurements.', valid: 'observations' },
    de: { title: 'Ressourcenverlauf', memory: 'Arbeitsspeicher', disk: 'Root-Dateisystem', empty: 'Der Verlauf entsteht mit eingehenden Meldungen.', unknown: 'Keine gültigen Messungen', loading: 'Verlauf wird geladen …', unavailable: 'Verlauf nicht verfügbar.', invalid: 'Verlauf konnte nicht geprüft werden. Erneut versuchen.', session: 'Zum Anzeigen des Verlaufs erneut anmelden.', retry: 'Erneut versuchen', revoked: 'Gerät widerrufen', expired: 'Gerätezertifikat abgelaufen', not_configured: 'Verlauf für diese Registrierung nicht verfügbar.', detail: 'Hinweise zum Verlauf', note: 'Pro Minute erscheint die letzte akzeptierte Messung. Lücken zeigen fehlende Messwerte.', comparison: 'Für einen Vergleich 1, 6 oder 12 Stunden wählen. Der Verlauf reicht 24 Stunden zurück.', diskNote: 'Belegung des Root-Dateisystems.', keyboard: 'Mit den Pfeiltasten links und rechts Messungen prüfen.', valid: 'Messungen' },
};
const W = 360, H = 128, LEFT = 29, RIGHT = 8, TOP = 12, BOTTOM = 24, width = W - LEFT - RIGHT, height = H - TOP - BOTTOM;
// Metadata age ticks do not change the history snapshot. Reuse its SVG render;
// new snapshots, locale subscriptions and local inspection still update it.
const ResourceChart = memo(function ResourceChart({ view, metric, label, interval, periodLabel }: { view: ResourceHistory; metric: ResourceKey; label: string; interval: HistoryInterval; periodLabel: string }) {
    const [locale] = useLocale(), c = copy[locale], description = useId(), [selected, setSelected] = useState<ResourceMetric | null>(null);
    const segments = useMemo(() => resourceSegments(view, metric).map(segment => segment.filter(point => inHistoryInterval(point.collectedAt, interval))).filter(segment => segment.length), [view, metric, interval]), points = useMemo(() => segments.flat(), [segments]);
    const start = Date.parse(interval.start), end = Date.parse(interval.end), x = (at: string) => LEFT + (Date.parse(at) - start) / (end - start) * width, y = (value: number) => TOP + (100 - value) / 100 * height;
    const sample = selected && points.find(point => point.collectedAt === selected.collectedAt) || null;
    const time = (at: number) => new Intl.DateTimeFormat(locale, { hour: '2-digit', minute: '2-digit' }).format(at);
    const line = (segment: ResourceMetric[]) => segment.map((point, i) => `${i ? 'L' : 'M'}${x(point.collectedAt).toFixed(2)},${y(point.value!).toFixed(2)}`).join(' ');
    return <figure className={`resource-history-chart ${metric}`}><figcaption><span>{label}</span><span className="resource-history-unit">%</span></figcaption>
        <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`${label} · ${periodLabel}. ${points.length} ${c.valid}. ${c.keyboard}`} aria-describedby={description} tabIndex={points.length ? 0 : undefined}
            onPointerMove={event => { const rect = event.currentTarget.getBoundingClientRect(), target = start + (((event.clientX - rect.left) / rect.width * W - LEFT) / width) * (end - start); const nearest = points.reduce<ResourceMetric | null>((best, point) => !best || Math.abs(Date.parse(point.collectedAt) - target) < Math.abs(Date.parse(best.collectedAt) - target) ? point : best, null); setSelected(nearest && Math.abs(Date.parse(nearest.collectedAt) - target) <= 120000 ? nearest : null); }}
            onPointerLeave={() => setSelected(null)} onBlur={() => setSelected(null)} onKeyDown={event => { if (!points.length || !['ArrowLeft', 'ArrowRight', 'Home', 'End', 'Escape'].includes(event.key)) return; event.preventDefault(); if (event.key === 'Escape') { setSelected(null); return; } const index = sample ? points.indexOf(sample) : points.length; setSelected(points[event.key === 'Home' ? 0 : event.key === 'End' ? points.length - 1 : event.key === 'ArrowLeft' ? Math.max(0, index - 1) : Math.min(points.length - 1, index + 1)]); }}>
            {[0, 50, 100].map(value => <g key={value} className="resource-chart-grid"><line x1={LEFT} x2={W - RIGHT} y1={y(value)} y2={y(value)}/><text x={LEFT - 7} y={y(value) + 3} textAnchor="end">{value}</text></g>)}
            {[0, .25, .5, .75, 1].map(fraction => <text className="resource-chart-time" key={fraction} x={LEFT + fraction * width} y={H - 5} textAnchor={fraction === 0 ? 'start' : fraction === 1 ? 'end' : 'middle'}>{time(start + fraction * (end - start))}</text>)}
            {segments.map((segment, index) => <g key={index}>{segment.length > 1 && <path className="resource-chart-area" d={`${line(segment)} L${x(segment.at(-1)!.collectedAt)},${y(0)} L${x(segment[0].collectedAt)},${y(0)} Z`}/>}<path className="resource-chart-line" d={line(segment)}/>{segment.length === 1 && <circle className="resource-chart-dot" cx={x(segment[0].collectedAt)} cy={y(segment[0].value!)} r={2.7}/>}</g>)}
            {sample && <g><line className="resource-chart-cursor" x1={x(sample.collectedAt)} x2={x(sample.collectedAt)} y1={TOP} y2={y(0)}/><circle className="resource-chart-dot" cx={x(sample.collectedAt)} cy={y(sample.value!)} r={3.5}/></g>}
        </svg>
        {!points.length && <span className="resource-chart-empty">{c.unknown}</span>}
        <div id={description} className={`resource-chart-inspection ${sample ? 'visible' : ''}`} aria-live="polite">{sample ? <><strong>{new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }).format(sample.value!)}%</strong><time dateTime={sample.collectedAt}>{fullDate(sample.collectedAt)}</time></> : <span>{c.keyboard}</span>}</div>
    </figure>;
});
export function ResourceHistoryCharts({ deviceId, sessionKey, ready, platform }: { deviceId: string; sessionKey: string | null; ready: boolean; platform?: 'windows' }) {
    const operator = useOperator(), [locale] = useLocale(), c = copy[locale];
    const heading = useId(), comparisonHint = useId();
    const enabled = ready && operator?.mode === 'lan' && operator.authenticated;
    const { view, loading, error, retry } = useResourceHistory(deviceId, sessionKey, Boolean(enabled));
    if (operator?.mode !== 'lan' || !operator.authenticated) return null;
    const status = view?.status;
    const restricted = status === 'revoked' || status === 'expired' || status === 'not_configured' ? c[status] : null;
    return <section className="resource-history" aria-labelledby={heading} aria-busy={loading}>
        {error || !view || restricted ? <>
            <header className="resource-history-heading"><h3 id={heading}>{c.title}</h3></header>
            {error ? <div className="resource-history-message" role="status"><span>{c[error]}</span>{error !== 'session' && <button type="button" className="text-button" onClick={retry}>{c.retry}</button>}</div> : <p className="resource-history-message" role="status">{restricted ?? c.loading}</p>}
        </> : <ResourceHistoryExplorer key={`${deviceId}:${sessionKey}`} view={view} platform={platform} heading={heading} comparisonHint={comparisonHint}/>}
        <details className="resource-history-note"><summary>{c.detail}</summary><p>{c.note}</p><p id={comparisonHint}>{c.comparison}</p><p>{platform === 'windows' ? locale === 'de' ? 'Belegung des Windows-Systemvolumes.' : 'Usage of the Windows system volume.' : c.diskNote}</p></details>
    </section>;
}

/** Local investigation controls transform only the already-verified snapshot.
 * They neither refresh the reader nor change its session/authority lifetime. */
function ResourceHistoryExplorer({ view, platform, heading, comparisonHint }: { view: ResourceHistory; platform?: 'windows'; heading: string; comparisonHint: string }) {
    const [locale] = useLocale(), c = copy[locale];
    const [hours, setHours] = useState<HistoryHours>(24), [compare, setCompare] = useState(false);
    const intervals = useMemo(() => historyIntervals(view, hours), [view, hours]);
    const snapshot = useMemo(() => fullDate(view.serverNow), [view.serverNow, locale]);
    const periodLabel = locale === 'de' ? hours === 1 ? 'Letzte Stunde' : `Letzte ${hours} Stunden` : hours === 1 ? 'Last hour' : `Last ${hours} hours`;
    return <>
        <header className="resource-history-heading">
            <div>
                <h3 id={heading}>{periodLabel}</h3>
                <p className="resource-history-snapshot">{locale === 'de' ? 'Verlauf bis' : 'History through'} <time dateTime={view.serverNow} title={view.serverNow}>{snapshot}</time></p>
            </div>
            {view.status !== 'awaiting' && <div className="resource-history-controls">
                <select aria-label={locale === 'de' ? 'Verlauf-Zeitraum' : 'History time window'} value={hours} onChange={event => { const next = Number(event.target.value); if ((historyHours as readonly number[]).includes(next)) { setHours(next as HistoryHours); if (next === 24) setCompare(false); } }}>
                    {historyHours.map(value => <option key={value} value={value}>{locale === 'de' ? value === 1 ? '1 Stunde' : `${value} Stunden` : value === 1 ? '1 hour' : `${value} hours`}</option>)}
                </select>
                <label className="resource-history-compare" title={!intervals.previous ? c.comparison : undefined}><input type="checkbox" aria-label={locale === 'de' ? 'Mit vorherigem Zeitraum vergleichen' : 'Compare with previous interval'} aria-describedby={!intervals.previous ? comparisonHint : undefined} checked={compare && intervals.previous !== null} disabled={!intervals.previous} onChange={event => setCompare(event.target.checked)}/>{locale === 'de' ? 'Zeitraum vergleichen' : 'Compare with previous'}</label>
            </div>}
        </header>
        {view.status === 'awaiting' ? <p className="resource-history-message">{c.empty}</p> : <>
            <div className="resource-history-grid">{(['cpu', 'memory', 'disk'] as const).map(metric => <ResourceChart key={metric} view={view} metric={metric} interval={intervals.current} periodLabel={periodLabel} label={metric === 'cpu' ? 'CPU' : metric === 'disk' && platform === 'windows' ? locale === 'de' ? 'Systemvolume' : 'System volume' : c[metric]}/>)}</div>
            <ResourceHistorySummary view={view} current={intervals.current} previous={compare ? intervals.previous : null} platform={platform}/>
        </>}
    </>;
}
