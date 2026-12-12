import { ReportTime, reportTimestamp } from './report-time';
import { FleetIdentityName } from './fleet-identity';
import { deviceLabels } from './device-id-label';
import { emptyFleetIdentity } from './fleet-identity-types';
import type { FleetIdentityMap } from './fleet-identity-types';
import { t, useLocale } from './i18n';
import { useEffect, useMemo, useRef } from 'react';
import type { ReactNode } from 'react';
import { ArrowUpRight, Check, ChevronRight, CircleHelp, Clock3, Database, HardDrive, LoaderCircle, Monitor, Network, Server, ShieldCheck, Terminal, TriangleAlert, X } from 'lucide-react';
import type { Activity, Case, Device, DeviceStatus, Evidence, Metric, Platform } from './types';
import { caseStatusLabels, fullDate, platformLabels, qualityLabels, relativeTime, statusLabels } from './utils';
export function Logo() { return <span className="tracebolt-mark" aria-hidden="true"></span>; }
export function OSIcon({ platform, small = false }: {
    platform: Platform;
    small?: boolean;
}) { return <span className={`os-icon ${platform} ${small ? 'small' : ''}`} title={platformLabels[platform]} aria-label={platformLabels[platform]}>{platform === 'unknown' ? <CircleHelp size={small ? 15 : 19}/> : platform === 'windows' ? <span className="windows-mark"><i /><i /><i /><i /></span> : platform === 'linux' ? <Terminal size={small ? 15 : 19} strokeWidth={1.8}/> : <Monitor size={small ? 15 : 19} strokeWidth={1.8}/>}</span>; }
export function Status({ status, source, synthetic = false }: {
    status: DeviceStatus; source?: Device['source']; synthetic?: boolean;
}) { const [locale] = useLocale(); const unassessed = source === 'lan' && !synthetic && status === 'unknown'; const hint = locale === 'de' ? 'Gesamtzustand noch nicht bewertet. Der Zeitpunkt der letzten Beobachtung ist separat angegeben.' : 'Overall health has not been assessed. The last observation time is shown separately.'; return <span className={`status status-${status}`} title={unassessed ? hint : undefined}><span className="status-dot"/>{unassessed ? locale === 'de' ? 'Nicht bewertet' : 'Not assessed' : statusLabels[status]}</span>; }
export function Source({ synthetic, compact = false, source }: {
    synthetic: boolean;
    compact?: boolean;
    source?: Device['source'];
}) { return <span className={`source ${synthetic ? 'demo' : 'real'}`}>{synthetic ? <Database size={11}/> : <ShieldCheck size={11}/>} {synthetic ? t("Demo") : source === "lan" ? t("LAN-Agent") : compact ? t("Lokal") : t("Lokale Quelle")}</span>; }
export function Severity({ value }: {
    value: Case['severity'];
}) { const labels = { critical: t("Kritisch"), warning: t("Warnung"), info: t("Hinweis") }; return <span className={`severity severity-${value}`}>{value === 'info' ? <CircleHelp size={13}/> : <TriangleAlert size={13}/>} {labels[value]}</span>; }
export function SectionHead({ title, count, action }: {
    title: string;
    count?: number;
    action?: ReactNode;
}) { return <div className="section-head"><h2>{title}{count !== undefined && <> <span className="count">{count}</span></>}</h2>{action}</div>; }
export function EmptyState({ title, detail, action }: {
    title: string;
    detail?: string;
    action?: ReactNode;
}) { return <div className="empty-state"><span><CircleHelp size={25}/></span><h3>{title}</h3>{detail && <p>{detail}</p>}{action}</div>; }
export function Loading({ label = t("Lokale Daten werden geladen \u2026") }: {
    label?: string;
}) { return <div className="loading" role="status"><LoaderCircle size={21} className="spin"/><span>{label}</span></div>; }
const missingMetricValue = "—";

export function MetricValue({ metric, compact = false, precision = 0 }: {
    metric: Metric;
    compact?: boolean;
    precision?: 0 | 1;
}) {
    const [locale] = useLocale();
    const valid = metric.value !== null && Number.isFinite(metric.value);
    return <div className={`metric ${compact ? 'compact' : ''}`} title={`${qualityLabels[metric.quality]} · ${metric.source} · ${fullDate(metric.collectedAt)}`}><div className="metric-value">{valid ? <>{new Intl.NumberFormat(locale, { maximumFractionDigits: precision }).format(metric.value!)}<span>{metric.unit}</span></> : <span className="unavailable" aria-hidden="true">{missingMetricValue}</span>}{!compact && <span className={`metric-quality quality-${metric.quality}`}>{qualityLabels[metric.quality]}</span>}</div>{valid && <div className="meter-track"><span className={metric.quality !== 'healthy' ? 'muted' : metric.value! >= 90 ? 'danger' : metric.value! >= 75 ? 'warning' : ''} style={{ width: `${Math.max(0, Math.min(100, metric.value!))}%` }}/></div>}{compact && metric.quality !== 'healthy' && <small className="metric-note">{qualityLabels[metric.quality]}</small>}</div>;
}
export function DeviceTable({ devices, allDevices = devices, onSelect, overview = false, board = false, demoOnly = false, rankedBy, compactRows = false, identities = emptyFleetIdentity, reportsAvailable = true }: {
    devices: Device[];
    allDevices?: readonly Device[];
    onSelect: (device: Device) => void;
    overview?: boolean;
    board?: boolean;
    demoOnly?: boolean;
    rankedBy?: 'cpu' | 'memory' | 'disk';
    compactRows?: boolean;
    identities?: FleetIdentityMap;
    reportsAvailable?: boolean;
}) {
    const [locale] = useLocale();
    const lan = devices.some(device => device.source === 'lan' && !device.synthetic);
    const labels = useMemo(() => deviceLabels(allDevices.filter(device => device.source === 'lan' && !device.synthetic).map(device => device.id)), [allDevices]);
    const hostnameCounts = new Map<string, number>();
    for (const id of labels.keys()) {
        const hostname = identities.get(id)?.hostname?.toLowerCase();
        if (hostname) hostnameCounts.set(hostname, (hostnameCounts.get(hostname) ?? 0) + 1);
    }
    const deviceIdLabel = locale === 'de' ? 'Geräte-ID' : 'Device ID';
    const reportLabel = locale === 'de' ? 'Letzte Meldung' : 'Last report';
    const metrics = [
        { key: 'cpu', label: 'CPU', hide: 'hide-medium' },
        { key: 'memory', label: t('Arbeitsspeicher'), hide: 'hide-small' },
        { key: 'disk', label: t('Datenträger'), hide: 'hide-small' },
    ] as const;
    const identify = (device: Device) => {
        const identity = identities.get(device.id);
        const lanDevice = device.source === 'lan' && !device.synthetic;
        const hostname = identity?.hostname;
        const duplicateHostname = Boolean(lanDevice && hostname && (hostnameCounts.get(hostname.toLowerCase()) ?? 0) > 1);
        const reference = lanDevice && (!hostname || duplicateHostname) ? `${deviceIdLabel} ${labels.get(device.id) ?? device.id}` : undefined;
        const actionName = hostname && reference ? `${hostname} · ${reference}` : hostname || reference || device.name;
        const showReportLabel = duplicateHostname && reportTimestamp(device.lastSeen);
        const name = lanDevice
            ? <div className="fleet-device-cell"><OSIcon platform={device.platform}/><FleetIdentityName identity={identity} deviceId={device.id} reference={reference} group={device.group}/></div>
            : <button className="device-name-button" onClick={() => onSelect(device)}><OSIcon platform={device.platform}/><span><strong>{device.name}</strong>{device.ip && <span className="fleet-identity-addresses mono">{device.ip}</span>}<span className="device-subline"><span>{device.group}</span>{(!demoOnly || !device.synthetic) && <Source synthetic={device.synthetic} source={device.source} compact/>}</span></span></button>;
        return { name, actionName, duplicateHostname, showReportLabel };
    };
    if (board) {
        const lanes = [
            { key: 'attention', title: t('Aufmerksamkeit'), statuses: ['critical', 'attention'] },
            { key: 'uncertain', title: locale === 'de' ? 'Veraltet / unbekannt' : 'Stale / unknown', statuses: ['stale', 'unknown'] },
            { key: 'healthy', title: t('Unauffällig'), statuses: ['healthy'] },
        ];
        return <div className="inventory-board">{lanes.map(lane => {
            const members = devices.filter(device => lane.statuses.includes(device.status));
            if (!members.length) return null;
            return <section key={lane.key} className={lane.key}>
                <h3>{lane.title}<span>{members.length}</span></h3>
                {members.map(device => {
                    const { name, actionName, duplicateHostname } = identify(device);
                    return <article key={device.id}>
                        <header>{name}<button className="icon-button" aria-label={t("{0}: Details öffnen", { "0": actionName })} onClick={() => onSelect(device)}><ChevronRight size={17}/></button></header>
                        <div className="board-state"><Status status={device.status} source={device.source} synthetic={device.synthetic}/>
                            <span><span className="sr-only">{reportLabel} </span><ReportTime device={device} full={duplicateHostname} available={reportsAvailable}/></span>
                        </div>
                        {metrics.some(({ key }) => device[key].value !== null || device[key].quality !== device.status) && <dl>{metrics.map(({ key, label }) => <div key={key}><dt>{key === 'memory' ? 'RAM' : key === 'disk' && locale === 'de' ? 'Speicher' : label}</dt><dd><MetricValue metric={device[key]} compact/></dd></div>)}</dl>}
                    </article>;
                })}
            </section>;
        })}</div>;
    }
    return <div className="table-scroll">
        <table className={`device-table ${overview ? 'overview-table' : ''}`}>
            <thead><tr>
                <th>{t("Gerät")}</th>
                <th>{lan ? locale === 'de' ? 'Gesamtzustand' : 'Overall health' : t("Status")}</th>
                {!compactRows && <th className={overview ? "hide-mobile" : "fleet-report-column"}>{lan ? reportLabel : t("Zuletzt gesehen")}</th>}
                <th className="hide-medium">{t("Betriebssystem")}</th>
                {metrics.map(({ key, label, hide }) => <th key={key} className={hide} aria-sort={key === rankedBy ? 'descending' : undefined}>
                    {label}{key === rankedBy && <span aria-hidden="true"> ↓</span>}
                </th>)}
                <th className="row-arrow"><span className="sr-only">{t("Details")}</span></th>
            </tr></thead>
            <tbody>{devices.map(device => {
                const { name, actionName, duplicateHostname, showReportLabel } = identify(device);
                return <tr key={device.id}>
                    <td>{name}
                        {(compactRows || overview) && <div className={overview ? 'overview-device-report device-row-report' : 'device-row-report'}>
                            {overview && device.source === 'lan' && !device.synthetic && <Source synthetic={false} source="lan" compact/>}
                            <span className={showReportLabel ? 'fleet-duplicate-report' : undefined}><span className={showReportLabel ? undefined : 'sr-only'}>{reportLabel}{' '}</span><ReportTime device={device} full={duplicateHostname} available={reportsAvailable}/></span>
                        </div>}
                        {rankedBy && <div className={`compact-rank ${rankedBy}`}>
                            {metrics.find(metric => metric.key === rankedBy)?.label} <MetricValue metric={device[rankedBy]} compact/>
                        </div>}
                    </td>
                    <td className="device-row-status"><Status status={device.status} source={device.source} synthetic={device.synthetic}/></td>
                    {!compactRows && <td className={overview ? "hide-mobile" : "fleet-report-column"}><ReportTime device={device} full={duplicateHostname} available={reportsAvailable} className={device.status === 'stale' ? 'text-warning' : 'text-secondary'}/></td>}
                    <td className="hide-medium"><span className="os-label">{device.os}</span></td>
                    {metrics.map(({ key, hide }) => <td key={key} className={hide + (rankedBy === key ? ' ranked-column' : '')}>
                        <MetricValue metric={device[key]} compact/>
                    </td>)}
                    <td className="row-arrow"><button className={`icon-button row-open ${overview ? '' : 'fleet-open-device'}`} aria-label={t("{0}: Details öffnen", { "0": actionName })} onClick={() => onSelect(device)}>
                        <ChevronRight size={17}/>
                    </button></td>
                </tr>;
            })}</tbody>
        </table>
    </div>;
}
export function CaseList({ cases, onSelect, concise = false, demoOnly = false }: {
    cases: Case[];
    onSelect: (item: Case) => void;
    concise?: boolean;
    demoOnly?: boolean;
}) { return <div className={`case-list ${concise ? 'concise' : ''}`}>{cases.map(item => <button className="case-row" onClick={() => onSelect(item)} key={item.id}><span className={`case-symbol ${item.severity}`}>{item.category === 'storage' ? <HardDrive size={19}/> : item.category === 'service' ? <Server size={19}/> : <Network size={19}/>}</span><span className="case-row-main"><span className="case-row-title">{item.title}</span><span className="case-row-meta"><span className="mono">{item.deviceName}</span>{(!demoOnly || !item.synthetic) && <><span className="separator-dot">·</span><Source synthetic={item.synthetic}/></>}</span></span><span className="case-row-end"><Severity value={item.severity}/><span className="case-age">{relativeTime(item.createdAt)}</span></span><ChevronRight className="case-chevron" size={17}/></button>)}</div>; }
export function ActivityList({ items, onNavigate }: {
    items: Activity[];
    onNavigate?: (item: Activity) => void;
}) { return <ol className="activity-list">{items.map(item => <li key={item.id}><span className={`activity-marker ${item.type}`}>{item.type === 'status' ? <Check size={11}/> : item.type === 'case' ? <TriangleAlert size={11}/> : item.type === 'note' ? <Database size={11}/> : <span />}</span><div><time dateTime={item.time} title={fullDate(item.time)}>{relativeTime(item.time)}</time>{onNavigate && (item.caseId || item.deviceId) ? <button className="activity-link" onClick={() => onNavigate(item)}>{item.title}<ArrowUpRight size={12}/></button> : <strong>{item.title}</strong>}<p>{item.detail}</p></div></li>)}</ol>; }
export function EvidenceCard({ evidence, index }: {
    evidence: Evidence;
    index: number;
}) { return <details className="evidence-card" id={`evidence-${evidence.id}`}><summary><span className="evidence-index">{String(index + 1).padStart(2, '0')}</span><span className="evidence-heading"><strong>{evidence.title}</strong><span>{evidence.source}</span></span><span className={`quality-pill quality-${evidence.quality}`}>{qualityLabels[evidence.quality]}</span><ChevronRight size={16}/></summary><div className="evidence-content"><div className="evidence-value"><code>{evidence.value || t("Kein Wert vorhanden")}</code><Source synthetic={evidence.synthetic}/></div><p>{evidence.detail}</p><div className="evidence-foot"><span><Clock3 size={12}/> {fullDate(evidence.collectedAt)}</span><code>{evidence.id}</code></div></div></details>; }
export function Dialog({ children, title, onClose, className = '', focusInput = false }: {
    children: ReactNode;
    title: string;
    onClose: () => void;
    className?: string;
    focusInput?: boolean;
}) {
    const ref = useRef<HTMLDivElement>(null);
    const closeRef = useRef(onClose);
    closeRef.current = onClose;
    useEffect(() => {
        const previous = document.activeElement as HTMLElement | null;
        const modal = ref.current;
        const originalOverflow = document.body.style.overflow;
        document.body.style.overflow = 'hidden';
        (focusInput ? modal?.querySelector('input') ?? modal : modal)?.focus();
        const key = (event: KeyboardEvent) => {
            if (event.key === 'Escape') {
                event.preventDefault();
                closeRef.current();
            }
            if (event.key === 'Tab' && modal) {
                const focusable = Array.from(modal.querySelectorAll<HTMLElement>('a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),summary,[tabindex="0"]'));
                const first = focusable[0];
                const last = focusable.at(-1);
                if (event.shiftKey && (document.activeElement === first || document.activeElement === modal)) {
                    event.preventDefault();
                    last?.focus();
                }
                else if (!event.shiftKey && (document.activeElement === last || document.activeElement === modal)) {
                    event.preventDefault();
                    first?.focus();
                }
            }
        };
        document.addEventListener('keydown', key);
        return () => { document.removeEventListener('keydown', key); document.body.style.overflow = originalOverflow; previous?.focus(); };
    }, []);
    return <div className={`dialog-backdrop ${className}`} onMouseDown={event => {
            if (event.target === event.currentTarget)
                onClose();
        }}><div className="dialog" ref={ref} role="dialog" aria-modal="true" aria-label={title} tabIndex={-1}><button className="icon-button dialog-close" aria-label={t("Schlie\u00DFen")} onClick={onClose}><X size={20}/></button>{children}</div></div>;
}
export function CaseStatus({ status }: {
    status: Case['status'];
}) { return <span className={`case-status case-status-${status}`}><span className="status-dot"/>{caseStatusLabels[status]}</span>; }
