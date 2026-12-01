import { useLocale } from './i18n';
import { FLEET_UPDATE_MAX_DEVICES, fleetUpdateState, type FleetUpdateReport } from './windows-fleet-update-triage-resource';
import './windows-fleet-patch-evidence.css';

type Device = { id: string; name: string };
type EvidenceStatus = 'recent' | 'partial' | 'stale' | 'unavailable' | 'pending' | 'notRead';
type Evidence = { capturedAt: string; generationId: string; grantId: string; reported: number | null; retained: number; exact: boolean; limited: boolean };
type EvidenceRow = { device: Device; status: EvidenceStatus; evidence: Evidence | null };

const copy = {
    en: {
        title: 'Cached patch evidence', device: 'Device', state: 'Status', captured: 'Captured (UTC)', count: 'Cache results',
        recent: 'Recent capture', partial: 'Partial capture', stale: 'Stale capture', unavailable: 'No evidence', pending: 'Reading', notRead: 'Not read',
        atLeast: 'At least', retained: 'retained', unknown: 'Unknown', source: 'Source IDs', generation: 'Generation', grant: 'Grant',
    },
    de: {
        title: 'Patch-Belege aus dem Cache', device: 'Gerät', state: 'Status', captured: 'Erfasst (UTC)', count: 'Cache-Funde',
        recent: 'Zeitnah erfasst', partial: 'Teilweise erfasst', stale: 'Veraltet', unavailable: 'Kein Nachweis', pending: 'Wird gelesen', notRead: 'Nicht gelesen',
        atLeast: 'Mindestens', retained: 'behalten', unknown: 'Unbekannt', source: 'Quellkennungen', generation: 'Generation', grant: 'Freigabe',
    },
};

/** Project only the caller's frozen selection and its bounded, validated batch.
 * A wire placeholder or an ineligible capture never becomes a zero finding. */
export function fleetPatchEvidenceRows(devices: readonly Device[], reports: readonly FleetUpdateReport[], loading: boolean): EvidenceRow[] {
    const byDevice = new Map(reports.slice(0, FLEET_UPDATE_MAX_DEVICES).map(report => [report.deviceId, report]));
    return devices.slice(0, FLEET_UPDATE_MAX_DEVICES).map(device => {
        const report = byDevice.get(device.id);
        if (!report) return { device, status: loading ? 'pending' : 'notRead', evidence: null };
        const status = fleetUpdateState(report), updates = report.updates;
        if (status === 'unavailable' || !updates) return { device, status: 'unavailable', evidence: null };
        return {
            device, status: status === 'reporting' ? 'recent' : status,
            evidence: {
                capturedAt: updates.collectedAt, generationId: updates.generationId, grantId: updates.grantId,
                reported: updates.countExact || updates.observedCount > 0 ? updates.observedCount : null,
                retained: updates.rows.length,
                exact: updates.countExact, limited: updates.quality === 'partial' || updates.truncated,
            },
        };
    });
}

type Props = { devices: readonly Device[]; reports: readonly FleetUpdateReport[]; loading: boolean };

/** Read-only presentation. Admission, read triggers and clearing stay with the
 * existing caller; this view does not initiate a request or retain evidence. */
export function WindowsFleetPatchEvidence({ devices, reports, loading }: Props) {
    const [locale] = useLocale(), c = copy[locale];
    const rows = fleetPatchEvidenceRows(devices, reports, loading);
    if (!rows.length) return null;
    const date = new Intl.DateTimeFormat(locale, { dateStyle: 'short', timeStyle: 'short', timeZone: 'UTC' });
    const number = new Intl.NumberFormat(locale);
    return <table className="windows-fleet-patch-evidence" aria-busy={loading}>
        <caption>{c.title}</caption>
        <thead><tr>{[c.device, c.state, c.captured, c.count].map(label => <th scope="col" key={label}>{label}</th>)}</tr></thead>
        <tbody>{rows.map(({ device, status, evidence }) => {
            const reported = evidence?.reported ?? null;
            return <tr key={device.id}>
                <th scope="row">{device.name}</th>
                <td><span data-status={status}>{c[status]}</span>{status === 'stale' && evidence?.limited && <small>{c.partial}</small>}</td>
                <td aria-label={evidence ? undefined : c.unknown}>{evidence ? <>
                    <time dateTime={evidence.capturedAt}>{date.format(Date.parse(evidence.capturedAt))}</time>
                    <details className="windows-fleet-patch-ids">
                        <summary>{c.source}</summary>
                        <small>{c.generation}: {evidence.generationId}</small>
                        <small>{c.grant}: {evidence.grantId}</small>
                    </details>
                </> : '–'}</td>
                <td aria-label={reported === null ? c.unknown : undefined}>
                    {evidence && reported !== null ? `${evidence.exact ? '' : `${c.atLeast} `}${number.format(reported)}` : '–'}
                    {evidence && reported !== null && evidence.retained < reported && <small>{number.format(evidence.retained)} {c.retained}</small>}
                </td>
            </tr>;
        })}</tbody>
    </table>;
}
