import { useState } from 'react';
import { useLocale } from './i18n';
import { fleetPatchSeverities, previewFleetPatchRule, type FleetPatchSeverity } from './windows-fleet-patch-rule-preview-model';
import type { FleetUpdateReport } from './windows-fleet-update-triage-resource';
import './windows-fleet-patch-rule-preview.css';

const copy = {
    en: {
        title: 'Patch rule preview', device: 'Device', severity: 'Minimum vendor severity',
        note: 'Stored cache. Freshness unconfirmed. No approval.',
        critical: 'Critical', important: 'Important', moderate: 'Moderate', low: 'Low', unspecified: 'Unspecified',
        capture: 'Cache capture', empty: 'No rows in this cache result.',
        not_read: 'This device was not read.', denied: 'Cache access denied.', unavailable: 'Cache evidence unavailable.',
        stale: 'Cache capture is stale.', incomplete: 'Cache result is incomplete.',
        match: 'Matches the rule', below_minimum: 'Below the minimum', severity_unknown: 'Severity missing', row_incomplete: 'Update metadata incomplete',
        rows: 'Rule results for stored updates', revision: 'rev.',
    },
    de: {
        title: 'Patch-Prüfvorschau', device: 'Gerät', severity: 'Mindestschweregrad laut Hersteller',
        note: 'Nur Cache-Daten. Aktualität unbestätigt. Keine Freigabe.',
        critical: 'Kritisch', important: 'Wichtig', moderate: 'Mittel', low: 'Niedrig', unspecified: 'Nicht angegeben',
        capture: 'Cache-Erfassung', empty: 'Keine Zeilen in diesem Cache-Ergebnis.',
        not_read: 'Dieses Gerät wurde nicht gelesen.', denied: 'Cache-Zugriff verweigert.', unavailable: 'Keine Cache-Daten verfügbar.',
        stale: 'Cache-Erfassung ist veraltet.', incomplete: 'Cache-Ergebnis ist unvollständig.',
        match: 'Entspricht der Regel', below_minimum: 'Unter dem Mindestschweregrad', severity_unknown: 'Schweregrad fehlt', row_incomplete: 'Update-Metadaten unvollständig',
        rows: 'Regelergebnis für gespeicherte Updates', revision: 'Rev.',
    },
} as const;

type Props = {
    devices: readonly { id: string; name: string }[];
    reports: readonly FleetUpdateReport[];
};

/** A read-only local rule, scoped to the current admitted, frozen read batch. */
export function WindowsFleetPatchRulePreview({ devices, reports }: Props) {
    const [expanded, setExpanded] = useState(false);
    const [deviceId, setDeviceId] = useState('');
    const [severity, setSeverity] = useState<FleetPatchSeverity>('important');
    const [locale] = useLocale();
    const c = copy[locale];
    const device = devices.find(item => item.id === deviceId) ?? devices[0];
    if (!device) return null;
    const view = expanded ? previewFleetPatchRule(reports.find(report => report.deviceId === device.id), severity) : null;

    return <details className="windows-inventory-scope windows-fleet-patch-rule" onToggle={event => setExpanded(event.currentTarget.open)}>
        <summary>{c.title}</summary>
        {view && <>
            <p>{c.note}</p>
            <div className="windows-fleet-update-filters">
                <label>{c.device}<select value={device.id} onChange={event => setDeviceId(event.currentTarget.value)}>
                    {devices.map(item => <option key={item.id} value={item.id}>
                        {devices.some(other => other.id !== item.id && other.name === item.name) ? `${item.name} · ${item.id}` : item.name}
                    </option>)}
                </select></label>
                <label>{c.severity}<select value={severity} onChange={event => {
                    const value = event.currentTarget.value;
                    const selected = fleetPatchSeverities.find(candidate => candidate === value);
                    if (selected) setSeverity(selected);
                }}>
                    {fleetPatchSeverities.map(value => <option key={value} value={value}>{c[value]}</option>)}
                </select></label>
            </div>
            {view.collectedAt && <p>{c.capture}: <time dateTime={view.collectedAt}>{view.collectedAt}</time></p>}
            {view.state !== 'observed' ? <p role="status">{c[view.state]}</p> :
                view.verdicts.length === 0 ? <p role="status">{c.empty}</p> :
                    <ul className="windows-fleet-patch-rule-rows" aria-label={c.rows}>
                        {view.verdicts.map(({ row, reason }) => <li key={`${row.updateId}:${row.revision}`}>
                            <div>
                                <strong>{row.title}</strong>
                                <small>{row.updateId} · {c.revision} {row.revision}{row.kbArticleIds.length > 0 ? ` · ${row.kbArticleIds.join(', ')}` : ''}</small>
                            </div>
                            <span className="windows-fleet-patch-rule-reason">{c[reason]} · {c[row.severity]}</span>
                        </li>)}
                    </ul>}
        </>}
    </details>;
}
