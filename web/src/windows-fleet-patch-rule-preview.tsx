import { useState } from 'react';
import { useLocale } from './i18n';
import { fleetPatchSeverities, rollupFleetPatchRule, ruleGroups, type RuleGroup, type FleetPatchSeverity } from './windows-fleet-patch-rule-preview-model';
import type { FleetUpdateReport } from './windows-fleet-update-triage-resource';
import './windows-fleet-patch-rule-preview.css';

const copy = {
    en: {
        title: 'Patch rule preview', device: 'Device', severity: 'Minimum vendor severity',
        note: 'Stored cache. Freshness unconfirmed. No approval.',
        critical: 'Critical', important: 'Important', moderate: 'Moderate', low: 'Low', unspecified: 'Unspecified',
        scope: 'Devices in this selection', all: 'All', matches: 'With matches', noMatch: 'No matches', needsReview: 'Needs review', noDevices: 'No devices in this group.',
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
        scope: 'Geräte in dieser Auswahl', all: 'Alle', matches: 'Mit Treffer', noMatch: 'Ohne Treffer', needsReview: 'Zu prüfen', noDevices: 'Keine Geräte in dieser Gruppe.',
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
    const [group, setGroup] = useState<RuleGroup | 'all'>('all');
    const [deviceId, setDeviceId] = useState('');
    const [severity, setSeverity] = useState<FleetPatchSeverity>('important');
    const [locale] = useLocale();
    const c = copy[locale];
    if (!devices.length) return null;
    const result = expanded ? rollupFleetPatchRule(devices, reports, severity) : null;
    const shown = result?.rows.filter(item => group === 'all' || group === item.group) ?? [];
    const selected = shown.find(item => item.device.id === deviceId) ?? shown[0];
    const view = selected?.view;

    return <details className="windows-inventory-scope windows-fleet-patch-rule" onToggle={event => setExpanded(event.currentTarget.open)}>
        <summary>{c.title}</summary>
        {result && <>
            <p>{c.note}</p>
            <div className="windows-fleet-update-filters">
                <label>{c.severity}<select value={severity} onChange={event => {
                    const value = event.currentTarget.value;
                    const minimum = fleetPatchSeverities.find(candidate => candidate === value);
                    if (minimum) setSeverity(minimum);
                }}>
                    {fleetPatchSeverities.map(value => <option key={value} value={value}>{c[value]}</option>)}
                </select></label>
            </div>
            <fieldset className="windows-fleet-rule-groups">
                <legend>{c.scope}</legend>
                {(['all', ...ruleGroups] as const).map(key => <button key={key} type="button" aria-pressed={group === key} onClick={() => setGroup(key)}>
                    {c[key]} <strong>{key === 'all' ? result.rows.length : result.counts[key]}</strong>
                </button>)}
            </fieldset>
            <div className="windows-fleet-update-filters">
                {selected && <label>{c.device}<select value={selected.device.id} onChange={event => setDeviceId(event.currentTarget.value)}>
                    {shown.map(({ device: item }) => <option key={item.id} value={item.id}>
                        {devices.some(other => other.id !== item.id && other.name === item.name) ? `${item.name} · ${item.id}` : item.name}
                    </option>)}
                </select></label>}
            </div>
            {!view ? <p role="status">{c.noDevices}</p> : <>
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
        </>}
    </details>;
}
