import { fleetUpdateState, type FleetUpdateReport } from './windows-fleet-update-triage-resource';
import type { WindowsUpdate } from './windows-updates-types';

// These are the vendor severities, not a local risk score or patch approval.
export const fleetPatchSeverities = ['critical', 'important', 'moderate', 'low'] as const;
export type FleetPatchSeverity = typeof fleetPatchSeverities[number];
export type FleetPatchRuleReason = 'match' | 'below_minimum' | 'severity_unknown' | 'row_incomplete';
type Verdict = { row: WindowsUpdate; reason: FleetPatchRuleReason };

export type FleetPatchRulePreview =
    | { state: 'not_read' | 'denied' | 'unavailable'; collectedAt: null }
    | { state: 'stale' | 'incomplete'; collectedAt: string }
    | { state: 'observed'; collectedAt: string; verdicts: Verdict[] };

export function previewFleetPatchRule(report: FleetUpdateReport | undefined, minimum: FleetPatchSeverity): FleetPatchRulePreview {
    if (!report) return { state: 'not_read', collectedAt: null };
    const source = report.updates;
    const state = fleetUpdateState(report);
    if (!source || state === 'unavailable') {
        return { state: source?.quality === 'denied' ? 'denied' : 'unavailable', collectedAt: null };
    }
    const collectedAt = source.collectedAt;
    if (state === 'stale') return { state, collectedAt };
    // Never call a partial or truncated report a rule match, including a known
    // retained row. Avoid projecting cache placeholders or inventing missing rows.
    if (state === 'partial' || !source.countExact || source.observedCount !== source.rows.length) {
        return { state: 'incomplete', collectedAt };
    }
    const minimumRank = fleetPatchSeverities.indexOf(minimum);
    const verdicts = source.rows.map((row): Verdict => {
        if (row.metadataTruncated) return { row, reason: 'row_incomplete' };
        const rank = row.severity === 'unspecified' ? -1 : fleetPatchSeverities.indexOf(row.severity);
        const reason = rank < 0 || minimumRank < 0 ? 'severity_unknown' : rank <= minimumRank ? 'match' : 'below_minimum';
        return { row, reason };
    });
    return { state: 'observed', collectedAt, verdicts };
}

export const ruleGroups = ['matches', 'noMatch', 'needsReview'] as const;
export type RuleGroup = typeof ruleGroups[number];

function classify(view: FleetPatchRulePreview): RuleGroup {
    if (view.state !== 'observed') return 'needsReview';
    if (view.verdicts.some(v => v.reason === 'match')) return 'matches';
    // Every retained row must have a definite negative, including the empty
    // case. One unknown row can hide a match; it cannot prove one.
    return view.verdicts.every(v => v.reason === 'below_minimum') ? 'noMatch' : 'needsReview';
}

/** Only devices in the caller's current frozen/admitted intersection. Derive
 * again on age ticks; neither the categories nor the private rows are stored. */
export function rollupFleetPatchRule(devices: readonly {id: string; name: string}[], reports: readonly FleetUpdateReport[], minimum: FleetPatchSeverity) {
    const byId = new Map(reports.map(report => [report.deviceId, report]));
    const counts: Record<RuleGroup, number> = { matches: 0, noMatch: 0, needsReview: 0 };
    const rows = devices.map(device => {
        const view = previewFleetPatchRule(byId.get(device.id), minimum);
        const group = classify(view);
        counts[group]++;
        return { device, group, view };
    });
    return { rows, counts };
}
