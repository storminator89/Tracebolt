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
