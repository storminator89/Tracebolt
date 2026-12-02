import type { ResourceHistory, ResourceKey, ResourceMetric } from './resource-history-types';

export type HistoryInterval = { start: string; end: string; endInclusive: boolean };

/** Validated history uses UTC RFC3339Nano. Preserve all original fractional digits. */
export function originalNanoseconds(at: string): bigint {
    const [whole, fraction = ''] = at.slice(0, -1).split('.');
    return BigInt(Date.parse(`${whole}Z`)) * 1000000n + BigInt(fraction.padEnd(9, '0'));
}

type Observation = { at: bigint; metric: ResourceMetric; conflict: boolean; emitted: boolean };

// The first unavailable capture strictly after 'left' splits an edge when
// it falls before 'right', even if its report arrived after both neighbours.
function crossesGap(gaps: bigint[], left: bigint, right: bigint) {
    let lo = 0, hi = gaps.length;
    while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (gaps[mid] <= left) lo = mid + 1; else hi = mid;
    }
    return lo < gaps.length && gaps[lo] < right;
}

/** One interpretation for both the chart (including keyboard inspection) and
 * the statistics. A later report may contradict an earlier one, so classify
 * all bounded, already-verified rows before exposing either value. */
export function resourceObservations(history: ResourceHistory, key: ResourceKey, interval: HistoryInterval) {
    const start = originalNanoseconds(interval.start), end = originalNanoseconds(interval.end);
    const inside = (at: bigint) => at >= start && (interval.endInclusive ? at <= end : at < end);
    const byTime = new Map<bigint, Observation>(), gaps: bigint[] = [];
    let reports = 0, repeated = 0, conflicts = 0, unavailable = 0;
    const rows = history.points.map(point => {
        if (inside(originalNanoseconds(point.collectedAt))) reports++;
        const metric = point[key], at = originalNanoseconds(metric.collectedAt);
        if (!inside(at)) return null;
        if (metric.quality !== 'healthy' || metric.value === null) { unavailable++; gaps.push(at); return null; }
        const previous = byTime.get(at);
        if (previous) {
            repeated++;
            if (!previous.conflict && previous.metric.value !== metric.value) { previous.conflict = true; conflicts++; gaps.push(at); }
            return previous;
        }
        const observation = { at, metric, conflict: false, emitted: false };
        byTime.set(at, observation);
        return observation;
    });

    gaps.sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
    const segments: ResourceMetric[][] = [], maxGap = BigInt(history.gapAfterSeconds) * 1000000000n;
    let last: bigint | null = null;
    for (const row of rows) {
        if (!row || row.conflict) { last = null; continue; }
        // Never join across a backwards capture, including an old repeated sample.
        if (last !== null && (row.at < last || row.at - last > maxGap || crossesGap(gaps, last, row.at))) last = null;
        if (row.emitted) continue;
        if (last === null) segments.push([]);
        segments[segments.length - 1].push(row.metric);
        row.emitted = true;
        last = row.at;
    }
    return { segments, reports, unavailable, repeated, conflicts };
}
