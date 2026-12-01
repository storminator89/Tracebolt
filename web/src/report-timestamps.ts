/** A recorded capture time, not a receipt, refresh time or reachability check. */
export function reportTimestamp(value: unknown): value is string {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.test(value)) return false;
    const day = new Date(`${value.slice(0, 10)}T00:00:00Z`), time = Date.parse(value);
    return Number.isFinite(time) && time !== -62135596800000 && Number.isFinite(day.getTime()) && day.toISOString().slice(0, 10) === value.slice(0, 10);
}

/** Go serializes an unset Device.LastSeen with this explicit UTC zero value. */
export function noReportTimestamp(value: unknown): boolean {
    return typeof value === 'string' && /^0001-01-01T00:00:00(?:\.0{1,9})?Z$/.test(value);
}

/** Preserve the remaining six RFC3339Nano digits that Date.parse truncates. */
export function captureOrder(value: string): readonly [number, number] | null {
    if (!reportTimestamp(value)) return null;
    const fraction = /\.(\d+)/.exec(value)?.[1] ?? '';
    return [Date.parse(value), Number(fraction.padEnd(9, '0').slice(3))];
}
