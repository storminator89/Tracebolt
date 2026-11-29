import { validWindowsPatchHistory, type WindowsPatchContext } from './windows-patch-context-types';
import { validWindowsUpdateCache, type WindowsUpdateCache } from './windows-updates-types';

export const accountUpdateRequestLifetime = 10 * 60 * 1000;
const reportLifetime = 24 * 60 * 60 * 1000;
const allowedSkew = 30 * 1000;
export interface WindowsAccountUpdateReport {
    schemaVersion: 'tracebolt.windows-account-update-report.v1';
    collectedAt: string;
    history: WindowsPatchContext['history'];
    cache: WindowsUpdateCache;
}
export type WindowsAccountUpdateView =
    | { report: null; expiresAt: null }
    | { report: WindowsAccountUpdateReport; expiresAt: string };
export interface WindowsAccountUpdateToken {
    token: string;
    expiresAt: string;
    origin: string;
    deviceId: string;
}

function exact(value: unknown, keys: string[]): value is Record<string, unknown> {
    return value !== null && typeof value === 'object' && !Array.isArray(value)
        && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}
function timestamp(value: unknown): value is string {
    return typeof value === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(value)
        && Number.isFinite(Date.parse(value)) && new Date(value).toISOString().slice(0, 19) === value.slice(0, 19);
}
export function validWindowsAccountUpdateView(value: unknown, now: number): value is WindowsAccountUpdateView {
    if (!exact(value, ['report', 'expiresAt'])) return false;
    if (value.report === null) return value.expiresAt === null;
    const { report, expiresAt } = value;
    if (!exact(report, ['schemaVersion', 'collectedAt', 'history', 'cache']) || report.schemaVersion !== 'tracebolt.windows-account-update-report.v1'
        || !timestamp(report.collectedAt) || !timestamp(expiresAt)) return false;
    const capture = Date.parse(report.collectedAt), expiry = Date.parse(expiresAt);
    return capture <= now + allowedSkew && expiry > now && expiry > capture && expiry - capture <= reportLifetime
        && validWindowsPatchHistory(report.history, report.collectedAt) && validWindowsUpdateCache(report.cache);
}
export function validWindowsAccountUpdateToken(value: unknown, deviceId: string, origin: string, now: number, sessionEnd: number): value is WindowsAccountUpdateToken {
    if (!exact(value, ['token', 'expiresAt', 'origin', 'deviceId']) || value.deviceId !== deviceId || value.origin !== origin || !origin.startsWith('https://')
        || typeof value.token !== 'string' || !/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(value.token) || !timestamp(value.expiresAt)) return false;
    const expiry = Date.parse(value.expiresAt);
    return expiry > now && expiry <= sessionEnd && expiry - now <= accountUpdateRequestLifetime + allowedSkew;
}
