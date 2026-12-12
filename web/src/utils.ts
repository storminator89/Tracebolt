import { certificateExpiry } from './agent-certificate-model';
import { captureOrder, noReportTimestamp } from './report-timestamps';
import type { FleetIdentityMap } from './fleet-identity-types';
import { t, translatedLabels, dateLocale, getLocale } from './i18n';
import type { Device, DeviceStatus, Platform } from './types';
export const statusLabels = translatedLabels({healthy:'Unauffällig',attention:'Prüfen',critical:'Kritisch',stale:'Veraltet',unknown:'Unbekannt'});
export const platformLabels: Record<Platform, string> = { windows: 'Windows', linux: 'Linux', macos: 'macOS', get unknown(){return t('Unbekannt');} };
export const qualityLabels = translatedLabels({healthy:'Aktuell',stale:'Veraltet',unknown:'Nicht verfügbar',denied:'Zugriff verweigert'});
export const caseStatusLabels = translatedLabels({open:'Offen',investigating:'In Untersuchung',resolved:'Abgeschlossen'});
function operationalTime(date: string): number {
    if (!date)
        return Number.NaN;
    const time = new Date(date).getTime();
    return time === -62135596800000 ? Number.NaN : time;
}
export function relativeTime(date: string, now = Date.now()): string {
    const time = operationalTime(date);
    if (!Number.isFinite(time))
        return t("Zeitpunkt unbekannt");
    const seconds = Math.max(0, Math.floor((now - time) / 1000));
    if (seconds < 60)
        return t("gerade eben");
    if (seconds < 3600)
        return t("vor {0} Min.", { "0": Math.floor(seconds / 60) });
    if (seconds < 86400)
        return t("vor {0} Std.", { "0": Math.floor(seconds / 3600) });
    return seconds < 172800 ? t("vor einem Tag") : t("vor {0} Tagen", { "0": Math.floor(seconds / 86400) });
}
export function fullDate(date: string): string {
    const value = new Date(operationalTime(date));
    return Number.isNaN(value.getTime()) ? t("Zeitpunkt unbekannt") : new Intl.DateTimeFormat(dateLocale(), { dateStyle: 'medium', timeStyle: 'medium' }).format(value);
}
export interface Filters {
    query: string;
    platform: string;
    status: string;
    source: string;
    sort: string;
    noReport: boolean;
}
export const defaultFilters: Filters = { query: '', platform: 'all', status: 'all', source: 'all', sort: 'priority', noReport: false };
// This filter is a snapshot of admitted identities, not an enrollment decision.
// Manual and guided projections both supply a manager-checked leaf and identity
// capability. Never promote legacy, ambiguous or contradictory rows to "no report".
function admittedWithoutReport(d: Device): boolean {
    if (d.source !== 'lan' || d.synthetic !== false || !noReportTimestamp(d.lastSeen) || !Array.isArray(d.capabilities)) return false;
    if (!/^agent_(?!0{32}$)[0-9a-f]{32}$/.test(d.id)) return false;
    const { state, certificate } = certificateExpiry(d.agentCertificate);
    if (state !== 'current' && state !== 'expiring') return false;
    const renewal = certificate?.renewal?.status;
    if (renewal === 'expired' || renewal === 'revoked') return false;
    const identities = d.capabilities.filter(c => c?.id === 'agent_identity');
    return identities.length === 1 && identities[0].status === 'supported';
}

export function filterDevices(devices: Device[], filters: Filters, identities?: FleetIdentityMap, reportsAvailable = false): Device[] {
    const identity = (d: Device) => d.source === 'lan' && !d.synthetic ? identities?.get(d.id) : undefined;
    const name = (d: Device) => identity(d)?.hostname ?? d.name;
    const extra = (d: Device) => `${identity(d)?.hostname ?? ''} ${identity(d)?.addresses.map(a => a.address).join(' ') ?? ''}`;
    const priority: Record<DeviceStatus, number> = { critical: 0, attention: 1, stale: 2, unknown: 3, healthy: 4 };
    const locale = getLocale(), query = filters.query.trim().toLocaleLowerCase(locale);
    let ambiguous: Set<string> | undefined;
    if (filters.noReport && reportsAvailable) {
        const seen = new Set<string>(); ambiguous = new Set<string>();
        for (const d of devices) { if (seen.has(d.id)) ambiguous.add(d.id); else seen.add(d.id); }
    }
    const filtered = devices.filter(d =>
        (!filters.noReport || reportsAvailable && !ambiguous?.has(d.id) && admittedWithoutReport(d)) &&
        (filters.platform === 'all' || d.platform === filters.platform) &&
        (filters.status === 'all' || (filters.status === 'needs-attention' ? ['critical', 'attention'].includes(d.status) : d.status === filters.status)) &&
        (filters.source === 'all' || (filters.source === 'local' ? ['sandbox','local'].includes(d.source) : d.source === filters.source)) &&
        (!query || `${extra(d)} ${d.id} ${d.name} ${d.os} ${d.site} ${d.group} ${d.tags.join(' ')} ${d.source === 'lan' && !d.synthetic ? '' : d.ip || ''}`.toLocaleLowerCase(locale).includes(query)));
    const byName = (a: Device, b: Device) => name(a).localeCompare(name(b), locale);
    if (filters.sort === 'oldest-report' || filters.sort === 'seen') {
        const direction = filters.sort === 'seen' ? -1 : 1;
        return filtered.map(device => ({ device, capture: captureOrder(device.lastSeen) })).sort((a, b) => {
            const time = a.capture && b.capture ? direction * (a.capture[0] - b.capture[0] || a.capture[1] - b.capture[1]) : a.capture ? -1 : b.capture ? 1 : 0;
            return time || byName(a.device, b.device) || (a.device.id < b.device.id ? -1 : a.device.id > b.device.id ? 1 : 0);
        }).map(row => row.device);
    }
    return filtered.sort((a, b) => filters.sort === 'name' ? byName(a, b) : priority[a.status] - priority[b.status] || byName(a, b));
}
export function readSaved<T>(key: string, fallback: T): T {
    try {
        const saved = localStorage.getItem(key);
        return saved ? JSON.parse(saved) as T : fallback;
    }
    catch {
        return fallback;
    }
}
export function saveLocal(key: string, data: unknown): void {
    try {
        localStorage.setItem(key, JSON.stringify(data));
    }
    catch { /* The app remains usable with storage disabled. */ }
}
export function csvCell(value: unknown): string {
    let text = String(value ?? "");
    if (/^[=+@\-\t\r\n]/.test(text.trimStart()) || /^[\t\r\n]/.test(text))
        text = `'${text}`;
    return `"${text.replace(/"/g, '""')}"`;
}
export function decodeRouteId(id: string | undefined): string | undefined {
    if (!id)
        return undefined;
    try {
        return decodeURIComponent(id);
    }
    catch {
        return undefined;
    }
}
export function noteBytes(value: string): number { return new TextEncoder().encode(value).length; }
/** Browser storage is untrusted and may contain data from earlier app versions. */
export function normalizeFilters(value: unknown): Filters {
    const candidate = value !== null && typeof value === 'object' ? value as Record<string, unknown> : {};
    const oneOf = (key: string, allowed: string[], fallback: string) => typeof candidate[key] === 'string' && allowed.includes(candidate[key] as string) ? candidate[key] as string : fallback;
    return { query: typeof candidate.query === 'string' ? candidate.query : '', platform: oneOf('platform', ['all', 'windows', 'linux', 'macos','unknown'], 'all'), status: oneOf('status', ['all', 'healthy', 'attention', 'needs-attention', 'critical', 'stale', 'unknown'], 'all'), source: oneOf('source', ['all', 'synthetic', 'sandbox', 'local','lan'], 'all'), sort: oneOf('sort', ['priority', 'name', 'seen', 'oldest-report'], 'priority'), noReport: candidate.noReport === true };
}
export function savedFilters(): Filters | null { const stored = readSaved<unknown>('local-rmm-saved-view', null); return stored !== null && typeof stored === 'object' ? normalizeFilters(stored) : null; }
