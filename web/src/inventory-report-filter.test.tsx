import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import App from './App';
import { abortProtectedRequests } from './api';
import { setLocale } from './i18n';
import type { Device, Overview } from './types';
import { defaultFilters, filterDevices, normalizeFilters } from './utils';
import { windowsCapacityDevice, windowsCapacitySession } from './windows-capacity-fixture';
import { windowsNow } from './windows-inventory-fixture';

const zero = '0001-01-01T00:00:00Z';
const row = (id: number, patch: Partial<Device> = {}): Device => ({
    ...windowsCapacityDevice(), id: 'agent_' + id.toString(16).padStart(32, '0'), name: 'Fixture ' + id, lastSeen: zero, ...patch,
});
const selected = { ...defaultFilters, noReport: true };
const byOldest = { ...defaultFilters, sort: 'oldest-report' };
const supported = row(1).capabilities[0];
const ids = (rows: Device[]) => rows.map(d => d.id);

it('requires current available, single admitted LAN identity with an explicit zero capture', () => {
    const waiting = row(1), fractional = row(2, { platform: 'unknown', agentCertificate: { ...row(2).agentCertificate!, source: 'manual-approval' }, lastSeen: '0001-01-01T00:00:00.000000000Z' });
    const withRenewal = (n: number, status: 'revoked' | 'expired' | 'healthy') => row(n, { agentCertificate: { ...waiting.agentCertificate!,
        renewal: { status, enabled: true, identityGeneration: 'identity_' + '2'.repeat(32), credentialGeneration: 2, currentNotAfter: waiting.agentCertificate!.expiresAt!, authorityExpiresAt: '2026-12-01T12:00:00Z' },
    } });
    const renewed = withRenewal(23, 'healthy');
    const rows = [waiting, fractional, renewed, row(3, { lastSeen: '' }), row(4, { lastSeen: '2026-02-31T12:01:00Z' }),
        row(5, { lastSeen: windowsNow }), row(6, { synthetic: true }), row(7, { source: 'local' }),
        row(8, { source: 'sandbox' }), row(9, { source: 'synthetic' }), row(10, { capabilities: [] }),
        row(11, { capabilities: [{ ...supported, status: 'denied' }] }), row(12, { capabilities: [{ ...supported, status: 'limited' }] }),
        row(13, { capabilities: [supported, supported] }), row(14, { lastSeen: '0001-01-01T00:00:00+00:00' }),
        row(15, { lastSeen: null as unknown as string }), row(16, { capabilities: null as unknown as Device['capabilities'] }),
        row(18, { id: 'invalid' }), row(19, { agentCertificate: undefined }), row(20, { agentCertificate: { ...waiting.agentCertificate!, checkedAt: windowsNow, expiresAt: windowsNow } }),
        row(21), row(21, { lastSeen: windowsNow }),
        withRenewal(17, 'revoked'), withRenewal(22, 'expired'),
    ];
    expect(filterDevices(rows, selected, undefined, true)).toEqual([waiting, fractional, renewed]);
    expect(filterDevices(rows, { ...selected, query: 'fixture 1', source: 'lan', status: waiting.status, platform: 'windows' }, undefined, true)).toEqual([waiting]);
    expect(filterDevices(rows, selected, undefined, false)).toEqual([]);
    expect(filterDevices(rows, selected)).toEqual([]);
    expect(filterDevices(rows, defaultFilters)).toHaveLength(rows.length);
});

it('sorts equivalent offsets and nanoseconds by capture, then display name and exact ID; unknowns last, no mutation', () => {
    const late = row(1, { lastSeen: '2026-10-08T00:00:00Z', name: 'A' });
    const b = row(2, { lastSeen: '2026-10-07T12:00:00.000000001Z', name: 'B' });
    const a1 = row(3, { lastSeen: '2026-10-07T14:00:00.000000001+02:00', name: 'A' });
    const a2 = row(4, { lastSeen: b.lastSeen, name: 'A' });
    const nano = row(5, { lastSeen: '2026-10-07T12:00:00.000000002Z', name: 'A' });
    const old = row(6, { lastSeen: '2026-10-07T15:00:00+04:00', name: 'Z' });
    const missing = row(7, { name: 'A' }), malformed = row(8, { lastSeen: '2026-02-31T00:00:00Z', name: 'B' });
    const input = [b, malformed, a2, late, missing, nano, a1, old], original = structuredClone(input);
    const expected = [old, a1, a2, b, nano, late, missing, malformed];
    for (const rows of [input, [...input].reverse()]) expect(ids(filterDevices(rows, byOldest))).toEqual(ids(expected));
    for (const rows of [input, [...input].reverse()]) {
        expect(ids(filterDevices(rows, { ...byOldest, sort: 'seen' }))).toEqual(ids([late, nano, a1, a2, b, old, missing, malformed]));
    }
    expect(input).toEqual(original);
});

it('validates stored views without changing existing filters or trusting truthy values', () => {
    const { noReport: _unused, ...legacy } = defaultFilters;
    expect(normalizeFilters({ ...legacy, sort: 'seen' })).toEqual({ ...defaultFilters, sort: 'seen' });
    for (const noReport of ['true', 1, {}, null]) expect(normalizeFilters({ noReport })).toEqual(defaultFilters);
    expect(normalizeFilters({ ...byOldest, noReport: true })).toEqual({ ...byOldest, noReport: true });
});

const devices = [row(1, { name: 'North waiting', status: 'unknown' }), row(2, { name: 'North recorded', lastSeen: windowsNow }),
    row(3, { name: 'North outside', status: 'unknown' }), row(4, { name: 'South waiting', status: 'healthy' })];
const overview: Overview = { product: 'Tracebolt', mode: 'lan', generatedAt: windowsNow, devices, cases: [], activity: [],
    stats: { totalDevices: devices.length, healthyDevices: 2, attentionDevices: 0, unknownDevices: 2, openCases: 0, criticalCases: 0 } };
const groupId = 'group_' + 'a'.repeat(32);
const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status });
function server() {
    let readOverview = async () => json(overview);
    const fetch = vi.fn(async (path: string, init?: RequestInit) => {
        if (init?.method && init.method !== 'GET') throw new Error('Read-only fixture');
        if (path === '/api/auth/session') return json({ mode: 'lan', transport: 'https', insecureTestMode: false, transportWarning: null, authenticationRequired: true,
            authenticated: true, csrfToken: 'fixture', serverNow: windowsNow, expiresAt: windowsCapacitySession, expiresInSeconds: 3590, loginMode: 'shared', actorId: null, capabilities: ['read'] });
        if (path === '/api/overview') return readOverview();
        if (path === '/api/fleet/groups') return json({ schemaVersion: 'tracebolt.fleet-groups.v1', serverNow: new Date().toISOString(),
            groups: [{ id: groupId, name: 'North group', revision: 1, memberIds: devices.slice(0, 2).map(d => d.id), unavailableMembers: 0 }], devices: devices.map(({ id, name, platform }) => ({ id, name, platform })) });
        return json({}, 503);
    });
    vi.stubGlobal('fetch', fetch);
    return { fetch, setOverview: (next: typeof readOverview) => { readOverview = next; } };
}
beforeEach(() => { abortProtectedRequests(); vi.useFakeTimers(); vi.setSystemTime(windowsNow); vi.spyOn(document, 'hasFocus').mockReturnValue(true); localStorage.clear(); sessionStorage.clear(); setLocale('en', false); window.history.replaceState({}, '', '/#/devices'); });
afterEach(() => { cleanup(); abortProtectedRequests(); vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });
const flush = () => act(async () => {});
const panel = () => within(document.querySelector<HTMLElement>('.inventory-panel')!);
const change = (node: HTMLElement, value: string) => fireEvent.change(node, { target: { value } });
const labels = {
    de: { waiting: 'Noch keine Meldung', oldest: 'Ältester Bericht zuerst', sort: 'Geräte sortieren', status: 'Nach Status filtern', groups: 'Flottengruppen', search: 'Geräte durchsuchen', save: 'Ansicht speichern', saved: 'Gespeicherte Ansicht', reset: 'Zurücksetzen' },
    en: { waiting: 'No report yet', oldest: 'Oldest report first', sort: 'Sort devices', status: 'Filter by status', groups: 'Fleet groups', search: 'Search devices', save: 'Save view', saved: 'Saved view', reset: 'Reset' },
};
it.each(['de', 'en'] as const)('uses existing filters and restores saved choices without another read or write (%s)', async locale => {
    setLocale(locale, false); const c = labels[locale], s = server(); render(<App/>); await flush();
    fireEvent.click(screen.getByRole('button', { name: c.groups })); await flush();
    const reads = s.fetch.mock.calls.length;
    change(screen.getByRole('combobox', { name: c.groups }), groupId);
    change(panel().getByRole('textbox', { name: c.search }), 'North');
    change(panel().getByRole('combobox', { name: c.status }), 'unknown');
    const sort = panel().getByRole('combobox', { name: c.sort });
    expect(within(sort).getByRole('option', { name: c.oldest })).toHaveValue('oldest-report');
    change(sort, 'oldest-report'); fireEvent.click(panel().getByRole('checkbox', { name: c.waiting }));
    expect(panel().getAllByRole('row').slice(1)).toHaveLength(1);
    expect(panel().getAllByRole('row')[1]).toHaveTextContent(devices[0].id);
    fireEvent.click(panel().getByRole('button', { name: c.save }));
    fireEvent.click(panel().getByRole('button', { name: c.reset }));
    expect(sort).toHaveValue('priority');
    fireEvent.click(screen.getByRole('button', { name: c.saved }));
    expect(panel().getByRole('checkbox', { name: c.waiting })).toBeChecked();
    expect(sort).toHaveValue('oldest-report');
    expect(panel().getByRole('combobox', { name: c.status })).toHaveValue('unknown');
    expect(panel().getByRole('textbox', { name: c.search })).toHaveValue('North');
    expect(s.fetch.mock.calls).toHaveLength(reads);
    expect(s.fetch.mock.calls.every(([,init]) => !init?.method || init.method === 'GET')).toBe(true);
});

it('does not show stale or zero counts while refreshing, on overview failure or until recovery', async () => {
    const s = server(); render(<App/>); await flush();
    fireEvent.click(panel().getByRole('checkbox', { name: 'No report yet' }));
    expect(panel().getAllByRole('row').slice(1)).toHaveLength(3);
    let finish!: (value: Response) => void;
    s.setOverview(() => new Promise(resolve => { finish = resolve; }));
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    const unknown = () => {
        expect(panel().getByText('Report status unavailable')).toHaveAttribute('role', 'status');
        expect(panel().getByText('Device count unknown')).toBeVisible();
        expect(panel().queryByText('0 Devices')).toBeNull();
        expect(panel().queryByRole('row')).toBeNull();
        expect(screen.getByRole('button', { name: 'Export CSV' })).toBeDisabled();
    };
    unknown(); await act(async () => finish(json({}, 503))); unknown();
    s.setOverview(async () => json(overview)); fireEvent.click(screen.getByRole('button', { name: 'Try again' })); await flush();
    expect(panel().getAllByRole('row').slice(1)).toHaveLength(3);
});
