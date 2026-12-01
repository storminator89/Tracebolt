import { cleanup, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { request } from './api';
import { setLocale } from './i18n';
import { WindowsFleetPatchEvidence, fleetPatchEvidenceRows } from './windows-fleet-patch-evidence';
import { FLEET_UPDATE_MAX_DEVICES, type FleetUpdateReport } from './windows-fleet-update-triage-resource';
import { windowsUpdates } from './windows-updates-fixture';

vi.mock('./api', async original => ({ ...await original<typeof import('./api')>(), request: vi.fn() }));

const now = '2026-10-07T12:00:10Z';
const devices = ['Fresh', 'Denied', 'Uncertain', 'Historical', 'Unreachable', 'Not requested', 'Unavailable'].map((name, i) => ({ id: `agent_${String(i + 1).repeat(32)}`, name }));
function report(index: number, patch: Partial<NonNullable<FleetUpdateReport['updates']>> = {}): FleetUpdateReport {
    const anchor = { mono: performance.now(), wall: Date.now() };
    return { deviceId: devices[index].id, serverNow: now, receivedAt: now, started: anchor, accepted: anchor,
        status: 'fresh', updates: { ...windowsUpdates(0), collectedAt: '2026-10-07T12:00:00Z', ...patch } };
}
function mixedReports(): FleetUpdateReport[] {
    return [
        report(0),
        report(1, { quality: 'denied', countExact: false, reason: 'windows_updates_access_denied' }),
        report(2, { quality: 'partial', countExact: false, observedCount: 6, truncated: true, rows: windowsUpdates(4).rows, reason: 'windows_updates_partial_result' }),
        { ...report(3, { quality: 'partial', countExact: false, reason: 'windows_updates_partial_result' }), status: 'stale' },
        { deviceId: devices[4].id },
        report(6, { quality: 'unavailable', countExact: false, reason: 'windows_updates_unavailable' }),
    ];
}

beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(now);
    setLocale('en', false);
    vi.mocked(request).mockReset();
});
afterEach(() => { cleanup(); vi.useRealTimers(); });

it('keeps bounded device order, exact empty, missing, partial and stale evidence distinct', () => {
    const rows = fleetPatchEvidenceRows(devices, mixedReports().reverse(), false);
    expect(rows.map(row => row.device)).toEqual(devices);
    expect(rows.map(row => row.status)).toEqual(['recent', 'unavailable', 'partial', 'stale', 'unavailable', 'notRead', 'unavailable']);
    expect(rows.map(row => row.evidence?.reported ?? null)).toEqual([0, null, 6, null, null, null, null]);
    expect(rows[2].evidence).toMatchObject({ exact: false, retained: 4, limited: true });
    expect(rows[3].evidence).toMatchObject({ limited: true });
    expect(fleetPatchEvidenceRows(devices, mixedReports(), true)[5].status).toBe('pending');
    expect(fleetPatchEvidenceRows(Array(FLEET_UPDATE_MAX_DEVICES + 1).fill(devices[0]), [], true)).toHaveLength(FLEET_UPDATE_MAX_DEVICES);
});

it.each(['en', 'de'] as const)('shows readable %s rows without exposing placeholder numbers or making any requests', locale => {
    const de = locale === 'de';
    setLocale(locale, false);
    const { rerender } = render(<WindowsFleetPatchEvidence devices={devices} reports={mixedReports()} loading={false}/>);
    expect(screen.getByRole('table', { name: de ? 'Patch-Belege aus dem Cache' : 'Cached patch evidence' })).toBeVisible();
    const row = (name: string) => within(screen.getByRole('row', { name: new RegExp(name) }));
    expect(row('Fresh').getByText(de ? 'Zeitnah erfasst' : 'Recent capture')).toBeVisible();
    expect(row('Fresh').getByText('0')).toBeVisible();
    for (const name of ['Denied', 'Unavailable', 'Unreachable']) {
        expect(row(name).getByText(de ? 'Kein Nachweis' : 'No evidence')).toBeVisible();
        expect(row(name).getAllByLabelText(de ? 'Unbekannt' : 'Unknown')).toHaveLength(2);
        expect(row(name).queryByText(/0/)).not.toBeInTheDocument();
    }
    expect(row('Uncertain').getByText(de ? 'Mindestens 6' : 'At least 6')).toBeVisible();
    expect(row('Uncertain').getByText(de ? '4 behalten' : '4 retained')).toBeVisible();
    expect(row('Historical').getByText(de ? 'Veraltet' : 'Stale capture')).toBeVisible();
    expect(row('Historical').getByText(de ? 'Teilweise erfasst' : 'Partial capture')).toBeVisible();
    expect(row('Historical').getByLabelText(de ? 'Unbekannt' : 'Unknown')).toBeVisible();
    expect(row('Not requested').getByText(de ? 'Nicht gelesen' : 'Not read')).toBeVisible();
    rerender(<WindowsFleetPatchEvidence devices={devices} reports={[]} loading={true}/>);
    expect(row('Fresh').getByText(de ? 'Wird gelesen' : 'Reading')).toBeVisible();
    expect(row('Fresh').queryByText('0')).not.toBeInTheDocument();
    expect(request).not.toHaveBeenCalled();
});

it('preserves the source time and withholds evidence at expiry or for a future capture', () => {
    const fresh = report(0), future = report(1, { collectedAt: '2026-10-07T12:00:11Z' });
    const rows = fleetPatchEvidenceRows(devices, [fresh, future], false);
    expect(rows[0].evidence?.capturedAt).toBe(fresh.updates?.collectedAt);
    expect(rows[1]).toMatchObject({ status: 'unavailable', evidence: null });
    vi.advanceTimersByTime(86400000);
    expect(fleetPatchEvidenceRows(devices, [fresh], false)[0]).toMatchObject({ status: 'unavailable', evidence: null });
});
