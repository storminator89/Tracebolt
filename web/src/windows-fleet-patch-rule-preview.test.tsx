import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { setLocale } from './i18n';
import { previewFleetPatchRule, rollupFleetPatchRule } from './windows-fleet-patch-rule-preview-model';
import { WindowsFleetUpdateTriage } from './windows-fleet-update-triage';
import { groupFleetUpdates, type FleetUpdateReport } from './windows-fleet-update-triage-resource';
import { windowsUpdates, windowsUpdatesView } from './windows-updates-fixture';
import type { WindowsUpdates } from './windows-updates-types';

const source = windowsUpdatesView();
const devices = [{ id: `agent_${'1'.repeat(32)}`, name: 'Workstation A' }, { id: `agent_${'2'.repeat(32)}`, name: 'Workstation B' }];
const report = (index = 0, updates?: WindowsUpdates): FleetUpdateReport => {
    const clock = { mono: performance.now(), wall: Date.now() };
    return { deviceId: devices[index].id, status: 'fresh', serverNow: source.serverNow, receivedAt: source.receivedAt, started: clock, accepted: clock, updates };
};

beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date', 'performance'] });
    vi.setSystemTime(new Date(source.serverNow));
    setLocale('en', false);
});
afterEach(() => { cleanup(); vi.useRealTimers(); });

it('explains decisions using each exact row, not another device or a title match', () => {
    const updates = windowsUpdates(6);
    updates.rows[1].metadataTruncated = false;
    updates.rows[5].metadataTruncated = true;
    const input = report(0, updates);
    const snapshot = structuredClone(input);
    const result = previewFleetPatchRule(input, 'important');
    expect(result.state).toBe('observed');
    if (result.state !== 'observed') throw new Error('test fixture did not produce observations');
    expect(result.collectedAt).toBe(updates.collectedAt);
    expect(result.verdicts.map(v => v.reason)).toEqual(['match', 'match', 'severity_unknown', 'below_minimum', 'below_minimum', 'row_incomplete']);
    expect(result.verdicts.map(v => [v.row.updateId, v.row.revision])).toEqual(updates.rows.map(row => [row.updateId, row.revision]));
    const other = windowsUpdates(1);
    other.rows[0].severity = 'low';
    expect(previewFleetPatchRule(report(1, other), 'important')).toMatchObject({ state: 'observed', verdicts: [{ reason: 'below_minimum' }] });
    expect(input).toEqual(snapshot);
});

it('does not assess denied, unavailable, incomplete, truncated, future or stale reports', () => {
    expect(previewFleetPatchRule(undefined, 'low')).toEqual({ state: 'not_read', collectedAt: null });
    expect(previewFleetPatchRule(report(), 'low')).toEqual({ state: 'unavailable', collectedAt: null });
    const denied: WindowsUpdates = { ...windowsUpdates(0), quality: 'denied', countExact: false, reason: 'windows_updates_access_denied' };
    expect(previewFleetPatchRule(report(0, denied), 'low')).toEqual({ state: 'denied', collectedAt: null });
    const partial: WindowsUpdates = { ...windowsUpdates(1), quality: 'partial', reason: 'windows_updates_budget_exhausted', countExact: false };
    const truncated = { ...windowsUpdates(1), truncated: true, observedCount: 2 };
    for (const data of [partial, truncated]) {
        expect(previewFleetPatchRule(report(0, data), 'low')).toEqual({ state: 'incomplete', collectedAt: data.collectedAt });
    }
    const future = { ...windowsUpdates(1), collectedAt: '2026-10-07T12:01:00Z' };
    expect(previewFleetPatchRule(report(0, future), 'low')).toEqual({ state: 'unavailable', collectedAt: null });
    const fresh = report(0, windowsUpdates(1));
    expect(previewFleetPatchRule(report(0, windowsUpdates(0)), 'low')).toMatchObject({ state: 'observed', verdicts: [] });
    vi.setSystemTime(Date.now() + 121_000);
    // A clock jump is itself insufficient, so keep both aging inputs aligned.
    vi.spyOn(performance, 'now').mockReturnValue(121_000 + fresh.started!.mono);
    expect(previewFleetPatchRule(fresh, 'low')).toEqual({ state: 'stale', collectedAt: fresh.updates!.collectedAt });
    vi.restoreAllMocks();
});

function openPreview(title: string) {
    const details = screen.getByText(title).closest('details')!;
    expect(details).not.toHaveAttribute('open');
    details.open = true;
    fireEvent(details, new Event('toggle'));
    return within(details);
}

it('keeps selection independent, renders reasons and source time, and clears on a new read or cutoff', () => {
    const good = windowsUpdates(4);
    good.rows[1].metadataTruncated = false;
    const first = report(0, good);
    const second = report(1, { ...windowsUpdates(0), quality: 'denied', countExact: false, reason: 'windows_updates_access_denied' });
    const triage = { reports: [first, second], groups: groupFleetUpdates([first, second]), loading: false, hasRead: true, read: vi.fn(), clear: vi.fn() };
    const selected = { updateId: good.rows[0].updateId, revision: good.rows[0].revision };
    const changeSelection = vi.fn();
    const props = { triage, devices, selected, onSelect: changeSelection };
    const rendered = render(<WindowsFleetUpdateTriage {...props}/>);
    expect(screen.queryByLabelText('Minimum vendor severity')).not.toBeInTheDocument();
    const preview = openPreview('Patch rule preview');
    expect(preview.getByText(good.collectedAt)).toHaveAttribute('datetime', good.collectedAt);
    expect(preview.getByText('Matches the rule · Important')).toBeInTheDocument();
    expect(preview.getByText('Severity missing · Unspecified')).toBeInTheDocument();
    fireEvent.change(preview.getByLabelText('Minimum vendor severity'), { target: { value: 'critical' } });
    expect(preview.getByText('Below the minimum · Important')).toBeInTheDocument();
    fireEvent.change(preview.getByLabelText('Device'), { target: { value: second.deviceId } });
    expect(preview.getByRole('status')).toHaveTextContent('Cache access denied.');
    expect(preview.queryByRole('list')).not.toBeInTheDocument();
    expect(preview.queryByText('No rows in this cache result.')).not.toBeInTheDocument();
    expect(changeSelection).not.toHaveBeenCalled();
    expect(triage.read).not.toHaveBeenCalled();
    expect(triage.clear).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: 'Read cached updates' }));
    expect(triage.read).toHaveBeenCalledTimes(1);
    expect(screen.queryByLabelText('Minimum vendor severity')).not.toBeInTheDocument();
    const next = openPreview('Patch rule preview');
    expect(next.getByLabelText('Minimum vendor severity')).toHaveValue('important');
    expect(next.getByLabelText('Device')).toHaveValue(devices[0].id);
    rendered.rerender(<WindowsFleetUpdateTriage {...props} triage={{ ...triage, hasRead: false, reports: [], groups: [] }}/>);
    expect(screen.queryByText('Patch rule preview')).not.toBeInTheDocument();
    expect(screen.queryByText('Matches the rule · Critical')).not.toBeInTheDocument();
});

it('renders a German empty cache result as absence of rows, not clearance', () => {
    setLocale('de', false);
    const triage = { reports: [report(0, windowsUpdates(0))], groups: [], loading: false, hasRead: true, read: vi.fn(), clear: vi.fn() };
    render(<WindowsFleetUpdateTriage triage={triage} devices={devices} selected={null} onSelect={vi.fn()}/>);
    const preview = openPreview('Patch-Prüfvorschau');
    expect(preview.getByLabelText('Mindestschweregrad laut Hersteller')).toBeInTheDocument();
    expect(preview.getByRole('status')).toHaveTextContent('Keine Zeilen in diesem Cache-Ergebnis.');
    fireEvent.change(preview.getByLabelText('Gerät'), { target: { value: devices[1].id } });
    expect(preview.getByRole('status')).toHaveTextContent('Dieses Gerät wurde nicht gelesen.');
});

it('partitions devices, never update rows, with unknown evidence distinct from a definite zero', () => {
    const frozen = Array.from({ length: 10 }, (_, i) => ({ id: 'd' + i, name: 'Same' }));
    const rows = (severities: WindowsUpdates['rows'][number]['severity'][]) => {
        const data = windowsUpdates(severities.length);
        data.rows.forEach((value, i) => { value.severity = severities[i]; value.metadataTruncated = false; });
        return data;
    };
    const seen = (index: number, data: WindowsUpdates) => ({ ...report(0, data), deviceId: 'd' + index });
    const truncated = rows(['critical']); truncated.rows[0].metadataTruncated = true;
    const input = [
        seen(0, rows(['unspecified', 'critical', 'critical'])),
        seen(1, rows(['low'])), seen(2, rows([])), seen(3, rows(['unspecified', 'low'])), seen(4, truncated),
        seen(5, { ...rows(['critical']), quality: 'partial', reason: 'windows_updates_budget_exhausted', countExact: false }),
        seen(6, { ...rows(['critical']), truncated: true, observedCount: 2 }),
        { ...seen(7, rows(['critical'])), status: 'stale' },
        seen(8, { ...rows([]), quality: 'denied', countExact: false, reason: 'windows_updates_access_denied' }),
        seen(99, rows(['critical'])), // outside the frozen/admitted intersection
    ];
    const result = rollupFleetPatchRule(frozen, input, 'important');
    expect(result.counts).toEqual({ matches: 1, noMatch: 2, needsReview: 7 });
    expect(result.rows.map(row => row.group)).toEqual(['matches', 'noMatch', 'noMatch', ...Array(7).fill('needsReview')]);
    expect(result.rows.at(-1)?.view.state).toBe('not_read');
    expect(rollupFleetPatchRule(frozen, input, 'low').counts).toEqual({ matches: 3, noMatch: 1, needsReview: 6 });
});
