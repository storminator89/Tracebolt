import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from './i18n';
import { useOperator } from './auth';
import { ResourceHistoryCharts } from './resource-history';
import { useResourceHistory } from './resource-history-resource';
import { resourceSegments, validResourceHistory } from './resource-history-types';
import { historyDevice, historyFixture } from './resource-history-fixture';
vi.mock('./auth', async original => ({ ...await original<typeof import('./auth')>(), useOperator: vi.fn() }));
vi.mock('./resource-history-resource', () => ({ useResourceHistory: vi.fn() }));
beforeEach(() => { setLocale('en', false); vi.mocked(useOperator).mockReturnValue({ mode: 'lan', authenticated: true, insecureTestMode: false, expiresAt: '2026-10-08T12:00:00Z', theme: 'light', setTheme: vi.fn(), logout: vi.fn() }); vi.mocked(useResourceHistory).mockReturnValue({ view: historyFixture(), loading: false, error: '', retry: vi.fn() }); });
afterEach(cleanup);
describe('24-hour authentic resource charts', () => {
    it('validates identity, finite bounds, ordered sequences, minute uniqueness and exact window', () => {
        const good = historyFixture(); expect(validResourceHistory(good, historyDevice)).toBe(true);
        for (const mutate of [v => { v.deviceId = 'wrong'; }, v => { v.points[0].cpu.value = NaN; }, v => { v.points[0].cpu.value = -1; }, v => { v.points[0].sequence = '9007199254740994'; }, v => { v.points[1].collectedAt = v.points[0].collectedAt; }, v => { v.windowStart = v.serverNow; }, v => { v.status = 'revoked'; }, v => { v.points[0].cpu.quality = 'unknown'; } ] as ((v: typeof good) => void)[]) { const bad = structuredClone(good); mutate(bad); expect(validResourceHistory(bad, historyDevice)).toBe(false); }
    });
    it('keeps real zero, unknown samples, and missing intervals separate', () => {
        const v = historyFixture(); expect(resourceSegments(v, 'cpu').map(segment => segment.length)).toEqual([2, 2]); expect(resourceSegments(v, 'cpu')[0][0].value).toBe(0);
        v.points[2].cpu = { ...v.points[2].cpu, quality: 'unknown', value: null }; expect(resourceSegments(v, 'cpu').map(segment => segment.length)).toEqual([2, 1]);
        v.points[3].cpu.quality = 'stale'; expect(resourceSegments(v, 'cpu').map(segment => segment.length)).toEqual([2]);
    });
    it('renders three compact charts and exact real timestamp/value inspection', () => {
        render(<ResourceHistoryCharts deviceId={historyDevice} sessionKey="session" ready/>); expect(screen.getAllByRole('img')).toHaveLength(3); expect(screen.getByText('Root filesystem')).toBeVisible();
        const cpu = screen.getByRole('img', { name: /^CPU/ }); fireEvent.keyDown(cpu, { key: 'Home' }); expect(screen.getByText('0%')).toBeVisible(); expect(document.querySelector('.resource-chart-inspection.visible time')).toHaveAttribute('datetime', historyFixture().points[0].cpu.collectedAt);
        fireEvent.keyDown(cpu, { key: 'End' }); expect(screen.getByText('38%')).toBeVisible(); fireEvent.keyDown(cpu, { key: 'Escape' }); expect(document.querySelector('.resource-chart-inspection.visible')).toBeNull();
        expect(document.querySelectorAll('.cpu .resource-chart-line')).toHaveLength(2);
    });
    it('counts the original sample once and removes an inspected reading when a later report contradicts it', () => {
        const view = historyFixture([-180, -120, -60, 0]);
        view.points[2].cpu = { ...view.points[1].cpu, collectedAt: view.points[1].cpu.collectedAt.replace('.000Z', '.000000000Z') };
        expect(validResourceHistory(view, historyDevice)).toBe(true);
        const resource = { view, loading: false, error: '' as const, retry: vi.fn() };
        vi.mocked(useResourceHistory).mockReturnValue(resource);
        const mounted = render(<ResourceHistoryCharts deviceId={historyDevice} sessionKey="session" ready/>);
        const cpu = screen.getByRole('img', { name: /^CPU .*3 observations/ });
        expect(screen.getByRole('img', { name: /^Memory .*4 observations/ })).toBeVisible();
        fireEvent.keyDown(cpu, { key: 'Home' }); fireEvent.keyDown(cpu, { key: 'ArrowRight' });
        expect(within(cpu.closest('figure')!).getByText('36%')).toBeVisible();
        fireEvent.keyDown(cpu, { key: 'ArrowRight' });
        expect(within(cpu.closest('figure')!).getByText('38%')).toBeVisible();
        fireEvent.keyDown(cpu, { key: 'ArrowLeft' });
        const changed = structuredClone(view); changed.points[2].cpu.value = 99;
        expect(validResourceHistory(changed, historyDevice)).toBe(true);
        vi.mocked(useResourceHistory).mockReturnValue({ ...resource, view: changed });
        mounted.rerender(<ResourceHistoryCharts deviceId={historyDevice} sessionKey="session" ready/>);
        expect(cpu).toHaveAccessibleName(/^CPU .*2 observations/);
        expect(cpu.querySelectorAll('.resource-chart-dot')).toHaveLength(2);
        expect(cpu.querySelector('.resource-chart-area')).toBeNull();
        expect(cpu.closest('figure')!.querySelector('.resource-chart-inspection.visible')).toBeNull();
        fireEvent.keyDown(cpu, { key: 'Home' });
        expect(within(cpu.closest('figure')!).getByText('0%')).toBeVisible();
        fireEvent.keyDown(cpu, { key: 'ArrowRight' });
        expect(within(cpu.closest('figure')!).getByText('38%')).toBeVisible();
        fireEvent.click(screen.getByText('Sample statistics'));
        const stats = within(screen.getByRole('region', { name: 'CPU usage' }));
        expect(stats.getByText('Usable samples').nextElementSibling).toHaveTextContent(/^2$/);
        expect(stats.getByText('Conflicting original timestamps withheld').nextElementSibling).toHaveTextContent(/^1$/);
        expect(stats.getByText('Repeated timestamps ignored').nextElementSibling).toHaveTextContent(/^1$/);
        expect(resource.retry).not.toHaveBeenCalled();
    });

    it.each(['conflict', 'unknown'] as const)('leaves a gap at the original time of a late %s', reason => {
        const view = historyFixture([-180, -120, -60, 0]);
        const late = '2026-10-07T11:57:30Z'; // Between the first two readings, but reported later.
        view.points[2].memory.collectedAt = late;
        if (reason === 'conflict') view.points[3].memory.collectedAt = late;
        else view.points[2].memory = { collectedAt: late, quality: 'unknown', value: null };
        expect(validResourceHistory(view, historyDevice)).toBe(true);
        expect(resourceSegments(view, 'memory').map(s => s.map(m => m.value))).toEqual(reason === 'conflict' ? [[48], [49]] : [[48], [49], [51]]);
    });

    it('distinguishes nanoseconds and does not connect a gap exceeding two minutes by one nanosecond', () => {
        const view = historyFixture([-180, -120, -60, 0]);
        view.points[0].memory.collectedAt = '2026-10-07T11:56:59.999000001Z';
        view.points[1].memory.collectedAt = '2026-10-07T11:56:59.999000002Z';
        view.points[2].memory.collectedAt = '2026-10-07T11:58:59.999000003Z';
        view.points[3].memory.quality = 'stale';
        expect(validResourceHistory(view, historyDevice)).toBe(true);
        expect(resourceSegments(view, 'memory').map(s => s.map(m => m.value))).toEqual([[48, 49], [50]]);
    });

    it('does not invent chart values for empty, revoked, or unconfigured history', () => {
        const resource = { view: historyFixture([]), loading: false, error: '' as const, retry: vi.fn() }; vi.mocked(useResourceHistory).mockReturnValue(resource); const result = render(<ResourceHistoryCharts deviceId={historyDevice} sessionKey="session" ready/>);
        expect(screen.getByText('History will appear as reports arrive.')).toBeVisible(); expect(document.querySelector('.resource-chart-line')).toBeNull();
        vi.mocked(useResourceHistory).mockReturnValue({ ...resource, view: { ...resource.view, status: 'revoked' } }); result.rerender(<ResourceHistoryCharts deviceId={historyDevice} sessionKey="session" ready/>); expect(screen.getByText('Device revoked')).toBeVisible(); expect(screen.queryByRole('img')).toBeNull();
    });
    it('hides protected history outside operator LAN sessions and supports German', () => {
        setLocale('de', false); const result = render(<ResourceHistoryCharts deviceId={historyDevice} sessionKey="session" ready/>); expect(screen.getByText('Letzte 24 Stunden')).toBeVisible();
        vi.mocked(useOperator).mockReturnValue(null); result.rerender(<ResourceHistoryCharts deviceId={historyDevice} sessionKey="session" ready/>); expect(screen.queryByRole('img')).toBeNull();
    });
});
