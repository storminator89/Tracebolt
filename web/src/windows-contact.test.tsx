import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { abortProtectedRequests, APIError, AUTH_REQUIRED_EVENT, mutate, request } from './api';
import { useOperator } from './auth';
import { DeviceDetail } from './details';
import { setLocale } from './i18n';
import { windowsCapacityView } from './windows-capacity-fixture';
import { windowsResourceView } from './windows-resource-fixture';
import type { WindowsContactFailure, WindowsContactResource } from './windows-contact-resource';
import { WindowsContactPanel } from './windows-contact';
import { windowsContactDevice, windowsContactSession, windowsContactView } from './windows-contact-fixture';
import { useWindowsContact } from './windows-contact-resource';
import { windowsContactDeviceEligible } from './windows-contact-types';
import type { WindowsContactView } from './windows-contact-types';
import { windowsDeviceId, windowsNow, windowsView } from './windows-inventory-fixture';
vi.mock('./api', async original => ({ ...await original<typeof import('./api')>(), request: vi.fn(), mutate: vi.fn() }));
vi.mock('./auth', async original => ({ ...await original<typeof import('./auth')>(), useOperator: vi.fn() }));
const operator = { mode: 'lan' as const, authenticated: true, expiresAt: windowsContactSession, insecureTestMode: false, logout: vi.fn(), theme: 'light' as const, setTheme: vi.fn() };
function Harness({ device = windowsContactDevice(), session = windowsContactSession, metadataReady = true, enabled = true }: { device?: ReturnType<typeof windowsContactDevice>; session?: string | null; metadataReady?: boolean; enabled?: boolean }) {
    const resource = useWindowsContact(device.id, enabled && metadataReady && windowsContactDeviceEligible(device, device.id), session);
    return <WindowsContactPanel device={device} resource={resource} sessionKey={session} metadataReady={metadataReady}/>;
}
const flush = () => act(async () => {});
const advance = (time: number) => act(async () => vi.advanceTimersByTimeAsync(time));
const history = () => screen.queryByText('wcontact_0000000000000001');
beforeEach(() => { abortProtectedRequests(); vi.useFakeTimers(); vi.setSystemTime(windowsNow); setLocale('en', false); vi.mocked(request).mockReset().mockResolvedValue(windowsContactView()); vi.mocked(mutate).mockReset(); vi.mocked(useOperator).mockReturnValue(operator); });
afterEach(() => { cleanup(); abortProtectedRequests(); vi.useRealTimers(); vi.restoreAllMocks(); });
describe('invented Windows contact panel lifecycle', () => {
    it.each(['en', 'de'] as const)('shows distinct original acceptance/evaluation/history and scoped limits in %s', async locale => { setLocale(locale, false); render(<Harness/>); await flush(); expect(screen.getByText(locale === 'en' ? 'Recent report' : 'Aktuelle Meldung')).toBeVisible(); expect(screen.getByText(locale === 'en' ? 'Recovered' : 'Erholt')).toBeVisible(); expect(document.querySelector('time[datetime="2026-10-07T12:00:01Z"]')).not.toBeNull(); expect(document.querySelector(`time[datetime="${windowsNow}"]`)).not.toBeNull(); fireEvent.click(screen.getByText(locale === 'en' ? 'Contact rules & limits' : 'Kontaktregeln & Grenzen')); expect(screen.getByText(/120 Sekunden|120 seconds/)).toBeVisible(); expect(screen.getByText(/100 Vorfälle|100 incidents/)).toBeVisible(); expect(screen.queryByRole('button', { name: /acknowledge|bestätigen|maintenance|wartung|analyze|analysieren/i })).toBeNull(); expect(mutate).not.toHaveBeenCalled(); });
    it.each(['pending', 'overdue'] as const)('presents manager %s state without invoking action or investigation sources', async status => { vi.mocked(request).mockResolvedValue(windowsContactView(status)); render(<Harness/>); await flush(); expect(screen.getByText(status === 'pending' ? 'Report overdue · confirmation pending' : 'Report overdue · incident open')).toBeVisible(); expect(vi.mocked(request).mock.calls.map(([path]) => path)).toEqual([`/devices/${windowsDeviceId}/windows-contact`]); expect(mutate).not.toHaveBeenCalled(); });
    it('shows unknown when no accepted report exists', async () => { const view = windowsContactView('unknown'); Object.assign(view, { sequence: 0, lastAcceptedAt: null, evaluatedAt: null, incidents: [] }); vi.mocked(request).mockResolvedValue(view); render(<Harness/>); await flush(); expect(screen.getByText('Unknown')).toBeVisible(); expect(screen.getByText('No accepted report recorded.')).toBeVisible(); });
    it('keeps open historical incident when evaluator age expires without claiming recovery', async () => { const view = windowsContactView('overdue'); view.lastAcceptedAt = '2026-10-07T11:55:59Z'; view.evaluatedAt = '2026-10-07T11:58:11Z'; view.incidents[0].lastConfirmedAt = view.evaluatedAt; vi.mocked(request).mockResolvedValue(view); render(<Harness/>); await flush(); expect(screen.getByText('Report overdue · incident open')).toBeVisible(); await advance(2000); expect(screen.getByText('Unknown')).toBeVisible(); expect(screen.getByText('Open')).toBeVisible(); expect(history()).toBeVisible(); expect(screen.queryByText('Recovered')).toBeNull(); });
    it('includes response delay without refreshing original receipt', async () => { const value = windowsContactView(); value.lastAcceptedAt = '2026-10-07T11:58:11Z'; let finish!: (value: WindowsContactView) => void; vi.mocked(request).mockReturnValueOnce(new Promise(resolve => { finish = resolve; })); render(<Harness/>); await flush(); await advance(2000); await act(async () => finish(value)); expect(screen.getByText('Unknown')).toBeVisible(); expect(history()).toBeVisible(); expect(document.querySelector('time[datetime="2026-10-07T11:58:11Z"]')).not.toBeNull(); });
    it.each([0, 1])('does not renew original receipt after repeated GET/remount with %i ms server progress', async delta => { const value = windowsContactView(); value.lastAcceptedAt = '2026-10-07T11:58:11Z'; vi.mocked(request).mockResolvedValue(value); const first = render(<Harness/>); await flush(); expect(screen.getByText('Recent report')).toBeVisible(); first.unmount(); await advance(2000); vi.mocked(request).mockResolvedValue({ ...value, serverNow: new Date(Date.parse(windowsNow) + delta).toISOString() }); render(<Harness/>); await flush(); expect(screen.getByText('Unknown')).toBeVisible(); expect(history()).toBeVisible(); });
    it('rejects manager rollback across refresh failure and remount', async () => { const first = render(<Harness/>); await flush(); vi.mocked(request).mockRejectedValueOnce(new Error('private-fixture-error')); fireEvent.click(screen.getByRole('button', { name: 'Refresh contact history' })); await flush(); expect(history()).toBeNull(); first.unmount(); const older = windowsContactView(); older.serverNow = '2026-10-07T12:00:09Z'; older.evaluatedAt = older.serverNow; vi.mocked(request).mockResolvedValue(older); render(<Harness/>); await flush(); expect(history()).toBeNull(); expect(screen.getByText('Unknown')).toBeVisible(); expect(document.body).not.toHaveTextContent('private-fixture-error'); });
    it('rejects local rollback while mounted and across remount', async () => { const first = render(<Harness/>); await flush(); first.unmount(); vi.setSystemTime('2026-10-07T11:00:00Z'); render(<Harness/>); await flush(); expect(history()).toBeNull(); expect(screen.getByText('Unknown')).toBeVisible(); });
    it('clears on refresh, abort/blur and session loss, rejecting late replies', async () => { render(<Harness/>); await flush(); let finish!: (value: WindowsContactView) => void; vi.mocked(request).mockReturnValueOnce(new Promise(resolve => { finish = resolve; })); fireEvent.click(screen.getByRole('button', { name: 'Refresh contact history' })); expect(history()).toBeNull(); act(() => window.dispatchEvent(new Event('blur'))); await act(async () => finish(windowsContactView())); expect(history()).toBeNull(); act(() => window.dispatchEvent(new Event('focus'))); await flush(); expect(history()).toBeVisible(); act(() => window.dispatchEvent(new Event(AUTH_REQUIRED_EVENT))); expect(history()).toBeNull(); const count = vi.mocked(request).mock.calls.length; await advance(15000); expect(request).toHaveBeenCalledTimes(count); });
    it.each(['session', 'certificate'] as const)('hides all history at original %s expiry even after remount', async kind => { const value = windowsContactView(); const at = '2026-10-07T12:00:11Z'; if (kind === 'certificate') value.certificateExpiresAt = at; vi.mocked(request).mockResolvedValue(value); const first = render(<Harness session={kind === 'session' ? at : windowsContactSession}/>); await flush(); expect(history()).toBeVisible(); await advance(1000); expect(history()).toBeNull(); first.unmount(); render(<Harness session={kind === 'session' ? at : windowsContactSession}/>); await flush(); expect(history()).toBeNull(); });
    it('hides all history when device metadata is uncertain or identity is revoked', async () => { const view = render(<Harness/>); await flush(); expect(history()).toBeVisible(); view.rerender(<Harness metadataReady={false}/>); expect(history()).toBeNull(); const device = windowsContactDevice(); device.capabilities = []; view.rerender(<Harness device={device}/>); await flush(); expect(history()).toBeNull(); });
    it('hides all history on timeout, rejects its late response and does not expose errors', async () => { let finish!: (value: WindowsContactView) => void; vi.mocked(request).mockReturnValueOnce(new Promise(resolve => { finish = resolve; })); render(<Harness/>); await flush(); await advance(10000); await act(async () => finish(windowsContactView())); expect(history()).toBeNull(); expect(screen.getByText('Request timed out')).toBeVisible(); });
    it('locks after unauthorized read', async () => { vi.mocked(request).mockRejectedValue(new APIError('private-session-error', 401)); render(<Harness/>); await flush(); expect(history()).toBeNull(); expect(screen.getByRole('button', { name: 'Refresh contact history' })).toBeDisabled(); expect(screen.getByText('Sign in again')).toBeVisible(); await advance(30000); expect(request).toHaveBeenCalledOnce(); });
    it.each(['deviceId', 'extra'] as const)('rejects malformed response field %s without leaking content', async field => { vi.mocked(request).mockResolvedValue({ ...windowsContactView(), [field]: 'private-fixture-do-not-display' }); render(<Harness/>); await flush(); expect(history()).toBeNull(); expect(document.body).not.toHaveTextContent('private-fixture-do-not-display'); });
    it.each(['disabled', 'no-session', 'synthetic', 'linux', 'manual', 'missing-identity'] as const)('makes no contact read when %s', async reason => { const device = windowsContactDevice(); if (reason === 'synthetic') device.synthetic = true; if (reason === 'linux') device.platform = 'linux'; if (reason === 'manual') delete device.agentCertificate; if (reason === 'missing-identity') device.capabilities = []; render(<Harness device={device} enabled={reason !== 'disabled'} session={reason === 'no-session' ? null : windowsContactSession}/>); await flush(); expect(request).not.toHaveBeenCalled(); });
});
describe('Windows contact tile and read feedback', () => {
    const control = { id: 'report-history', expanded: false, toggle: vi.fn() };
    function resource(view: WindowsContactView | null, error: WindowsContactFailure | null = null, elapsedMS = 0): WindowsContactResource {
        return { view, error, elapsedMS, loading: false, refresh: vi.fn() };
    }
    function panel(r: WindowsContactResource, tile: boolean, ready = true) {
        return <WindowsContactPanel device={windowsContactDevice()} resource={r} sessionKey={windowsContactSession} metadataReady={ready} control={tile ? control : undefined}/>;
    }
    it.each([
        ['session', 'Sign in again', 'Erneut anmelden'], ['authority', 'Device access unverified', 'Gerätezugriff ungeprüft'],
        ['timeout', 'Request timed out', 'Zeitüberschreitung'], ['clock', 'Time reference unverified', 'Zeitbezug ungeprüft'],
        ['invalid', 'Invalid manager response', 'Ungültige Manager-Antwort'], ['busy', 'Manager busy', 'Manager ausgelastet'],
        ['unavailable', 'Contact history unavailable', 'Meldungsverlauf nicht verfügbar'],
    ] as const)('shows %s without retained timestamps or invented absence', (failure, en, de) => {
        for (const locale of ['en', 'de'] as const) {
            setLocale(locale, false);
            const r = resource(windowsContactView(), failure), first = render(panel(r, true));
            expect(screen.getByText(locale === 'en' ? en : de)).toBeVisible();
            expect(document.querySelector('time')).toBeNull();
            first.rerender(panel(r, false));
            expect(screen.getByRole('status')).toHaveTextContent(locale === 'en' ? en : de);
            expect(document.querySelector('time')).toBeNull();
            expect(history()).toBeNull(); first.unmount();
        }
        expect(request).not.toHaveBeenCalled(); expect(mutate).not.toHaveBeenCalled();
    });
    it('only labels zero reports for a verified current empty read', () => {
        const empty = { ...windowsContactView('unknown'), lastAcceptedAt: null, sequence: 0, incidents: [] };
        const first = render(panel(resource(empty), true));
        expect(screen.getByText('No accepted report recorded.')).toBeVisible();
        first.rerender(panel(resource(empty), true, false));
        expect(screen.queryByText('No accepted report recorded.')).toBeNull();
        first.rerender(panel(resource(windowsContactView('unknown')), true));
        expect(screen.getByText('Unknown')).toBeVisible();
    });
    it('does not use a client clock alone to reclassify a previously recent receipt as overdue', () => {
        const view = windowsContactView('overdue');
        view.lastAcceptedAt = '2026-10-07T11:58:10Z'; view.incidents[0].lastConfirmedAt = '2026-10-07T11:58:00Z';
        const first = render(panel(resource(view), true));
        expect(screen.getByText('Recent report · incident still open')).toBeVisible();
        first.rerender(panel(resource(view, null, 0.001), true));
        expect(screen.getByText('Incident still open')).toBeVisible();
        expect(screen.queryByText('Report overdue · incident open')).toBeNull();
        expect(screen.queryByText('Recovered')).toBeNull();
        expect(mutate).not.toHaveBeenCalled();
    });
});
describe('Windows Health page composition with invented accepted reports', () => {
    it.each(['en', 'de'] as const)('shows a fresh receipt without prematurely closing an open incident, in %s', async locale => {
        setLocale(locale, false);
        const view = windowsContactView('overdue'); view.lastAcceptedAt = '2026-10-07T12:00:05Z';
        view.incidents[0].lastConfirmedAt = '2026-10-07T12:00:00Z';
        vi.mocked(request).mockImplementation(async path => {
            if (path === `/devices/${windowsDeviceId}`) return windowsContactDevice();
            if (path.endsWith('/windows-contact')) return view;
            if (path.endsWith('/windows-inventory')) return windowsView();
            throw new APIError('Unavailable synthetic source', 404);
        });
        render(<DeviceDetail id={windowsDeviceId} initialTab="health" onClose={vi.fn()} onCase={vi.fn()}/>); await flush();
        const text = locale === 'en' ? 'Recent report · incident still open' : 'Aktuelle Meldung · Vorfall weiter offen';
        expect(screen.getByText(text)).toBeVisible();
        const reads = vi.mocked(request).mock.calls.length;
        fireEvent.click(screen.getByRole('button', { name: locale === 'en' ? 'Report history' : 'Meldungsverlauf' }));
        expect(screen.getAllByText(text)).toHaveLength(2); expect(history()).toBeVisible();
        expect(screen.queryByText(locale === 'en' ? 'Recovered' : 'Erholt')).toBeNull();
        expect(request).toHaveBeenCalledTimes(reads); expect(mutate).not.toHaveBeenCalled();
    });
    it('reads isolated contact and capacity endpoints on Health and keeps quota-aware disk/events separate', async () => { vi.mocked(request).mockImplementation(async path => path === `/devices/${windowsDeviceId}` ? windowsContactDevice() : path.endsWith('/windows-inventory') ? windowsView() : path.endsWith('/windows-contact') ? windowsContactView('overdue') : path.endsWith('/windows-capacity') ? windowsCapacityView() : path.endsWith('/windows-resource/cpu') ? windowsResourceView('cpu') : path.endsWith('/windows-resource/memory') ? windowsResourceView('memory') : path.endsWith('/windows-services/complete') ? Promise.reject(new APIError('This policy uses another explicit source version.', 409)) : Promise.reject(new Error('Unexpected fixture request'))); render(<DeviceDetail id={windowsDeviceId} initialTab="health" onClose={vi.fn()} onCase={vi.fn()}/>); await flush(); expect(screen.getByText('Report overdue · incident open')).toBeVisible(); expect(within(screen.getByRole('region', { name: 'System volume' })).getByText('61.0 %')).toBeVisible(); expect(screen.getByRole('region', { name: 'Windows events' })).toBeVisible(); expect(screen.queryByText('Agent contact')).toBeNull(); expect(vi.mocked(request).mock.calls.every(([path]) => [ `/devices/${windowsDeviceId}`, `/devices/${windowsDeviceId}/windows-inventory`, `/devices/${windowsDeviceId}/windows-contact`, `/devices/${windowsDeviceId}/windows-capacity`, `/devices/${windowsDeviceId}/windows-resource/cpu`, `/devices/${windowsDeviceId}/windows-resource/memory`, `/devices/${windowsDeviceId}/windows-services/complete` ].includes(path))).toBe(true); expect(mutate).not.toHaveBeenCalled(); fireEvent.click(screen.getByRole('button', { name: 'Inspect storage' }));
    await act(async () => { await vi.dynamicImportSettled(); });
    expect(screen.getByRole('tab', { name: 'Storage' })).toHaveAttribute('aria-selected', 'true'); expect(screen.queryByText('Accepted-contact history')).toBeNull(); });
    it('does not request contact history on the Windows overview', async () => { vi.mocked(request).mockImplementation(async path => path === `/devices/${windowsDeviceId}` ? windowsContactDevice() : path.endsWith('/windows-inventory') ? windowsView() : Promise.reject(new Error('Unexpected fixture request'))); render(<DeviceDetail id={windowsDeviceId} onClose={vi.fn()} onCase={vi.fn()}/>); await flush(); expect(vi.mocked(request).mock.calls.some(([path]) => path.endsWith('/windows-contact'))).toBe(false); });
});
