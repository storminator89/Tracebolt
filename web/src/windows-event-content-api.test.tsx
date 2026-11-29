import { act, cleanup, fireEvent, render, renderHook, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { abortProtectedRequests, AUTH_REQUIRED_EVENT } from './api';
import * as auth from './auth';
import { setLocale } from './i18n';
import { useWindowsEventContent } from './windows-event-content-resource';
import { WindowsLogsPanel } from './windows-logs';
import { eventContentAccepted, eventContentRecord, eventContentResult, eventContentSession, eventContentSessionExpires, eventContentView } from './windows-event-content-fixture';
import type { EventContentResult, EventContentView, SelectedEvent } from './windows-event-content-types';
import { windowsEventsView } from './windows-events-fixture';
import { windowsDeviceId, windowsNow } from './windows-inventory-fixture';
import type { WindowsInventoryResource } from './windows-inventory-resource';
import { historyView } from './windows-event-history-fixture';
const prefix = `/api/devices/${windowsDeviceId}/windows-event-content`;
const json = (v: unknown, status = 200) => new Response(JSON.stringify(v).replace(/[<>&]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`), { status, headers: { 'Content-Type': 'application/json' } });
const flush = async () => { await act(async () => { for (let i = 0; i < 50; i++) await Promise.resolve(); }); };
const advance = async (ms: number) => { await act(async () => vi.advanceTimersByTimeAsync(ms)); await flush(); };
function inventory(): WindowsInventoryResource { const view = windowsEventsView(); return { view, snapshot: view.snapshot, events: view.events, status: 'fresh', error: null, loading: false, refresh: vi.fn(), elapsedMS: 0, eventsStale: false, volumes: null, volumesStale: false, processMetrics: null, processMetricsStale: false, network: null, networkStale: false, networkExpired: false, adapterContext: null, adapterContextStale: false, adapterContextExpired: false, patchContext: null, patchContextStale: false, patchContextExpired: false, patchContextAhead: false, storageIO: null, storageIOStale: false, storageIOExpired: false, storageIOAhead: false, storageContext: null, storageContextStale: false, storageContextExpired: false, storageContextAhead: false, resourceContext: null, resourceContextStale: false, resourceContextExpired: false, resourceContextAhead: false, hardwareContext: null, hardwareContextStale: false, hardwareContextExpired: false, hardwareContextAhead: false, sessionContext: null, sessionContextStale: false, sessionContextExpired: false, sessionContextAhead: false, securityCoverage: null, securityCoverageStale: false, securityCoverageExpired: false, securityCoverageAhead: false, securityPosture: null, securityPostureStale: false, securityPostureExpired: false, securityPostureAhead: false, serviceStartup: null, serviceStartupStale: false, updates: null, updatesStale: false, updatesExpired: false, updatesAhead: false }; }
const access = { deviceId: windowsDeviceId, admin: true, insecure: false, sessionKey: eventContentSessionExpires };
let view: EventContentView, accepted: boolean, transform: (v: EventContentResult) => EventContentResult, override: ((path: string, options?: RequestInit) => Promise<Response> | undefined) | null;
const calls: { path: string; options?: RequestInit }[] = [];
let insecureTest = false;
const selection = (): SelectedEvent[] => windowsEventsView().events.channels.slice(0, 1).map(c => ({ ...c.rows[0], channel: c.channel }));
const created = () => calls.filter(c => c.path === prefix + '/create');
const queried = () => calls.filter(c => c.path === prefix + '/query');
const startBulk = () => {
    const toggle = screen.getByRole('button', { name: 'Select multiple' });
    if (toggle.getAttribute('aria-pressed') === 'false') fireEvent.click(toggle);
};
const select = () => { startBulk(); fireEvent.click(screen.getByRole('checkbox', { name: 'Select Application 18446744073709551615' })); };
const review = () => fireEvent.click(screen.getByRole('button', { name: 'Review selection' }));
const acknowledge = () => fireEvent.click(screen.getByLabelText('I acknowledge this exact selection and the sensitive-message risks.'));
const submit = () => { review(); acknowledge(); fireEvent.click(screen.getByRole('button', { name: 'Request messages once' })); };
async function setup(insecure = false) { insecureTest = insecure; const ui = render(<WindowsLogsPanel resource={inventory()} contentAccess={{ ...access, insecure }}/>); await flush(); return ui; }
beforeEach(() => {
    // Each fixture is a fresh administrative session; remount tests below do not reset it.
    window.dispatchEvent(new Event(AUTH_REQUIRED_EVENT));
    vi.useFakeTimers(); vi.setSystemTime(windowsNow); setLocale('en', false); insecureTest = false; localStorage.clear(); sessionStorage.clear(); view = eventContentView(); accepted = true; transform = v => v; override = null; calls.length = 0;
    vi.stubGlobal('fetch', vi.fn(async (path: string, options?: RequestInit) => {
        calls.push({ path, options }); const special = override?.(path, options); if (special) return special;
        const now = new Date(Date.now()).toISOString();
        if (path === '/api/auth/session') return json(eventContentSession(now, insecureTest));
        if (path === '/api/session') return json({ csrfToken: 'synthetic-csrf' });
        if (path === prefix) return json({ ...view, serverNow: now });
        if (path === prefix + '/create') {
            const body = JSON.parse(String(options?.body)), all = windowsEventsView().events.channels.flatMap(c => c.rows.map(e => ({ ...e, channel: c.channel })));
            const events = body.selections.map((e: SelectedEvent) => all.find(r => r.channel === e.channel && r.recordId === e.recordId));
            const pending = eventContentRecord(events, { ...view, serverNow: now }); view = { ...view, serverNow: now, expectedFloor: pending.description.identity.sequence, request: accepted ? eventContentAccepted(pending) : pending, contentStatus: accepted ? 'available' : 'pending' }; return json(view);
        }
        if (path === prefix + '/query') { const value = transform(eventContentResult(view.request!)); value.expiresAt = new Date(Math.min(Date.parse(value.expiresAt), Date.parse(view.sessionExpiresAt), Date.parse(view.headers!.expiresAt))).toISOString(); return json(value); }
        if (path === prefix + '/cancel') { view = { ...view, serverNow: now, contentStatus: 'canceled', request: { ...view.request!, state: 'canceled', canceledAt: now } }; return json(view); }
        throw new Error('Unexpected fixture route');
    }));
});
afterEach(async () => { cleanup(); await flush(); vi.unstubAllGlobals(); vi.restoreAllMocks(); vi.useRealTimers(); });
describe('real event-content hook, API and Logs integration', () => {
    it('opens exactly one recent message on a deliberate HTTPS row action', async () => {
        await setup();
        expect(created()).toHaveLength(0);
        expect(screen.queryByRole('checkbox', { name: /^Select / })).toBeNull();
        const row = screen.getByRole('button', { name: 'Open message · Application 18446744073709551615' });
        expect(row).toBeEnabled();
        fireEvent.click(row);
        fireEvent.click(row);
        await flush();
        expect(created()).toHaveLength(1);
        expect(JSON.parse(String(created()[0].options?.body))).toEqual({ expectedFloor: '0', expectedHeaderGenerationId: view.headers!.generationId, expectedHeaderSnapshotDigest: view.headers!.snapshotDigest, selections: [{ channel: 'Application', recordId: '18446744073709551615' }], acknowledgeContent: true, acknowledgePlaintext: false });
        expect(queried()).toHaveLength(1);
        expect(screen.getByRole('heading', { name: 'Event message' })).toHaveFocus();
        expect(screen.queryByLabelText('Search captured selection only')).toBeNull();
    });
    it('opens the single-message viewer immediately and reads an accepted result on the first active status poll', async () => {
        accepted = false;
        await setup();
        const rowAction = screen.getByRole('button', { name: 'Open message · Application 18446744073709551615' });
        fireEvent.click(rowAction);
        expect(screen.getByRole('heading', { name: 'Event message' })).toHaveFocus();
        expect(rowAction).toHaveAttribute('aria-expanded', 'true');
        expect(document.getElementById(rowAction.getAttribute('aria-controls')!)).toBe(screen.getByRole('region', { name: 'Event message' }));
        expect(screen.queryByRole('group', { name: 'Confirm this exact selection' })).toBeNull();
        await flush();
        expect(screen.getByText('Waiting for Windows to pick up the request.')).toBeVisible();
        expect(created()).toHaveLength(1);
        expect(queried()).toHaveLength(0);
        view = { ...view, request: eventContentAccepted(view.request!), contentStatus: 'available' };
        await advance(1000);
        expect(document.querySelector('.windows-event-message')).toBeVisible();
        expect(screen.getByRole('heading', { name: 'Event message' })).toHaveFocus();
        expect(screen.getByRole('button', { name: 'Close' })).toBeEnabled();
        expect(created()).toHaveLength(1);
        expect(queried()).toHaveLength(1);
        fireEvent.keyDown(screen.getByRole('heading', { name: 'Event message' }), { key: 'Escape' });
        await flush();
        expect(screen.queryByRole('region', { name: 'Event message' })).toBeNull();
        expect(rowAction).toHaveAttribute('aria-expanded', 'false');
        expect(rowAction.closest('tr')).toHaveFocus();
        expect(calls.filter(call => call.path === `${prefix}/cancel`)).toHaveLength(1);
    });
    it('keeps the selected phase visible during passive polling and shows a terminal reader error once', async () => {
        accepted = false;
        await setup();
        fireEvent.click(screen.getByRole('button', { name: 'Open message · Application 18446744073709551615' }));
        await flush();
        expect(screen.getByText('Waiting for Windows to pick up the request.')).toBeVisible();
        let finish!: (value: Response) => void;
        override = path => path === prefix ? new Promise<Response>(resolve => { finish = resolve; }) : undefined;
        await advance(1000);
        expect(screen.getByText('Waiting for Windows to pick up the request.')).toBeVisible();
        expect(screen.queryByText('Checking content status…')).toBeNull();
        const claimed = { ...eventContentAccepted(view.request!), state: 'claimed' as const, receipt: null };
        view = { ...view, serverNow: new Date(Date.now()).toISOString(), request: claimed, contentStatus: 'claimed', endpointStatus: 'reader_unavailable' };
        await act(async () => finish(json(view)));
        await flush();
        expect(screen.getByText('Windows could not complete the message read.')).toBeVisible();
        expect(screen.queryByText('Windows is reading the selected message…')).toBeNull();
        expect(screen.getByRole('button', { name: 'Close' })).toBeEnabled();
        expect(created()).toHaveLength(1);
        expect(queried()).toHaveLength(0);
    });
    it('keeps the exact direct selection while a newer sample arrives before create returns', async () => {
        const ui = await setup();
        let finish!: (value: Response) => void;
        override = path => {
            if (path !== prefix + '/create') return;
            const original = eventContentRecord(selection(), view);
            view = { ...view, request: eventContentAccepted(original), expectedFloor: original.description.identity.sequence, contentStatus: 'available' };
            return new Promise<Response>(resolve => { finish = resolve; });
        };
        fireEvent.click(screen.getByRole('button', { name: 'Open message · Application 18446744073709551615' }));
        await flush();
        const original = view.request!.description;
        const newer = inventory();
        newer.events!.generationId = 'sample_' + 'b'.repeat(32);
        newer.events!.collectedAt = '2026-10-07T12:00:03Z';
        view = { ...view, headers: { ...view.headers!, generationId: newer.events!.generationId, collectedAt: newer.events!.collectedAt, expiresAt: '2026-10-08T12:00:03Z', snapshotDigest: 'sha256:' + 'b'.repeat(64) } };
        ui.rerender(<WindowsLogsPanel resource={newer} contentAccess={access}/>);
        expect(screen.getByRole('heading', { name: 'Event message' })).toBeVisible();
        expect(created()).toHaveLength(1);
        expect(queried()).toHaveLength(0);
        await act(async () => finish(json(view)));
        await flush();
        expect(view.request!.description).toBe(original);
        expect(document.querySelector('.windows-event-message')).toBeVisible();
        expect(calls.filter(call => call.path === prefix + '/cancel')).toHaveLength(0);
        expect(created()).toHaveLength(1);
        expect(queried()).toHaveLength(1);
    });
    it('checks the content binding again as a new header sample replaces an idle one', async () => {
        const ui = await setup();
        const newer = inventory();
        newer.events!.generationId = 'sample_' + 'b'.repeat(32);
        newer.events!.collectedAt = '2026-10-07T12:00:03Z';
        view = { ...view, headers: { ...view.headers!, generationId: newer.events!.generationId, collectedAt: newer.events!.collectedAt, expiresAt: '2026-10-08T12:00:03Z', snapshotDigest: 'sha256:' + 'b'.repeat(64) } };
        const before = calls.length;
        ui.rerender(<WindowsLogsPanel resource={newer} contentAccess={access}/>);
        await flush();
        expect(calls.slice(before).filter(call => call.path === prefix)).toHaveLength(1);
        expect(screen.getByRole('button', { name: 'Open message · Application 18446744073709551615' })).toBeEnabled();
        expect(created()).toHaveLength(0);
    });
    it('requires fresh plaintext acknowledgement when a different recent row is selected over HTTP', async () => {
        const validateOperator = auth.validOperatorSession;
        vi.spyOn(auth, 'validOperatorSession').mockImplementation(value => validateOperator(value, 'http:'));
        await setup(true);
        fireEvent.click(screen.getByRole('button', {name:'Open message · System 18446744073709551615'}));
        const plaintextLabel = 'I acknowledge plaintext transmission of these messages in HTTP-test.';
        expect(screen.getByLabelText(plaintextLabel)).toHaveFocus();
        fireEvent.click(screen.getByLabelText(plaintextLabel));
        fireEvent.click(screen.getByRole('button', {name:'Open message · Application 18446744073709551615'}));
        expect(screen.getByLabelText(plaintextLabel)).not.toBeChecked();
        expect(screen.getByRole('button', {name:'Read message over HTTP'})).toBeDisabled();
        expect(created()).toHaveLength(0);
        fireEvent.click(screen.getByLabelText(plaintextLabel));
        fireEvent.click(screen.getByRole('button', {name:'Read message over HTTP'}));
        await flush();
        expect(created()).toHaveLength(1);
        expect(JSON.parse(String(created()[0].options?.body))).toMatchObject({ selections:[{channel:'Application',recordId:'18446744073709551615'}], acknowledgeContent:true, acknowledgePlaintext:true });
    });
    it('keeps recent headers visible and opens history without a capture when the recent-message grant is missing', async () => {
        view = { ...view, localStatus: 'unavailable', capability: undefined, headers: undefined };
        const historyPath = `/api/devices/${windowsDeviceId}/windows-event-history`;
        override = path => path === historyPath ? Promise.resolve(json(historyView(windowsNow, access.sessionKey))) : undefined;
        await setup();
        expect(screen.getByRole('table')).toBeVisible();
        expect(screen.queryByRole('checkbox', { name: /^Select / })).toBeNull();
        fireEvent.click(screen.getByRole('button', { name: 'Open message · Application 18446744073709551615' }));
        expect(screen.getByText('No local permission to read messages has been confirmed for this device.')).toBeVisible();
        fireEvent.click(screen.getByRole('button', { name: 'Open event history' })); await flush();
        expect(screen.getByRole('button', { name: 'Search event history' })).toHaveFocus();
        expect(screen.getByRole('heading', { name: 'Search older events' })).toBeVisible();
        expect(calls.filter(call => call.path.startsWith(historyPath)).map(call => call.path)).toEqual([historyPath]);
        expect(created()).toHaveLength(0);
    });
    it('opens a stale row, refreshes read-only and waits for explicit confirmation after recovery', async () => {
        const freshStatus = view;
        view = { ...freshStatus, localStatus: 'stale', capability: undefined, headers: undefined };
        const resource = { ...inventory(), eventsStale: true };
        render(<WindowsLogsPanel resource={resource} contentAccess={access}/>);
        await flush();

        const row = screen.getByRole('button', { name: 'Open message · Application 18446744073709551615' });
        expect(row).toBeEnabled();
        fireEvent.click(row);
        const viewer = screen.getByRole('region', { name: 'Event message' });
        expect(within(viewer).getByRole('heading')).toHaveFocus();
        expect(within(viewer).getByRole('status')).toHaveTextContent('reported its message status recently');
        expect(created()).toHaveLength(0);

        view = freshStatus;
        fireEvent.click(within(viewer).getByRole('button', { name: 'Refresh status' }));
        await flush();
        const recovered = screen.getByRole('region', { name: 'Event message' });
        expect(resource.refresh).toHaveBeenCalledOnce();
        expect(created()).toHaveLength(0);
        expect(queried()).toHaveLength(0);
        expect(calls.some(call => call.path === prefix + '/cancel')).toBe(false);
        fireEvent.click(within(recovered).getByRole('button', { name: 'Read message' }));
        await flush();
        expect(created()).toHaveLength(1);
        expect(JSON.parse(String(created()[0].options?.body))).toMatchObject({ expectedHeaderGenerationId: view.headers!.generationId, expectedHeaderSnapshotDigest: view.headers!.snapshotDigest, selections: [{ channel: 'Application', recordId: '18446744073709551615' }] });
    });
    it('discards an inspected row on a replacement sample without starting a request', async () => {
        view.localStatus = 'stale';
        const ui = await setup();
        fireEvent.click(screen.getByRole('button', { name: 'Open message · Application 18446744073709551615' }));
        expect(screen.getByRole('region', { name: 'Event message' })).toBeVisible();
        const replacement = inventory();
        replacement.events!.generationId = `sample_${'b'.repeat(32)}`;
        ui.rerender(<WindowsLogsPanel resource={replacement} contentAccess={access}/>);
        await flush();
        expect(screen.queryByRole('region', { name: 'Event message' })).toBeNull();
        expect(created()).toHaveLength(0);
    });
    it('starts with the no-report state when idle status is unavailable, then shows the status when a sample arrives', async () => {
        override = path => path === prefix ? Promise.resolve(json({ error: { code: 'windows_event_content_not_configured' } }, 409)) : undefined;
        const resource = { ...inventory(), events: null, view: null, status: 'not_configured' as const };
        const ui = render(<WindowsLogsPanel resource={resource} contentAccess={access}/>); await flush();
        expect(screen.getByText('No event sample reported.')).toBeVisible();
        expect(screen.queryByLabelText('Provider')).toBeNull();
        expect(screen.queryByRole('alert')).toBeNull();
        expect(screen.queryByRole('heading', { name: 'Selected event messages' })).toBeNull();
        fireEvent.click(screen.getByRole('button', { name: 'Refresh sample' }));
        expect(resource.refresh).toHaveBeenCalledOnce();
        ui.rerender(<WindowsLogsPanel resource={inventory()} contentAccess={access}/>);
        expect(screen.getByLabelText('Provider')).toBeVisible();
        await flush();
        expect(screen.queryByRole('alert')).toBeNull();
        fireEvent.click(screen.getByRole('button', { name: 'Open message · Application 18446744073709551615' }));
        const viewer = screen.getByRole('region', { name: 'Event message' });
        expect(within(viewer).getByRole('status')).toHaveTextContent('Message access status is unavailable');
        fireEvent.click(within(viewer).getByRole('button', { name: 'Refresh status' }));
        await flush();
        expect(within(screen.getByRole('region', { name: 'Event message' })).getByRole('status')).toHaveTextContent('Message access status is unavailable');
        expect(created()).toHaveLength(0);
    });
    it('preserves a 409 conflict from an actual selection', async () => {
        override = path => path === prefix + '/create' ? Promise.resolve(json({ error: { code: 'windows_event_conflict' } }, 409)) : undefined;
        await setup(); select(); submit(); await flush();
        expect(screen.getByRole('alert')).toHaveTextContent('The selected sample, grant or request changed.');
    });
    it('allows cancellation of an open request before an event sample arrives without exposing its captured details', async () => {
        const request = eventContentRecord(selection());
        view = { ...view, expectedFloor: request.description.identity.sequence, request, contentStatus: 'pending' };
        render(<WindowsLogsPanel resource={{ ...inventory(), events: null, view: null, status: 'not_configured' }} contentAccess={access}/>); await flush();
        expect(screen.getByText('An event message request is still open.')).toBeVisible();
        expect(screen.queryByText(/Headers captured/)).toBeNull();
        expect(screen.queryByRole('button', { name: 'Review selection' })).toBeNull();
        fireEvent.click(screen.getByRole('button', { name: 'Cancel and discard content' }));
        await flush();
        expect(view.request!.state).toBe('canceled');
        expect(created()).toHaveLength(0);
    });
    it('starts in the reported sample and clears private text when switching to history', async () => {
        const historyPath = `/api/devices/${windowsDeviceId}/windows-event-history`;
        override = path => path === historyPath ? Promise.resolve(json(historyView(windowsNow, access.sessionKey))) : undefined;
        await setup();
        expect(screen.getByRole('button', { name: 'Latest report' })).toHaveAttribute('aria-pressed', 'true');
        expect(calls.some(call => call.path.startsWith(historyPath))).toBe(false);
        select(); submit(); await flush();
        expect(document.querySelector('.windows-event-message')).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: 'Search event history' })); await flush();
        expect(screen.getByRole('heading', { name: 'Search older events' })).toBeVisible();
        expect(screen.queryByRole('table')).not.toBeInTheDocument();
        expect(document.querySelector('.windows-event-message')).toBeNull();
        expect(calls.some(call => call.path === historyPath)).toBe(true);
        expect(calls.some(call => call.path === historyPath + '/create')).toBe(false);
        fireEvent.click(screen.getByRole('button', { name: 'Latest report' })); await flush();
        expect(screen.getByRole('table')).toBeVisible();
        expect(document.querySelector('.windows-event-message')).toBeNull();
        expect(created()).toHaveLength(1);
    });
    it('requires exact review and sends canonical IDs; renders literal messages with no autolinks or private bytes outbound', async () => {
        await setup(); expect(created()).toHaveLength(0); select(); expect(created()).toHaveLength(0); review(); expect(screen.getByRole('button', { name: 'Request messages once' })).toBeDisabled();
        expect(screen.getByRole('group', { name: 'Confirm this exact selection' })).toHaveTextContent('2026-10-06T10:30:00Z');
        acknowledge(); fireEvent.click(screen.getByRole('button', { name: 'Request messages once' })); await flush();
        expect(created()).toHaveLength(1); expect(JSON.parse(String(created()[0].options?.body))).toEqual({ expectedFloor: '0', expectedHeaderGenerationId: view.headers!.generationId, expectedHeaderSnapshotDigest: view.headers!.snapshotDigest, selections: [{ channel: 'Application', recordId: '18446744073709551615' }], acknowledgeContent: true, acknowledgePlaintext: false });
        expect(created()[0].options?.headers).toMatchObject({ 'X-CSRF-Token': 'synthetic-csrf' }); expect(queried()).toHaveLength(1);
        expect(document.querySelector('.windows-event-message')?.textContent).toContain('<img src=x onerror=alert(1)>'); expect(document.querySelector('.windows-event-content img')).toBeNull(); expect(document.querySelector('.windows-event-content a')).toBeNull();
        const count = calls.length; fireEvent.change(screen.getByLabelText('Search captured selection only'), { target: { value: 'private search' } }); await flush(); expect(screen.getByText('No captured messages match this filter.')).toBeVisible(); expect(calls).toHaveLength(count);
        expect(calls.every(c => !c.path.includes('?') && !String(c.options?.body ?? '').includes('Invented message') && !String(c.options?.body ?? '').includes('private search'))).toBe(true); expect(localStorage.length + sessionStorage.length).toBe(0);
    });
    it('caps selected displayed rows at 16 across pages and never creates from filtering, review or status', async () => {
        await setup(); startBulk(); const boxes = () => screen.getAllByRole('checkbox').filter(e => e.getAttribute('aria-label')?.startsWith('Select ')); boxes().forEach(e => fireEvent.click(e)); fireEvent.click(screen.getByRole('button', { name: 'Next' })); boxes().slice(0, 6).forEach(e => fireEvent.click(e)); expect(screen.getByText('16 of at most 16 headers selected')).toBeVisible(); expect(boxes()[6]).toBeDisabled();
        review(); expect(screen.getByRole('group', { name: 'Confirm this exact selection' }).querySelectorAll('li')).toHaveLength(16); fireEvent.keyDown(screen.getByRole('group', { name: 'Confirm this exact selection' }), { key: 'Escape' }); expect(screen.queryByRole('group', { name: 'Confirm this exact selection' })).toBeNull();
        fireEvent.change(screen.getByLabelText('Provider'), { target: { value: 'Provider A' } }); expect(screen.getByText('Page 1 of 2 · 12 matching headers')).toBeVisible(); fireEvent.click(screen.getByRole('button', { name: 'Check content status' })); await flush(); expect(screen.getByLabelText('Provider')).toHaveValue('Provider A'); expect(created()).toHaveLength(0);
    });
    it('invalidates acknowledgement when selection changes', async () => {
        await setup(); select(); review(); acknowledge(); expect(screen.getByRole('button', { name: 'Request messages once' })).toBeEnabled(); fireEvent.click(screen.getByRole('checkbox', { name: 'Select System 18446744073709551615' })); expect(screen.getByLabelText('I acknowledge this exact selection and the sensitive-message risks.')).not.toBeChecked(); expect(screen.getByRole('button', { name: 'Request messages once' })).toBeDisabled(); expect(created()).toHaveLength(0);
    });
    it('preserves review through same-sample background refresh; clears on original capture or grant change', async () => {
        const ui = await setup(); select(); review(); acknowledge(); ui.rerender(<WindowsLogsPanel resource={{ ...inventory(), loading: true, events: null, snapshot: null, view: null }} contentAccess={access}/>); expect(screen.getByRole('group', { name: 'Confirm this exact selection' })).toBeVisible(); expect(screen.getByRole('button', { name: 'Request messages once' })).toBeDisabled();
        ui.rerender(<WindowsLogsPanel resource={inventory()} contentAccess={access}/>); expect(screen.getByLabelText('I acknowledge this exact selection and the sensitive-message risks.')).toBeChecked();
        view.capability!.grantId = 'b'.repeat(32); fireEvent.click(screen.getByRole('button', { name: 'Check content status' })); await flush(); expect(screen.queryByRole('group', { name: 'Confirm this exact selection' })).toBeNull();
        select(); review(); const newer = inventory(); newer.events!.collectedAt = '2026-10-07T12:00:03Z'; ui.rerender(<WindowsLogsPanel resource={newer} contentAccess={access}/>); await flush(); expect(screen.queryByRole('group', { name: 'Confirm this exact selection' })).toBeNull(); expect(screen.queryByRole('button', { name: 'Review selection' })).toBeNull(); expect(created()).toHaveLength(0);
    });
    it('reconciles ambiguous creation via GET without resubmitting', async () => {
        await setup(); override = path => { if (path !== prefix + '/create') return; const r = eventContentAccepted(eventContentRecord(selection())); view = { ...view, request: r, expectedFloor: '1', contentStatus: 'available' }; return Promise.reject(new TypeError('private transport error')); };
        select(); submit(); await flush(); expect(created()).toHaveLength(1); expect(queried()).toHaveLength(1); expect(document.querySelector('.windows-event-message')).not.toBeNull(); await advance(3000); expect(created()).toHaveLength(1); expect(queried()).toHaveLength(1); expect(document.body).not.toHaveTextContent('private transport error');
    });
    it('cancels an in-flight result and rejects its late text', async () => {
        let finish!: (v: Response) => void, late: EventContentResult | null = null; override = path => path === prefix + '/query' ? new Promise(resolve => { finish = resolve; late = eventContentResult(view.request!); }) : undefined;
        await setup(); select(); submit(); await flush(); expect(screen.getByText('Loading bounded result…')).toBeVisible(); const signal = queried()[0].options!.signal!;
        fireEvent.click(screen.getByRole('button', { name: 'Cancel and discard content' })); await flush(); expect(signal.aborted).toBe(true); expect(calls.filter(c => c.path.endsWith('/cancel'))).toHaveLength(1); await act(async () => finish(json(late))); await flush(); expect(document.querySelector('.windows-event-message')).toBeNull(); expect(screen.getByText('Request status: Canceled')).toBeVisible();
    });
    it('cancels an in-flight create using reconciled identity and ignores its late response', async () => {
        let finish!: (v: Response) => void; override = path => { if (path !== prefix + '/create') return; const r = eventContentRecord(selection()); view = { ...view, request: r, expectedFloor: '1', contentStatus: 'pending' }; return new Promise(resolve => { finish = resolve; }); };
        await setup(); select(); submit(); await flush(); fireEvent.click(screen.getByRole('button', { name: 'Cancel and discard content' })); await flush(); await act(async () => finish(json(view))); await flush(); expect(queried()).toHaveLength(0); expect(created()).toHaveLength(1); expect(view.request!.state).toBe('canceled'); expect(screen.queryByRole('button', { name: 'Review selection' })).toBeNull();
    });
    it('resolves a lost cancel response from authoritative terminal GET without repeating the mutation', async () => {
        await setup(); select(); submit(); await flush(); override = path => { if (path !== prefix + '/cancel') return; view = { ...view, request: { ...view.request!, state: 'canceled', canceledAt: view.serverNow }, contentStatus: 'canceled' }; return Promise.reject(new TypeError('lost cancel response')); };
        fireEvent.click(screen.getByRole('button', { name: 'Cancel and discard content' })); await flush(); expect(screen.getByText('Request status: Canceled')).toBeVisible(); expect(screen.queryByText(/outcome is uncertain/)).toBeNull(); expect(calls.filter(c => c.path.endsWith('/cancel'))).toHaveLength(1); expect(created()).toHaveLength(1); expect(document.querySelector('.windows-event-message')).toBeNull();
    });
    it('resolves an ambiguous create whose authoritative status is already terminal', async () => {
        await setup(); override = path => { if (path !== prefix + '/create') return; const r = eventContentRecord(selection()); view = { ...view, request: { ...r, state: 'canceled', canceledAt: r.description.createdAt }, expectedFloor: '1', contentStatus: 'canceled' }; return Promise.reject(new TypeError('lost create')); }; select(); submit(); await flush(); expect(screen.getByText('Request status: Canceled')).toBeVisible(); expect(screen.queryByText(/outcome is uncertain/)).toBeNull(); expect(created()).toHaveLength(1); expect(queried()).toHaveLength(0);
    });
    it('cancels the new identity during a second delayed create, never the old terminal request', async () => {
        await setup(); select(); submit(); await flush(); fireEvent.click(screen.getByRole('button', { name: 'Cancel and discard content' })); await flush(); let finish!: (v: Response) => void;
        override = path => { if (path !== prefix + '/create') return; const r = eventContentRecord(selection(), { ...view, serverNow: new Date(Date.now()).toISOString() }); view = { ...view, request: r, expectedFloor: r.description.identity.sequence, contentStatus: 'pending' }; return new Promise(resolve => { finish = resolve; }); };
        select(); submit(); await flush(); fireEvent.click(screen.getByRole('button', { name: 'Cancel and discard content' })); await flush(); expect(view.request!.state).toBe('canceled'); const cancellations = calls.filter(c => c.path.endsWith('/cancel')); expect(cancellations).toHaveLength(2); expect(JSON.parse(String(cancellations[1].options?.body)).identity.sequence).toBe('2'); await act(async () => finish(json(view))); await flush(); expect(created()).toHaveLength(2);
    });
    it.each(['blur', 'unmount'])('best-effort reconciles and cancels committed-but-unreturned create on %s', async event => {
        let finish!: (v: Response) => void; override = path => { if (path !== prefix + '/create') return; const r = eventContentRecord(selection()); view = { ...view, request: r, expectedFloor: '1', contentStatus: 'pending' }; return new Promise(resolve => { finish = resolve; }); };
        const ui = await setup(); select(); submit(); await flush(); if (event === 'unmount') ui.unmount(); else act(() => window.dispatchEvent(new Event('blur'))); await flush(); expect(view.request!.state).toBe('canceled'); expect(calls.filter(c => c.path.endsWith('/cancel'))).toHaveLength(1); await act(async () => finish(json(view))); await flush(); expect(queried()).toHaveLength(0);
    });
    it.each(['blur', 'pagehide', 'hashchange', AUTH_REQUIRED_EVENT])('discards text, selection, review and search on %s', async event => {
        await setup(); select(); submit(); await flush(); fireEvent.change(screen.getByLabelText('Search captured selection only'), { target: { value: 'Invented' } }); act(() => window.dispatchEvent(new Event(event))); await flush(); expect(document.querySelector('.windows-event-message')).toBeNull(); expect(screen.queryByLabelText('Search captured selection only')).toBeNull(); expect(screen.queryByRole('button', { name: 'Review selection' })).toBeNull();
    });
    it('discards on hidden document or replacement session and cannot automatically reopen the result', async () => {
        const ui = await setup(); select(); submit(); await flush(); const hidden = vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('hidden'); act(() => document.dispatchEvent(new Event('visibilitychange'))); await flush(); expect(document.querySelector('.windows-event-message')).toBeNull(); hidden.mockReturnValue('visible'); act(() => document.dispatchEvent(new Event('visibilitychange'))); await flush(); expect(queried()).toHaveLength(1); expect(document.querySelector('.windows-event-message')).toBeNull();
        ui.rerender(<WindowsLogsPanel resource={inventory()} contentAccess={{ ...access, sessionKey: '2026-10-09T12:00:00Z' }}/>); await flush(); expect(document.querySelector('.windows-event-message')).toBeNull(); expect(created()).toHaveLength(1);
    });
    it('distinguishes successful empty text and accepted-but-lost result', async () => {
        transform = v => { v.report.events[0].message = ''; return v; }; await setup(); select(); submit(); await flush(); expect(screen.getByText('Successfully formatted empty message.')).toBeVisible(); view = { ...view, contentStatus: 'result_lost' }; fireEvent.click(screen.getByRole('button', { name: 'Check content status' })); await flush(); expect(screen.getByText(/accepted result is no longer available in memory/)).toBeVisible(); expect(screen.queryByText('Successfully formatted empty message.')).toBeNull(); expect(created()).toHaveLength(1);
    });
    it('rejects unknown fields and arbitrary error prose', async () => {
        transform = v => ({ ...v, extra: 'private-field' }); await setup(); select(); submit(); await flush(); expect(screen.getByRole('alert')).toHaveTextContent('inconsistent'); expect(document.body).not.toHaveTextContent('private-field'); expect(document.querySelector('.windows-event-message')).toBeNull();
    });
    it('lets named read users inspect event headers without probing or requesting message text', async () => {
        const observer = { ...access, admin: false }, sample = inventory();
        const ui = render(<WindowsLogsPanel resource={sample} contentAccess={observer}/>);
        const details = screen.getByRole('button', { name: 'Event details · Application 18446744073709551615' });
        fireEvent.click(details);
        await flush();

        const viewer = screen.getByRole('region', { name: 'Event message' });
        expect(viewer).toHaveTextContent('Record 18446744073709551615');
        expect(viewer).toHaveTextContent('Sign in as an administrator to read message text.');
        expect(within(viewer).getAllByRole('button')).toHaveLength(1);
        expect(screen.queryByRole('checkbox')).toBeNull();
        ui.rerender(<WindowsLogsPanel resource={{ ...sample, events: null, status: null, loading: true }} contentAccess={observer}/>);
        ui.rerender(<WindowsLogsPanel resource={sample} contentAccess={observer}/>);
        const refreshedDetails = screen.getByRole('button', { name: 'Event details · Application 18446744073709551615' });
        expect(refreshedDetails).not.toBe(details);
        fireEvent.click(within(viewer).getByRole('button', { name: 'Close' }));
        await flush();
        expect(viewer).not.toBeInTheDocument();
        expect(refreshedDetails.closest('tr')).toHaveFocus();
        expect(calls).toHaveLength(0);
    });
    it('rejects opaque session replacement and state rollback', async () => {
        await setup(); select(); submit(); await flush(); view = { ...view, sessionBinding: 'a'.repeat(64) }; fireEvent.click(screen.getByRole('button', { name: 'Check content status' })); await flush(); expect(screen.getByRole('alert')).toHaveTextContent('session ended'); expect(document.querySelector('.windows-event-message')).toBeNull();
    });
    it.each(['wall-clock change', 'header expiry', 'grant lease expiry', 'session expiry'])('discards at %s without renewing time', async cause => {
        if (cause === 'header expiry') { view.headers!.collectedAt = new Date(Date.parse(windowsNow) - 86400000 + 1000).toISOString(); view.headers!.expiresAt = new Date(Date.parse(windowsNow) + 1000).toISOString(); }
        if (cause === 'grant lease expiry') { view.capability!.expiresAt = new Date(Date.parse(windowsNow) + 1000).toISOString(); view.capability!.reportedAt = new Date(Date.parse(windowsNow) - 299000).toISOString(); }
        const key = cause === 'session expiry' ? new Date(Date.parse(windowsNow) + 1000).toISOString() : eventContentSessionExpires;
        if (cause === 'session expiry') { view.sessionExpiresAt = key; override = path => path === '/api/auth/session' ? Promise.resolve(json({ ...eventContentSession(new Date(Date.now()).toISOString()), expiresAt: key })) : undefined; }
        const supplied = inventory(); if (cause === 'header expiry') supplied.events!.collectedAt = view.headers!.collectedAt;
        render(<WindowsLogsPanel resource={supplied} contentAccess={{ ...access, sessionKey: key }}/>); await flush(); select(); submit(); await flush(); expect(document.querySelector('.windows-event-message')).not.toBeNull(); if (cause === 'wall-clock change') vi.setSystemTime('2026-10-07T11:00:00Z'); await advance(1250); expect(document.querySelector('.windows-event-message')).toBeNull(); expect(screen.queryByRole('button', { name: 'Review selection' })).toBeNull(); expect(created()).toHaveLength(1);
    });
    it('expires the original fifteen-minute window despite fresh capability reports and repeated status checks', async () => {
        await setup(); select(); submit(); await flush(); override = path => { if (path !== prefix) return; const now = new Date(Date.now()).toISOString(); return Promise.resolve(json({ ...view, serverNow: now, capability: { ...view.capability!, reportedAt: now, expiresAt: new Date(Date.now() + 300000).toISOString() } })); };
        await advance(900250); expect(document.querySelector('.windows-event-message')).toBeNull(); expect(screen.getByRole('alert')).toHaveTextContent('original content window expired'); expect(created()).toHaveLength(1); expect(queried()).toHaveLength(1);
    });
    it.each(['pending', 'accepted'])('preserves an owned %s request across newer ordinary headers', async state => {
        accepted = state === 'accepted'; const ui = await setup(); select(); submit(); await flush(); if (accepted) fireEvent.change(screen.getByLabelText('Search captured selection only'), { target: { value: 'Invented' } });
        const original = view.request!.description; const newer = inventory(); newer.events!.generationId = 'sample_' + 'b'.repeat(32); newer.events!.collectedAt = '2026-10-07T12:00:03Z'; view = { ...view, headers: { ...view.headers!, generationId: newer.events!.generationId, collectedAt: newer.events!.collectedAt, expiresAt: '2026-10-08T12:00:03Z', snapshotDigest: 'sha256:' + 'b'.repeat(64) } };
        ui.rerender(<WindowsLogsPanel resource={newer} contentAccess={access}/>); await advance(3000); expect(calls.filter(c => c.path.endsWith('/cancel'))).toHaveLength(0); expect(view.request!.description).toBe(original); expect(created()).toHaveLength(1); if (accepted) { expect(screen.getByLabelText('Search captured selection only')).toHaveValue('Invented'); expect(document.querySelector('.windows-event-message')).not.toBeNull(); } else expect(screen.getByText('Request status: Waiting for endpoint')).toBeVisible();
    });
    it('allows a fresh explicitly reviewed request after a prior capability lease expired', async () => {
        view.capability!.expiresAt = new Date(Date.parse(windowsNow) + 1000).toISOString(); view.capability!.reportedAt = new Date(Date.parse(windowsNow) - 299000).toISOString(); await setup(); select(); submit(); await flush(); await advance(1250); expect(document.querySelector('.windows-event-message')).toBeNull();
        const now = new Date(Date.now()).toISOString(); view = { ...view, capability: { ...view.capability!, reportedAt: now, expiresAt: new Date(Date.now() + 300000).toISOString() } }; fireEvent.click(screen.getByRole('button', { name: 'Check content status' })); await flush(); select(); submit(); await flush(); expect(created()).toHaveLength(2); expect(document.querySelector('.windows-event-message')).not.toBeNull();
    });
    it('honors an earlier server certificate cutoff without changing the request receipt expiry', async () => {
        transform = v => ({ ...v, expiresAt: new Date(Date.parse(windowsNow) + 1000).toISOString() }); await setup(); select(); submit(); await flush(); expect(document.querySelector('.windows-event-message')).not.toBeNull(); expect(view.request!.receipt!.expiresAt).toBe('2026-10-07T12:15:10.000Z'); await advance(1250); expect(document.querySelector('.windows-event-message')).toBeNull(); expect(screen.getByRole('alert')).toHaveTextContent('original content window expired');
    });
    it('accepts the actual escaped result body above 256 KiB while enforcing the 64 KiB text budget', async () => {
        transform = v => { for (const row of v.report.events) row.message = '<'.repeat(16384); return v; }; await setup(); startBulk(); screen.getAllByRole('checkbox').filter(e => e.getAttribute('aria-label')?.startsWith('Select ')).slice(0, 4).forEach(e => fireEvent.click(e)); submit(); await flush(); expect(document.querySelectorAll('.windows-event-message')).toHaveLength(4); expect([...document.querySelectorAll('.windows-event-message')].reduce((n, el) => n + el.textContent!.length, 0)).toBe(65536); expect(queried()).toHaveLength(1);
    });
    it('withholds content and clears review in the same terminal header-loss render', async () => {
        const ui = await setup(); select(); submit(); await flush(); ui.rerender(<WindowsLogsPanel resource={{ ...inventory(), events: null, status: 'revoked' }} contentAccess={access}/>); expect(document.querySelector('.windows-event-message')).toBeNull(); expect(screen.queryByLabelText('Search captured selection only')).toBeNull(); await flush(); expect(screen.queryByRole('button', { name: 'Review selection' })).toBeNull(); ui.rerender(<WindowsLogsPanel resource={inventory()} contentAccess={access}/>); await flush(); expect(document.querySelector('.windows-event-message')).toBeNull(); expect(calls.filter(c => c.path.endsWith('/cancel'))).toHaveLength(1);
    });
    it('does not automatically reopen an earlier accepted result', async () => {
        view.request = eventContentAccepted(eventContentRecord(selection())); view.contentStatus = 'available'; view.expectedFloor = '1'; await setup(); expect(screen.getByText(/belongs to an earlier view/)).toBeVisible(); expect(created()).toHaveLength(0); expect(queried()).toHaveLength(0);
    });
});

describe('event-content nonsecret navigation fences', () => {
    const mount = async () => { const hook = renderHook(() => useWindowsEventContent(windowsDeviceId, true, false, eventContentSessionExpires)); await flush(); return hook; };
    const create = async (hook: Awaited<ReturnType<typeof mount>>) => { act(() => { void hook.result.current.create(selection(), windowsEventsView().events, true, false); }); await flush(); };
    it.each(['lost', 'inflight'] as const)('retains %s create ambiguity across unmount and idle readbacks without consent or query replay', async mode => {
        override = path => path === prefix + '/create' ? mode === 'lost' ? Promise.reject(new TypeError('lost')) : new Promise(() => {}) : undefined;
        const first = await mount(); await create(first); first.unmount(); await flush();
        const second = await mount(); expect(second.result.current.uncertain).toBe(true); expect(second.result.current.requestOwned).toBe(false); expect(second.result.current.report).toBeNull();
        await create(second); expect(created()).toHaveLength(1); expect(queried()).toHaveLength(0);
        view = { ...view, expectedFloor: '1' }; act(() => second.result.current.refresh()); await flush();
        expect(second.result.current.uncertain).toBe(false); expect(second.result.current.requestOwned).toBe(false); expect(queried()).toHaveLength(0); expect(localStorage.length + sessionStorage.length).toBe(0);
    });
    it('keeps failed lifecycle cancellation fenced through absent and wrong-identity terminal status', async () => {
        accepted = false; const first = await mount(); await create(first); const original = structuredClone(view.request!);
        override = path => path === prefix + '/cancel' ? Promise.reject(new TypeError('lost cancel')) : undefined;
        first.unmount(); await flush(); view = { ...view, request: null, contentStatus: 'unavailable' };
        const second = await mount(); expect(second.result.current.uncertain).toBe(true);
        const wrong = structuredClone(original); wrong.description.identity.id = 'winevent_' + 'a'.repeat(32); wrong.state = 'canceled'; wrong.canceledAt = windowsNow;
        view = { ...view, request: wrong, contentStatus: 'canceled' }; act(() => second.result.current.refresh()); await flush(); expect(second.result.current.uncertain).toBe(true);
        view = { ...view, request: { ...original, state: 'canceled', canceledAt: windowsNow } }; act(() => second.result.current.refresh()); await flush(); expect(second.result.current.uncertain).toBe(false); expect(queried()).toHaveLength(0); expect(created()).toHaveLength(1);
    });
    it('old delayed cleanup cannot overwrite or delete a newly approved create fence', async () => {
        override = path => path === prefix + '/create' ? Promise.reject(new TypeError('lost')) : undefined;
        const first = await mount(); await create(first); let finish!: (value: Response) => void;
        override = path => path === prefix ? new Promise(resolve => { finish = resolve; }) : undefined;
        first.unmount(); await flush(); const oldRead = finish; const oldRecord = eventContentRecord(selection());
        view = { ...view, expectedFloor: '1', request: { ...oldRecord, state: 'canceled', canceledAt: windowsNow }, contentStatus: 'canceled' };
        override = path => path === prefix + '/create' ? Promise.reject(new TypeError('new lost')) : undefined;
        const second = await mount(); expect(second.result.current.uncertain).toBe(false); await create(second); expect(created()).toHaveLength(2); expect(second.result.current.uncertain).toBe(true);
        await act(async () => oldRead(json({ ...eventContentView(), expectedFloor: '1', request: oldRecord, contentStatus: 'pending' }))); await flush();
        expect(calls.filter(c => c.path === prefix + '/cancel')).toHaveLength(0);
        act(() => second.result.current.refresh()); await flush(); expect(second.result.current.uncertain).toBe(true); await create(second); expect(created()).toHaveLength(2);
    });
    it('clears prior-session fences on epoch invalidation without AUTH_REQUIRED_EVENT', async () => {
        override = path => path === prefix + '/create' ? Promise.reject(new TypeError('lost')) : undefined;
        const first = await mount(); await create(first); first.unmount(); await flush(); act(() => abortProtectedRequests());
        const second = await mount(); expect(second.result.current.uncertain).toBe(false); await create(second); expect(created()).toHaveLength(2);
    });
    it('does not adopt a retained fence after the authenticated binding changes', async () => {
        override = path => path === prefix + '/create' ? Promise.reject(new TypeError('lost')) : undefined;
        const first = await mount(); await create(first); first.unmount(); await flush();
        view = { ...view, sessionBinding: 'a'.repeat(64) };
        const second = await mount(); expect(second.result.current.failure).toBe('session'); expect(second.result.current.view).toBeNull();
        await create(second); expect(created()).toHaveLength(1); expect(queried()).toHaveLength(0);
    });
    it.each(['session', 'transport'] as const)('does not transfer a fence to another %s scope', async kind => {
        override = path => path === prefix + '/create' ? Promise.reject(new TypeError('lost')) : undefined;
        const first = await mount(); await create(first); first.unmount(); await flush();
        const scoped = renderHook(() => useWindowsEventContent(windowsDeviceId, true, kind === 'transport', kind === 'session' ? '2026-10-08T13:00:00Z' : eventContentSessionExpires)); await flush();
        expect(scoped.result.current.uncertain).toBe(false); expect(scoped.result.current.requestOwned).toBe(false); expect(created()).toHaveLength(1); expect(queried()).toHaveLength(0); scoped.unmount();
        const original = await mount(); expect(original.result.current.uncertain).toBe(true);
    });
    it('isolates devices, bounds unresolved fences without eviction, and recovers capacity on sign-in epoch', async () => {
        override = path => { const match = path.match(/^\/api\/devices\/(agent_[a-f0-9]{32})\/windows-event-content(\/create)?$/); if (match) return match[2] ? Promise.reject(new TypeError('lost')) : Promise.resolve(json({ ...eventContentView(), deviceId: match[1] })); };
        const ids = Array.from({ length: 33 }, (_, i) => `agent_${(i + 1).toString(16).padStart(32, '0')}`);
        for (const id of ids) {
            const h = renderHook(() => useWindowsEventContent(id, true, false, eventContentSessionExpires)); await flush(); expect(h.result.current.uncertain).toBe(false);
            act(() => { void h.result.current.create(selection(), windowsEventsView().events, true, false); }); await flush(); h.unmount(); await flush();
        }
        expect(calls.filter(c => c.path.endsWith('/create'))).toHaveLength(32);
        const old = renderHook(() => useWindowsEventContent(ids[0], true, false, eventContentSessionExpires)); await flush(); expect(old.result.current.uncertain).toBe(true); old.unmount();
        act(() => abortProtectedRequests());
        const fresh = renderHook(() => useWindowsEventContent(ids[32], true, false, eventContentSessionExpires)); await flush();
        act(() => { void fresh.result.current.create(selection(), windowsEventsView().events, true, false); }); await flush(); expect(calls.filter(c => c.path.endsWith('/create'))).toHaveLength(33);
    });
});
