import { abortProtectedRequests } from './api';
import * as auth from './auth';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { WindowsEventHistoryPanel } from './windows-event-history';
import { historyAccepted, historyRecord, historyResult, historyView } from './windows-event-history-fixture';
import { eventHistoryAge, validEventHistoryResult, validEventHistoryView, validHistorySearch } from './windows-event-history-types';
import type { EventHistoryResult, EventHistoryView, HistorySearch } from './windows-event-history-types';
import { eventContentSession } from './windows-event-content-fixture';
import { windowsDeviceId } from './windows-inventory-fixture';
import { setLocale } from './i18n';
const prefix = `/api/devices/${windowsDeviceId}/windows-event-history`, at = '2026-10-07T12:00:00Z', expires = '2026-10-07T13:00:00Z';
const json = (v: unknown, status = 200) => new Response(JSON.stringify(v), { status, headers: { 'Content-Type': 'application/json' } });
const flush = async () => { await act(async () => { for (let i = 0; i < 70; i++) await Promise.resolve(); }); };
let view: EventHistoryView, result: EventHistoryResult | null, holdCreate: boolean, resolveCreate: (() => void) | null, holdMessages: boolean, resolveMessages: ((v: Response) => void) | null;
let insecureTest = false;
const calls: { path: string; body: Record<string, unknown> }[] = [];
beforeEach(() => {
    vi.useFakeTimers(); vi.setSystemTime(at); setLocale('en', false); view = historyView(at, expires); result = null; calls.length = 0; holdCreate = false; resolveCreate = null; holdMessages = false; resolveMessages = null; insecureTest = false;
    vi.stubGlobal('fetch', vi.fn(async (path: string, options?: RequestInit) => {
        const body = options?.body ? JSON.parse(String(options.body)) : {}; calls.push({ path, body });
        if (path === '/api/session') return json({ csrfToken: 'synthetic-csrf' });
        if (path === '/api/auth/session') return json({ ...eventContentSession(at, insecureTest), expiresAt: expires });
        if (path === prefix) return json(view);
        if (path === prefix + '/create') {
            const record = historyAccepted(historyRecord(view, body.search as HistorySearch));
            view = { ...view, request: record, expectedFloor: record.description.identity.sequence, contentStatus: 'available' };
            result = historyResult(record);
            if (holdCreate) return new Promise<Response>(resolve => { resolveCreate = () => resolve(json(view)); });
            return json(view);
        }
        if (path === prefix + '/messages') {
            if (holdMessages) return new Promise<Response>(resolve => { resolveMessages = resolve; });
            const old = view.request!, rows = result!.report.events.filter(row => (body.selections as { recordId: string }[]).some(s => s.recordId === row.event.recordId)).map(row => row.event);
            const record = historyAccepted(historyRecord(view, undefined, old, rows)); view = { ...view, request: record, expectedFloor: record.description.identity.sequence, contentStatus: 'available' }; result = historyResult(record); return json(view);
        }
        if (path === prefix + '/query') return json(result);
        if (path === prefix + '/cancel') { if (view.request && JSON.stringify(body.identity) === JSON.stringify(view.request.description.identity)) { view = { ...view, request: { ...view.request, state: 'canceled', canceledAt: at }, contentStatus: 'canceled' }; result = null; return json(view); } return json({}, 409); }
        return json({}, 404);
    }));
});
it('shows live progress instead of the previous expired request while a new search is being created', async () => {
    const old = historyRecord(historyView('2026-10-07T11:45:00Z', expires));
    view = { ...view, expectedFloor: old.description.identity.sequence, request: { ...old, state: 'expired', expiredAt: at }, contentStatus: 'expired' };
    expect(validEventHistoryView(view, windowsDeviceId, expires)).toBe(true);
    holdCreate = true;
    await setup();
    expect(screen.getByText('Original request window expired.')).toBeVisible();
    await search();
    expect(screen.getByText('Creating one-time request…')).toBeVisible();
    expect(screen.queryByText('Original request window expired.')).toBeNull();
    expect(screen.getByRole('button', { name: 'Close / new search' })).toBeEnabled();
    await act(async () => resolveCreate!()); await flush();
    expect(screen.getByText('23 events found')).toBeVisible();
    expect(calls.filter(call => call.path.endsWith('/create'))).toHaveLength(1);
});
it.each([
    ['reader_unavailable', 'Windows could not complete this event read.'],
    ['denied', 'Windows denied access to this query.'],
    ['budget_exhausted', 'Time budget reached. No automatic reread.'],
] as const)('shows %s instead of an indefinite claim phase', async (endpointStatus, message) => {
    holdCreate = true;
    await setup();
    await search();
    expect(resolveCreate).toBeTypeOf('function');
    view = { ...view, request: { ...view.request!, state: 'claimed', receipt: null }, contentStatus: 'claimed', endpointStatus };
    expect(validEventHistoryView(view, windowsDeviceId, expires)).toBe(true);
    await act(async () => resolveCreate!());
    await flush();
    expect(screen.getByText(message)).toBeVisible();
    expect(screen.queryByText('Windows is reading this query…')).toBeNull();
    expect(screen.getByRole('button', { name: 'Close / new search' })).toBeEnabled();
    expect(calls.filter(call => call.path.endsWith('/create'))).toHaveLength(1);
    expect(calls.filter(call => call.path.endsWith('/query'))).toHaveLength(0);
});
it('distinguishes source unavailability from a successful empty historical result', async () => {
    holdCreate = true;
    await setup();
    await search();
    result = { ...result!, report: { ...result!.report, quality: 'unavailable', complete: false, events: [], reason: 'windows_event_history_source_unavailable' } };
    await act(async () => resolveCreate!());
    await flush();
    expect(screen.getByText(/Windows event source unavailable/)).toBeVisible();
    expect(screen.queryByText('No matching records in this query.')).toBeNull();
    expect(calls.filter(call => call.path.endsWith('/query'))).toHaveLength(1);
});
afterEach(() => { abortProtectedRequests(); cleanup(); vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });
async function setup(insecure = false) { insecureTest = insecure; render(<WindowsEventHistoryPanel deviceId={windowsDeviceId} admin insecure={insecure} sessionKey={expires}/>); await flush(); }
async function search() { fireEvent.click(screen.getByRole('button', { name: 'Search once' })); await flush(); }
it('validates bounded windows, exact original expiry and empty exhausted results', () => {
    const r = historyAccepted(historyRecord()), p = historyResult(r, 0), v = { ...historyView(), request: r, expectedFloor: '1', contentStatus: 'available' as const };
    expect(validEventHistoryResult(historyResult(r, 23), r, expires), 'nonempty pure result').toBe(true); expect(validEventHistoryView(v, windowsDeviceId, expires)).toBe(true); expect(validEventHistoryResult(p, r, expires)).toBe(true);
    expect(validHistorySearch({ channel: 'Application', start: at, end: '2026-10-15T12:00:00Z' })).toBe(false);
    p.report.quality = 'bounded'; p.report.complete = false; p.report.truncated = true; p.report.reason = 'windows_event_history_result_limit'; expect(validEventHistoryResult(p, r, expires)).toBe(false);
});
it('sets bounded UTC presets without searching and submits the exact custom bounds', async () => {
    await setup();
    const start = screen.getByLabelText('From (UTC)'), end = screen.getByLabelText('Until (UTC)');
    fireEvent.click(screen.getByRole('button', { name: 'Last 7 days' }));
    expect(start).toHaveValue('2026-09-30T12:00');
    expect(end).toHaveValue('2026-10-07T12:00');
    fireEvent.click(screen.getByRole('button', { name: 'Last hour' }));
    expect(start).toHaveValue('2026-10-07T11:00');
    expect(calls.filter(call => call.path.endsWith('/create'))).toHaveLength(0);
    fireEvent.change(start, { target: { value: '2026-10-07T11:13' } });
    fireEvent.change(end, { target: { value: '2026-10-07T11:59' } });
    expect(screen.getByRole('button', { name: 'Last hour' })).toHaveAttribute('aria-pressed', 'false');
    await search();
    expect(calls.find(call => call.path.endsWith('/create'))?.body.search).toEqual({ channel: 'Application', start: '2026-10-07T11:13:00Z', end: '2026-10-07T11:59:00Z' });
});
it('distinguishes absent device contact from locally disabled history', async () => {
    view = { ...view, localStatus: 'stale', capability: undefined };
    await setup();
    expect(screen.getByRole('status')).toHaveTextContent('Check its connection.');
    expect(screen.queryByRole('button', { name: 'Search once' })).toBeNull();
    view = { ...view, localStatus: 'disabled' };
    fireEvent.click(screen.getByRole('button', { name: 'Check status' }));
    await flush();
    expect(screen.getByRole('status')).toHaveTextContent('Event history is disabled on this device.');
    expect(calls.filter(call => call.path.endsWith('/create'))).toHaveLength(0);
});
it('searches once, pages captured rows locally, and reads only deliberately selected messages', async () => {
    await setup(); expect(calls.filter(c => c.path.endsWith('/create'))).toHaveLength(0); await search(); expect(document.querySelector('.windows-event-history')?.getAttribute('data-failure')).toBeNull(); expect(validEventHistoryView(view, windowsDeviceId, expires), 'accepted view').toBe(true); expect(validEventHistoryResult(result, view.request!, expires), 'accepted result').toBe(true); expect(screen.getByText('23 events found')).toBeVisible();
    expect(calls.filter(c => c.path.endsWith('/create'))).toHaveLength(1); const count = calls.length;
    fireEvent.click(screen.getByRole('button', { name: 'Next' })); fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'Synthetic Provider 1' } }); await flush(); expect(calls).toHaveLength(count);
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: '' } });
    expect(calls.filter(c => c.path.endsWith('/messages'))).toHaveLength(0);
    const receipt = view.request!.receipt;
    const open = screen.getByRole('button', { name: 'Open message · Application 18446744073709551615' });
    expect(open).toHaveTextContent('Open');
    fireEvent.click(open); await flush();
    expect(calls.find(c => c.path.endsWith('/messages'))?.body).toMatchObject({ receipt, selections: [{channel:'Application', recordId:'18446744073709551615'}], acknowledgeContent:true, acknowledgePlaintext:false });
    expect(calls.filter(c => c.path.endsWith('/messages'))).toHaveLength(1); expect(document.querySelector('.history-messages pre')?.textContent).toContain('<img src=x onerror=alert(1)>'); expect(document.querySelector('.history-messages img')).toBeNull();
    expect(screen.getByRole('heading', { name: 'Event message' })).toHaveFocus();
    expect(view.request!.description.expiresAt).toBe('2026-10-07T12:15:00.000Z'); expect(view.request!.description.searchReceipt).toBeDefined();
});
it('clears the accepted predecessor when navigation interrupts message creation', async () => {
    await setup(); await search(); const predecessor = view.request!.description.identity; holdMessages = true;
    fireEvent.click(screen.getByRole('button', { name: 'Open message · Application 18446744073709551615' })); await flush();
    const viewer = screen.getByRole('region', { name: 'Event message' });
    expect(viewer).toHaveTextContent('Creating one-time request…');
    expect(viewer).toHaveTextContent('Application');
    expect(screen.queryByLabelText('Message text')).toBeNull();
    fireEvent(window, new Event('blur')); await flush();
    expect(viewer).not.toBeInTheDocument();
    expect(calls.some(c => c.path.endsWith('/cancel') && JSON.stringify(c.body.identity) === JSON.stringify(predecessor))).toBe(true); expect(view.request!.state).toBe('canceled'); expect(document.querySelector('tbody')).toBeNull();
    if (resolveMessages) { await act(async () => resolveMessages!(json(view))); await flush(); } expect(document.querySelector('.history-messages pre')).toBeNull();
});

it('requires separate HTTP acknowledgements for search and the exact chosen message', async () => {
    const validateOperator = auth.validOperatorSession;
    vi.spyOn(auth, 'validOperatorSession').mockImplementation(value => validateOperator(value, 'http:'));
    await setup(true);
    await search();
    expect(calls.filter(c => c.path.endsWith('/create'))).toHaveLength(0);
    const searchPlaintext = screen.getByLabelText('I acknowledge plaintext transmission for this search.');
    fireEvent.click(searchPlaintext);
    fireEvent.click(screen.getByRole('button', { name: 'Last hour' }));
    expect(searchPlaintext).not.toBeChecked();
    await search();
    expect(calls.filter(c => c.path.endsWith('/create'))).toHaveLength(0);
    fireEvent.click(searchPlaintext);
    await search();
    expect(calls.find(c => c.path.endsWith('/create'))?.body).toMatchObject({acknowledgeHistory:true, acknowledgePlaintext:true});
    const row = screen.getByRole('button', { name: 'Open message · Application 18446744073709551615' });
    fireEvent.click(row);
    const plaintext = screen.getByLabelText('I acknowledge plaintext transmission of this message.');
    const confirm = screen.getByRole('button', {name:'Read message over HTTP'});
    expect(plaintext).toHaveFocus();
    expect(confirm).toBeDisabled();
    expect(calls.filter(c => c.path.endsWith('/messages'))).toHaveLength(0);
    fireEvent.click(plaintext);
    fireEvent.click(confirm);
    await flush();
    expect(calls.find(c => c.path.endsWith('/messages'))?.body).toMatchObject({selections:[{channel:'Application',recordId:'18446744073709551615'}],acknowledgeContent:true,acknowledgePlaintext:true});
    expect(screen.getByRole('heading', {name:'Event message'})).toHaveFocus();
});

it('uses clear German event counts and localized levels', async () => {
    setLocale('de', false); await setup();
    expect(screen.getByRole('option', { name: 'Kritisch' })).toHaveValue('1');
    expect(screen.getByRole('option', { name: 'Fehler' })).toHaveValue('2');
    expect(screen.getByRole('option', { name: 'Warnung' })).toHaveValue('3');
    fireEvent.click(screen.getByRole('button', { name: 'Einmal suchen' })); await flush();
    expect(screen.getByText('23 Ereignisse gefunden')).toBeVisible();
    expect(screen.getByLabelText('Erfasste Ereignisse filtern')).toBeVisible();
});

it('preserves nanosecond fixture ages and rejects rounded or extended original expiry', () => {
    const now = '2026-10-11T23:59:59.123456789Z', sessionExpiry = '2026-10-12T01:00:00.987654321Z';
    const v = historyView(now, sessionExpiry);
    expect(v.capability!.expiresAt).toBe('2026-10-12T00:04:59.123456789Z');
    expect(eventHistoryAge(v.capability!.expiresAt, now)).toBe(300000);
    expect(validEventHistoryView(v, windowsDeviceId, sessionExpiry)).toBe(true);
    const request = historyAccepted(historyRecord(v));
    const accepted = { ...v, request, expectedFloor: '1', contentStatus: 'available' as const };
    expect(request.description.expiresAt).toBe('2026-10-12T00:14:59.123456789Z');
    expect(eventHistoryAge(request.description.expiresAt, now)).toBe(900000);
    expect(validEventHistoryView(accepted, windowsDeviceId, sessionExpiry)).toBe(true);
    const result = historyResult(request);
    expect(validEventHistoryResult(result, request, sessionExpiry)).toBe(true);
    const followup = historyAccepted(historyRecord(accepted, undefined, request, [result.report.events[0].event]));
    expect(followup.description.expiresAt).toBe(request.description.expiresAt);
    expect(validEventHistoryView({ ...accepted, request: followup, expectedFloor: '2' }, windowsDeviceId, sessionExpiry)).toBe(true);
    expect(validEventHistoryResult(historyResult(followup), followup, sessionExpiry)).toBe(true);
    const rounded = structuredClone(v); rounded.capability!.expiresAt = '2026-10-12T00:04:59.123Z';
    expect(validEventHistoryView(rounded, windowsDeviceId, sessionExpiry)).toBe(false);
    for (const invalidExpiry of ['2026-10-12T00:14:59.123Z', '2026-10-12T00:15:00.123456789Z']) {
        const invalid = structuredClone(accepted); invalid.request.description.expiresAt = invalidExpiry; invalid.request.receipt!.expiresAt = invalidExpiry;
        expect(validEventHistoryView(invalid, windowsDeviceId, sessionExpiry)).toBe(false);
    }
});
