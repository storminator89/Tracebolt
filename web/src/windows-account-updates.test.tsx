import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { AUTH_REQUIRED_EVENT } from './api';
import { setLocale } from './i18n';
import { useWindowsInventory } from './windows-inventory-resource';
import { WindowsInventoryWorkspace } from './windows-inventory';
import { windowsDeviceId, windowsView } from './windows-inventory-fixture';
import { windowsPatchContext } from './windows-patch-context-fixture';
import { windowsUpdates } from './windows-updates-fixture';
import type { WindowsAccountUpdateReport } from './windows-account-updates-types';

const now = '2026-10-07T12:01:00Z';
const sessionKey = '2026-10-07T13:00:00Z';
const codeExpiry = '2026-10-07T12:09:00Z';
const route = `/api/devices/${windowsDeviceId}/windows-account-updates`;
const token = 'B'.repeat(42) + 'E';
function report(): WindowsAccountUpdateReport {
    const { rows, countExact, observedCount, truncated, quality, reason } = windowsUpdates(1);
    return { schemaVersion: 'tracebolt.windows-account-update-report.v1', collectedAt: '2026-10-07T12:00:00Z',
        history: windowsPatchContext().history, cache: { rows, countExact, observedCount, truncated, quality, reason } };
}
function inventory() {
    const history = { quality: 'denied', reason: 'windows_patch_context_access_denied', countExact: false, totalCount: 0, truncated: false, rows: [] };
    const cache = { quality: 'denied', reason: 'windows_updates_access_denied', countExact: false, observedCount: 0, truncated: false, rows: [] };
    return { ...windowsView(), updates: { ...windowsUpdates(), ...cache }, patchContext: { ...windowsPatchContext(), history } };
}
const json = (data: unknown, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });
const issuedCode = () => json({ token, origin: window.location.origin, deviceId: windowsDeviceId, expiresAt: codeExpiry });
type Mock = { answer: () => Response; create: () => Response | Promise<Response> };
function server() {
    const mock: Mock = { answer: () => json({ report: null, expiresAt: null }), create: issuedCode };
    const fetch = vi.fn((path: string, _options?: RequestInit) => {
        if (path === route) return mock.answer();
        if (path === `${route}/request`) return mock.create();
        if (path === '/api/session') return json({ csrfToken: 'synthetic-csrf' });
        if (path === `/api/devices/${windowsDeviceId}/windows-inventory`) return json(inventory());
        return json({}, 404);
    });
    vi.stubGlobal('fetch', fetch);
    const writes = () => fetch.mock.calls.filter(([path]) => path === `${route}/request`);
    return { mock, fetch, writes };
}
function Harness({ allowed = true }: { allowed?: boolean }) {
    const resource = useWindowsInventory(windowsDeviceId, true, sessionKey);
    const accountUpdates = allowed ? { deviceId: windowsDeviceId, sessionKey, origin: window.location.origin } : undefined;
    return <WindowsInventoryWorkspace resource={resource} accountUpdates={accountUpdates}/>;
}
const requestButton = () => screen.findByRole('button', { name: 'Request report once' });
const copyButton = () => screen.findByRole('button', { name: 'Copy one-time code' });
const check = () => screen.getByRole('button', { name: 'Check for report' });
const scope = () => screen.getByRole('region', { name: 'Windows account report' });
const select = () => fireEvent.click(screen.getByRole('tab', { name: 'Updates' }));
const accountResponse = () => json({ report: report(), expiresAt: '2026-10-08T12:00:00Z' });

beforeEach(() => { setLocale('en', false); vi.spyOn(Date, 'now').mockReturnValue(Date.parse(now)); });
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

it('probes only Updates, copies on demand and displays the report after an independent GET', async () => {
    const { mock, fetch, writes } = server();
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', { ...window.navigator, clipboard: { writeText } });
    render(<Harness/>);
    expect(fetch.mock.calls.some(([path]) => path === route)).toBe(false);
    select();
    const request = await requestButton();
    expect(writes()).toHaveLength(0);
    fireEvent.click(request);
    const copyCode = await copyButton();
    expect(writes()).toHaveLength(1);
    expect(writes()[0]![1]).toMatchObject({ method: 'POST', credentials: 'same-origin', body: '{}', headers: { 'X-CSRF-Token': 'synthetic-csrf' } });
    expect(scope().outerHTML).not.toContain(token);
    expect(writeText).not.toHaveBeenCalled();
    fireEvent.click(copyCode);
    await waitFor(() => expect(writeText).toHaveBeenCalledExactlyOnceWith(token));
    mock.answer = accountResponse;
    fireEvent.click(check());
    expect(await within(scope()).findByText('Synthetic cumulative update')).toBeVisible();
    expect(within(scope()).getByText('Synthetic cached update 001')).toBeVisible();
    expect(screen.getByText(/Windows 11 Pro .*26100\.1000/)).toBeVisible();
    expect(screen.getByText('Reboot indicators', { selector: 'p' })).toHaveTextContent('Pending');
    expect(screen.queryByText('History access denied.')).toBeNull();
    expect(screen.queryByText('The local caller was denied access.')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Request report once' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Copy one-time code' })).toBeNull();
    expect(writes()).toHaveLength(1);
});

it('keeps the old manager layout after a 404', async () => {
    const { mock, fetch, writes } = server();
    mock.answer = () => json({}, 404);
    render(<Harness/>);
    select();
    expect(await screen.findByText('History access denied.')).toBeVisible();
    expect(screen.queryByRole('region', { name: 'Windows account report' })).toBeNull();
    expect(fetch.mock.calls.filter(([path]) => path === route)).toHaveLength(1);
    expect(writes()).toHaveLength(0);
});

it('shows an arriving account report without a second operator action', async () => {
    const { mock, writes } = server();
    render(<Harness/>);
    select();
    fireEvent.click(await requestButton());
    await copyButton();
    mock.answer = accountResponse;
    expect(await within(scope()).findByText('Synthetic cumulative update', {}, { timeout: 4500 })).toBeVisible();
    expect(writes()).toHaveLength(1);
});

it.each(['blur', 'pagehide', AUTH_REQUIRED_EVENT, 'leave'] as const)('discards an already issued code on %s', async kind => {
    server();
    render(<Harness/>);
    select(); fireEvent.click(await requestButton());
    await copyButton();
    if (kind === 'leave') fireEvent.click(screen.getByRole('tab', { name: 'Storage' }));
    else act(() => { window.dispatchEvent(new Event(kind)); });
    expect(screen.queryByRole('button', { name: 'Copy one-time code' })).toBeNull();
});

it('suppresses a late POST response after focus loss and rereads without repeating the POST', async () => {
    const { mock, writes } = server();
    let finish!: (value: Response) => void;
    mock.create = () => new Promise<Response>(resolve => { finish = resolve; });
    render(<Harness/>);
    select(); fireEvent.click(await requestButton());
    await waitFor(() => expect(finish).toBeTypeOf('function'));
    act(() => { window.dispatchEvent(new Event('blur')); });
    expect(writes()[0]?.[1]?.signal?.aborted).toBe(true);
    act(() => { window.dispatchEvent(new Event('focus')); });
    await act(async () => { finish(issuedCode()); });
    expect(screen.queryByRole('button', { name: 'Copy one-time code' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Request report once' })).toBeNull();
    expect(check()).toBeEnabled();
    expect(writes()).toHaveLength(1);
});

it('rejects an expired report without rendering its rows', async () => {
    const { mock, writes } = server();
    mock.answer = () => json({ report: report(), expiresAt: '2026-10-07T12:00:30Z' });
    render(<Harness/>);
    select();
    expect(await screen.findByText('Could not load the account report.')).toBeVisible();
    expect(screen.queryByText('Synthetic cumulative update')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Request report once' })).toBeNull();
    expect(writes()).toHaveLength(0);
});
