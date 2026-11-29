import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mutateRaw, request } from './api';
import { useOperator } from './auth';
import { DeviceDetail } from './details';
import { setLocale } from './i18n';
import { emptyEndpointView } from './endpoint-identity-fixtures';
import { updatePage, updateRows, updateView } from './complete-updates-fixtures';
import { windowsDevice, windowsDeviceId } from './windows-inventory-fixture';
import { windowsPatchContextView } from './windows-patch-context-fixture';
import { windowsUpdates } from './windows-updates-fixture';
import { unavailablePackageUpdates } from './package-update-fixtures';
import type { Device } from './types';

vi.mock('./api', async original => ({ ...await original<typeof import('./api')>(), request: vi.fn(), mutateRaw: vi.fn() }));
vi.mock('./auth', async original => ({ ...await original<typeof import('./auth')>(), useOperator: vi.fn() }));
const id = windowsDeviceId, expiresAt = '2026-10-07T12:30:00Z';
const operator = { mode: 'lan' as const, authenticated: true, expiresAt, insecureTestMode: false, logout: vi.fn(), theme: 'light' as const, setTheme: vi.fn() };
let device: Device;
const complete = () => ({ ...updateView(4), deviceId: id });
const flush = () => act(async () => {});
beforeEach(() => {
    setLocale('en', false); sessionStorage.clear(); localStorage.clear(); device = { ...windowsDevice(), platform: 'linux', name: 'Synthetic patch navigation', os: 'Linux fixture', agentCertificate: undefined };
    vi.mocked(useOperator).mockReturnValue(operator);
    vi.mocked(request).mockReset().mockImplementation(async path => {
        if (path === `/devices/${id}`) return device;
        if (path.endsWith('/inventory/endpoint-identity')) return { ...emptyEndpointView(), deviceId: id };
        if (path.endsWith('/inventory/complete-updates')) return complete();
        if (path.endsWith('/windows-inventory')) return { ...windowsPatchContextView(), updates: windowsUpdates() };
        if (path.endsWith('/package-updates')) return { ...unavailablePackageUpdates(), deviceId: id };
        throw new Error(`Unconfigured synthetic route: ${path}`);
    });
    vi.mocked(mutateRaw).mockReset().mockImplementation(async (_path, raw) => updatePage(complete(), updateRows(4), raw));
});
afterEach(() => { cleanup(); vi.restoreAllMocks(); });
async function open() { render(<DeviceDetail id={id} onClose={vi.fn()} onCase={vi.fn()}/>); await flush(); }

async function openUpdates() {
    fireEvent.click(screen.getByRole('tab', { name: 'Inventory' }));
    const tab = await screen.findByRole('tab', { name: 'Updates' });
    fireEvent.click(tab);
    await flush();
    expect(tab).toHaveAttribute('aria-selected', 'true');
}

describe('patch evidence in Inventory → Updates', () => {
    it('opens the complete Linux candidate generation directly with one metadata read', async () => {
        await open();
        const reads = () => vi.mocked(request).mock.calls.filter(([path]) => path.endsWith('/inventory/complete-updates')).length;
        const before = reads();
        expect(mutateRaw).not.toHaveBeenCalled();
        await openUpdates();
        expect(reads()).toBe(before + 1);
        expect(screen.getByLabelText('Update view')).toHaveValue('complete');
        expect(await screen.findByRole('rowheader', { name: 'fixture-update-000000' })).toBeVisible();
        expect(vi.mocked(mutateRaw).mock.calls.map(([path]) => path)).toEqual([`/devices/${id}/inventory/complete-updates/query`]);
    });

    it('uses the existing admitted Windows resource for both caches and patch context', async () => {
        device = { ...windowsDevice(), name: 'Synthetic patch navigation' };
        await open();
        const reads = () => vi.mocked(request).mock.calls.filter(([path]) => path.endsWith('/windows-inventory')).length;
        const before = reads();
        await openUpdates();
        expect(screen.getByRole('region', { name: 'Cached Windows Updates' })).toBeVisible();
        expect(screen.getByText('Synthetic cached update 001')).toBeVisible();
        expect(screen.getByRole('region', { name: /Patch context/i })).toBeVisible();
        expect(reads()).toBe(before);
        expect(vi.mocked(mutateRaw).mock.calls.every(([path]) => path.endsWith('/windows-full-processes/query'))).toBe(true);
    });

    it.each(['macos', 'unknown'] as const)('has no separate patch entry for %s', async platform => {
        device = { ...device, platform }; await open();
        expect(screen.queryByRole('tab', { name: 'Patch evidence' })).toBeNull();
    });

    it('does not expose real inventory for synthetic or unauthenticated Windows devices', async () => {
        device = { ...windowsDevice(), synthetic: true }; await open();
        expect(screen.queryByRole('tab', { name: 'Inventory' })).toBeNull(); cleanup();
        device.synthetic = false; vi.mocked(useOperator).mockReturnValue({ ...operator, authenticated: false }); await open();
        expect(screen.queryByRole('tab', { name: 'Inventory' })).toBeNull();
    });

    it('cancels the private Linux candidate query when leaving Updates', async () => {
        let finish!: (value: unknown) => void, signal: AbortSignal | undefined;
        vi.mocked(mutateRaw).mockImplementation((_path, _raw, _headers, requestSignal) => new Promise(resolve => { finish = resolve; signal = requestSignal; }));
        await open(); await openUpdates();
        await waitFor(() => expect(signal).toBeDefined());
        fireEvent.click(screen.getByRole('tab', { name: 'Device profile' }));
        expect(signal?.aborted).toBe(true);
        await act(async () => finish(updatePage(complete(), updateRows(4))));
        expect(screen.queryByRole('rowheader', { name: 'fixture-update-000000' })).toBeNull();
    });
});
