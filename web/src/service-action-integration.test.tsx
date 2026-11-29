import { actionV2View } from './service-action-v2-fixtures';
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AUTH_REQUIRED_EVENT, mutateRaw, request } from './api';
import { useOperator } from './auth';
import { actionActor, actionDevice, actionDigest, actionJobView, actionNow, actionPreview, actionSession, actionSessionExpiry, actionView } from './service-action-fixtures';
import { SystemInventoryPanel } from './system-inventory';
import { serviceRows, systemPage, systemView } from './system-inventory-fixtures';
import { setLocale } from './i18n';
vi.mock('./api', async original => ({ ...await original<typeof import('./api')>(), request: vi.fn(), mutateRaw: vi.fn() }));
vi.mock('./auth', async original => ({ ...await original<typeof import('./auth')>(), useOperator: vi.fn() }));
const operator = { mode: 'lan' as const, authenticated: true, loginMode: 'named' as const, actorId: actionActor, capabilities: ['read', 'restart_service'] as const, expiresAt: actionSessionExpiry, insecureTestMode: false, logout: vi.fn(), theme: 'light' as const, setTheme: vi.fn() };
const system = { ...systemView(3, 0), deviceId: actionDevice }, rows = serviceRows(3).map((row, n) => ({ ...row, name: ['fixture.service', 'other.service', 'unlisted.service'][n] }));
const flush = () => act(async () => {});
beforeEach(() => {
    vi.useFakeTimers(); vi.setSystemTime(actionNow); setLocale('en', false); localStorage.clear(); sessionStorage.clear(); vi.mocked(useOperator).mockReturnValue(operator);
    vi.mocked(request).mockReset().mockImplementation(async path => {
        if (path === '/auth/session') return actionSession;
        if (path.endsWith('/inventory/system')) return system;
        if (path.endsWith('/service-actions')) return actionView();
        throw new Error(`Unexpected path ${path}`);
    });
    vi.mocked(mutateRaw).mockReset().mockImplementation(async (path, raw) => {
        if (path.endsWith('/inventory/system/query')) return systemPage(system, rows, [], raw);
        if (path.endsWith('/service-actions/preview')) return { ...actionView(), preview: actionPreview(JSON.parse(raw).unit) };
        if (path.endsWith('/service-actions/approve')) return actionJobView();
        throw new Error(`Unexpected mutation ${path}`);
    });
});
afterEach(() => { act(() => window.dispatchEvent(new Event(AUTH_REQUIRED_EVENT))); cleanup(); vi.useRealTimers(); vi.restoreAllMocks(); });
describe('service table action integration', () => {
    it('opens exactly the selected allowlisted row and requires a separate approval', async () => {
        render(<SystemInventoryPanel deviceId={actionDevice} section="services"/>); await flush();
        expect(vi.mocked(mutateRaw).mock.calls.map(([path]) => path)).toEqual([`/devices/${actionDevice}/inventory/system/query`]);
        expect(screen.getByRole('button', { name: 'Preview try-restart: unlisted.service' })).toBeDisabled();
        const row = screen.getByRole('rowheader', { name: 'fixture.service' }).closest('tr')!;
        fireEvent.click(within(row).getByRole('button', { name: 'Preview try-restart: fixture.service' })); await flush();
        expect(vi.mocked(mutateRaw).mock.calls.at(-1)![0]).toBe(`/devices/${actionDevice}/service-actions/preview`); expect(JSON.parse(vi.mocked(mutateRaw).mock.calls.at(-1)![1])).toEqual({ unit: 'fixture.service' });
        expect(screen.getByRole('region', { name: 'Review service action' })).toHaveTextContent('fixture.service'); expect(screen.getByRole('checkbox')).not.toBeChecked();
        fireEvent.click(screen.getByRole('checkbox')); fireEvent.click(screen.getByRole('button', { name: 'Approve try-restart' })); await flush();
        expect(JSON.parse(vi.mocked(mutateRaw).mock.calls.at(-1)![1])).toEqual({ previewId: actionPreview().id, previewDigest: actionDigest }); expect(screen.getByText(/Execution is unconfirmed/)).toBeVisible();
    });
    it('does not add action requests or row controls for a shared operator', async () => {
        vi.mocked(useOperator).mockReturnValue({ ...operator, loginMode: 'shared', actorId: null, capabilities: ['read'] }); render(<SystemInventoryPanel deviceId={actionDevice} section="services"/>); await flush();
        const requirement = screen.getByText(/A named operator with restart_service permission is required/);
        expect(requirement).not.toBeVisible();
        fireEvent.click(screen.getByText('Service action access', { selector: 'summary' }));
        expect(requirement).toBeVisible();
        expect(screen.queryByRole('button', { name: /Preview try-restart:/ })).not.toBeInTheDocument(); expect(vi.mocked(request).mock.calls.some(([path]) => path.includes('service-actions'))).toBe(false);
    });
    it('section navigation removes preview and never carries consent back', async () => {
        const mounted = render(<SystemInventoryPanel deviceId={actionDevice} section="services"/>); await flush(); fireEvent.click(screen.getByRole('button', { name: 'Preview try-restart: fixture.service' })); await flush(); fireEvent.click(screen.getByRole('checkbox'));
        mounted.rerender(<SystemInventoryPanel deviceId={actionDevice} section="sockets"/>); await flush(); expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
        mounted.rerender(<SystemInventoryPanel deviceId={actionDevice} section="services"/>); await flush(); expect(screen.queryByRole('checkbox')).not.toBeInTheDocument(); expect(vi.mocked(mutateRaw).mock.calls.some(([path]) => path.endsWith('/approve'))).toBe(false);
    });
});

it('integrates v2 review with the real service table and fails closed on substituted impact', async () => {
    vi.mocked(request).mockImplementation(async path => {
        if (path === '/auth/session') return actionSession;
        if (path.endsWith('/inventory/system')) return system;
        if (path.endsWith('/service-actions')) return actionV2View();
        throw new Error(`Unexpected path ${path}`);
    });
    vi.mocked(mutateRaw).mockImplementation(async (path, raw) => {
        if (path.endsWith('/inventory/system/query')) return systemPage(system, rows, [], raw);
        if (path.endsWith('/preview')) { const v = actionV2View(); v.preview!.affectedServices = ['fixture.service']; return v; }
        throw new Error(`Unexpected mutation ${path}`);
    });
    render(<SystemInventoryPanel deviceId={actionDevice} section="services"/>); await flush();
    expect(screen.getByRole('button', { name: 'Preview try-restart: other.service' })).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'Preview try-restart: fixture.service' })); await flush();
    expect(screen.getByRole('alert')).toHaveTextContent('unsupported or inconsistent'); expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
    expect(vi.mocked(mutateRaw).mock.calls.some(([path]) => path.endsWith('/approve'))).toBe(false);
});


it.each(['en', 'de'] as const)('preserves the service reader while idle availability changes in %s', async locale => {
    setLocale(locale, false);
    let status = { ...actionView(), available: false, reason: 'helper_stale' as const, services: [] } as ReturnType<typeof actionView>;
    vi.mocked(request).mockImplementation(async path => {
        if (path === '/auth/session') return actionSession;
        if (path.endsWith('/inventory/system')) return system;
        if (path.endsWith('/service-actions')) return status;
        throw new Error(`Unexpected path ${path}`);
    });
    const mounted = render(<SystemInventoryPanel deviceId={actionDevice} section="services"/>); await flush();
    const panel = mounted.container.querySelector('.service-action-panel')!, table = screen.getByRole('table'), search = screen.getByRole('searchbox');
    const refresh = () => fireEvent.click(screen.getByRole('button', { name: locale === 'en' ? 'Check action status' : 'Aktionsstatus prüfen' }));
    expect(panel).toHaveClass('service-action-panel-idle');
    status = actionView(); refresh(); await flush(); expect(panel).not.toHaveClass('service-action-panel-idle');
    fireEvent.click(screen.getByRole('button', { name: locale === 'en' ? 'Preview try-restart: fixture.service' : 'Try-Restart prüfen: fixture.service' })); await flush();
    const review = screen.getByRole('region', { name: locale === 'en' ? 'Review service action' : 'Dienstaktion prüfen' });
    expect(review).toBeVisible(); expect(review.compareDocumentPosition(table) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: locale === 'en' ? 'Close preview' : 'Vorschau schließen' }));
    status = { ...actionView(), available: false, reason: 'helper_stale', services: [] }; refresh(); await flush();
    expect(panel).toHaveClass('service-action-panel-idle'); expect(screen.getByRole('table')).toBe(table); expect(screen.getByRole('searchbox')).toBe(search);
    const observation = mounted.container.querySelector('.system-inventory-summary time');
    expect(observation).toBeVisible(); expect(observation).toHaveAttribute('datetime', system.lastComplete.services!.meta.observedAt);
    expect(vi.mocked(mutateRaw).mock.calls.filter(([path]) => path.endsWith('/inventory/system/query'))).toHaveLength(1);
    expect(vi.mocked(mutateRaw).mock.calls.some(([path]) => path.endsWith('/approve'))).toBe(false);
});
