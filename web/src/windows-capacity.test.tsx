import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { abortProtectedRequests, APIError, AUTH_REQUIRED_EVENT, mutateRaw, request } from './api';
import { useOperator } from './auth';
import { DeviceDetail } from './details';
import { setLocale } from './i18n';
import { WindowsCapacityPanel } from './windows-capacity';
import { windowsCapacityDevice, windowsCapacityIncident, windowsCapacitySession, windowsCapacityView } from './windows-capacity-fixture';
import { useWindowsCapacity } from './windows-capacity-resource';
import { windowsCapacityDeviceEligible } from './windows-capacity-types';
import type { WindowsCapacityStatus, WindowsPercentageMetric, WindowsPercentageView } from './windows-capacity-types';
import { windowsResourceView } from './windows-resource-fixture';
import { windowsContactView } from './windows-contact-fixture';
import { windowsDeviceId, windowsNow, windowsView } from './windows-inventory-fixture';
vi.mock('./api', async original => ({ ...await original<typeof import('./api')>(), request: vi.fn(), mutateRaw: vi.fn() }));
vi.mock('./auth', async original => ({ ...await original<typeof import('./auth')>(), useOperator: vi.fn() }));
const operator = { mode: 'lan' as const, authenticated: true, expiresAt: windowsCapacitySession, insecureTestMode: false, logout: vi.fn(), theme: 'light' as const, setTheme: vi.fn(), loginMode: 'shared' as const, hasExplicitMetadata: true };
function BaseHarness({ device = windowsCapacityDevice(), session = windowsCapacitySession, metadataReady = true, enabled = true, admin = true, metric = 'disk', invalidateDraft = false }: { device?: ReturnType<typeof windowsCapacityDevice>; session?: string | null; metadataReady?: boolean; enabled?: boolean; admin?: boolean; metric?: WindowsPercentageMetric; invalidateDraft?: boolean }) {
    const resource = useWindowsCapacity(device.id, enabled && metadataReady && windowsCapacityDeviceEligible(device, device.id), session, admin, device.agentCertificate, metric);
    return <WindowsCapacityPanel metric={metric} invalidateDraft={invalidateDraft} device={device} resource={resource} sessionKey={session} metadataReady={metadataReady} admin={admin}/>;
}
const flush = () => act(async () => {});
const advance = (time: number) => act(async () => vi.advanceTimersByTimeAsync(time));
const history = () => screen.queryByText('wcapacity_0000000000000001');
const settings = () => fireEvent.click(screen.getByText('Capacity policy settings & limits'));
const enable = () => fireEvent.click(screen.getByRole('checkbox', { name: 'Enable system-volume capacity policy' }));
const refreshed = () => { const value = windowsCapacityView('unknown'); value.policy = { enabled: true, thresholdPercent: 90, revision: 1 }; return value; };
beforeEach(() => { abortProtectedRequests(); vi.useFakeTimers(); vi.setSystemTime(windowsNow); setLocale('en', false); vi.mocked(request).mockReset().mockResolvedValue(windowsCapacityView()); vi.mocked(mutateRaw).mockReset().mockResolvedValue(refreshed()); vi.mocked(useOperator).mockReturnValue(operator); });
afterEach(() => { cleanup(); abortProtectedRequests(); vi.useRealTimers(); vi.restoreAllMocks(); });

describe('Windows Health storage contention', () => {
    const busy = () => new APIError('private storage diagnostic', 429, 'storage_busy');
    it('retries a busy policy GET once after the manager backoff', async () => {
        vi.mocked(request).mockRejectedValueOnce(busy()).mockResolvedValue(windowsCapacityView('within-policy'));
        render(<BaseHarness/>);
        await flush();
        await advance(1999);
        expect(request).toHaveBeenCalledOnce();
        expect(screen.getByText('Refreshing capacity policy…')).toBeVisible();
        await advance(1);
        expect(request).toHaveBeenCalledTimes(2);
        expect(vi.mocked(request).mock.calls[1]).toEqual(vi.mocked(request).mock.calls[0]);
        expect(history()).toBeVisible();
        expect(mutateRaw).not.toHaveBeenCalled();
    });
    it('shows remaining contention after the single allowed retry', async () => {
        vi.mocked(request).mockRejectedValue(busy());
        render(<BaseHarness/>);
        await flush();
        await advance(4000);
        expect(request).toHaveBeenCalledTimes(2);
        expect(screen.getByText('Manager busy')).toBeVisible();
        expect(history()).toBeNull();
        expect(document.body).not.toHaveTextContent('private storage diagnostic');
        expect(mutateRaw).not.toHaveBeenCalled();
    });
    it('cancels a delayed retry when newer metadata starts another read', async () => {
        vi.mocked(request).mockRejectedValueOnce(busy()).mockResolvedValue(windowsCapacityView('within-policy'));
        const view = render(<BaseHarness/>);
        await flush();
        const firstSignal = vi.mocked(request).mock.calls[0][1]?.signal;
        view.rerender(<BaseHarness metadataReady={false}/>);
        view.rerender(<BaseHarness/>);
        await flush();
        expect(firstSignal?.aborted).toBe(true);
        expect(history()).toBeVisible();
        await advance(2000);
        expect(request).toHaveBeenCalledTimes(2);
        expect(history()).toBeVisible();
        expect(mutateRaw).not.toHaveBeenCalled();
    });
    it.each([429, 503])('does not retry HTTP %i without a storage busy response', async status => {
        vi.mocked(request).mockRejectedValue(new APIError('private failure', status));
        render(<BaseHarness/>);
        await flush();
        await advance(2000);
        expect(request).toHaveBeenCalledOnce();
        expect(screen.getByText(status === 429 ? 'Manager busy' : 'Capacity policy unavailable. Current assessment is unknown.')).toBeVisible();
        expect(mutateRaw).not.toHaveBeenCalled();
    });
});

describe.each(['disk', 'cpu', 'memory'] as const)('%s policy component and shared private-resource lifecycle', metric => {
    const name = metric === 'disk' ? 'capacity' : metric === 'cpu' ? 'CPU' : 'RAM';
    const endpoint = metric === 'disk' ? 'windows-capacity' : `windows-resource/${metric}`;
    const viewFixture = (status: WindowsCapacityStatus = 'disabled') => metric === 'disk' ? windowsCapacityView(status) : windowsResourceView(metric, status);
    const refreshed = () => { const value = viewFixture('unknown'); value.policy = { enabled: true, thresholdPercent: 90, revision: 1 }; return value; };
    const settings = () => fireEvent.click(screen.getByText(metric === 'disk' ? 'Capacity policy settings & limits' : `${name} policy settings & limits`));
    const enable = () => fireEvent.click(screen.getByRole('checkbox'));
    const save = () => fireEvent.click(screen.getByRole('button', { name: new RegExp(`^(Save ${name} policy|Saving policy…)$`) }));
    function Harness(props: Parameters<typeof BaseHarness>[0] = {}) { return <BaseHarness {...props} metric={metric}/>; }
    beforeEach(() => { vi.mocked(request).mockResolvedValue(viewFixture()); vi.mocked(mutateRaw).mockResolvedValue(refreshed()); });
    it.each(['en', 'de'] as const)('shows accurate scoped policy and original observation history in %s', async locale => {
        setLocale(locale, false); vi.mocked(request).mockResolvedValue(viewFixture('within-policy')); render(<Harness/>); await flush();
        expect(screen.getByText(locale === 'en' ? `Within ${name} policy` : metric === 'disk' ? 'Innerhalb der Kapazitätsrichtlinie' : `Innerhalb der ${name}-Richtlinie`)).toBeVisible(); expect(history()).toBeVisible(); expect(screen.getByText(locale === 'en' ? '61.0 %' : '61,0 %')).toBeVisible();
        expect(document.querySelector('time[datetime="2026-10-07T12:00:00Z"]')).not.toBeNull(); expect(document.querySelector('time[datetime="2026-10-07T12:00:01Z"]')).not.toBeNull(); expect(document.querySelector(`time[datetime="${windowsNow}"]`)).not.toBeNull();
        const summary = screen.getByText(metric === 'disk' ? locale === 'en' ? 'Capacity policy settings & limits' : 'Kapazitätsrichtlinie & Grenzen' : locale === 'en' ? `${name} policy settings & limits` : `${name}-Richtlinie & Grenzen`); expect(summary.parentElement).not.toHaveAttribute('open'); fireEvent.click(summary);
        expect(screen.getByText(/120 seconds|120 Sekunden/)).toBeVisible(); expect(screen.getByText(/100 incidents|100 Vorfälle/)).toBeVisible(); expect(screen.getByText(metric === 'disk' ? /physical-disk health|Zustand physischer/ : metric === 'cpu' ? /all-group CPU|CPU-Gesamtmessung/ : /process working set|Prozess-Arbeitssatz/)).toBeVisible(); expect(mutateRaw).not.toHaveBeenCalled();
    });
    it('starts disabled and requires deliberate enable plus Save', async () => { render(<Harness/>); await flush(); expect(screen.getByText('Policy disabled')).toBeVisible(); settings(); expect(screen.getByRole('checkbox')).not.toBeChecked(); expect(screen.getByRole('button', { name: `Save ${name} policy` })).toBeDisabled(); enable(); expect(mutateRaw).not.toHaveBeenCalled(); expect(screen.getByRole('button', { name: `Save ${name} policy` })).toBeEnabled(); });
    it('keeps controls disabled until an authoritative policy has loaded', async () => { vi.mocked(request).mockReturnValue(new Promise(() => {})); render(<Harness/>); settings(); expect(screen.getByRole('checkbox')).toBeDisabled(); expect(screen.getByRole('checkbox')).not.toBeChecked(); expect(screen.getByRole('button', { name: `Save ${name} policy` })).toBeDisabled(); expect(mutateRaw).not.toHaveBeenCalled(); });
    it('keeps named operators read-only', async () => { render(<Harness admin={false}/>); await flush(); settings(); expect(screen.getByText(/current access is read-only/)).toBeVisible(); expect(screen.getByRole('checkbox')).toBeDisabled(); expect(screen.getByRole('spinbutton')).toBeDisabled(); save(); expect(mutateRaw).not.toHaveBeenCalled(); });
    it('posts exact bounded optimistic body once, then reads policy before reporting success', async () => {
        render(<Harness/>); await flush(); settings(); enable(); let finish!: (v: WindowsPercentageView) => void; vi.mocked(mutateRaw).mockReturnValueOnce(new Promise(resolve => { finish = resolve; }));
        save(); save(); expect(mutateRaw).toHaveBeenCalledOnce(); expect(vi.mocked(mutateRaw).mock.calls[0].slice(0, 3)).toEqual([`/devices/${windowsDeviceId}/${endpoint}/policy`, '{"enabled":true,"thresholdPercent":90,"expectedRevision":0}', {}]); expect(vi.mocked(mutateRaw).mock.calls[0][4]).toBe(128 * 1024);
        expect(screen.queryByText('Current saved policy confirmed.')).toBeNull(); vi.mocked(request).mockResolvedValue(refreshed()); await act(async () => finish(refreshed())); await flush(); expect(request).toHaveBeenCalledTimes(2); expect(screen.getByText('Current saved policy confirmed.')).toBeVisible(); expect(screen.getByRole('checkbox')).toBeChecked(); expect(screen.getByRole('button', { name: `Save ${name} policy` })).toBeDisabled(); await advance(30000); expect(mutateRaw).toHaveBeenCalledOnce();
    });
    it.each(['revision', 'same-revision-fields'] as const)('rejects policy rollback or contradiction: %s', async field => { const v = viewFixture(); v.policy.revision = 2; vi.mocked(request).mockResolvedValue(v); render(<Harness/>); await flush(); settings(); const stale = structuredClone(v); if (field === 'revision') stale.policy.revision = 1; else stale.policy.thresholdPercent = 95; vi.mocked(request).mockResolvedValue(stale); fireEvent.click(screen.getByRole('button', { name: metric === 'disk' ? 'Refresh capacity policy' : `Refresh ${name} policy` })); await flush(); expect(screen.getByRole('checkbox')).toBeDisabled(); expect(screen.getByText('Unknown')).toBeVisible(); });
    it('invalidates a dirty draft on a stale revision response without restoring it on a later good read', async () => { const current = viewFixture(); current.policy.revision = 2; vi.mocked(request).mockResolvedValue(current); render(<Harness/>); await flush(); settings(); enable(); fireEvent.change(screen.getByRole('spinbutton'), { target: { value: '97' } }); const old = viewFixture(); old.policy.revision = 1; vi.mocked(request).mockResolvedValue(old); fireEvent.click(screen.getByRole('button', { name: metric === 'disk' ? 'Refresh capacity policy' : `Refresh ${name} policy` })); await flush(); expect(screen.getByRole('checkbox')).not.toBeChecked(); expect(screen.getByRole('spinbutton')).not.toHaveValue(97); vi.mocked(request).mockResolvedValue(current); fireEvent.click(screen.getByRole('button', { name: metric === 'disk' ? 'Refresh capacity policy' : `Refresh ${name} policy` })); await flush(); expect(screen.getByRole('checkbox')).not.toBeChecked(); expect(screen.getByRole('spinbutton')).toHaveValue(90); expect(mutateRaw).not.toHaveBeenCalled(); });
    it('rejects manager and local clock rollback while mounted', async () => { vi.mocked(request).mockResolvedValue(viewFixture('pressure')); render(<Harness/>); await flush(); expect(history()).toBeVisible(); const old = viewFixture('pressure'); old.serverNow = '2026-10-07T12:00:09Z'; old.evaluatedAt = old.serverNow; vi.mocked(request).mockResolvedValue(old); fireEvent.click(screen.getByRole('button', { name: metric === 'disk' ? 'Refresh capacity policy' : `Refresh ${name} policy` })); await flush(); expect(history()).toBeNull(); vi.setSystemTime('2026-10-07T11:00:00Z'); vi.mocked(request).mockResolvedValue(viewFixture('pressure')); fireEvent.click(screen.getByRole('button', { name: metric === 'disk' ? 'Refresh capacity policy' : `Refresh ${name} policy` })); await flush(); expect(history()).toBeNull(); });
    it('reconciles a timed-out write, rejects its late result and never retries it', async () => { render(<Harness/>); await flush(); settings(); enable(); let finish!: (v: WindowsPercentageView) => void; vi.mocked(mutateRaw).mockReturnValueOnce(new Promise(resolve => { finish = resolve; })); save(); await advance(10000); expect(vi.mocked(mutateRaw).mock.calls[0][3]?.aborted).toBe(true); expect(screen.getByText(/Save outcome is uncertain/)).toBeVisible(); await act(async () => finish(refreshed())); expect(screen.queryByText('Current saved policy confirmed.')).toBeNull(); await advance(30000); expect(mutateRaw).toHaveBeenCalledOnce(); });
    it('rejects a late reply after changing device identity', async () => { let finish!: (v: WindowsPercentageView) => void; vi.mocked(request).mockReturnValueOnce(new Promise(resolve => { finish = resolve; })); const view = render(<Harness/>); const other = windowsCapacityDevice(); other.id = `agent_${'8'.repeat(32)}`; vi.mocked(request).mockReturnValue(new Promise(() => {})); view.rerender(<Harness device={other}/>); await act(async () => finish(viewFixture('pressure'))); expect(history()).toBeNull(); expect(screen.getByText('Unknown')).toBeVisible(); });
    it('clears unsaved draft on actual identity loss before later verification', async () => { const view = render(<Harness/>); await flush(); settings(); enable(); fireEvent.change(screen.getByRole('spinbutton'), { target: { value: '97' } }); const revoked = windowsCapacityDevice(); revoked.capabilities = []; view.rerender(<Harness device={revoked}/>); await flush(); expect(screen.getByRole('checkbox')).not.toBeChecked(); expect(screen.getByRole('spinbutton')).toHaveValue(null); view.rerender(<Harness/>); await flush(); expect(screen.getByRole('checkbox')).not.toBeChecked(); expect(screen.getByRole('spinbutton')).toHaveValue(90); });
    it('retains uncertainty after stale post-save read and never repeats the write', async () => { render(<Harness/>); await flush(); settings(); enable(); vi.mocked(mutateRaw).mockRejectedValueOnce(new Error('private-error')); save(); await flush(); expect(screen.getByText(/Save outcome is uncertain/)).toBeVisible(); expect(screen.getByRole('button', { name: `Save ${name} policy` })).toBeDisabled(); expect(screen.queryByText('Current saved policy confirmed.')).toBeNull(); await advance(30000); expect(mutateRaw).toHaveBeenCalledOnce(); expect(document.body).not.toHaveTextContent('private-error'); vi.mocked(request).mockResolvedValue(refreshed()); fireEvent.click(screen.getByRole('button', { name: metric === 'disk' ? 'Refresh capacity policy' : `Refresh ${name} policy` })); await flush(); expect(screen.getByText('Current saved policy confirmed.')).toBeVisible(); });
    it('does not trust a successful POST when refetch fails', async () => { render(<Harness/>); await flush(); settings(); enable(); vi.mocked(request).mockRejectedValue(new Error('private-refetch')); save(); await flush(); expect(screen.queryByText('Current saved policy confirmed.')).toBeNull(); expect(screen.getByText(/Save outcome is uncertain/)).toBeVisible(); expect(screen.getByRole('button', { name: `Save ${name} policy` })).toBeDisabled(); await advance(15000); expect(mutateRaw).toHaveBeenCalledOnce(); expect(document.body).not.toHaveTextContent('private-refetch'); });
    it.each([403, 404, 410])('invalidates a submitted draft on POST authority loss %i before refetch can finish', async status => { render(<Harness/>); await flush(); settings(); enable(); fireEvent.change(screen.getByRole('spinbutton'), { target: { value: '97' } }); vi.mocked(mutateRaw).mockRejectedValueOnce(new APIError('private-authority', status)); vi.mocked(request).mockReturnValue(new Promise(() => {})); save(); await flush(); expect(screen.getByRole('checkbox')).not.toBeChecked(); expect(screen.getByRole('spinbutton')).not.toHaveValue(97); expect(screen.getByRole('button', { name: `Save ${name} policy` })).toBeDisabled(); expect(mutateRaw).toHaveBeenCalledOnce(); });
    it('withholds stale current values while retaining open history', async () => { const v = viewFixture('pressure'); v.observation!.collectedAt = '2026-10-07T11:58:11Z'; vi.mocked(request).mockResolvedValue(v); render(<Harness/>); await flush(); expect(screen.getByText(metric === 'disk' ? 'Capacity pressure · incident open' : `${name} pressure · incident open`)).toBeVisible(); await advance(2000); expect(screen.getByText('Unknown')).toBeVisible(); expect(screen.getByText('Open')).toBeVisible(); expect(history()).toBeVisible(); expect(screen.queryByText('94.0 %', { selector: ':not(details *)' })).toBeNull(); });
    it('counts request delay against original capture', async () => { const v = viewFixture('pressure'); v.observation!.collectedAt = '2026-10-07T11:58:11Z'; let finish!: (v: WindowsPercentageView) => void; vi.mocked(request).mockReturnValueOnce(new Promise(resolve => { finish = resolve; })); render(<Harness/>); await advance(2000); await act(async () => finish(v)); expect(screen.getByText('Unknown')).toBeVisible(); expect(history()).toBeVisible(); });
    it.each([0, 1])('cannot renew readings through repeated GET/remount with %i ms server progress', async delta => { const v = viewFixture('pressure'); v.observation!.collectedAt = '2026-10-07T11:58:11Z'; vi.mocked(request).mockResolvedValue(v); const first = render(<Harness/>); await flush(); first.unmount(); await advance(2000); vi.mocked(request).mockResolvedValue({ ...v, serverNow: new Date(Date.parse(windowsNow) + delta).toISOString() }); render(<Harness/>); await flush(); expect(screen.getByText('Unknown')).toBeVisible(); expect(history()).toBeVisible(); });
    it.each(['session', 'certificate'] as const)('removes private history at original %s expiry', async kind => { const v = viewFixture('pressure'), at = '2026-10-07T12:00:11Z'; if (kind === 'certificate') v.certificateExpiresAt = at; vi.mocked(request).mockResolvedValue(v); const first = render(<Harness session={kind === 'session' ? at : windowsCapacitySession}/>); await flush(); expect(history()).toBeVisible(); await advance(1000); expect(history()).toBeNull(); first.unmount(); render(<Harness session={kind === 'session' ? at : windowsCapacitySession}/>); await flush(); expect(history()).toBeNull(); });
    it('clears on blur and rejects late read, then resumes only a fresh GET', async () => { vi.mocked(request).mockResolvedValue(viewFixture('pressure')); render(<Harness/>); await flush(); let finish!: (v: WindowsPercentageView) => void; vi.mocked(request).mockReturnValueOnce(new Promise(resolve => { finish = resolve; })); fireEvent.click(screen.getByRole('button', { name: metric === 'disk' ? 'Refresh capacity policy' : `Refresh ${name} policy` })); expect(history()).toBeNull(); act(() => window.dispatchEvent(new Event('blur'))); await act(async () => finish(viewFixture('pressure'))); expect(history()).toBeNull(); act(() => window.dispatchEvent(new Event('focus'))); await flush(); expect(history()).toBeVisible(); });
    it.each(['blur', 'hashchange', 'pagehide'] as const)('aborts interrupted save on %s and reconciles without replay', async event => { render(<Harness/>); await flush(); settings(); enable(); let finish!: (v: WindowsPercentageView) => void; vi.mocked(mutateRaw).mockReturnValueOnce(new Promise(resolve => { finish = resolve; })); save(); const signal = vi.mocked(mutateRaw).mock.calls[0][3]; act(() => window.dispatchEvent(new Event(event))); expect(signal?.aborted).toBe(true); await act(async () => finish(refreshed())); expect(screen.queryByText('Current saved policy confirmed.')).toBeNull(); act(() => window.dispatchEvent(new Event('focus'))); await flush(); expect(screen.getByText(/Save outcome is uncertain/)).toBeVisible(); await advance(30000); expect(mutateRaw).toHaveBeenCalledOnce(); });
    it('aborts an uncertain save when navigating away and does not replay on return', async () => { const view = render(<Harness/>); await flush(); settings(); enable(); let finish!: (v: WindowsPercentageView) => void; vi.mocked(mutateRaw).mockReturnValueOnce(new Promise(resolve => { finish = resolve; })); save(); view.rerender(<Harness enabled={false}/>); expect(vi.mocked(mutateRaw).mock.calls[0][3]?.aborted).toBe(true); await act(async () => finish(refreshed())); view.rerender(<Harness/>); await flush(); expect(screen.getByText(/Save outcome is uncertain/)).toBeVisible(); expect(mutateRaw).toHaveBeenCalledOnce(); });
    it('rechecks original device-metadata freshness during a pending write', async () => { const device = windowsCapacityDevice(); device.agentCertificate!.checkedAt = '2026-10-07T11:58:11Z'; render(<Harness device={device}/>); await flush(); settings(); enable(); vi.mocked(mutateRaw).mockReturnValueOnce(new Promise(() => {})); save(); await advance(2000); expect(vi.mocked(mutateRaw).mock.calls[0][3]?.aborted).toBe(true); expect(screen.getByRole('checkbox')).toBeDisabled(); expect(screen.getByText(/Save outcome is uncertain/)).toBeVisible(); expect(mutateRaw).toHaveBeenCalledOnce(); });
    it('rejects a stale rendered Save before the next interval renders authority loss', async () => { const device = windowsCapacityDevice(); device.agentCertificate!.checkedAt = '2026-10-07T11:58:11Z'; render(<Harness device={device}/>); await flush(); settings(); enable(); const realNow = performance.now(); vi.spyOn(performance, 'now').mockReturnValue(realNow + 1001); vi.setSystemTime(Date.parse(windowsNow) + 1001); save(); expect(mutateRaw).not.toHaveBeenCalled(); });
    it('aborts pending write at session expiry and hides private policy', async () => { render(<Harness session="2026-10-07T12:00:11Z"/>); await flush(); settings(); enable(); vi.mocked(mutateRaw).mockReturnValueOnce(new Promise(() => {})); save(); await advance(1000); expect(vi.mocked(mutateRaw).mock.calls[0][3]?.aborted).toBe(true); expect(screen.getByRole('checkbox')).toBeDisabled(); expect(screen.getByRole('button', { name: metric === 'disk' ? 'Refresh capacity policy' : `Refresh ${name} policy` })).toBeDisabled(); });
    it('clears when metadata becomes uncertain or admin authority is lost', async () => { const view = render(<Harness/>); await flush(); settings(); enable(); vi.mocked(mutateRaw).mockReturnValueOnce(new Promise(() => {})); save(); view.rerender(<Harness admin={false} metadataReady={false}/>); expect(vi.mocked(mutateRaw).mock.calls[0][3]?.aborted).toBe(true); expect(screen.getByRole('checkbox')).toBeDisabled(); expect(mutateRaw).toHaveBeenCalledOnce(); });
    it('locks on session event and rejects stale epoch responses', async () => { let finish!: (v: WindowsPercentageView) => void; vi.mocked(request).mockReturnValueOnce(new Promise(resolve => { finish = resolve; })); render(<Harness/>); act(() => { abortProtectedRequests(); window.dispatchEvent(new Event(AUTH_REQUIRED_EVENT)); }); await act(async () => finish(viewFixture('pressure'))); expect(history()).toBeNull(); await advance(30000); expect(request).toHaveBeenCalledOnce(); });
    it('rejects timeouts and never exposes raw error content', async () => { let finish!: (v: WindowsPercentageView) => void; vi.mocked(request).mockReturnValueOnce(new Promise(resolve => { finish = resolve; })); render(<Harness/>); await advance(10000); await act(async () => finish(viewFixture('pressure'))); expect(history()).toBeNull(); expect(screen.getByText(`${metric === 'disk' ? 'Capacity' : name} policy unavailable. Current assessment is unknown.`)).toBeVisible(); });
    it.each(['disabled', 'no-session', 'synthetic', 'linux', 'manual', 'missing-identity'] as const)('makes no capacity read when %s', async reason => { const device = windowsCapacityDevice(); if (reason === 'synthetic') device.synthetic = true; if (reason === 'linux') device.platform = 'linux'; if (reason === 'manual') delete device.agentCertificate; if (reason === 'missing-identity') device.capabilities = []; render(<Harness device={device} enabled={reason !== 'disabled'} session={reason === 'no-session' ? null : windowsCapacitySession}/>); await flush(); expect(request).not.toHaveBeenCalled(); });
});
// The editor and incident wording share one implementation with no metric
// branch. Exercise their full state table once; the suites above/below keep
// per-metric routing, consent, authority, timing and independent-draft coverage.
describe('shared percentage policy editor and incident display', () => {
    const Harness = BaseHarness;
    const viewFixture = windowsCapacityView;
    const save = () => fireEvent.click(screen.getByRole('button', { name: /^(Save capacity policy|Saving policy…)$/ }));
    it.each(['49', '100', '90.5', '', '9'])('rejects invalid threshold %s', async threshold => { render(<Harness/>); await flush(); settings(); enable(); fireEvent.change(screen.getByRole('spinbutton'), { target: { value: threshold } }); expect(screen.getByRole('button', { name: 'Save capacity policy' })).toBeDisabled(); expect(mutateRaw).not.toHaveBeenCalled(); });
    it('keeps only the unsaved draft through a delayed capacity refresh and disables Save until verified', async () => { render(<Harness/>); await flush(); settings(); enable(); fireEvent.change(screen.getByRole('spinbutton'), { target: { value: '97' } }); let finish!: (v: WindowsPercentageView) => void; vi.mocked(request).mockReturnValueOnce(new Promise(resolve => { finish = resolve; })); fireEvent.click(screen.getByRole('button', { name: 'Refresh capacity policy' })); expect(screen.getByRole('checkbox')).toBeChecked(); expect(screen.getByRole('spinbutton')).toHaveValue(97); expect(screen.getByRole('button', { name: 'Save capacity policy' })).toBeDisabled(); await act(async () => finish(viewFixture())); expect(screen.getByRole('checkbox')).toBeChecked(); expect(screen.getByRole('spinbutton')).toHaveValue(97); expect(screen.getByRole('button', { name: 'Save capacity policy' })).toBeEnabled(); expect(mutateRaw).not.toHaveBeenCalled(); });
    it('drops a draft on newer policy revision and shows conflict without posting it', async () => { render(<Harness/>); await flush(); settings(); enable(); fireEvent.change(screen.getByRole('spinbutton'), { target: { value: '97' } }); const newer = viewFixture(); newer.policy.revision = 1; newer.policy.thresholdPercent = 95; vi.mocked(request).mockResolvedValue(newer); fireEvent.click(screen.getByRole('button', { name: 'Refresh capacity policy' })); await flush(); expect(screen.getByRole('checkbox')).not.toBeChecked(); expect(screen.getByRole('spinbutton')).toHaveValue(95); expect(screen.getByText(/Policy changed or the save conflicted/)).toBeVisible(); expect(screen.getByRole('button', { name: 'Save capacity policy' })).toBeDisabled(); expect(mutateRaw).not.toHaveBeenCalled(); });
    it('discards changes without saving', async () => { render(<Harness/>); await flush(); settings(); enable(); fireEvent.change(screen.getByRole('spinbutton'), { target: { value: '95' } }); fireEvent.click(screen.getByRole('button', { name: 'Discard changes' })); expect(screen.getByRole('checkbox')).not.toBeChecked(); expect(screen.getByRole('spinbutton')).toHaveValue(90); expect(mutateRaw).not.toHaveBeenCalled(); });
    it.each(['same-revision', 'failed', 'pending'] as const)('drops the conflicting draft immediately even when reconciliation is %s', async result => { render(<Harness/>); await flush(); settings(); enable(); fireEvent.change(screen.getByRole('spinbutton'), { target: { value: '97' } }); vi.mocked(mutateRaw).mockRejectedValueOnce(new APIError('private-conflict', 409)); if (result === 'failed') vi.mocked(request).mockRejectedValue(new Error('private-refetch')); if (result === 'pending') vi.mocked(request).mockReturnValue(new Promise(() => {})); save(); await flush(); expect(screen.getByRole('checkbox')).not.toBeChecked(); expect(screen.getByRole('spinbutton')).not.toHaveValue(97); expect(screen.getByText(/save conflicted/)).toBeVisible(); expect(screen.getByRole('button', { name: 'Save capacity policy' })).toBeDisabled(); expect(mutateRaw).toHaveBeenCalledOnce(); });
    it('preserves conflict truth while showing the newer authoritative policy', async () => { render(<Harness/>); await flush(); settings(); enable(); const changed = refreshed(); changed.policy.thresholdPercent = 95; vi.mocked(request).mockResolvedValue(changed); vi.mocked(mutateRaw).mockRejectedValueOnce(new APIError('private-conflict', 409)); save(); await flush(); expect(screen.getByText(/save conflicted/)).toBeVisible(); expect(screen.getByRole('spinbutton')).toHaveValue(95); expect(screen.queryByText('Current saved policy confirmed.')).toBeNull(); expect(mutateRaw).toHaveBeenCalledOnce(); });
    it('shows policy-change closure as closed, without claiming recovery', async () => { const v = viewFixture(); v.policy.revision = 2; v.incidents = [windowsCapacityIncident('policy-changed')]; vi.mocked(request).mockResolvedValue(v); render(<Harness/>); await flush(); expect(screen.getByText('Closed because policy changed')).toBeVisible(); expect(screen.queryByText('Recovered within policy')).toBeNull(); expect(screen.queryByText('Recovery observation')).toBeNull(); });
});

function openHealthEditor(label: string, admin = true) {
    const button = screen.getByRole('button', { name: `${admin ? 'Configure' : 'View'}: ${label}` });
    if (button.getAttribute('aria-expanded') === 'false') fireEvent.click(button);
    return within(document.getElementById(button.getAttribute('aria-controls')!)!);
}

describe('Windows Health capacity composition', () => {
    const setup = () => vi.mocked(request).mockImplementation(async path => path === `/devices/${windowsDeviceId}` ? windowsCapacityDevice() : path.endsWith('/windows-inventory') ? windowsView() : path.endsWith('/windows-contact') ? windowsContactView() : path.endsWith('/windows-capacity') ? windowsCapacityView() : path.endsWith('/windows-resource/cpu') ? windowsResourceView('cpu') : path.endsWith('/windows-resource/memory') ? windowsResourceView('memory') : path.endsWith('/windows-services/complete') ? Promise.reject(new APIError('This policy uses another explicit source version.', 409)) : Promise.reject(new Error('Unexpected fixture request')));
    it('preserves an unsaved same-revision draft across real DeviceDetail metadata refresh', async () => { setup(); render(<DeviceDetail id={windowsDeviceId} initialTab="health" onClose={vi.fn()} onCase={vi.fn()}/>); await flush(); const editor = openHealthEditor('System drive'); enable(); fireEvent.change(editor.getByRole('spinbutton'), { target: { value: '97' } }); fireEvent.click(screen.getByRole('button', { name: 'Refresh device metadata' })); await flush(); expect(screen.getByRole('checkbox', { name: 'Enable system-volume capacity policy' })).toBeChecked(); expect(editor.getByRole('spinbutton')).toHaveValue(97); expect(screen.getByRole('button', { name: 'Save capacity policy' })).toBeEnabled(); expect(mutateRaw).not.toHaveBeenCalled(); });
    it('retains neutral system-volume summary and reads only isolated operator endpoints', async () => { setup(); render(<DeviceDetail id={windowsDeviceId} initialTab="health" onClose={vi.fn()} onCase={vi.fn()}/>); await flush(); expect(within(screen.getByRole('region', { name: 'System-volume capacity policy' })).getByText('Not configured')).toBeVisible(); expect(screen.queryByRole('spinbutton')).toBeNull(); expect(within(screen.getByRole('region', { name: 'System volume' })).getByText('61.0 %')).toBeVisible(); expect(vi.mocked(request).mock.calls.every(([path]) => [`/devices/${windowsDeviceId}`, `/devices/${windowsDeviceId}/windows-inventory`, `/devices/${windowsDeviceId}/windows-contact`, `/devices/${windowsDeviceId}/windows-capacity`, `/devices/${windowsDeviceId}/windows-resource/cpu`, `/devices/${windowsDeviceId}/windows-resource/memory`, `/devices/${windowsDeviceId}/windows-services/complete`].includes(path))).toBe(true); expect(mutateRaw).not.toHaveBeenCalled(); fireEvent.click(screen.getByRole('button', { name: 'Inspect storage' })); expect(screen.queryByText('System-volume capacity policy')).toBeNull(); });
    it.each([{ loginMode: 'named' as const, hasExplicitMetadata: true }, { loginMode: 'shared' as const, hasExplicitMetadata: false }])('requires explicit shared admin metadata %j', async access => { setup(); vi.mocked(useOperator).mockReturnValue({ ...operator, ...access }); render(<DeviceDetail id={windowsDeviceId} initialTab="health" onClose={vi.fn()} onCase={vi.fn()}/>); await flush(); openHealthEditor('System drive', false); expect(screen.getByRole('checkbox', { name: 'Enable system-volume capacity policy' })).toBeDisabled(); expect(mutateRaw).not.toHaveBeenCalled(); });
    it('never requests capacity policy on Overview', async () => { setup(); render(<DeviceDetail id={windowsDeviceId} onClose={vi.fn()} onCase={vi.fn()}/>); await flush(); expect(vi.mocked(request).mock.calls.some(([path]) => path.endsWith('/windows-capacity'))).toBe(false); });
    it('separates a default-off policy, manager failure, missing authority and another service source', async () => {
        setup();
        const original = vi.mocked(request).getMockImplementation()!;
        vi.mocked(request).mockImplementation((...args) => {
            const [path] = args;
            if (path.endsWith('/windows-capacity')) return Promise.reject(new APIError('private diagnostic', 503));
            if (path.endsWith('/windows-resource/memory')) return Promise.reject(new APIError('private diagnostic', 404));
            if (path.endsWith('/windows-services/complete')) return Promise.reject(new APIError('private diagnostic', 409, 'windows_service_source_conflict'));
            return original(...args);
        });
        render(<DeviceDetail id={windowsDeviceId} initialTab="health" onClose={vi.fn()} onCase={vi.fn()}/>); await flush();
        expect(within(screen.getByRole('region', { name: 'CPU percentage policy' })).getByText('Not configured')).toBeVisible();
        expect(within(screen.getByRole('region', { name: 'System-volume capacity policy' })).getByText('Policy unavailable')).toBeVisible();
        expect(within(screen.getByRole('region', { name: 'Physical RAM percentage policy' })).getByText('Device access unverified')).toBeVisible();
        expect(within(screen.getByRole('region', { name: 'Complete-generation service checks' })).getByText('Uses another source')).toBeVisible();
        expect(screen.getAllByRole('button', { name: 'Refresh status' })).toHaveLength(1);
        expect(screen.queryByRole('spinbutton')).toBeNull();
        expect(document.body).not.toHaveTextContent('private diagnostic');
        expect(mutateRaw).not.toHaveBeenCalled();
    });
});

describe('independent CPU and physical RAM policies in the real Windows Health composition', () => {
    const title = (metric: 'cpu' | 'memory') => metric === 'cpu' ? 'CPU percentage policy' : 'Physical RAM percentage policy';
    const panel = (metric: 'cpu' | 'memory') => openHealthEditor(metric === 'cpu' ? 'CPU' : 'RAM');
    const edit = (metric: 'cpu' | 'memory', threshold = '97') => {
        const region = panel(metric);
        fireEvent.click(region.getByRole('checkbox'));
        fireEvent.change(region.getByRole('spinbutton'), { target: { value: threshold } });
    };
    function setup(disk = windowsCapacityView(), cpu = windowsResourceView('cpu'), memory = windowsResourceView('memory')) {
        vi.mocked(request).mockImplementation(async path => path === `/devices/${windowsDeviceId}` ? windowsCapacityDevice() : path.endsWith('/windows-inventory') ? windowsView() : path.endsWith('/windows-contact') ? windowsContactView() : path.endsWith('/windows-capacity') ? disk : path.endsWith('/windows-resource/cpu') ? cpu : path.endsWith('/windows-resource/memory') ? memory : path.endsWith('/windows-services/complete') ? Promise.reject(new APIError('This policy uses another explicit source version.', 409)) : Promise.reject(new Error('Unexpected fixture request')));
    }
    const renderHealth = () => render(<DeviceDetail id={windowsDeviceId} initialTab="health" onClose={vi.fn()} onCase={vi.fn()}/>);
    it('never inherits an enabled disk policy or its threshold, revision or history', async () => {
        const disk = windowsCapacityView('pressure'); disk.policy.thresholdPercent = 94; disk.incidents[0].thresholdPercent = 94; disk.incidents[0].lastHighObservation.value = 94;
        setup(disk); renderHealth(); await flush();
        expect(screen.getByText('Capacity pressure · incident open')).toBeVisible();
        for (const metric of ['cpu', 'memory'] as const) {
            expect(panel(metric).getByText('Policy disabled')).toBeVisible();
            expect(panel(metric).queryByText('wcapacity_0000000000000001')).toBeNull();
            expect(panel(metric).getByRole('checkbox')).not.toBeChecked();
            expect(panel(metric).getByRole('spinbutton')).toHaveValue(90);
        }
        expect(mutateRaw).not.toHaveBeenCalled();
    });
    it('preserves separate dirty drafts through a real passive metadata refresh', async () => {
        setup(); renderHealth(); await flush(); edit('cpu', '97'); edit('memory', '96');
        await advance(15000); await flush();
        for (const [metric, threshold] of [['cpu', 97], ['memory', 96]] as const) {
            expect(panel(metric).getByRole('checkbox')).toBeChecked();
            expect(panel(metric).getByRole('spinbutton')).toHaveValue(threshold);
            expect(panel(metric).getByRole('button', { name: `Save ${metric === 'cpu' ? 'CPU' : 'RAM'} policy` })).toBeEnabled();
        }
        expect(mutateRaw).not.toHaveBeenCalled();
    });
    it('saves only CPU while keeping a separate unsaved RAM draft', async () => {
        setup(); renderHealth(); await flush(); edit('cpu', '97'); edit('memory', '96');
        const cpu = windowsResourceView('cpu', 'unknown'); cpu.policy = { enabled: true, thresholdPercent: 97, revision: 1 };
        setup(windowsCapacityView(), cpu); vi.mocked(mutateRaw).mockResolvedValue(cpu);
        fireEvent.click(panel('cpu').getByRole('button', { name: 'Save CPU policy' })); await flush();
        expect(mutateRaw).toHaveBeenCalledOnce();
        expect(vi.mocked(mutateRaw).mock.calls[0].slice(0, 2)).toEqual([`/devices/${windowsDeviceId}/windows-resource/cpu/policy`, '{"enabled":true,"thresholdPercent":97,"expectedRevision":0}']);
        expect(panel('cpu').getByText('Current saved policy confirmed.')).toBeVisible();
        expect(panel('memory').getByRole('spinbutton')).toHaveValue(96);
        expect(panel('memory').getByRole('button', { name: 'Save RAM policy' })).toBeEnabled();
        expect(panel('memory').getByText('Policy disabled')).toBeVisible();
    });
    it('a newer CPU policy revision invalidates only its own draft', async () => {
        setup(); renderHealth(); await flush(); edit('cpu', '97'); edit('memory', '96');
        const cpu = windowsResourceView('cpu'); cpu.policy = { enabled: false, thresholdPercent: 95, revision: 1 };
        setup(windowsCapacityView(), cpu);
        fireEvent.click(screen.getByRole('button', { name: 'Refresh device metadata' })); await flush();
        expect(panel('cpu').getByRole('checkbox')).not.toBeChecked(); expect(panel('cpu').getByRole('spinbutton')).toHaveValue(95);
        expect(panel('cpu').getByText(/Policy changed or the save conflicted/)).toBeVisible();
        expect(panel('memory').getByRole('checkbox')).toBeChecked(); expect(panel('memory').getByRole('spinbutton')).toHaveValue(96);
        expect(mutateRaw).not.toHaveBeenCalled();
    });
    it('scopes identical incident IDs and different clock watermarks by metric', async () => {
        const cpu = windowsResourceView('cpu', 'pressure'), memory = windowsResourceView('memory', 'pressure'); cpu.serverNow = '2026-10-07T12:00:11Z';
        setup(windowsCapacityView(), cpu, memory); renderHealth(); await flush();
        expect(panel('cpu').getByText('CPU pressure · incident open')).toBeVisible();
        expect(panel('memory').getByText('RAM pressure · incident open')).toBeVisible();
        expect(panel('cpu').getByText('wcapacity_0000000000000001')).toBeVisible(); expect(panel('memory').getByText('wcapacity_0000000000000001')).toBeVisible();
    });
    it('clears both drafts and aborts all policy reads when leaving Health, then reads fresh on return', async () => {
        setup(); renderHealth(); await flush(); edit('cpu'); edit('memory');
        vi.mocked(request).mockReturnValue(new Promise(() => {}));
        const beforeRefresh = vi.mocked(request).mock.calls.length;
        fireEvent.click(screen.getByRole('button', { name: 'Refresh status' }));
        const signals = vi.mocked(request).mock.calls.slice(beforeRefresh)
            .filter(([path]) => path.endsWith('/windows-resource/cpu') || path.endsWith('/windows-resource/memory'))
            .map(([, options]) => options?.signal);
        expect(signals).toHaveLength(2);
        fireEvent.click(screen.getByRole('button', { name: 'Inspect storage' }));
        expect(signals.every(signal => signal?.aborted)).toBe(true);
        expect(screen.queryByRole('region', { name: title('cpu') })).toBeNull(); expect(screen.queryByRole('region', { name: title('memory') })).toBeNull();
        setup(); fireEvent.click(screen.getByRole('tab', { name: 'Health' })); await flush();
        expect(panel('cpu').getByRole('checkbox')).not.toBeChecked(); expect(panel('memory').getByRole('checkbox')).not.toBeChecked();
        expect(mutateRaw).not.toHaveBeenCalled();
    });
    it.each(['overview', 'details', 'inventory', 'logs'] as const)('does not fetch CPU/RAM policies on %s', async tab => {
        setup(); const view = render(<DeviceDetail id={windowsDeviceId} onClose={vi.fn()} onCase={vi.fn()}/>); await flush();
        if (tab !== 'overview') { const label = tab === 'details' ? 'Device profile' : tab === 'inventory' ? 'Inventory' : 'Logs'; fireEvent.click(screen.getByRole('tab', { name: label })); await flush(); }
        expect(vi.mocked(request).mock.calls.some(([path]) => path.includes('/windows-resource/'))).toBe(false); view.unmount();
    });
});

describe.each(['cpu', 'memory'] as const)('%s metric-binding and draft invalidation', metric => {
    const other = metric === 'cpu' ? 'memory' : 'cpu', name = metric === 'cpu' ? 'CPU' : 'RAM';
    const edit = async () => { vi.mocked(request).mockResolvedValue(windowsResourceView(metric)); const view = render(<BaseHarness metric={metric}/>); await flush(); fireEvent.click(screen.getByText(`${name} policy settings & limits`)); fireEvent.click(screen.getByRole('checkbox')); fireEvent.change(screen.getByRole('spinbutton'), { target: { value: '97' } }); return view; };
    it.each(['disk', 'other', 'missing'] as const)('rejects a %s response without revealing history or allowing Save', async kind => {
        const value: Record<string, unknown> = kind === 'disk' ? { ...windowsCapacityView('pressure') } : { ...windowsResourceView(other, 'pressure') }; if (kind === 'missing') delete value.metric;
        vi.mocked(request).mockResolvedValue(value); render(<BaseHarness metric={metric}/>); await flush();
        expect(history()).toBeNull(); expect(screen.getByText('Unknown')).toBeVisible(); expect(screen.getByRole('checkbox')).toBeDisabled();
        expect(vi.mocked(request).mock.calls[0][2]).toBe(128 * 1024);
    });
    it('does not install an unexpected metric from POST or treat a stale GET as save confirmation', async () => {
        await edit(); const reply = windowsResourceView(other, 'unknown'); reply.policy = { enabled: true, thresholdPercent: 97, revision: 1 }; vi.mocked(mutateRaw).mockResolvedValue(reply);
        fireEvent.click(screen.getByRole('button', { name: `Save ${name} policy` })); await flush();
        expect(screen.queryByText('Current saved policy confirmed.')).toBeNull(); expect(screen.getByText(/Save outcome is uncertain/)).toBeVisible();
        expect(screen.getByRole('checkbox')).not.toBeChecked(); expect(screen.getByRole('spinbutton')).not.toHaveValue(97);
        expect(screen.getByRole('button', { name: `Save ${name} policy` })).toBeDisabled(); expect(mutateRaw).toHaveBeenCalledOnce();
    });
    it('rejects a late old-metric response after switching resource identity', async () => {
        let finish!: (v: WindowsPercentageView) => void; vi.mocked(request).mockReturnValueOnce(new Promise(resolve => { finish = resolve; }));
        const view = render(<BaseHarness metric={metric}/>); const signal = vi.mocked(request).mock.calls[0][1]?.signal;
        vi.mocked(request).mockResolvedValue(windowsResourceView(other)); view.rerender(<BaseHarness metric={other}/>); await flush(); await act(async () => finish(windowsResourceView(metric, 'pressure')));
        expect(signal?.aborted).toBe(true); expect(history()).toBeNull(); expect(screen.getByText('Policy disabled')).toBeVisible(); expect(screen.getByRole('spinbutton')).toHaveValue(90);
    });
    it.each(['invalid-response', 'metadata-loss', 'session-change', 'blur', 'hashchange', 'pagehide', 'logout'] as const)('invalidates a dirty draft on %s', async reason => {
        const view = await edit();
        if (reason === 'invalid-response') { vi.mocked(request).mockResolvedValueOnce(windowsResourceView(other)); fireEvent.click(screen.getByRole('button', { name: `Refresh ${name} policy` })); await flush(); }
        else if (reason === 'metadata-loss') { view.rerender(<BaseHarness metric={metric} metadataReady={false} invalidateDraft/>); await flush(); }
        else if (reason === 'session-change') { view.rerender(<BaseHarness metric={metric} session="2026-10-07T13:01:00Z"/>); await flush(); }
        else if (reason === 'logout') { act(() => { abortProtectedRequests(); window.dispatchEvent(new Event(AUTH_REQUIRED_EVENT)); }); }
        else act(() => window.dispatchEvent(new Event(reason)));
        expect(screen.getByRole('checkbox')).not.toBeChecked();
        if (!['session-change', 'logout'].includes(reason)) { vi.mocked(request).mockResolvedValue(windowsResourceView(metric)); view.rerender(<BaseHarness metric={metric}/>); act(() => window.dispatchEvent(new Event('focus'))); fireEvent.click(screen.getByRole('button', { name: `Refresh ${name} policy` })); await flush(); expect(screen.getByRole('spinbutton')).toHaveValue(90); }
        expect(mutateRaw).not.toHaveBeenCalled();
    });
});
