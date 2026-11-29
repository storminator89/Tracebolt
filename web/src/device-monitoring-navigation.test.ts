import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DeviceDetail } from './details';
import type { Device } from './types';

const state = vi.hoisted(() => ({
    locale: 'en' as 'en' | 'de',
    device: null as Device | null,
    operator: { mode: 'lan', authenticated: true, expiresAt: '2026-10-07T21:00:00Z' },
    accessEnded: false,
}));
vi.mock('./i18n', async original => ({ ...await original<typeof import('./i18n')>(), useLocale: () => [state.locale, vi.fn()] as const }));
vi.mock('./auth', async original => ({ ...await original<typeof import('./auth')>(), useOperator: () => state.operator }));
vi.mock('./device-metadata-resource', () => ({ useDeviceMetadata: () => ({ device: state.device, snapshot: null, metadataElapsed: 0, refreshing: false, accessEnded: state.accessEnded, error: '', automaticState: 'off', refresh: vi.fn() }) }));
vi.mock('./endpoint-identity-resource', () => ({ useEndpointIdentity: () => ({ snapshot: null, view: null, error: null, loading: true }) }));
vi.mock('./windows-inventory-resource', () => ({ useWindowsInventory: () => ({ snapshot: null, view: null, error: null, loading: true }) }));
vi.mock('./device-essentials', () => ({ DeviceEssentials: () => null, DeviceObservationNotes: () => null }));
vi.mock('./windows-inventory', () => ({ WindowsDeviceOverview: () => null, WindowsInventoryWorkspace: () => null, WindowsObservationNotes: () => null }));
vi.mock('./endpoint-identity', () => ({ EndpointHostnameStatus: () => null, EndpointIdentityPanel: () => null }));

const id = 'agent_monitor_fixture';
function device(patch: Partial<Device> = {}): Device {
    const metric = { value: null, unit: '%', quality: 'unknown' as const, source: '', collectedAt: '2026-10-07T20:00:00Z' };
    return { id, name: 'Fixture device', platform: 'linux', os: 'Linux fixture', site: '', group: '', ip: null, status: 'unknown', source: 'lan', synthetic: false, lastSeen: metric.collectedAt, agentVersion: '', cpu: metric, memory: metric, disk: metric, uptime: '', tags: [], capabilities: [], evidence: [], trend: [], caseIds: [], ...patch };
}
function page(patch: Partial<Device> = {}) {
    state.device = device(patch);
    return renderToStaticMarkup(createElement(DeviceDetail, { id, onClose: vi.fn(), onCase: vi.fn() }));
}

beforeEach(() => {
    state.locale = 'en'; state.device = device(); state.accessEnded = false;
    state.operator = { mode: 'lan', authenticated: true, expiresAt: '2026-10-07T21:00:00Z' };
    vi.stubGlobal('fetch', vi.fn(() => { throw new Error('Navigation must not send requests.'); }));
});
afterEach(() => { expect(fetch).not.toHaveBeenCalled(); vi.unstubAllGlobals(); });

describe('direct device monitoring navigation', () => {
    it('offers an existing Health tab and direct process-watch shortcut on Linux', () => {
        const html = page();
        expect(html).toContain('id="tab-health"');
        expect(html).toContain('Process watches');
        expect(html).not.toContain('id="tab-cves"');
    });
    it('translates the process-watch shortcut', () => {
        state.locale = 'de';
        expect(page()).toContain('Prozessüberwachung');
    });
    it('offers Health without Linux process navigation on Windows', () => {
        const html = page({ platform: 'windows' });
        expect(html).toContain('id="tab-health"');
        expect(html).not.toContain('Process watches');
    });
    it.each(['macos', 'unknown'] as const)('does not invent monitoring support for %s', platform => {
        expect(page({ platform })).not.toContain('device-quick-links');
    });
    it.each([{ synthetic: true }, { source: 'local' }, { source: 'sandbox' }, { id: 'agent_other_fixture' }] as Partial<Device>[])('does not offer monitoring outside this LAN device context: %j', patch => {
        expect(page(patch)).not.toContain('device-quick-links');
    });
    it('removes shortcuts when authentication or metadata access ends', () => {
        state.operator.authenticated = false; expect(page()).not.toContain('device-quick-links');
        state.operator.authenticated = true; state.accessEnded = true; expect(page()).not.toContain('device-quick-links');
    });
    it('does not show shortcuts in the unauthenticated local manager mode', () => {
        state.operator.mode = 'local'; expect(page()).not.toContain('device-quick-links');
    });
});
