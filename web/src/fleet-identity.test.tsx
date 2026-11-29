import { useState } from 'react';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { abortProtectedRequests, AUTH_REQUIRED_EVENT } from './api';
import { DeviceTable } from './components';
import { FleetIdentityNotice } from './fleet-identity';
import { useFleetIdentity } from './fleet-identity-resource';
import { FLEET_IDENTITIES_BYTES, fleetIdentityProjection, validFleetIdentityView } from './fleet-identity-types';
import type { FleetIdentityView } from './fleet-identity-types';
import { emptyEndpointView, endpointComplete, endpointDevice, endpointFailed, endpointView } from './endpoint-identity-fixtures';
import { setLocale } from './i18n';
import type { Device } from './types';
import { defaultFilters, filterDevices, fullDate } from './utils';
const response = (v: unknown, status = 200) => new Response(JSON.stringify(v), { status });
const fleet = (): FleetIdentityView => ({ schemaVersion: 'tracebolt.fleet-endpoint-identity.v1', serverNow: endpointView().serverNow, items: [endpointView()] });
function device(id = endpointDevice): Device {
 const metric = { value: null, unit: '%', quality: 'unknown' as const, source: 'fixture', collectedAt: '0001-01-01T00:00:00Z' };
 return { id, name: id, platform: 'linux', os: 'Linux', source: 'lan', synthetic: false, status: 'unknown', site: '', group: 'Lab', ip: '198.51.100.250', lastSeen: '0001-01-01T00:00:00Z', agentVersion: 'fixture', cpu: metric, memory: metric, disk: metric, uptime: '', tags: [], capabilities: [], evidence: [], trend: [], caseIds: [] };
}
function Harness({ enabled = true, revision = '', onSelect = vi.fn() }: { enabled?: boolean; revision?: string; onSelect?: (d: Device) => void }) {
 const resource = useFleetIdentity(enabled, 'session-a', revision), [query, setQuery] = useState('');
 return <><input aria-label="Search" value={query} onChange={e => setQuery(e.target.value)}/><FleetIdentityNotice resource={resource}/><DeviceTable devices={filterDevices([device()], { ...defaultFilters, query }, resource.identities)} identities={resource.identities} onSelect={onSelect}/></>;
}
const refresh = () => fireEvent.click(screen.getByRole('button', { name: 'Refresh hostnames and IP addresses' }));
beforeEach(() => setLocale('en', false));
afterEach(() => { cleanup(); abortProtectedRequests(); vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });
describe('bounded fleet identity', () => {
 it('strictly validates complete batches, record bounds, unique ordered IDs and synchronized clocks', () => {
  expect(validFleetIdentityView(fleet())).toBe(true); expect(validFleetIdentityView({ ...fleet(), items: [] })).toBe(true);
  for (const bad of [{ ...fleet(), extra: true }, { ...fleet(), items: [endpointView(), endpointView()] }, { ...fleet(), serverNow: '2026-10-04T12:00:11Z' }, { ...fleet(), serverNow: '2026-02-31T12:00:00Z', items: [] }, { ...fleet(), items: Array.from({ length: 26 }, (_, i) => ({ ...endpointView(), deviceId: `agent_${String(i).padStart(32, '0')}` })) }]) expect(validFleetIdentityView(bad)).toBe(false);
  const bad = fleet(); bad.items[0].latest!.interfaces.items[1].addresses.ipv4.items[0].address = 'host.invalid'; expect(validFleetIdentityView(bad)).toBe(false);
 });
 it('keeps a healthy member when a collected sibling crosses its certificate boundary', () => {
  const value = fleet(); value.items.push({ ...emptyEndpointView('expired'), deviceId: 'agent_88888888888888888888888888888888' });
  expect(validFleetIdentityView(value)).toBe(true); const display = fleetIdentityProjection(value, 0); expect(display.get(endpointDevice)?.hostname).toBe('fixture-linux'); expect(display.get(value.items[1].deviceId)?.status).toBe('expired'); expect(display.get(value.items[1].deviceId)?.addresses).toEqual([]);
  value.items[1].latest = endpointView().latest; expect(validFleetIdentityView(value)).toBe(false);
 });
 it('searches all scoped addresses and sorts by reported hostname without modifying Device or trusting a LAN peer IP', () => {
  const source = device(), before = JSON.stringify(source), display = fleetIdentityProjection(fleet(), 0), other = { ...device('agent_zz'), name: 'bbb' };
  for (const query of ['fixture-linux', 'fe80::19', source.id]) expect(filterDevices([source], { ...defaultFilters, query }, display)).toEqual([source]);
  expect(filterDevices([source], { ...defaultFilters, query: source.ip! }, display)).toEqual([]);
  expect(filterDevices([source, other], { ...defaultFilters, sort: 'name' }, display).map(d => d.id)).toEqual([other.id, source.id]); expect(JSON.stringify(source)).toBe(before);
  expect(fleetIdentityProjection(fleet(), 121000).get(source.id)?.status).toBe('stale'); expect(filterDevices([source], { ...defaultFilters, query: 'fixture-linux' }, fleetIdentityProjection(fleet(), 86400000))).toEqual([]);
 });
 it('keeps endpoint hostname and IP metadata separate from an unknown observed platform', () => {
  const source: Device = { ...device(), platform: 'unknown', os: 'Awaiting agent' }, identities = fleetIdentityProjection(fleet(), 0);
  expect(filterDevices([source], { ...defaultFilters, query: 'fixture-linux', platform: 'linux' }, identities)).toEqual([]);
  expect(filterDevices([source], { ...defaultFilters, query: 'fixture-linux', platform: 'unknown' }, identities)).toEqual([source]);
  expect(filterDevices([source], { ...defaultFilters, platform: 'all' }, identities)).toEqual([source]);
  expect(source.platform).toBe('unknown');
 });
 it('makes one protected batch request, shows primary hostname and scoped multiple addresses, and selects the original stable Device', async () => {
  const fetch = vi.fn().mockResolvedValue(response(fleet())), onSelect = vi.fn(); vi.stubGlobal('fetch', fetch); render(<Harness onSelect={onSelect}/>); await screen.findByText('fixture-linux');
  expect(fetch).toHaveBeenCalledTimes(1); expect(fetch.mock.calls[0][0]).toBe('/api/fleet/identities'); expect(fetch.mock.calls[0][1]).toMatchObject({ credentials: 'same-origin', headers: { Accept: 'application/json' } }); expect(fetch.mock.calls[0][1].method).toBeUndefined(); expect(fetch.mock.calls[0][1].body).toBeUndefined();
  const row = screen.getAllByRole('row')[1]; for (const text of ['192.0.2.19', '+4 more IPs']) expect(within(row).getByText(text)).toBeVisible();
  expect(within(row).queryByText(/^Device ID /)).not.toBeInTheDocument();
  expect(within(row).getByText(`ID: ${endpointDevice}`)).not.toBeVisible(); const disclosure = row.querySelector('details')!; disclosure.open = true; fireEvent(disclosure, new Event('toggle')); await screen.findByText('2001:db8::19'); expect(within(row).getByText(`ID: ${endpointDevice}`)).toBeVisible(); expect(within(row).getByText('eth0 · link-local')).toBeVisible(); expect(within(row).queryByText('198.51.100.250')).not.toBeInTheDocument(); expect(within(row).queryByRole('link')).not.toBeInTheDocument();
  fireEvent.click(within(row).getByRole('button', { name: 'Open details: fixture-linux' })); expect(onSelect).toHaveBeenCalledWith(device()); fireEvent.change(screen.getByLabelText('Search'), { target: { value: 'fe80::19' } }); expect(screen.getAllByRole('row')).toHaveLength(2); expect(fetch).toHaveBeenCalledTimes(1);
 });
 it('shows distinct manager device references for unavailable hostnames and keeps them when filtering', () => {
  const suffix = '01234567';
  const first = device(`agent_${'a'.repeat(24)}${suffix}`);
  const second = device(`agent_${'b'.repeat(24)}${suffix}`);
  const devices = [first, second], onSelect = vi.fn();
  const { rerender } = render(<DeviceTable devices={devices} allDevices={devices} compactRows onSelect={onSelect}/>);

  for (const prefix of ['a', 'b']) {
   const reference = `Device ID …${prefix}${suffix}`;
   const row = screen.getByText(reference).closest('tr')!;
   expect(within(row).getByText(reference)).toBeVisible();
   expect(within(row).getByText('Hostname unavailable')).toBeVisible();
   expect(within(row).getByText('IP addresses unavailable')).toBeVisible();
   expect(within(row).getByRole('button', { name: `Open details: ${reference}` })).toBeVisible();
  }
  expect(screen.queryByText('198.51.100.250')).not.toBeInTheDocument();
  expect(screen.getByText(`ID: ${second.id}`)).not.toBeVisible();

  rerender(<DeviceTable devices={[second]} allDevices={devices} compactRows onSelect={onSelect}/>);
  expect(screen.queryByText(`Device ID …a${suffix}`)).not.toBeInTheDocument();
  expect(screen.getByText(`Device ID …b${suffix}`)).toBeVisible();
  fireEvent.click(screen.getByRole('button', { name: `Open details: Device ID …b${suffix}` }));
  expect(onSelect).toHaveBeenCalledExactlyOnceWith(second);
 });
 it('distinguishes duplicate reported hostnames while preserving recorded report time and exact row routing', () => {
  const suffix = '01234567';
  const first = { ...device(`agent_${'a'.repeat(24)}${suffix}`), lastSeen: '2026-10-04T11:59:01Z' };
  const second = { ...device(`agent_${'b'.repeat(24)}${suffix}`), lastSeen: '2026-10-04T11:59:02Z' };
  const unique = device();
  const devices = [first, second, unique];
  const value = fleet();
  value.items = devices.map((entry, index) => {
   const item = endpointView();
   item.deviceId = entry.id;
   item.latest!.reportedHostname.value = ['Fixture-Shared', 'fixture-shared', 'fixture-linux'][index];
   return item;
  }).sort((a, b) => a.deviceId.localeCompare(b.deviceId, 'en'));
  expect(validFleetIdentityView(value)).toBe(true);
  const identities = fleetIdentityProjection(value, 0), onSelect = vi.fn();
  const { rerender } = render(<DeviceTable devices={devices} allDevices={devices} identities={identities} onSelect={onSelect}/>);
  expect(screen.getByRole('columnheader', { name: 'Last report' })).toBeVisible();

  for (const [entry, hostname, prefix] of [[first, 'Fixture-Shared', 'a'], [second, 'fixture-shared', 'b']] as const) {
   const reference = `Device ID …${prefix}${suffix}`;
   const row = screen.getByText(reference).closest('tr')!;
   expect(within(row).getByText(hostname)).toBeVisible();
   expect(within(row).getByText('192.0.2.19')).toBeVisible();
   expect(within(row).getByText(fullDate(entry.lastSeen))).toHaveAttribute('datetime', entry.lastSeen);
   expect(within(row).getByRole('button', { name: `Open details: ${hostname} · ${reference}` })).toBeVisible();
  }
  const uniqueRow = screen.getByText('fixture-linux').closest('tr')!;
  expect(within(uniqueRow).queryByText(/^Device ID /)).not.toBeInTheDocument();
  expect(within(uniqueRow).getByRole('button', { name: 'Open details: fixture-linux' })).toBeVisible();

  const filtered = filterDevices(devices, { ...defaultFilters, query: second.id }, identities);
  rerender(<DeviceTable devices={filtered} allDevices={devices} compactRows identities={identities} onSelect={onSelect}/>);
  const row = screen.getByText(`Device ID …b${suffix}`).closest('tr')!;
  expect(row.querySelector('.device-row-report .sr-only')).toBeNull();
  expect(row.querySelector('.device-row-report')).toHaveTextContent(`Last report ${fullDate(second.lastSeen)}`);
  fireEvent.click(within(row).getByRole('button', { name: `Open details: fixture-shared · Device ID …b${suffix}` }));
  expect(onSelect).toHaveBeenCalledExactlyOnceWith(second);
 });
 it('renders hostile text inertly and distinguishes missing hostname, partial addresses, denied reads and successful emptiness', async () => {
  const value = fleet(); value.items[0].latest!.reportedHostname.value = '<img src=x onerror=alert(1)>'; const fetch = vi.fn().mockResolvedValue(response(value)); vi.stubGlobal('fetch', fetch); const { container } = render(<Harness/>); await screen.findByText('<img src=x onerror=alert(1)>'); expect(container.querySelector('img')).toBeNull();
  value.items[0].latest!.reportedHostname = { coverage: 'failed', reason: 'permission_denied', value: null }; value.items[0].latest!.interfaces.meta = { ...endpointComplete(2), coverage: 'partial', reason: 'address_unavailable' }; value.items[0].latest!.interfaces.items[1].addresses.ipv6 = { meta: endpointFailed(), items: [] };
  fetch.mockResolvedValue(response(value)); refresh(); await screen.findByText('Permission denied'); expect(screen.getByText('192.0.2.19')).toBeVisible(); expect(screen.getByText('Partially collected')).toBeVisible();
  value.items[0].latest!.interfaces = { meta: endpointComplete(0), items: [] }; fetch.mockResolvedValue(response(value)); refresh(); await screen.findByText('No IP addresses reported');
  value.items[0].latest!.interfaces = { meta: endpointFailed('read_failed'), items: [] }; fetch.mockResolvedValue(response(value)); refresh(); await screen.findByText('IP addresses unavailable · Collection failed');
 });
 it.each(['not_collected', 'revoked', 'expired', 'unknown'] as const)('shows %s without guessed or last-good identity', async status => {
  const value = fleet(); value.items = [emptyEndpointView(status)]; vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response(value))); render(<Harness/>); await waitFor(() => expect(screen.getByRole('button', { name: 'Refresh hostnames and IP addresses' })).toBeEnabled());
  expect(screen.getByText('Hostname unavailable')).toBeVisible(); expect(screen.getByText(`Device ID …${endpointDevice.slice(-8)}`)).toBeVisible(); expect(screen.queryByText('fixture-linux')).not.toBeInTheDocument(); expect(screen.queryByText('198.51.100.250')).not.toBeInTheDocument(); expect(screen.getByText(`${status === 'not_collected' ? 'Not collected' : status[0].toUpperCase() + status.slice(1)}`)).toBeVisible();
 });
 it('requests nothing when disabled and one bounded batch for 25 records', async () => {
  const value = fleet(); value.items = Array.from({ length: 25 }, (_, i) => ({ ...endpointView(), deviceId: `agent_${String(i).padStart(32, '0')}` })); const fetch = vi.fn().mockResolvedValue(response(value)); vi.stubGlobal('fetch', fetch); const { rerender } = render(<Harness enabled={false}/>); expect(fetch).not.toHaveBeenCalled(); rerender(<Harness/>); await waitFor(() => expect(fetch).toHaveBeenCalledTimes(1)); await waitFor(() => expect(screen.getByRole('button', { name: 'Refresh hostnames and IP addresses' })).toBeEnabled()); expect(screen.queryByRole('alert')).not.toBeInTheDocument();
 });
 it('clears failed refresh and delayed data on session loss', async () => {
  let finish!: (v: Response) => void; const fetch = vi.fn().mockResolvedValueOnce(response(fleet())).mockResolvedValueOnce(response({}, 503)).mockImplementationOnce(() => new Promise(resolve => { finish = resolve; })); vi.stubGlobal('fetch', fetch); render(<Harness/>); await screen.findByText('fixture-linux'); refresh(); expect(screen.queryByText('fixture-linux')).not.toBeInTheDocument(); await screen.findByRole('alert'); refresh(); await waitFor(() => expect(finish).toBeDefined()); act(() => { abortProtectedRequests(); window.dispatchEvent(new Event(AUTH_REQUIRED_EVENT)); }); await act(async () => finish(response(fleet()))); expect(screen.queryByText('fixture-linux')).not.toBeInTheDocument(); expect(screen.getByRole('alert')).toHaveTextContent('Session ended'); act(() => window.dispatchEvent(new Event('focus'))); expect(fetch).toHaveBeenCalledTimes(3);
 });
 it('suspends on blur, reads freshly on focus, and ignores responses from an older route', async () => {
  const fetch = vi.fn().mockImplementation(() => Promise.resolve(response(fleet()))); vi.stubGlobal('fetch', fetch); const { rerender } = render(<Harness/>); await screen.findByText('fixture-linux'); act(() => window.dispatchEvent(new Event('blur'))); expect(screen.queryByText('fixture-linux')).not.toBeInTheDocument(); act(() => window.dispatchEvent(new Event('focus'))); await screen.findByText('fixture-linux'); expect(fetch).toHaveBeenCalledTimes(2);
  let finish!: (v: Response) => void; fetch.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; })); refresh(); await waitFor(() => expect(finish).toBeDefined()); rerender(<Harness enabled={false} revision="details"/>); await act(async () => finish(response(fleet()))); expect(screen.queryByText('fixture-linux')).not.toBeInTheDocument(); rerender(<Harness revision="devices"/>); await screen.findByText('fixture-linux'); expect(fetch).toHaveBeenCalledTimes(4);
 });
 it('rejects oversized bytes and invalid batches without visible values', async () => {
  let canceled = false; const stream = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode(' '.repeat(FLEET_IDENTITIES_BYTES + 1))); }, cancel() { canceled = true; } }); const fetch = vi.fn().mockResolvedValueOnce(new Response(stream)).mockResolvedValueOnce(response({ ...fleet(), items: [endpointView(), endpointView()] })); vi.stubGlobal('fetch', fetch); render(<Harness/>); await screen.findByRole('alert'); expect(canceled).toBe(true); refresh(); await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Invalid identity data')); expect(screen.queryByText('fixture-linux')).not.toBeInTheDocument();
 });
 it('locks after real HTTP 401 and cannot restore on focus', async () => {
  const fetch = vi.fn().mockResolvedValue(response({}, 401)); vi.stubGlobal('fetch', fetch); render(<Harness/>); await screen.findByRole('alert'); expect(screen.getByRole('button', { name: 'Refresh hostnames and IP addresses' })).toBeDisabled(); act(() => window.dispatchEvent(new Event('focus'))); expect(fetch).toHaveBeenCalledTimes(1);
 });
 it('ages and expires original metadata while idle', async () => {
  vi.useFakeTimers(); const value = fleet(); value.serverNow = value.items[0].serverNow = '2026-10-05T11:59:59Z'; value.items[0].status = 'stale'; vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response(value))); render(<Harness/>); await act(async () => { await vi.advanceTimersByTimeAsync(0); }); expect(screen.getByText('fixture-linux')).toBeVisible(); expect(screen.getByText('Stale')).toBeVisible(); await act(async () => { await vi.advanceTimersByTimeAsync(1100); }); expect(screen.queryByText('fixture-linux')).not.toBeInTheDocument(); expect(screen.queryByText('192.0.2.19')).not.toBeInTheDocument(); expect(screen.getByText('Expired')).toBeVisible();
 });
 it('retries only exact storage_busy once within its original deadline', async () => {
  vi.useFakeTimers(); const fetch = vi.fn().mockResolvedValueOnce(response({ error: { code: 'storage_busy' } }, 429)).mockResolvedValueOnce(response(fleet())); vi.stubGlobal('fetch', fetch); render(<Harness/>);
  await act(async () => { await vi.advanceTimersByTimeAsync(0); }); expect(fetch).toHaveBeenCalledTimes(1); await act(async () => { await vi.advanceTimersByTimeAsync(2001); }); expect(fetch).toHaveBeenCalledTimes(2); expect(screen.getByText('fixture-linux')).toBeVisible();
 });
 it('drops stalled reads at ten seconds and rejects an unreliable clock anchor', async () => {
  vi.useFakeTimers(); const fetch = vi.fn().mockImplementationOnce(() => new Promise(() => {})).mockResolvedValueOnce(response(fleet())); vi.stubGlobal('fetch', fetch); render(<Harness/>); await act(async () => { await vi.advanceTimersByTimeAsync(10001); }); expect(screen.getByRole('alert')).toHaveTextContent('timed out'); refresh(); await act(async () => { await vi.advanceTimersByTimeAsync(0); }); expect(screen.getByText('fixture-linux')).toBeVisible(); vi.setSystemTime(Date.now() + 10000); await act(async () => { await vi.advanceTimersByTimeAsync(1000); }); expect(screen.queryByText('fixture-linux')).not.toBeInTheDocument(); expect(screen.getByRole('alert')).toHaveTextContent('Time check failed');
 });

});
