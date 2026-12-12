import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from './App';
import { AUTH_REQUIRED_EVENT, request } from './api';
import { setLocale } from './i18n';
import type { Device, Metric, Overview } from './types';
import type { OperationalView } from './operational-types';
import { emptyEndpointView } from './endpoint-identity-fixtures';
import { windowsDevice, windowsView } from './windows-inventory-fixture';
import { macInventoryDevice } from './macos-inventory-fixture';

vi.mock('./api', async original => ({ ...await original<typeof import('./api')>(), request: vi.fn() }));
const id = `agent_${'7'.repeat(32)}`, secondID = `agent_${'8'.repeat(32)}`;
const now = '2026-10-04T00:00:10Z';
const session = { mode: 'lan', transport: 'https', insecureTestMode: false, transportWarning: null, authenticationRequired: true, authenticated: true, csrfToken: 'synthetic-session', serverNow: now, expiresAt: '2026-10-04T00:30:00Z', expiresInSeconds: 1800 };
const metric: Metric = { value: null, unit: '%', quality: 'unknown', source: 'Synthetic page fixture', collectedAt: '0001-01-01T00:00:00Z' };
function device(deviceID = id): Device {
 return { id: deviceID, name: deviceID === id ? 'Synthetic Linux fixture' : 'Synthetic second fixture', platform: 'linux', os: 'Linux fixture', site: 'Fixture', group: 'Fixture', ip: null, status: 'unknown', source: 'lan', synthetic: false, lastSeen: '0001-01-01T00:00:00Z', agentVersion: 'fixture', cpu: metric, memory: metric, disk: metric, uptime: '', tags: [], capabilities: [{ id: 'logs', name: 'Raw logs', detail: 'Not collected by this fixture.', status: 'unsupported' }], evidence: [], trend: [], caseIds: [] };
}
function operational(): OperationalView {
 return { schemaVersion: 'tracebolt.operational-view.v1', deviceId: id, status: 'not_configured', serverNow: now, receivedAt: null, sequence: null, maxAgeSeconds: 120, snapshot: null, lastGood: { volumes: null, network: null, services: null, processes: null, software: null, events: null }, assessments: { updates: { quality: 'unknown', reason: 'not_implemented' }, vulnerabilities: { quality: 'unknown', reason: 'not_implemented' } } };
}
function answer(path: string) {
 if (path === '/auth/session') return session;
 if (path === '/enrollment') return { schemaVersion: 'tracebolt.enrollment-operator.v2', serverNow: now, enabled: false, platforms: [], recordLimit: 25, items: [] };
 if (path === '/investigations?scope=open&offset=0') return { schemaVersion: 'tracebolt.investigations.v1', serverNow: now, scope: 'open', offset: 0, total: 0, counts: { open: 0, recovered: 0, closed: 0, all: 0 }, devices: [], items: [] };
 if (path === '/overview') return { product: 'Synthetic Tracebolt', mode: 'lan', generatedAt: now, stats: { totalDevices: 2, healthyDevices: 0, attentionDevices: 0, unknownDevices: 2, openCases: 0, criticalCases: 0 }, devices: [device(), device(secondID)], cases: [], activity: [] } satisfies Overview;
 if (path === `/devices/${id}/operational`) return operational();
 if (path === `/devices/${id}/inventory/endpoint-identity`) return emptyEndpointView();
 if (path === `/devices/${secondID}/inventory/endpoint-identity`) return { ...emptyEndpointView(), deviceId: secondID };
 if (path === `/devices/${id}`) return device();
 if (path === `/devices/${secondID}`) return device(secondID);
 throw new Error('Unexpected synthetic route');
}
async function navigate(path: string) {
 await act(async () => { window.history.replaceState({}, '', `/#/${path}`); window.dispatchEvent(new HashChangeEvent('hashchange')); });
}
async function open(path = `devices/${id}`, name = 'Device Synthetic Linux fixture') {
 await navigate(path);
 await act(async () => { render(<App/>); });
 // Authentication must settle before the render starts its lazy route import.
 // Await that real import; cold Vite transforms are not a DOM-readiness timeout.
 await act(async () => { await vi.dynamicImportSettled(); });
 return screen.findByRole('region', { name });
}
beforeEach(() => {
 setLocale('en', false); localStorage.clear(); sessionStorage.clear(); window.history.replaceState({}, '', '/');
 vi.mocked(request).mockReset().mockImplementation(async path => answer(path));
});
afterEach(() => { cleanup(); vi.restoreAllMocks(); });

describe('dedicated device page', () => {
 it('opens a platform section directly and leaves other sources unloaded', async () => {
  const page = await open();
  const menu = within(page).getByRole('navigation', { name: 'Device sections' });
  expect(within(menu).queryByRole('button', { name: 'Software' })).toBeNull();
  const queries = () => vi.mocked(request).mock.calls.filter(([path]) => path.endsWith('/inventory/system'));
  expect(queries()).toHaveLength(0);
  fireEvent.click(within(menu).getByRole('button', { name: 'Services' }));
  await act(async () => { await vi.dynamicImportSettled(); });
  expect(window.location.hash).toBe(`#/devices/${id}/inventory/services`);
  expect(within(menu).getByRole('tab', { name: 'Services' })).toHaveAttribute('aria-selected', 'true');
  expect(menu.querySelector('.explorer-direct')).toBeNull();
  const toggle = within(menu).getByRole('button', { name: 'Services' });
  expect(toggle).toHaveAttribute('aria-expanded', 'false');
  fireEvent.click(toggle);
  fireEvent.click(within(menu).getByRole('tab', { name: 'Connections' }));
  expect(toggle).toHaveAccessibleName('Connections');
  expect(toggle).toHaveAttribute('aria-expanded', 'false');
  expect(window.location.hash).toBe(`#/devices/${id}/inventory/sockets`);
  fireEvent.click(toggle);
  fireEvent.keyDown(document, { key: 'Escape' });
  expect(toggle).toHaveFocus();
  expect(toggle).toHaveAttribute('aria-expanded', 'false');
  expect(page).toBeInTheDocument();
  expect(vi.mocked(request).mock.calls.some(([path]) => path.endsWith('/inventory/packages'))).toBe(false);
 });
 it('keeps filters and the device set when switching between table and board', async () => {
  await navigate('devices'); render(<App/>);
  const search = await screen.findByLabelText('Search devices');
  fireEvent.click(screen.getByRole('button', { name: 'Group by status' }));
  expect(document.querySelectorAll('.inventory-board article')).toHaveLength(2);
  fireEvent.change(search, { target: { value: 'no-such-host' } });
  expect(document.querySelector('.inventory-board')).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'List' }));
  expect(search).toHaveValue('no-such-host');
  fireEvent.change(search, { target: { value: '' } });
  expect(document.querySelectorAll('.device-table tbody tr')).toHaveLength(2);
  expect(vi.mocked(request).mock.calls.filter(([path]) => path === '/overview')).toHaveLength(1);
 });
 it('keeps the first Tab on the skip link when initially opening the device list', async () => {
  await navigate('devices'); render(<App/>); await screen.findByLabelText('Search devices');
  expect(screen.getByRole('main')).not.toHaveFocus(); await userEvent.tab();
  expect(screen.getByRole('link', { name: 'Skip to content' })).toHaveFocus();
 });
 it('replaces inventory with a full-width page, compact identity/status and collapsed technical details', async () => {
  const page = await open(); expect(screen.getByRole('main')).toContainElement(page);
  expect(page).toHaveClass('device-page'); expect(screen.getByRole('main')).toHaveClass('device-main');
  expect(within(page).getByRole('region', { name: 'Resources' })).toBeVisible();
  expect(page.querySelector('.software-overview')).toBeNull(); expect(page.querySelector('.agent-certificate')).toBeNull();
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument(); expect(document.body.style.overflow).not.toBe('hidden');
  expect(within(page).getByRole('heading', { name: 'Synthetic Linux fixture', level: 1 })).toBeVisible();
  expect(within(page).getByText('Not assessed', { selector: '.status' })).toBeVisible();
  expect(within(within(page).getByRole('region', { name: 'Last report' })).getByText('No report recorded yet')).toBeVisible(); expect(page).not.toHaveTextContent('0001');
  expect(screen.queryByLabelText('Search devices')).not.toBeInTheDocument(); expect(screen.queryByRole('button', { name: 'Add device' })).not.toBeInTheDocument();
  fireEvent.click(within(page).getByRole('tab', { name: 'Device profile' }));
  const technical = within(page).getByText('Technical details').closest('details')!;
  expect(technical).not.toHaveAttribute('open'); expect(within(technical).queryByText('IP address')).not.toBeInTheDocument();
  expect(within(page).getByRole('heading', { name: 'Hostname & interface addresses' })).toBeVisible();
  fireEvent.click(within(technical).getByText('Technical details'));
  expect(technical).toHaveAttribute('open'); expect(within(technical).getByText('Device name')).toBeVisible();
  expect(within(page).getByText('Raw logs', { selector: 'strong' })).toBeVisible(); expect(within(page).getByText('Not supported', { selector: '.capability-state' })).toBeVisible();
 });
 it('returns to the inventory with one click and restores a keyboard focus target', async () => {
  const page = await open(); fireEvent.click(within(page).getByRole('button', { name: 'Back to devices' }));
  await screen.findByRole('heading', { name: 'Devices', level: 1 }); expect(window.location.hash).toBe('#/devices');
  expect(screen.queryByRole('region', { name: 'Device Synthetic Linux fixture' })).not.toBeInTheDocument();
  expect(screen.getByLabelText('Search devices')).toBeVisible(); expect(screen.getByRole('main')).toHaveFocus();
 });
 it('preserves Escape without closing the device when a keyboard-help modal owns dismissal', async () => {
  const page = await open(); fireEvent.keyDown(window, { key: '?' });
  await screen.findByRole('dialog', { name: 'Keyboard shortcuts' }); fireEvent.keyDown(document, { key: 'Escape' });
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument()); expect(page).toBeInTheDocument();
  expect(window.location.hash).toBe(`#/devices/${id}`);
  fireEvent.keyDown(document, { key: 'Escape' }); await screen.findByRole('heading', { name: 'Devices', level: 1 });
  expect(window.location.hash).toBe('#/devices');
 });
 it('aborts an inventory read on Back and discards late data after reopening from its hash', async () => {
  let finish!: (value: OperationalView) => void; let signal: AbortSignal | undefined;
  vi.mocked(request).mockImplementation(async (path, options) => path === `/devices/${id}/operational` ? new Promise<OperationalView>(resolve => { finish = resolve; signal = options?.signal as AbortSignal; }) : answer(path));
  const page = await open(); fireEvent.click(within(page).getByRole('tab', { name: 'Inventory' }));
  await act(async () => { await vi.dynamicImportSettled(); });
  fireEvent.click(screen.getByText('Legacy inventory source', { selector: 'summary' })); fireEvent.click(screen.getByRole('button', { name: 'Open bounded preview' })); await waitFor(() => expect(signal).toBeDefined());
  fireEvent.click(within(page).getByRole('button', { name: 'Back to devices' })); await screen.findByLabelText('Search devices');
  expect(signal!.aborted).toBe(true); await act(async () => finish(operational())); expect(screen.queryByText('Operational inventory')).not.toBeInTheDocument();
  await navigate(`devices/${id}`); const restored = await screen.findByRole('region', { name: 'Device Synthetic Linux fixture' });
  expect(within(restored).getByRole('tab', { name: 'Overview' })).toHaveAttribute('aria-selected', 'true');
  await navigate(`devices/${secondID}`); await screen.findByRole('region', { name: 'Device Synthetic second fixture' });
  expect(screen.queryByRole('region', { name: 'Device Synthetic Linux fixture' })).not.toBeInTheDocument();
 });
 it('conceals the entire device on pagehide and only restores after session revalidation', async () => {
  await open(); act(() => window.dispatchEvent(new Event('pagehide')));
  expect(screen.queryByRole('region', { name: 'Device Synthetic Linux fixture' })).not.toBeInTheDocument();
  const restored = new Event('pageshow'); Object.defineProperty(restored, 'persisted', { value: true }); act(() => window.dispatchEvent(restored));
  await screen.findByRole('region', { name: 'Device Synthetic Linux fixture' });
  expect(vi.mocked(request).mock.calls.filter(([path]) => path === '/auth/session')).toHaveLength(2);
  act(() => window.dispatchEvent(new Event(AUTH_REQUIRED_EVENT))); await screen.findByLabelText('Operator password');
  expect(screen.queryByRole('region', { name: 'Device Synthetic Linux fixture' })).not.toBeInTheDocument();
  expect(screen.queryByRole('tab')).not.toBeInTheDocument();
 });
 it('keeps a direct device route readable even when the separate fleet overview request fails', async () => {
  vi.mocked(request).mockImplementation(async path => { if (path === '/investigations?scope=open&offset=0') return { schemaVersion: 'tracebolt.investigations.v1', serverNow: now, scope: 'open', offset: 0, total: 0, counts: { open: 0, recovered: 0, closed: 0, all: 0 }, devices: [], items: [] };
 if (path === '/overview') throw new Error('Synthetic overview unavailable'); return answer(path); });
  const page = await open(); expect(within(page).getByRole('heading', { name: 'Synthetic Linux fixture' })).toBeVisible();
  expect(within(page).getByRole('button', { name: 'Back to devices' })).toBeEnabled();
  expect(screen.queryByText('Synthetic overview unavailable')).not.toBeInTheDocument();
 });
 it('records a Windows inventory section and restores it on reload and browser traversal', async () => {
  const title = 'Device Synthetic Windows deep link';
  vi.mocked(request).mockImplementation(async path => {
   if (path === `/devices/${id}`) return { ...windowsDevice(), name: 'Synthetic Windows deep link' };
   if (path === `/devices/${id}/windows-inventory`) return windowsView();
   return answer(path);
  });
  const route = `devices/${id}/inventory/storage`;
  const page = await open(route, title);
  expect(within(page).getByRole('tab', { name: /^Inventory$/ })).toHaveAttribute('aria-selected', 'true');
  expect(within(page).getByRole('tab', { name: /^Storage$/ })).toHaveAttribute('aria-selected', 'true');
  fireEvent.click(within(page).getByRole('tab', { name: /^Updates$/ }));
  expect(window.location.hash).toBe(`#/devices/${id}/inventory/updates`);
  const selection = (name: string) => expect(screen.getByRole('tab', { name: new RegExp(`^${name}$`) })).toHaveAttribute('aria-selected', 'true');
  selection('Updates');
  window.history.back();
  await waitFor(() => selection('Storage'));
  window.history.forward();
  await waitFor(() => selection('Updates'));
  cleanup();
  await open(`devices/${id}/inventory/updates`, title);
  selection('Updates');
 });
 it('uses only sections and tabs available on the device platform', async () => {
  const page = await open(`devices/${id}/inventory/storage`);
  expect(within(page).getByRole('tab', { name: /^Packages$/ })).toHaveAttribute('aria-selected', 'true');
  fireEvent.click(within(page).getByRole('tab', { name: /^Connections$/ }));
  expect(window.location.hash).toBe(`#/devices/${id}/inventory/sockets`);
  fireEvent.click(within(page).getByRole('tab', { name: /^Security coverage$/ }));
  expect(window.location.hash).toBe(`#/devices/${id}/security`);
  await navigate(`devices/${id}/inventory/packages`);
  await waitFor(() => expect(screen.getByRole('tab', { name: /^Packages$/ })).toHaveAttribute('aria-selected', 'true'));

  const mac = macInventoryDevice();
  vi.mocked(request).mockImplementation(async path => path === `/devices/${mac.id}` ? { ...mac, name: 'Synthetic macOS deep link' } : answer(path));
  await navigate(`devices/${mac.id}/inventory/ipv6`);
  const macPage = await screen.findByRole('region', { name: 'Device Synthetic macOS deep link' });
  await act(async () => { await vi.dynamicImportSettled(); });
  expect(within(macPage).getByRole('tab', { name: /^IPv6 interfaces$/ })).toHaveAttribute('aria-selected', 'true');
  await navigate(`devices/${mac.id}/security`);
  await waitFor(() => expect(screen.getByRole('tab', { name: /^Overview$/ })).toHaveAttribute('aria-selected', 'true'));
  expect(screen.queryByRole('tab', { name: /^Security coverage$/ })).not.toBeInTheDocument();
 });
});

it('keeps shell and loaded fleet data on ordinary menu navigation without reauth or document reload', async () => {
 await navigate('devices'); render(<App/>); await screen.findByLabelText('Search devices');
 expect(screen.getByRole('columnheader', { name: 'Overall health' })).toBeVisible();
 fireEvent.change(screen.getByLabelText('Search devices'), { target: { value: 'Synthetic' } });
 const sidebar = screen.getByRole('complementary', { name: 'Main navigation' });
 fireEvent.click(within(sidebar).getByRole('button', { name: 'Overview' })); await screen.findByRole('heading', { name: 'Overview', level: 1 });
 fireEvent.click(within(sidebar).getByRole('button', { name: /Devices/ })); await screen.findByLabelText('Search devices');
 expect(screen.getByLabelText('Search devices')).toHaveValue('Synthetic');
 expect(screen.getByRole('complementary', { name: 'Main navigation' })).toBe(sidebar);
 expect(vi.mocked(request).mock.calls.filter(([path]) => path === '/overview')).toHaveLength(1);
 expect(vi.mocked(request).mock.calls.filter(([path]) => path === '/auth/session')).toHaveLength(1);
});

it('removes duplicate overview/list explanations while retaining source details and unassessed-state labels', async () => {
 await navigate('overview'); render(<App/>); await screen.findByRole('heading', { name: 'Overview', level: 1 });
 expect(document.querySelector('.page-heading .eyebrow')).toBeNull(); expect(document.querySelector('.page-heading p')).toBeNull();
 expect(screen.queryByText('Rule-based findings. Sources included.')).not.toBeInTheDocument(); expect(screen.queryByText('Sources clearly labelled')).not.toBeInTheDocument();
 expect(await screen.findByText('No open health incidents. Device health may still be unknown.')).toBeVisible();
 const sourceDetails = document.querySelector('.device-table .fleet-identity-details')!; const sourceLabel = within(sourceDetails as HTMLElement).getByText('Reported by device · LAN agent'); expect(sourceLabel).not.toBeVisible(); fireEvent.click(within(sourceDetails as HTMLElement).getByText('More details')); expect(sourceLabel).toBeVisible(); expect(screen.getByRole('columnheader', { name: 'Overall health' })).toBeVisible();
 const sidebar = screen.getByRole('complementary', { name: 'Main navigation' }); fireEvent.click(within(sidebar).getByRole('button', { name: /Devices/ })); await screen.findByLabelText('Search devices');
 expect(document.querySelector('.page-heading .eyebrow')).toBeNull(); expect(document.querySelector('.page-heading p')).toBeNull();
 expect(screen.queryByText('Sources and data quality stay visible.')).not.toBeInTheDocument(); expect(document.querySelector('.inventory-panel .table-footer')).toHaveTextContent('2 of 2 devices');
 expect(screen.getByLabelText('Filter by operating system')).toBeVisible(); expect(screen.getByLabelText('Filter by status')).toBeVisible(); expect(screen.getByLabelText('Sort devices')).toBeVisible();
 expect(vi.mocked(request).mock.calls.filter(([path]) => path === '/overview')).toHaveLength(1);
});

it('keeps concise evidence and source context without removing uncertainty or keyboard help', async () => {
 const page = await open();
 expect(document.querySelector('.demo-banner')).toHaveTextContent('Not for production.');
 expect(document.querySelector('.demo-banner')).not.toHaveTextContent('Approved LAN agents:');
 fireEvent.click(within(page).getByRole('tab', { name: 'Device profile' }));
 expect(page.querySelector('.tab-intro')).toBeNull();
 expect(within(page).queryByRole('region', { name: 'Evidence' })).toBeNull();
 expect(page.querySelector('.provenance-notice')).toHaveTextContent('Accepted agent reports only.');
 expect(page.querySelector('.quality-explainer')).toHaveTextContent('Missing data does not mean the device is healthy.');
 expect(page.querySelector('.quality-explainer strong')).toBeNull();
 fireEvent.keyDown(window, { key: '?' });
 const help = screen.getByRole('dialog', { name: 'Keyboard shortcuts' });
 expect(within(help).getAllByRole('heading')).toHaveLength(1);
 expect(help.querySelector('.eyebrow,p')).toBeNull();
 expect(help.querySelectorAll('dt')).toHaveLength(5);
 expect(within(help).getByText('Quick access').nextElementSibling).toHaveTextContent('K');
 expect(within(help).getByText('Search devices').nextElementSibling).toHaveTextContent('/');
});
