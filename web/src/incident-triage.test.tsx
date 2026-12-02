import { useState } from 'react';
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { abortProtectedRequests, request } from './api';
import { setLocale } from './i18n';
import { IncidentWorkQueue } from './incident-work-queue';
import { incidentQueueRows, oldestUnseenIncident } from './incident-work-queue-model';
import { useInvestigations } from './investigations-resource';
import { validInvestigationsView } from './investigations-types';
import type { InvestigationsView } from './investigations-types';
import { completeIncidentFixture, completeIncidentNow as now } from './windows-complete-incident-inbox-fixture';

vi.mock('./api', async original => ({ ...await original<typeof import('./api')>(), request: vi.fn() }));

const linuxPath = '/investigations?scope=open&offset=0';
const windowsPath = '/fleet/windows-incidents/complete?scope=active';
const sort = '&sort=oldest-unseen';
const session = new Date(Date.parse(now) + 3600000).toISOString();
const id = 'agent_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const linux = (empty = false): InvestigationsView => ({
    schemaVersion: 'tracebolt.investigations.v1', serverNow: now, scope: 'open', offset: 0,
    total: empty ? 0 : 1, counts: { open: empty ? 0 : 1, recovered: 0, closed: 0, all: empty ? 0 : 1 },
    devices: [{ schemaVersion: 'tracebolt.health-view.v1', deviceId: id, serverNow: now, evaluatedAt: now, status: empty ? 'clear' : 'attention', maintenanceUntil: null, monitoredServices: [], incidents: [], checks: [{ key: 'offline:contact', kind: 'offline', target: 'agent', state: 'ok', observedAt: now, value: null }, { key: 'filesystem:root', kind: 'filesystem', target: '/', state: empty ? 'ok' : 'open', observedAt: now, value: empty ? 11 : 95 }] }],
    items: empty ? [] : [{ deviceId: id, incident: { id: 'health_0000000000000001', key: 'filesystem:root', kind: 'filesystem', target: '/', openedAt: now, lastObservedAt: now, acknowledgedAt: null, resolvedAt: null } }],
});
function windows(oldest = false) {
    const value = completeIncidentFixture();
    return oldest ? { ...value, ack: 'unacknowledged' as const, limit: 1 } : value;
}
function Harness({ sessionKey = session }: { sessionKey?: string }) {
    const [oldest, setOldest] = useState(false);
    const result = useInvestigations(true, sessionKey, 'cases', 'open', 0, true, oldest);
    return <IncidentWorkQueue devices={[]} sessionKey={sessionKey} linux={result} scope="active" onScope={() => {}} linuxOffset={0} onLinuxPage={() => {}} oldestUnseen={oldest} onOldestUnseen={setOldest}/>;
}
const reads = () => vi.mocked(request).mock.calls.map(([path]) => path);
const flush = () => act(async () => {});
const toggle = () => screen.getByRole('button', { name: 'Oldest unseen' });

beforeEach(() => {
    abortProtectedRequests();
    vi.useFakeTimers();
    vi.setSystemTime(now);
    setLocale('en', false);
    vi.mocked(request).mockReset();
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');
    vi.mocked(request).mockImplementation(async path => path.startsWith(windowsPath) ? windows(path.endsWith(sort)) : path.startsWith(linuxPath) ? linux(true) : null);
});
afterEach(() => { cleanup(); abortProtectedRequests(); vi.useRealTimers(); vi.restoreAllMocks(); });

it('requests exact oldest, unseen first pages without changing defaults or granting a write', async () => {
    render(<Harness/>);
    await flush();
    expect(toggle()).toHaveAttribute('aria-pressed', 'false');
    expect(reads()).toContain(linuxPath);
    expect(reads()).toContain(windowsPath + '&ack=all&offset=0&limit=25');
    expect(reads().some(path => path.includes('sort='))).toBe(false);

    fireEvent.click(toggle());
    await flush();
    expect(toggle()).toHaveAttribute('aria-pressed', 'true');
    expect(reads()).toContain(linuxPath + sort);
    expect(reads()).toContain(windowsPath + '&ack=unacknowledged&offset=0&limit=1' + sort);
    const triage = screen.getByRole('region', { name: 'Incident work queue' });
    expect(within(triage).getByRole('heading', { name: 'Oldest open, unseen incident' })).toBeVisible();
    expect(within(triage).getByRole('link', { name: /Health details/ })).toBeVisible();
    expect(within(triage).queryByRole('checkbox')).toBeNull();
    expect(within(triage).queryByRole('button', { name: /previous|next|mark seen/i })).toBeNull();
    expect(vi.mocked(request).mock.calls.some(([, options]) => options?.method === 'POST')).toBe(false);
    fireEvent.click(toggle());
    await flush();
    expect(toggle()).toHaveAttribute('aria-pressed', 'false');
    expect(within(triage).queryByRole('heading', { name: 'Oldest open, unseen incident' })).toBeNull();
});

it('ignores a local current-check filter in oldest-unseen mode and restores it without an extra read', async () => {
    render(<Harness/>);
    await flush();
    const initialReads = reads();
    const filters = () => fireEvent.click(screen.getByText('More filters', { exact: false, selector: 'summary' }));
    filters();
    fireEvent.change(screen.getByRole('combobox', { name: 'Current check' }), { target: { value: 'inactive' } });
    await flush();
    expect(reads()).toEqual(initialReads);
    const queue = screen.getByRole('region', { name: 'Incident work queue' });
    expect(within(queue).queryByRole('link', { name: /Health details/ })).toBeNull();

    fireEvent.click(toggle()); await flush();
    expect(screen.queryByRole('combobox', { name: 'Current check' })).toBeNull();
    expect(within(queue).getByRole('link', { name: /Health details/ })).toBeVisible();
    expect(reads().slice(initialReads.length).sort()).toEqual([
        linuxPath + sort, windowsPath + '&ack=unacknowledged&offset=0&limit=1' + sort,
    ].sort());

    fireEvent.click(toggle()); await flush();
    filters();
    expect(screen.getByRole('combobox', { name: 'Current check' })).toHaveValue('inactive');
    expect(within(queue).queryByRole('link', { name: /Health details/ })).toBeNull();
    const restoredReads = reads();
    fireEvent.change(screen.getByRole('combobox', { name: 'Current check' }), { target: { value: 'all' } });
    await flush();
    expect(within(queue).getByRole('link', { name: /Health details/ })).toBeVisible();
    expect(reads()).toEqual(restoredReads);
});

it('does not claim an empty queue while one source is missing, or render an old exact-query response after a session change', async () => {
    let finish: (value: unknown) => void = () => {};
    let reading = false;
    vi.mocked(request).mockImplementation((path) => {
        if (path.startsWith(windowsPath) && path.endsWith(sort)) {
            if (reading) return Promise.reject(new Error('fixture unavailable'));
            reading = true;
            return new Promise(resolve => { finish = resolve; });
        }
        return Promise.resolve(path.startsWith(windowsPath) ? windows() : path.startsWith(linuxPath) ? linux(true) : null);
    });
    const mounted = render(<Harness/>);
    await flush();
    fireEvent.click(toggle());
    await flush();
    expect(screen.getByText('Checking incident sources…')).toBeVisible();
    mounted.rerender(<Harness sessionKey={new Date(Date.parse(session) + 1000).toISOString()}/>);
    await flush();
    await act(async () => finish(windows(true)));
    expect(screen.getByText('No match in the available records. Some sources are incomplete.')).toBeVisible();
    expect(screen.queryByText('No open, unseen incident in the retained records.')).toBeNull();
    expect(within(screen.getByRole('region', { name: 'Incident work queue' })).queryByRole('link', { name: /Health details/ })).toBeNull();
});

it('merges source candidates at native timestamp precision and rejects seen Linux rows for the preset', () => {
    const source = linux();
    const w = windows();
    const tick = '2026-09-01T00:00:00';
    source.items[0].incident.openedAt = tick + '.000000002Z';
    w.items[0].openedAt = tick + '.000000001Z';
    expect(oldestUnseenIncident(incidentQueueRows(source, w))[0].source).toBe('windows-full-services');
    w.items[0].acknowledgedAt = now;
    expect(oldestUnseenIncident(incidentQueueRows(source, w))[0].source).toBe('linux-health');
    source.items[0].incident.acknowledgedAt = now;
    expect(oldestUnseenIncident(incidentQueueRows(source, w))).toEqual([]);
    expect(validInvestigationsView(source, 'open', 0)).toBe(true);
    expect(validInvestigationsView(source, 'open', 0, true)).toBe(false);
});
