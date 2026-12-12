import { useCallback, useEffect, useRef, useState } from 'react';
import { inventoryAge } from './complete-packages-types';
import { APIError, AUTH_REQUIRED_EVENT, getProtectedRequestEpoch, request } from './api';
import { validWindowsDeviceId, validWindowsInventoryView, WINDOWS_INVENTORY_VIEW_BYTES, windowsInventoryStatus } from './windows-inventory-types';
import type { WindowsInventoryView } from './windows-inventory-types';
export type WindowsInventoryFailure = 'invalid' | 'unavailable' | 'timeout' | 'session' | 'forbidden' | 'clock';
type Anchor = { mono: number; wall: number };
const capture = (): Anchor => ({ mono: performance.now(), wall: Date.now() });
function elapsed(anchor: Anchor): number {
    const mono = performance.now() - anchor.mono, wall = Date.now() - anchor.wall;
    return Number.isFinite(mono) && mono >= 0 && Number.isFinite(wall) && Math.abs(wall - mono) <= 1500 ? mono : Infinity;
}
/** Same-origin operator read only. Original capture time controls freshness;
 * session, navigation and visibility changes discard all private row data. */
export function useWindowsInventory(deviceId: string, enabled: boolean, sessionKey: string | null = null) {
    const key = `${deviceId}:${sessionKey ?? ''}:${enabled}`;
    const [data, setData] = useState<{ key: string; view: WindowsInventoryView; accepted: Anchor } | null>(null), [loading, setLoading] = useState(false), [error, setError] = useState<WindowsInventoryFailure | null>(null), [, tick] = useState(0);
    const alive = useRef(false), locked = useRef(false), suspended = useRef(false), epoch = useRef(0), anchor = useRef<Anchor | null>(null), latestServer = useRef<{ value: string; floor: string; accepted: Anchor } | null>(null);
    // A forbidden read can be retried explicitly after the manager grant changes.
    // Focus and timer events must not keep reissuing a refused private request.
    const forbidden = useRef(false);
    const pending = useRef<{ controller: AbortController; timeout: number; started: Anchor } | null>(null);
    const cancel = useCallback(() => { epoch.current++; pending.current?.controller.abort(); window.clearTimeout(pending.current?.timeout); pending.current = null; if (alive.current) setLoading(false); }, []);
    const clear = useCallback((failure: WindowsInventoryFailure | null = null) => { cancel(); anchor.current = null; if (alive.current) { setData(null); setError(failure); } }, [cancel]);
    const read = useCallback(async () => {
        if (!enabled || !alive.current || locked.current || suspended.current || document.visibilityState === 'hidden') return;
        forbidden.current = false;
        clear(); if (!validWindowsDeviceId(deviceId)) { setError('invalid'); return; }
        const revision = epoch.current, controller = new AbortController(), started = capture(), protectedEpoch = getProtectedRequestEpoch();
        setLoading(true); pending.current = { controller, started, timeout: window.setTimeout(() => { if (revision === epoch.current) clear('timeout'); }, 10000) };
        const active = () => {
            if (!alive.current || locked.current || suspended.current || controller.signal.aborted || revision !== epoch.current) return false;
            if (protectedEpoch !== getProtectedRequestEpoch()) { locked.current = true; clear('session'); return false; }
            if (!Number.isFinite(elapsed(started))) { clear('clock'); return false; }
            if (elapsed(started) >= 10000) { clear('timeout'); return false; }
            return true;
        };
        try {
            const response: unknown = await request(`/devices/${encodeURIComponent(deviceId)}/windows-inventory`, { signal: controller.signal }, WINDOWS_INVENTORY_VIEW_BYTES);
            if (!active()) return;
            if (!validWindowsInventoryView(response, deviceId)) { clear('invalid'); return; }
            const server = response.serverNow;
            // Keep this successful-response anchor across refresh, errors and suspension.
            // A replay or slowly advancing manager clock must not renew retained rows.
            const previous = latestServer.current;
            if (previous !== null && (inventoryAge(server, previous.value) < 0 || inventoryAge(server, previous.floor) + 1500 < elapsed(previous.accepted))) { clear('clock'); return; }
            latestServer.current = previous ? { ...previous, value: server } : { value: server, floor: server, accepted: capture() }; anchor.current = started; setData({ key, view: response, accepted: capture() });
        } catch (caught) {
            if (!active()) return;
            if (caught instanceof APIError && caught.status === 401) { locked.current = true; clear('session'); }
            else if (caught instanceof APIError && caught.status === 403) { forbidden.current = true; clear('forbidden'); }
            else clear('unavailable');
        } finally {
            if (revision === epoch.current) { window.clearTimeout(pending.current?.timeout); pending.current = null; if (alive.current) setLoading(false); }
        }
    }, [clear, deviceId, enabled, key]);
    useEffect(() => {
        alive.current = true; locked.current = false; forbidden.current = false; suspended.current = document.visibilityState === 'hidden'; latestServer.current = null; clear();
        if (!enabled) return () => { alive.current = false; clear(); };
        const lock = () => { locked.current = true; clear('session'); };
        const suspend = () => { suspended.current = true; clear(locked.current ? 'session' : forbidden.current ? 'forbidden' : null); };
        // A browser return can emit visibility, focus and pageshow together.
        // Resume once so later notifications cannot abort/restart the fresh read.
        const restore = () => { if (locked.current || !suspended.current || document.visibilityState === 'hidden') return; suspended.current = false; if (!forbidden.current) void read(); };
        const visibility = () => document.visibilityState === 'hidden' ? suspend() : restore();
        const show = (event: PageTransitionEvent) => { if (event.persisted || suspended.current) restore(); };
        window.addEventListener(AUTH_REQUIRED_EVENT, lock); window.addEventListener('pagehide', suspend); window.addEventListener('pageshow', show); window.addEventListener('blur', suspend); window.addEventListener('focus', restore); window.addEventListener('hashchange', suspend); document.addEventListener('visibilitychange', visibility);
        const clockTimer = window.setInterval(() => { const base = anchor.current ?? pending.current?.started; if (base && !Number.isFinite(elapsed(base))) { clear('clock'); return; } if (base) tick(n => n + 1); }, 1000);
        const refreshTimer = window.setInterval(() => { if (!pending.current && !forbidden.current) void read(); }, 15000);
        void read();
        return () => { alive.current = false; clear(); window.clearInterval(clockTimer); window.clearInterval(refreshTimer); window.removeEventListener(AUTH_REQUIRED_EVENT, lock); window.removeEventListener('pagehide', suspend); window.removeEventListener('pageshow', show); window.removeEventListener('blur', suspend); window.removeEventListener('focus', restore); window.removeEventListener('hashchange', suspend); document.removeEventListener('visibilitychange', visibility); };
    }, [clear, enabled, key, read]);
    const view = enabled && data?.key === key ? data.view : null, age = anchor.current ? elapsed(anchor.current) : Infinity;
    const status = view ? windowsInventoryStatus(view, age) : null;
    const eventAge = view?.events ? inventoryAge(view.serverNow, view.events.collectedAt) + age : Infinity;
    const events = view && (status === 'fresh' || status === 'stale') && eventAge < 86400000 ? view.events ?? null : null;
    const eventsStale = events !== null && (status !== 'fresh' || eventAge < 0 || eventAge > 120000);
    const volumeAge = view?.volumes ? inventoryAge(view.serverNow, view.volumes.collectedAt) + age : Infinity;
    const volumes = view && (status === 'fresh' || status === 'stale') && volumeAge < 86400000 ? view.volumes ?? null : null;
    const volumesStale = volumes !== null && (volumeAge < 0 || volumeAge > 120000 || !view?.receivedAt || inventoryAge(view.serverNow, view.receivedAt) + age > 120000);
    const metricsAge = view?.processMetrics ? inventoryAge(view.serverNow, view.processMetrics.collectedAt) + age : Infinity;
    const processMetrics = view && (status === 'fresh' || status === 'stale') && metricsAge < 86400000 ? view.processMetrics ?? null : null;
    const processMetricsStale = processMetrics !== null && (metricsAge < 0 || metricsAge > 120000 || !view?.receivedAt || inventoryAge(view.serverNow, view.receivedAt) + age > 120000);
    const networkAge = view?.network ? inventoryAge(view.serverNow, view.network.collectedAt) + age : Infinity;
    const network = view && (status === 'fresh' || status === 'stale') && networkAge < 86400000 ? view.network ?? null : null;
    const networkStale = network !== null && (networkAge < 0 || networkAge > 120000 || !view?.receivedAt || inventoryAge(view.serverNow, view.receivedAt) + age > 120000);
    const networkExpired = Boolean(view?.network) && Number.isFinite(networkAge) && networkAge >= 86400000;
    const adapterContextAge = view?.adapterContext ? inventoryAge(view.serverNow, view.adapterContext.collectedAt) + age : Infinity;
    const adapterContext = view && (status === 'fresh' || status === 'stale') && adapterContextAge < 86400000 ? view.adapterContext ?? null : null;
    const adapterContextStale = adapterContext !== null && (adapterContextAge < 0 || adapterContextAge > 120000 || !view?.receivedAt || inventoryAge(view.serverNow, view.receivedAt) + age > 120000);
    const adapterContextExpired = Boolean(view?.adapterContext) && Number.isFinite(adapterContextAge) && adapterContextAge >= 86400000;
    const startupAge = view?.serviceStartup ? inventoryAge(view.serverNow, view.serviceStartup.collectedAt) + age : Infinity;
    const serviceStartup = view && (status === 'fresh' || status === 'stale') && startupAge < 86400000 ? view.serviceStartup ?? null : null;
    const serviceStartupStale = serviceStartup !== null && (status !== 'fresh' || startupAge < 0 || startupAge > 120000);
    const updatesAge = view?.updates ? inventoryAge(view.serverNow, view.updates.collectedAt) + age : Infinity;
    // Request-start age remains the conservative expiry anchor. Future-row
    // visibility instead waits from acceptance, so response latency cannot
    // make a still-future capture appear to have happened already.
    const updatesAcceptedAge = data ? elapsed(data.accepted) : Infinity;
    const updatesAhead = Boolean(view?.updates && (!Number.isFinite(updatesAcceptedAge) || inventoryAge(view.updates.collectedAt, view.serverNow) > updatesAcceptedAge));
    const updates = view && (status === 'fresh' || status === 'stale') && !updatesAhead && updatesAge >= 0 && updatesAge < 86400000 ? view.updates ?? null : null;
    const updatesStale = updates !== null && (status !== 'fresh' || updatesAge > 120000);
    const updatesExpired = Boolean(view?.updates) && Number.isFinite(updatesAge) && updatesAge >= 86400000;
    const patchContextAge = view?.patchContext ? inventoryAge(view.serverNow, view.patchContext.collectedAt) + age : Infinity;
    const patchContextAhead = Boolean(view?.patchContext && (!Number.isFinite(updatesAcceptedAge) || inventoryAge(view.patchContext.collectedAt, view.serverNow) > updatesAcceptedAge));
    const patchContext = view && (status === 'fresh' || status === 'stale') && !patchContextAhead && patchContextAge >= 0 && patchContextAge < 86400000 ? view.patchContext ?? null : null;
    const patchContextStale = patchContext !== null && (status !== 'fresh' || patchContextAge > 120000);
    const patchContextExpired = Boolean(view?.patchContext) && Number.isFinite(patchContextAge) && patchContextAge >= 86400000;
    const securityCoverageAge = view?.securityCoverage ? inventoryAge(view.serverNow, view.securityCoverage.collectedAt) + age : Infinity;
    const securityCoverageAhead = Boolean(view?.securityCoverage && (!Number.isFinite(updatesAcceptedAge) || inventoryAge(view.securityCoverage.collectedAt, view.serverNow) > updatesAcceptedAge));
    const securityCoverage = view && (status === 'fresh' || status === 'stale') && !securityCoverageAhead && securityCoverageAge >= 0 && securityCoverageAge < 86400000 ? view.securityCoverage ?? null : null;
    const securityCoverageStale = securityCoverage !== null && (status !== 'fresh' || securityCoverageAge > 120000);
    const securityCoverageExpired = Boolean(view?.securityCoverage) && Number.isFinite(securityCoverageAge) && securityCoverageAge >= 86400000;
    const securityPostureAge = view?.securityPosture ? inventoryAge(view.serverNow, view.securityPosture.collectedAt) + age : Infinity;
    const securityPostureAhead = Boolean(view?.securityPosture && (!Number.isFinite(updatesAcceptedAge) || inventoryAge(view.securityPosture.collectedAt, view.serverNow) > updatesAcceptedAge));
    const securityPosture = view && (status === 'fresh' || status === 'stale') && !securityPostureAhead && securityPostureAge >= 0 && securityPostureAge < 86400000 ? view.securityPosture ?? null : null;
    const securityPostureStale = securityPosture !== null && (status !== 'fresh' || securityPostureAge > 120000);
    const securityPostureExpired = Boolean(view?.securityPosture) && Number.isFinite(securityPostureAge) && securityPostureAge >= 86400000;
    const sessionContextAge = view?.sessionContext ? inventoryAge(view.serverNow, view.sessionContext.collectedAt) + age : Infinity;
    const sessionContextAhead = Boolean(view?.sessionContext && (!Number.isFinite(updatesAcceptedAge) || inventoryAge(view.sessionContext.collectedAt, view.serverNow) > updatesAcceptedAge));
    const sessionContext = view && (status === 'fresh' || status === 'stale') && !sessionContextAhead && sessionContextAge >= 0 && sessionContextAge < 86400000 ? view.sessionContext ?? null : null;
    const sessionContextStale = sessionContext !== null && (status !== 'fresh' || sessionContextAge > 120000);
    const sessionContextExpired = Boolean(view?.sessionContext) && Number.isFinite(sessionContextAge) && sessionContextAge >= 86400000;
    const hardwareContextAge = view?.hardwareContext ? inventoryAge(view.serverNow, view.hardwareContext.collectedAt) + age : Infinity;
    const hardwareContextAhead = Boolean(view?.hardwareContext && (!Number.isFinite(updatesAcceptedAge) || inventoryAge(view.hardwareContext.collectedAt, view.serverNow) > updatesAcceptedAge));
    const hardwareContext = view && (status === 'fresh' || status === 'stale') && !hardwareContextAhead && hardwareContextAge >= 0 && hardwareContextAge < 86400000 ? view.hardwareContext ?? null : null;
    const hardwareContextStale = hardwareContext !== null && (status !== 'fresh' || hardwareContextAge > 120000);
    const hardwareContextExpired = Boolean(view?.hardwareContext) && Number.isFinite(hardwareContextAge) && hardwareContextAge >= 86400000;
    const storageContextAge = view?.storageContext ? inventoryAge(view.serverNow, view.storageContext.collectedAt) + age : Infinity;
    const storageContextAhead = Boolean(view?.storageContext && (!Number.isFinite(updatesAcceptedAge) || inventoryAge(view.storageContext.collectedAt, view.serverNow) > updatesAcceptedAge));
    const storageContext = view && (status === 'fresh' || status === 'stale') && !storageContextAhead && storageContextAge >= 0 && storageContextAge < 86400000 ? view.storageContext ?? null : null;
    const storageContextStale = storageContext !== null && (status !== 'fresh' || storageContextAge > 120000);
    const storageContextExpired = Boolean(view?.storageContext) && Number.isFinite(storageContextAge) && storageContextAge >= 86400000;
    const resourceContextAge = view?.resourceContext ? inventoryAge(view.serverNow, view.resourceContext.collectedAt) + age : Infinity;
    const resourceContextAhead = Boolean(view?.resourceContext && (!Number.isFinite(updatesAcceptedAge) || inventoryAge(view.resourceContext.collectedAt, view.serverNow) > updatesAcceptedAge));
    const resourceContext = view && (status === 'fresh' || status === 'stale') && !resourceContextAhead && resourceContextAge >= 0 && resourceContextAge < 86400000 ? view.resourceContext ?? null : null;
    const resourceContextStale = resourceContext !== null && (status !== 'fresh' || resourceContextAge > 120000);
    const resourceContextExpired = Boolean(view?.resourceContext) && Number.isFinite(resourceContextAge) && resourceContextAge >= 86400000;
    const storageIOAge = view?.storageIO ? inventoryAge(view.serverNow, view.storageIO.collectedAt) + age : Infinity;
    const storageIOEnd = view?.storageIO?.perfDisk.sampleEndedAt ?? view?.storageIO?.collectedAt;
    const storageIOAhead = Boolean(storageIOEnd && (!Number.isFinite(updatesAcceptedAge) || inventoryAge(storageIOEnd, view!.serverNow) > updatesAcceptedAge));
    const storageIO = view && (status === 'fresh' || status === 'stale') && !storageIOAhead && storageIOAge >= 0 && storageIOAge < 86400000 ? view.storageIO ?? null : null;
    const storageIOStale = storageIO !== null && storageIOAge > 120000;
    const storageIOExpired = Boolean(view?.storageIO) && Number.isFinite(storageIOAge) && storageIOAge >= 86400000;
    return { storageIO, storageIOStale, storageIOExpired, storageIOAhead, resourceContext, resourceContextStale, resourceContextExpired, resourceContextAhead, securityCoverage, securityCoverageStale, securityCoverageExpired, securityCoverageAhead, storageContext, storageContextStale, storageContextExpired, storageContextAhead, hardwareContext, hardwareContextStale, hardwareContextExpired, hardwareContextAhead, sessionContext, sessionContextStale, sessionContextExpired, sessionContextAhead, securityPosture, securityPostureStale, securityPostureExpired, securityPostureAhead, patchContext, patchContextStale, patchContextExpired, patchContextAhead, adapterContext, adapterContextStale, adapterContextExpired, updates, updatesStale, updatesExpired, updatesAhead, serviceStartup, serviceStartupStale, elapsedMS: age, network, networkStale, networkExpired, processMetrics, processMetricsStale, volumes, volumesStale, events, eventsStale, view, snapshot: view && (status === 'fresh' || status === 'stale') ? view.snapshot : null, status, loading: enabled && loading, error: enabled ? error : null, refresh: () => void read() };
}
export type WindowsInventoryResource = ReturnType<typeof useWindowsInventory>;
