import { useCallback, useEffect, useRef, useState } from 'react';
import { APIError, AUTH_REQUIRED_EVENT, getProtectedRequestEpoch, mutateRaw, request } from './api';
import { hasLogoutIntent } from './auth';
import { validWindowsDeviceId } from './windows-inventory-types';
import { accountUpdateRequestLifetime, validWindowsAccountUpdateToken, validWindowsAccountUpdateView } from './windows-account-updates-types';
import type { WindowsAccountUpdateReport, WindowsAccountUpdateToken } from './windows-account-updates-types';

export type WindowsAccountUpdateAccess = { deviceId: string; sessionKey: string; origin: string };
type Status = 'checking' | 'unsupported' | 'ready' | 'error';
type RequestStatus = 'creating' | 'awaiting' | 'uncertain' | null;
type Expiry = 'code' | 'request' | 'report';
type WindowDeadline = { wall: number; monotonic: number };
const deadline = (wall: number): WindowDeadline => ({ wall, monotonic: performance.now() + Math.max(0, wall - Date.now()) });
const remaining = (value: WindowDeadline) => Math.min(value.wall - Date.now(), value.monotonic - performance.now());
const maxReportResponse = 64 * 1024;
const maxRequestResponse = 2048;
const route = (deviceId: string) => `/devices/${encodeURIComponent(deviceId)}/windows-account-updates`;

export function useWindowsAccountUpdates({ deviceId, sessionKey, origin }: WindowsAccountUpdateAccess) {
    const [status, setStatus] = useState<Status>('checking');
    const [view, setView] = useState<{ report: WindowsAccountUpdateReport; end: WindowDeadline } | null>(null);
    const [prospective, setProspective] = useState<RequestStatus>(null);
    const [expiry, setExpiry] = useState<Expiry | null>(null);
    const [tokenReady, setTokenReady] = useState(false);
    const [copyStatus, setCopyStatus] = useState<'copied' | 'error' | null>(null);
    const token = useRef<WindowsAccountUpdateToken | null>(null);
    const pendingUntil = useRef<WindowDeadline | null>(null);
    // Keep only an already validated deadline so an empty GET at expiry can
    // distinguish this report from one never seen in this tab.
    const reportUntil = useRef<WindowDeadline | null>(null);
    const active = useRef(false);
    const locked = useRef(false);
    const requestEpoch = useRef(0);
    const operation = useRef<{ controller: AbortController; timeout: number } | null>(null);
    const sessionEnd = Date.parse(sessionKey);
    const authorizedContext = validWindowsDeviceId(deviceId) && Number.isFinite(sessionEnd) && origin === window.location.origin && origin.startsWith('https://');

    const dropToken = useCallback(() => {
        token.current = null;
        setTokenReady(false);
        setCopyStatus(null);
    }, []);
    const abort = useCallback(() => {
        operation.current?.controller.abort();
        window.clearTimeout(operation.current?.timeout);
        operation.current = null;
    }, []);
    const mayUse = useCallback(() => authorizedContext && active.current && !locked.current
        && document.visibilityState !== 'hidden' && !hasLogoutIntent() && requestEpoch.current === getProtectedRequestEpoch() && Date.now() < sessionEnd,
    [authorizedContext, sessionEnd]);

    const read = useCallback(async (background = false) => {
        if (!mayUse() || operation.current) return;
        const controller = new AbortController();
        operation.current = { controller, timeout: window.setTimeout(() => controller.abort(), 10000) };
        if (!background) setStatus('checking');
        try {
            const result = await request<unknown>(route(deviceId), { signal: controller.signal, cache: 'no-store' }, maxReportResponse);
            if (!mayUse() || controller.signal.aborted) return;
            if (!validWindowsAccountUpdateView(result, Date.now())) {
                reportUntil.current = null;
                setView(null);
                setStatus('error');
                return;
            }
            if (result.report) {
                pendingUntil.current = null;
                dropToken();
                setProspective(null);
                setExpiry(null);
                const end = deadline(Math.min(Date.parse(result.expiresAt), sessionEnd));
                reportUntil.current = end;
                setView({ report: result.report, end });
            } else {
                if (reportUntil.current && remaining(reportUntil.current) <= 0) setExpiry('report');
                reportUntil.current = null;
                setView(null);
            }
            if (!pendingUntil.current) setProspective(null);
            setStatus('ready');
        } catch (error) {
            if (!mayUse() || operation.current?.controller !== controller) return;
            reportUntil.current = null;
            setView(null);
            if (error instanceof APIError && error.status === 404) {
                pendingUntil.current = null;
                setProspective(null);
                dropToken();
                setExpiry(null);
                setStatus('unsupported');
            } else setStatus('error');
        } finally {
            if (operation.current?.controller === controller) abort();
        }
    }, [abort, deviceId, dropToken, mayUse, sessionEnd]);
    const load = useCallback(() => read(), [read]);

    const create = useCallback(async () => {
        if (!mayUse() || operation.current || pendingUntil.current || view || status !== 'ready') return;
        const controller = new AbortController();
        operation.current = { controller, timeout: window.setTimeout(() => controller.abort(), 10000) };
        setExpiry(null);
        setProspective('creating');
        const beforeSend = () => {
            if (!mayUse() || controller.signal.aborted) return false;
            pendingUntil.current = deadline(Math.min(Date.now() + accountUpdateRequestLifetime, sessionEnd));
            return true;
        };
        try {
            const result = await mutateRaw<unknown>(`${route(deviceId)}/request`, '{}', {}, controller.signal, maxRequestResponse, beforeSend);
            if (!mayUse() || controller.signal.aborted) return;
            if (!validWindowsAccountUpdateToken(result, deviceId, origin, Date.now(), sessionEnd)) {
                setProspective('uncertain');
                return;
            }
            pendingUntil.current = deadline(Date.parse(result.expiresAt));
            token.current = result;
            setTokenReady(true);
            setProspective('awaiting');
        } catch {
            if (mayUse() && operation.current?.controller === controller) setProspective('uncertain');
        } finally {
            if (operation.current?.controller === controller) abort();
        }
    }, [abort, deviceId, mayUse, origin, sessionEnd, status, view]);

    const copy = useCallback(async () => {
        const value = token.current;
        if (!mayUse() || !value || !pendingUntil.current || remaining(pendingUntil.current) <= 0) return;
        try {
            await navigator.clipboard.writeText(value.token);
            if (token.current === value && mayUse()) setCopyStatus('copied');
        } catch {
            if (token.current === value && mayUse()) setCopyStatus('error');
        }
    }, [mayUse]);

    useEffect(() => {
        if (!authorizedContext) return;
        requestEpoch.current = getProtectedRequestEpoch();
        locked.current = false;
        active.current = document.visibilityState !== 'hidden';
        const suspend = () => {
            active.current = false;
            abort();
            dropToken();
            reportUntil.current = null;
            setExpiry(null);
            setView(null);
            setStatus('checking');
            setProspective(pendingUntil.current ? 'awaiting' : null);
        };
        const lock = () => {
            locked.current = true;
            pendingUntil.current = null;
            suspend();
        };
        const restore = () => {
            if (active.current || locked.current || document.visibilityState === 'hidden') return;
            active.current = true;
            void load();
        };
        const visibility = () => document.visibilityState === 'hidden' ? suspend() : restore();
        const stopEvents = ['blur', 'pagehide', 'hashchange', 'popstate'];
        const startEvents = ['focus', 'pageshow'];
        for (const event of stopEvents) window.addEventListener(event, suspend);
        for (const event of startEvents) window.addEventListener(event, restore);
        window.addEventListener(AUTH_REQUIRED_EVENT, lock);
        document.addEventListener('visibilitychange', visibility);
        const check = window.setInterval(() => {
            if (Date.now() >= sessionEnd || hasLogoutIntent() || requestEpoch.current !== getProtectedRequestEpoch()) {
                if (!locked.current) lock();
                return;
            }
            if (pendingUntil.current && remaining(pendingUntil.current) <= 0) {
                setExpiry(token.current ? 'code' : 'request');
                pendingUntil.current = null;
                dropToken();
                setProspective(null);
                void load();
            }
            if (reportUntil.current && remaining(reportUntil.current) <= 0) {
                reportUntil.current = null;
                setExpiry('report');
            }
            setView(current => current && remaining(current.end) > 0 ? current : null);
        }, 1000);
        const poll = window.setInterval(() => {
            if (pendingUntil.current && remaining(pendingUntil.current) > 0) void read(true);
        }, 3000);
        void load();
        return () => {
            active.current = false;
            abort();
            token.current = null;
            pendingUntil.current = null;
            window.clearInterval(check);
            window.clearInterval(poll);
            for (const event of stopEvents) window.removeEventListener(event, suspend);
            for (const event of startEvents) window.removeEventListener(event, restore);
            window.removeEventListener(AUTH_REQUIRED_EVENT, lock);
            document.removeEventListener('visibilitychange', visibility);
        };
    }, [abort, authorizedContext, dropToken, load, read, sessionEnd]);

    return { status, expiry: mayUse() ? expiry : null, report: view && remaining(view.end) > 0 && mayUse() ? view.report : null, prospective, tokenReady, tokenExpiresAt: tokenReady && mayUse() ? token.current?.expiresAt : undefined, copyStatus, copy, create, load };
}
