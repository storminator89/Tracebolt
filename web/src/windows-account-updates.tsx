import { useRef } from 'react';
import { Copy, RefreshCw } from 'lucide-react';
import { useLocale } from './i18n';
import { fullDate } from './utils';
import { WindowsContextPanel } from './windows-retained-context';
import { WindowsPatchHistoryResult } from './windows-patch-context';
import { WindowsAccountCacheResult } from './windows-updates';
import { useWindowsAccountUpdates, type WindowsAccountUpdateAccess } from './windows-account-updates-resource';
import type { WindowsInventoryResource } from './windows-inventory-resource';
import './windows-account-updates.css';

const copy = {
    en: {
        title: 'Windows account report', service: 'Installed Windows service',
        prepare: 'Request report once', preparing: 'Preparing one-time code…',
        intro: 'Read update history and cached updates from the signed-in Windows account.',
        serviceDenied: 'Service access to history and the cache was denied. Request a report from your Windows account.',
        waiting: 'Waiting for the Windows reader.', send: 'Copy the code on the Windows device. Open the Update Reader in your signed-in account and type', sendEnd: '.',
        uncertain: 'Request unconfirmed. Check for a report before trying again.',
        copy: 'Copy one-time code', copied: 'Code copied.', clipboard: 'Clipboard unavailable. Try copying again.',
        check: 'Check for report', checking: 'Checking for report…', error: 'Could not load the account report.',
        accepted: 'Report received', collected: 'Collected', expires: 'Code expires',
        codeExpired: 'The one-time code expired. Request a new report to continue.',
        requestExpired: 'The request window ended. Request a new report to continue.',
        reportExpired: 'The account report expired. Request a new report to see account data again.',
        history: 'Update history', cache: 'Cached updates', results: 'Account report results',
        historyNote: 'The history shows recorded events. Current installed update coverage requires separate evidence.',
    },
    de: {
        title: 'Windows-Kontobericht', service: 'Installierter Windows-Dienst',
        prepare: 'Bericht einmalig anfordern', preparing: 'Einmalcode wird vorbereitet …',
        intro: 'Updateverlauf und Cache aus dem angemeldeten Windows-Konto lesen.',
        serviceDenied: 'Der Dienstzugriff auf Verlauf und Cache wurde verweigert. Fordere einen Bericht aus deinem Windows-Konto an.',
        waiting: 'Wartet auf den Windows-Leser.', send: 'Kopiere den Code unter Windows. Öffne den Update-Leser im angemeldeten Konto und gib', sendEnd: ' ein.',
        uncertain: 'Anfrage unbestätigt. Prüfe vor einer neuen Anfrage, ob der Bericht vorliegt.',
        copy: 'Einmalcode kopieren', copied: 'Code kopiert.', clipboard: 'Zwischenablage nicht verfügbar. Erneut kopieren.',
        check: 'Bericht prüfen', checking: 'Bericht wird gesucht …', error: 'Der Bericht konnte nicht geladen werden.',
        accepted: 'Bericht empfangen', collected: 'Erfasst', expires: 'Code gültig bis',
        codeExpired: 'Der Einmalcode ist abgelaufen. Fordere einen neuen Bericht an.',
        requestExpired: 'Die Anforderung ist abgelaufen. Fordere einen neuen Bericht an.',
        reportExpired: 'Der Kontobericht ist abgelaufen. Fordere einen neuen Bericht an.',
        history: 'Updateverlauf', cache: 'Cache-Updates', results: 'Ergebnisse des Kontoberichts',
        historyNote: 'Der Verlauf zeigt aufgezeichnete Ereignisse. Für den aktuellen Installationsstand ist ein eigener Nachweis nötig.',
    },
};

export function WindowsUpdateSources({ resource, account }: { resource: WindowsInventoryResource; account?: WindowsAccountUpdateAccess }) {
    return account ? <WindowsAccountUpdates key={JSON.stringify([account.deviceId, account.sessionKey, account.origin])} access={account} resource={resource}/> : <WindowsServiceUpdateSources resource={resource}/>;
}

function WindowsServiceUpdateSources({ resource, hideHistory = false, hideCache = false }: { resource: WindowsInventoryResource; hideHistory?: boolean; hideCache?: boolean }) {
    const sections = resource.updates?.rows.length ? ['updates', 'patchContext'] as const : ['patchContext', 'updates'] as const;
    return <>{sections.map(kind => <WindowsContextPanel key={kind} resource={resource} kind={kind} machineOnly={hideHistory && kind === 'patchContext'} suppressObservation={hideCache && kind === 'updates'}/>)}</>;
}

function WindowsAccountUpdates({ access, resource }: { access: WindowsAccountUpdateAccess; resource: WindowsInventoryResource }) {
    const [locale] = useLocale(), c = copy[locale];
    const historySection = useRef<HTMLElement>(null), cacheSection = useRef<HTMLElement>(null);
    const { status, expiry, report, prospective, tokenReady, tokenExpiresAt, copyStatus, copy: copyCode, create, load } = useWindowsAccountUpdates(access);
    const showControls = status === 'ready' || status === 'error' || prospective !== null || expiry !== null;
    const bothDenied = showControls && !report && resource.patchContext?.history.quality === 'denied' && resource.updates?.quality === 'denied';
    const accountHistory = report && (report.history.quality === 'observed' || report.history.rows.length > 0);
    const accountCache = report && (report.cache.quality === 'observed' || report.cache.rows.length > 0);
    const serviceHistory = resource.patchContext?.history.quality, serviceCache = resource.updates?.quality;
    const machine = <WindowsServiceUpdateSources resource={resource}
        hideHistory={bothDenied || !!accountHistory && serviceHistory === 'denied'}
        hideCache={bothDenied || !!accountCache && serviceCache === 'denied'}/>;
    if (!report && !showControls) return machine;
    const canRequest = !report && status === 'ready' && prospective === null;
    const canCheck = prospective === 'awaiting' || prospective === 'uncertain' || status === 'error';
    const note = prospective === 'creating' ? c.preparing
        : prospective === 'uncertain' ? c.uncertain
        : status === 'error' ? c.error
        : prospective === 'awaiting' ? c.waiting
        : expiry === 'code' ? c.codeExpired : expiry === 'request' ? c.requestExpired : expiry === 'report' ? c.reportExpired
        : bothDenied ? c.serviceDenied : c.intro;
    const showResult = (section: HTMLElement | null) => {
        section?.focus({ preventScroll: true });
        section?.scrollIntoView?.({ block: 'start', behavior: 'instant' });
    };
    return <>
        <section className="windows-account-updates" aria-label={c.title}>
            <header className="windows-inventory-section-header">
                <h3>{c.title}</h3>
                {canRequest && <button type="button" className="button small" onClick={create}>{c.prepare}</button>}
            </header>
            {report ? <div className="windows-account-results" key={report.collectedAt}>
                <p className="windows-account-update-meta" role="status"><strong>{c.accepted}</strong><span>{c.collected} <time dateTime={report.collectedAt} title={report.collectedAt}>{fullDate(report.collectedAt)}</time></span></p>
                <nav className="windows-account-update-actions" aria-label={c.results}>
                    <button type="button" className="button small" onClick={() => showResult(historySection.current)}>{c.history}</button>
                    <button type="button" className="button small" onClick={() => showResult(cacheSection.current)}>{c.cache}</button>
                </nav>
                <section className="windows-patch-context" ref={historySection} tabIndex={-1} aria-label={c.history}><WindowsPatchHistoryResult history={report.history} compactFilters/></section>
                <section ref={cacheSection} tabIndex={-1} aria-label={c.cache}><WindowsAccountCacheResult cache={report.cache}/></section>
                <p className="windows-inventory-exclusions">{c.historyNote}</p>
            </div> : <>
                <p role={canRequest && expiry === null ? undefined : 'status'}>{note}</p>
                {tokenReady && <p>{c.send} <kbd>PASTE</kbd>{c.sendEnd}</p>}
                <div className="windows-account-update-actions">
                    {tokenReady && <button type="button" className="button small primary" onClick={copyCode}><Copy size={14} aria-hidden="true"/>{c.copy}</button>}
                    {canCheck && <button type="button" className="button small" disabled={status === 'checking'} onClick={load}><RefreshCw size={14} aria-hidden="true"/>{status === 'checking' ? c.checking : c.check}</button>}
                </div>
                {(tokenExpiresAt || copyStatus) && <div className="windows-account-update-meta">
                    {tokenExpiresAt && <span>{c.expires} <time dateTime={tokenExpiresAt} title={tokenExpiresAt}>{fullDate(tokenExpiresAt)}</time></span>}
                    {copyStatus && <span role="status">{copyStatus === 'copied' ? c.copied : c.clipboard}</span>}
                </div>}
            </>}
        </section>
        <section className="windows-update-service-source" aria-label={c.service}>
            <p className="windows-update-service-label">{c.service}</p>
            {machine}
        </section>
    </>;
}
