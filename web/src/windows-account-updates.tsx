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
        title: 'Windows account report',
        prepare: 'Request report once',
        preparing: 'Preparing one-time access…',
        expires: 'Code expires',
        intro: 'Read the update history and offline cache from your Windows account.',
        waiting: 'Copy the code in the Windows browser. Open the update reader in the same account and enter PASTE.',
        serviceDenied: 'The Windows service cannot read the update history or offline cache.',
        pending: 'Waiting for the Windows reader.',
        uncertain: 'The request could not be confirmed. Check for a report before requesting again.',
        copy: 'Copy one-time code',
        copied: 'Code copied.',
        clipboard: 'The browser blocked clipboard access.',
        check: 'Check for report',
        checking: 'Checking for report…',
        error: 'Could not load the account report.',
        collected: 'Collected',
        historyNote: 'The history shows recorded events. Current installed update coverage requires separate evidence.',
    },
    de: {
        title: 'Bericht aus dem Windows-Benutzerkonto',
        prepare: 'Bericht einmalig anfordern',
        preparing: 'Einmaliger Zugriff wird vorbereitet …',
        expires: 'Code gültig bis',
        intro: 'Updateverlauf und Offline-Cache aus deinem Windows-Benutzerkonto lesen.',
        waiting: 'Kopiere den Code im Windows-Browser. Öffne den Update-Leser im selben Konto und gib PASTE ein.',
        serviceDenied: 'Der Windows-Dienst hat keinen Zugriff auf Updateverlauf und Offline-Cache.',
        pending: 'Wartet auf den Windows-Leser.',
        uncertain: 'Die Anfrage konnte nicht bestätigt werden. Prüfe, ob der Bericht angekommen ist, bevor du eine neue anforderst.',
        copy: 'Einmalcode kopieren',
        copied: 'Code kopiert.',
        clipboard: 'Der Browser hat den Zugriff auf die Zwischenablage verweigert.',
        check: 'Bericht prüfen',
        checking: 'Bericht wird gesucht …',
        error: 'Der Bericht konnte nicht geladen werden.',
        collected: 'Erfasst',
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
    const { status, report, prospective, tokenReady, tokenExpiresAt, copyStatus, copy: copyCode, create, load } = useWindowsAccountUpdates(access);
    const showControls = status === 'ready' || status === 'error' || prospective !== null;
    const showHistory = report && (report.history.quality === 'observed' || report.history.rows.length > 0);
    const showCache = report && (report.cache.quality === 'observed' || report.cache.rows.length > 0);
    const bothDenied = showControls && !report && resource.patchContext?.history.quality === 'denied' && resource.updates?.quality === 'denied';
    const machine = <WindowsServiceUpdateSources resource={resource} hideHistory={Boolean(showHistory || bothDenied)} hideCache={Boolean(showCache || bothDenied)}/>;
    if (!report && !showControls) return machine;
    return <>
        <section className="windows-account-updates" aria-label={c.title}>
            <header className="windows-inventory-section-header">
                <h3>{c.title}</h3>
                {report && <span className="windows-inventory-times">{c.collected} <time dateTime={report.collectedAt}>{fullDate(report.collectedAt)}</time></span>}
                {!report && status === 'ready' && prospective === null && <button type="button" className="button small" onClick={create}>{c.prepare}</button>}
            </header>
            {report ? <div className="windows-account-results" key={report.collectedAt}>
                <div className="windows-patch-context"><WindowsPatchHistoryResult history={report.history}/></div>
                <WindowsAccountCacheResult cache={report.cache}/>
                <p className="windows-inventory-exclusions">{c.historyNote}</p>
            </div> : <>
                {status === 'ready' && !prospective && <p>{bothDenied ? c.serviceDenied : c.intro}</p>}
                {prospective === 'creating' && <p role="status">{c.preparing}</p>}
                {tokenReady && <p>{c.waiting}</p>}
                {!tokenReady && prospective === 'awaiting' && <p>{c.pending}</p>}
                {prospective === 'uncertain' && <p role="status">{c.uncertain}</p>}
                {status === 'error' && <p role="status">{c.error}</p>}
                <div className="windows-account-update-actions">
                    {tokenReady && <button type="button" className="button small" onClick={copyCode}><Copy size={14} aria-hidden="true"/>{c.copy}</button>}
                    {(prospective === 'awaiting' || prospective === 'uncertain' || status === 'error') && <button type="button" className="button small" disabled={status === 'checking'} onClick={load}><RefreshCw size={14} aria-hidden="true"/>{status === 'checking' ? c.checking : c.check}</button>}
                </div>
                {tokenExpiresAt && <p>{c.expires} <time dateTime={tokenExpiresAt}>{fullDate(tokenExpiresAt)}</time></p>}
                {copyStatus && <p role="status">{copyStatus === 'copied' ? c.copied : c.clipboard}</p>}
            </>}
        </section>
        {machine}
    </>;
}
