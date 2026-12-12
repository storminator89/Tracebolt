import { WindowsManagedMSI } from './windows-managed-msi';
import { WindowsSoftwareJobs } from './windows-software-jobs';
import './windows-software-jobs.css';
import { useId, useRef, useState } from 'react';
import { ChevronLeft, ChevronRight, RefreshCw, Search } from 'lucide-react';
import { useOperator } from './auth';
import { useLocale } from './i18n';
import { fullDate } from './utils';
import { WindowsFullSoftwarePanel } from './windows-full-software';
import { WindowsUserSoftwarePanel } from './windows-user-software';
import { WindowsSoftwareRegistrationName } from './windows-software-registration';
import { validFullSoftwareSearch } from './windows-full-software-types';
import { useWindowsSoftwareHistory } from './windows-software-history-resource';
import type { SoftwareHistoryChange, SoftwareHistoryPage } from './windows-software-history-types';
import './windows-software-history.css';

const copy = {
    en: {
        machine: 'Machine registrations', selectedAccount: 'Selected user apps', machineHistory: 'Machine change history', title: 'Change history', views: 'Software view', access: 'Sign in as a LAN operator to view software history.', source: 'HKLM · 32/64 · 7 days', refresh: 'Refresh software history', reload: 'Reload history', loading: 'Loading software history…',
        not_configured: 'History is off. Separate local consent is required.', disabled: 'Software history is disabled.', awaiting: 'Waiting for a complete capture after history consent.', pendingSearch: 'Apply your search to show matching changes.',
        baseline: 'Baseline captured. Waiting for the next comparable capture.', compared: 'Latest captures compared', gap: 'Comparison gap', source_gap: 'An incomplete or missing capture interrupted comparison.', incomparable: 'Captures could not be compared.', resource_limit: 'The complete comparison exceeded the history limit. Its changes were omitted.',
        invalid: 'Invalid response. Refresh to retry.', unavailable: 'Software history is unavailable.', timeout: 'Request timed out. Refresh to retry.', session: 'Your session has ended. Sign in again.', clock: 'Time reference changed. Refresh to verify.', busy: 'Manager busy. Try again shortly.', restart: 'History or access changed. Reload history.', unauthorized: 'Device access ended.', expired: 'History or paging session expired. Reload history.', searchInvalid: 'Search is limited to 256 UTF-8 bytes.',
        retained: 'Retained', matching: 'Matching', gaps: 'Gaps', omitted: 'Omitted changes', expiredCount: 'Expired changes', search: 'Search software history', placeholder: 'Name, version, publisher or registration', apply: 'Apply',
        registration: 'Registration', change: 'Observed change', observed: 'Later observation', detail: 'Details', registration_added: 'Registration added', registration_removed: 'Registration removed', metadata_changed: 'Metadata changed', name: 'Name', version: 'Version', publisher: 'Publisher', before: 'Before', after: 'After', absent: 'Not in this capture', unknown: 'Unavailable', empty: 'Empty value', id: 'Registration ID', view: 'Registry view', expires: 'Expires',
        noChanges: 'No changes recorded.', noMatches: 'No matching retained changes.', pages: 'Software history pages', previous: 'Previous history page', next: 'Next history page', scope: 'Scope & retention',
        coverage: 'Only complete, comparable consecutive HKLM machine-registration captures made after separate history consent are compared. Per-user, Store/MSIX and portable software are excluded. Unknown fields are not observed changes.',
        meaning: 'The times mark captures. Windows registration changes alone cannot confirm an installation, uninstall, or upgrade.',
        retention: 'Up to 7 days from the earlier capture’s original start, with 1,024 change rows and 1 MiB per device. Gaps, expired changes and quota omissions are counted explicitly. Search and paging are private operator reads; this view cannot grant history, collect software, export data or perform actions.',
        earlier: 'Earlier comparison retained', attempt: 'Latest capture', pending: 'Pending', complete: 'Complete', source_failed: 'Failed', attempt_expired: 'Expired',
        page: (offset: number, length: number, total: number) => `${length ? offset + 1 : 0}–${offset + length} of ${total}`,
    },
    de: {
        machine: 'Geräteregistrierungen', selectedAccount: 'Apps des ausgewählten Kontos', machineHistory: 'Geräteverlauf', title: 'Änderungsverlauf', views: 'Softwareansicht', access: 'Zum Anzeigen des Softwareverlaufs als LAN-Operator anmelden.', source: 'HKLM · 32/64 · 7 Tage', refresh: 'Softwareverlauf aktualisieren', reload: 'Verlauf neu laden', loading: 'Softwareverlauf wird geladen …',
        not_configured: 'Verlauf ist aus. Separate lokale Zustimmung erforderlich.', disabled: 'Softwareverlauf ist deaktiviert.', awaiting: 'Warten auf eine vollständige Erfassung nach der Verlaufszustimmung.', pendingSearch: 'Suche anwenden, um passende Änderungen zu sehen.',
        baseline: 'Ausgangserfassung vorhanden. Warten auf die nächste vergleichbare Erfassung.', compared: 'Letzte Erfassungen verglichen', gap: 'Vergleichslücke', source_gap: 'Eine unvollständige oder fehlende Erfassung unterbrach den Vergleich.', incomparable: 'Erfassungen waren nicht vergleichbar.', resource_limit: 'Der vollständige Vergleich überschritt die Verlaufsgrenze. Seine Änderungen wurden ausgelassen.',
        invalid: 'Ungültige Antwort. Erneut aktualisieren.', unavailable: 'Softwareverlauf nicht verfügbar.', timeout: 'Zeitlimit überschritten. Erneut aktualisieren.', session: 'Die Sitzung ist beendet. Erneut anmelden.', clock: 'Zeitreferenz geändert. Zur Prüfung aktualisieren.', busy: 'Manager ausgelastet. Gleich erneut versuchen.', restart: 'Verlauf oder Zugriff geändert. Verlauf neu laden.', unauthorized: 'Gerätezugriff beendet.', expired: 'Verlauf oder Seitensitzung abgelaufen. Verlauf neu laden.', searchInvalid: 'Suche auf 256 UTF-8-Bytes begrenzt.',
        retained: 'Gespeichert', matching: 'Treffer', gaps: 'Lücken', omitted: 'Ausgelassene Änderungen', expiredCount: 'Abgelaufene Änderungen', search: 'Softwareverlauf durchsuchen', placeholder: 'Name, Version, Herausgeber oder Registrierung', apply: 'Anwenden',
        registration: 'Registrierung', change: 'Beobachtete Änderung', observed: 'Spätere Beobachtung', detail: 'Details', registration_added: 'Registrierung hinzugefügt', registration_removed: 'Registrierung entfernt', metadata_changed: 'Metadaten geändert', name: 'Name', version: 'Version', publisher: 'Herausgeber', before: 'Vorher', after: 'Nachher', absent: 'Nicht in dieser Erfassung', unknown: 'Nicht verfügbar', empty: 'Leerer Wert', id: 'Registrierungs-ID', view: 'Registrierungsansicht', expires: 'Läuft ab',
        noChanges: 'Keine Änderungen gespeichert.', noMatches: 'Keine passenden gespeicherten Änderungen.', pages: 'Softwareverlaufsseiten', previous: 'Vorherige Verlaufsseite', next: 'Nächste Verlaufsseite', scope: 'Umfang & Aufbewahrung',
        coverage: 'Verglichen werden nur vollständige, vergleichbare aufeinanderfolgende HKLM-Gerät nach separater Verlaufszustimmung. Benutzerbezogene, Store-/MSIX- und portable Software sind ausgeschlossen. Unbekannte Felder gelten nicht als beobachtete Änderungen.',
        meaning: 'Die Zeitangaben stammen aus den Erfassungen. Ein Registrierungseintrag allein belegt weder Installation noch Deinstallation oder Upgrade.',
        retention: 'Bis zu 7 Tage ab dem ursprünglichen Beginn der früheren Erfassung, höchstens 1.024 Änderungszeilen und 1 MiB je Gerät. Lücken, abgelaufene und durch Grenzen ausgelassene Änderungen werden ausdrücklich gezählt. Suche und Seitenabrufe sind private Operator-Lesezugriffe. Diese Ansicht erteilt keine Verlaufsfreigabe und erfasst, exportiert oder verändert keine Software.',
        earlier: 'Früherer Vergleich gespeichert', attempt: 'Neueste Erfassung', pending: 'Ausstehend', complete: 'Vollständig', source_failed: 'Fehlgeschlagen', attempt_expired: 'Abgelaufen',
        page: (offset: number, length: number, total: number) => `${length ? offset + 1 : 0}–${offset + length} von ${total}`,
    },
};
type Context = { deviceId: string; sessionKey: string | null; enabled?: boolean };
const softwareViews = ['machine', 'selectedAccount', 'machineHistory'] as const;
export function WindowsSoftwareWorkspace(props: Context) {
    const [locale] = useLocale(), [view, setView] = useState<(typeof softwareViews)[number]>('machine'), id = useId(), c = copy[locale];
    const labels = locale === 'de'
        ? { machine: 'Gerät', selectedAccount: 'Konto', machineHistory: 'Verlauf' }
        : { machine: 'Machine', selectedAccount: 'User apps', machineHistory: 'History' };
    return <>
        <div className="windows-software-views" role="group" aria-label={c.views}>
            {softwareViews.map(item => <button key={item} type="button" className="button small" aria-pressed={view === item} aria-controls={`${id}-view`} aria-label={c[item]} title={c[item]} onClick={() => setView(item)}>{labels[item]}</button>)}
        </div>
        <div id={`${id}-view`}>{view === 'machineHistory' ? <WindowsSoftwareHistoryPanel {...props}/> : view === 'selectedAccount' ? <WindowsUserSoftwarePanel {...props}/> : <WindowsFullSoftwarePanel {...props}/>}</div>
        <div className="windows-software-actions"><WindowsManagedMSI deviceId={props.deviceId} enabled={props.enabled}/><WindowsSoftwareJobs deviceId={props.deviceId} enabled={props.enabled}/></div>
    </>;
}
export function WindowsSoftwareHistoryPanel({ deviceId, sessionKey, enabled = true }: Context) {
    const operator = useOperator(), [locale] = useLocale();
    if (!operator || operator.mode !== 'lan' || !operator.authenticated) return <p>{copy[locale].access}</p>;
    return <History key={`${deviceId}:${sessionKey ?? ''}:${operator.expiresAt ?? ''}`} deviceId={deviceId} sessionKey={sessionKey} enabled={enabled}/>;
}
function HistoryDetails({ row, locale }: { row: SoftwareHistoryChange; locale: 'en' | 'de' }) {
    const c = copy[locale], value = (v: string | null) => v === null ? c.unknown : v === '' ? c.empty : v;
    return <details className="windows-history-row-details">
        <summary>{c.detail}</summary>
        <dl>
            <div><dt>{c.before}</dt><dd><time dateTime={row.beforeObservedAt}>{fullDate(row.beforeObservedAt)}</time></dd></div>
            <div><dt>{c.after}</dt><dd><time dateTime={row.afterObservedAt}>{fullDate(row.afterObservedAt)}</time></dd></div>
            {(['name', 'version', 'publisher'] as const).map(field => <div key={field}>
                <dt>{c[field]}</dt>
                <dd>
                    <span>{c.before}: <bdi>{row.before ? value(row.before[field]) : c.absent}</bdi></span>
                    <span>{c.after}: <bdi>{row.after ? value(row.after[field]) : c.absent}</bdi></span>
                </dd>
            </div>)}
            <div><dt>{c.view}</dt><dd>HKLM {row.registryView}</dd></div>
            <div><dt>{c.id}</dt><dd><code>{row.registrationId}</code></dd></div>
            <div><dt>{c.expires}</dt><dd><time dateTime={row.expiresAt}>{fullDate(row.expiresAt)}</time></dd></div>
        </dl>
    </details>;
}
export function WindowsSoftwareHistoryTable({ page, locale }: { page: SoftwareHistoryPage; locale: 'en' | 'de' }) {
    const c = copy[locale];
    return <div className="windows-inventory-table-wrap"><table className="windows-inventory-table windows-history-table">
        <caption className="sr-only">{c.title}</caption>
        <thead><tr>
            <th scope="col">{c.registration}</th>
            <th scope="col">{c.change}</th>
            <th scope="col" aria-sort="descending">{c.observed}</th>
        </tr></thead>
        <tbody>{page.rows.map(row => <tr key={row.id} data-history-id={row.id}>
            <td data-label={c.registration}>
                <div>
                    <WindowsSoftwareRegistrationName name={(row.after ?? row.before)!.name} registrationId={row.registrationId} locale={locale}/>
                    <small>HKLM {row.registryView}</small>
                </div>
            </td>
            <td data-label={c.change}>
                <div>
                    <div className="windows-history-change-summary">{c[row.kind]}{row.changedFields.length > 0 && <small>{row.changedFields.map(field => c[field]).join(', ')}</small>}</div>
                    <HistoryDetails row={row} locale={locale}/>
                </div>
            </td>
            <td data-label={c.observed}><time dateTime={row.afterObservedAt}>{fullDate(row.afterObservedAt)}</time></td>
        </tr>)}</tbody>
    </table></div>;
}
function History({ deviceId, sessionKey, enabled = true }: Context) {
    const [locale] = useLocale(), c = copy[locale], id = useId(), resource = useWindowsSoftwareHistory(deviceId, enabled, sessionKey), { view, page } = resource;
    const heading = useRef<HTMLHeadingElement>(null);
    const comparison = view?.comparison, restart = resource.error === 'restart' || resource.error === 'expired';
    const ready = view?.status === 'ready' && !resource.loading;
    const awaitingFilters = ready && !page && !resource.error;
    const gaps = view ? [[c.gaps, view.gapCount], [c.omitted, view.omittedChanges], [c.expiredCount, view.expiredChanges]] as const : [];
    const counts = gaps.filter(([, total]) => total > 0);
    const turnPage = (direction: 'previous' | 'next') => {
        heading.current?.focus();
        resource[direction]();
    };
    return <section className="windows-software-history" aria-labelledby={`${id}-title`} aria-busy={resource.loading}>
        <header className="windows-full-software-header">
            <h3 id={`${id}-title`} className="windows-inventory-page-heading" ref={heading} tabIndex={-1}>{c.title}</h3>
            <button type="button" className="button small" aria-label={restart ? c.reload : c.refresh} disabled={!enabled || resource.loading || resource.error === 'session'} onClick={restart ? resource.restart : resource.refresh}>
                <RefreshCw size={14} aria-hidden="true"/>{restart && c.reload}
            </button>
        </header>
        {resource.loading && <p className="windows-full-software-status" role="status">{c.loading}</p>}
        {resource.error && <p role="alert" className="windows-inventory-caution">{c[resource.error]}</p>}
        {view && view.status !== 'ready' && !resource.loading && <p className="windows-full-software-status" role="status">{c[view.status]}</p>}
        {view && ready && <>
            {comparison && <p className={`windows-history-comparison${comparison.status === 'gap' ? ' windows-inventory-caution' : ''}`} role="status">
                {c[comparison.status]}{comparison.reason && comparison.reason !== 'no_baseline' && <> · {c[comparison.reason]}</>}
                <time dateTime={comparison.afterObservedAt}>{fullDate(comparison.afterObservedAt)}</time>
            </p>}
            {view.latestAttempt && view.latestAttempt.status !== 'complete' && <p className="windows-history-attempt" role="status">
                {c.attempt} · {c[view.latestAttempt.status === 'expired' ? 'attempt_expired' : view.latestAttempt.status]}{comparison && <> · {c.earlier}</>}
            </p>}
            <ul className="windows-history-counts" aria-live="polite">
                <li><strong>{view.retainedCount}</strong> {c.retained}</li>
                {page && page.matchingCount !== view.retainedCount && <li><strong>{page.matchingCount}</strong> {c.matching}</li>}
                {counts.map(([label, total]) => <li key={label}><strong>{total}</strong> {label}</li>)}
            </ul>
            <form className="windows-full-software-controls" onSubmit={event => {
                event.preventDefault();
                if (validFullSoftwareSearch(resource.controls.search)) heading.current?.focus({ preventScroll: true });
                resource.apply();
            }}>
                <label className="windows-full-software-search" htmlFor={`${id}-search`}>
                    <span className="sr-only">{c.search}</span><Search size={15} aria-hidden="true"/>
                    <input id={`${id}-search`} type="search" autoComplete="off" spellCheck={false} maxLength={256} placeholder={c.placeholder} value={resource.controls.search} aria-describedby={awaitingFilters ? `${id}-pending` : undefined} onChange={event => resource.changeSearch(event.target.value)}/>
                </label>
                <button type="submit" className="button small">{c.apply}</button>
            </form>
            {awaitingFilters && <p id={`${id}-pending`} className="windows-inventory-exclusions" role="status">{c.pendingSearch}</p>}
            {page && <>
                {(page.offset > 0 || page.nextCursor) && <nav className="windows-inventory-page-nav" aria-label={c.pages}>
                    <span>{c.page(page.offset, page.rows.length, page.matchingCount)}</span>
                    <button type="button" className="button small" aria-label={c.previous} disabled={page.offset === 0} onClick={() => turnPage('previous')}><ChevronLeft size={16} aria-hidden="true"/></button>
                    <button type="button" className="button small" aria-label={c.next} disabled={!page.nextCursor} onClick={() => turnPage('next')}><ChevronRight size={16} aria-hidden="true"/></button>
                </nav>}
                {page.rows.length ? <WindowsSoftwareHistoryTable page={page} locale={locale}/> : <p className="windows-inventory-empty">{page.retainedCount === 0 ? c.noChanges : c.noMatches}</p>}
            </>}
        </>}
        <details className="windows-inventory-scope windows-history-scope">
            <summary>{c.scope}</summary>
            <p>{c.source}</p><p>{c.coverage}</p><p>{c.meaning}</p><p>{c.retention}</p>
            {view?.latestAttempt && <p>{c.attempt} · {c[view.latestAttempt.status === 'expired' ? 'attempt_expired' : view.latestAttempt.status]} · <time dateTime={view.latestAttempt.attemptedAt}>{fullDate(view.latestAttempt.attemptedAt)}</time></p>}
        </details>
    </section>;
}
