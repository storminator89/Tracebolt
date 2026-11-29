import { useLocale } from './i18n';
import { fullDate } from './utils';
import type { WindowsInventoryResource } from './windows-inventory-resource';
import type { WindowsPatchContext, WindowsPatchOSField } from './windows-patch-context-types';
import { WindowsPatchHistory } from './windows-patch-history';
import './windows-patch-context.css';

const copy = {
    en: {
        machine: 'Windows version', machineNote: 'Reboot indicators cover only the checked sources.', title: 'Patch context', heading: 'Windows version and history', release: 'Release', build: 'Build', edition: 'Edition', revision: 'Revision', captured: 'Original capture time',
        reboot: 'Reboot indicators', pending: 'Pending', clear: 'None reported', clearSummary: 'No checked indicator set', unknown: 'Unknown', denied: 'Access denied', unavailable: 'Unavailable', absent: 'Not reported', observed: 'Observed', partial: 'Partial',
        windowsUpdate: 'Windows Update', servicing: 'Servicing', fileOperations: 'File operations', details: 'Sources & reboot indicators', history: 'Retained update history',
        count: (retained: number, total: number, exact: boolean) => `${retained} retained rows · ${exact ? '' : 'at least '}${total} source events`,
        empty: 'No retained events returned. Installed updates and patch coverage remain unknown.', missing: 'History unavailable; installed updates and patch coverage remain unknown.',
        source: 'History source', sourceValue: 'Local Windows Update Agent (WUA), retained history', method: 'Inspection method',
        historyRead: 'Offline WUA GetTotalHistoryCount and bounded QueryHistory read (up to 64 events); no online scan.', historyZero: 'Offline WUA GetTotalHistoryCount returned zero retained events; QueryHistory not needed. No online scan.', historyPartial: 'Partial WUA retained-history attempt (GetTotalHistoryCount / bounded QueryHistory); no online scan.', noHistoryRead: 'No successful retained-history read established.',
        note: 'Retained events, not current installed inventory or patch coverage. No CVE assessment. Reboot indicators describe only the checked sources. Pending file operations alone do not imply an urgent reboot.',
        omitted: 'Some history rows were omitted.', stale: 'Stale context; values describe the original capture.', expired: 'Patch context expired after 24 hours.', ahead: 'Patch context is hidden until its capture time can be verified.', noContext: 'This report does not include Windows update history or reboot indicators.',
        reasons: { windows_patch_context_access_denied: 'History access denied.', windows_patch_context_unavailable: 'History source unavailable.', windows_patch_context_unsupported_platform: 'History source unsupported.', windows_patch_context_invalid_metadata: 'Some history metadata was invalid.', windows_patch_context_bounds: 'History collection limit reached.', windows_patch_context_offline_not_verified: 'Offline-only history access could not be verified.', windows_patch_context_partial_result: 'Partial history result.', windows_patch_context_budget_exhausted: 'History collection budget exhausted.' },
    },
    de: {
        machine: 'Windows-Version', machineNote: 'Die Neustartindikatoren gelten für die geprüften Quellen.', title: 'Patch-Kontext', heading: 'Windows-Version und Verlauf', release: 'Version', build: 'Build', edition: 'Edition', revision: 'Revision', captured: 'Ursprünglicher Erfassungszeitpunkt',
        reboot: 'Neustartindikatoren', pending: 'Ausstehend', clear: 'Keine gemeldet', clearSummary: 'Keiner der geprüften Indikatoren gesetzt', unknown: 'Unbekannt', denied: 'Zugriff verweigert', unavailable: 'Nicht verfügbar', absent: 'Nicht gemeldet', observed: 'Beobachtet', partial: 'Teilweise',
        windowsUpdate: 'Windows Update', servicing: 'Wartung', fileOperations: 'Dateioperationen', details: 'Quellen & Neustartindikatoren', history: 'Gespeicherter Updateverlauf',
        count: (retained: number, total: number, exact: boolean) => `${retained} gespeicherte Zeilen · ${exact ? '' : 'mindestens '}${total} Quellereignisse`,
        empty: 'Keine gespeicherten Ereignisse zurückgegeben. Installierte Updates und Patch-Abdeckung bleiben unbekannt.', missing: 'Verlauf nicht verfügbar; installierte Updates und Patch-Abdeckung bleiben unbekannt.',
        source: 'Verlaufsquelle', sourceValue: 'Lokaler Windows Update Agent (WUA), gespeicherter Verlauf', method: 'Prüfmethode',
        historyRead: 'Offline-WUA-Abfrage mit GetTotalHistoryCount und begrenztem QueryHistory (bis zu 64 Ereignisse); keine Online-Suche.', historyZero: 'Offline-WUA-Abfrage GetTotalHistoryCount ergab null gespeicherte Ereignisse; QueryHistory nicht nötig. Keine Online-Suche.', historyPartial: 'Teilweiser WUA-Verlaufsversuch (GetTotalHistoryCount / begrenztes QueryHistory); keine Online-Suche.', noHistoryRead: 'Keine erfolgreiche Verlaufserfassung belegt.',
        note: 'Gespeicherte Ereignisse, kein aktueller Installationsbestand oder Nachweis der Patch-Abdeckung. Keine CVE-Bewertung. Neustartindikatoren gelten nur für die geprüften Quellen. Ausstehende Dateioperationen allein belegen keinen dringenden Neustartbedarf.',
        omitted: 'Einige Verlaufszeilen wurden ausgelassen.', stale: 'Veralteter Kontext; Werte gelten für die ursprüngliche Erfassung.', expired: 'Patch-Kontext nach 24 Stunden abgelaufen.', ahead: 'Patch-Kontext bleibt ausgeblendet, bis die Erfassungszeit geprüft werden kann.', noContext: 'Diese Meldung enthält keine Angaben zum Updateverlauf und zu Neustartindikatoren.',
        reasons: { windows_patch_context_access_denied: 'Zugriff auf Verlauf verweigert.', windows_patch_context_unavailable: 'Verlaufsquelle nicht verfügbar.', windows_patch_context_unsupported_platform: 'Verlaufsquelle nicht unterstützt.', windows_patch_context_invalid_metadata: 'Einige Verlaufsmetadaten waren ungültig.', windows_patch_context_bounds: 'Erfassungsgrenze für Verlauf erreicht.', windows_patch_context_offline_not_verified: 'Rein lokaler Verlaufszugriff konnte nicht bestätigt werden.', windows_patch_context_partial_result: 'Teilweises Verlaufsergebnis.', windows_patch_context_budget_exhausted: 'Zeitbudget für Verlauf erschöpft.' },
    },
};
export function WindowsPatchContextPanel({ resource, machineOnly = false }: { resource: WindowsInventoryResource; machineOnly?: boolean }) {
    const [locale] = useLocale(), c = copy[locale], context = resource.patchContext;
    if (!context) {
        const status = machineOnly ? null : resource.patchContextExpired ? c.expired : resource.patchContextAhead ? c.ahead : resource.snapshot ? c.noContext : null;
        return status && <p role="status" className="windows-inventory-empty">{status}</p>;
    }
    const { os, reboot, history } = context;
    const display = (field: WindowsPatchOSField) => field.quality === 'observed' ? field.value : c[field.quality];
    const states = Object.values(reboot), rebootState = states.includes('pending') ? 'pending' : states.every(state => state === 'clear') ? 'clear' : 'unknown';
    const historyMethod = history.quality === 'observed' ? history.totalCount === 0 ? c.historyZero : c.historyRead : history.quality === 'partial' ? c.historyPartial : c.noHistoryRead;
    return <section className="windows-patch-context" aria-label={c.title}>
        <div className="windows-inventory-section-header">
            <h3>{machineOnly ? c.machine : c.heading}</h3>
            <time className="windows-inventory-times" dateTime={context.collectedAt} title={c.captured}>{fullDate(context.collectedAt)}</time>
        </div>
        <div className="windows-patch-summary">
            <p className="windows-patch-os">{os.edition.quality === 'observed' ? display(os.edition) : `${c.edition} ${display(os.edition)}`} · {c.release} {display(os.release)} · {c.build} {display(os.build)}{os.build.quality === 'observed' && os.revision.quality === 'observed' ? `.${os.revision.value}` : ` · ${c.revision} ${display(os.revision)}`}</p>
            <p className="windows-patch-reboot">{c.reboot} <strong>{rebootState === 'clear' ? c.clearSummary : c[rebootState]}</strong></p>
        </div>
        {resource.patchContextStale && <p role="status" className="windows-inventory-caution">{c.stale}</p>}
        {!machineOnly && <WindowsPatchHistoryResult key={`${resource.view?.deviceId}:${context.grantId}:${context.generationId}:${context.collectedAt}`} history={history}/>}
        <details className="windows-patch-details" key={`${context.grantId}:${context.generationId}:${context.collectedAt}`}>
            <summary>{c.details}</summary>
            <dl className="windows-patch-sources">{(['windowsUpdate', 'servicing', 'fileOperations'] as const).map(key => <div key={key}><dt>{c[key]}</dt><dd>{c[reboot[key]]}</dd></div>)}</dl>
            {!machineOnly && <dl className="windows-patch-evidence"><div><dt>{c.source}</dt><dd>{c.sourceValue}</dd></div><div><dt>{c.method}</dt><dd>{historyMethod}</dd></div></dl>}
            <p className="windows-inventory-exclusions">{machineOnly ? c.machineNote : c.note}</p>
        </details>
    </section>;
}

export function WindowsPatchHistoryResult({ history, compactFilters = false }: { history: WindowsPatchContext['history']; compactFilters?: boolean }) {
    const [locale] = useLocale(), c = copy[locale];
    const historyAvailable = history.quality === 'observed' || history.quality === 'partial';
    return <>
        <div className="windows-inventory-section-header windows-patch-history-heading">
            <h4>{c.history}</h4>
            {historyAvailable && <span className="windows-patch-history-count">{history.quality === 'partial' && <>{c.partial} · </>}{c.count(history.rows.length, history.totalCount, history.countExact)}</span>}
        </div>
        {(history.reason || history.truncated || history.rows.length === 0) && <p role="status" className="windows-patch-history-status">
            {history.reason && <span>{c.reasons[history.reason]}</span>}
            {history.truncated && <span>{c.omitted}</span>}
            {history.rows.length === 0 && (!history.reason || historyAvailable) && <span>{history.quality === 'observed' && history.totalCount === 0 ? c.empty : c.missing}</span>}
        </p>}
        {history.rows.length > 0 && <WindowsPatchHistory rows={history.rows} locale={locale} compactFilters={compactFilters}/>}
    </>;
}
