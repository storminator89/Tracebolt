import { useEffect, useState } from 'react';
import { WindowsHealthPolicyRow, windowsHealthBusyCopy, windowsHealthPolicyRowState } from './windows-health-policy-row';
import type { WindowsHealthEditorControl } from './windows-health-policy-row';
import { getProtectedRequestEpoch } from './api';
import { Cpu, HardDrive, MemoryStick, RefreshCw } from 'lucide-react';
import { inventoryAge } from './complete-packages-types';
import { useLocale } from './i18n';
import type { Device } from './types';
import { fullDate } from './utils';
import type { WindowsCapacityResource } from './windows-capacity-resource';
import { validWindowsCapacityThreshold, windowsCapacityDeviceEligible, windowsCapacityStatus } from './windows-capacity-types';
import type { WindowsCapacityObservation, WindowsCapacityPolicy, WindowsPercentageMetric } from './windows-capacity-types';
import './windows-capacity.css';

const copy = {
    en: { title: 'System-volume capacity policy', scope: 'Caller-visible, quota-aware Windows system-volume allocation. This manager policy uses existing observations.', status: 'Current assessment', disabled: 'Policy disabled', unknown: 'Unknown', 'within-policy': 'Within capacity policy', pending: 'Capacity threshold reached · confirmation pending', pressure: 'Capacity pressure · incident open', refreshing: 'Refreshing capacity policy…', unavailable: 'Capacity policy unavailable. Current assessment is unknown.', noAuthority: 'Current device access could not be verified. Capacity history is hidden.', refresh: 'Refresh capacity policy', observed: 'Current observed allocation', collected: 'Originally collected', received: 'Accepted by manager', sequence: 'Report sequence', evaluated: 'Evaluated by manager', threshold: 'Threshold (%)', revision: 'Policy revision', history: 'Recent capacity incidents', empty: 'No retained capacity incidents.', open: 'Open', recovered: 'Recovered within policy', changed: 'Closed because policy changed', opened: 'Opened', confirmed: 'Last confirmed at or above threshold', resolved: 'Closed at', opening: 'Opening observation', high: 'Last high observation', recovery: 'Recovery observation', id: 'Incident ID', settings: 'Capacity policy settings & limits', enable: 'Enable system-volume capacity policy', save: 'Save capacity policy', saving: 'Saving policy…', cancel: 'Discard changes', readOnly: 'Only a shared administrator with verified access can change this policy. Your current access is read-only.', rules: 'The policy is off by default. Opening requires distinct observations spanning at least 60 seconds at or above the chosen threshold, plus 60 seconds of continuous manager confirmation. Recovery needs distinct observations spanning 60 seconds at or below threshold minus 5 percentage points, plus continuous confirmation. Repeated source samples do not advance either wait. Interrupted evaluation resets these waiting periods.', limits: 'Original collection, receipt and evaluation must each be at most 120 seconds old. Unknown never closes an incident. Changing or disabling policy closes an open episode as policy-changed, without claiming recovery.', scopeLimit: 'This does not assess physical-disk health, other volumes or disk activity. Saving changes only manager policy. It adds no collection, host grant, service action, AI analysis or notification.', retention: 'Up to 100 incidents are retained. Closed episodes older than 30 days are pruned on the next authorized evaluation or policy change. Open episodes remain until recovery or a policy change.', saved: 'Current saved policy confirmed.', uncertain: 'Save outcome is uncertain. The current policy is being checked; do not assume the change was saved. No save is retried automatically.', conflict: 'Policy changed or the save conflicted. Review the current policy before making a new deliberate change.', stale: 'A newer valid observation and manager evaluation are needed. Retained history remains below.', invalid: 'Choose a whole-number threshold from 50 to 99.', policyUnknown: 'Policy has not been verified. Editing stays disabled.', noChange: 'Policy changes close an open incident without recording recovery.' },
    de: { title: 'Kapazitätsrichtlinie des Systemvolumes', scope: 'Für den Aufrufer sichtbare, quotenabhängige Belegung des Windows-Systemvolumes. Diese Manager-Richtlinie nutzt vorhandene Beobachtungen.', status: 'Aktuelle Bewertung', disabled: 'Richtlinie deaktiviert', unknown: 'Unbekannt', 'within-policy': 'Innerhalb der Kapazitätsrichtlinie', pending: 'Kapazitätsschwelle erreicht · Bestätigung ausstehend', pressure: 'Kapazitätsengpass · Vorfall offen', refreshing: 'Kapazitätsrichtlinie wird aktualisiert …', unavailable: 'Kapazitätsrichtlinie nicht verfügbar. Die aktuelle Bewertung ist unbekannt.', noAuthority: 'Die aktuelle Gerätefreigabe konnte nicht bestätigt werden. Der Kapazitätsverlauf ist ausgeblendet.', refresh: 'Kapazitätsrichtlinie aktualisieren', observed: 'Aktuell beobachtete Belegung', collected: 'Ursprünglich erfasst', received: 'Vom Manager akzeptiert', sequence: 'Meldungssequenz', evaluated: 'Vom Manager bewertet', threshold: 'Schwellenwert (%)', revision: 'Richtlinienversion', history: 'Letzte Kapazitätsvorfälle', empty: 'Keine gespeicherten Kapazitätsvorfälle.', open: 'Offen', recovered: 'Innerhalb der Richtlinie erholt', changed: 'Wegen Richtlinienänderung geschlossen', opened: 'Geöffnet', confirmed: 'Zuletzt am oder über dem Schwellenwert bestätigt', resolved: 'Geschlossen am', opening: 'Beobachtung bei Öffnung', high: 'Letzte hohe Beobachtung', recovery: 'Erholungsbeobachtung', id: 'Vorfall-ID', settings: 'Kapazitätsrichtlinie & Grenzen', enable: 'Kapazitätsrichtlinie des Systemvolumes aktivieren', save: 'Kapazitätsrichtlinie speichern', saving: 'Richtlinie wird gespeichert …', cancel: 'Änderungen verwerfen', readOnly: 'Nur ein gemeinsamer Administrator mit bestätigtem Zugriff kann diese Richtlinie ändern. Dein aktueller Zugriff ist nur lesend.', rules: 'Die Richtlinie ist standardmäßig aus. Zum Öffnen sind unterschiedliche Beobachtungen über mindestens 60 Sekunden am oder über dem gewählten Schwellenwert sowie 60 Sekunden fortlaufende Manager-Bestätigung nötig. Die Erholung benötigt unterschiedliche Beobachtungen über 60 Sekunden bei höchstens Schwellenwert minus 5 Prozentpunkten und fortlaufende Bestätigung. Wiederholungen derselben Quellbeobachtung zählen nicht als neue Bestätigung. Eine unterbrochene Bewertung setzt diese Wartezeiten zurück.', limits: 'Ursprüngliche Erfassung, Annahme und Bewertung dürfen jeweils höchstens 120 Sekunden alt sein. Unbekannt schließt keinen Vorfall. Ändern oder Deaktivieren der Richtlinie schließt einen offenen Vorfall wegen Richtlinienänderung, ohne eine Erholung zu behaupten.', scopeLimit: 'Dies bewertet weder den Zustand physischer Datenträger noch andere Volumes oder Datenträgeraktivität. Speichern ändert nur die Manager-Richtlinie. Es entstehen keine neue Erfassung, lokale Freigabe, Dienstaktion, KI-Analyse oder Benachrichtigung.', retention: 'Bis zu 100 Vorfälle werden gespeichert. Geschlossene Vorfälle, die älter als 30 Tage sind, werden bei der nächsten autorisierten Bewertung oder Richtlinienänderung entfernt. Offene bleiben bis zur Erholung oder einer Richtlinienänderung.', saved: 'Aktuell gespeicherte Richtlinie bestätigt.', uncertain: 'Das Speicherergebnis ist unklar. Die aktuelle Richtlinie wird geprüft; gehe nicht davon aus, dass die Änderung gespeichert wurde. Speichern wird nie automatisch wiederholt.', conflict: 'Die Richtlinie wurde geändert oder das Speichern stand im Konflikt. Prüfe die aktuelle Richtlinie, bevor du sie erneut bewusst änderst.', stale: 'Eine neuere gültige Beobachtung und Manager-Bewertung sind nötig. Der gespeicherte Verlauf bleibt unten sichtbar.', invalid: 'Wähle einen ganzzahligen Schwellenwert von 50 bis 99.', policyUnknown: 'Die Richtlinie wurde noch nicht bestätigt. Bearbeiten bleibt deaktiviert.', noChange: 'Richtlinienänderungen schließen einen offenen Vorfall ohne Erholungsnachweis.' },
};
type Copy = typeof copy.en;
/** Shared lifecycle wording; only the metric contract and its source change. */
function policyCopy(locale: 'en' | 'de', metric: WindowsPercentageMetric): Copy {
    const common = copy[locale];
    if (metric === 'disk') return common;
    const cpu = metric === 'cpu', name = cpu ? 'CPU' : 'RAM';
    if (locale === 'de') return {
        ...common, title: cpu ? 'CPU-Prozentrichtlinie' : 'Prozentrichtlinie für physischen RAM',
        scope: cpu ? 'CPU-Prozentwert aus zwei Intervallmessungen von kernel32.GetSystemTimes für die beobachtete Prozessorgruppe. Diese Manager-Richtlinie nutzt vorhandene Beobachtungen.' : 'Nicht sofort verfügbarer physischer RAM: 100 × (ullTotalPhys − ullAvailPhys) / ullTotalPhys aus GlobalMemoryStatusEx. Diese Manager-Richtlinie nutzt vorhandene Beobachtungen.',
        'within-policy': `Innerhalb der ${name}-Richtlinie`, pending: `${name}-Schwelle erreicht · Bestätigung ausstehend`, pressure: `${name}-Engpass · Vorfall offen`,
        refreshing: `${name}-Richtlinie wird aktualisiert …`, unavailable: `${name}-Richtlinie nicht verfügbar. Die aktuelle Bewertung ist unbekannt.`, noAuthority: `Die aktuelle Gerätefreigabe konnte nicht bestätigt werden. Der ${name}-Verlauf ist ausgeblendet.`, refresh: `${name}-Richtlinie aktualisieren`,
        observed: cpu ? 'Beobachteter CPU-Prozentwert' : 'Beobachteter nicht sofort verfügbarer RAM', history: `Letzte ${name}-Vorfälle`, empty: `Keine gespeicherten ${name}-Vorfälle.`, settings: `${name}-Richtlinie & Grenzen`,
        enable: cpu ? 'CPU-Prozentrichtlinie aktivieren' : 'Prozentrichtlinie für physischen RAM aktivieren', save: `${name}-Richtlinie speichern`,
        scopeLimit: (cpu ? 'Dies ist keine CPU-Gesamtmessung über alle Prozessorgruppen und keine Prozess-CPU-Messung.' : 'Dies ist weder Prozess-Arbeitssatz noch zugesicherter Speicher (Commit) oder Auslagerungsdateinutzung.') + ' CPU, RAM und Systemvolume haben unabhängige, standardmäßig deaktivierte Richtlinien. Speichern ändert nur die ausgewählte Manager-Richtlinie. Es entstehen keine neue Erfassung, lokale Freigabe, Dienstaktion, KI-Analyse oder Benachrichtigung.',
    };
    return {
        ...common, title: cpu ? 'CPU percentage policy' : 'Physical RAM percentage policy',
        scope: cpu ? 'CPU percentage from two interval readings of kernel32.GetSystemTimes for the observed processor group. This manager policy uses existing observations.' : 'Physical RAM not immediately available: 100 × (ullTotalPhys − ullAvailPhys) / ullTotalPhys from GlobalMemoryStatusEx. This manager policy uses existing observations.',
        'within-policy': `Within ${name} policy`, pending: `${name} threshold reached · confirmation pending`, pressure: `${name} pressure · incident open`,
        refreshing: `Refreshing ${name} policy…`, unavailable: `${name} policy unavailable. Current assessment is unknown.`, noAuthority: `Current device access could not be verified. ${name} history is hidden.`, refresh: `Refresh ${name} policy`,
        observed: cpu ? 'Observed CPU percentage' : 'Observed RAM not immediately available', history: `Recent ${name} incidents`, empty: `No retained ${name} incidents.`, settings: `${name} policy settings & limits`,
        enable: cpu ? 'Enable CPU percentage policy' : 'Enable physical RAM percentage policy', save: `Save ${name} policy`,
        scopeLimit: (cpu ? 'This is not all-group CPU or per-process CPU usage.' : 'This is not process working set, committed memory or pagefile usage.') + ' CPU, RAM and system volume have independent, default-off policies. Saving changes only the selected manager policy. It adds no collection, host grant, service action, AI analysis or notification.',
    };
}
function Timestamp({ label, value }: { label: string; value: string }) { return <div><dt>{label}</dt><dd><time dateTime={value}>{fullDate(value)}</time></dd></div>; }
function Observation({ value, c }: { value: WindowsCapacityObservation; c: Copy }) { const [locale] = useLocale(); return <dl className="windows-capacity-times"><div><dt>{c.observed}</dt><dd>{value.value.toLocaleString(locale, { minimumFractionDigits: 1, maximumFractionDigits: 1 })} %</dd></div><Timestamp label={c.collected} value={value.collectedAt}/><Timestamp label={c.received} value={value.receivedAt}/><div><dt>{c.sequence}</dt><dd>{value.sequence}</dd></div></dl>; }
function PolicyEditor({ policy, resource, c, allowed, scope }: { policy: WindowsCapacityPolicy | null; resource: WindowsCapacityResource; c: Copy; allowed: boolean; scope: string }) {
    // Keep only a deliberate user edit through temporary verification. An old view
    // or authority is never cached here, and a changed revision cannot inherit it.
    const [draft, setDraft] = useState<{ scope: string; revision: number; enabled: boolean; threshold: string } | null>(null);
    const [conflicted, setConflicted] = useState(false);
    const ownSaveConfirmed = Boolean(draft && policy && resource.notice === 'saved' && policy.revision > draft.revision && policy.enabled === draft.enabled && policy.thresholdPercent === Number(draft.threshold));
    useEffect(() => { if (draft && policy && draft.revision !== policy.revision) { setConflicted(!ownSaveConfirmed); setDraft(null); } }, [draft, policy, ownSaveConfirmed]);
    const activeDraft = draft?.scope === scope && (!policy || draft.revision === policy.revision) ? draft : null;
    const enabled = activeDraft?.enabled ?? policy?.enabled ?? false, threshold = activeDraft?.threshold ?? (policy ? String(policy.thresholdPercent) : '');
    const parsed = /^\d{2}$/.test(threshold) ? Number(threshold) : NaN, valid = validWindowsCapacityThreshold(parsed);
    const changed = Boolean(policy && (enabled !== policy.enabled || parsed !== policy.thresholdPercent));
    const editable = allowed && Boolean(policy) && !resource.saving && !resource.loading && !resource.unresolved && !resource.error;
    const change = (fields: Partial<{ enabled: boolean; threshold: string }>) => { if (editable && policy) { setConflicted(false); setDraft({ scope, revision: policy.revision, enabled, threshold, ...fields }); } };
    return <form className="windows-capacity-form" onSubmit={event => { event.preventDefault(); if (editable && valid && changed && policy) resource.save({ enabled, thresholdPercent: parsed, expectedRevision: policy.revision }); }}>
        {!policy && <p>{c.policyUnknown}</p>}
        {(conflicted || draft && policy && draft.revision !== policy.revision && !ownSaveConfirmed) && resource.notice !== 'conflict' && <p role="status">{c.conflict}</p>}
        <label className="windows-capacity-enable"><input type="checkbox" checked={enabled} disabled={!editable} onChange={event => change({ enabled: event.target.checked })}/>{c.enable}</label>
        <label>{c.threshold}<input type="number" min="50" max="99" step="1" value={threshold} disabled={!editable} onChange={event => change({ threshold: event.target.value })}/></label>
        {policy && !valid && <p role="status">{c.invalid}</p>}
        {policy && <p>{c.revision}: {policy.revision}. {c.noChange}</p>}
        <div className="windows-capacity-actions"><button type="submit" className="button" disabled={!editable || !valid || !changed}>{resource.saving ? c.saving : c.save}</button><button type="button" className="text-button" disabled={!editable || !changed && !conflicted} onClick={() => { setDraft(null); setConflicted(false); }}>{c.cancel}</button></div>
    </form>;
}
export function WindowsCapacityPanel({ device, resource, sessionKey, metadataReady, admin, metric = 'disk', invalidateDraft = false, control, embedded = false }: { device: Device; resource: WindowsCapacityResource; sessionKey: string | null; metadataReady: boolean; admin: boolean; metric?: WindowsPercentageMetric; invalidateDraft?: boolean; control?: WindowsHealthEditorControl; embedded?: boolean }) {
    const [locale] = useLocale(), c = policyCopy(locale, metric), { elapsedMS } = resource, candidate = resource.view;
    const matchesMetric = resource.metric === metric && (metric === 'disk' ? candidate?.schemaVersion === 'tracebolt.windows-capacity-view.v1' : candidate?.schemaVersion === 'tracebolt.windows-resource-view.v1' && candidate.metric === metric);
    const Icon = metric === 'cpu' ? Cpu : metric === 'memory' ? MemoryStick : HardDrive;
    const authority = matchesMetric && metadataReady && windowsCapacityDeviceEligible(device, device.id) && candidate?.deviceId === device.id && sessionKey && Number.isFinite(elapsedMS) && elapsedMS >= 0 && inventoryAge(sessionKey, candidate.serverNow) > elapsedMS && inventoryAge(candidate.certificateExpiresAt, candidate.serverNow) > elapsedMS && device.agentCertificate?.expiresAt && inventoryAge(device.agentCertificate.expiresAt, candidate.serverNow) > elapsedMS && inventoryAge(candidate.serverNow, device.agentCertificate.checkedAt) + elapsedMS >= 0 && inventoryAge(candidate.serverNow, device.agentCertificate.checkedAt) + elapsedMS <= 120000;
    const view = authority && !resource.error && !resource.loading && !resource.saving ? candidate : null;
    const status = view ? windowsCapacityStatus(view, elapsedMS) : 'unknown';
    const editorScope = JSON.stringify([metric, device.id, sessionKey, getProtectedRequestEpoch(), resource.draftGeneration, invalidateDraft, admin, windowsCapacityDeviceEligible(device, device.id), resource.error === 'session' || resource.error === 'authority']);
    if (control) {
        const label = metric === 'cpu' ? 'CPU' : metric === 'memory' ? 'RAM' : locale === 'de' ? 'Systemlaufwerk' : 'System drive';
        return <WindowsHealthPolicyRow title={c.title} label={label} state={windowsHealthPolicyRowState(resource, view?.policy, status, metadataReady)}
            assessment={c[status]} variant={status === 'pressure' || status === 'pending' ? 'attention' : status === 'within-policy' ? 'ok' : undefined} admin={admin} control={control}/>;
    }
    const settings = <>
        {!admin && <p>{c.readOnly}</p>}
        <PolicyEditor key={editorScope} scope={editorScope} policy={view?.policy ?? null} resource={resource} c={c} allowed={admin}/>
    </>;
    return <section className="windows-capacity" data-metric={metric} aria-label={c.title}>
        <header><h2><Icon size={16} aria-hidden="true"/>{c.title}</h2>{!embedded && <button type="button" className="text-button" disabled={resource.loading || resource.saving || !metadataReady || !sessionKey || !windowsCapacityDeviceEligible(device, device.id) || resource.error === 'session'} onClick={resource.refresh}><RefreshCw size={14} aria-hidden="true"/>{c.refresh}</button>}</header>
        <div className="windows-capacity-assessment" data-state={status}><span className="sr-only">{c.status}</span><strong>{c[status]}</strong></div>
        {!view && <p role="status">{resource.saving ? c.saving : resource.loading ? c.refreshing : resource.error === 'busy' ? windowsHealthBusyCopy[locale] : resource.error && resource.error !== 'authority' ? c.unavailable : c.noAuthority}</p>}
        {resource.notice && <p role="status">{c[resource.notice]}</p>}
        {embedded && settings}
        {view && <>
            {view.policy.enabled && <dl className="windows-capacity-times"><div><dt>{c.threshold}</dt><dd>{view.policy.thresholdPercent} %</dd></div>{view.evaluatedAt && <Timestamp label={c.evaluated} value={view.evaluatedAt}/>}</dl>}
            {status !== 'unknown' && view.observation && <Observation value={view.observation} c={c}/>}
            {status === 'unknown' && <p role="status">{c.stale}</p>}
            {view.incidents.length === 0 ? view.policy.enabled && <p>{c.empty}</p> : <><h3>{c.history}</h3><ol className="windows-capacity-incidents">{view.incidents.map(row => <li key={row.id}>
                <div className="windows-capacity-incident-heading"><strong>{row.resolvedAt ? row.closedReason === 'policy-changed' ? c.changed : c.recovered : c.open}</strong><span>{c.id}: <code>{row.id}</code></span></div>
                <dl className="windows-capacity-times"><Timestamp label={c.opened} value={row.openedAt}/><Timestamp label={c.confirmed} value={row.lastConfirmedAt}/><div><dt>{c.threshold}</dt><dd>{row.thresholdPercent} %</dd></div><div><dt>{c.revision}</dt><dd>{row.policyRevision}</dd></div>{row.resolvedAt && <Timestamp label={c.resolved} value={row.resolvedAt}/>}</dl>
                <details className="windows-incident-record"><summary>{locale === 'de' ? 'Messnachweise' : 'Observation evidence'}</summary>
                    <section><h4>{c.opening}</h4><Observation value={row.openingObservation} c={c}/></section>
                    <section><h4>{c.high}</h4><Observation value={row.lastHighObservation} c={c}/></section>
                    {row.recoveryObservation && <section><h4>{c.recovery}</h4><Observation value={row.recoveryObservation} c={c}/></section>}
                </details>
            </li>)}</ol></>}
        </>}
        <details className="windows-inventory-scope"><summary>{embedded ? (locale === 'de' ? 'Quelle und Prüfregeln' : 'Source and check rules') : c.settings}</summary>
            {!embedded && settings}
            <div className="windows-health-explanation"><p>{c.scope}</p><p>{c.rules}</p><p>{c.limits}</p><p>{c.scopeLimit}</p><p>{c.retention}</p></div>
        </details>
    </section>;
}
