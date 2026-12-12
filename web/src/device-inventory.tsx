import { InventoryNavigation, SectionIcon } from './device-explorer';
import type { LinuxCVEUpdateReview } from './linux-cve-update-review';
import { useEffect, useId, useState } from 'react';
import { useOperator } from './auth';
import { useLocale } from './i18n';
import type { LinuxInventorySection } from './device-route';
import { OperationalInventoryPanel } from './operational';
import { CompletePackagesPanel } from './complete-packages';
import { DeviceCachedUpdates } from './cached-updates';
import { CompleteUpdatesPanel } from './complete-updates';
import { PackageUpdatesWorkspace } from './package-updates';
import { SystemInventoryPanel } from './system-inventory';
import { CompleteOverviewPanel } from './complete-overview';
import { LinuxProcessWatches } from './linux-process-watches';
import './complete-packages.css';
import './device-security.css';

/** Only the selected inventory source is mounted. Switching a tab destroys its
 * private request/cursor state instead of stacking multiple partial previews. */
export function DeviceInventoryWorkspace({ deviceId, initialSource, onSelectSection, onOpenLogs, cveReview, cveReviewExpired, onClearCVEReview }: { deviceId: string; initialSource?: LinuxInventorySection; onSelectSection?: (section: LinuxInventorySection) => void; onOpenLogs?: (unit: string) => void; cveReview?: LinuxCVEUpdateReview | null; cveReviewExpired?: boolean; onClearCVEReview?: () => void }) {
    const operator = useOperator(), [locale] = useLocale(), [selected, setSelected] = useState<LinuxInventorySection>(operator?.mode === 'lan' && operator.authenticated ? initialSource ?? 'packages' : 'preview'), id = useId();
    const authorized = operator?.mode === 'lan' && operator.authenticated;
    useEffect(() => { if (initialSource === 'packages' || initialSource === 'updates') document.getElementById(`${id}-${initialSource}`)?.focus(); }, [id, initialSource]);
    const select = (value: LinuxInventorySection) => {
        if (value === selected) return;
        onClearCVEReview?.();
        setSelected(value);
        onSelectSection?.(value);
    };
    const tabs: { key: LinuxInventorySection; text: string }[] = authorized ? [{ key: 'processes', text: locale === 'de' ? 'Prozesse' : 'Processes' }, { key: 'volumes', text: 'Mounts' }, { key: 'packages', text: locale === 'de' ? 'Pakete' : 'Packages' }, { key: 'updates', text: 'Updates' }, { key: 'services', text: locale === 'de' ? 'Dienste' : 'Services' }, { key: 'sockets', text: locale === 'de' ? 'Verbindungen' : 'Connections' }] : [{ key: 'preview', text: locale === 'de' ? 'Begrenzte Vorschau' : 'Bounded preview' }];
    if (authorized && selected === 'preview') tabs.push({ key: 'preview', text: locale === 'de' ? 'Ältere begrenzte Vorschau' : 'Legacy bounded preview' });
    return <div className="inventory-workspace">
        <InventoryNavigation section={selected}><div className="inventory-navigation">
            <div className="inventory-source-tabs" role="tablist" aria-label={locale === 'de' ? 'Inventarquelle' : 'Inventory source'}>{tabs.map((tab, index) =>
                <button key={tab.key} id={`${id}-${tab.key}`} role="tab" aria-selected={selected === tab.key} aria-controls={`${id}-panel`} tabIndex={selected === tab.key ? 0 : -1} onClick={() => select(tab.key)} onKeyDown={event => {
                    const next = event.key === 'ArrowRight' || event.key === 'ArrowDown' ? (index + 1) % tabs.length : event.key === 'ArrowLeft' || event.key === 'ArrowUp' ? (index + tabs.length - 1) % tabs.length : event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 : null;
                    if (next !== null) { event.preventDefault(); select(tabs[next].key); document.getElementById(`${id}-${tabs[next].key}`)?.focus(); }
                }}><SectionIcon section={tab.key}/>{tab.text}</button>)}</div>
            {authorized && <details className="device-legacy-sources inventory-legacy-source" onToggle={event => { if (!event.currentTarget.open && selected === 'preview') select('packages'); }} open={selected === 'preview' ? true : undefined}>
                <summary>{locale === 'de' ? 'Ältere Inventarquelle' : 'Legacy inventory source'}</summary><button type="button" id={`${id}-open-preview`} className="button small" aria-pressed={selected === 'preview'} aria-label={locale === 'de' ? 'Begrenzte Vorschau öffnen' : 'Open bounded preview'} onClick={() => select('preview')}>{locale === 'de' ? 'Vorschau öffnen' : 'Open preview'}</button>
            </details>}
        </div></InventoryNavigation>
        <div className="inventory-panel" role="tabpanel" id={`${id}-panel`} aria-labelledby={`${id}-${selected}`}>
        {selected === 'preview' && <><p className="inventory-preview-intro">{locale === 'de' ? 'Begrenzte Stichprobe, keine vollständigen Inventarzahlen.' : 'Bounded sample, not full inventory totals.'}</p><OperationalInventoryPanel deviceId={deviceId}/></>}
        {authorized && (selected === 'processes' || selected === 'volumes') && <CompleteOverviewPanel deviceId={deviceId} section={selected} sessionKey={operator.expiresAt ?? undefined}/>}
        {authorized && selected === 'processes' && <LinuxProcessWatches deviceId={deviceId}/>}
        {authorized && selected === 'packages' && <CompletePackagesPanel deviceId={deviceId} sessionKey={operator.expiresAt ?? undefined} inline/>}
        {authorized && selected === 'updates' && <DeviceUpdatesWorkspace key={`${deviceId}:${operator.expiresAt ?? ''}`} deviceId={deviceId} sessionKey={operator.expiresAt ?? null} cveReview={cveReview} cveReviewExpired={cveReviewExpired} onClearCVEReview={onClearCVEReview}/>}
        {authorized && (selected === 'services' || selected === 'sockets') && <SystemInventoryPanel deviceId={deviceId} section={selected} sessionKey={operator.expiresAt ?? undefined} onOpenLogs={onOpenLogs}/>}
        </div>
    </div>;
}

/** The separately consented complete generation and older bounded preview share
 * storage admission. Mount only the chosen reader, just as the source tabs do. */
function DeviceUpdatesWorkspace({ deviceId, sessionKey, cveReview, cveReviewExpired, onClearCVEReview }: { deviceId: string; sessionKey: string | null; cveReview?: LinuxCVEUpdateReview | null; cveReviewExpired?: boolean; onClearCVEReview?: () => void }) {
    const [source, setSource] = useState('complete'), [locale] = useLocale(), id = useId();
    return <>
        <div className="inventory-update-source">
            <label htmlFor={id}>{locale === 'de' ? 'Updateansicht' : 'Update view'}</label>
            <select id={id} value={source} onChange={event => { onClearCVEReview?.(); setSource(event.target.value); }}>
                <option value="complete">{locale === 'de' ? 'Vollständige Kandidaten' : 'Complete candidates'}</option>
                <option value="preview">{locale === 'de' ? 'Begrenzte Vorschau' : 'Limited preview'}</option>
            </select>
        </div>
        <PackageUpdatesWorkspace deviceId={deviceId} sessionKey={sessionKey} source={source}>{source === 'complete' ? <CompleteUpdatesPanel deviceId={deviceId} sessionKey={sessionKey ?? undefined} cveReview={cveReview} cveReviewExpired={cveReviewExpired} onClearCVEReview={onClearCVEReview}/> : <DeviceCachedUpdates deviceId={deviceId} sessionKey={sessionKey}/>}</PackageUpdatesWorkspace>
    </>;
}
