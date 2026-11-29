import { useId, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { useLocale } from './i18n';
import type { Device } from './types';
import { WindowsCapacityPanel } from './windows-capacity';
import { useWindowsCapacity } from './windows-capacity-resource';
import { windowsCapacityDeviceEligible } from './windows-capacity-types';
import type { WindowsPercentageMetric } from './windows-capacity-types';
import { WindowsContactPanel } from './windows-contact';
import { useWindowsContact } from './windows-contact-resource';
import { windowsContactDeviceEligible } from './windows-contact-types';
import { WindowsEventsPanel } from './windows-events';
import { WindowsHealthSummary } from './windows-health';
import type { WindowsInventoryResource } from './windows-inventory-resource';
import { WindowsServiceHealthPanel } from './windows-service-health';
import { useWindowsServiceHealth } from './windows-service-health-resource';
import { WindowsServiceHealthCompletePanel } from './windows-service-health-complete';
import { useWindowsServiceHealthComplete } from './windows-service-health-complete-resource';
import { completeServicePickerCopy } from './windows-service-health-complete-copy';
import './windows-health-workspace.css';

type Detail = WindowsPercentageMetric | 'contact' | 'services';
const labels = {
    de: { refresh: 'Status aktualisieren', policies: 'Prüfregeln' },
    en: { refresh: 'Refresh status', policies: 'Check policies' },
};

export function WindowsHealthWorkspace({ device, inventory, sessionKey, metadataReady, invalidateDraft, admin, serviceSource, onServiceSource, onOpenStorage, onOpenLogs }: {
    device: Device;
    inventory: WindowsInventoryResource;
    sessionKey: string | null;
    metadataReady: boolean;
    invalidateDraft: boolean;
    admin: boolean;
    serviceSource: 'complete' | 'preview';
    onServiceSource: (source: 'complete' | 'preview') => void;
    onOpenStorage: () => void;
    onOpenLogs: () => void;
}) {
    const [locale] = useLocale(), c = labels[locale], sources = completeServicePickerCopy[locale], id = useId();
    const [{ detail, visited }, setEditor] = useState<{ detail: Detail | null; visited: ReadonlySet<Detail> }>({ detail: null, visited: new Set() });
    const percentage = metadataReady && windowsCapacityDeviceEligible(device, device.id);
    const contact = useWindowsContact(device.id, metadataReady && windowsContactDeviceEligible(device, device.id), sessionKey);
    const disk = useWindowsCapacity(device.id, percentage, sessionKey, admin, device.agentCertificate);
    const cpu = useWindowsCapacity(device.id, percentage, sessionKey, admin, device.agentCertificate, 'cpu');
    const memory = useWindowsCapacity(device.id, percentage, sessionKey, admin, device.agentCertificate, 'memory');
    const legacy = useWindowsServiceHealth(device.id, percentage && serviceSource === 'preview', sessionKey, admin, device.agentCertificate);
    const complete = useWindowsServiceHealthComplete(device.id, percentage && serviceSource === 'complete', sessionKey, admin, device.agentCertificate);
    const service = serviceSource === 'complete' ? complete : legacy;
    const policy = { device, sessionKey, metadataReady, invalidateDraft, admin };
    const resources = { disk, cpu, memory };
    const metrics = ['cpu', 'memory', 'disk'] as const;
    const busy = inventory.loading || contact.loading || service.loading || service.saving || metrics.some(metric => resources[metric].loading || resources[metric].saving);
    const refresh = () => {
        inventory.refresh();
        contact.refresh();
        metrics.forEach(metric => resources[metric].refresh());
        service.refresh();
    };
    const control = (kind: Detail) => ({
        id: `${id}-${kind}`,
        expanded: detail === kind,
        toggle: () => setEditor(previous => ({ detail: previous.detail === kind ? null : kind, visited: new Set([...previous.visited, kind]) })),
    });
    const services = (embedded: boolean) => {
        const row = embedded ? undefined : control('services');
        return serviceSource === 'complete'
            ? <WindowsServiceHealthCompletePanel {...policy} resource={complete} embedded={embedded} control={row} editorVisible={detail === 'services'}/>
            : <WindowsServiceHealthPanel {...policy} resource={legacy} embedded={embedded} control={row}/>;
    };
    return <div className="windows-health-workspace">
        <WindowsHealthSummary device={device} resource={inventory} sessionKey={sessionKey} metadataReady={metadataReady} showContact={false} onOpenStorage={onOpenStorage}
            actions={<button type="button" className="button small" disabled={busy || !metadataReady || !sessionKey || inventory.error === 'session'} onClick={refresh}><RefreshCw size={14} aria-hidden="true"/>{c.refresh}</button>}
            contact={<WindowsContactPanel device={device} resource={contact} sessionKey={sessionKey} metadataReady={metadataReady} control={control('contact')}/>}/>
        <div className="windows-health-editor" id={control('contact').id} hidden={detail !== 'contact'}>
            {detail === 'contact' && <WindowsContactPanel device={device} resource={contact} sessionKey={sessionKey} metadataReady={metadataReady} embedded/>}
        </div>
        <section className="windows-health-policy-list" aria-label={c.policies}>
            <h2>{c.policies}</h2>
            {metrics.map(metric => <div key={metric}>
                <WindowsCapacityPanel {...policy} metric={metric} resource={resources[metric]} control={control(metric)}/>
                <div className="windows-health-editor" id={control(metric).id} hidden={detail !== metric}>
                    {visited.has(metric) && <WindowsCapacityPanel {...policy} metric={metric} resource={resources[metric]} embedded/>}
                </div>
            </div>)}
            <div>
                {services(false)}
                <div className="windows-health-editor" id={control('services').id} hidden={detail !== 'services'}>
                    {visited.has('services') && <><label className="windows-health-service-source">{sources.sourceLabel}
                        <select value={serviceSource} disabled={service.saving} onChange={event => onServiceSource(event.target.value as 'complete' | 'preview')}>
                            <option value="complete">{sources.full}</option>
                            <option value="preview">{sources.legacy}</option>
                        </select>
                    </label>
                    {services(true)}</>}
                </div>
            </div>
        </section>
        <WindowsEventsPanel resource={inventory} onOpenLogs={onOpenLogs} compact/>
    </div>;
}
