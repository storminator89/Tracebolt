import type { LinuxCVEUpdateReview } from './linux-cve-update-review';
import { useId, useState } from 'react';
import { Boxes, PackageSearch } from 'lucide-react';
import { useOperator } from './auth';
import { useLocale } from './i18n';
import { LinuxCVEPanel } from './linux-cve';
import { SecurityCoveragePanel } from './security-coverage';
import { PackageObservationsPanel } from './package-observations';
import './device-security.css';

type Source = 'current' | 'legacy-coverage' | 'legacy-packages';
const copy = {
    en: {
        title: 'Security', openPackages: 'Open Packages', openUpdates: 'Open Updates',
        source: 'Diagnostic source', current: 'Current CVE warnings', coverage: 'Legacy inventory sample', metadata: 'Legacy package metadata',
        access: 'Authenticated LAN operator access is required.',
    },
    de: {
        title: 'Sicherheit', openPackages: 'Pakete öffnen', openUpdates: 'Updates öffnen',
        source: 'Diagnosequelle', current: 'Aktuelle CVE-Warnungen', coverage: 'Ältere Inventarstichprobe', metadata: 'Ältere Paketmetadaten',
        access: 'Ein authentifizierter LAN-Operator-Zugang ist erforderlich.',
    },
};

/** Security opens with current CVE warnings. Explicit source changes mount
 * one legacy reader in place of the current reader. */
export function DeviceSecurityWorkspace({ deviceId, sessionKey, onOpenPackages, onOpenUpdates, onReviewUpdates }: { deviceId: string; sessionKey?: string | number; onOpenPackages: () => void; onOpenUpdates: () => void; onReviewUpdates?: (value: LinuxCVEUpdateReview) => void }) {
    const operator = useOperator(), [locale] = useLocale();
    if (operator?.mode !== 'lan' || !operator.authenticated) return <p>{copy[locale].access}</p>;
    return <DeviceSecuritySession key={JSON.stringify([deviceId, sessionKey ?? null, operator.expiresAt ?? null])} deviceId={deviceId} sessionKey={sessionKey} onOpenPackages={onOpenPackages} onOpenUpdates={onOpenUpdates} onReviewUpdates={onReviewUpdates}/>;
}

function DeviceSecuritySession({ deviceId, sessionKey, onOpenPackages, onOpenUpdates, onReviewUpdates }: { deviceId: string; sessionKey?: string | number; onOpenPackages: () => void; onOpenUpdates: () => void; onReviewUpdates?: (value: LinuxCVEUpdateReview) => void }) {
    const [locale] = useLocale(), labels = copy[locale], id = useId(), [source, setSource] = useState<Source>('current');
    return <section className="device-security-workspace" aria-label={labels.title}>
        <div className="device-security-heading">
            <div className="device-legacy-sources"><label htmlFor={`${id}-source`}>{labels.source}</label><select id={`${id}-source`} value={source} onChange={event => setSource(event.target.value as Source)}>
                <option value="current">{labels.current}</option><option value="legacy-coverage">{labels.coverage}</option><option value="legacy-packages">{labels.metadata}</option>
            </select></div>
            <div className="device-security-sources">
                <button type="button" className="text-button" onClick={onOpenPackages}><Boxes size={15} aria-hidden="true"/>{labels.openPackages}</button>
                <button type="button" className="text-button" onClick={onOpenUpdates}><PackageSearch size={15} aria-hidden="true"/>{labels.openUpdates}</button>
            </div>
        </div>
        {source === 'current' && <LinuxCVEPanel deviceId={deviceId} sessionKey={sessionKey} onReviewUpdates={onReviewUpdates}/>}
        {source === 'legacy-coverage' && <SecurityCoveragePanel deviceId={deviceId} sessionKey={sessionKey}/>}
        {source === 'legacy-packages' && <PackageObservationsPanel deviceId={deviceId} sessionKey={sessionKey} inline/>}
    </section>;
}
