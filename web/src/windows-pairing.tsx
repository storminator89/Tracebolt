import { useEffect, useState } from 'react';
import { ChevronDown, FolderOpen, RefreshCw, ShieldCheck } from 'lucide-react';
import { useLocale } from './i18n';
import type { EnrollmentBootstrap } from './enrollment-types';

type Trust = Pick<EnrollmentBootstrap, 'managerInstanceId' | 'enrollmentOrigin' | 'agentOrigin' | 'serverCaPem' | 'issuerRootPem' | 'issuerPem'>;

// Match the native review order, including all certificates in the server bundle.
// These are comparison values only. A matching file cannot approve a device.
export async function windowsTrustDigests(config: Trust) {
    const certificates = [config.serverCaPem, config.issuerRootPem, config.issuerPem]
        .flatMap(pem => pem.split('-----END CERTIFICATE-----').filter(block => block.trim()));
    return Promise.all(certificates.map(async block => {
        const der = atob(block.replace('-----BEGIN CERTIFICATE-----', '').replace(/\s/g, ''));
        const bytes = Uint8Array.from(der, char => char.charCodeAt(0));
        const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
        return Array.from(digest, value => value.toString(16).padStart(2, '0')).join('');
    }));
}

export function WindowsTrust({ config }: { config: Trust }) {
    const de = useLocale()[0] === 'de';
    const [digests, setDigests] = useState<string[] | null>();
    useEffect(() => {
        let active = true;
        setDigests(undefined);
        windowsTrustDigests(config).then(result => { if (active) setDigests(result); }, () => { if (active) setDigests(null); });
        return () => { active = false; };
    }, [config]);
    return <details className="enrollment-context windows-trust">
        <summary>{de ? 'Werte zum Vergleich mit Setup' : 'Values to compare with Setup'}<ChevronDown size={16} aria-hidden="true"/></summary>
        <p>{de ? 'Prüfe alle Werte zusätzlich bei einer vertrauten Ansprechperson. Bei Abweichungen brich vor der Installation ab.' : 'Confirm every value independently with your trusted administrator. Stop before installing if any value differs.'}</p>
        <dl>
            <div><dt>Manager ID</dt><dd>{config.managerInstanceId}</dd></div>
            <div><dt>{de ? 'Anmeldung' : 'Enrollment'}</dt><dd>{config.enrollmentOrigin}</dd></div>
            <div><dt>{de ? 'Gerätedaten' : 'Agent'}</dt><dd>{config.agentOrigin}</dd></div>
            {digests?.map((digest, index) => <div key={index}><dt>Trust SHA-256 {index + 1}</dt><dd><code>{digest}</code></dd></div>)}
        </dl>
        {digests === null && <p role="alert">{de ? 'Fingerabdrücke hier nicht verfügbar. Lass sie vor der Installation unabhängig prüfen.' : 'Fingerprints unavailable here. Have them checked independently before installing.'}</p>}
    </details>;
}

export function WindowsPairing({ config, refreshing, onCheck }: {
    config: Trust; refreshing: boolean; onCheck: () => void;
}) {
    const de = useLocale()[0] === 'de';
    return <div className="windows-pairing">
        <div className="windows-task">
            <FolderOpen aria-hidden="true" size={20}/>
            <div><h3>{de ? 'Öffne Tracebolt Setup auf dem PC' : 'Open Tracebolt Setup on the PC'}</h3>
            <p>{de ? 'Speichere die Datei im selben Ordner wie Setup. Falls Setup sie nicht erkennt, wähle sie über „Choose file“ aus.' : 'Save the file next to Setup. If Setup doesn’t find it, select it with “Choose file”.'}</p></div>
        </div>
        <div className="windows-task">
            <ShieldCheck aria-hidden="true" size={20}/>
            <div><h3>{de ? 'Prüfe den Manager und die Zugriffe' : 'Check the manager and permissions'}</h3>
            <p>{de ? 'Vergleiche die Werte unabhängig. Bestätige auf dem PC die 21 Lesebereiche, den automatischen Dienststart und die Geräteidentität. Wähle „Install“.' : 'Verify the values independently. On the PC, review the 21 read scopes, automatic service startup and device identity. Choose “Install”.'}</p></div>
        </div>
        <WindowsTrust config={config}/>
        <div className="windows-wait">
            <span role="status">{de ? 'Warte auf diesen PC. Der Gerätevergleich öffnet sich hier automatisch.' : 'Waiting for this PC. Device comparison will open here automatically.'}</span>
            <button type="button" className="button" onClick={onCheck} disabled={refreshing}><RefreshCw size={15} className={refreshing ? 'spin' : ''} aria-hidden="true"/>{de ? 'Jetzt prüfen' : 'Check now'}</button>
        </div>
    </div>;
}
