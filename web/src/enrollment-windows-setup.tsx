import { useEffect, useId, useRef, useState } from 'react';
import { ArrowDownToLine, ChevronDown, Fingerprint, ListChecks, MonitorCheck, PackageOpen, TriangleAlert } from 'lucide-react';
import { useLocale } from './i18n';
import { checkWindowsSetupFile, WINDOWS_SETUP_LINKS, WINDOWS_SETUP_RELEASE } from './windows-setup-release';
import type { WindowsSetupFileResult } from './windows-setup-release';

const copy = {
    en: {
        prepare: 'Windows Setup',
        before: 'Check Setup before creating the 10-minute invitation.',
        automatic: 'Create the configuration below for a matching installer that supports tokenless setup. For preview.3, select “use an invitation token”.',
        approvals: 'Approve installation, persistent identity and the 21 Read admin scopes separately on the device.',
        requirements: 'Unsigned preview for fresh x64 devices. Local admin approval required. Windows 11 unverified. Keep Windows and endpoint protection on.',
        download: 'Download Setup · preview.3', guide: 'Installation guide',
        expected: 'Expected file', size: 'Exact size', bytes: 'bytes',
        check: 'Check downloaded Setup (optional)', local: 'Checked in this browser, never uploaded or run.',
        checking: 'Checking the local file…',
        matched: 'File matches the selected preview.3 Setup bytes. It remains unsigned; this is not publisher trust or permission to install.',
        'different-file': 'File does not match the selected Setup name, size or SHA-256. Do not run it as this preview. Use the release download and check again.',
        unavailable: 'Local file checking is unavailable in this browser. Use the release guide to verify SHA-256 independently before running Setup.',
        failed: 'The local file could not be checked. No verification result is available. Select it again or follow the release guide.',
        evidence: 'Check file & release details',
        limits: 'Native evidence covers three Server 2025 Setup cases. Real Linux manager and dashboard operation, full provider access and reboot remain unverified.',
        manager: 'Prepare the matching Linux manager and frontend with approved enrollment and TLS material. Setup checks compatibility before writing changes.',
        source: 'Matching manager source', provenance: 'Release and native evidence', manifest: 'Release manifest',
        comparison: 'Compare this release and hash with an independently trusted source. A modified dashboard can replace both. No Authenticode signature is provided.',
        http: 'Published preview.3 is TLS-only. HTTP tests require reviewed, matching source builds and explicit approval of the plaintext risk.',
        install: 'Install and verify Windows',
        stepTitles: ['Open the public configuration', 'Review local permissions', 'Compare the device identity', 'Verify the first report'],
        stepLocations: ['On the Windows device', 'In Windows Setup', 'Windows Setup and this dashboard', 'In this dashboard'],
        interrupted: 'Setup interrupted?',
        steps: [
            'Download the public bootstrap below to a local folder on the Windows device, such as Downloads, then choose it in Setup. Copy it off CD/DVD or a network share first; links are not accepted. Compare the manager identity, origins and full trust fingerprints independently.',
            'Review the 21 local Read admin scopes and the unchecked service, persistent-identity and trust approvals. This dashboard invitation does not grant those scopes. Source HTTP tests require their separate plaintext-risk acknowledgement.',
            'Enter the invitation only in Setup’s separate hidden-input console. Keep Setup and the console open; compare the full device fingerprint and comparison value here before approving the device.',
            'After Setup requests service start, open the device and check for a fresh authenticated report and actual source coverage. An activated identity or a running service alone does not prove reporting.',
        ],
        interruption: 'If Setup stops after making changes, retain all state for administrator review. Fresh Setup cannot overwrite or reset it; service removal retains files, keys and state.',
    },
    de: {
        prepare: 'Windows-Setup',
        before: 'Setup vor dem Erstellen der 10-Minuten-Einladung prüfen.',
        automatic: 'Unten die Konfiguration für einen passenden Installer ohne Token erstellen. Für Preview.3 „Einladung mit Token verwenden“ wählen.',
        approvals: 'Installation, dauerhafte Identität und die 21 Read-admin-Bereiche separat am Gerät freigeben.',
        requirements: 'Unsignierte Vorschau für frische x64-Geräte. Lokale Adminfreigabe nötig. Windows 11 ungeprüft. Windows- und Endgeräteschutz eingeschaltet lassen.',
        download: 'Setup herunterladen · Preview.3', guide: 'Installationsanleitung',
        expected: 'Erwartete Datei', size: 'Exakte Größe', bytes: 'Bytes',
        check: 'Heruntergeladenes Setup prüfen (optional)', local: 'Die Datei wird nur im Browser geprüft, weder hochgeladen noch ausgeführt.',
        checking: 'Lokale Datei wird geprüft…',
        matched: 'Die Datei entspricht den ausgewählten Preview.3-Setup-Bytes. Sie bleibt unsigniert; dies belegt weder Herausgebervertrauen noch eine Installationsfreigabe.',
        'different-file': 'Name, Größe oder SHA-256 entsprechen nicht dem ausgewählten Setup. Die Datei nicht als diesen Preview ausführen. Den Release-Download verwenden und erneut prüfen.',
        unavailable: 'Die lokale Dateiprüfung ist in diesem Browser nicht verfügbar. SHA-256 vor Ausführung anhand der Release-Anleitung unabhängig prüfen.',
        failed: 'Die lokale Datei konnte nicht geprüft werden. Es liegt kein Prüfergebnis vor. Erneut auswählen oder der Release-Anleitung folgen.',
        evidence: 'Datei prüfen & Release-Details',
        limits: 'Drei Setup-Fälle sind unter Server 2025 geprüft. Der Betrieb mit Linux-Manager und Dashboard, vollständiger Provider-Zugriff und Neustart sind ungeprüft.',
        manager: 'Passenden Linux-Manager und Frontend mit freigegebenen Enrollment- und TLS-Daten vorbereiten. Setup prüft die Kompatibilität vor Änderungen.',
        source: 'Passender Manager-Quellstand', provenance: 'Release und native Nachweise', manifest: 'Release-Manifest',
        comparison: 'Release und Hash mit einer unabhängig vertrauenswürdigen Quelle vergleichen. Ein manipuliertes Dashboard kann beides ersetzen. Es liegt keine Authenticode-Signatur vor.',
        http: 'Der veröffentlichte Preview.3 unterstützt nur TLS. HTTP-Tests brauchen passende, geprüfte Builds aus dem Quellcode und eine ausdrückliche Freigabe des Klartextrisikos.',
        install: 'Windows installieren und prüfen',
        stepTitles: ['Öffentliche Konfiguration öffnen', 'Lokale Berechtigungen prüfen', 'Geräteidentität vergleichen', 'Ersten Bericht prüfen'],
        stepLocations: ['Auf dem Windows-Gerät', 'Im Windows-Setup', 'Windows-Setup und dieses Dashboard', 'In diesem Dashboard'],
        interrupted: 'Setup abgebrochen?',
        steps: [
            'Die öffentliche Bootstrap-Datei unten herunterladen und auf dem Windows-Gerät in einem lokalen Ordner wie Downloads im Setup auswählen. Von CD/DVD oder einer Netzwerkfreigabe zuerst dorthin kopieren; Verknüpfungen sind nicht zulässig. Manager-Identität, Ziele und vollständige Vertrauens-Fingerabdrücke unabhängig vergleichen.',
            'Die 21 lokalen Read-admin-Bereiche sowie die ungeprüften Zustimmungen zu Dienst, dauerhafter Identität und Vertrauensvergleich prüfen. Diese Dashboard-Einladung gewährt diese Bereiche nicht. HTTP-Quelltests benötigen eine separate Klartext-Risikobestätigung.',
            'Die Einladung ausschließlich in der separaten verdeckten Setup-Konsole eingeben. Setup und Konsole geöffnet lassen; hier vor der Gerätefreigabe den vollständigen Geräte-Fingerabdruck und Vergleichswert vergleichen.',
            'Nach der Dienststart-Anforderung das Gerät öffnen und einen frischen authentifizierten Bericht samt tatsächlicher Quellenabdeckung prüfen. Eine aktivierte Identität oder ein laufender Dienst allein belegen keine Berichterfassung.',
        ],
        interruption: 'Bei einem Abbruch nach Änderungen den Zustand für die Administratorprüfung erhalten. Frisches Setup überschreibt oder setzt ihn nicht zurück; die Dienstentfernung erhält Dateien, Schlüssel und Zustand.',
    },
} as const;

const external = { target: '_blank', rel: 'noopener noreferrer', referrerPolicy: 'no-referrer' } as const;

export function WindowsSetupPreparation({ insecureTest, withToken }: { insecureTest: boolean; withToken: boolean }) {
    const [locale] = useLocale(), c = copy[locale];
    // Unmount the checker on transport/mode changes: the pinned TLS-only Setup
    // accepts invitation bootstraps, not the newer automatic-bootstrap schema.
    if (insecureTest) return <div className="enrollment-message">
        <div><p>{c.http}</p>{withToken && <p>{c.before}</p>}<p>{c.approvals}</p></div>
    </div>;
    if (!withToken) return <p className="enrollment-intro">{c.automatic}</p>;
    return <WindowsSetupTLSPreparation/>;
}

function WindowsSetupTLSPreparation() {
    const [locale] = useLocale(), c = copy[locale];
    const id = useId();
    const [result, setResult] = useState<WindowsSetupFileResult | 'checking' | null>(null);
    const generation = useRef(0);
    // File reads and WebCrypto cannot be canceled. Discard results from an older
    // selection or unmounted dialog; do not restore a stale positive result.
    useEffect(() => () => { generation.current++; }, []);
    const check = async (file: File | undefined) => {
        const current = ++generation.current;
        setResult(file ? 'checking' : null);
        if (!file) return;
        const next = await checkWindowsSetupFile(file);
        if (generation.current === current) setResult(next);
    };
    return <section className="enrollment-windows-prepare" aria-label={c.prepare}>
        <div className="enrollment-windows-downloads">
            <h3>{c.prepare}</h3>
            <a className="button" href={WINDOWS_SETUP_LINKS.setup} aria-describedby={`${id}-requirements`} {...external}><ArrowDownToLine size={16} aria-hidden="true"/>{c.download}</a>
        </div>
        <p id={`${id}-requirements`}>{c.requirements}</p>
        <p>{c.before} {c.approvals}</p>
        <details className="enrollment-context">
            <summary>{c.evidence}<ChevronDown size={16} aria-hidden="true"/></summary>
            <label className="enrollment-windows-file">{c.check}<input type="file" accept=".exe" aria-describedby={`${id}-expected ${id}-local`} onChange={event => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ''; void check(file); }}/></label>
            <small id={`${id}-local`}>{c.local}</small>
            {result && <p role={result === 'different-file' || result === 'failed' ? 'alert' : 'status'}>{c[result]}</p>}
            <dl className="enrollment-windows-expected-file" id={`${id}-expected`}>
                <div><dt>{c.expected}</dt><dd><code>{WINDOWS_SETUP_RELEASE.name}</code></dd></div>
                <div><dt>{c.size}</dt><dd>{WINDOWS_SETUP_RELEASE.size.toLocaleString(locale)} {c.bytes}</dd></div>
                <div><dt>SHA-256</dt><dd><code className="enrollment-windows-digest">{WINDOWS_SETUP_RELEASE.sha256}</code></dd></div>
            </dl>
            <p>{c.comparison}</p><p>{c.limits}</p><p>{c.manager}</p>
            <p><a href={WINDOWS_SETUP_LINKS.source} {...external}>{c.source}</a>: <code>{WINDOWS_SETUP_RELEASE.sourceCommit}</code></p>
            <p><a href={WINDOWS_SETUP_LINKS.guide} {...external}>{c.guide}</a> · <a href={WINDOWS_SETUP_LINKS.release} {...external}>{c.provenance}</a> · <a href={WINDOWS_SETUP_LINKS.manifest} {...external}>{c.manifest}</a></p>
        </details>
    </section>;
}

export function WindowsSetupInstructions() {
    const [locale] = useLocale(), c = copy[locale];
    const icons = [PackageOpen, ListChecks, Fingerprint, MonitorCheck];
    return <section className="enrollment-windows-install" aria-label={c.install}>
        <h3>{c.install}</h3><ol className="enrollment-windows-steps">{c.steps.map((step, index) => {
            const Icon = icons[index];
            return <li key={index}><h4><Icon size={16} aria-hidden="true"/>{c.stepTitles[index]}</h4><span className="enrollment-windows-step-location">{c.stepLocations[index]}</span><p>{step}</p></li>;
        })}</ol>
        <div className="enrollment-windows-interruption"><h4><TriangleAlert size={16} aria-hidden="true"/>{c.interrupted}</h4><p>{c.interruption}</p></div>
    </section>;
}
