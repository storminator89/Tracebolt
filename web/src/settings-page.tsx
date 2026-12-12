import { useEffect, useState, type ReactNode } from 'react';
import { Check, ChevronDown, Moon, Sun } from 'lucide-react';
import { request } from './api';
import { useOperator } from './auth';
import { AIProviderSettings } from './ai';
import { ProactiveAISettingsPanel } from './proactive-ai';
import { AlarmStatusPanel } from './alarm-status';
import { AlarmSettingsPanel } from './alarm-settings';
import { ApplicationCheckSettingsPanel } from './application-check-settings';
import { OfflineCatalogPanel } from './security-coverage';
import { Loading, Source } from './components';
import { t, ui, useLocale } from './i18n';
import type { Capabilities } from './types';
import type { FleetIdentityResource } from './fleet-identity-resource';
import './settings-page.css';

function Capability({ label, detail, state }: { label: string; detail?: string; state: 'available' | 'unavailable' | 'unknown' | 'demo' }) {
    return <div className="capability-line">
        <span><strong>{label}</strong>{detail && <small>{detail}</small>}</span>
        <span className={`availability ${state === 'available' || state === 'demo' ? 'available' : ''}`}>
            {state === 'available' && <Check size={14} aria-hidden="true"/>}
            {state === 'available' ? t('Verfügbar') : state === 'unavailable' ? t('Nicht verfügbar') : state === 'demo' ? t('Demo') : t('Status unbekannt')}
        </span>
    </div>;
}

function SettingsSection({ id, title, children }: { id: string; title: string; children: ReactNode }) {
    return <section className="settings-workspace-section" aria-labelledby={id}>
        <h2 id={id} tabIndex={-1}>{title}</h2>
        {children}
    </section>;
}

export function SettingsPage({ theme, onTheme, fleetIdentity, investigationReadiness, applicationCheckEntry, aiEntry }: {
    fleetIdentity: FleetIdentityResource;
    investigationReadiness: 'ready' | 'unavailable' | 'unknown';
    applicationCheckEntry: boolean;
    aiEntry?: boolean;
    theme: 'light' | 'dark';
    onTheme: (theme: 'light' | 'dark') => void;
}) {
    const operator = useOperator(), [locale] = useLocale(), de = locale === 'de';
    const [data, setData] = useState<Capabilities | null>(null);
    const [error, setError] = useState('');
    const [retry, setRetry] = useState(0);

    useEffect(() => {
        let alive = true;
        setError('');
        request<Capabilities>('/capabilities').then(value => {
            if (alive) setData(value);
        }).catch(err => {
            if (alive) setError(err.message);
        });
        return () => { alive = false; };
    }, [retry]);

    const lan = operator?.mode === 'lan' && operator.authenticated;
    const preferences = de ? 'Darstellung & Manager' : 'Appearance & manager';
    const monitoring = de ? 'Monitoring & Alarme' : 'Monitoring & alerts';
    const ai = de ? 'KI & Diagnosen' : 'AI & diagnostics';
    const sources = de ? 'Quellen & Verfügbarkeit' : 'Sources & availability';
    const sections = [
        { id: 'preferences-heading', title: t('Manager') },
        ...(lan ? [{ id: 'monitoring-settings-heading', title: de ? 'Überwachung' : 'Monitoring' }] : []),
        { id: 'ai-settings-heading', title: de ? 'KI' : 'AI' },
        { id: 'sources-settings-heading', title: de ? 'Quellen' : 'Sources' },
    ];

    const unknown = t('Status unbekannt');
    const loading = t('Wird geladen …');
    const status = data || error ? unknown : loading;
    const focusSection = (id: string) => {
        const target = document.getElementById(id);
        target?.focus({ preventScroll: true });
        target?.scrollIntoView?.({ block: 'start', behavior: 'instant' });
    };

    useEffect(() => { if (aiEntry) focusSection('ai-settings-heading'); }, [aiEntry]);

    return <div className="settings-workspace">
        <header className="page-heading">
            <h1>{t('Einstellungen')}</h1>
            <span className="version-badge">{data?.version ? `v${data.version}` : status}</span>
        </header>
        <nav className="settings-workspace-index" aria-label={de ? 'Einstellungsbereiche' : 'Settings sections'}>
            {sections.map(({ id, title }) => <button key={id} type="button" aria-controls={id} onClick={() => focusSection(id)}>
                {title}
            </button>)}
        </nav>
        <SettingsSection id="preferences-heading" title={preferences}>
            <dl className="settings-runtime">
                <div><dt>{t('Darstellung')}</dt><dd><div className="theme-buttons">
                    <button aria-pressed={theme === 'light'} onClick={() => onTheme('light')}><Sun size={15}/>{t('Hell')}</button>
                    <button aria-pressed={theme === 'dark'} onClick={() => onTheme('dark')}><Moon size={15}/>{t('Dunkel')}</button>
                </div></dd></div>
                <div><dt>{t('Manager')}</dt><dd className="mono">{window.location.host}</dd></div>
                <div><dt>{t('Speicherung')}</dt><dd>{data?.persistence || status}</dd></div>
            </dl>
        </SettingsSection>
        {lan && <SettingsSection id="monitoring-settings-heading" title={monitoring}>
            <ApplicationCheckSettingsPanel initialAdd={applicationCheckEntry}/>
            <AlarmSettingsPanel/>
            <AlarmStatusPanel/>
        </SettingsSection>}
        <SettingsSection id="ai-settings-heading" title={ai}>
            <AIProviderSettings disclosureTitle={de ? 'KI-Anbieter verwalten' : 'Manage AI provider'}/>
            <ProactiveAISettingsPanel fleetIdentity={fleetIdentity}/>
        </SettingsSection>
        <SettingsSection id="sources-settings-heading" title={sources}>
            <div className="settings-grid">
                <section className="settings-provenance">
                    <h3>{t('Quellen & Herkunft')}</h3>
                    {!data ? <p role="status">{error ? unknown : loading}</p> : data.demoOnly
                        ? <p>{de ? 'Reine Beispieldemo. Lokale Erfassung ist deaktiviert.' : 'Synthetic demonstration only. Local collection is disabled.'}</p>
                        : <div className="settings-source-description">
                            {data.syntheticFleet && <Source synthetic compact/>}
                            <h4>{lan ? t('Freigegebene Agenten') : t('Lokaler Collector')}</h4>
                            <p>{data.realCollector || (de ? 'Keine Beschreibung gemeldet.' : 'No description reported.')}</p>
                        </div>}
                </section>
                <section className="settings-availability">
                    <h3>{t('Verfügbare Funktionen')}</h3>
                    {error ? <div className="settings-error" role="alert"><p>{ui(error)}</p><button className="button" onClick={() => setRetry(v => v + 1)}>{t('Erneut versuchen')}</button></div> : !data ? <Loading/> : <>
                        <Capability label={data.demoOnly ? (de ? 'Demo-Inventar & Belege' : 'Demo inventory & evidence') : t('Lokales Inventar & Belege')} state={data.demoOnly ? 'demo' : 'available'}/>
                        <Capability label={t('Regelbasierte Untersuchungen')} state={!lan ? 'demo' : investigationReadiness === 'ready' ? 'available' : investigationReadiness}
                            detail={lan ? (de ? 'Health: Agentkontakt, Root-Dateisystem und ausgewählte Dienste.' : 'Health: agent contact, root filesystem and selected services.') : undefined}/>
                        {data.manualDeviceApproval && <Capability label={t('Manuelle Agentenfreigabe')} state="available"/>}
                        <Capability label={t('Automatisches Agenten-Enrollment')} state={data.remoteEnrollment ? 'available' : 'unavailable'}/>
                        <Capability label={t('Shell oder Maßnahmen ausführen')} state={data.shellExecution ? 'available' : 'unavailable'}/>
                    </>}
                </section>
            </div>
            {data && data.limitations.length > 0 && <details className="settings-boundary-details">
                <summary>{t('Grenzen & Details')}<ChevronDown size={16} aria-hidden="true"/></summary>
                <ul>{data.limitations.map(item => <li key={item}>{item}</li>)}</ul>
            </details>}
            {lan && <OfflineCatalogPanel sessionKey={operator.expiresAt ?? undefined}/>}
        </SettingsSection>
    </div>;
}
