import { ChevronRight } from 'lucide-react';
import { useLocale } from './i18n';

export const windowsHealthBusyCopy = { en: 'Manager busy', de: 'Manager ausgelastet' };

const copy = {
    en: {
        configure: 'Configure', view: 'View', not_configured: 'Not configured', disabled: 'Disabled',
        loading: 'Checking…', unknown: 'Assessment pending', session: 'Sign in again',
        authority: 'Device access unverified', invalid: 'Invalid manager response', unavailable: 'Policy unavailable', busy: windowsHealthBusyCopy.en,
        timeout: 'Request timed out', clock: 'Clock unverified', saving: 'Saving…', source: 'Uses another source',
        conflict: 'Review required', uncertain: 'Save unconfirmed',
    },
    de: {
        configure: 'Konfigurieren', view: 'Ansehen', not_configured: 'Nicht eingerichtet', disabled: 'Deaktiviert',
        loading: 'Wird geprüft …', unknown: 'Bewertung ausstehend', session: 'Erneut anmelden',
        authority: 'Gerätezugriff ungeprüft', invalid: 'Ungültige Manager-Antwort', unavailable: 'Richtlinie nicht abrufbar', busy: windowsHealthBusyCopy.de,
        timeout: 'Zeitüberschreitung', clock: 'Zeit nicht bestätigt', saving: 'Wird gespeichert …', source: 'Andere Datenquelle',
        conflict: 'Prüfung erforderlich', uncertain: 'Speichern unbestätigt',
    },
};

export type WindowsHealthPolicyRowState = Exclude<keyof typeof copy.en, 'configure' | 'view'>;
export type WindowsHealthEditorControl = { id: string; expanded: boolean; toggle: () => void };

export function WindowsHealthPolicyRow({ title, label, state, assessment, variant, admin, control }: {
    title: string;
    label: string;
    state?: WindowsHealthPolicyRowState;
    assessment: string;
    variant?: 'attention' | 'ok';
    admin: boolean;
    control: WindowsHealthEditorControl;
}) {
    const [locale] = useLocale(), c = copy[locale], action = admin ? c.configure : c.view;
    return <section className="windows-health-policy-row" aria-label={title} data-state={state ?? variant}>
        <h3>{label}</h3>
        <p className="windows-health-policy-state" role="status">{state ? c[state] : assessment}</p>
        <button type="button" className="text-button" aria-label={`${action}: ${label}`} aria-expanded={control.expanded} aria-controls={control.id} onClick={control.toggle}>
            {action}<ChevronRight size={15} aria-hidden="true"/>
        </button>
    </section>;
}

export function windowsHealthPolicyRowState(resource: { error: 'invalid' | 'busy' | 'unavailable' | 'timeout' | 'session' | 'authority' | 'clock' | 'source' | null; loading: boolean; saving: boolean; notice: 'saved' | 'conflict' | 'uncertain' | null }, policy: { enabled: boolean; revision: number } | undefined, status: string, metadataReady: boolean): WindowsHealthPolicyRowState | undefined {
    if (resource.notice === 'uncertain' || resource.notice === 'conflict') return resource.notice;
    if (resource.saving) return 'saving';
    if (resource.error) return resource.error;
    if (resource.loading) return 'loading';
    if (!metadataReady || !policy) return 'authority';
    if (!policy.enabled) return policy.revision === 0 ? 'not_configured' : 'disabled';
    return status === 'unknown' ? 'unknown' : undefined;
}
