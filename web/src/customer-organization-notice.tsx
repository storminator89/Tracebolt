import { type ReactNode } from 'react';
import { useLocale } from './i18n';

const copy = {
    en: {
        records: 'Customer records do not separate access',
        assignments: 'Permanent assignment · no extra access',
        scope: 'Customer records, assignments and filters grant no collection, action, API or export rights.',
        separate: 'For confidential separation, use manager instances with separate identities, trust, state and backups.',
        assignment: 'Only activated Windows devices can be assigned. Saving checks the identity again and does not approve enrollment.',
    },
    de: {
        records: 'Kundenstammdaten trennen keine Zugriffe',
        assignments: 'Dauerhafte Zuordnung · keine zusätzlichen Rechte',
        scope: 'Kundendaten, Zuordnungen und Filter erteilen keine Erfassungs-, Aktions-, API- oder Exportrechte.',
        separate: 'Für vertrauliche Kundentrennung sind getrennte Manager-Instanzen mit eigenen Identitäten, Vertrauensdaten, Zuständen und Backups nötig.',
        assignment: 'Nur aktivierte Windows-Geräte lassen sich zuordnen. Beim Speichern wird die Identität erneut geprüft, aber kein Gerät freigegeben.',
    },
} as const;

/** Disclosure only: customer selection is never an authorization input here. */
export function CustomerOrganizationNotice({ assignment = false, children }: { assignment?: boolean; children?: ReactNode }) {
    const [locale] = useLocale(), c = copy[locale];
    return <details className="customer-organization-notice">
        <summary>{assignment ? c.assignments : c.records}</summary>
        {assignment && <p>{c.assignment}</p>}
        <p>{c.scope}</p>
        <p>{c.separate}</p>
        {children}
    </details>;
}
