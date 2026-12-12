import { useRef, useState, type ReactNode } from 'react';
import { ListChecks, Monitor, Plus } from 'lucide-react';
import { useLocale } from './i18n';
import type { EnrollmentAttention } from './enrollment-attention';
import './devices-workspace.css';

const copy = {
    en: { index: 'Device workspaces', inventory: 'Inventory', setup: 'Setup', tools: 'Fleet tools', checking: 'Checking status', unknown: 'Status unknown', unavailable: 'Setup unavailable', manual: 'Manual approval', pending: 'Awaiting review', unconfirmed: 'Action unconfirmed', expired: 'Invitation deadline passed', 'retained-review': 'Review retained invitations', profileUnknown: 'Profile not checked', platformUnknown: 'Platform not checked' },
    de: { index: 'Gerätebereiche', inventory: 'Inventar', setup: 'Einrichten', tools: 'Flottentools', checking: 'Status wird geprüft', unknown: 'Status unbekannt', unavailable: 'Einrichtung nicht verfügbar', manual: 'Manuelle Freigabe', pending: 'Prüfung ausstehend', unconfirmed: 'Aktion nicht bestätigt', expired: 'Einladungsfrist abgelaufen', 'retained-review': 'Gespeicherte Einladungen prüfen', profileUnknown: 'Profil nicht geprüft', platformUnknown: 'Betriebssystem nicht geprüft' },
} as const;
const profiles = {
    en: { 'basic-readonly-v1': 'Basic read-only', 'managed-operations-v1': 'Operational inventory', 'managed-operations-v2': 'Package inventory', 'managed-operations-v3': 'Complete inventory', 'windows-inventory-v1': 'Windows inventory', 'macos-read-inventory-v1': 'macOS inventory' },
    de: { 'basic-readonly-v1': 'Basis, nur lesend', 'managed-operations-v1': 'Betriebsinventar', 'managed-operations-v2': 'Paketinventar', 'managed-operations-v3': 'Vollständiges Inventar', 'windows-inventory-v1': 'Windows-Inventar', 'macos-read-inventory-v1': 'macOS-Inventar' },
} as const;
export function DevicesWorkspace({ title, inventory, exportAction, setup, tools, lan, toolsAvailable }: {
    title?: string;
    inventory: ReactNode;
    exportAction?: ReactNode;
    setup: (notify: (value: EnrollmentAttention | null) => void) => ReactNode;
    tools: ReactNode;
    lan: boolean;
    toolsAvailable: boolean;
}) {
    const [locale] = useLocale(), c = copy[locale];
    const [attention, setAttention] = useState<EnrollmentAttention | null>(null);
    const inventoryHeading = useRef<HTMLHeadingElement>(null), setupHeading = useRef<HTMLHeadingElement>(null), toolsHeading = useRef<HTMLHeadingElement>(null);
    const jump = (heading: HTMLHeadingElement | null) => {
        // These are local document jumps, never route changes. All modules and
        // dialogs stay mounted, including active or uncertain tool operations.
        heading?.focus({ preventScroll: true });
        if (!heading) return;
        const main = heading.closest<HTMLElement>('#main-content');
        if (main) {
            const margin = parseFloat(getComputedStyle(heading).scrollMarginBlockStart) || 0;
            main.scrollTop = Math.max(0, main.scrollTop + heading.getBoundingClientRect().top - main.getBoundingClientRect().top - margin);
        } else heading.scrollIntoView({ block: 'start', behavior: 'instant' });
    };
    const sections = [
        { title: c.inventory, ref: inventoryHeading, id: 'devices-inventory-heading', Icon: Monitor },
        { title: c.setup, ref: setupHeading, id: 'devices-setup-heading', Icon: Plus },
        { title: c.tools, ref: toolsHeading, id: 'devices-tools-heading', Icon: ListChecks },
    ].filter(({ ref }) => ref === inventoryHeading || (ref === setupHeading ? lan : toolsAvailable));
    const status = attention?.state ?? 'checking';
    const label = status === 'pending-review' ? c.pending : c[status];
    const pendingCount = status === 'pending-review' ? attention?.pendingCount : null;
    const platform = attention?.platform === 'darwin' ? 'macOS' : attention?.platform === 'windows' ? 'Windows' : attention?.platform === 'linux' ? 'Linux' : c.platformUnknown;
    return <div className="devices-workspace">
        {title && <header className="page-heading devices-page-heading"><h1>{title}</h1>{sections.length === 1 && exportAction}</header>}
        {sections.length > 1 && <nav className="devices-workspace-index" aria-label={c.index}>
            {sections.map(({ title: label, ref, id, Icon }) => <button type="button" key={id} className={title && lan && id === 'devices-setup-heading' ? 'button primary devices-setup-action' : undefined} aria-controls={id} aria-describedby={lan && id === 'devices-setup-heading' ? 'devices-setup-attention' : undefined} onClick={() => jump(ref.current)}>
                <Icon size={16} aria-hidden="true"/>{label}
                {id === 'devices-setup-heading' && pendingCount != null && <span className="devices-pending-count" aria-hidden="true">{pendingCount}</span>}
            </button>)}
        </nav>}
        <section className="devices-inventory-section" aria-labelledby="devices-inventory-heading">
            <header className="devices-workspace-heading devices-inventory-heading"><h2 ref={inventoryHeading} id="devices-inventory-heading" tabIndex={-1}>{c.inventory}</h2>{sections.length > 1 && exportAction}</header>
            {inventory}
        </section>
        {lan && <section className="devices-setup-section" aria-labelledby="devices-setup-heading">
            <header className="devices-workspace-heading devices-setup-heading">
                <h2 ref={setupHeading} id="devices-setup-heading" tabIndex={-1}><Plus size={19} aria-hidden="true"/>{c.setup}</h2>
                <div id="devices-setup-attention" className="devices-setup-attention" data-state={status}>
                    <span><strong>{platform}</strong>{', '}{attention?.profile ? profiles[locale][attention.profile] : c.profileUnknown}</span>
                    <span>{label}{pendingCount != null ? ` (${pendingCount})` : ''}</span>
                </div>
            </header>
            {setup(setAttention)}
        </section>}
        {toolsAvailable && <section className="devices-tools-section" aria-labelledby="devices-tools-heading">
            <header className="devices-workspace-heading"><h2 ref={toolsHeading} id="devices-tools-heading" tabIndex={-1}><ListChecks size={19} aria-hidden="true"/>{c.tools}</h2></header>
            {tools}
        </section>}
    </div>;
}
