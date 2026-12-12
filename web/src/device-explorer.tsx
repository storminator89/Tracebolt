import { createContext, useContext, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Activity, Boxes, ChevronDown, Cpu, Database, HardDrive, LayoutGrid, Network, Package, RefreshCw, Settings2, Waypoints } from 'lucide-react';
import { useLocale } from './i18n';
import { DeviceTabs, type DeviceTab } from './device-tabs';
import { windowsInventorySections, type DeviceInventorySection } from './device-route';
import { macInventorySections } from './macos-inventory-types';
import './device-explorer.css';

const entries = {
    system: [Cpu, 'System', 'System'], processes: [Activity, 'Processes', 'Prozesse'],
    services: [Settings2, 'Services', 'Dienste'], software: [Boxes, 'Software', 'Software'],
    connectivity: [Network, 'Network', 'Netzwerk'], storage: [HardDrive, 'Storage', 'Speicher'],
    updates: [RefreshCw, 'Updates', 'Updates'], volumes: [HardDrive, 'Mounts', 'Mounts'],
    packages: [Package, 'Packages', 'Pakete'], sockets: [Waypoints, 'Connections', 'Verbindungen'],
    preview: [Database, 'Preview', 'Vorschau'], hardware: [Cpu, 'Hardware', 'Hardware'],
    receipts: [Package, 'Receipts', 'Belege'], ipv4: [Network, 'IPv4', 'IPv4'], ipv6: [Network, 'IPv6', 'IPv6'],
} as const;
const linux = ['processes', 'volumes', 'packages', 'updates', 'services', 'sockets'] as const;
const Outlet = createContext<HTMLDivElement | null | undefined>(undefined);
const ReportSection = createContext<((section: DeviceInventorySection | null) => void) | null>(null);

export function SectionIcon({ section }: { section: DeviceInventorySection }) {
    const Icon = entries[section][0];
    return <Icon size={16} aria-hidden="true"/>;
}

// The active platform owns selection, focus and request lifetime. Only its
// controls move into the rail. Standalone panels retain their inline controls.
export function InventoryNavigation({ children, section }: { children: ReactNode; section: DeviceInventorySection }) {
    const host = useContext(Outlet), report = useContext(ReportSection);
    useLayoutEffect(() => {
        report?.(section);
        return () => report?.(null);
    }, [report, section]);
    return host === undefined ? children : host && createPortal(children, host);
}

export function DeviceExplorer({ tabs, selected, onSelect, platform, onOpen, children }: {
    tabs: DeviceTab[]; selected: string; onSelect: (id: string) => void;
    platform?: 'windows' | 'linux' | 'macos';
    onOpen: (section: DeviceInventorySection) => void; children: ReactNode;
}) {
    const [locale] = useLocale();
    const [host, setHost] = useState<HTMLDivElement | null>(null);
    const [section, setSection] = useState<DeviceInventorySection | null>(null);
    const [expanded, setExpanded] = useState(false);
    const toggle = useRef<HTMLButtonElement>(null);
    const sections = platform === 'windows' ? windowsInventorySections : platform === 'linux' ? linux : platform === 'macos' ? macInventorySections : [];
    const current = tabs.find(item => item.id === selected);
    const active = selected === 'inventory';
    const title = locale === 'de' ? 'Gerätebereiche' : 'Device sections';
    const close = () => {
        setExpanded(false);
        toggle.current?.focus({ preventScroll: true });
    };
    useEffect(() => {
        if (!expanded) return;
        const escape = (event: KeyboardEvent) => {
            if (event.key === 'Escape' && !document.querySelector('[role="dialog"]')) {
                event.preventDefault();
                close();
            }
        };
        document.addEventListener('keydown', escape, true);
        return () => document.removeEventListener('keydown', escape, true);
    }, [expanded]);
    return <div className="device-explorer" onClick={event => {
        // React portal clicks bubble through their owner, not the DOM host.
        if (expanded && (event.target as Element).closest('.explorer-menu [role=tab],.explorer-direct button,.inventory-legacy-source button')) close();
    }}>
        <nav className="explorer-nav" aria-label={title}>
            <button type="button" ref={toggle} className="explorer-toggle" aria-expanded={expanded} aria-controls="explorer-menu"
                onClick={() => setExpanded(!expanded)}>
                <LayoutGrid size={17} aria-hidden="true"/>{active && section ? entries[section][locale === 'de' ? 2 : 1] : current?.name}<ChevronDown size={16} aria-hidden="true"/>
            </button>
            <div className="explorer-menu" id="explorer-menu">
                <DeviceTabs tabs={tabs} selected={selected} onSelect={onSelect}/>
                <div ref={setHost} className="explorer-sources"/>
                {!active && sections.length > 0 && <div className="explorer-direct">
                    {sections.map(section => <button type="button" key={section} onClick={() => onOpen(section)}>
                        <SectionIcon section={section}/>{entries[section][locale === 'de' ? 2 : 1]}
                    </button>)}
                </div>}
            </div>
        </nav>
        <Outlet.Provider value={host}><ReportSection.Provider value={setSection}>{children}</ReportSection.Provider></Outlet.Provider>
    </div>;
}
