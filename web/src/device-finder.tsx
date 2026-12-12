import { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowRight, ChevronDown, Search } from 'lucide-react';
import { Dialog, OSIcon } from './components';
import { deviceLabels } from './device-id-label';
import type { DeviceSelection } from './device-route';
import { deviceSelectionHash } from './device-route';
import type { FleetIdentityMap } from './fleet-identity-types';
import { useLocale } from './i18n';
import type { Device } from './types';
import { defaultFilters, filterDevices } from './utils';

const targets = {
    overview: ['Übersicht', 'Overview'],
    logs: ['Logs', 'Logs'],
    software: ['Software', 'Software'],
    processes: ['Prozesse', 'Processes'],
    services: ['Dienste', 'Services'],
    updates: ['Updates', 'Updates'],
    storage: ['Speicher', 'Storage'],
    health: ['Health', 'Health'],
    details: ['Geräteprofil', 'Device profile'],
};
type Target = keyof typeof targets;
const keys = Object.keys(targets) as Target[];

// The destination is a section, never an action, a selected message or a grant.
// Do not treat demo rows, stored labels or an unknown OS as collection authority.
export function finderDestination(d: Device, target: Target, lan: boolean): DeviceSelection | null {
    if (target === 'overview' || target === 'details') return { tab: target };
    if (!lan || d.synthetic || d.source !== 'lan') return null;
    if (d.platform === 'macos') return target === 'processes' ? { tab: 'inventory', section: 'processes' } : null;
    if (d.platform !== 'windows' && d.platform !== 'linux') return null;
    if (target === 'logs' || target === 'health') return { tab: target };
    if (d.platform === 'linux' && target === 'storage') return { tab: 'inventory', section: 'volumes' };
    if (d.platform === 'linux' && target === 'software') return { tab: 'inventory', section: 'packages' };
    return { tab: 'inventory', section: target };
}

export function DeviceFinder({ devices, identities, lan, onClose }: {
    devices: Device[]; identities: FleetIdentityMap; lan: boolean; onClose: () => void;
}) {
    const [locale] = useLocale(), de = locale === 'de';
    const [target, setTarget] = useState<Target>('overview');
    const [query, setQuery] = useState('');
    const [index, setIndex] = useState(0);
    const input = useRef<HTMLInputElement>(null);
    const title = de ? 'Schnellzugriff' : 'Quick access';
    const label = (v: Target) => targets[v][de ? 0 : 1];
    const supported = useMemo(() => keys.filter(key => devices.some(d => finderDestination(d, key, lan))), [devices, lan]);
    const labels = useMemo(() => deviceLabels(devices.map(d => d.id)), [devices]);
    const matches = useMemo(() => filterDevices(devices, { ...defaultFilters, query }, identities)
        .filter(d => finderDestination(d, target, lan)), [devices, query, identities, target, lan, locale]);
    const selected = Math.min(index, matches.length - 1);
    const pageStart = Math.max(0, Math.floor(selected / 8) * 8);
    const move = (next: number) => {
        setIndex(Math.max(0, Math.min(next, matches.length - 1)));
        input.current?.focus();
    };
    const open = (device: Device) => {
        const destination = finderDestination(device, target, lan);
        if (!destination) return;
        onClose();
        window.location.hash = deviceSelectionHash(device.id, destination);
    };
    useEffect(() => {
        const closeHidden = () => { if (document.visibilityState === 'hidden') onClose(); };
        window.addEventListener('hashchange', onClose);
        window.addEventListener('pagehide', onClose);
        document.addEventListener('visibilitychange', closeHidden);
        return () => {
            window.removeEventListener('hashchange', onClose);
            window.removeEventListener('pagehide', onClose);
            document.removeEventListener('visibilitychange', closeHidden);
        };
    }, [onClose]);
    useEffect(() => { document.getElementById('finder-row-' + selected)?.scrollIntoView?.({ block: 'nearest' }); }, [selected, query, target]);

    return <Dialog title={title} onClose={onClose} className="device-finder" focusInput>
        <h2>{title}</h2>
        <div className="finder-controls">
            <label className="finder-search">
                <Search size={17} aria-hidden="true"/>
                <input ref={input} role="combobox" aria-controls="finder-list" aria-expanded="true" aria-autocomplete="list"
                    aria-activedescendant={selected >= 0 ? 'finder-row-' + selected : undefined}
                    aria-label={de ? 'Gerät finden' : 'Find device'} autoComplete="off" spellCheck={false}
                    placeholder={de ? 'Name, Geräte-ID oder IP' : 'Name, device ID or IP'} value={query}
                    onChange={event => { setQuery(event.target.value); setIndex(0); }}
                    onKeyDown={event => {
                        if (event.nativeEvent.isComposing || event.altKey || event.metaKey || event.ctrlKey) return;
                        switch (event.key) {
                            case 'ArrowDown': move(selected + 1); break;
                            case 'ArrowUp': move(selected - 1); break;
                            case 'PageDown': move(selected + 8); break;
                            case 'PageUp': move(selected - 8); break;
                            case 'Enter': if (matches[selected]) open(matches[selected]); break;
                            default: return;
                        }
                        event.preventDefault();
                    }}/>
            </label>
            <label className="finder-target">
                <select aria-label={de ? 'Direkt öffnen' : 'Open directly'} value={target}
                    onChange={event => { setTarget(event.target.value as Target); move(0); }}>
                    {supported.map(key => <option key={key} value={key}>{label(key)}</option>)}
                </select>
                <ChevronDown size={16} aria-hidden="true"/>
            </label>
        </div>
        <div id="finder-list" role="listbox" aria-label={de ? 'Treffer' : 'Matches'}>
            {matches.slice(pageStart, pageStart + 8).map((device, offset) => {
                const i = pageStart + offset;
                const agent = device.source === 'lan' && !device.synthetic;
                const identity = agent ? identities.get(device.id) : undefined;
                const reference = labels.get(device.id) ?? device.id;
                const name = agent ? identity?.hostname || reference : device.name;
                const subline = agent ? [identity?.hostname && reference, device.os,
                    identity?.status === 'fresh' ? identity.addresses[0]?.address : identity?.hostname && (de ? 'Letzter bekannter Name' : 'Last known name')]
                    : [device.synthetic && 'Demo', device.os, device.ip];
                return <div key={device.id} id={'finder-row-' + i} role="option" aria-selected={selected === i}
                    aria-setsize={matches.length} aria-posinset={i + 1} onClick={() => open(device)}>
                    <OSIcon platform={device.platform}/>
                    <span><strong>{name}</strong><small>{subline.filter(Boolean).join(' · ')}</small></span>
                    <ArrowRight size={17} aria-hidden="true"/>
                </div>;
            })}
        </div>
        <footer>
            <span role="status">{matches.length ? (pageStart + 1) + '–' + Math.min(matches.length, pageStart + 8) + (de ? ' von ' : ' of ') + matches.length
                : de ? 'Keine passenden Geräte' : 'No matching devices'}</span>
            {matches.length > 8 ? <div>
                <button className="text-button" disabled={!pageStart} onClick={() => move(pageStart - 8)}>{de ? 'Zurück' : 'Previous'}</button>
                <button className="text-button" disabled={pageStart + 8 >= matches.length} onClick={() => move(pageStart + 8)}>{de ? 'Weiter' : 'Next'}</button>
            </div> : <span className="finder-hint">{de ? '↑ ↓ wählen · Enter öffnen' : '↑ ↓ select · Enter to open'}</span>}
        </footer>
    </Dialog>;
}
