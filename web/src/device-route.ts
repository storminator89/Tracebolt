import { decodeRouteId } from './utils';
import { macInventorySections } from './macos-inventory-types';

const deviceTabs = ['overview', 'inventory', 'security', 'logs', 'health', 'details'] as const;
export const windowsInventorySections = ['system', 'processes', 'services', 'software', 'connectivity', 'storage', 'updates'] as const;
const linuxInventorySections = ['processes', 'volumes', 'packages', 'updates', 'services', 'sockets', 'preview'] as const;

export type DeviceRouteTab = typeof deviceTabs[number];
export type WindowsInventoryRouteSection = typeof windowsInventorySections[number];
export type LinuxInventorySection = typeof linuxInventorySections[number];
export type DeviceInventorySection = WindowsInventoryRouteSection | LinuxInventorySection | typeof macInventorySections[number];
export type DeviceSelection = { tab: Exclude<DeviceRouteTab, 'inventory'> } | { tab: 'inventory'; section?: DeviceInventorySection };

export const isDeviceRouteTab = (value: unknown): value is DeviceRouteTab => (deviceTabs as readonly unknown[]).includes(value);
export const isWindowsInventorySection = (value: unknown): value is WindowsInventoryRouteSection => (windowsInventorySections as readonly unknown[]).includes(value);
export const isLinuxInventorySection = (value: unknown): value is LinuxInventorySection => (linuxInventorySections as readonly unknown[]).includes(value);
export const isMacInventorySection = (value: unknown): value is typeof macInventorySections[number] => (macInventorySections as readonly unknown[]).includes(value);

export function deviceRouteSelection(tabSegment: string | undefined, detailSegment: string | undefined) {
    const tab = isDeviceRouteTab(tabSegment) ? tabSegment : undefined;
    const detail = detailSegment === 'network' ? 'connectivity' : detailSegment;
    const inventorySection = tab === 'inventory' && (isWindowsInventorySection(detail) || isLinuxInventorySection(detail) || isMacInventorySection(detail)) ? detail : undefined;
    return { tab, inventorySection, unit: tab === 'logs' ? decodeRouteId(detailSegment) : undefined };
}

export function deviceSelectionHash(deviceId: string, selection: DeviceSelection): string {
    const device = `#/devices/${encodeURIComponent(deviceId)}`;
    if (selection.tab === 'overview') return device;
    const section = selection.tab === 'inventory' ? selection.section : undefined;
    return `${device}/${selection.tab}${section ? `/${section === 'connectivity' ? 'network' : section}` : ''}`;
}
