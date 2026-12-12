import { WindowsIncidentInbox } from './windows-incident-inbox';
import { WindowsFleetManagedMSIWorklist } from './windows-fleet-managed-msi';
import { WindowsFleetUpdateWorklist } from './windows-fleet-update-worklist';
import { WindowsFleetSoftwareLookup } from './windows-fleet-software';
import { WindowsMaintenance } from './windows-maintenance';
import { WindowsNotifications } from './windows-notifications';
import type { Device } from './types';
import type { FleetGroup } from './fleet-groups-types';
import { useOperator } from './auth';

export default function FleetTools({ devices, filtered, group, revision }: {
    devices: Device[]; filtered: Device[]; group: FleetGroup | null; revision: number;
}) {
    const operator = useOperator()!;
    const admin = operator.hasExplicitMetadata === true && operator.loginMode === 'shared';
    return <>
        <WindowsIncidentInbox complete key={`windows-inbox:${operator.expiresAt}:${revision}`} devices={devices} sessionKey={operator.expiresAt ?? null} admin={admin}/>
        <WindowsFleetSoftwareLookup key={`windows-software-lookup:${operator.actorId}:${operator.expiresAt}:${revision}`}/>
        <WindowsFleetUpdateWorklist key={`windows-updates:${operator.actorId}:${operator.expiresAt}:${revision}`} devices={filtered} allDevices={devices} group={group}/>
        <WindowsFleetManagedMSIWorklist key={`windows-msi:${operator.actorId}:${operator.expiresAt}:${revision}`} devices={filtered} allDevices={devices} group={group}/>
        <WindowsMaintenance key={`windows-maintenance:${operator.expiresAt}:${revision}`} devices={devices} sessionKey={operator.expiresAt ?? null} admin={admin}/>
        <WindowsNotifications key={`windows-notifications:${operator.expiresAt}:${revision}`} devices={devices} sessionKey={operator.expiresAt ?? null} admin={admin}/>
    </>;
}
