import { useLocale } from './i18n';
import { fullDate } from './utils';
import type { WindowsInventoryResource } from './windows-inventory-resource';

export function WindowsEventsPanel({ resource, onOpenLogs, compact = false }: { resource: WindowsInventoryResource; onOpenLogs?: () => void; compact?: boolean }) {
    const [locale] = useLocale(), de = locale === 'de';
    const events = !resource.error && !resource.loading && (resource.status === 'fresh' || resource.status === 'stale') ? resource.events : null;
    const state = resource.error ? (de ? 'Ereignisse nicht verfügbar. Health unbekannt.' : 'Events unavailable. Health unknown.') : resource.loading ? (de ? 'Ereignisse werden geladen …' : 'Loading events …') : resource.status === 'revoked' ? (de ? 'Gerätefreigabe beendet.' : 'Device access ended.') : !events ? (de ? 'Keine aktuelle Ereignisfreigabe gemeldet. Health unbekannt.' : 'No current event scope reported. Health unknown.') : resource.eventsStale ? (de ? 'Veraltete Ereignisstichprobe. Health unbekannt.' : 'Stale event sample. Health unknown.') : (de ? 'Beobachtete Ereignisse' : 'Observed events');
    const qualities = { observed: de ? 'Erfasst' : 'Observed', bounded: de ? 'Begrenzt' : 'Bounded', partial: de ? 'Unvollständig' : 'Partial', denied: de ? 'Zugriff verweigert' : 'Access denied', unavailable: de ? 'Nicht verfügbar' : 'Unavailable' };
    return <section className={`windows-inventory windows-health-events${compact ? ' windows-health-events-compact' : ''}`} aria-label={de ? 'Windows-Ereignisse' : 'Windows events'}>
        <div className="windows-inventory-section-header"><h2>{de ? 'Windows-Ereignisse' : 'Windows events'}</h2>
            {onOpenLogs ? <button type="button" className="text-button" onClick={onOpenLogs}>{de ? 'Ereignisköpfe in Logs öffnen' : 'Open event headers in Logs'}</button> : <button type="button" className="button small" disabled={resource.loading || resource.error === 'session' || resource.status === 'revoked'} onClick={resource.refresh}>{de ? 'Aktualisieren' : 'Refresh events'}</button>}
        </div>
        {(!compact || !events || resource.eventsStale) && <p className="windows-health-event-status" role={resource.error ? 'alert' : 'status'}>{state}{events && <time dateTime={events.collectedAt}>{fullDate(events.collectedAt)}</time>}</p>}
        {events && <div className="windows-health-event-channels">{events.channels.map(channel => {
            const flagged = channel.rows.filter(e => e.level >= 1 && e.level <= 3).length;
            return <section key={channel.channel} aria-label={channel.channel}><div className="windows-inventory-section-header"><h3>{channel.channel}</h3><span>{qualities[channel.quality]}{channel.truncated && channel.quality !== 'bounded' && (de ? ' · Gekürzt' : ' · Truncated')}</span></div>
                {channel.quality !== 'denied' && channel.quality !== 'unavailable' && <p>{channel.rows.length === 0 ? (de ? 'Keine Ereignisse in der Stichprobe. Zustand unbekannt.' : 'No events in the sample. Health unknown.') : <>{de ? 'Fehler und Warnungen' : 'Errors and warnings'} <strong>{flagged} / {channel.rows.length}</strong></>}</p>}
            </section>;
        })}</div>}
    </section>;
}
