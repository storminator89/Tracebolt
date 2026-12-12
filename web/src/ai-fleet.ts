import { reportTimestamp } from './report-timestamps';
import type { Device, Case } from './types';

export const metrics = ['cpu', 'memory', 'disk'] as const;
export type Resource = typeof metrics[number];

export function percent(device: Device, key: Resource) {
    const m = device[key];
    return device.status !== 'stale' && m?.quality === 'healthy' && m.unit === '%' && reportTimestamp(m.collectedAt)
        && m.value !== null && Number.isFinite(m.value) && m.value >= 0 && m.value <= 100 ? m.value : null;
}

const priority = { critical: 0, attention: 1, stale: 2, unknown: 3, healthy: 4 };
const fold = (s: string) => s.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
const aliases: Record<Resource, RegExp> = {
    cpu: /\b(cpu|prozessor|processor)\b/g,
    memory: /\b(ram|arbeitsspeicher|memory)\b/g,
    disk: /\b(disk|storage|datentrager|festplatte|speicherplatz)\b/g,
};
const fillers = /\b(welche[rns]?|wer|was|zeig[e]?|mir|alle|gerate?|rechner|mit|der|die|dem|den|am|hat|haben|ist|sind|auf|in|aus|und|zu|von|prozent|auslastung|last|hochste[nr]?|hohe[rn]?|prioritat|which|what|devices?|show|me|all|has|have|with|on|and|the|is|are|usage|load|highest|priority|percent)\b/g;

// Local, deterministic grammar. Keep unmatched terms as literal inventory filters.
// Never interpret the text as a prompt or silently drop an invalid comparison.
export function askFleet(devices: Device[], cases: Case[], input: string) {
    let query = fold(input).replace(/[?]/g,' ').replace(/\b(windows|linux|macos|cpu|ram|disk)-(?=gerate?|devices?|auslastung|last|usage)\b/g,'$1 ');
    const take = (pattern: RegExp) => {
        const before = query;
        query = query.replace(pattern,' ');
        return query !== before;
    };
    const platforms = (['windows','linux','macos'] as const).filter(p => take(new RegExp(`\\b${p}\\b`, 'g')));
    const resources = metrics.filter(m => take(aliases[m]));
    const metric = resources[0] as Resource | undefined;
    const stale = take(/\b(veraltet[e]?[nr]?|stale)\b/g);
    const critical = take(/\b(kritisch[e]?[nr]?|critical)\b/g);
    const unknown = take(/\b(unbekannt[e]?[nr]?|unknown)\b/g);
    const gaps = take(/\b(datenlucken|lucken|fehlend[e]?[nr]?|missing|gaps)\b/g);
    const denied = take(/\b(verweigert[e]?[nr]?|denied)\b/g);
    const open = take(/\b(offen[e]?[nr]?|open|falle?|cases?)\b/g);
    query = query.replace(/\b(mindestens|at least|ab)\b|≥/g,'>=').replace(/\b(hochstens|at most|bis)\b|≤/g,'<=')
        .replace(/\b(uber|mehr als|over|above|more than)\b/g,'>').replace(/\b(unter|weniger als|below|under|less than)\b/g,'<');
    const match = /(>=|<=|>|<|=)\s*(\d+(?:[.,]\d+)?)\s*%?/.exec(query);
    const limit = match ? Number(match[2].replace(',','.')) : null;
    const op = match?.[1];
    if (match) query = query.replace(match[0],' ');
    const invalid = resources.length > 1 || /[=<>%]/.test(query) || (limit !== null && (!metric || limit > 100 || gaps || denied));
    const terms = query.replace(fillers,' ').trim().split(/\s+/).filter(Boolean);
    const openIds = new Set(cases.filter(c => c.status !== 'resolved').map(c => c.deviceId));
    const comparable = metric && !gaps && !denied ? metric : undefined;
    const rows = invalid ? [] : devices.filter(d => {
        if (platforms.length && !platforms.some(p => d.platform === p)) return false;
        if (stale && d.status !== 'stale' || critical && d.status !== 'critical' || unknown && d.status !== 'unknown' || open && !openIds.has(d.id)) return false;
        const fields = [d.name, d.id, d.ip, d.site, d.group, ...d.tags ?? []].filter(Boolean).map(s => fold(s!));
        if (!terms.every(term => fields.some(field => field.includes(term)))) return false;
        const scope = metric ? [metric] : metrics;
        if (denied && !scope.some(k => d[k]?.quality === 'denied')) return false;
        if (gaps && !scope.some(k => percent(d,k) === null)) return false;
        if (!comparable) return true;
        const value = percent(d,comparable);
        if (value === null) return false;
        if (limit === null) return true;
        return op === '>' ? value > limit : op === '>=' ? value >= limit : op === '<' ? value < limit : op === '<=' ? value <= limit : value === limit;
    }).sort((a,b) => {
        const delta = comparable ? (percent(b,comparable)! - percent(a,comparable)!) * (op?.startsWith('<') ? -1 : 1)
            : priority[a.status] - priority[b.status] || Number(openIds.has(b.id)) - Number(openIds.has(a.id));
        return delta || a.name.localeCompare(b.name) || a.id.localeCompare(b.id);
    });
    return { rows, metric: comparable, limit, op, invalid };
}

// Compare like-for-like snapshots, excluding the subject from its own baseline.
// The median describes the loaded fleet only. It never changes health status.
export function comparePeers(subject: Device, fleet: Device[]) {
    if (subject.platform === 'unknown') return [];
    const peers = fleet.filter(d => d.id !== subject.id && d.platform === subject.platform
        && d.source === subject.source && d.synthetic === subject.synthetic);
    return metrics.flatMap(key => {
        const value = percent(subject,key);
        if (value === null) return [];
        const values = peers.map(d => percent(d,key)).filter(n => n !== null).sort((a,b) => a-b);
        const count = values.length;
        if (count < 3) return [];
        const median = (values[Math.floor((count-1)/2)]+values[Math.floor(count/2)])/2;
        return [{ key, count, median, value, delta: value-median }];
    }).sort((a,b) => Math.abs(b.delta)-Math.abs(a.delta));
}
