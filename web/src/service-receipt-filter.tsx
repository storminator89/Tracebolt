import { useRef, useState, type ReactNode } from 'react';
import './service-receipt-filter.css';

const copy = {
    de: { filters: 'Belege filtern', search: 'Aktions-ID oder Belegnummer', status: 'Gespeicherter Status', all: 'Alle', clear: 'Filter löschen', none: 'Keine passenden Belege.', count: (n: number, total: number) => `${n} von ${total} Belegen` },
    en: { filters: 'Filter receipts', search: 'Action ID or receipt number', status: 'Saved status', all: 'All', clear: 'Clear filters', none: 'No matching receipts.', count: (n: number, total: number) => `${n} of ${total} receipts` },
};

/** Filter one already authorized snapshot. State keys and labels come from
 * its own ledger, never from a translation or a cross-platform outcome map. */
export function ServiceReceiptFilter<T, S extends string>({ rows, locale, idOf, sequenceOf, stateOf, label, closeReceipt, children }: {
    rows: readonly T[]; locale: keyof typeof copy;
    idOf: (row: T) => string; sequenceOf: (row: T) => string;
    stateOf: (row: T) => S; label: (state: S) => string;
    closeReceipt: () => void; children: (rows: readonly T[]) => ReactNode;
}) {
    const [query, setQuery] = useState(''), [state, setState] = useState('');
    const search = useRef<HTMLInputElement>(null), c = copy[locale];
    if (rows.length <= 1) return children(rows);
    const counts = new Map<S, number>();
    for (const row of rows) {
        const key = stateOf(row);
        counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    const term = query.trim().toLowerCase();
    const number = /^#?([0-9]+)$/.exec(term)?.[1];
    const matches = rows.filter(row => (!state || stateOf(row) === state)
        && (!term || (number !== undefined ? sequenceOf(row) === number : idOf(row).includes(term))));
    return <>
        <div className="service-receipt-filter" role="group" aria-label={c.filters}>
            <label>{c.search}<input ref={search} type="search" autoComplete="off" spellCheck={false} maxLength={64} value={query}
                onChange={event => { closeReceipt(); setQuery(event.target.value); }} /></label>
            {counts.size > 1 && <label>{c.status}<select value={state} onChange={event => { closeReceipt(); setState(event.target.value); }}>
                <option value="">{c.all} ({rows.length})</option>
                {[...counts].map(([key, n]) => <option key={key} value={key}>{label(key)} ({n})</option>)}
            </select></label>}
            <button type="button" className="text-button" disabled={!query && !state}
                onClick={() => { closeReceipt(); setState(''); setQuery(''); search.current?.focus(); }}>{c.clear}</button>
        </div>
        <p aria-live="polite" aria-atomic="true">{matches.length ? c.count(matches.length, rows.length) : c.none}</p>
        {matches.length > 0 && children(matches)}
    </>;
}
