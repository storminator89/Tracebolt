import { useMemo, useRef, useState } from 'react';
import { ArrowDown, ArrowUpRight, ChevronLeft, ChevronRight, Cpu, Database, HardDrive, History, ListFilter, MemoryStick, Radio, RefreshCw, Search, Settings2, ShieldQuestion, Sparkles, X } from 'lucide-react';
import { useOperator } from './auth';
import { Loading, OSIcon, Source, Status } from './components';
import { t, useLocale } from './i18n';
import { fullDate, qualityLabels } from './utils';
import { ApplicationChecksPanel } from './application-checks';
import { InvestigationNotice } from './investigations';
import { InvestigationAnalysisView } from './investigation-analysis';
import { JournalAIInvestigation } from './journal-ai-result';
import { useInvestigations } from './investigations-resource';
import { INVESTIGATIONS_PAGE_SIZE } from './investigations-types';
import { CaseReview } from './ai-case-review';
import { askFleet, comparePeers, metrics, percent } from './ai-fleet';
import { reportTimestamp } from './report-timestamps';
import type { Case, Device, Overview } from './types';
import './ai-workspace.css';

function Findings({ devices, deviceId }: { devices: Device[]; deviceId?: string }) {
    const [locale] = useLocale(), de = locale === 'de';
    const operator = useOperator();
    const [offset, setOffset] = useState(0);
    const resource = useInvestigations(operator?.mode === 'lan' && operator.authenticated, operator?.expiresAt ?? null, 'ai', 'all', offset);
    const view = !resource.failure && !resource.locked ? resource.view : null;
    const items = view?.items.filter(item => (!deviceId || deviceId === item.deviceId) && (item.analysis || item.journalAI));
    const page = INVESTIGATIONS_PAGE_SIZE;
    return <section className="panel assist-history">
        <div className="assist-line"><strong>Linux Health · Journal</strong>
            <button className="icon-button" aria-label={t('Aktualisieren')} disabled={resource.pending} onClick={() => resource.refresh()}><RefreshCw size={15}/></button></div>
        <InvestigationNotice resource={resource}/>
        {view && <>
            <div className="assist-line">
                <small>{de ? 'Untersuchungen' : 'Investigations'} · {view.total ? offset+1 : 0}–{Math.min(offset+page,view.total)} / {view.total}</small>
                <div><button className="icon-button" aria-label={de ? 'Zurück' : 'Previous'} disabled={!offset} onClick={() => setOffset(offset-page)}><ChevronLeft size={16}/></button>
                    <button className="icon-button" aria-label={de ? 'Weiter' : 'Next'} disabled={offset+page >= view.total} onClick={() => setOffset(offset+page)}><ChevronRight size={16}/></button></div>
            </div>
            {!items?.length && <p>{de ? 'Keine KI-Befunde auf dieser Seite.' : 'No AI findings on this page.'}</p>}
            {items?.map(({ deviceId: id, incident, analysis, journalAI }) => <article key={id+'-'+incident.id}>
                <a href={'#/devices/'+encodeURIComponent(id)+'/health'}>{devices.find(d => d.id === id)?.name ?? id} · {incident.target || incident.kind}<ArrowUpRight size={15}/></a>
                {analysis && <InvestigationAnalysisView analysis={analysis} concise={false}/>}
                {journalAI && <JournalAIInvestigation device={id} incident={incident} state={journalAI.state}/>}
            </article>)}
        </>}
    </section>;
}

const symbols = { cpu: Cpu, memory: MemoryStick, disk: HardDrive };
const format = (n: number, de: boolean) => n.toLocaleString(de ? 'de-DE' : 'en-GB',{ maximumFractionDigits: 2 })+' %';
const labels = (de: boolean) => ({ cpu: 'CPU', memory: 'RAM', disk: de ? 'Datenträger' : 'Disk' });

function Inspector({ device: d, cases, caseId, onHistory, fleet }: { fleet: Device[]; device: Device; cases: Case[]; caseId?: string; onHistory?: () => void }) {
    const [locale] = useLocale(), de = locale === 'de';
    const [choice, setChoice] = useState(caseId);
    const peers = useMemo(() => comparePeers(d,fleet),[d,fleet]);
    const deviceCases = cases.filter(c => c.deviceId === d.id).sort((a,b) => Number(a.status === 'resolved') - Number(b.status === 'resolved'));
    const item = choice ? deviceCases.find(c => c.id === choice) : deviceCases[0];
    const base = '#/devices/'+encodeURIComponent(d.id);
    const inventory = !d.synthetic && d.source === 'lan' && ['windows','linux'].includes(d.platform);
    return <section className="panel assist-inspector">
        <div className="assist-line"><Source synthetic={d.synthetic} source={d.source} compact/><Status status={d.status} source={d.source} synthetic={d.synthetic}/></div>
        <h2><a href={base}>{d.name}<ArrowUpRight size={18}/></a></h2>
        <small>{[d.os,d.site,d.ip].filter(Boolean).join(' · ')}</small>
        <div className="assist-metrics">{metrics.map(key => {
            const value = percent(d,key), m = d[key], Icon = symbols[key];
            const detail = value === null ? d.status === 'stale' ? qualityLabels.stale : m?.quality === 'denied' || m?.quality === 'stale' ? qualityLabels[m.quality] : qualityLabels.unknown : format(value,de);
            const section = key === 'disk' ? d.platform === 'windows' ? 'storage' : 'volumes' : 'processes';
            return <a key={key} href={inventory ? base+'/inventory/'+section : base} title={[m?.source,reportTimestamp(m?.collectedAt) ? fullDate(m.collectedAt) : null].filter(Boolean).join(' · ')}>
                <span><Icon size={15}/>{labels(de)[key]}</span><strong>{detail}</strong>
                <span className="assist-bar"><i style={{width: (value ?? 0)+'%'}}/></span>
            </a>;
        })}</div>
        {!!peers.length && <details className="assist-peers">
            <summary>{de ? 'Flottenvergleich' : 'Fleet comparison'} · {labels(de)[peers[0].key]} {peers[0].delta > 0 ? '+' : ''}{peers[0].delta.toLocaleString(locale,{maximumFractionDigits:2})} {de ? 'Prozentpunkte' : 'pp'}</summary>
            {peers.map(p => <div key={p.key} className="assist-line"><strong>{labels(de)[p.key]} · {format(p.value,de)}</strong>
                <small>Median {format(p.median,de)} · {p.count} {d.platform}</small></div>)}
        </details>}
        {inventory && <div className="assist-options">
            <a href={base+'/health'}>Health <ArrowUpRight size={14}/></a>
            <a href={base+'/logs'}>Logs <ArrowUpRight size={14}/></a>
            <a href={base+'/inventory/services'}>{de ? 'Dienste' : 'Services'} <ArrowUpRight size={14}/></a>
            {d.platform === 'linux' && onHistory && <button className="text-button" onClick={onHistory}>{de ? 'KI-Befunde' : 'AI findings'}</button>}
        </div>}
        {deviceCases.length > 1 && <select aria-label={de ? 'Fall wählen' : 'Select case'} value={item?.id ?? ''} onChange={event => setChoice(event.target.value)}>
            {!item && <option value="">—</option>}{deviceCases.map(c => <option key={c.id} value={c.id}>{c.title}</option>)}</select>}
        {item ? <CaseReview key={JSON.stringify([item.id,item.updatedAt,locale])} item={item}/> : choice ? <p role="status">{de ? 'Fall nicht verfügbar' : 'Case unavailable'}</p>
            : !inventory && <a className="button" href={base}>{de ? 'Gerät öffnen' : 'Open device'}<ArrowUpRight size={15}/></a>}
    </section>;
}

type Props = { overview?: Overview; loading: boolean; onRefresh: () => void; deviceId?: string; caseId?: string };

export function AIWorkspace({ overview, loading, onRefresh, deviceId, caseId }: Props) {
    const [locale] = useLocale(), de = locale === 'de';
    const operator = useOperator(), lan = operator?.mode === 'lan' && operator.authenticated;
    const [page, setPage] = useState<'fleet'|'history'|'network'>('fleet');
    const [text, setText] = useState('');
    const [selection, select] = useState<string>();
    const [historyId, setHistoryId] = useState<string>();
    const [limit, setLimit] = useState(25);
    const inspector = useRef<HTMLDivElement>(null);
    const devices = useMemo(() => overview?.devices ?? [], [overview]);
    const cases = useMemo(() => lan ? [] : overview?.cases ?? [], [lan,overview]);
    const scope = useMemo(() => deviceId ? devices.filter(d => d.id === deviceId) : devices, [deviceId,devices]);
    const historyDevice = historyId && devices.find(d => d.id === historyId);
    const answer = useMemo(() => askFleet(scope,cases,text), [scope,cases,text]);
    const current = answer.rows.find(d => d.id === selection) ?? answer.rows[0];
    const change = (s: string) => { setText(s); select(undefined); setLimit(25); };
    const shortcuts = [
        { text: '', label: de ? 'Priorität' : 'Priority', icon: ListFilter },
        { text: 'CPU', label: 'CPU', icon: Cpu }, { text: 'RAM', label: 'RAM', icon: MemoryStick },
        { text: labels(de).disk, label: labels(de).disk, icon: HardDrive },
        { text: de ? 'Datenlücken' : 'Missing', label: de ? 'Datenlücken' : 'Gaps', icon: ShieldQuestion },
        ...(!lan && cases.length ? [{ text: de ? 'Offene Fälle' : 'Open cases', label: de ? 'Offene Fälle' : 'Open cases', icon: Database }] : []),
    ];
    return <div className="ai-workspace">
        <div className="assist-line assist-header"><h1><Sparkles size={26}/>{t('KI-Assistent')}</h1>
            <a className="button" href="#/settings/ai" title={t('Einstellungen')}><Settings2 size={16}/>{de ? 'Modelle & Regeln' : 'Models & rules'}</a></div>
        {lan && <div className="assist-options assist-tabs">
            <button aria-pressed={page === 'fleet'} onClick={() => setPage('fleet')}><Search size={16}/>{de ? 'Flotte' : 'Fleet'}</button>
            <button aria-pressed={page === 'history'} onClick={() => { setHistoryId(undefined); setPage('history'); }}><History size={16}/>{de ? 'Befunde' : 'Findings'}</button>
            <button aria-pressed={page === 'network'} onClick={() => setPage('network')}><Radio size={16}/>{de ? 'Netzwerk' : 'Network'}</button>
        </div>}
        {deviceId && page !== 'network' && <a className="assist-scope" href="#/ai">{scope[0]?.name ?? deviceId}<X size={14}/></a>}
        {page === 'history' && !deviceId && historyDevice && <button className="button assist-scope" onClick={() => setHistoryId(undefined)}>{historyDevice.name}<X size={14}/></button>}
        {lan && page === 'history' ? <Findings key={historyId} devices={devices} deviceId={deviceId ?? historyId}/>
        : lan && page === 'network' ? <ApplicationChecksPanel/>
        : !overview ? loading ? <Loading/> : <button className="button" onClick={onRefresh}>{t('Erneut versuchen')}</button>
        : <>
            {!deviceId && <div className="assist-query">
                <div className="assist-input"><Search size={22}/>
                    <input type="search" maxLength={160} value={text} onChange={e => change(e.target.value)}
                        aria-label={de ? 'Flotte durchsuchen' : 'Search fleet'} placeholder={de ? 'Windows mit CPU über 80 %' : 'Windows with CPU over 80%'}/>
                    <span><Database size={14}/>{de ? 'Lokal' : 'Local'}</span>
                </div>
                <div className="assist-options">{shortcuts.map(s => <button key={s.label} aria-pressed={text === s.text} onClick={() => change(s.text)}><s.icon size={14}/>{s.label}</button>)}</div>
            </div>}
            <div className={'assist-grid'+(deviceId ? ' scoped' : '')}>
                {!deviceId && <section className="panel assist-list">
                    <div className="assist-line">
                        <strong role="status">{answer.rows.length} / {devices.length} {t('Geräte')}</strong>
                        {answer.metric && <span>{labels(de)[answer.metric]} {answer.op ? answer.op+' '+format(answer.limit!,de) : <ArrowDown size={14}/>}</span>}
                        <button className="icon-button" disabled={loading} onClick={onRefresh} aria-label={t('Aktualisieren')} title={fullDate(overview.generatedAt)}><RefreshCw size={15} className={loading ? 'spin' : ''}/></button>
                    </div>
                    {answer.rows.slice(0,limit).map(d => <button key={d.id} className="assist-row" aria-pressed={current?.id === d.id} onClick={() => {
                        select(d.id);
                        if (window.matchMedia?.('(max-width: 860px)').matches) inspector.current?.scrollIntoView?.({block:'start'});
                    }}>
                        <OSIcon platform={d.platform} small/>
                        <span className="assist-host"><strong>{d.name}</strong><small>{[d.synthetic ? 'Demo' : '', d.site || d.ip || d.id].filter(Boolean).join(' · ')}</small></span>
                        {answer.metric ? <strong>{format(percent(d,answer.metric)!,de)}</strong> : <Status status={d.status} source={d.source} synthetic={d.synthetic}/>}
                        <ChevronRight size={15}/>
                    </button>)}
                    {limit < answer.rows.length && <button className="button" onClick={() => setLimit(limit+25)}>{de ? 'Mehr' : 'More'}</button>}
                </section>}
                <div className="assist-focus" ref={inspector}>
                    {current ? <Inspector key={current.id} device={current} fleet={devices} cases={cases} caseId={caseId} onHistory={lan ? () => { setHistoryId(current.id); setPage('history'); } : undefined}/>
                        : <div className="panel assist-empty"><Search size={24}/>{answer.invalid ? (de ? 'Eine Kennzahl mit 0–100 % wählen.' : 'Choose one metric and 0–100%.')
                            : de ? 'Keine passenden Geräte.' : 'No matching devices.'}</div>}
                </div>
            </div>
        </>}
    </div>;
}
