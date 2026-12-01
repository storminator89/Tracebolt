import { useEffect, useId, useRef, useState } from 'react';
import { useLocale } from './i18n';
import { fleetUpdateState, type useFleetUpdateTriage } from './windows-fleet-update-triage-resource';
import { sameUpdate, type UpdateSelection } from './windows-update-jobs-types';
import { emptyFleetUpdateFilters, filterFleetUpdateGroups, type FleetUpdateFilters } from './windows-fleet-update-triage-model';
import { WindowsFleetPatchEvidence } from './windows-fleet-patch-evidence';
import { WindowsFleetPatchRulePreview } from './windows-fleet-patch-rule-preview';
import './windows-fleet-update-triage-filters.css';
const copy={
 en:{cacheScope:'Eligible devices in this selection',filterSeverity:'Reported vendor severity',filterDownload:'Cached download flag',any:'All',downloadedOnly:'Downloaded in a matching report',notDownloadedOnly:'Not downloaded in a matching report',sort:'Order retained updates',identityOrder:'Update ID and revision',severityOrder:'Highest reported vendor severity first',reportingOrder:'Most reporting devices first',reset:'Reset view',filterScope:'All filters must match one device report. Each card keeps all reporting devices; filtering does not change the selected update or approve an action.',matching:'Matching updates',retainedGroups:'retained updates',selectedHidden:'The selected update is hidden by these filters. The device selection is unchanged.',title:'Cached update triage',read:'Read cached updates',cancel:'Cancel and clear',search:'Search cached updates',scope:'Cached reports only. Empty results do not prove compliance; downloaded content still needs fresh readiness.',readCount:'Reports read',partial:'Partial / truncated',stale:'Stale',unavailable:'Unavailable',reporting:'Reported',downloaded:'Downloaded',review:'Review reporting devices',all:'Show all frozen devices',details:'Source details',vendor:'Vendor severity',unknown:'Unspecified',critical:'Critical',important:'Important',moderate:'Moderate',low:'Low',none:'No matching cached rows. This is not a compliance result.',changed:'Metadata varies by device',previous:'Previous',next:'Next',page:'Page',evidence:'Patch evidence by device',notRead:'Not read',retained:'Up to 50 devices; four reads at a time. Rows clear after five minutes or when you leave.'},
 de:{cacheScope:'Für diese Ansicht verfügbare Geräte',filterSeverity:'Gemeldeter Herstellerschweregrad',filterDownload:'Downloadkennzeichen im Cache',any:'Alle',downloadedOnly:'In einem passenden Bericht heruntergeladen',notDownloadedOnly:'In einem passenden Bericht nicht heruntergeladen',sort:'Gespeicherte Updates ordnen',identityOrder:'Update-ID und Revision',severityOrder:'Höchster gemeldeter Herstellerschweregrad zuerst',reportingOrder:'Meiste meldende Geräte zuerst',reset:'Ansicht zurücksetzen',filterScope:'Alle Filter müssen zu einem Gerätebericht passen. Jede Karte behält alle meldenden Geräte; Filtern ändert weder das ausgewählte Update noch erteilt es eine Freigabe.',matching:'Passende Updates',retainedGroups:'gespeicherte Updates',selectedHidden:'Das ausgewählte Update ist durch diese Filter ausgeblendet. Die Geräteauswahl bleibt unverändert.',title:'Cache-Updateübersicht',read:'Cache-Updates lesen',cancel:'Abbrechen und leeren',search:'Cache-Updates durchsuchen',scope:'Nur Cache-Berichte. Leere Ergebnisse belegen keine Konformität; geladene Inhalte brauchen eine frische Bereitschaftsprüfung.',readCount:'Gelesene Berichte',partial:'Teilweise / gekürzt',stale:'Veraltet',unavailable:'Nicht verfügbar',reporting:'Gemeldet',downloaded:'Heruntergeladen',review:'Meldende Geräte prüfen',all:'Alle festgehaltenen Geräte anzeigen',details:'Quelldetails',vendor:'Herstellerschweregrad',unknown:'Nicht angegeben',critical:'Kritisch',important:'Wichtig',moderate:'Mittel',low:'Niedrig',none:'Keine passenden Cache-Zeilen. Das ist keine Konformitätsbewertung.',changed:'Metadaten unterscheiden sich je Gerät',previous:'Zurück',next:'Weiter',page:'Seite',evidence:'Patch-Belege je Gerät',notRead:'Nicht gelesen',retained:'Bis zu 50 Geräte; vier Lesezugriffe gleichzeitig. Zeilen werden nach fünf Minuten oder beim Verlassen entfernt.'},
};
type Props={frozenCount?:number;triage:ReturnType<typeof useFleetUpdateTriage>;devices:Array<{id:string;name:string}>;selected:UpdateSelection|null;onSelect:(value:UpdateSelection|null)=>void};
export function WindowsFleetUpdateTriage({triage,devices,frozenCount=devices.length,selected,onSelect}:Props){
 const [locale]=useLocale(),c=copy[locale],id=useId(),search=useRef<HTMLInputElement>(null),[filters,setFilters]=useState<FleetUpdateFilters>(emptyFleetUpdateFilters),[page,setPage]=useState(0);
 const [previewBatch,setPreviewBatch]=useState(0);
 const reset=()=>{setFilters(emptyFleetUpdateFilters());setPage(0)};
 const change=(value:Partial<FleetUpdateFilters>)=>{setFilters(previous=>({...previous,...value}));setPage(0)};
 useEffect(()=>{if(!triage.hasRead){setFilters(emptyFleetUpdateFilters());setPage(0)}},[triage.hasRead]);
 const filtered=filterFleetUpdateGroups(triage.groups,filters,locale);
 const pages=Math.max(1,Math.ceil(filtered.length/10)),current=Math.min(page,pages-1);
 const name=(id:string)=>devices.find(device=>device.id===id)?.name??id;
 const partial=triage.reports.filter(report=>report.updates&&(report.updates.quality==='partial'||report.updates.truncated)).length,stale=triage.reports.filter(report=>fleetUpdateState(report)==='stale').length,unavailable=triage.reports.filter(report=>fleetUpdateState(report)==='unavailable').length;
 const severity=(value:string)=>value==='unspecified'?c.unknown:c[value as 'critical'|'important'|'moderate'|'low'];
 return <section className="windows-fleet-update-triage" aria-label={c.title}>
  <div className="windows-fleet-update-heading"><strong>{c.title}</strong><button type="button" className="button small" disabled={triage.loading||devices.length===0} onClick={()=>{reset();setPreviewBatch(v=>v+1);triage.read()}}>{c.read}</button>{triage.hasRead&&<button type="button" className="text-button" onClick={()=>{reset();triage.clear()}}>{c.cancel}</button>}</div>
  <p>{c.scope}</p>
  {devices.length<frozenCount&&<p>{c.cacheScope}: {devices.length}/{frozenCount}</p>}
  {triage.hasRead&&<>
   <p role="status" aria-label={c.readCount}>{c.readCount}: {triage.reports.length}/{devices.length} · {c.partial}: {partial} · {c.stale}: {stale} · {c.unavailable}: {unavailable}{!triage.loading&&triage.reports.length<devices.length?` · ${c.notRead}: ${devices.length-triage.reports.length}`:''}</p>
   {!triage.loading&&<WindowsFleetPatchRulePreview key={previewBatch} devices={devices} reports={triage.reports}/>}
   <details className="windows-inventory-scope">
    <summary>{c.evidence} · {devices.length}</summary>
    <p>{c.retained}</p>
    <WindowsFleetPatchEvidence devices={devices} reports={triage.reports} loading={triage.loading}/>
   </details>
   <label className="windows-fleet-update-search">{c.search}<input ref={search} type="search" autoComplete="off" maxLength={100} value={filters.query} aria-describedby={`${id}-filters`} onChange={event=>change({query:event.target.value})}/></label>
   <div className="windows-fleet-update-filters">
    <label>{c.filterSeverity}<select value={filters.severity} aria-describedby={`${id}-filters`} onChange={event=>change({severity:event.target.value as FleetUpdateFilters['severity']})}>{(['all','critical','important','moderate','low','unspecified'] as const).map(value=><option key={value} value={value}>{value==='all'?c.any:severity(value)}</option>)}</select></label>
    <label>{c.filterDownload}<select value={filters.downloaded} aria-describedby={`${id}-filters`} onChange={event=>change({downloaded:event.target.value as FleetUpdateFilters['downloaded']})}><option value="all">{c.any}</option><option value="downloaded">{c.downloadedOnly}</option><option value="not-downloaded">{c.notDownloadedOnly}</option></select></label>
    <label>{c.sort}<select value={filters.sort} aria-describedby={`${id}-filters`} onChange={event=>change({sort:event.target.value as FleetUpdateFilters['sort']})}><option value="identity">{c.identityOrder}</option><option value="severity">{c.severityOrder}</option><option value="reporting">{c.reportingOrder}</option></select></label>
    <button type="button" className="text-button" onClick={()=>{reset();search.current?.focus()}}>{c.reset}</button>
   </div>
   <p id={`${id}-filters`} className="windows-fleet-update-filter-scope">{c.filterScope}</p>
   <p role="status" aria-live="polite" aria-atomic="true">{c.matching}: {filtered.length} / {triage.groups.length} {c.retainedGroups}</p>
   {selected&&triage.groups.some(group=>sameUpdate(selected,group))&&!filtered.some(group=>sameUpdate(selected,group))&&<p role="status">{c.selectedHidden}</p>}
   {selected&&<button type="button" className="text-button" onClick={()=>onSelect(null)}>{c.all}</button>}
   <ul className="windows-fleet-update-triage-list">{filtered.slice(current*10,(current+1)*10).map(group=>{
    const first=group.reports[0].row,metadataVaries=group.reports.some(({row})=>row.title!==first.title||row.severity!==first.severity||row.kbArticleIds.join()!==first.kbArticleIds.join()),pair=`${group.updateId} · rev. ${group.revision}`;
    return <li key={`${group.updateId}:${group.revision}`}><strong>{first.title}</strong><p>{c.reporting}: {group.reports.length} · {c.downloaded}: {group.downloaded} · {c.vendor}: {[...new Set(group.reports.map(({row})=>severity(row.severity)))].join(', ')}</p>{first.kbArticleIds.length>0&&<small>{first.kbArticleIds.join(', ')}</small>}<button type="button" className="button small" aria-pressed={!!selected&&sameUpdate(selected,group)} aria-label={`${c.review}: ${pair}`} onClick={()=>onSelect({updateId:group.updateId,revision:group.revision})}>{c.review} · {group.reports.length}</button><details><summary>{c.details}</summary><p>{pair}</p>{metadataVaries&&<p>{c.changed}</p>}{group.reports.map(({deviceId,row})=><p key={deviceId}>{name(deviceId)} · {row.title} · {row.kbArticleIds.join(', ')} · {c.vendor}: {severity(row.severity)}{row.metadataTruncated?` · ${c.partial}`:''}</p>)}</details></li>;
   })}</ul>
   {!triage.loading&&!filtered.length&&<p>{c.none}</p>}
   {pages>1&&<div className="windows-fleet-update-heading"><button type="button" className="text-button" disabled={current===0} onClick={()=>setPage(current-1)}>{c.previous}</button><span>{c.page} {current+1}/{pages}</span><button type="button" className="text-button" disabled={current+1===pages} onClick={()=>setPage(current+1)}>{c.next}</button></div>}
  </>}
 </section>;
}
