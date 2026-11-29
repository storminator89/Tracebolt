import { useId, useRef } from 'react';
import { ChevronLeft, ChevronRight, RefreshCw, Search } from 'lucide-react';
import { useOperator } from './auth';
import { useLocale } from './i18n';
import { fullDate } from './utils';
import { useWindowsUserSoftware } from './windows-user-software-resource';
import { userSoftwareSorts, validUserSoftwareSearch } from './windows-user-software-types';
import type { UserSoftwareSort } from './windows-user-software-types';
import { WindowsSoftwareRegistrationName } from './windows-software-registration';
import './windows-full-software.css';

const copy = {
 en: {
  title:'Selected-account software', access:'Sign in as a LAN operator to view software.', refresh:'Refresh captured software', reload:'Reload latest', loading:'Loading software…',
  not_configured:'Off. Separate local consent and a foreground capture are required.', disabled:'Selected-account capture is disabled.', awaiting:'Waiting for a capture approved in the selected normal user’s session.', unavailable:'Selected-account software is unavailable.',
  invalid:'Invalid response. Refresh to retry.', timeout:'Request timed out. Refresh to retry.', session:'Your session has ended. Sign in again.', clock:'Time reference changed. Refresh to verify.', busy:'Manager busy. Try again shortly.', restart:'Account, capture or access changed. Reload latest.', unauthorized:'Device access ended.', expired:'Capture or paging session expired. Reload latest.', searchInvalid:'Search is limited to 256 UTF-8 bytes.',
  captured:'Captured',matching:'Matching',asOf:'As of',complete:'Both sources complete',partial:'Partial coverage',sources:'Sources',all:'HKCU + MSIX',hkcu:'HKCU',msix:'MSIX / Store',
  name:'Name',version:'Version',publisher:'Publisher',source:'Source',unknown:'Unavailable',empty:'Empty value',search:'Search captured software',placeholder:'Name, version or publisher',sort:'Sort software',apply:'Apply',
  'name-asc':'Name · A–Z','name-desc':'Name · Z–A','version-asc':'Version · A–Z','version-desc':'Version · Z–A','publisher-asc':'Publisher · A–Z','publisher-desc':'Publisher · Z–A','source-asc':'Source · HKCU first','source-desc':'Source · MSIX first',
  source_complete:'Complete',access_denied:'Access denied',unsupported:'Unsupported',source_changed:'Source changed',malformed_source:'Invalid source',resource_limit:'Capture limit reached',deadline:'Timed out',canceled:'Canceled',
  pending:'Capture pending',source_failed:'Capture failed',attempt_expired:'Attempt expired',latest:'Latest attempt',prior:'Earlier capture shown',
  sourceUnavailable:'Unavailable',pendingFilters:'Apply the filters to show results.',
  noSourceRows:'This source was unavailable; no empty inventory is established.', noCoverage:'Neither source was available; no empty inventory is established.', noRows:'No registrations in the completed sources.',noMatches:'No matches in the selected source.',previous:'Previous software page',next:'Next software page',pages:'Selected-account software pages',
  how:'Capture this account', setup:'With the owned observation service stopped, an authorized administrator enables receiving with tracebolt-windows-service.exe --user-software-enable --apply --selected-user-software. Start the service separately, then run tracebolt-windows-user-software-amd64.exe (or the ARM64 variant) in the selected normal user’s own non-elevated console and approve CAPTURE. The helper is a separate unsigned source candidate; Setup does not install or start it.',
  details:'Scope & capture details',scope:'Only the account that approved the foreground helper is included. HKCU uninstall registrations are read once; MSIX / Store registrations are for that same account. This does not cover all users, portable apps or every installed program. Source failures contribute no partial row prefix.',
  lifetime:'Refresh reads the saved capture; it never starts another collection. Each new capture needs foreground consent. Original capture retention is 24 hours. This view performs no history comparison, software action or AI export.',
  account:'Account context',started:'Capture started',finished:'Capture finished',received:'Manager received',expires:'Capture expires',
  page:(offset:number,count:number,total:number)=>`${count?offset+1:0}–${offset+count} of ${total}`,
 },
 de: {
  title:'Software des ausgewählten Kontos', access:'Zum Anzeigen als LAN-Operator anmelden.', refresh:'Erfasste Software aktualisieren', reload:'Neueste laden', loading:'Software wird geladen …',
  not_configured:'Aus. Separate lokale Zustimmung und eine Erfassung im Vordergrund erforderlich.', disabled:'Erfassung für das ausgewählte Konto ist deaktiviert.', awaiting:'Warten auf eine in der Sitzung des ausgewählten normalen Benutzers bestätigte Erfassung.', unavailable:'Software des ausgewählten Kontos nicht verfügbar.',
  invalid:'Ungültige Antwort. Erneut aktualisieren.', timeout:'Zeitlimit überschritten. Erneut aktualisieren.', session:'Die Sitzung ist beendet. Erneut anmelden.', clock:'Zeitreferenz geändert. Zur Prüfung aktualisieren.', busy:'Manager ausgelastet. Gleich erneut versuchen.', restart:'Konto, Erfassung oder Zugriff geändert. Neueste laden.', unauthorized:'Gerätezugriff beendet.', expired:'Erfassung oder Seitensitzung abgelaufen. Neueste laden.', searchInvalid:'Suche auf 256 UTF-8-Bytes begrenzt.',
  captured:'Erfasst',matching:'Treffer',asOf:'Stand',complete:'Beide Quellen vollständig',partial:'Teilweise Abdeckung',sources:'Quellen',all:'HKCU + MSIX',hkcu:'HKCU',msix:'MSIX / Store',
  name:'Name',version:'Version',publisher:'Herausgeber',source:'Quelle',unknown:'Nicht verfügbar',empty:'Leerer Wert',search:'Erfasste Software durchsuchen',placeholder:'Name, Version oder Herausgeber',sort:'Software sortieren',apply:'Anwenden',
  'name-asc':'Name · A–Z','name-desc':'Name · Z–A','version-asc':'Version · A–Z','version-desc':'Version · Z–A','publisher-asc':'Herausgeber · A–Z','publisher-desc':'Herausgeber · Z–A','source-asc':'Quelle · HKCU zuerst','source-desc':'Quelle · MSIX zuerst',
  source_complete:'Vollständig',access_denied:'Zugriff verweigert',unsupported:'Nicht unterstützt',source_changed:'Quelle geändert',malformed_source:'Ungültige Quelle',resource_limit:'Erfassungsgrenze erreicht',deadline:'Zeitlimit überschritten',canceled:'Abgebrochen',
  pending:'Erfassung ausstehend',source_failed:'Erfassung fehlgeschlagen',attempt_expired:'Versuch abgelaufen',latest:'Neuester Versuch',prior:'Frühere Erfassung angezeigt',
  sourceUnavailable:'Nicht verfügbar',pendingFilters:'Filter anwenden, um Ergebnisse anzuzeigen.',
  noSourceRows:'Diese Quelle war nicht verfügbar; ein leeres Inventar ist damit nicht belegt.', noCoverage:'Keine Quelle war verfügbar; ein leeres Inventar ist damit nicht belegt.', noRows:'Keine Registrierungen in den vollständig erfassten Quellen.',noMatches:'Keine Treffer in der ausgewählten Quelle.',previous:'Vorherige Softwareseite',next:'Nächste Softwareseite',pages:'Softwareseiten des ausgewählten Kontos',
  how:'Dieses Konto erfassen', setup:'Bei gestopptem eigenem Beobachtungsdienst aktiviert ein berechtigter Administrator den Empfang mit tracebolt-windows-service.exe --user-software-enable --apply --selected-user-software. Den Dienst separat starten, dann tracebolt-windows-user-software-amd64.exe (oder die ARM64-Variante) in der eigenen, nicht erhöhten Konsole des ausgewählten normalen Benutzers ausführen und CAPTURE bestätigen. Der Helfer ist ein separater unsignierter Quellkandidat; Setup installiert oder startet ihn nicht.',
  details:'Umfang & Erfassungsdetails',scope:'Enthalten ist nur das Konto, das den Vordergrund-Helfer bestätigt hat. HKCU-Uninstall-Registrierungen werden einmal gelesen; MSIX-/Store-Registrierungen stammen aus demselben Konto. Dies umfasst weder alle Benutzer noch portable Apps oder jedes installierte Programm. Fehlgeschlagene Quellen liefern keine unvollständigen Zeilenausschnitte.',
  lifetime:'Aktualisieren liest die gespeicherte Erfassung und startet keine neue Sammlung. Jede neue Erfassung benötigt eine Zustimmung im Vordergrund. Die ursprüngliche Erfassung bleibt 24 Stunden verfügbar. Diese Ansicht vergleicht keinen Verlauf, führt keine Softwareaktionen aus und exportiert keine Daten an KI.',
  account:'Kontokontext',started:'Erfassung begonnen',finished:'Erfassung beendet',received:'Beim Manager empfangen',expires:'Erfassung läuft ab',
  page:(offset:number,count:number,total:number)=>`${count?offset+1:0}–${offset+count} von ${total}`,
 },
};
export function WindowsUserSoftwarePanel({deviceId,sessionKey,enabled=true}:{deviceId:string;sessionKey:string|null;enabled?:boolean}) {
 const operator=useOperator(),[locale]=useLocale();
 if(!operator||operator.mode!=='lan'||!operator.authenticated)return <p>{copy[locale].access}</p>;
 return <UserSoftware key={`${deviceId}:${sessionKey??''}:${operator.expiresAt??''}`} deviceId={deviceId} sessionKey={sessionKey} enabled={enabled}/>;
}
function UserSoftware({deviceId,sessionKey,enabled}:{deviceId:string;sessionKey:string|null;enabled:boolean}) {
 const [locale]=useLocale(),c=copy[locale],id=useId(),resource=useWindowsUserSoftware(deviceId,enabled,sessionKey),{view,page}=resource;
 const headingRef = useRef<HTMLHeadingElement>(null);
 const turnPage = (direction: 'previous' | 'next') => {
  headingRef.current?.focus();
  resource[direction]();
 };
 const complete=view?.complete,m=complete?.manifest,attempt=view?.latestAttempt,restart=resource.error==='restart'||resource.error==='expired';
 const awaitingFilters = Boolean(m && !page && !resource.error);
 const noResults = m && page && (
  m.hkcuStatus !== 'complete' && m.msixStatus !== 'complete' ? c.noCoverage :
  (page.source === 'hkcu' && m.hkcuStatus !== 'complete') || (page.source === 'msix' && m.msixStatus !== 'complete') ? c.noSourceRows :
  page.search ? c.noMatches : c.noRows
 );
 const sourceLabel = (status: NonNullable<typeof m>['hkcuStatus']) =>
  c[status === 'complete' ? 'source_complete' : status === 'unavailable' ? 'sourceUnavailable' : status];
 const value=(v:string|null)=>v===null?<span className="windows-full-software-missing">{c.unknown}</span>:v===''?<span className="windows-full-software-missing">{c.empty}</span>:v;
 const sorted = page?.sort.startsWith('version') ? 1 : page?.sort.startsWith('publisher') ? 2 : page?.sort.startsWith('source') ? 3 : 0;
 const time=(label:string,v:string)=><div><dt>{label}</dt><dd><time dateTime={v}>{fullDate(v)}</time></dd></div>;
 return <section className="windows-full-software" aria-labelledby={`${id}-title`} aria-busy={resource.loading}>
  <header className="windows-full-software-header"><div><h3 className="windows-inventory-page-heading" id={`${id}-title`} ref={headingRef} tabIndex={-1}>{c.title}</h3>{m&&<span className="windows-full-software-source">{m.accountLabel}</span>}</div><button type="button" className="button small" aria-label={restart?c.reload:c.refresh} disabled={!enabled||resource.loading||resource.error==='session'} onClick={restart?resource.restart:resource.refresh}><RefreshCw size={14} aria-hidden="true"/>{restart?c.reload:locale==='de'?'Aktualisieren':'Refresh'}</button></header>
  {resource.loading&&<p role="status" className="windows-full-software-status">{c.loading}</p>}{resource.error&&<p role="alert" className="windows-inventory-caution">{c[resource.error]}</p>}
  {view&&!resource.loading&&<>{view.status!=='ready'&&<><p role="status" className="windows-full-software-status">{c[view.status]}</p><details className="windows-inventory-scope"><summary>{c.how}</summary><p>{c.setup}</p></details></>}
   {attempt && attempt.status !== 'complete' && <p className="windows-full-software-attempt" role="status">
    {c.latest} · {attempt.accountLabel} · <time dateTime={attempt.attemptedAt}>{fullDate(attempt.attemptedAt)}</time>
    {' · '}{c[attempt.status === 'expired' ? 'attempt_expired' : attempt.status]}
    {attempt.reason && <> · {sourceLabel(attempt.reason)}</>}{m && <> · {c.prior}</>}
   </p>}
   {m&&<>
    <div className="windows-full-software-meta"><dl className="windows-full-software-counts" aria-live="polite" aria-atomic="true"><div><dt>{c.captured}</dt><dd>{m.rowCount}</dd></div><div><dt>{c.matching}</dt><dd>{page?.matchingCount??'—'}</dd></div></dl><span className="windows-full-software-age">{c.asOf} <time dateTime={m.captureStartedAt}>{fullDate(m.captureStartedAt)}</time></span></div>
    <p className={m.coverage==='selected_account_partial'?'windows-inventory-caution':'windows-full-software-complete'}>{m.coverage==='selected_account_partial'?c.partial:c.complete} · HKCU: {sourceLabel(m.hkcuStatus)} · MSIX: {sourceLabel(m.msixStatus)}</p>
    <form className="windows-full-software-controls" aria-describedby={awaitingFilters ? `${id}-pending` : undefined} onSubmit={event => {
     event.preventDefault();
     if (validUserSoftwareSearch(resource.controls.search)) headingRef.current?.focus({ preventScroll: true });
     resource.apply();
    }}>
     <label className="windows-full-software-search" htmlFor={`${id}-search`}>
      <span className="sr-only">{c.search}</span><Search size={15} aria-hidden="true"/>
      <input id={`${id}-search`} type="search" autoComplete="off" spellCheck={false} maxLength={256} placeholder={c.placeholder} value={resource.controls.search} onChange={e=>resource.changeSearch(e.target.value)}/>
     </label>
     <label className="sr-only" htmlFor={`${id}-source`}>{c.sources}</label>
     <select id={`${id}-source`} value={resource.controls.source} onChange={e=>resource.changeSource(e.target.value as ''|'hkcu'|'msix')}>
      <option value="">{c.all}</option><option value="hkcu">{c.hkcu}</option><option value="msix">{c.msix}</option>
     </select>
     <label className="sr-only" htmlFor={`${id}-sort`}>{c.sort}</label>
     <select id={`${id}-sort`} value={resource.controls.sort} onChange={e=>resource.changeSort(e.target.value as UserSoftwareSort)}>{userSoftwareSorts.map(s=><option key={s} value={s}>{c[s]}</option>)}</select>
     <button type="submit" className="button small">{c.apply}</button>
    </form>
    {awaitingFilters && <p id={`${id}-pending`} className="windows-inventory-exclusions" role="status">{c.pendingFilters}</p>}
    {page && <>
     {(page.offset > 0 || page.nextCursor) && <nav className="windows-inventory-page-nav" aria-label={c.pages}>
      <span>{c.page(page.offset,page.rows.length,page.matchingCount)}</span>
      <button type="button" className="button small" aria-label={c.previous} disabled={page.offset === 0} onClick={() => turnPage('previous')}><ChevronLeft size={16} aria-hidden="true"/></button>
      <button type="button" className="button small" aria-label={c.next} disabled={!page.nextCursor} onClick={() => turnPage('next')}><ChevronRight size={16} aria-hidden="true"/></button>
     </nav>}
     {page.rows.length ? <div className="windows-inventory-table-wrap"><table className="windows-inventory-table">
      <caption className="sr-only">{c.title}</caption>
      <thead><tr>{[c.name,c.version,c.publisher,c.source].map((h,i)=><th key={h} scope="col" aria-sort={i===sorted?(page.sort.endsWith('desc')?'descending':'ascending'):undefined}>{h}</th>)}</tr></thead>
      <tbody>{page.rows.map(row=><tr key={row.registrationId}>
       <td data-label={c.name}><WindowsSoftwareRegistrationName name={row.name} registrationId={row.registrationId} locale={locale}/></td>
       <td data-label={c.version}>{value(row.version)}</td><td data-label={c.publisher}>{value(row.publisher)}</td>
       <td data-label={c.source}><span className="windows-full-software-view">{c[row.source]}</span></td>
      </tr>)}</tbody>
     </table></div> : <p className="windows-inventory-empty">{noResults}</p>}
    </>}
   </>}
  </>}
  <details className="windows-inventory-scope windows-full-software-details"><summary>{c.details}</summary><p>{c.scope}</p><p>{c.lifetime}</p>{m&&complete&&<dl><div><dt>{c.account}</dt><dd>{m.accountLabel} · {m.accountContextId}</dd></div>{time(c.started,m.captureStartedAt)}{time(c.finished,m.captureFinishedAt)}{time(c.received,complete.receivedAt)}{time(c.expires,m.expiresAt)}</dl>}</details>
 </section>;
}
