/** Hosted production-UI fixture gate. Importing starts no browser/server. */
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../..'),require=createRequire(path.join(root,'web/package.json'));
const built=await require('esbuild').build({stdin:{contents:"export * from './windows-event-history-fixture'; export {validEventHistoryView,validEventHistoryResult,validHistorySearch,eventHistoryNanos} from './windows-event-history-types'; export {windowsDevice,windowsView,windowsDeviceId} from './windows-inventory-fixture';",resolveDir:path.join(root,'web/src'),loader:'ts'},bundle:true,platform:'node',format:'esm',write:false,logLevel:'silent'});
const {historyView,historyRecord,historyAccepted,historyResult,validEventHistoryView,validEventHistoryResult,validHistorySearch,eventHistoryNanos,windowsDevice,windowsView,windowsDeviceId}=await import('data:text/javascript;base64,'+Buffer.from(built.outputFiles[0].text).toString('base64'));
export const windowsEventHistoryCaseName='Private bounded Windows event history and selected-message followup';
export const windowsEventHistoryDisclosure='Production UI and real loopback login/CSRF with intercepted invented event headers/messages. Hosted browser fixture evidence only; no native event read, host grant, service action, external request, AI or export.';
// Inert transport fault controller: bounded to one explicitly armed synthetic create.
export function createHistoryNavigationDelivery(){
 let mode=null,previous=null,release,waiting=Promise.resolve();
 return {arm(kind,record){assert.ok(['lost','pending'].includes(kind));assert.equal(mode,null);mode=kind;previous=structuredClone(record);waiting=new Promise(resolve=>{release=resolve;});},
  visible(record){return structuredClone(mode?previous:record);},
  async deliver(){const kind=mode;if(kind==='pending')await waiting;return kind;},
  release(){mode=null;previous=null;release?.();}};
}
let stage='setup',routeFailureCount=0,pendingRouteCount=0;
export const windowsEventHistoryRouteState=()=>({failures:routeFailureCount,pending:pendingRouteCount});
export function guardWindowsEventHistoryRoute(route,handler){
 pendingRouteCount++;
 return Promise.resolve().then(()=>handler(route)).catch(async()=>{
  routeFailureCount++;
  try{await route.abort('failed');}catch{/* Context teardown already ended this request. */}
 }).finally(()=>{pendingRouteCount--;});
}
const stages=new Set(['setup','login','search','paging','messages','layout','cancel','complete']);
export const windowsEventHistoryFailureStage=()=>stages.has(stage)?stage:'setup';
export async function windowsEventHistoryBrowserCase({page,expect,base,login,shot}){
 stage='login';routeFailureCount=0;pendingRouteCount=0;await login(page);
 const prefix='/api/devices/'+windowsDeviceId,external=[],unexpected=[];let record=null,result=null,creates=0,messages=0,queries=0,statusReads=0;const delivery=createHistoryNavigationDelivery();
 const fulfill=(route,value,status=200)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(value)});
 const handleRoute=async route=>{
  const req=route.request(),url=new URL(req.url());if(url.origin!==base){external.push('external');return route.abort('blockedbyclient');}
  if(url.pathname.startsWith(prefix+'/windows-event-history')){
   const response=await page.request.get(base+'/api/auth/session',{maxRedirects:0,timeout:5000});let session;try{assert.equal(response.status(),200);session=await response.json();}finally{await response.dispose();}
   const now=session.serverNow,view=historyView(now,session.expiresAt),action=url.pathname.slice((prefix+'/windows-event-history').length);
   if(url.search||action&&!['/create','/messages','/query','/cancel'].includes(action)||req.method()!==(action?'POST':'GET')){unexpected.push('shape');return route.abort('blockedbyclient');}
   let body=null;if(action){assert.equal(req.headers()['x-csrf-token'],session.csrfToken);body=JSON.parse(req.postData());}
   const visible=action?record:delivery.visible(record);if(!action)statusReads++;
   if(visible){view.request=visible;view.expectedFloor=visible.description.identity.sequence;view.contentStatus=visible.state==='accepted'?'available':visible.state;}
   if(action==='/create'){
    assert.deepEqual(Object.keys(body).sort(),['acknowledgeHistory','acknowledgePlaintext','expectedFloor','search']);assert.equal(body.acknowledgeHistory,true);assert.equal(body.acknowledgePlaintext,true);assert.equal(body.expectedFloor,view.expectedFloor);assert.ok(validHistorySearch(body.search,now));assert.ok(!record||record.state==='canceled');
    record=historyAccepted(historyRecord(view,body.search),now);result=historyResult(record);creates++;
    if(await delivery.deliver())return route.abort('failed');
   }else if(action==='/messages'){
    assert.deepEqual(Object.keys(body).sort(),['acknowledgeContent','acknowledgePlaintext','expectedFloor','receipt','selections']);assert.equal(body.acknowledgeContent,true);assert.equal(body.acknowledgePlaintext,true);assert.equal(body.expectedFloor,view.expectedFloor);assert.deepEqual(body.receipt,record.receipt);assert.ok(record.description.query.search);assert.ok(body.selections.length>0&&body.selections.length<=16);
    const rows=body.selections.map(s=>{assert.deepEqual(Object.keys(s).sort(),['channel','recordId']);const row=result.report.events.find(r=>r.event.channel===s.channel&&r.event.recordId===s.recordId);assert.ok(row);return row.event;});
    const prior=record;record=historyAccepted(historyRecord(view,undefined,prior,rows),now);assert.equal(record.description.expiresAt,prior.description.expiresAt);result=historyResult(record);messages++;
   }else if(action==='/query'){
    assert.deepEqual(body,{identity:record.description.identity});assert.equal(record.state,'accepted');const pageResult={...result,expiresAt:eventHistoryNanos(result.expiresAt)<=eventHistoryNanos(session.expiresAt)?result.expiresAt:session.expiresAt};assert.ok(validEventHistoryResult(pageResult,record,session.expiresAt));queries++;return fulfill(route,pageResult);
   }else if(action==='/cancel'){
    if(JSON.stringify(body.identity)!==JSON.stringify(record?.description.identity))return fulfill(route,{error:{code:'windows_history_conflict'}},409);
    record={...record,state:'canceled',canceledAt:now};result=null;
   }
   if(action&&record){view.request=record;view.expectedFloor=record.description.identity.sequence;view.contentStatus=record.state==='accepted'?'available':record.state;}
   assert.ok(validEventHistoryView(view,windowsDeviceId,session.expiresAt));return fulfill(route,view);
  }
  if(url.pathname===prefix){const d=windowsDevice();d.agentCertificate.expiresAt='2027-02-15T08:00:00Z';return fulfill(route,d);}
  if(url.pathname===prefix+'/windows-inventory'){const v=windowsView(),now=new Date().toISOString();v.serverNow=now;v.receivedAt=now;v.snapshot.collectedAt=now;return fulfill(route,v);}
  if(url.pathname.startsWith(prefix+'/'))return fulfill(route,{error:{code:'synthetic_unavailable'}},404);
  if(req.method()!=='GET'&&!['/api/auth/login','/api/auth/logout'].includes(url.pathname)){unexpected.push('write');return route.abort('blockedbyclient');}
  return route.continue();
 };
 // Preserve the failed gate and sanitized report when an asynchronous route assertion fails.
 await page.route('**/*',route=>guardWindowsEventHistoryRoute(route,handleRoute));
 const panel=page.locator('.windows-event-history');
 for(const locale of ['en','de'])for(const width of [1440,390]){
  const de=locale==='de';await page.setViewportSize({width,height:width===390?844:1000});await page.getByLabel(/Language|Sprache/).selectOption(locale);await page.goto(base+'/#/devices');record=null;result=null;await page.goto(base+'/#/devices/'+windowsDeviceId);await page.getByRole('tab',{name:'Logs',exact:true}).click();await page.getByRole('button',{name:de?'Verlauf durchsuchen':'Search event history',exact:true}).click();
  const plaintextSearch=panel.getByLabel(de?'Ich bestätige die unverschlüsselte Übertragung für diese Suche.':'I acknowledge plaintext transmission for this search.',{exact:true});
  stage='search';const before=creates;await expect(plaintextSearch).toBeEnabled();await plaintextSearch.check();
  await panel.getByRole('button',{name:de?'Letzte Stunde':'Last hour',exact:true}).click();
  await expect(plaintextSearch).not.toBeChecked();expect(creates).toBe(before);
  const start=await panel.getByLabel(de?'Von (UTC)':'From (UTC)',{exact:true}).inputValue();
  const end=await panel.getByLabel(de?'Bis (UTC)':'Until (UTC)',{exact:true}).inputValue();
  expect(Date.parse(end+'Z')-Date.parse(start+'Z')).toBe(3600000);
  await plaintextSearch.check();await panel.getByRole('button',{name:de?'Einmal suchen':'Search once',exact:true}).click();await expect(panel.locator('.history-event-row')).toHaveCount(10);expect(creates).toBe(before+1);
  stage='paging';const captured=queries;await panel.getByRole('button',{name:de?'Weiter':'Next',exact:true}).click();await panel.getByRole('searchbox').fill('Synthetic Provider 1');await expect(panel.locator('.history-event-row')).toHaveCount(10);await panel.getByRole('searchbox').fill('');expect(queries).toBe(captured);expect(creates).toBe(before+1);
  stage='layout';expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);await panel.evaluate(el=>el.scrollIntoView({block:'start',behavior:'instant'}));await shot(page,`synthetic-windows-event-history-search-${width}-${locale}`,windowsEventHistoryDisclosure);
  stage='messages';const open=panel.getByRole('button',{name:(de?'Meldung öffnen':'Open message')+' · Application 18446744073709551615',exact:true});
  await expect(open.locator('.history-event-open')).toHaveText(de?'Öffnen':'Open');
  await open.click();await panel.getByLabel(de?'Ich bestätige die unverschlüsselte Übertragung dieser Meldung.':'I acknowledge plaintext transmission of this message.',{exact:true}).check();const beforeMessages=messages;await panel.getByRole('button',{name:de?'Meldung über HTTP lesen':'Read message over HTTP',exact:true}).click();await expect(panel.locator('.history-messages article')).toHaveCount(1);expect(messages).toBe(beforeMessages+1);await expect(panel.locator('pre')).toContainText('<img src=x onerror=alert(1)>');await expect(panel.locator('img,iframe,a')).toHaveCount(0);expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);await panel.locator('.history-messages').scrollIntoViewIfNeeded();await shot(page,`synthetic-windows-event-history-messages-${width}-${locale}`,windowsEventHistoryDisclosure);
  stage='cancel';await panel.getByRole('button',{name:de?'Schließen / neue Suche':'Close / new search',exact:true}).click();await expect(panel.locator('pre')).toHaveCount(0);await expect(panel).toContainText(de?'Anfrage beendet.':'Request ended.');
  // A second, explicitly approved search loses its response (desktop) or remains
  // pending (mobile). Tab navigation must not restore its private query authority.
  stage='search';delivery.arm(width===390?'pending':'lost',record);const navigationCreates=creates,navigationQueries=queries,navigationMessages=messages;
  await plaintextSearch.check();
  await panel.getByRole('button',{name:de?'Einmal suchen':'Search once',exact:true}).click();await expect.poll(()=>creates).toBe(navigationCreates+1);
  await page.getByRole('tab',{name:de?'Inventar':'Inventory',exact:true}).click();await expect(panel).toHaveCount(0);
  const reads=statusReads;await page.getByRole('tab',{name:'Logs',exact:true}).click();await page.getByRole('button',{name:de?'Verlauf durchsuchen':'Search event history',exact:true}).click();await expect.poll(()=>statusReads).toBeGreaterThan(reads);await expect(panel.getByRole('button',{name:de?'Status prüfen':'Check status',exact:true})).toBeEnabled();
  await expect(plaintextSearch).toBeDisabled();
  await expect(panel.locator('.history-event-row,pre,input:checked')).toHaveCount(0);await expect(panel.locator('.history-search button[type=submit]')).toBeDisabled();
  expect(creates).toBe(navigationCreates+1);expect(queries).toBe(navigationQueries);expect(messages).toBe(navigationMessages);
  // Model a durable terminal observation; no saved body is replayed into this mount.
  record={...record,state:'canceled',canceledAt:new Date().toISOString()};result=null;delivery.release();const after=statusReads;await panel.getByRole('button',{name:de?'Status prüfen':'Check status',exact:true}).click();await expect.poll(()=>statusReads).toBeGreaterThan(after);await expect(panel.getByRole('button',{name:de?'Status prüfen':'Check status',exact:true})).toBeEnabled();
  await expect(plaintextSearch).toBeEnabled();
  await expect(panel.locator('.history-event-row,pre,input:checked')).toHaveCount(0);expect(creates).toBe(navigationCreates+1);expect(queries).toBe(navigationQueries);expect(messages).toBe(navigationMessages);
  stage='cancel';await expect(panel).toContainText(de?'Anfrage beendet.':'Request ended.');
 }
 expect(external).toEqual([]);expect(unexpected).toEqual([]);expect(windowsEventHistoryRouteState().failures).toBe(0);stage='complete';return{screens:8,nativeAcceptance:false,liveStoreAcceptance:false};
}
export function requireWindowsEventHistoryEvidence(rows,sourceSha){
 assert.match(sourceSha??'',/^[a-f0-9]{40}$/);assert.equal(rows.length,8);
 for(const kind of ['search','messages'])for(const locale of ['en','de'])for(const width of [1440,390]){
  const matches=rows.filter(row=>row.file===`synthetic-windows-event-history-${kind}-${width}-${locale}.png`);assert.equal(matches.length,1);const row=matches[0];assert.equal(row.sourceSha,sourceSha);assert.equal(row.test,windowsEventHistoryCaseName);assert.equal(row.locale,locale);assert.equal(row.viewport?.width,width);assert.equal(row.viewport?.height,width===390?844:1000);assert.equal(row.fullPage,false);assert.equal(row.publicSafe,true);assert.equal(row.fixtureDisclosure,windowsEventHistoryDisclosure);
 }
 return{search:4,messages:4};
}
