import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { request, mutateRaw, AUTH_REQUIRED_EVENT } from './api';
import { useOperator } from './auth';
import { setLocale } from './i18n';
import { useWindowsInventory } from './windows-inventory-resource';
import { WindowsFleetUpdateWorklist } from './windows-fleet-update-worklist';
import { windowsUpdatesView } from './windows-updates-fixture';
import type { Device } from './types';
vi.mock('./api',async original=>({...await original<typeof import('./api')>(),request:vi.fn(),mutateRaw:vi.fn()}));
vi.mock('./auth',async original=>({...await original<typeof import('./auth')>(),useOperator:vi.fn()}));
vi.mock('./windows-inventory-resource',()=>({useWindowsInventory:vi.fn()}));
const first=`agent_${'1'.repeat(32)}`,second=`agent_${'2'.repeat(32)}`,now='2026-10-11T10:00:00Z',until='2026-10-11T11:00:00Z',seconds=Date.parse(now)/1000;
const device=(id:string,name:string,platform='windows')=>({id,name,platform,source:'lan',synthetic:false} as Device);
const devices=[device(first,'Workstation A'),device(second,'Workstation B'),device(`agent_${'3'.repeat(32)}`,'Linux device','linux')];
const selection={updateId:'11111111-2222-3333-4444-555555555555',revision:3},digest=`sha256:${'3'.repeat(64)}`;
const session={mode:'lan',transport:'https',insecureTestMode:false,transportWarning:null,authenticationRequired:true,authenticated:true,csrfToken:'csrf',serverNow:now,expiresAt:until,expiresInSeconds:3600,loginMode:'named',actorId:`operator_${'2'.repeat(32)}`,capabilities:['read','windows_update_install']};
const base=(id:string)=>({version:'tracebolt.windows-selected-update-job.v1',deviceId:id,serverNow:seconds,available:true,reason:'ready',job:null});
const flush=()=>act(async()=>{});
const begin=async()=>{fireEvent.click(screen.getByRole('button',{name:'Windows update worklist'}));fireEvent.click(screen.getByRole('checkbox',{name:/Workstation A/}));fireEvent.click(screen.getByRole('checkbox',{name:/Workstation B/}));fireEvent.click(screen.getByRole('button',{name:'Freeze device selection'}));await flush()};
beforeEach(()=>{session.capabilities=['read','windows_update_install'];vi.useFakeTimers();vi.setSystemTime(now);setLocale('en',false);session.actorId=`operator_${crypto.randomUUID().replaceAll('-','')}`;vi.mocked(useOperator).mockReturnValue({...session,theme:'light',logout:vi.fn(),setTheme:vi.fn()} as never);vi.mocked(useWindowsInventory).mockReturnValue({loading:false,updates:{rows:[{...selection,title:'Exact cached revision'}]}} as never);vi.mocked(request).mockReset().mockImplementation(async path=>structuredClone(path==='/auth/session'?session:base(path.split('/')[2])) as never);vi.mocked(mutateRaw).mockReset().mockImplementation(async(path,raw,_headers,_signal,_cap,beforeSend)=>{if(beforeSend&&!beforeSend())throw new Error('Canceled before send');const id=JSON.parse(raw).requestId,deviceId=path.split('/')[2];return {...base(deviceId),available:false,reason:'job_pending_or_intervention',job:{id,selection,state:'requested',reason:'readiness_pending',preview:null,result:null}} as never})});
afterEach(()=>{cleanup();vi.useRealTimers();vi.restoreAllMocks()});
it('starts collapsed and freezes only selected Windows devices and the reviewed group revision',async()=>{
 const group={id:`group_${'4'.repeat(32)}`,name:'Office',revision:2,memberIds:[first,second],unavailableMembers:0};const ui=render(<WindowsFleetUpdateWorklist devices={devices} group={group}/>);expect(request).not.toHaveBeenCalled();expect(screen.queryByRole('checkbox')).toBeNull();await begin();expect(screen.queryByText('Linux device')).toBeNull();expect(screen.getByText('Office · Group revision 2')).toBeInTheDocument();ui.rerender(<WindowsFleetUpdateWorklist devices={[...devices,device(`agent_${'4'.repeat(32)}`,'New member')]} group={{...group,revision:3}}/>);expect(screen.queryByText('New member')).toBeNull();expect(screen.getByText('Office · Group revision 2')).toBeInTheDocument();expect(mutateRaw).not.toHaveBeenCalled();
});
it('requires manually opening each device and never queues readiness for the next device',async()=>{
 render(<WindowsFleetUpdateWorklist devices={devices}/>);await begin();expect(request).not.toHaveBeenCalled();fireEvent.click(screen.getByRole('button',{name:'Open device: Workstation A'}));await flush();fireEvent.change(screen.getByRole('combobox'),{target:{value:`${selection.updateId}:3`}});const check=screen.getByRole('button',{name:'Check readiness'});fireEvent.click(check);fireEvent.click(check);await flush();expect(mutateRaw).toHaveBeenCalledTimes(1);expect(vi.mocked(mutateRaw).mock.calls[0][0]).toBe(`/devices/${first}/windows-update-jobs/request`);expect(screen.queryByRole('checkbox')).toBeNull();expect(vi.mocked(request).mock.calls.some(([path])=>path.includes(second))).toBe(false);fireEvent.click(screen.getByRole('button',{name:'Open device: Workstation B'}));await flush();expect(mutateRaw).toHaveBeenCalledTimes(1);expect(screen.getByRole('combobox')).toBeInTheDocument();
});
it.each(['blur','pagehide','popstate','hashchange',AUTH_REQUIRED_EVENT])('stops an unfinished session check on %s before any POST',async event=>{
 render(<WindowsFleetUpdateWorklist devices={devices}/>);await begin();fireEvent.click(screen.getByRole('button',{name:'Open device: Workstation A'}));await flush();let resolve!:(value:unknown)=>void;vi.mocked(request).mockImplementationOnce(()=>new Promise(r=>{resolve=r}) as never);fireEvent.change(screen.getByRole('combobox'),{target:{value:`${selection.updateId}:3`}});fireEvent.click(screen.getByRole('button',{name:'Check readiness'}));act(()=>window.dispatchEvent(new Event(event)));await act(async()=>resolve(session));expect(mutateRaw).not.toHaveBeenCalled();expect(screen.queryByRole('combobox')).toBeNull();
});
it('retains an uncertain job reference after switching devices and reconciles only its exact ID',async()=>{
 render(<WindowsFleetUpdateWorklist devices={devices}/>);await begin();fireEvent.click(screen.getByRole('button',{name:'Open device: Workstation A'}));await flush();vi.mocked(mutateRaw).mockRejectedValueOnce(new Error('lost response'));fireEvent.change(screen.getByRole('combobox'),{target:{value:`${selection.updateId}:3`}});fireEvent.click(screen.getByRole('button',{name:'Check readiness'}));await flush();const id=JSON.parse(vi.mocked(mutateRaw).mock.calls[0][1]).requestId;expect(screen.getByText('Write unconfirmed; read saved status only')).toBeVisible();fireEvent.click(screen.getByRole('button',{name:'Open device: Workstation B'}));await flush();vi.mocked(request).mockImplementation(async path=>structuredClone(path==='/auth/session'?session:{...base(first),available:false,reason:'job_pending_or_intervention',job:{id,selection,state:'claimed',reason:'ready',preview:null,result:null}}) as never);fireEvent.click(screen.getByRole('button',{name:'Open device: Workstation A'}));await flush();expect(request).toHaveBeenCalledWith(`/devices/${first}/windows-update-jobs?jobId=${id}`,expect.anything(),16384);expect(mutateRaw).toHaveBeenCalledTimes(1);expect(screen.getAllByText('Claimed; installation unconfirmed')).toHaveLength(2);
});
it('keeps saved result access independent of missing cached rows',async()=>{
 vi.mocked(useWindowsInventory).mockReturnValue({loading:false,updates:null} as never);vi.mocked(request).mockImplementation(async path=>{if(path==='/auth/session')return session as never;const deviceId=path.split('/')[2],id=`update_${'7'.repeat(32)}`;return {...base(deviceId),available:false,reason:'capacity_exhausted',job:{id,selection,state:'complete',reason:'ready',preview:null,result:{jobId:id,envelopeDigest:digest,attempted:true,outcome:'succeeded',operationResult:2,hresult:0,rebootRequired:'yes',completedAt:seconds}}} as never});render(<WindowsFleetUpdateWorklist devices={devices}/>);await begin();fireEvent.click(screen.getByRole('button',{name:'Open device: Workstation A'}));await flush();expect(screen.getByText('WUA reported success')).toBeVisible();expect(screen.getByText('Windows reports that a restart is required.')).toBeVisible();expect(screen.getByText(/32-approved-job lifetime limit/)).toBeVisible();expect(screen.queryByRole('combobox')).toBeNull();expect(mutateRaw).not.toHaveBeenCalled();
});
it('closes a withdrawn device without retargeting, refetching, or reopening it on re-admission', async () => {
 const ui=render(<WindowsFleetUpdateWorklist devices={devices}/>); await begin();
 const open=()=>screen.getByRole('button',{name:'Open device: Workstation A'});
 fireEvent.click(open()); await flush();
 expect(screen.getByRole('combobox')).toBeVisible();
 const reads=vi.mocked(request).mock.calls.length; expect(reads).toBeGreaterThan(0);
 ui.rerender(<WindowsFleetUpdateWorklist devices={[devices[1]]}/>);
 expect(screen.queryByRole('combobox')).toBeNull(); expect(open()).toBeDisabled();
 ui.rerender(<WindowsFleetUpdateWorklist devices={devices}/>); await flush();
 expect(open()).toBeEnabled(); expect(open()).toHaveAttribute('aria-expanded','false');
 expect(screen.queryByRole('combobox')).toBeNull(); expect(request).toHaveBeenCalledTimes(reads);
 fireEvent.click(open()); await flush(); expect(screen.getByRole('combobox')).toBeVisible();
 expect(mutateRaw).not.toHaveBeenCalled();
});
it.each(['en','de'] as const)('keeps the chooser and safety text compact and localized in %s',locale=>{
 setLocale(locale,false);render(<WindowsFleetUpdateWorklist devices={devices}/>);const panel=screen.getByRole('region',{name:locale==='de'?'Windows-Updatearbeitsliste':'Windows update worklist'});fireEvent.click(within(panel).getByRole('button'));expect(within(panel).getByRole('group',{name:locale==='de'?'Geräte auswählen':'Select devices'})).toBeInTheDocument();expect(within(panel).getByRole('button',{name:locale==='de'?'Geräteauswahl festhalten':'Freeze device selection'})).toBeDisabled();expect(within(panel).getByText(locale==='de'?/Gruppen ordnen nur/:/Groups organize/)).not.toBeVisible();
});

const secondSelection={updateId:'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',revision:7};
const sharedWindow={startAt:seconds+120,endAt:seconds+420};
function scheduledFixture(deviceId=first,id=`update_${'7'.repeat(32)}`,selected=selection){return {...base(deviceId),available:false,reason:'job_pending_or_intervention',schedulingAvailable:true,job:{id,selection:selected,state:'scheduled',reason:'schedule_waiting',preview:null,result:null,schedule:{version:'tracebolt.windows-selected-update-schedule.v1',digest,approvedAt:seconds,...sharedWindow,permitIssuedAt:0,revoked:false}}};}
function schedulingFixture(samePair=false){
 session.capabilities=['read','windows_update_install','windows_update_schedule'];
 vi.mocked(useOperator).mockReturnValue({...session,theme:'light',logout:vi.fn(),setTheme:vi.fn()} as never);
 vi.mocked(useWindowsInventory).mockImplementation(id=>({loading:false,updates:{rows:[{...(id===first||samePair?selection:secondSelection),title:'Exact cached revision'}]}}) as never);
 const saved=new Map<string,ReturnType<typeof scheduledFixture>>();
 vi.mocked(request).mockImplementation(async path=>structuredClone(path==='/auth/session'?session:saved.get(path.split('/')[2])??{...base(path.split('/')[2]),schedulingAvailable:true}) as never);
 vi.mocked(mutateRaw).mockImplementation(async(path,raw,_headers,_signal,_cap,beforeSend)=>{if(beforeSend&&!beforeSend())throw new Error('Canceled before send');
  const body=JSON.parse(raw),deviceId=path.split('/')[2],selected=deviceId===first||samePair?selection:secondSelection;
  if(path.endsWith('/request'))return {...base(deviceId),schedulingAvailable:true,job:{id:body.requestId,selection:selected,state:'preview',reason:'ready',result:null,preview:{id:body.requestId,actorId:session.actorId,binding:{managerId:`manager_${'4'.repeat(32)}`,deviceId,incarnationDigest:digest,executorId:`executor_${'5'.repeat(32)}`,executorKeyId:`sha256:${'8'.repeat(64)}`,grantId:`grant_${'6'.repeat(32)}`,keyId:digest},readiness:{selection:selected,capturedAt:seconds,software:'yes',installed:'no',hidden:'no',downloaded:'yes',eulaAccepted:'yes',canRequestUserInput:'no',canRequireSource:'no',requiresNetwork:'no',bundledCount:0,installerBusy:'no',rebootRequiredBefore:'no',rebootBehavior:'can',offlineVerified:'yes'},createdAt:seconds,expiresAt:seconds+60,digest}}} as never;
  const value=scheduledFixture(deviceId,body.previewId,selected);saved.set(deviceId,value);return value as never;
 });return saved;
}
async function beginWindow(locale:'en'|'de'='en'){
 const de=locale==='de';setLocale(locale,false);fireEvent.click(screen.getByRole('button',{name:de?'Windows-Updatearbeitsliste':'Windows update worklist'}));
 fireEvent.click(screen.getByRole('checkbox',{name:/Workstation A/}));fireEvent.click(screen.getByRole('checkbox',{name:/Workstation B/}));
 fireEvent.click(screen.getByRole('checkbox',{name:de?'Ein gemeinsames UTC-Zeitfenster verwenden':'Use one shared UTC window'}));
 const freeze=screen.getByRole('button',{name:de?'Geräteauswahl festhalten':'Freeze device selection'});expect(freeze).toBeDisabled();
 fireEvent.change(screen.getByLabelText(de?'Gemeinsamer Beginn (UTC)':'Shared start (UTC)'),{target:{value:'2026-10-11T10:02'}});fireEvent.change(screen.getByLabelText(de?'Gemeinsames Ende (UTC)':'Shared end (UTC)'),{target:{value:'2026-10-11T10:07'}});
 const writes=vi.mocked(mutateRaw).mock.calls.length;fireEvent.click(freeze);await flush();expect(mutateRaw).toHaveBeenCalledTimes(writes);
}
async function reviewDevice(name:string,selected=selection,locale:'en'|'de'='en'){
 const de=locale==='de';fireEvent.click(screen.getByRole('button',{name:`${de?'Gerät öffnen':'Open device'}: ${name}`}));await flush();fireEvent.change(screen.getByRole('combobox'),{target:{value:`${selected.updateId}:${selected.revision}`}});fireEvent.click(screen.getByRole('button',{name:de?'Bereitschaft prüfen':'Check readiness'}));await flush();
}
it.each(['en','de'] as const)('freezes one common UTC window but separately reviews and approves two exact revisions in %s',async locale=>{
 schedulingFixture();const de=locale==='de';setLocale(locale,false);render(<WindowsFleetUpdateWorklist devices={devices}/>);await beginWindow(locale);
 expect(document.querySelector('.windows-fleet-update-window-frozen')).toHaveTextContent('2026-10-11 10:02:00 UTC');expect(screen.queryByLabelText(de?'Gemeinsamer Beginn (UTC)':'Shared start (UTC)')).toBeNull();
 for(const [index,name,selected] of [[0,'Workstation A',selection],[1,'Workstation B',secondSelection]] as const){
  await reviewDevice(name,selected,locale);const acknowledgement=screen.getByRole('checkbox',{name:de?/vorausschauend für dieses UTC/:/prospectively for this UTC/});expect(acknowledgement).not.toBeChecked();expect(screen.queryByRole('button',{name:de?'Dieses Update einmal freigeben':'Approve this update once'})).toBeNull();expect(screen.queryByLabelText(de?'Beginn (UTC)':'Start (UTC)')).toBeNull();
  const approve=screen.getByRole('button',{name:de?'Geplantes Update einmal freigeben':'Approve scheduled update once'});expect(approve).toBeDisabled();fireEvent.click(acknowledgement);fireEvent.click(approve);fireEvent.click(approve);await flush();expect(mutateRaw).toHaveBeenCalledTimes((index+1)*2);if(index===0)expect(vi.mocked(request).mock.calls.some(([path])=>path.includes(second))).toBe(false);
 }
 const writes=vi.mocked(mutateRaw).mock.calls,requests=[0,2].map(i=>JSON.parse(writes[i][1])),approvals=[1,3].map(i=>JSON.parse(writes[i][1]));expect(requests[0]).toMatchObject(selection);expect(requests[1]).toMatchObject(secondSelection);expect(requests[0].requestId).not.toBe(requests[1].requestId);
 approvals.forEach((body,index)=>expect(body).toEqual({previewId:requests[index].requestId,previewDigest:digest,acknowledged:true,...sharedWindow}));expect(writes.map(([path])=>path)).toEqual([`/devices/${first}/windows-update-jobs/request`,`/devices/${first}/windows-update-jobs/schedule`,`/devices/${second}/windows-update-jobs/request`,`/devices/${second}/windows-update-jobs/schedule`]);for(const row of document.querySelectorAll('.windows-fleet-update-outcome'))expect(row).toHaveTextContent(de?'Geplant;':'Scheduled;');
});
it('keeps a lost schedule GET-only across device switches and a new frozen selection',async()=>{
 const saved=schedulingFixture();render(<WindowsFleetUpdateWorklist devices={devices}/>);await beginWindow();await reviewDevice('Workstation A');const id=JSON.parse(vi.mocked(mutateRaw).mock.calls[0][1]).requestId;
 vi.mocked(mutateRaw).mockRejectedValueOnce(new Error('lost schedule'));fireEvent.click(screen.getByRole('checkbox',{name:/prospectively for this UTC/}));fireEvent.click(screen.getByRole('button',{name:'Approve scheduled update once'}));await flush();expect(screen.getByText('Write unconfirmed; read saved status only')).toBeVisible();const wrong=scheduledFixture(first,id);wrong.job.schedule.endAt+=60;saved.set(first,wrong);
 fireEvent.click(screen.getByRole('button',{name:'Open device: Workstation B'}));await flush();fireEvent.click(screen.getByRole('button',{name:'Open device: Workstation A'}));await flush();expect(screen.getByText('Write unconfirmed; read saved status only')).toBeVisible();expect(screen.getByRole('button',{name:'Cancel this schedule'})).toBeDisabled();
 fireEvent.click(screen.getByRole('button',{name:'New selection'}));fireEvent.click(screen.getByRole('button',{name:'Windows update worklist'}));await beginWindow();fireEvent.click(screen.getByRole('button',{name:'Open device: Workstation A'}));await flush();expect(screen.getByText('Write unconfirmed; read saved status only')).toBeVisible();
 saved.set(first,scheduledFixture(first,id));fireEvent.click(screen.getByRole('button',{name:'Read saved status'}));await flush();expect(screen.queryByText('Write unconfirmed; read saved status only')).toBeNull();expect(screen.getByRole('button',{name:'Cancel this schedule'})).toBeEnabled();expect(request).toHaveBeenCalledWith(`/devices/${first}/windows-update-jobs?jobId=${id}`,expect.anything(),16384);expect(mutateRaw).toHaveBeenCalledTimes(2);
});
it.each(['en','de'] as const)('shows distinct last-read schedule outcomes and saved windows in %s',async locale=>{
 const saved=schedulingFixture(),de=locale==='de';setLocale(locale,false);render(<WindowsFleetUpdateWorklist devices={devices}/>);await beginWindow(locale);
 const cases=[['scheduled','schedule_waiting',de?'Geplant;':'Scheduled;'],['schedule_canceled','schedule_canceled',de?'Planung vor Abholung abgebrochen':'Schedule canceled before claim'],['schedule_blocked','schedule_readiness_changed',de?'Planung blockiert; Prüfung erforderlich':'Schedule blocked; review required'],['schedule_expired','schedule_window_expired',de?'Zeitfenster oder Bereitschaft abgelaufen':'Schedule window or readiness expired'],['approved','ready',de?'Installationsfreigabe ausgestellt; Abholung ausstehend':'Installation permit issued; awaiting claim']];
 for(const [state,reason,label] of cases){const value=scheduledFixture();Object.assign(value.job,{state,reason});if(state==='approved'){value.job.schedule.permitIssuedAt=seconds+120;value.serverNow=seconds+125}saved.set(first,value);fireEvent.click(screen.getByRole('button',{name:`${de?'Gerät öffnen':'Open device'}: Workstation A`}));await flush();const row=document.querySelector('.windows-fleet-update-row')!;expect(row.querySelector('.windows-fleet-update-outcome')).toHaveTextContent(label);expect(row).toHaveTextContent('2026-10-11 10:02:00 UTC');fireEvent.click(screen.getByRole('button',{name:`${de?'Gerät schließen':'Close device'}: Workstation A`}));}expect(mutateRaw).not.toHaveBeenCalled();
});
it('does not turn a revoked scheduling grant into a shared-window approval',async()=>{
 schedulingFixture();vi.mocked(request).mockImplementation(async path=>structuredClone(path==='/auth/session'?session:{...base(first),schedulingRevoked:true}) as never);render(<WindowsFleetUpdateWorklist devices={devices}/>);await beginWindow();fireEvent.click(screen.getByRole('button',{name:'Open device: Workstation A'}));await flush();expect(screen.getByText('Scheduling is unavailable for this device or operator. Saved jobs remain readable.')).toBeVisible();expect(screen.queryByRole('combobox')).toBeNull();expect(mutateRaw).not.toHaveBeenCalled();
});

function triageInventory(id:string){const value=windowsUpdatesView(1);value.deviceId=id;value.serverNow=now;value.receivedAt=now;value.snapshot!.collectedAt=now;value.updates.collectedAt=now;Object.assign(value.updates.rows[0],selection,{title:'Exact cached revision'});return value;}
it.each(['en','de'] as const)('triages with GETs only and keeps two fixed selections and scheduled approvals independent in %s',async locale=>{
 schedulingFixture(true);const original=vi.mocked(request).getMockImplementation()!;vi.mocked(request).mockImplementation((path,...args)=>{if(path.endsWith('/windows-inventory')){const value=triageInventory(path.split('/')[2]);if(value.deviceId===second)value.updates.rows[0].severity='low';return Promise.resolve(value) as never;}return original(path,...args)});
 const de=locale==='de';setLocale(locale,false);render(<WindowsFleetUpdateWorklist devices={devices}/>);await beginWindow(locale);
 fireEvent.click(screen.getByRole('button',{name:de?'Cache-Updates lesen':'Read cached updates'}));await flush();expect(mutateRaw).not.toHaveBeenCalled();expect(vi.mocked(request).mock.calls).toHaveLength(2);
 const triage=screen.getByRole('region',{name:de?'Cache-Updateübersicht':'Cached update triage'});expect(within(triage).getByRole('status',{name:de?'Gelesene Berichte':'Reports read'})).toHaveTextContent(de?'Gelesene Berichte: 2/2':'Reports read: 2/2');expect(within(triage).getByText(de?/Gemeldet: 2 · Heruntergeladen: 2/:/Reported: 2 · Downloaded: 2/)).toBeVisible();
 fireEvent.change(within(triage).getByRole('combobox',{name:de?'Gemeldeter Herstellerschweregrad':'Reported vendor severity'}),{target:{value:'critical'}});fireEvent.change(within(triage).getByRole('combobox',{name:de?'Downloadkennzeichen im Cache':'Cached download flag'}),{target:{value:'downloaded'}});expect(within(triage).getByText(de?/Gemeldet: 2 · Heruntergeladen: 2/:/Reported: 2 · Downloaded: 2/)).toBeVisible();expect(vi.mocked(request).mock.calls).toHaveLength(2);
 fireEvent.change(within(triage).getByRole('searchbox'),{target:{value:'KB1000000'}});fireEvent.click(within(triage).getByRole('button',{name:new RegExp(`^${de?'Meldende Geräte prüfen':'Review reporting devices'}:`)}));expect(mutateRaw).not.toHaveBeenCalled();
 for(const [index,name] of ['Workstation A','Workstation B'].entries()){
  fireEvent.click(screen.getByRole('button',{name:`${de?'Gerät öffnen':'Open device'}: ${name}`}));await flush();expect(screen.queryByRole('combobox',{name:de?'Exaktes Update aus dem Cache wählen':'Choose an exact cached update'})).toBeNull();expect(useWindowsInventory).toHaveBeenCalledWith(index===0?first:second,true,until);
  fireEvent.click(screen.getByRole('button',{name:de?'Bereitschaft prüfen':'Check readiness'}));await flush();const ack=screen.getByRole('checkbox',{name:de?/vorausschauend für dieses UTC/:/prospectively for this UTC/});expect(ack).not.toBeChecked();const approve=screen.getByRole('button',{name:de?'Geplantes Update einmal freigeben':'Approve scheduled update once'});expect(approve).toBeDisabled();fireEvent.click(ack);fireEvent.click(approve);await flush();expect(mutateRaw).toHaveBeenCalledTimes((index+1)*2);
 }
 const requests=[0,2].map(index=>JSON.parse(vi.mocked(mutateRaw).mock.calls[index][1]));expect(requests[0]).toMatchObject(selection);expect(requests[1]).toMatchObject(selection);expect(requests[0].requestId).not.toBe(requests[1].requestId);
});
it('narrows by exact revision and preserves saved uncertainty across changing the triage choice',async()=>{
 const original=vi.mocked(request).getMockImplementation()!;vi.mocked(request).mockImplementation((path,...args)=>{if(path.endsWith('/windows-inventory')){const value=triageInventory(path.split('/')[2]);if(value.deviceId===second)value.updates.rows[0].revision++;return Promise.resolve(value) as never;}return original(path,...args)});
 render(<WindowsFleetUpdateWorklist devices={devices}/>);await begin();fireEvent.click(screen.getByRole('button',{name:'Read cached updates'}));await flush();const choose=(revision:number)=>screen.getByRole('button',{name:`Review reporting devices: ${selection.updateId} · rev. ${revision}`});
 fireEvent.click(choose(3));expect(screen.queryByRole('button',{name:'Open device: Workstation B'})).toBeNull();fireEvent.click(screen.getByRole('button',{name:'Open device: Workstation A'}));await flush();vi.mocked(mutateRaw).mockImplementationOnce(async(_path,_raw,_headers,_signal,_cap,beforeSend)=>{if(beforeSend&&!beforeSend())throw new Error('Canceled before send');throw new Error('lost')});fireEvent.click(screen.getByRole('button',{name:'Check readiness'}));await flush();const id=JSON.parse(vi.mocked(mutateRaw).mock.calls[0][1]).requestId;
 fireEvent.click(choose(4));expect(screen.queryByRole('button',{name:'Open device: Workstation A'})).toBeNull();fireEvent.click(choose(3));fireEvent.click(screen.getByRole('button',{name:'Open device: Workstation A'}));await flush();expect(request).toHaveBeenCalledWith(`/devices/${first}/windows-update-jobs?jobId=${id}`,expect.anything(),16384);expect(screen.queryByRole('button',{name:'Check readiness'})).toBeNull();expect(mutateRaw).toHaveBeenCalledTimes(1);expect(screen.getByText('Write unconfirmed; read saved status only')).toBeVisible();
 fireEvent.click(screen.getByRole('button',{name:'Show all frozen devices'}));expect(screen.queryByRole('region',{name:'Selected update'})).toBeNull();expect(screen.getByRole('button',{name:'Open device: Workstation B'})).toBeVisible();
});

it('drills into the scoped cached rule groups without selecting jobs, then reclassifies on age ticks', async () => {
 const original = vi.mocked(request).getMockImplementation()!;
 vi.mocked(request).mockImplementation((path, ...args) => {
  if (!path.endsWith('/windows-inventory')) return original(path, ...args);
  const view = triageInventory(path.split('/')[2]);
  if (view.deviceId === second) view.updates.rows[0].severity = 'important';
  return Promise.resolve(view) as never;
 });
 render(<WindowsFleetUpdateWorklist devices={devices}/>);
 await begin();
 fireEvent.click(screen.getByRole('button', {name:'Read cached updates'})); await flush();
 const panel = screen.getByText('Patch rule preview').closest('details')!;
 panel.open = true; fireEvent(panel, new Event('toggle'));
 const preview = within(panel), groups = within(preview.getByRole('group', {name:'Devices in this selection'}));
 expect(groups.getByRole('button', {name:'With matches 2'})).toBeVisible();
 fireEvent.change(preview.getByLabelText('Minimum vendor severity'), {target:{value:'critical'}});
 fireEvent.click(groups.getByRole('button', {name:'No matches 1'}));
 expect(preview.getByLabelText('Device')).toHaveValue(second);
 expect(preview.getByText('Below the minimum · Important')).toBeVisible();
 expect(screen.getByRole('button', {name:'Open device: Workstation A'})).toBeVisible();
 expect(screen.getByRole('button', {name:'Open device: Workstation B'})).toBeVisible();
 act(() => vi.advanceTimersByTime(121000));
 expect(groups.getByRole('button', {name:'No matches 0'})).toHaveAttribute('aria-pressed','true');
 expect(preview.getByRole('status')).toHaveTextContent('No devices in this group.');
 fireEvent.click(groups.getByRole('button', {name:'Needs review 2'}));
 expect(preview.getByRole('status')).toHaveTextContent('Cache capture is stale.');
 expect(request).toHaveBeenCalledTimes(2); expect(mutateRaw).not.toHaveBeenCalled();
});

it('withdraws cached contributions on membership loss and never revives them on re-admission without a new read', async () => {
 const original = vi.mocked(request).getMockImplementation()!;
 vi.mocked(request).mockImplementation((path, ...args) => {
  if (!path.endsWith('/windows-inventory')) return original(path, ...args);
  const view = triageInventory(path.split('/')[2]);
  if (view.deviceId === second) view.updates.rows[0].revision++;
  return Promise.resolve(view) as never;
 });
 const ui = render(<WindowsFleetUpdateWorklist devices={devices}/>);
 await begin();
 const read = () => fireEvent.click(screen.getByRole('button', {name:'Read cached updates'}));
 read(); await flush();
 fireEvent.click(screen.getByRole('button', {name:`Review reporting devices: ${selection.updateId} · rev. 3`}));
 const summary = screen.getByText('Patch rule preview'), panel = summary.closest('details')!;
 panel.open = true; fireEvent(panel, new Event('toggle'));
 expect(within(panel).getByRole('button', {name:'With matches 2'})).toBeVisible();
 const available = devices.filter(d => d.id !== second);
 ui.rerender(<WindowsFleetUpdateWorklist devices={devices} allDevices={available}/>);
 expect(screen.queryByText('Patch rule preview')).toBeNull();
 // Losing the result must not widen a selected job target to the entire worklist.
 expect(screen.queryByRole('button', {name:'Open device: Workstation B'})).toBeNull();
 expect(screen.queryByRole('button', {name:'Open device: Workstation A'})).toBeNull();
 ui.rerender(<WindowsFleetUpdateWorklist devices={devices}/>);
 expect(screen.queryByText('Patch rule preview')).toBeNull(); expect(request).toHaveBeenCalledTimes(2);
 ui.rerender(<WindowsFleetUpdateWorklist devices={devices} allDevices={available}/>);
 read(); await flush();
 expect(vi.mocked(request).mock.calls.slice(2).map(([path])=>path)).toEqual([`/devices/${first}/windows-inventory`]);
 const triage = within(screen.getByRole('region',{name:'Cached update triage'}));
 expect(triage.getByText('Eligible devices in this selection: 1/2')).toBeVisible();
 expect(triage.getByRole('status', {name:'Reports read'})).toHaveTextContent('1/1');
 expect(triage.queryByText('Workstation B')).toBeNull();
 ui.rerender(<WindowsFleetUpdateWorklist devices={devices}/>);
 expect(screen.queryByText('Patch rule preview')).toBeNull();
 read(); await flush();
 expect(vi.mocked(request).mock.calls.slice(3).map(([path])=>path)).toEqual([`/devices/${first}/windows-inventory`, `/devices/${second}/windows-inventory`]);
 expect(mutateRaw).not.toHaveBeenCalled();
});
