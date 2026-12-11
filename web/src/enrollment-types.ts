export const enrollmentStates = ['created','claimed_pending','approved','issuance_intent','issued','activated','expired','canceled','rejected','revoked'] as const;
export type EnrollmentState = typeof enrollmentStates[number];
export interface EnrollmentSnapshot {
  version: 'tracebolt.enrollment-state.v2';
  registrationMode?: 'rust-basic-self-registration' | 'self-registration' | 'local-pairing';
  binding: {instanceID:string;origin:string;profile:'tls'|'http-test';collectionProfile:string;issuerFingerprint:string};
  invitationID:string; createRequestID:string; platform:string; revision:number; state:EnrollmentState;
  createdAt:number; deadlineAt:number; updatedAt:number;
  claim:{claimID:string;requestID:string;keyFingerprint:string;csrHash:string;claimHash:string;comparisonCode:string;at:number};
  approval:{requestID:string;deviceID:string;keyFingerprint:string;at:number};
  intent:{intentID:string;requestID:string;serialHex:string;templateVersion:string;deviceID:string;keyFingerprint:string;notBefore:number;notAfter:number;at:number};
  issuance:{requestID:string;certificateHash:string;at:number}; activation:{requestID:string;at:number}; termination:{requestID:string;from:string;at:number};
}
export type EnrollmentPlatform = 'linux' | 'windows' | 'darwin';
export type EnrollmentCollectionProfile = 'basic-readonly-v1' | 'managed-operations-v1' | 'managed-operations-v2' | 'managed-operations-v3' | 'windows-inventory-v1' | 'macos-read-inventory-v1';
export interface EnrollmentList {localPairingEnabled?:boolean;selfRegistrationEnabled?:boolean;collectionProfile?:EnrollmentCollectionProfile;collectionPrivacy?:'metadata_labels_may_be_sensitive'|'package_source_metadata_may_be_sensitive'|'complete_system_inventory_metadata_may_be_sensitive'|'windows_inventory_metadata_may_be_sensitive'|'macos_inventory_metadata_may_be_sensitive';serverNow:string;schemaVersion:'tracebolt.enrollment-operator.v2';enabled:boolean;platforms:string[];recordLimit:number;items:EnrollmentSnapshot[]}
export interface EnrollmentBootstrap {
 schemaVersion:'tracebolt.enrollment-bootstrap.v2'|'tracebolt.enrollment-bootstrap.renewable.v1';renewalPolicy?:'same-key-v1';managerInstanceId:string;profile:'tls'|'http-test';enrollmentOrigin:string;agentOrigin:string;collectionProfile:string;invitationId:string;serverCaPem:string;issuerRootPem:string;issuerPem:string;
}
export interface InvitationCreation {serverNow:string;schemaVersion:'tracebolt.enrollment-invitation.v2';snapshot:EnrollmentSnapshot;invitationSecret:string;bootstrap:EnrollmentBootstrap;bootstrapSHA256?:string}
const object=(value:unknown):value is Record<string,unknown>=>Boolean(value)&&typeof value==='object'&&!Array.isArray(value);
const text=(v:unknown):v is string=>typeof v==='string'&&v.length<=32768;
const time=(v:unknown):v is number=>typeof v==='number'&&Number.isSafeInteger(v)&&v>=0&&v<=253402300799;
export function terminal(state:EnrollmentState):boolean{return ['expired','canceled','rejected','revoked'].includes(state);}
export function validSnapshot(value:unknown):value is EnrollmentSnapshot {
 if(!object(value)||value.version!=='tracebolt.enrollment-state.v2'||!text(value.invitationID)||!/^invite_[a-f0-9]{32}$/.test(value.invitationID)||!text(value.createRequestID)||!text(value.platform)||!Number.isSafeInteger(value.revision)||Number(value.revision)<1||!enrollmentStates.includes(value.state as EnrollmentState)||!time(value.createdAt)||!time(value.deadlineAt)||!time(value.updatedAt))return false;
 if(value.registrationMode!==undefined&&!(value.registrationMode==='local-pairing'&&value.platform==='linux'&&object(value.binding)&&value.binding.profile==='http-test'&&['basic-readonly-v1','managed-operations-v3'].includes(String(value.binding.collectionProfile))||value.registrationMode==='rust-basic-self-registration'&&value.platform==='windows'||value.registrationMode==='self-registration'&&['linux','darwin'].includes(String(value.platform))))return false;
 const b=value.binding,c=value.claim,a=value.approval,i=value.intent;
 if(!object(b)||!text(b.instanceID)||!text(b.origin)||!['tls','http-test'].includes(String(b.profile))||!text(b.collectionProfile)||!text(b.issuerFingerprint)||!object(c)||!text(c.claimID)||!text(c.keyFingerprint)||!text(c.comparisonCode)||!object(a)||!text(a.deviceID)||!object(i)||!text(i.deviceID)||!time(i.notAfter)||!object(value.issuance)||!object(value.activation)||!object(value.termination))return false;
 return true;
}
export function validEnrollmentList(value:unknown,platform?:EnrollmentPlatform,expectedMacProfile:EnrollmentCollectionProfile='basic-readonly-v1'):value is EnrollmentList {
 if(!object(value))return false;
 const windows=value.collectionProfile==='windows-inventory-v1';
 const macOS=Array.isArray(value.platforms)&&value.platforms.includes('darwin');
 if(value.collectionProfile==='macos-read-inventory-v1'&&!macOS)return false;
 // Each disclosure matches its route and every retained identity. macOS uses
 // an isolated TLS/basic store; wider Linux/Windows profiles never promote it.
 if((platform==='windows'&&!windows)||(platform==='linux'&&(windows||macOS))||(platform==='darwin'&&(!macOS||windows)))return false;
 if(windows&&(!Array.isArray(value.platforms)||value.platforms.length!==1||value.platforms[0]!=='windows'||!Array.isArray(value.items)||!value.items.every(item=>validSnapshot(item)&&item.platform==='windows'&&item.binding.collectionProfile==='windows-inventory-v1')))return false;
 const darwin=macOS||Array.isArray(value.items)&&value.items.some(item=>object(item)&&item.platform==='darwin');
 if(darwin&&((value.collectionProfile??'basic-readonly-v1')!==expectedMacProfile||!Array.isArray(value.platforms)||value.platforms.length!==1||value.platforms[0]!=='darwin'||!Array.isArray(value.items)||!value.items.every(item=>validSnapshot(item)&&item.platform==='darwin'&&item.binding.collectionProfile===expectedMacProfile&&item.binding.profile==='tls')))return false;
 return object(value)&&validCollectionConsent(value)&&value.schemaVersion==='tracebolt.enrollment-operator.v2'&&validServerTime(value.serverNow)&&typeof value.enabled==='boolean'&&(value.selfRegistrationEnabled===undefined||typeof value.selfRegistrationEnabled==='boolean')&&(value.localPairingEnabled===undefined||typeof value.localPairingEnabled==='boolean')&&Array.isArray(value.platforms)&&value.platforms.every(text)&&Number.isSafeInteger(value.recordLimit)&&Number(value.recordLimit)>0&&Number(value.recordLimit)<=25&&Array.isArray(value.items)&&value.items.length<=Number(value.recordLimit)&&value.items.every(validSnapshot)&&new Set(value.items.map(item=>item.invitationID)).size===value.items.length;
}
function validCollectionConsent(value:Record<string,unknown>):boolean {
 if(value.collectionProfile==='macos-read-inventory-v1')return value.collectionPrivacy==='macos_inventory_metadata_may_be_sensitive';
 if(value.collectionProfile==='windows-inventory-v1')return value.collectionPrivacy==='windows_inventory_metadata_may_be_sensitive';
 if(value.collectionProfile===undefined||value.collectionProfile==='basic-readonly-v1')return value.collectionPrivacy===undefined;
 return (value.collectionProfile==='managed-operations-v1'&&value.collectionPrivacy==='metadata_labels_may_be_sensitive')||(value.collectionProfile==='managed-operations-v2'&&value.collectionPrivacy==='package_source_metadata_may_be_sensitive')||(value.collectionProfile==='managed-operations-v3'&&value.collectionPrivacy==='complete_system_inventory_metadata_may_be_sensitive');
}
export function enrollmentCollectionProfile(value:EnrollmentList):EnrollmentCollectionProfile {return value.collectionProfile??'basic-readonly-v1';}
export function comparisonValid(item:EnrollmentSnapshot):boolean{return /^[a-f0-9]{64}$/.test(item.claim.keyFingerprint)&&/^[a-f0-9]{32}$/.test(item.claim.comparisonCode);}
export function groupedHex(value:string,size=4):string{return value.match(new RegExp(`.{1,${size}}`,'g'))?.join(' ')||value;}
export function enrollmentDate(seconds:number):string{return seconds?new Date(seconds*1000).toISOString():'';}
export function requestID():string {const bytes=crypto.getRandomValues(new Uint8Array(16));return `request_${Array.from(bytes,n=>n.toString(16).padStart(2,'0')).join('')}`;}
export function terminationAction(state:EnrollmentState):'canceled'|'rejected'|'revoked'|null {if(state==='created')return 'canceled';if(state==='claimed_pending')return 'rejected';if(['approved','issuance_intent','issued','activated'].includes(state))return 'revoked';return null;}
const bootstrapKeys=['schemaVersion','managerInstanceId','profile','enrollmentOrigin','agentOrigin','collectionProfile','invitationId','serverCaPem','issuerRootPem','issuerPem'] as const;
function validPublicTargets(value:Record<string,unknown>):boolean {
 try{for(const key of ['enrollmentOrigin','agentOrigin'] as const){const raw=value[key] as string;const url=new URL(raw);if(raw.length>512||(url.port!==''&&Number(url.port)<1)||raw!==url.origin||/[\\%\s]/.test(raw)||url.username||url.password||url.protocol!==(value.profile==='tls'?'https:':'http:')||(!url.hostname.startsWith('[')&&url.hostname.split('.').some(label=>!label||label.length>63||!/^([a-z0-9]|[a-z0-9][a-z0-9-]*[a-z0-9])$/.test(label))))return false;}if(new URL(value.enrollmentOrigin as string).origin!==window.location.origin)return false;}catch{return false;}
 if(!certificatePEM(value.issuerRootPem,1)||!certificatePEM(value.issuerPem,1)||(value.profile==='tls'?!certificatePEM(value.serverCaPem,8):value.serverCaPem!==''))return false;
 return true;
}

// The automatic route creates no invitation snapshot. Accept only the public
// TLS contract before offering a file or following its request in the UI.
export function validWindowsConfiguration(value:unknown):value is Record<typeof bootstrapKeys[number],string> {
 return object(value) && Object.keys(value).length===bootstrapKeys.length && bootstrapKeys.every(key=>text(value[key])) &&
  value.schemaVersion==='tracebolt.enrollment-bootstrap.auto.v1' && value.profile==='tls' &&
  value.collectionProfile==='windows-inventory-v1' && /^manager_[a-f0-9]{32}$/.test(String(value.managerInstanceId)) &&
  /^invite_[a-f0-9]{32}$/.test(String(value.invitationId)) && validPublicTargets(value);
}

/** Public fields only. Never serialize the invitation response or a spread of server data. */
export function publicBootstrap(value:unknown,item:EnrollmentSnapshot,secret:string):EnrollmentBootstrap|null {
 if(!object(value))return null;
 const renewable=value.schemaVersion==='tracebolt.enrollment-bootstrap.renewable.v1';
 if(Object.keys(value).length!==bootstrapKeys.length+(renewable?1:0)||!bootstrapKeys.every(key=>text(value[key]))||(renewable?(value.renewalPolicy!=='same-key-v1'||value.profile!=='tls'):('renewalPolicy' in value||value.schemaVersion!=='tracebolt.enrollment-bootstrap.v2')))return null;
 if(value.invitationId!==item.invitationID||value.managerInstanceId!==item.binding.instanceID||value.profile!==item.binding.profile||value.collectionProfile!==item.binding.collectionProfile||value.enrollmentOrigin!==item.binding.origin)return null;
 if(!validPublicTargets(value))return null;
 if(secret&&JSON.stringify(value).includes(secret))return null;
 return {schemaVersion:renewable?'tracebolt.enrollment-bootstrap.renewable.v1':'tracebolt.enrollment-bootstrap.v2',...(renewable?{renewalPolicy:'same-key-v1' as const}:{}),managerInstanceId:value.managerInstanceId as string,profile:value.profile as EnrollmentBootstrap['profile'],enrollmentOrigin:value.enrollmentOrigin as string,agentOrigin:value.agentOrigin as string,collectionProfile:value.collectionProfile as string,invitationId:value.invitationId as string,serverCaPem:value.serverCaPem as string,issuerRootPem:value.issuerRootPem as string,issuerPem:value.issuerPem as string};
}

export function enrollmentDeadline(item:EnrollmentSnapshot):number {const phase=terminal(item.state)?item.termination.from:item.state;if(phase==='activated')return item.intent.notAfter;if(['issuance_intent','issued'].includes(phase)&&item.intent.notAfter>0)return Math.min(item.deadlineAt,item.intent.notAfter);return item.deadlineAt;}

export function validServerTime(value:unknown):value is string {return typeof value==='string'&&value.length<=40&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(value)&&Number.isFinite(Date.parse(value))&&Date.parse(value)>0;}
export function deadlinePassed(item:EnrollmentSnapshot,now:number|null):boolean {return now!==null&&!terminal(item.state)&&enrollmentDeadline(item)>0&&now>=enrollmentDeadline(item)*1000;}
function certificatePEM(value:unknown,maxBlocks:number):boolean {
 if(typeof value!=='string'||!value.length||value.length>16384)return false;
 let rest=value.trim(),blocks=0;
 while(rest){const match=/^-----BEGIN CERTIFICATE-----[\r\n\t ]+([A-Za-z0-9+/=\r\n\t ]+?)[\r\n\t ]+-----END CERTIFICATE-----/.exec(rest);if(!match||++blocks>maxBlocks)return false;const encoded=match[1].replace(/\s/g,'');try{if(!encoded||btoa(atob(encoded))!==encoded)return false;}catch{return false;}rest=rest.slice(match[0].length).trim();}
 return blocks>0;
}

/** Older invitation responses omit this field. A present invalid checksum fails closed.
 * Use only the manager-returned checksum: JSON.stringify is not the Go wire encoding. */
export function validBootstrapSHA256(value: unknown): value is string | undefined { return value === undefined || typeof value === 'string' && /^[a-f0-9]{64}$/.test(value); }
