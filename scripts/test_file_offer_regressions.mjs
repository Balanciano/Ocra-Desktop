import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { applyTransferQueueUpdate } from '../ui/src/transferQueueUpdates.js';
import { requireFileHandle } from '../ui/src/fileAccess.js';
import { transferActivity } from '../ui/src/transferActivity.js';
import { nextQueuedTransfer } from '../ui/src/features/app/transferQueueDispatch.js';
import { createSessionActions } from '../ui/src/features/app/controllers/sessionController.js';
import { GENERATED_CONTROLLER_SCOPES } from '../ui/src/features/app/controllers/generated/controllerScopes.js';

const handle=`gpqfile:v1:${'a'.repeat(32)}`, fingerprint='b'.repeat(64), sha256='c'.repeat(64);
let queue=[], inspections=0, selections=0;
const requests=[], updates=[], notices=[];
globalThis.window={gpq:{
  selectFile:async()=>{selections++;return handle;},
  inspectFile:async value=>{assert.equal(requireFileHandle(value),handle);inspections++;return {path:'C:\\private\\original.zip',fileName:'original.zip',sha256,size:'1024',modifiedAt:'100'};},
}};
const scope=Object.fromEntries(GENERATED_CONTROLLER_SCOPES.createSessionActions.map(key=>[key,()=>{}]));
Object.assign(scope,{
  uuid:randomUUID,peerDevice:{fingerprint},ready:true,prefs:{networkMode:'tor'},diagnostics:{transport:'tor-onion-tcp'},peerProtocolVersion:1,CURRENT_SECURITY_PROTOCOL_VERSION:1,
  groups:[],currentContact:{fingerprint},authorizeConversation:async()=>{},
  updateQueue:apply=>{queue=apply(queue);},updateTransfer:(id,patch)=>updates.push({id,...patch}),
  request:async(command,payload,options)=>{requests.push({command,payload,options});return {};},
  toast:message=>notices.push(message),
});
try {
  const actions=createSessionActions(scope);
  await actions.addFileToQueue(handle);
  assert.equal(queue[0].path,handle,'Inspection must retain the selected file capability');
  const id=queue[0].id;
  queue=applyTransferQueueUpdate(queue,id,{status:'failed',path:'',detail:'Connection lost'});
  assert.equal(queue[0].path,handle,'A failed native output path must not erase the upload source');
  await actions.retryTransfer({...queue[0],peerFingerprint:fingerprint.toUpperCase()});
  assert.equal(requireFileHandle(nextQueuedTransfer(queue,fingerprint.toUpperCase()).path),handle);
  assert.equal(selections,0,'Normal retries reuse the original capability');
  queue[0]={...queue[0],status:'failed',path:''};
  await actions.retryTransfer(queue[0]);
  assert.equal(queue[0].path,handle);assert.equal(selections,1,'Legacy broken entries can recover by selecting the same file');
  assert.equal(queue[0].status,'queued');
  const route=randomUUID();
  await actions.acceptFile({transferId:randomUUID(),name:'incoming.zip',size:'1024',nativeSessionId:route,peerFingerprint:fingerprint.toUpperCase()});
  assert.equal(requests.at(-1).command,'acceptIncoming');assert.equal(requests.at(-1).options.nativeSessionId,route);
  assert.ok(updates.at(-1).acceptedAt);
  const count=requests.length;
  await actions.acceptFile({transferId:randomUUID(),peerFingerprint:'f'.repeat(64)});
  assert.equal(requests.length,count,'Do not authorize an offer under a different selected peer');
  await actions.addFileToQueue('C:\\raw-path.zip');
  assert.equal(inspections,2,'Invalid input must not reach file:inspect');
  assert.ok(notices.at(-1).includes('Choose the file again'));
  assert.match(transferActivity({status:'waiting',completed:'0',acceptedAt:1000},5000),/Starting/);
  assert.match(transferActivity({status:'waiting',completed:'0',acceptedAt:1000,updatedAt:39000},40000),/Waiting for data/);
  assert.match(transferActivity({status:'transferring',completed:'1024',lastProgressAt:1000},20000),/Waiting for more/);
  assert.equal(transferActivity({status:'complete',completed:'1024'},20000),null);
} finally {delete globalThis.window;}
console.log('File offer regressions passed: source capability retained on failure, legacy retry recovery, peer/session binding, and waiting-state presentation.');
