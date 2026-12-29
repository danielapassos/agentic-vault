import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import site from '../worker/index.js';
import {library} from '../scripts/library.mjs';
const name='get_signin_bridges';
async function rpc(method,params,owner='synthetic-user'){
  const headers=new Headers({'Content-Type':'application/json'});
  if(owner!==null)headers.set('oai-authenticated-user-id',owner);
  const request=new Request('https://vault.example/mcp',{method:'POST',headers,
    body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})});
  let accessed=false;
  const response=await site.fetch(request,{get DB(){accessed=true;throw Error()}});
  assert.equal(accessed,false,'must not touch the review store');
  return (await response.json()).result;
}
test('bridge discovery is read-only, identity gated, bounded and does not report readiness',async()=>{
  const {tools}=await rpc('tools/list',{});
  const spec=tools.find(tool=>tool.name===name);
  assert.deepEqual(spec.annotations,{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false});
  assert.deepEqual(spec.inputSchema,{type:'object',properties:{},required:[],additionalProperties:false});
  assert.deepEqual(spec._meta.ui.visibility,['model']);
  assert.equal(spec._meta['openai/widgetAccessible'],false);
  const call=(args,owner)=>rpc('tools/call',{name,arguments:args},owner);
  for(const user of [null,'','  ','x'.repeat(257)])assert((await call({},user)).isError);
  for(const input of [null,'synthetic-marker',[],false,{request:'synthetic-marker'},{platform:'tiktok'},{owner:true}]){
    const result=await call(input);
    assert(result.isError);assert(!JSON.stringify(result).includes('synthetic-marker'));
  }
  const answer=await call({});
  assert.deepEqual(answer,await call(undefined,'separate-synthetic-owner'));
  const body=answer.content[0].text;
  assert(body.length<1800&&!body.includes('synthetic-user'));
  const info=JSON.parse(body);
  assert.equal(info.status,'options_only');
  for(const field of ['authorized','sessionChecked','requestCreated'])assert.equal(info[field],false);
  assert.equal(info.currentBrowser.vaultAutofill,false);
  assert.equal(info.currentBrowser.secureForm,'unverified');
  assert.equal(info.separateBrowser.originalTab,false);
  assert.equal(info.separateBrowser.hostVerified,false);
  assert.match(info.separateBrowser.requires,/one-run.*explicit API cost/);
  assert.match(info.ownerOnly.url,/^https:\/\/[^/]+\/#bridges$/);
  assert.match(info.ownerOnly.use,/Never open/);
  assert.match(info.stop,/warning, hold, replay/);
  assert.match(info.manual,/explicitly/);
});
test('dedicated disposable workers keep their roles separate and dependencies pinned',()=>{
  const lib=readFileSync('client/vendor/device-lib.js','utf8');
  assert.equal(createHash('sha256').update(lib).digest('hex'),'34b0f74bf84853cc958518e8d69a731983d1091ee6394c385bcdf5536817a4ec');
  const read=s=>readFileSync('client/'+s+'.js','utf8');
  const writer=read('device-worker'),sample=read('bridge-check'),ui=read('library-bridges');
  for(const source of [lib,writer,sample,ui]){
    assert(!/XMLHttpRequest|WebSocket|sendBeacon|importScripts|\bfetch\(|indexedDB|\.clipboard|new Function|\beval\(|localStorage|sessionStorage|console\.|\/api\//.test(source));
  }
  assert(!/Kdbx|deviceLib/.test(read('vault-worker')));
  assert(!/prepareFill|sendDeviceCopy|samePassphrase/.test(writer));
  assert(!/sendDeviceCopy|deviceLib|samePassphrase/.test(sample));
  assert(!/ask\(['"](?:password|code|sealFill|sealStandby)['"]/.test(ui));
  assert(library().csp.includes("worker-src blob:"));
});
