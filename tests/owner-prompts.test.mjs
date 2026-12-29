import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import app from '../worker/index.js';
import {reviewFixture,standard} from './review-fixture.mjs';
const request='request_one_time_handoff',claim='claim_one_time_handoff';
const binding=()=>randomBytes(16).toString('hex');
const approve=(f,id,args=standard,b=binding(),headers={})=>f.inbox({op:'approveOnce',id,...args,binding:b},headers);
const rows=(f,table)=>f.DB.prepare('SELECT count(*) AS n FROM '+table).bind().first().n;
const noOtherWrites=f=>{
 for(const name of ['signin_reviews','agent_permissions','standby_checks','linked_hosts','vault_copies'])
  assert.equal(rows(f,name),0,name);
};
test('the sync helper returns only an owner destination, even without a vault or a database',async t=>{
 const f=reviewFixture(t);
 for(const owner of ['',' ','x'.repeat(257)])assert((await f.rpc('get_sync_link',{},owner)).failed);
 for(const args of [null,[],{account:'unexpected'},{url:'https://other.invalid'},{passphrase:'forbidden'}]){
   const result=await f.rpc('get_sync_link',args);assert(result.failed);assert(!JSON.stringify(result).includes('forbidden'));
 }
 const result=await f.rpc('get_sync_link',{});
 assert.equal(result.status,'owner_setup');assert.equal(result.syncEnabledByTool,false);
 assert.deepEqual(Object.keys(result).sort(),['credentialAccess','next','runCreated','signInVerified','status','syncEnabledByTool','url']);
 const u=new URL(result.url);
 assert.equal(u.protocol,'https:');assert.equal(u.pathname,'/');assert.equal(u.hash,'#sync');
 assert(!u.username&&!u.password&&!u.search);assert.match(result.next,/this chat/);
 assert.deepEqual(result,await f.rpc('get_sync_link',{},'another-owner'));
 assert.equal(rows(f,'owner_prompts'),0);noOtherWrites(f);
 const raw=await app.fetch(new Request('https://vault.example/mcp',{method:'POST',
  headers:{'content-type':'application/json','oai-authenticated-user-id':'synthetic-owner'},
  body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name:'get_sync_link',arguments:{}}})}),{});
 assert.equal(JSON.parse((await raw.json()).result.content[0].text).url,result.url);
});
test('one-time requests reject anonymous callers, unsupported signals, extra fields and read-only tasks',async t=>{
 const f=reviewFixture(t);
 for(const op of [request,claim])assert((await f.rpc(op,op===request?standard:{...standard,id:binding()},'')).failed);
 for(const args of [null,[],{},...[
  {task:'signins'},{task:'threads_reader'},{platform:'notes'},{signal:'warning'},{signal:'hold'},{signal:'unknown'},
  {signal:['login']},{signal:null},{binding:binding()},{id:binding()},{permission:binding()},{tag:'untrusted-text'},
  {url:'https://elsewhere.invalid'},{pairing:true},{account:'untrusted-text'}
 ].map(x=>({...standard,...x}))]){
   const out=await f.rpc(request,args);assert(out.failed);assert(!JSON.stringify(out).includes('untrusted-text'));
 }
 assert((await f.request(standard)).failed);
 assert.equal(rows(f,'owner_prompts'),0);noOtherWrites(f);
});
test('the original receipt, same owner and exact task, site and signal are required, with only one successful claim',async t=>{
 const f=reviewFixture(t),b=binding();
 const pending=await f.rpc(request,standard),{id}=pending;
 assert.equal(pending.status,'pending');assert(pending.oneTime);assert.equal(pending.reference,id.slice(0,8).toUpperCase());
 assert.equal(new URL(pending.inbox).hash,'#requests');assert.equal((await f.list()).length,1);
 const args={id,...standard};
 const duplicate=await f.rpc(request,standard);assert.equal(duplicate.status,'blocked');assert(!duplicate.id&&!duplicate.reference);
 assert.equal((await f.read(id,'someone-else')).status,'missing');
 assert.equal((await f.rpc(claim,args)).status,'blocked');
 for(const h of [{origin:'https://wrong.invalid'},{'x-creator-inbox':'0'},{'oai-authenticated-user-id':''},{'sec-fetch-site':'same-site'}])
  assert.equal((await approve(f,id,standard,b,h)).status,403);
 assert.equal((await approve(f,id,standard,b,{'oai-authenticated-user-id':'someone-else'})).status,409);
 for(const fields of [{binding:null},{binding:'x'},{extra:'metadata'},{permission:binding()},{signal:'warning'}])
  assert.equal((await f.inbox({op:'approveOnce',...args,binding:b,...fields})).status,400);
 assert.equal((await f.inbox({op:'prepared',...args,binding:b})).status,409);
 assert.equal((await f.inbox({op:'handoff',...args,binding:b})).status,409);
 assert.equal((await f.read(id)).status,'pending');
 assert.equal((await approve(f,id,standard,b)).status,200);
 assert.equal((await approve(f,id,standard,b)).status,409);
 const permitted=await f.read(id);assert.equal(permitted.status,'approved_once');assert.equal(permitted.runCreated,false);
 const list=await f.list();assert.equal(list[0].pairing,false);assert.equal(list[0].once,true);
 assert.ok(list[0].account);assert.notEqual(list[0].account,b);
 for(const delta of [{task:'trends'},{platform:'tiktok'},{signal:'two_factor'},{id:binding()}])
   assert.equal((await f.rpc(claim,{...args,...delta})).status,'blocked');
 assert.equal((await f.rpc(claim,args,'someone-else')).status,'blocked');
 for(const delta of [{id:pending.reference},{id:id+'x'},{binding:b},{permission:id}])
   assert((await f.rpc(claim,{...args,...delta})).failed);
 const results=await Promise.all([f.rpc(claim,args),f.rpc(claim,args)]);
 assert.deepEqual(results.map(s=>s.status).sort(),['blocked','handoff']);
 assert.equal((await f.read(id)).status,'claimed');
 assert.equal((await f.rpc(claim,args)).status,'blocked');
 assert.equal((await f.inbox({op:'withdrawOnce',...args})).status,409);
 for(const out of [pending,permitted,...results,await f.read(id)]){
  assert(!JSON.stringify(out).includes(b)&&!JSON.stringify(out).includes(list[0].account));
  assert.equal(out.syncEnabledByTool,false);assert.equal(out.runCreated,false);
 }
 noOtherWrites(f);
});
for(const action of ['declineOnce','withdrawOnce','revokeAll','expire-pending','expire-approved']){
 test('one-time sign-in pauses after '+action,async t=>{
  const f=reviewFixture(t),scope={task:'threads_reader',platform:'threads',signal:'two_factor'};
  const {id}=await f.rpc(request,scope),args={id,...scope};
  if(!['declineOnce','expire-pending'].includes(action))assert.equal((await approve(f,id,scope)).status,200);
  if(action.startsWith('expire')){
   const now=Date.now();
   f.DB.prepare('UPDATE owner_prompts SET created=?,expires=? WHERE id=?').bind(now-10000,now-5,id).run();
  }else assert.equal((await f.inbox(action==='revokeAll'?{op:action}:{op:action,...args})).status,200);
  assert.equal((await f.read(id)).status,action.startsWith('expire')?'expired':action==='declineOnce'?'declined':'cancelled');
  assert.equal((await f.rpc(claim,args)).status,'blocked');assert.equal((await approve(f,id,scope)).status,409);
  assert.equal((await f.rpc(request,scope)).status,'blocked');noOtherWrites(f);
 });
}
test('a saved rule cannot be downgraded, bypassed after revocation or added between approval and claim',async t=>{
 const f=reviewFixture(t);
 const g=await f.grant();
 assert.equal((await f.rpc(request,standard)).status,'blocked');
 assert.equal((await f.rpc(request,{...standard,signal:'two_factor'})).status,'blocked');
 assert.equal((await f.inbox({op:'revokeAll'})).status,200);
 assert.equal((await f.rpc(request,standard)).status,'blocked');
 assert.equal((await f.request(g.input)).status,'blocked');
 for(const [i,platform] of ['tiktok','threads'].entries()){
   const a={...standard,platform},r=await f.rpc(request,a);assert.equal(r.status,'pending');
   if(i)assert.equal((await approve(f,r.id,a)).status,200);
   await f.grant({platform});
   assert.equal((await f.read(r.id)).status,'cancelled');
   if(!i)assert.equal((await approve(f,r.id,a)).status,409);
   assert.equal((await f.rpc(claim,{...a,id:r.id})).status,'blocked');
 }
});
test('concurrent duplicate requests do not disclose a receipt and inbox volume is owner-limited',async t=>{
 const f=reviewFixture(t);
 const calls=await Promise.all([f.rpc(request,standard),f.rpc(request,standard)]);
 assert.deepEqual(calls.map(x=>x.status).sort(),['blocked','pending']);
 assert.equal(calls.filter(x=>x.id).length,1);
 for(const task of ['creator','trends'])for(const platform of ['instagram','threads','tiktok']){
   if(task==='creator'&&platform==='instagram')continue;
   assert.equal((await f.rpc(request,{...standard,task,platform})).status,'pending');
 }
 const next={...standard,task:'threads_reader',platform:'threads'};
 assert.equal((await f.rpc(request,next)).status,'blocked');
 assert.equal((await f.rpc(request,next,'another-owner')).status,'pending');
 assert.equal((await f.list()).length,6);noOtherWrites(f);
});
