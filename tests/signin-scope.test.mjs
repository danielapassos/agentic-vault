import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {reviewFixture} from './review-fixture.mjs';

// The client owns browser observations and the comment ledger. The server
// receives only an enumerated prompt. Never send content or task history.
const ask='request_one_time_handoff',claim='claim_one_time_handoff';
async function info(f,name,args){
 const r=await f.send('/mcp',{jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}});
 const {result}=await r.json();
 assert(!result.isError);
 return JSON.parse(result.content[0].text);
}
const warning=(f,signal,platform='tiktok')=>info(f,'review_access_warning',{platform,signal});
const count=(f,table)=>f.DB.prepare('SELECT count(*) AS n FROM '+table).bind().first().n;

for(const signal of ['login','two_factor']){
 test('a prior missing comment receipt and a separate '+signal+' prompt keep independent outcomes',async t=>{
   const f=reviewFixture(t);
   const prior=await warning(f,'pending_submission');
   assert.equal(prior.classification,'Unknown');
   assert.match(prior.steps.join(' '),/Freeze that comment/);
   assert.match(prior.steps.join(' '),/could replay/);
   assert.match(prior.steps.join(' '),/Never send a duplicate/);
   assert.match(prior.platformNote,/cannot replay/);
   assert.equal(count(f,'owner_prompts'),0);
   const prompt=await warning(f,signal);
   assert.equal(prompt.classification,signal==='login'?'Sign-in required':'Explicit 2FA challenge');
   assert.equal(count(f,'owner_prompts'),0);
   // Synthetic owner asked for this exact sign-in. No standing rule or retry.
   const scope={task:'creator',platform:'tiktok',signal};
   const queued=await f.rpc(ask,scope);
   assert.equal(queued.status,'pending');
   assert.match(queued.next,/originating conversation/);
   const target={...scope,id:queued.id};
   assert.equal((await f.rpc(claim,target)).status,'blocked');
   assert.equal((await f.inbox({op:'approveOnce',...target,binding:randomBytes(16).toString('hex')})).status,200);
   const result=await f.read(queued.id);
   assert.equal(result.status,'approved_once');
   assert.match(result.next,/replay/);
   const once=await f.rpc(claim,target);
   assert.equal(once.status,'handoff');
   assert.match(once.next,/No credential, sign-in, sync or posting authority/);
   assert.match(once.next,/Keep unconfirmed comments frozen/);
   assert.equal((await f.rpc(claim,target)).status,'blocked');
   assert.deepEqual(await warning(f,'pending_submission'),prior);
   for(const p of [queued,result,once]){
     assert.equal(p.credentialAccess,false);
     assert.equal(p.signInVerified,false);
     assert.equal(p.runCreated,false);
     assert.equal(p.syncEnabledByTool,false);
   }
   for(const table of ['agent_permissions','signin_reviews','standby_checks','linked_hosts','vault_copies'])
     assert.equal(count(f,table),0,table);
 });
}
test('alerts, uncertainty and posting intent cannot be submitted as sign-in scope',async t=>{
 const f=reviewFixture(t),scope={platform:'instagram',task:'creator',signal:'login'};
 const review=await warning(f,'device_review','instagram');
 assert.match(review.steps.join(' '),/Do not choose either response/);
 assert.match(review.steps.join(' '),/Stop on any recurring alert/);
 for(const signal of ['unclear_warning','device_review','hold','human_check','unsafe_site','pending_submission',
                       'wrong_account','public_feed','startup','comment','publish','retry']){
   assert((await f.rpc(ask,{...scope,signal})).failed,signal);
 }
 for(const field of ['post','comment','retry','skipWarning','override','authOnly','receipt'])
   assert((await f.rpc(ask,{...scope,[field]:true})).failed,field);
 assert((await f.rpc(ask,{...scope,task:'signins'})).failed);
 assert.equal(count(f,'owner_prompts'),0);
});
test('guide surfaces distinguish a frozen comment from a replayable action and keep hosted stops',async t=>{
 const f=reviewFixture(t);
 const page=async section=>(await info(f,'get_agent_guide_section',{section})).body;
 const safety=await page('safety'),receipts=await page('receipts'),handoff=await page('handoff');
 assert.match(safety,/Do not require Add permission/);
 assert.match(safety,/No sign-in approval authorizes posting/);
 assert.match(safety,/For hosted execution only,[\s\S]*unresolved submission/);
 assert.match(receipts,/original submission is over and cannot replay/);
 assert.match(receipts,/queued retry/);
 assert.match(receipts,/combined sign-in and submit action as blocked/);
 assert.match(receipts,/never applies to hosted execution or pairing/);
 assert.match(receipts,/grants no permission to publish/);
 assert.match(handoff,/Only when the owner explicitly asked/);
 assert.match(handoff,/recheck the browser, prompt and every stop condition/);
 assert.match(handoff,/a blocked, denied, missing, expired, revoked or incompatible permission/);
 assert.match(await page('decisions'),/If a warning remains or recurs, stop for owner review/);
 assert.match(await page('requests'),/Ask once in this chat without requiring Add permission/);
 assert.equal(count(f,'owner_prompts'),0);
});
