import test from 'node:test';
import assert from 'node:assert/strict';
import {session} from './helpers.mjs';
import {reviewFixture} from '../review-fixture.mjs';

const origin='https://vault.example';
// Browser-free model of the non-CORS, same-origin POST branch of Fetch §3.2.
// A no-referrer policy serializes Origin as null here. An unconditional
// origin in a fixture would hide that browser behavior.
function browser(f,log,override){
 return async(path,opts)=>{
   assert(['/api/task-reviews','/api/vault-sync'].includes(path));
   // The jsdom AbortSignal belongs to a different realm than Node fetch.
   const req=new Request(origin+path,{...opts,signal:undefined});
   assert.equal(req.method,'POST');assert.equal(req.mode,'same-origin');
   assert.equal(req.credentials,'same-origin');assert.equal(req.cache,'no-store');
   assert.equal(req.redirect,'error');assert(!req.headers.has('origin'));
   const policy=req.referrerPolicy||'no-referrer';
   const sent=override??(policy==='no-referrer'?'null':origin);
   const body=JSON.parse(opts.body);
   const r=await f.send(path,body,{...opts.headers,origin:sent,'sec-fetch-site':'same-origin'});
   log.push({path,op:body.op,policy,status:r.status});
   return r;
 };
}
for(const [name,fragment,op] of [['Agent access','#access','permissions'],['Requests','','list'],['Sync setup','#sync','exists']]){
 test(name+' loads through a browser-derived Origin while the document stays no-referrer',async t=>{
   const f=reviewFixture(t),log=[];
   const page=await f.send('/',null,{},'GET');assert.equal(page.headers.get('referrer-policy'),'no-referrer');
   const v=await session(t,{fragment,syncNetwork:browser(f,log)});
   if(!fragment)v.click('requestList');
   await v.until(()=>log.length>0);
   assert.equal(log[0].status,200,op+' rejected by the Worker');
   assert.equal(log[0].policy,'strict-origin');assert.equal(log[0].op,op);
   if(op==='permissions')await v.until(()=>!v.get('accessHome').hidden);
   if(op==='list')await v.until(()=>!v.get('reviewBlank').hidden);
   if(op==='exists'){
     await v.until(()=>!v.get('syncError').hidden);
     assert.match(v.get('syncError').textContent,/No synced vault/);assert(v.get('syncSecret').hidden);
   }
   assert.equal(log.length,1);assert.equal(await v.record(),undefined);
 });
}
test('opaque, absent and foreign origins are still denied for both private routes',async t=>{
 const f=reviewFixture(t);
 for(const bad of ['null','','https://other.invalid','https://vault.example.invalid']){
  assert.equal((await f.inbox({op:'permissions'},{origin:bad})).status,403);
  assert.equal((await f.inbox({op:'list'},{origin:bad})).status,403);
  assert.equal((await f.send('/api/vault-sync',{op:'exists',base:null},{origin:bad,'x-creator-sync':'1'})).status,403);
 }
});

test('after a denied Agent access read, refreshing checks only permissions and restores the dashboard',async t=>{
 const f=reviewFixture(t),log=[];let denied=true;
 const v=await session(t,{fragment:'#access',syncNetwork:(...args)=>browser(f,log,denied?'null':undefined)(...args)});
 await v.until(()=>!v.get('accessRetry').hidden);
 assert(v.get('accessHome').hidden);assert.match(v.get('accessError').textContent,/Site denied/);
 denied=false;v.click('accessRetry');
 await v.until(()=>!v.get('accessHome').hidden);
 assert(v.get('accessError').hidden&&v.get('accessRetry').hidden);
 assert.deepEqual(log.map(r=>[r.op,r.status]),[['permissions',403],['permissions',200]]);
});
test('denied sync setup cannot solicit a secret or pretend the synced copy is absent',async t=>{
 const f=reviewFixture(t),log=[];
 const v=await session(t,{fragment:'#sync',syncNetwork:browser(f,log,'null')});
 await v.until(()=>v.get('syncDetail').textContent.includes('Site denied'));
 assert(v.get('syncSecret').hidden&&v.get('syncError').hidden);
 assert.equal(await v.record(),undefined);assert.equal(log.length,1);assert.equal(log[0].status,403);
});
test('a refused inbox read does not expose stale metadata or report an empty inbox',async t=>{
 const f=reviewFixture(t),log=[],v=await session(t,{syncNetwork:browser(f,log,'null')});
 v.click('requestList');await v.until(()=>!v.get('inboxError').hidden);
 assert(v.get('reviewBlank').hidden);assert.match(v.get('inboxError').textContent,/Site denied/);
 assert.equal(log.length,1);assert.equal(log[0].status,403);
});
