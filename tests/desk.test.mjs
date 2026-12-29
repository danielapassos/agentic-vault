import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash,randomUUID} from 'node:crypto';
import vm from 'node:vm';
import {localDB} from '../scripts/store.mjs';
import worker from '../worker/index.js';

const url='https://test.example';
const proof=Function(readFileSync('client/auth.js','utf8')+';return proof')();
const secret=()=>randomUUID();
function fixture(t){
 const DB=localDB();t.after(()=>DB.close());
 const call=async(path,body={},auth,actor='one',origin=url)=>{
  const req=new Request(url+path,{method:'POST',headers:{'content-type':'application/json',origin,'x-creator-desk':'1',...(auth?{'x-desk-session':auth}:{}),...(actor?{'oai-authenticated-user-id':actor}:{})},body:JSON.stringify(body)});
  const r=await worker.fetch(req,{DB});
  return {status:r.status,...await r.json()};
 };
 const raw=async(method,params={},actor)=>call('/mcp',{jsonrpc:'2.0',id:7,method,params},null,actor);
 const tool=async(name,args,actor)=>{
    const r=await raw('tools/call',{name,arguments:args},actor);
    return r.error||JSON.parse(r.result.content[0].text);
 };
 const create=async(pass=secret())=>{
   const {status,...d}=await call('/api/start');assert.equal(status,200);
   const signed=await proof(d,pass);const r=await call('/api/unlock',signed);
   assert.equal(r.status,200);assert.equal(r.token.length,64);return {session:r.token,pass,signed};
 };
 const enable=(session,on=true)=>call('/api/tools',{enable:on},session);
 const ask=(task='creator',actor)=>tool('request_studio_check',{task},actor);
 const read=(id,actor)=>tool('read_studio_result',{id},actor);
 const poll=(session)=>call('/api/poll',{},session);
 const finish=(session,id,result='verified')=>call('/api/finish',{id,result},session);
 return {DB,call,raw,tool,create,enable,ask,read,poll,finish};
}
test('agent inbox HTML contains no private vault component',async t=>{
 const r=await worker.fetch(new Request(url+'/agents'),{});
 const page=await r.text(),csp=r.headers.get('content-security-policy');
 assert.match(page,/<body data-locked>/);
 assert(!/id="vault"|id="seed"|id="pass"|id="vaultFile"|op:'password'|<script src/.test(page));
 assert(csp.includes("connect-src 'self'"));
 const js=page.match(/<script>([\s\S]+)<\/script>/)[1];
 new vm.Script(js);
 assert(csp.includes('sha256-'+createHash('sha256').update(js).digest('base64')));
 assert.equal(r.headers.get('cache-control'),'private, no-store');
});
test('plugin exposes guidance, reviews and single-use hosted checks without login fields', async t=>{
 const f=fixture(t);
 assert.deepEqual((await f.raw('server/discover')).result.supportedVersions,['2026-07-28']);
 const list=(await f.raw('tools/list')).result.tools;
 assert.deepEqual(list.map(x=>x.name),['get_agent_guide','review_access_warning','request_studio_check','read_studio_result','request_signin_review','read_signin_review','prepare_host_pairing','stop_hosted_check','start_hosted_check','read_hosted_check','get_agent_guide_section','get_sync_link','request_one_time_handoff','claim_one_time_handoff','preview_handoff_card','read_handoff_card','submit_handoff_choice','get_signin_bridges','request_hosted_signin']);
 assert.deepEqual(list.map(x=>Object.keys(x.inputSchema.properties)),[[],['platform','signal'],['task'],['id'],['task','platform','signal','permission'],['id'],['task','platform','preparation'],['task','platform','run','trigger'],['task','platform','run','trigger'],['task','platform','run','trigger'],['section'],[],['task','platform','signal'],['task','platform','signal','id'],[],['id','key'],['id','key','choice','signature'],[],['task','platform']]);
 assert.equal(list.find(x=>x.name==='start_hosted_check').annotations.openWorldHint,true);
 assert.equal(list.find(x=>x.name==='read_hosted_check').annotations.readOnlyHint,true);
 assert.equal((await f.tool('admin',{})).code,-32602);
 assert.equal((await f.ask()).status,'locked');
 assert.equal((await f.ask('creator',null)).status,'identity_required');
 assert.equal((await f.call('/api/start',{},null,null)).status,403);
 assert.equal((await f.call('/api/start',{},null,'one','https://other.example')).status,403);
});
test('gate proof handles enrollment, invalid passwords, signatures, replay and rotation of session',async t=>{
 // Enrollment can take longer than the rate window on a busy machine.
 // Exercise the actual cutoff without resetting the database or racing the clock.
 let now=Date.UTC(2026,0,1);
 t.mock.method(Date,'now',()=>now);
 const f=fixture(t);const {session,pass,signed}=await f.create();
 assert.equal((await f.call('/api/unlock',signed)).status,403);
 assert.equal((await f.call('/api/start')).status,429);
 now+=1200;
 assert.equal((await f.call('/api/start')).status,429);
 now+=1;
 const challenge=await f.call('/api/start');
 assert.equal(challenge.status,200);
 assert.equal(challenge.setup,false);
 assert(!JSON.stringify(challenge).includes(pass));
 await assert.rejects(proof(challenge,secret()));
 const valid=await proof(challenge,pass);
 assert.equal((await f.call('/api/unlock',{...valid,signature:'abc'})).status,403);
 const validRes=await f.call('/api/unlock',valid);assert.equal(validRes.status,200);
 assert.equal((await f.enable(session)).status,403);
 assert.equal((await f.enable(validRes.token)).enabled,true);
 assert.equal((await f.call('/api/unlock',valid)).status,403);
 assert.equal((await f.call('/api/tools',{enable:true},validRes.token,'other')).status,403);
 const captured=f.DB.prepare('SELECT * FROM desk').bind().first();
 assert(!JSON.stringify(captured).includes(pass));
 assert(!JSON.stringify(captured).includes(validRes.token));
});
test('fixed job states and authorized receipt only',async t=>{
 const f=fixture(t),{session}=await f.create();
 assert.equal((await f.ask()).status,'locked');
 assert.equal((await f.enable(session)).enabled,true);
 assert.equal((await f.ask('creator','other')).status,'locked');
 assert.equal((await f.tool('request_studio_check',{task:'creator',url:'https://test.example'})).status,'invalid');
 assert.equal((await f.ask('untrusted')).status,'invalid');
 const [a,b]=await Promise.all([f.ask(),f.ask()]);
 assert.deepEqual([a.status,b.status].sort(),['busy','pending']);
 const {id}=a.id?a:b;
 assert.equal((await f.read(id,'other')).status,'locked');
 assert.equal((await f.read(id)).status,'pending');
 assert.equal((await f.finish(session,id)).saved,false);
 const polls=await Promise.all([f.poll(session),f.poll(session)]);
 assert.equal(polls.filter(x=>x.job?.id===id).length,1);
 assert.equal((await f.read(id)).status,'opened');
 assert.equal((await f.finish(session,id,'untrusted')).status,403);
 assert.equal((await f.finish(session,id)).saved,true);
 assert.equal((await f.finish(session,id)).saved,false);
 assert.deepEqual(await f.read(id),{status:'verified',id,simulation:true});
 assert.equal((await f.read(id+'!')).status,'invalid');
});
for(const outcome of ['denied','expired','unknown','device','refused','unavailable']){
 test('terminal state '+outcome,async t=>{
  const f=fixture(t);const {session}=await f.create();
  await f.enable(session);
  const {id}=await f.ask('trends');
  await f.poll(session);
  assert.equal((await f.finish(session,id,outcome)).saved,true);
  assert.equal((await f.read(id)).status,outcome);
  assert.equal((await f.finish(session,id,'verified')).saved,false);
  assert.equal((await f.finish(session,id,'reconciled')).saved,outcome==='unknown');
 });
}
test('lock and pause cancel open checks',async t=>{
 const f=fixture(t);const {session}=await f.create();await f.enable(session);
 const {id}=await f.ask();await f.poll(session);await f.enable(session,false);
 assert.equal((await f.read(id)).status,'denied');
 assert.equal((await f.finish(session,id)).status,403);
 assert.equal((await f.ask()).status,'locked');
 assert.equal((await f.call('/api/lock',{},session)).enabled,false);
 assert.equal((await f.enable(session)).status,403);
});
test('stale sessions and stale requests rejected',async t=>{
 const f=fixture(t);const {session}=await f.create();await f.enable(session);
 const {id}=await f.ask();await f.poll(session);
 f.DB.prepare('UPDATE checks SET expires=0').bind().run();
 assert.equal((await f.read(id)).status,'expired');
 assert.equal((await f.finish(session,id)).saved,false);
 f.DB.prepare('UPDATE desk SET expires=0').bind().run();
 assert.equal((await f.enable(session)).status,403);
 assert.equal((await f.ask()).status,'locked');
});
test('preflight is scoped to a signed-in owner and a live opened job',async t=>{
 const f=fixture(t);const {session}=await f.create();
 const check=(body={},who='one')=>f.call('/api/validate',body,session,who);
 assert.equal((await check()).status,403);
 await f.enable(session);assert.equal((await check()).current,true);
 assert.equal((await check({},'two')).status,403);
 assert.equal((await check({url:'https://studio.example'})).status,403);
 const {id}=await f.ask();assert.equal((await check({id})).current,false);
 await f.poll(session);assert.equal((await check({id})).current,true);
 await f.finish(session,id);assert.equal((await check({id})).current,false);
 await f.call('/api/lock',{},session);
 assert.equal((await check()).status,403);
});
test('deployed page uses the actual WebMCP implementation and no remote dependencies',async()=>{
 const r=await worker.fetch(new Request(url+'/agents'),{});
 const page=await r.text();
 assert(page.includes(readFileSync('client/webmcp.js','utf8')));
 assert(!page.includes('/*CONNECTOR*/'));
 assert(!page.includes('function registerWeb(){}'));
 const ids=[...page.split('<script>')[0].matchAll(/\sid="([^"]+)"/g)].map(m=>m[1]);
 assert.equal(ids.length,new Set(ids).size);
 const script=page.match(/<script>([\s\S]+)<\/script>/)[1];
 for(const m of script.matchAll(/(?:\$|\bbind|\bshow|\bset|\bopenPanel)\('([a-zA-Z0-9_-]+)'/g))assert(ids.includes(m[1]),'Unknown ID '+m[1]);
 assert(!/<(?:img|script|iframe)[^>]+src=|@import|localStorage|sessionStorage|indexedDB/.test(page));
});
