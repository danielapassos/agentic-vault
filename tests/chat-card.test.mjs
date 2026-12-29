import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import {chatFixture,hex} from './chat-fixture.mjs';
import {standard} from './review-fixture.mjs';
import {createCardSession} from '../client/card-session.mjs';
const entry='request_one_time_handoff',read='read_handoff_card',save='submit_handoff_choice';
const claim='claim_one_time_handoff',preview='preview_handoff_card',actor='synthetic-owner';
const other={'oai-authenticated-user-id':'different-owner'};
const untouched=f=>{
 for(const table of ['agent_permissions','signin_reviews','linked_hosts','standby_checks','vault_copies'])
   assert.equal(f.DB.prepare('SELECT count(*) AS n FROM '+table).bind().first().n,0,table);
};
const ready=async(t,scope=standard)=>{
 const f=chatFixture(t),r=await f.requestCard(scope),out=[];
 const c=await f.connect(r,(name,args)=>{out.push([name,args]);return f.invoke(name,args)});
 assert.equal((await c.link()).status,200);
 const until=await c.session.check();assert(until<=r.expires&&until<=Date.now()+180000);
 return {f,r,out,...c};
};
const fake=()=>randomBytes(64).toString('base64url');
test('v15 migration is additive, preserves a pending row and grants no link',()=>{
 const db=new DatabaseSync(':memory:');
 try{
   db.exec(readFileSync('drizzle/0006_owner_prompts.sql','utf8'));
   db.exec("INSERT INTO owner_prompts VALUES('id','owner','creator','instagram','login','pending',1,9,null,null)");
   const old=db.prepare('SELECT * FROM owner_prompts').get();
   db.exec(readFileSync('drizzle/0007_chat_card.sql','utf8'));
   assert.deepEqual({...db.prepare('SELECT * FROM owner_prompts').get()},{...old,chat_card:null});
 }finally{db.close()}
});
test('authenticated app discovery, one immutable resource, no untrusted path or login data',async t=>{
 const f=chatFixture(t);
 for(const name of ['server/discover','initialize']){
   const result=await f.wire(name,{});
   assert.deepEqual(result.capabilities,{tools:{},resources:{}});
 }
 const {tools}=await f.wire('tools/list',{}),link=tools.find(t=>t.name===entry);
 const {resources}=await f.wire('resources/list',{});
 assert.equal(resources.length,1);
 const {uri,mimeType}=resources[0];assert.equal(mimeType,'text/html;profile=mcp-app');
 for(const name of [entry,'get_sync_link',preview]){
   const definition=tools.find(t=>t.name===name);
   assert.equal(definition._meta.ui.resourceUri,uri);
   assert.equal(definition._meta['openai/outputTemplate'],uri);
   assert.equal(definition.outputSchema.type,'object');
 }
 assert.deepEqual(link.inputSchema.required,['task','platform','signal']);
 for(const name of [read,save]){
   const tool=tools.find(t=>t.name===name);
   assert.deepEqual(tool._meta.ui.visibility,['app']);
   assert.equal(tool._meta['openai/visibility'],'private');
   assert.equal(tool.annotations.readOnlyHint,name===read);
   assert(!tool.inputSchema.properties.binding&&!tool.inputSchema.properties.password);
 }
 for(const tool of tools.filter(t=>![save,read].includes(t.name)))assert.deepEqual(tool._meta.ui.visibility,['model']);
 const resource=await f.wire('resources/read',{uri});
 const [{text, _meta}]=resource.contents;
 assert(!/\b(fetch|localStorage|indexedDB|sessionStorage|XMLHttpRequest|eval)\b|<script src|<iframe|<input|document\.cookie/i.test(text));
 assert.deepEqual(_meta['openai/ui'],{availableDisplayModes:['inline'],preferredDisplayMode:'inline'});
 assert.deepEqual(_meta.ui.csp,{connectDomains:[],resourceDomains:[]});
 assert.deepEqual(_meta['openai/widgetCSP'].redirect_domains,[new URL((await f.rpc('get_sync_link',{})).url).origin]);
 for(const uid of ['','  ','1'.repeat(257)])for(const method of ['resources/list','resources/read'])
  assert.equal((await f.wire(method,{uri},uid)).code,-32001);
 for(const path of [uri+'?x',uri+'#x','file:///mock','ui://unknown',null])assert.equal((await f.wire('resources/read',{uri:path})).code,-32002);
 const check=await f.invoke(preview);
 assert.deepEqual(check.structuredContent.card,{kind:'preview'});
 assert.equal(JSON.parse(check.content[0].text).status,'preview');
 assert((await f.invoke(preview,{id:'dummy'})).isError);
 assert((await f.invoke(preview,{},'')).isError);
 assert.deepEqual((await f.invoke('get_sync_link')).structuredContent.card,{kind:'sync'});
 assert.equal((await f.list()).length,0);untouched(f);
});
test('a receipt, fake confirmation, metadata or valid but unlinked signer cannot decide',async t=>{
 const f=chatFixture(t),r=await f.requestCard();
 const c=await f.connect(r),{key,code,binding}=c.body,fields={id:r.id,key};
 assert(!c.launch.url.includes(r.id)&&!c.launch.url.includes(binding)&&!c.launch.url.includes('synthetic-owner'));
 assert.equal((await f.invoke(entry,standard)).structuredContent.card.kind,'unavailable');
 assert((await f.invoke(read,fields)).isError);
 await assert.rejects(c.session.check());await assert.rejects(c.session.decide('allow'));
 for(const delta of [{},{choice:'allow'},{choice:'allow',signature:fake()},{choice:'decline',signature:fake()},
  {decision:'yes',token:hex()},{binding,code},{choice:'allow',signature:fake(),ownerApproved:true}]){
    const result=await f.wire('tools/call',{name:save,arguments:{...fields,...delta},_meta:{ownerApproved:true}});
    assert(result.isError);assert(!JSON.stringify(result).includes(binding));
 }
 for(const name of ['linkCard','approveOnce','declineOnce'])assert.equal((await f.invoke(name,c.body)).code,-32602);
 assert.equal((await f.read(r.id)).status,'pending');untouched(f);
});
test('only the private owner route can link a well-formed point and exact reference',async t=>{
 const f=chatFixture(t),r=await f.requestCard(),c=await f.connect(r);
 for(const headers of [{origin:'null'},{origin:'https://elsewhere.invalid'},{'sec-fetch-site':'same-site'},{'x-creator-inbox':'0'},{'oai-authenticated-user-id':''}])
   assert.equal((await c.link({},headers)).status,403);
 assert.equal((await c.link({},other)).status,409);
 for(const delta of [{binding:'x'},{key:''},{key:Buffer.concat([Buffer.from([4]),Buffer.alloc(64)]).toString('base64url')},
  {code:'0'}, {extra:true},{signal:'warning'},{revision:42},{id:null}])assert.equal((await c.link(delta)).status,400);
 for(const delta of [{code:'ABCDEF012345'},{id:hex()},{platform:'tiktok'},{task:'trends'},{signal:'two_factor'},{revision:hex()}])
   assert.equal((await c.link(delta)).status,409);
 const c2=await f.connect(r);
 const outcomes=await Promise.all([c.link(),c2.link()]);
 assert.deepEqual(outcomes.map(x=>x.status).sort(),[200,409]);
 const winner=outcomes[0].status===200?c:c2,loser=winner===c?c2:c;
 await assert.rejects(loser.session.check());await winner.session.check();
 const state=await f.read(r.id);assert.equal(state.status,'pending');
 const {key,code,binding}=winner.body;
 const before=JSON.stringify([state,await f.list()]);
 for(const item of [key,code,binding,'card_account','nonce'])assert(!before.includes(item));
 assert.equal((await f.rpc(claim,{...standard,id:r.id})).status,'blocked');
});
for(const [decision,signal] of [['allow','login'],['decline','login'],['allow','two_factor']]){
 test('one signed '+decision+' for '+signal+' leaves credentials private and keeps the separate claim gate',async t=>{
   const scope={...standard,signal},{f,r,out,session,body}=await ready(t,scope);
   assert.equal((await f.read(r.id)).status,'pending');
   const expected=decision==='allow'?'approved_once':'declined';
   assert.equal(await session.decide(decision),expected);
   const record=await f.read(r.id);assert.equal(record.status,expected);
   const encoded=JSON.stringify(record);
   assert(!encoded.includes(body.key)&&!encoded.includes(body.binding)&&!encoded.includes(body.code));
   assert.equal(record.credentialAccess,false);assert.equal(record.signInVerified,false);
   assert.equal(out.length,2);assert.equal(out[1][0],save);
   await assert.rejects(session.decide(decision));
   assert((await f.invoke(save,out[1][1])).isError);
   assert.equal(f.DB.prepare('SELECT chat_card FROM owner_prompts').bind().first().chat_card,null);
   const calls=[0,1].map(()=>f.rpc(claim,{...scope,id:r.id}));
   assert.deepEqual((await Promise.all(calls)).map(x=>x.status).sort(),decision==='allow'?['blocked','handoff']:['blocked','blocked']);
   untouched(f);
 });
}
test('changed choice, another owner, bad signature, stale ID and changed scope cannot reuse proof',async t=>{
 const f=chatFixture(t),r=await f.requestCard(),otherRow=await f.requestCard({...standard,task:'trends'});
 let saved;
 const card=await f.connect(r,(name,args)=>{
  if(name===save){saved=args;throw Error('lost before send')}
  return f.invoke(name,args);
 });
 assert.equal((await card.link()).status,200);await card.session.check();
 await assert.rejects(card.session.decide('allow'));assert(saved);
 for(const change of [{choice:'decline'},{choice:'approve'},{key:fake()},{id:otherRow.id},{signature:fake()},{signature:'tampered'},{account:hex()}]){
   assert((await f.invoke(save,{...saved,...change})).isError);
 }
 for(const owner of ['different-owner',''])assert((await f.invoke(save,saved,owner)).isError);
 f.DB.prepare("UPDATE owner_prompts SET signal='two_factor' WHERE id=?").bind(r.id).run();
 assert((await f.invoke(save,saved)).isError);
 f.DB.prepare("UPDATE owner_prompts SET signal='login' WHERE id=?").bind(r.id).run();
 const result=await Promise.all([f.invoke(save,saved),f.invoke(save,saved)]);
 assert.equal(result.filter(v=>v.structuredContent.status==='approved_once').length,1);
 assert.equal(result.filter(v=>v.isError).length,1);
});
for(const change of ['expire','prompt timeout','decline','grant','revoke all','sync revision']){
 test('an already linked card cannot override '+change,async t=>{
   const {f,r,session}=await ready(t);
   if(change==='expire')f.DB.prepare("UPDATE owner_prompts SET chat_card=json_set(chat_card,'$.until',?) WHERE id=?").bind(Date.now()-10,r.id).run();
   if(change==='prompt timeout')f.DB.prepare('UPDATE owner_prompts SET created=?,expires=? WHERE id=?').bind(Date.now()-10000,Date.now()-1,r.id).run();
   if(change==='decline')assert.equal((await f.inbox({op:'declineOnce',id:r.id,...standard})).status,200);
   if(change==='grant')await f.grant();
   if(change==='revoke all')await f.inbox({op:'revokeAll'});
   if(change==='sync revision'){
     const owner=createHash('sha256').update('creator-vault-sync-v1:'+actor).digest('base64');
     f.DB.prepare('INSERT INTO vault_copies VALUES(?,?,?,?,?,?)').bind(owner,hex(),'s','n',randomBytes(16),1).run();
   }
   await assert.rejects(session.decide('allow'));
   assert.notEqual((await f.read(r.id)).status,'approved_once');
   assert.equal((await f.rpc(claim,{...standard,id:r.id})).status,'blocked');
 });
}
test('a lost reply consumes one decision only and the owner can revoke it before claim',async t=>{
 const f=chatFixture(t),r=await f.requestCard();
 let count=0;
 const c=await f.connect(r,async(name,args)=>{
   const result=await f.invoke(name,args);
   if(name===save){count++;throw Error('lost after commit')}
   return result;
 });
 await c.link();await c.session.check();
 const a=await Promise.allSettled([c.session.decide('allow'),c.session.decide('allow')]);
 assert(a.every(x=>x.status==='rejected'));assert.equal(count,1);
 assert.equal((await f.read(r.id)).status,'approved_once');
 assert.equal((await f.inbox({op:'withdrawOnce',id:r.id,...standard})).status,200);
 assert.equal((await f.rpc(claim,{...standard,id:r.id})).status,'blocked');
});
test('portable adapter refuses a non-HTTPS or redirected origin, invented scope, ambiguous decision and teardown',async t=>{
 const f=chatFixture(t),r=await f.requestCard();
 for(const home of ['http://vault.example/','https://x@y.invalid/','https://vault.example/path','https://vault.example/?next=evil'])
   assert.throws(()=>createCardSession(r,home,f.invoke));
 for(const change of [{task:'signins'},{signal:'alert'},{task:'threads_reader'},{reference:'other'},{kind:'sync'},{id:[]}]){
   assert.throws(()=>createCardSession({...r,...change},'https://vault.example/',f.invoke));
 }
 const c=await f.connect(r);await c.link();await c.session.check();await assert.rejects(c.session.decide('yes'));
 c.session.stop();await assert.rejects(c.session.decide('allow'));await assert.rejects(c.session.begin());
 assert.equal((await f.read(r.id)).status,'pending');
});
