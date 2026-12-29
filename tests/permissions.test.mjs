import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes} from 'node:crypto';
import {grantBody,reviewFixture,standard} from './review-fixture.mjs';

const hour=3600000;
const other={'oai-authenticated-user-id':'second-owner'};
const dash=async(f,headers)=>await (await f.inbox({op:'permissions'},headers)).json();
const bind=(g,a=standard)=>({...a,binding:g.binding});
const rand=()=>randomBytes(16).toString('hex');

test('default deny, fixed sign-in signals, private references, and distinct caller, site and task scopes',async t=>{
 const f=reviewFixture(t);
 assert.deepEqual(await dash(f),{events:[],grants:[]});
 assert((await f.request()).failed);
 assert.equal((await f.request({...standard,permission:rand()})).status,'blocked');
 const g=await f.grant();
 for(const arg of [undefined,null,'',{},'anything','F'.repeat(32)]){
   assert((await f.request({...standard,permission:arg})).failed);
 }
 for(const extra of [{task:'signins'},{url:'x'},{signal:'warning'},{account:g.binding},{op:'grant'},{platform:'youtube'}]){
   assert((await f.request({...g.input,...extra})).failed);
 }
 for(const extra of [{permission:g.id},{permission:g.binding},{task:'trends'},{platform:'threads'},{signal:'two_factor'}]){
   assert.equal((await f.request({...g.input,...extra})).status,'blocked');
 }
 assert.equal((await f.request(g.input,'second-owner')).status,'blocked');
 assert.deepEqual(await dash(f,other),{events:[],grants:[]});
 assert.deepEqual(await f.list(),[]);
 const res=await f.request(g.input);
 assert.equal(res.status,'pending');
 const content=JSON.stringify([res,await f.read(res.id),await f.list(),await dash(f)]);
 for(const privateValue of [g.permission,g.binding])assert(!content.includes(privateValue));
 const row=f.DB.prepare('SELECT * FROM agent_permissions WHERE id=?').bind(g.id).first();
 assert(!JSON.stringify(row).includes(g.permission));
 assert(!JSON.stringify(row).includes(g.binding));
 assert.equal(row.handle,createHash('sha256').update(g.permission).digest('base64'));
 for(const invalid of [g.id,g.permission,row.account,rand()]){
   assert.equal((await f.decision(res.id,'handoff',{...standard,binding:invalid})).status,409);
 }
 assert.equal((await f.decision(res.id,'handoff')).status,400);
 assert.equal((await f.decision(res.id,'prepared',bind(g))).status,409);
 assert.equal((await f.decision(res.id,'handoff',bind(g))).status,200);
});
test('invalid grants fail before writing and management is restricted to same-origin Site calls',async t=>{
 const f=reviewFixture(t),body=grantBody();
 for(const extra of [{task:'signins'},{task:'threads_reader'},{task:'constructor'},{platform:'other'},
  {binding:''},{hours:0},{hours:25},{hours:'8'},{login:1},{code:1},{login:false,code:false},
  {login:false,code:true,pairing:true},{password:'discard'},{replace:'old'},{pairing:'false'}]){
   assert.equal((await f.inbox({...body,...extra})).status,400);
 }
 for(const name of ['grant','permissions','revoke','revokeAll','handoff'])assert((await f.rpc(name,body)).failed);
 for(const op of [body,{op:'permissions'},{op:'revokeAll'},{op:'revoke',id:rand()}]){
   for(const headers of [{origin:'https://untrusted.invalid'},{'sec-fetch-site':'cross-site'},{'x-creator-inbox':''},{'oai-authenticated-user-id':''}]){
     assert.equal((await f.inbox(op,headers)).status,403);
   }
   assert.equal((await f.inbox({...op,extra:'not allowed'})).status,400);
 }
 assert.deepEqual(await dash(f),{events:[],grants:[]});
});
test('two logins at the same origin get independent request queues and approvals',async t=>{
 const f=reviewFixture(t),a=await f.grant(),b=await f.grant();
 const [r,s]=await Promise.all([f.request(a.input),f.request(b.input)]);
 assert.notEqual(r.id,s.id);assert.equal(r.status,'pending');assert.equal(s.status,'pending');
 assert.equal((await f.decision(r.id,'handoff',bind(b))).status,409);
 assert.equal((await f.decision(s.id,'handoff',bind(a))).status,409);
 assert.equal((await f.inbox({op:'revoke',id:a.id},other)).status,409);
 assert.equal((await f.inbox({op:'revoke',id:a.id})).status,200);
 assert.equal((await f.read(r.id)).status,'revoked');
 assert.equal((await f.decision(r.id,'handoff',bind(a))).status,409);
 assert.equal((await f.request(a.input)).status,'blocked');
 assert.equal((await f.read(s.id)).status,'pending');
 assert.equal((await f.decision(s.id,'handoff',bind(b))).status,200);
 assert.equal((await f.inbox({op:'revokeAll'},other).then(x=>x.json())).count,0);
 assert.equal((await f.read(s.id)).status,'handoff');
 assert.equal((await f.inbox({op:'revokeAll'}).then(x=>x.json())).count,1);
 assert.equal((await f.read(s.id)).status,'revoked');
 assert.equal((await f.request(b.input)).status,'blocked');
 const events=(await dash(f)).events;
 assert.equal(events.filter(e=>e.event==='revoked').length,2);
 assert.equal(events.filter(e=>e.event==='handoff').length,1);
});
test('changing a rule invalidates the original reference and stale approvals, with 2FA independent of pairing',async t=>{
 const f=reviewFixture(t),a=await f.grant({pairing:true,code:true});
 const pending=await f.request(a.input);
 assert.equal((await f.inbox(a.body)).status,409);
 assert.equal((await f.inbox({...a.body,replace:a.id,binding:rand()})).status,409);
 assert.equal((await f.read(pending.id)).status,'pending');
 const b=await f.grant({binding:a.binding,replace:a.id,login:false,code:true});
 assert.notEqual(a.permission,b.permission);
 assert.equal((await f.inbox({...a.body,replace:a.id})).status,409);
 assert.equal((await f.read(pending.id)).status,'revoked');
 assert.equal((await f.decision(pending.id,'prepared',bind(a))).status,409);
 assert.equal((await f.request({...a.input,signal:'two_factor'})).status,'blocked');
 assert.equal((await f.request({...b.input,signal:'login'})).status,'blocked');
 const c=await f.request(b.input);
 assert.equal(c.status,'pending');
 const scope=bind(b,{...standard,signal:'two_factor'});
 assert.equal((await f.decision(c.id,'prepared',scope)).status,409);
 assert.equal((await f.decision(c.id,'handoff',scope)).status,200);
 assert.equal((await dash(f)).grants.length,1);
 const d=await f.grant({binding:b.binding,replace:b.id,code:true,pairing:true});
 assert.equal((await f.read(c.id)).status,'revoked');
 const code=await f.request({...d.input,signal:'two_factor'});
 assert.equal((await f.decision(code.id,'prepared',scope)).status,409);
});
test('the permission deadline bounds pending requests and active handoffs, and expired rules can be replaced',async t=>{
 let now=Date.now();t.mock.method(Date,'now',()=>now);
 const f=reviewFixture(t),a=await f.grant({hours:1}),b=await f.grant({hours:1});
 const r=await f.request(a.input),s=await f.request(b.input);
 assert.equal(Date.parse(r.expiresAt),a.expires);
 now+=hour-1000;
 assert.equal((await f.decision(s.id,'handoff',bind(b))).status,200);
 assert.equal(Date.parse((await f.read(s.id)).expiresAt),now+1000);
 now+=1000;
 for(const id of [r.id,s.id])assert.equal((await f.read(id)).status,'expired');
 assert.equal((await f.request(a.input)).status,'blocked');
 assert.equal((await f.decision(r.id,'handoff',bind(a))).status,409);
 const p=await dash(f);
 assert(!p.grants.length);assert.equal(p.events.filter(e=>e.event==='expired').length,2);
 const c=await f.grant({binding:a.binding,hours:720});
 assert.equal((await f.request(c.input)).status,'pending');
 now+=12*hour;
 const d=await f.request(c.input);
 assert.equal(d.status,'pending');
 now+=721*hour;
 assert.deepEqual((await dash(f)).events.map(e=>e.event),['expired']);
 now+=720*hour;
 assert.deepEqual(await dash(f),{grants:[],events:[]});
});
test('old pending requests without a permission remain inert even after granting the same task access',async t=>{
 const f=reviewFixture(t),a=await f.grant(),id=rand();
 const owner=createHash('sha256').update('creator-vault-review-v1:synthetic-owner').digest('base64');
 f.DB.prepare("INSERT INTO signin_reviews(id,owner,task,platform,signal,state,created,expires) VALUES(?,?,'creator','instagram','login','pending',?,?)").bind(id,owner,Date.now(),Date.now()+hour).run();
 assert.equal((await f.read(id)).status,'revoked');
 assert.equal((await f.decision(id,'handoff',bind(a))).status,409);
 const r=await f.request(a.input);
 assert.equal(r.status,'pending');assert.notEqual(r.id,id);
});
test('concurrent additions are unique and a full inbox can still replace or revoke existing rules',async t=>{
 const f=reviewFixture(t),body=grantBody();
 const codes=await Promise.all(Array.from({length:5},async()=> (await f.inbox(body)).status));
 assert.deepEqual(codes.sort(),[200,409,409,409,409]);
 const [first]=(await dash(f)).grants;
 for(let i=1;i<48;i++)await f.grant();
 assert.equal((await f.inbox(grantBody())).status,409);
 await f.grant({...body,replace:first.id,hours:24});
 assert.equal((await dash(f)).grants.length,48);
 assert.equal((await (await f.inbox({op:'revokeAll'})).json()).count,48);
 assert.equal((await dash(f)).events.length,80);
});
test('a three-field caller cannot open a request even when there is one matching active grant',async t=>{
 const f=reviewFixture(t);
 await f.grant({code:true});
 const connection=await f.read('connection_test');
 assert.equal(connection.status,'ready');
 assert(connection.requiredFields.includes('permission'));
 assert.equal(connection.hostSchemaVerified,false);
 assert.equal(connection.writePermissionVerified,false);
 assert((await f.request(standard)).failed);
 assert((await f.request({...standard,signal:'two_factor'})).failed);
 assert.deepEqual(await f.list(),[]);
 assert.deepEqual((await dash(f)).events.map(e=>e.event),['granted']);
});
