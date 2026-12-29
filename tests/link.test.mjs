import test from 'node:test';
import assert from 'node:assert/strict';
import {reviewFixture} from './review-fixture.mjs';
import {hostRequest,unique,registration,hex} from './ui/host-fixture.mjs';
import {createDevice} from './link-fixture.mjs';
const dashboard=async(f,h)=>await(await f.inbox({op:'permissions'},h)).json();
const row=(f,device)=>f.DB.prepare('SELECT * FROM linked_hosts WHERE device=?').bind(device).first();
const other={'oai-authenticated-user-id':'someone-else'};
const ok={accepted:true,prepare:false};
test('public proof probe validates a live relay schema and a signed challenge without creating anything',async t=>{
 const f=reviewFixture(t),d=createDevice(f);
 const p={...d.ping(),op:'probe'};
 assert.deepEqual(await(await hostRequest(f,p)).json(),{protocol:'creator-link/v1',signatureVerified:true,store:'available',runCreated:false,linked:false});
 assert(!row(f,d.device));
 assert.equal((await hostRequest(f,{...d.ping('available'),op:'probe'})).status,400);
 assert.equal((await hostRequest(f,p,{origin:'https://vault.example'})).status,403);
 assert.equal((await hostRequest(f,p,other)).status,403);
 assert.equal((await d.connect()).status,409);
 assert.deepEqual((await dashboard(f)),{grants:[],events:[]});
});
test('the host signs its exact scope, slot, clock and presence. Replays never renew a device',async t=>{
 const f=reviewFixture(t),d=createDevice(f),p=d.ping();
 for(const change of [{state:'available'},{task:'trends'},{platform:'tiktok'},{stamp:p.stamp+1},{stamp:0},{stamp:null},
    {key:createDevice(f).key},{device:unique()},{signature:'0'.repeat(128)},{extra:'x'},{slot:unique().slice(0,24)}])
   assert.equal((await hostRequest(f,{...p,...change})).status,400);
 for(const args of [['waiting'],['secret'],['available',null,Date.now()-62000],['link_only',null,Date.now()+62000]])
   assert.equal((await createDevice(f).send(...args)).status,400);
 assert.equal((await createDevice(f,'threads_reader','tiktok').send()).status,400);
 assert.deepEqual(await(await hostRequest(f,p)).json(),ok);
 const saved=row(f,d.device);
 assert.equal((await hostRequest(f,p)).status,403);assert.deepEqual(row(f,d.device),saved);
 assert.equal((await d.send('waiting',unique().slice(8))).status,403);
 assert(!('devices' in await dashboard(f)));assert.equal((await d.connect()).status,200);
 assert(!('devices' in await dashboard(f,other)));assert.equal((await d.connect()).status,409);
 assert.equal((await f.inbox({op:'forgetDevice',device:d.device},other)).status,409);
 assert.equal((await f.inbox({op:'linkDevice',device:d.device},other)).status,409);
 const {devices}=await dashboard(f);assert.equal(devices.length,1);assert.equal(devices[0].state,'link_only');
 for(const x of ['owner','pulse','request_id'])assert(!Object.hasOwn(devices[0],x));
 assert(!JSON.stringify(await f.read('connection_test')).includes(d.device));
 const g=await f.setup();assert.equal((await d.ask(g)).status,409);
 assert.deepEqual(await(await d.forget()).json(),{linked:false});assert(!('devices' in await dashboard(f)));
});
test('prepare a public key once, only with an active matching permission, without approval or credential access',async t=>{
 const f=reviewFixture(t),d=createDevice(f),g=await f.setup();
 assert.deepEqual(await(await d.send('available')).json(),ok);
 assert.equal((await d.ask(g)).status,409);await d.connect();
 assert.equal((await d.ask(g,other)).status,409);
 for(const bad of [await f.grant({platform:'threads',pairing:true}),await f.grant({task:'trends',pairing:true}),await f.grant(),{...g,binding:g.permission}])
    assert.equal((await d.ask(bad)).status,409);
 assert.deepEqual(await(await d.ask(g)).json(),{requested:true});
 assert.equal((await d.ask(g)).status,409);
 const p=d.ping('available');
 const replies=await Promise.all([hostRequest(f,p),hostRequest(f,p)]);
 assert.deepEqual(replies.map(r=>r.status).sort(),[200,403]);
 assert.deepEqual(await replies.find(r=>r.ok).json(),{accepted:true,prepare:true});
 assert.deepEqual(await(await d.send('available')).json(),ok);
 assert(!('standby' in await dashboard(f)));assert.deepEqual(await f.list(),[]);
 assert.equal((await d.ask(g)).status,200);
 assert.deepEqual(await(await d.send('review')).json(),ok);assert.equal((await d.ask(g)).status,409);
 await d.send('available');
 f.DB.prepare('UPDATE linked_hosts SET seen=? WHERE device=?').bind(Date.now()-91000,d.device).run();
 assert.equal((await d.ask(g)).status,409);
 await d.send('available');await d.ask(g);await d.forget();
 assert.deepEqual(await(await d.send('available')).json(),ok);
});
test('linked slot never crosses task or device. Disconnect atomically withdraws even a running sign-in',async t=>{
 const f=reviewFixture(t),d=createDevice(f),g=await f.setup();
 const s=registration(),base={host:s.host,proof:s.proof};
 await hostRequest(f,s);
 assert.equal((await createDevice(f,'trends').send('waiting',s.host)).status,403);
 assert.equal((await d.send('waiting',s.host)).status,200);
 const b={op:'standbyFind',host:s.host,id:g.id,binding:g.binding,device:d.device};
 assert.equal((await f.inbox(b)).status,409);
 await d.connect();
 assert.equal((await f.inbox({...b,device:unique()})).status,409);
 assert.equal((await f.inbox(b)).status,200);
 const header=Buffer.from(JSON.stringify({alg:'RSA-OAEP-256',enc:'A256GCM',typ:'cv-fill+jwe'})).toString('base64url');
 const arm={...b,op:'standbyArm',expires:Date.now()+300000,run:unique(),immediate:true,code:false,acceptCost:true,
    ticket:[header,...[512,16,256,22].map(n=>'a'.repeat(n))].join('.')};
 await d.forget();assert.equal((await f.inbox(arm)).status,409);
 await d.connect();assert.equal((await f.inbox(arm)).status,200);
 const {run,lease}=await(await hostRequest(f,{...base,op:'poll'})).json();
 assert.equal(run,arm.run);
 const guard={...base,op:'guard',run,lease};
 assert.equal((await hostRequest(f,guard)).status,200);
 await d.forget();assert.equal((await hostRequest(f,guard)).status,403);
 const data=await dashboard(f);assert.equal(data.standby[0].state,'cancelled');assert(!data.devices);
 assert(!JSON.stringify(data).includes(s.host));
});
test('a stopped or stale host needs fresh evidence. Expiration requires a new owner link',async t=>{
 const f=reviewFixture(t),d=createDevice(f,'threads_reader','threads');
 await d.send('offline');assert.equal((await d.connect()).status,409);
 await d.send();f.DB.prepare('UPDATE linked_hosts SET seen=? WHERE device=?').bind(Date.now()-92000,d.device).run();
 assert.equal((await d.connect()).status,409);
 await d.send();await d.connect();
 f.DB.prepare('UPDATE linked_hosts SET linked=?,until=? WHERE device=?').bind(Date.now()-9999,Date.now()-100,d.device).run();
 assert(!(await dashboard(f)).devices);
 await d.send('available');assert.equal(row(f,d.device).owner,null);
 assert.equal((await d.connect()).status,200);
});
const shareHost=(d,g,hours=1)=>({op:'shareHost',device:d.device,hours,binding:g?.binding??null,id:g?.id??null});
const digestRef=(...parts)=>hex(JSON.stringify(parts)).slice(0,32);
test('a private host check reveals just availability, independently of login permission or account data',async t=>{
 const f=reviewFixture(t),d=createDevice(f);
 await d.send();await d.connect();
 const share=shareHost(d,null,168);
 for(const h of [0,8,169,720,'1'])assert.equal((await f.inbox({...share,hours:h})).status,400);
 assert.equal((await f.inbox(share,other)).status,409);
 assert.equal((await f.inbox(share)).status,200);
 assert.equal((await f.inbox(share)).status,409);
 const r=row(f,d.device),id=digestRef('host-state/v1',d.device,r.read_nonce);
 const v=await f.read(id);
 assert.equal(v.state,'link_only');assert.equal(v.status,'host_status');assert.equal(v.readOnly,true);assert.equal(v.runCreated,false);
 for(const x of [id,r.read_nonce,d.device,d.key,r.signature])assert(!JSON.stringify(v).includes(x));
 assert(!JSON.stringify(r).includes(id));
 assert.equal((await f.read(id,'another')).status,'missing');
 assert.equal((await f.rpc('prepare_host_pairing',{task:'creator',platform:'instagram',preparation:id})).status,'unavailable');
 assert.deepEqual(row(f,d.device),r);
 f.DB.prepare('UPDATE linked_hosts SET seen=? WHERE device=?').bind(Date.now()-92000,d.device).run();
 assert.equal((await f.read(id)).state,'offline');
 await d.send('available');assert.equal((await f.read(id)).state,'available');
 assert.equal((await f.inbox({op:'endHostShare',device:d.device,nonce:r.read_nonce})).status,200);
 assert.equal((await f.read(id)).status,'missing');
 await f.inbox(share);
 const next=digestRef('host-state/v1',d.device,row(f,d.device).read_nonce);
 assert.notEqual(id,next);assert.equal((await f.read(next)).state,'available');
 await f.inbox({op:'revokeAll'});assert.equal((await f.read(next)).status,'missing');
});
test('one agent preparation needs its own owner grant, ends on use, never authorizes a browser action',async t=>{
 const f=reviewFixture(t),d=createDevice(f),g=await f.setup();
 await d.send();await d.connect();
 const share=shareHost(d,g,168);
 assert.equal((await f.inbox(share)).status,409);
 await d.send('available');
 for(const data of [{...share,binding:g.permission},shareHost(d,await f.grant()),shareHost(d,await f.grant({platform:'threads',pairing:true}))])
    assert.equal((await f.inbox(data)).status,409);
 assert.equal((await f.inbox(share)).status,200);
 const r=row(f,d.device);assert(r.prepare_end<r.read_end&&r.prepare_end<=Date.now()+3600000);
 const status=digestRef('host-state/v1',d.device,r.read_nonce);
 const preparation=digestRef('host-prepare/v1',g.binding,g.id,d.device,r.read_nonce);
 const args={task:'creator',platform:'instagram',preparation};
 const ask=(a,uid)=>f.rpc('prepare_host_pairing',{...args,...a},uid);
 for(const a of [{task:'trends'},{platform:'threads'},{preparation:g.permission},{preparation:status}])
   assert.equal((await ask(a)).status,'unavailable');
 assert.equal((await ask({},'someone')).status,'unavailable');
 assert((await ask({extra:'x'})).failed);
 assert.equal((await f.read(preparation)).status,'missing');
 assert.deepEqual(row(f,d.device),r);
 const once=await Promise.all([ask(),ask()]);
 assert.deepEqual(once.map(p=>p.status).sort(),['preparation_requested','unavailable']);
 for(const x of [d.device,g.binding,preparation,status])assert(!JSON.stringify(once).includes(x));
 assert.deepEqual(await(await d.send('available')).json(),{accepted:true,prepare:true});
 assert.deepEqual(await(await d.send('available')).json(),ok);
 assert.equal((await ask()).status,'unavailable');
 assert.equal((await f.read(status)).state,'available');
 assert(!('standby' in await dashboard(f)));
 await d.forget();assert.equal((await f.read(status)).status,'missing');
});
for(const action of ['revoke','revokeAll','unlink','end','expire'])test('host preparation cannot survive '+action,async t=>{
 const f=reviewFixture(t),d=createDevice(f),g=await f.setup();
 await d.send('available');await d.connect();await f.inbox(shareHost(d,g,24));
 const r=row(f,d.device),prep=digestRef('host-prepare/v1',g.binding,g.id,d.device,r.read_nonce);
 const ask=()=>f.rpc('prepare_host_pairing',{task:'creator',platform:'instagram',preparation:prep});
 if(action==='expire')f.DB.prepare('UPDATE linked_hosts SET prepare_end=? WHERE device=?').bind(Date.now()-1,d.device).run();
 else {
    if(action==='revoke'||action==='end')assert.equal((await ask()).status,'preparation_requested');
    if(action==='unlink')await d.forget();
    if(action==='revoke')await f.inbox({op:'revoke',id:g.id});
    if(action==='end')await f.inbox({op:'endHostShare',device:d.device,nonce:r.read_nonce});
    if(action==='revokeAll')await f.inbox({op:'revokeAll'});
 }
 assert.equal((await ask()).status,'unavailable');
 assert.deepEqual(await(await d.send('available')).json(),ok);
});
