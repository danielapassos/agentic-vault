import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {reviewFixture} from './review-fixture.mjs';
import {hostRequest,hex,unique} from './ui/host-fixture.mjs';
const bytes=n=>randomBytes(n).toString('base64url');
const ticket=()=>[Buffer.from(JSON.stringify({alg:'RSA-OAEP-256',enc:'A256GCM',typ:'cv-fill+jwe'})).toString('base64url'),
 bytes(384),bytes(12),bytes(320),bytes(16)].join('.');
const stored=(f,h)=>f.DB.prepare('SELECT * FROM standby_checks WHERE host=?').bind(h).first();
function info(extra={}){
 const proof=unique()+unique();
 const descriptor=JSON.stringify({format:'creator-standby/v1',task:'creator',allow_code:true,origin:'https://www.instagram.com',
  challenge:hex(proof),expires:Math.floor(Date.now()/1000)+900,public_key:'a'.repeat(564),...extra});
 return {op:'register',host:hex(descriptor).slice(0,24),descriptor,proof};
}
async function make(t,{grant={},extra={},f=reviewFixture(t)}={}){
 const g=await f.grant({pairing:true,code:true,...grant}),reg=info(extra),{host,proof}=reg;
 assert.equal((await hostRequest(f,reg)).status,200);
 const find={op:'standbyFind',binding:g.binding,id:g.id,host};
 const arm={...find,op:'standbyArm',run:unique(),expires:Date.now()+899000,ticket:ticket(),code:false,immediate:false,acceptCost:true};
 const args={task:'creator',platform:'instagram',run:arm.run,
   trigger:hex(JSON.stringify(['standby-once/v1',g.binding,g.id,arm.run])).slice(0,32)};
 const api=(op,more={},headers={})=>hostRequest(f,{op,host,proof,...more},headers);
 const start=()=>f.rpc('start_hosted_check',args);
 const read=()=>f.rpc('read_hosted_check',args);
 const claim=async()=>{
   assert.equal((await f.inbox(arm)).status,200);
   assert.equal((await start()).status,'queued');
   const first=await(await api('poll')).json();
   assert.equal(first.state,'claimed');assert.equal(first.ticket,arm.ticket);
   return {run:first.run,lease:first.lease};
 };
 return {f,g,reg,find,arm,host,api,start,read,claim,args};
}
test('browser headers, owner sessions and arbitrary registration data are rejected on the service route',async t=>{
 const f=reviewFixture(t);
 for(const key of ['origin','sec-fetch-site','cookie','oai-authenticated-user-id','oai-authenticated-user-email'])
   assert.equal((await hostRequest(f,info(),{[key]:'test'})).status,403);
 for(const fields of [{task:'signins'},{task:'threads_reader'},{task:'unknown'},{challenge:unique()},{allow_code:1},
   {expires:0},{expires:Date.now()},{origin:'https://www.instagram.com/'},{origin:'https://studio.example'},
   {public_key:'x'},{extra:'field'}])
   assert.equal((await hostRequest(f,info(fields))).status,400);
 assert.equal((await hostRequest(f,{...info(),host:unique().slice(8)})).status,400);
 const reg=info();assert.equal((await hostRequest(f,reg)).status,200);
 assert.equal((await hostRequest(f,reg)).status,403);
 assert(!JSON.stringify(stored(f,reg.host)).includes(reg.proof));
});
test('privilege separation for lookup, sealing, cost acknowledgement, fields and host proof',async t=>{
 const {f,g,find,arm,api,reg}=await make(t,{extra:{allow_code:false}});
 for(const op of [find,arm]){
    for(const extra of [{binding:g.permission},{binding:unique()},{id:unique()}])assert.equal((await f.inbox({...op,...extra})).status,409);
    assert.equal((await f.inbox(op,{'oai-authenticated-user-id':'different'})).status,409);
    assert.equal((await f.inbox(op,{origin:'https://not-vault.example'})).status,403);
 }
 assert.equal((await f.inbox({...arm,code:true})).status,409);
 for(const bad of [{acceptCost:false},{acceptCost:1},{immediate:1},{ticket:'plaintext'},{ticket:ticket()+'.x'},{expires:Date.now()-1},
   {expires:Date.now()+9*3600000},{code:1},{target:'x'},{run:'test'}])assert.equal((await f.inbox({...arm,...bad})).status,400);
 assert.deepEqual(await(await f.inbox(find)).json(),{pair:reg.descriptor});
 assert.equal((await api('poll',{proof:unique()+unique()})).status,403);
 assert.deepEqual(await(await api('poll')).json(),{state:'waiting'});
 assert.equal((await f.inbox(arm)).status,200);
 assert.equal((await f.inbox(find)).status,409);assert.equal((await f.inbox(arm)).status,409);
 const dashboard=JSON.stringify(await(await f.inbox({op:'permissions'})).json());
 for(const privateItem of [arm.ticket,reg.host,reg.proof,reg.descriptor,g.binding,g.permission])assert(!dashboard.includes(privateItem));
 assert.deepEqual(await(await api('poll')).json(),{state:'armed'});
});
for(const param of [{grant:{pairing:false}},{grant:{platform:'threads'}},{grant:{task:'trends'}},{grant:{login:false,pairing:false}}])
 test('refuse mismatched scope '+JSON.stringify(param),async t=>{
 const {f,find,arm}=await make(t,param);
 assert.equal((await f.inbox(find)).status,409);assert.equal((await f.inbox(arm)).status,409);
});
test('one active run per grant, exactly one claim under competing consumers, one final result',async t=>{
 const {f,arm,host,api,start,read,args}=await make(t);
 const reg=info();await hostRequest(f,reg);
 assert.equal((await f.inbox(arm)).status,200);
 assert.equal((await f.inbox({...arm,host:reg.host,run:unique()})).status,409);
 assert.deepEqual((await f.rpc('read_hosted_check',{...args,extra:true})).failed,true);
 await Promise.all([start(),start()]);
 const claims=await Promise.all(Array.from({length:8},async()=>await(await api('poll')).json()));
 const winners=claims.filter(x=>x.ticket);
 assert.equal(winners.length,1);assert.equal(stored(f,host).ticket,null);
 const data={run:arm.run,lease:winners[0].lease};
 assert.equal((await api('guard',{...data,lease:unique()})).status,403);
 assert.equal((await api('guard',{...data,run:unique()})).status,403);
 assert.equal((await api('finish',{...data,result:'free text'})).status,400);
 assert.equal((await api('guard',data)).status,200);
 assert.equal((await api('finish',{...data,result:'observed'})).status,200);
 assert.equal((await api('guard',data)).status,403);
 assert.equal((await api('finish',{...data,result:'unknown'})).status,403);
 assert.equal((await start()).status,'done');
 const status=await read();assert.equal(status.result,'observed');
 assert.equal(status.browser,'separate_agents_api');assert.equal(status.signInVerified,false);
 assert.equal(stored(f,host).lease,null);
});
for(const stage of ['armed','running'])for(const op of ['revoke','revokeAll','replace'])
 test(op+' withdraws a '+stage+' grant, including any remaining encrypted ticket',async t=>{
 const {f,api,g,host,arm,read,claim}=await make(t);
 const receipt=stage==='running'?await claim():null;
 if(!receipt)assert.equal((await f.inbox(arm)).status,200);
 const body=op==='replace'?{...g.body,replace:g.id}:op==='revoke'?{op,id:g.id}:{op};
 assert.equal((await f.inbox(body)).status,200);
 assert.equal(stored(f,host).ticket,null);assert.equal(stored(f,host).lease,null);
 assert.equal((await read()).status,'cancelled');
 if(receipt)assert.equal((await api('guard',receipt)).status,403);
 assert.deepEqual(await(await api('poll')).json(),{state:'closed'});
});
for(const stage of ['armed','running'])for(const mode of ['expired','interrupted'])
 test(stage+' checks stop when '+mode+', read does not renew them',async t=>{
 const {f,host,arm,api,read,claim,start}=await make(t);
 const receipt=stage==='running'?await claim():null;
 if(!receipt)assert.equal((await f.inbox(arm)).status,200);
 const now=Date.now;
 try{
   Date.now=()=>mode==='expired'?arm.expires:now()+125000;
   assert.equal((await read()).status,mode);assert.equal(stored(f,host).state,stage);
   assert.equal((await start()).status,mode);
   if(receipt)assert.equal((await api('guard',receipt)).status,403);
   assert.deepEqual(await(await api('poll')).json(),{state:'closed'});
   assert.equal(stored(f,host).ticket,null);assert.equal(stored(f,host).lease,null);
 }finally{Date.now=now}
});
test('private service readiness only validates the hosted store without creating a pairing',async t=>{
 const f=reviewFixture(t),request={op:'ready'};
 const r=await hostRequest(f,request);
 assert.deepEqual(await r.json(),{protocol:'creator-standby/v1',store:'available',runCreated:false});
 assert.equal((await hostRequest(f,request,{origin:'https://vault.example'})).status,403);
 assert.equal((await hostRequest(f,{...request,extra:'x'})).status,400);
 assert.equal(f.DB.prepare('SELECT COUNT(*) AS n FROM standby_checks').bind().first().n,0);
});
const share=(arm,g)=>({op:'shareReport',run:arm.run,id:g.id,binding:g.binding});
const reportKey=(g,arm,nonce)=>hex(JSON.stringify(['hosted-report/v1',g.binding,g.id,arm.run,nonce])).slice(0,32);
test('owner shares a single read-only receipt, including for older tools, independently of any trigger',async t=>{
 const {f,g,arm,host,start,api,args}=await make(t);
 assert.equal((await f.inbox(arm)).status,200);
 const b=share(arm,g);
 for(const a of [{...b,id:unique()},{...b,binding:g.permission},{...b,run:unique()}])assert.equal((await f.inbox(a)).status,409);
 assert.equal((await f.inbox(b,{'oai-authenticated-user-id':'someone'})).status,409);
 assert.equal((await f.inbox({...b,more:1})).status,400);
 assert.deepEqual(await(await f.inbox(b)).json(),{shared:true});
 assert.equal((await f.inbox(b)).status,409);
 const r=stored(f,host),id=reportKey(g,arm,r.report_nonce);
 assert(!JSON.stringify(r).includes(id));assert.equal(r.report_end,g.expires);
 const report=await f.read(id);
 assert.equal(report.status,'hosted_report');assert.equal(report.state,'armed');assert.equal(report.readOnly,true);
 assert.equal(report.result,null);assert.equal(report.runCreated,false);assert.equal(report.browser,'separate_agents_api');
 for(const x of [id,arm.run,arm.ticket,g.id,g.binding,g.permission,host,args.trigger,r.report_nonce,'handoff'])assert(!JSON.stringify(report).includes(x));
 assert.equal((await f.read(id,'other')).status,'missing');
 for(const x of [args.trigger,g.id,g.permission,arm.run,r.report_nonce])assert.equal((await f.read(x)).status,'missing');
 assert.equal((await f.rpc('start_hosted_check',{...args,trigger:id})).status,'unavailable');
 assert.equal((await f.request({...g.input,permission:id})).status,'blocked');
 assert.deepEqual(stored(f,host),r);
 assert.equal((await start()).status,'queued');
 assert.equal((await f.read(id)).state,'queued');
 const c=await(await api('poll')).json();
 assert.equal((await f.read(id)).state,'running');
 assert.equal((await api('finish',{run:c.run,lease:c.lease,result:'verification'})).status,200);
 const finished=await f.read(id);assert.equal(finished.result,'verification');assert.equal(finished.state,'done');
 assert.equal(finished.recordedAt,new Date(stored(f,host).finished).toISOString());
 const end={op:'stopReport',run:arm.run,nonce:r.report_nonce};
 assert.equal((await f.inbox(end,{'oai-authenticated-user-id':'other'})).status,409);
 assert.equal((await f.inbox(end)).status,200);
 assert.equal((await f.read(id)).status,'missing');
 assert.equal((await f.inbox(b)).status,200);
 assert.equal((await f.inbox(end)).status,409);
 const newer=reportKey(g,arm,stored(f,host).report_nonce);
 assert.notEqual(newer,id);assert.equal((await f.read(newer)).result,'verification');assert.equal((await f.read(id)).status,'missing');
 f.DB.prepare('UPDATE agent_permissions SET revoked=? WHERE id=?').bind(Date.now(),g.id).run();
 assert.equal((await f.read(newer)).status,'missing');assert.equal(stored(f,host).report_hash,null);
 assert.equal((await f.inbox(b)).status,409);
});
test('independent read-only receipt expires and cannot mask a silent host, starts no work',async t=>{
 const {f,g,arm,host}=await make(t,{grant:{hours:720}});
 arm.immediate=true;
 assert.equal((await f.inbox(arm)).status,200);
 assert.equal((await f.inbox(share(arm,g))).status,200);
 const row=stored(f,host),id=reportKey(g,arm,row.report_nonce);
 assert(row.report_end<=Date.now()+86400000);
 assert.equal((await f.read(id)).state,'queued');
 f.DB.prepare('UPDATE standby_checks SET seen=? WHERE host=?').bind(Date.now()-130000,host).run();
 assert.equal((await f.read(id)).state,'interrupted');assert.equal(stored(f,host).state,'queued');
 f.DB.prepare('UPDATE standby_checks SET report_end=? WHERE host=?').bind(Date.now(),host).run();
 assert.equal((await f.read(id)).status,'missing');assert.equal(stored(f,host).ticket,arm.ticket);
});
test('a task cannot stop a run by default. Only the opted-in original trigger can withdraw one',async t=>{
 const a=await make(t),stop=(case_,args=case_.args,owner)=>case_.f.rpc('stop_hosted_check',args,owner);
 assert.equal((await a.f.inbox(a.arm)).status,200);
 assert.equal((await stop(a)).status,'unconfirmed');
 assert.equal((await a.read()).status,'armed');
 const b=await make(t);
 assert.equal((await b.f.inbox({...b.arm,immediate:true,allowStop:true})).status,400);
 b.arm.allowStop=true;
 const receipt=await b.claim();
 assert.equal((await stop(b,undefined,'other')).status,'unconfirmed');
 assert.equal((await stop(b,{...b.args,trigger:a.args.trigger})).status,'unconfirmed');
 assert.equal((await b.api('guard',receipt)).status,200);
 assert.equal((await stop(b)).status,'cancelled');
 assert.equal((await b.api('guard',receipt)).status,403);
 assert.equal((await stop(b)).status,'unconfirmed');
 assert.equal((await b.start()).status,'cancelled');
 assert.equal((await a.read()).status,'armed');
});
