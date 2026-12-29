import test from 'node:test';
import {createDevice} from './link-fixture.mjs';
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

const v2={format:'creator-standby/v2'};
const packet=()=>randomBytes(212).toString('base64');
async function privateStep(t,mode='saved'){
 const o=await make(t,{extra:v2});
 Object.assign(o.arm,{code:true,codeMode:mode});
 const lease=await o.claim(),challenge=unique();
 const request={...lease,challenge,end:Date.now()+85000,packet:packet()};
 const watch={...o.find,op:'standbyPrompt',run:lease.run};
 const answer={...watch,op:'standbyAnswer',challenge,packet:packet()};
 const take={...lease,challenge};
 return {...o,lease,request,watch,answer,take};
}
test('private verification has separate host and owner endpoints, a single answer and no replay',async t=>{
 const {f,host,api,request,watch,answer,take,lease,read,args}=await privateStep(t);
 assert.deepEqual(await(await f.inbox(watch)).json(),{status:'waiting'});
 assert.notEqual((await f.inbox(answer)).status,200);
 for(const wrong of [{run:unique()},{lease:unique()},{proof:unique()+unique()},{host:unique().slice(0,24)},
     {challenge:'fake'},{end:Date.now()-1},{end:Date.now()+100000},{packet:'123456'},{extra:true}]){
    assert.notEqual((await api('askCode',{...request,...wrong})).status,200);
 }
 assert.notEqual((await api('askCode',request,{origin:'https://vault.example'})).status,200);
 assert.equal((await api('askCode',request)).status,200);
 assert.notEqual((await api('askCode',request)).status,200);
 assert.deepEqual(await(await api('takeCode',take)).json(),{waiting:true});
 assert.equal((await(await f.inbox(watch)).json()).packet,request.packet);
 for(const wrong of [{run:unique()},{challenge:unique()},{binding:unique()},{id:unique()},{host:unique().slice(0,24)},
    {value:'012345'},{packet:'123456'},{packet:packet()+'%'},{code:true}]){
    assert.notEqual((await f.inbox({...answer,...wrong})).status,200);
 }
 for(const headers of [{origin:'https://elsewhere.example'},{'oai-authenticated-user-id':'else'},{'x-creator-inbox':'0'}])
   assert.notEqual((await f.inbox(answer,headers)).status,200);
 assert((await f.rpc('read_hosted_check',{...args,packet:answer.packet})).failed);
 const replies=await Promise.all([f.inbox(answer),f.inbox({...answer,packet:packet()})]);
 assert.equal(replies.filter(r=>r.status===200).length,1);
 assert.equal(stored(f,host).prompt_packet,null);
 const winner=stored(f,host).answer_packet;
 const state=JSON.stringify(await read());
 for(const secret of [winner,request.challenge,request.packet,lease.lease,host])assert(!state.includes(secret));
 const results=await Promise.all([api('takeCode',take),api('takeCode',take)]);
 assert.equal(results.filter(r=>r.status===200).length,1);
 assert.deepEqual(await results.find(r=>r.status===200).json(),{packet:winner});
 assert.equal(stored(f,host).answer_packet,null);
 assert.notEqual((await f.inbox(answer)).status,200);
 assert.notEqual((await api('askCode',{...request,challenge:unique()})).status,200);
 assert.notEqual((await api('takeCode',take)).status,200);
 assert.equal((await api('finish',{...lease,result:'review'})).status,200);
 assert.equal(stored(f,host).prompt_id,null);
});
test('only a current manual challenge can return an owner link, with no run reference or send capability',async t=>{
 for(const mode of ['saved','manual']){
   const {f,api,request,host,read,watch,answer}=await privateStep(t,mode);
   assert(!('ownerAction' in await read()));
   assert.equal((await api('askCode',request)).status,200);
   const result=await read();
   assert.equal(result.status,'running');
   for(const value of [host,request.lease,request.run,request.packet,request.challenge,watch.binding,watch.id])
     assert(!JSON.stringify(result).includes(value));
   if(mode==='manual'){
     assert.equal(result.ownerAction,'private_authenticator_form');
     assert.equal(result.closesAt,new Date(request.end).toISOString());
     const url=new URL(result.ownerUrl);
     assert.equal(url.protocol,'https:');assert.equal(url.hash,'#hosted');assert.equal(url.search,'');
     f.DB.prepare('UPDATE standby_checks SET prompt_end=? WHERE host=?').bind(Date.now()-5,host).run();
     const expired=await read();
     assert(!('ownerAction' in expired));assert(!('ownerUrl' in expired));
     assert.notEqual((await f.inbox(answer)).status,200);
   }else{
     assert(!('ownerAction' in result));assert(!('ownerUrl' in result));
   }
 }
});
test('one code cannot turn into a reusable-key grant or be authorized without cost and code permission',async t=>{
 const valid={code:true,codeMode:'manual'};
 for(const [extra,grant,change] of [[{}, {},valid],[v2,{code:false},valid],[v2,{}, {code:true}],[v2,{}, {...valid,code:false}],
     [v2,{}, {...valid,acceptCost:false}],[v2,{}, {...valid,codeMode:'other'}],[v2,{}, {...valid,expires:Date.now()+1800000}]]){
   const {f,arm}=await make(t,{extra,grant});
   assert.notEqual((await f.inbox({...arm,...change})).status,200);
 }
 const old=await make(t);old.arm.code=true;
 const receipt=await old.claim();
 assert.notEqual((await old.api('askCode',{...receipt,challenge:unique(),end:Date.now()+30000,packet:packet()})).status,200);
});
test('stop, revocation, expiry, host loss and finish block verification delivery',async t=>{
 for(const how of ['stop','revoke','finish','expired','stale','close']){
   const {f,host,g,api,request,watch,answer,take,lease}=await privateStep(t,'manual');
   assert.equal((await api('askCode',request)).status,200);
   assert.equal((await f.inbox(answer)).status,200);
   if(how==='stop')await f.inbox({op:'standbyStop',run:lease.run});
   if(how==='revoke')await f.inbox({op:'revoke',id:g.id});
   if(how==='finish')await api('finish',{...lease,result:'review'});
   if(how==='close')await api('close');
   if(how==='expired')f.DB.prepare('UPDATE standby_checks SET prompt_end=? WHERE host=?').bind(Date.now()-1,host).run();
   if(how==='stale')f.DB.prepare('UPDATE standby_checks SET seen=? WHERE host=?').bind(Date.now()-121000,host).run();
   assert.equal((await api('takeCode',take)).status,403);
   assert.deepEqual(await(await f.inbox(watch)).json(),{status:'closed'});
   if(!['expired','stale'].includes(how))assert.equal(stored(f,host).answer_packet,null);
 }
});
const invite=(f,overrides={},user)=>f.rpc('request_hosted_signin',{task:'creator',platform:'instagram',...overrides},user);
async function linked(t){
 const o=await make(t,{extra:v2}),d=createDevice(o.f);
 assert.equal((await d.send('waiting',o.host)).status,200);
 assert.equal((await d.connect()).status,200);
 const result=await invite(o.f);
 assert.equal(result.status,'pending_owner');
 const data=await(await o.f.inbox({op:'permissions'})).json();
 const [{id:request}]=data.hostedRequests;
 assert(!JSON.stringify(data).includes(result.id));
 assert.equal(result.reference,request.slice(0,8).toUpperCase());
 Object.assign(o.arm,{device:d.device,request,shareStatus:true,immediate:true,code:true,codeMode:'saved'});
 return {...o,d,result,request};
}
test('agent asks once, owner starts one separate run, receipt reads status only and can be revoked',async t=>{
 const {f,arm,api,host,result,request,read,args}=await linked(t);
 assert.equal(result.runCreated,false);
 assert.equal(result.authorized,false);
 assert.equal((await f.read(result.id)).status,'pending_owner');
 assert.notEqual((await f.read(result.id,'else')).status,'pending_owner');
 assert.equal((await invite(f)).status,'not_requested');
 assert.equal(stored(f,host).state,'waiting');
 assert.deepEqual(await(await api('poll')).json(),{state:'waiting'});
 for(const wrong of [{request:result.id},{request:unique()},{device:unique()},{shareStatus:false},{acceptCost:false},
     {immediate:false},{allowStop:true},{expires:Date.now()+3600000},{binding:unique()},{id:unique()}])
   assert.notEqual((await f.inbox({...arm,...wrong})).status,200);
 assert.equal(stored(f,host).state,'waiting');
 assert.equal((await f.inbox(arm)).status,200);
 assert.equal((await f.inbox(arm)).status,409);
 assert.equal((await read()).status,'unavailable');
 assert.equal((await f.rpc('start_hosted_check',{...args,trigger:result.id})).status,'unavailable');
 assert.equal(stored(f,host).trigger_hash,null);
 assert.equal((await f.read(result.id)).state,'queued');
 const claim=await(await api('poll')).json();
 assert.equal(claim.state,'claimed');
 assert.equal((await f.read(result.id)).state,'running');
 assert.equal((await api('finish',{run:arm.run,lease:claim.lease,result:'observed'})).status,200);
 const status=await f.read(result.id);
 assert.equal(status.status,'hosted_report');assert.equal(status.readOnly,true);
 assert.equal(status.browser,'separate_agents_api');assert.equal(status.result,'observed');
 for(const v of [result.id,arm.request,host,arm.binding,arm.ticket,arm.run,arm.device,claim.lease])assert(!JSON.stringify(status).includes(v));
 assert.equal((await f.inbox({op:'stopReport',run:arm.run,nonce:request})).status,200);
 assert.notEqual((await f.read(result.id)).status,'hosted_report');
 assert.equal((await invite(f)).status,'not_requested');
});
test('no hosted invitation on hidden grants, missing identity, unlinked or setup-only hosts and invalid scope',async t=>{
 const f=reviewFixture(t);
 assert.equal((await invite(f)).status,'not_requested');
 for(const bad of [{task:'signins'},{task:'threads_reader'},{platform:'other'},{account:'x'},{acceptCost:true},{code:'123456'},{signal:'login'}])
   assert((await invite(f,bad)).failed);
 const d=createDevice(f);
 await d.send('available');await d.connect();
 assert.equal((await invite(f)).status,'not_requested');
 await f.grant({pairing:true});
 await d.send('link_only');
 assert.equal((await invite(f)).status,'not_requested');
 await d.send('available');
 assert.equal((await invite(f,{},'someone-else')).status,'not_requested');
 assert((await invite(f,{},'')).failed);
 const requests=await Promise.all([invite(f),invite(f)]);
 assert.equal(requests.filter(r=>r.status==='pending_owner').length,1);
 assert.equal((await f.list()).length,0);
});
test('decline, expiry, revoke and unlink prevent arming or reusing an invitation',async t=>{
 for(const how of ['decline','expiry','revoke','unlink']){
   const {f,g,d,arm,request,result,host}=await linked(t);
   if(how==='decline')assert.equal((await f.inbox({op:'declineHosted',id:request})).status,200);
   if(how==='expiry')f.DB.prepare('UPDATE hosted_requests SET expires=created+1 WHERE id=?').bind(request).run();
   if(how==='revoke')await f.inbox({op:'revoke',id:g.id});
   if(how==='unlink')await d.forget();
   assert.notEqual((await f.inbox(arm)).status,200);
   assert.notEqual((await f.read(result.id)).status,'pending_owner');
   assert.equal(stored(f,host).state,'waiting');
 }
});
