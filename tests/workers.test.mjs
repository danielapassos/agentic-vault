import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,existsSync} from 'node:fs';
import {Worker,MessageChannel} from 'node:worker_threads';
import {createHmac,randomUUID} from 'node:crypto';
const base=existsSync('src/broker.js')?'src/':'client/';
function source(name){return readFileSync(base+name+'.js','utf8')}
// Exercise the actual worker sources with a deterministic test-only clock and real transferable ports.
function make(t,name,clock){
 const js=`
 const {parentPort,workerData}=require('node:worker_threads');
 globalThis.self=globalThis;
 const clock=new Int32Array(workerData);
 const fixed=1800000000000;
 Date.now=()=>fixed+Atomics.load(clock,0);
 Object.defineProperty(globalThis,'performance',{value:{now:()=>Atomics.load(clock,1)}});
 globalThis.postMessage=data=>parentPort.postMessage(data);
 parentPort.on('message',({data,port})=>self.onmessage?.({data,ports:port?[port]:[]}));
 `+source('common')+'\n'+source(name);
 const worker=new Worker(js,{eval:true,workerData:clock.buffer});
 const inbox=[],waiters=[];
 let failed;
 worker.on('error',e=>{failed=e;for(const p of waiters.splice(0))p.reject(e)});
 worker.on('message',d=>{if(waiters.length)waiters.shift().resolve(d);else inbox.push(d)});
 t.after(()=>worker.terminate());
 const receive=async()=>{
  if(failed)throw failed;
  if(inbox.length)return inbox.shift();
  return new Promise((resolve,reject)=>{
   const timeout=setTimeout(()=>reject(Error('Worker timed out: '+name)),3000);
   waiters.push({resolve:v=>{clearTimeout(timeout);resolve(v)},reject:e=>{clearTimeout(timeout);reject(e)}});
  });
 };
 const send=(data,port)=>worker.postMessage({data,port},port?[port]:[]);
 return {send,receive,rpc:(data,port)=>{send(data,port);return receive()}};
}
const fixed=1800000000000;
function timer(){
 const time=new Int32Array(new SharedArrayBuffer(8));
 const advance=(ms,mono=ms)=>{Atomics.add(time,0,ms);Atomics.add(time,1,mono)};
 return {time,advance};
}
async function arrange(t){
 const {time,advance}=timer(),b=make(t,'broker',time),p=make(t,'provider',time);
 const {port1,port2}=new MessageChannel();
 p.send({op:'init'},port1);assert.equal((await b.rpc({op:'boot'},port2)).status,'ready');
 const request=(mode='normal',extra={})=>b.rpc({op:'request',task:'creator',mode,...extra});
 const allow=(r,scope='once')=>b.rpc({op:'allow',id:r.id,scope});
 const tick=ms=>{advance(ms);return b.rpc({op:'tick'})};
 return {...b,request,allow,tick,advance};
}
test('password and code stay out of replies, test session can be reused and revoked',async t=>{
 const x=await arrange(t);
 const job=await x.request();assert.equal(job.status,'approval');assert.equal(job.route,'totp');
 const result=await x.allow(job);assert.equal(result.status,'verified');
 assert.equal(result.logins,1);assert.equal(result.checks,1);
 assert.doesNotMatch(JSON.stringify(result),/password|code|secret|seed|nonce|token/i);
 const second=await x.request();assert.equal(second.route,'session');
 const done=await x.allow(second);assert.equal(done.logins,1);assert.equal(done.checks,2);
 assert.equal((await x.rpc({op:'revoke'})).status,'revoked');
 assert.equal((await x.request()).route,'totp');
});
test('a timed grant is restricted to one task and three reads',async t=>{
 const x=await arrange(t);
 const r=await x.allow(await x.request(),'window');assert.equal(r.grants.creator.uses,2);
 const other=await x.request('normal',{task:'trends'});assert.equal(other.status,'approval');
 await x.rpc({op:'deny',id:other.id});
 assert.equal((await x.request()).grants.creator.uses,1);
 const last=await x.request();assert.equal(last.status,'verified');assert.deepEqual(last.grants,{});
 assert.equal((await x.request()).status,'approval');
});
test('timed permission expires after 15 minutes',async t=>{
 const x=await arrange(t);await x.allow(await x.request(),'window');x.advance(900001);
 const r=await x.request();assert.equal(r.status,'approval');assert.deepEqual(r.grants,{});
});
test('tool calls cannot use a manual grant, change a scenario, or extend their original deadline',async t=>{
 const x=await arrange(t);
 await x.allow(await x.request(),'window');
 const input={source:'bridge',deadline:fixed+11000};
 assert.equal((await x.request('normal',{source:'bridge'})).status,'expired');
 assert.equal((await x.request('lost',input)).status,'refused');
 const job=await x.request('normal',input);assert.equal(job.status,'approval');assert.equal(job.expires,input.deadline);
 x.send({op:'allow',id:job.id,scope:'window'});
 const expired=await x.tick(11001);assert.equal(expired.status,'expired');assert.equal(expired.checks,1);
 assert.equal((await x.request('normal',input)).status,'expired');
 const web=await x.request('normal',{source:'web'});assert.equal(web.status,'approval');
 assert.equal((await x.allow(web)).grants.creator.uses,2);
});
test('a duplicate, foreign account, or device prompt cannot initiate another login',async t=>{
 const x=await arrange(t);
 const r=await x.request('wrong');assert.equal(r.status,'refused');assert.equal(r.logins,0);
 assert.equal((await x.request('normal',{id:r.id})).status,'repeat');
 const other=await x.request('step');assert.equal(other.status,'device');assert.equal(other.logins,0);
});
test('disconnect preserves original deadline and request identity',async t=>{
 const x=await arrange(t);const r=await x.request('disconnect');assert.equal(r.status,'offline');
 x.advance(36000);
 const retry=await x.rpc({op:'recover',id:r.id});assert.equal(retry.expires,r.expires);assert.equal(retry.status,'approval');
 assert.equal((await x.allow(retry)).logins,1);
});
test('a lost reply pauses new checks, then reconciles without a second submission',async t=>{
 const x=await arrange(t);const r=await x.allow(await x.request('lost'));
 assert.equal(r.status,'unknown');assert.equal((await x.request()).status,'held');
 const proof=await x.rpc({op:'reconcile'});assert.equal(proof.id,r.id);
 assert.equal(proof.status,'reconciled');assert.equal(proof.logins,1);assert.equal(proof.checks,1);
});
test('no duplicate TOTP in the same interval and no submission with too little time left',async t=>{
 const x=await arrange(t);await x.allow(await x.request());
 const other=await x.allow(await x.request('fresh'));assert.equal(other.status,'waiting');
 const later=await x.tick(30060);assert.equal(later.status,'verified');assert.equal(later.logins,2);
 const late=await x.request('normal',{source:'bridge',deadline:fixed+34000});
 const expired=await x.allow(late);assert.equal(expired.status,'expired');assert.equal(expired.checks,2);
});
test('changes to the clock cancel approvals',async t=>{
 const x=await arrange(t);const job=await x.request();x.advance(6000,0);
 assert.equal((await x.allow(job)).status,'clock');
});
test('code generator matches public examples and independent HMAC',async()=>{
 const {totp,readSeed}=Function(source('common')+';return {totp,readSeed}')();
 const key=readSeed('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
 for(const [at,expect] of [[59,'287082'],[1111111109,'081804'],[1111111111,'050471'],[1234567890,'005924'],[2000000000,'279037'],[20000000000,'353130']]){
   const bytes=Buffer.alloc(8);bytes.writeBigUInt64BE(BigInt(Math.floor(at/30)));
   const mac=createHmac('sha1',key).update(bytes).digest();
   const standard=((mac.readUInt32BE(mac[19]&15)&0x7fffffff)%1000000).toString().padStart(6,'0');
   assert.equal(await totp(key,at),expect);assert.equal(standard,expect);
 }
 for(const invalid of ['1234 5678','not-a-key','0123456789012345','A'.repeat(17),'A'.repeat(129)])assert.throws(()=>readSeed(invalid));
});
