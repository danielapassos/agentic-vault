import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {localDB} from '../scripts/store.mjs';
import app from '../worker/index.js';
const origin='https://vault.example';
const random=n=>randomBytes(n).toString('base64');
const file=(salt=random(16),length=90)=>JSON.stringify({format:'creator-vault/v1',salt,iv:random(12),data:random(length)});
function channel(t){
  const DB=localDB();t.after(()=>DB.close());
  return async (body,change={})=>{
    const headers={origin,'content-type':'application/json','x-creator-sync':'1','oai-authenticated-user-id':'owner',...change};
    const res=await app.fetch(new Request(origin+'/api/vault-sync',{method:'POST',headers,body:JSON.stringify(body)}),{DB});
    assert.equal(res.headers.get('cache-control'),'no-store');
    return {status:res.status,...await res.json()};
  };
}
test('only owner-scoped same-origin requests with a sealed envelope reach storage',async t=>{
 const send=channel(t),read={op:'read',base:null},put={op:'put',base:null,file:file()};
 for(const change of [{origin:'https://elsewhere.example'},{'x-creator-sync':'0'},{'oai-authenticated-user-id':''},{'sec-fetch-site':'same-site'}]){
   assert.equal((await send(read,change)).status,403);assert.equal((await send(put,change)).status,403);
 }
 for(const input of [null,{},[],{...put,plain:'no'},{...put,file:'plain'}, {...put,base:4},
   {...put,file:JSON.stringify({...JSON.parse(put.file),extra:'no'})},{...put,file:file('abc')},
   {op:'remove',base:null},{op:'read',base:null,file:'no'}]){
   assert.equal((await send(input)).status,400);
 }
 assert((await send(read)).missing);
 const a=await send(put);assert(a.revision);
 assert((await send(read,{'oai-authenticated-user-id':'another'})).missing);
 const b=await send(read);assert.equal(b.file,put.file);
 assert.equal((await send({...read,base:a.revision})).file,undefined);
});
test('competing devices, acknowledgement loss, changed salts and deletion use atomic compare-and-swap',async t=>{
 const send=channel(t),salt=random(16),first={op:'put',base:null,file:file(salt)};
 const a=await send(first);
 assert.deepEqual(await send(first),a);
 assert.equal((await send({...first,file:file(salt)})).status,409);
 const second={...first,base:a.revision,file:file(salt)};
 assert.equal((await send({...second,file:file()})).status,409);
 const writes=[second,{...second,file:file(salt)}];
 const results=await Promise.all(writes.map(x=>send(x)));
 assert.deepEqual(results.map(x=>x.status).sort(),[200,409]);
 const good=results.findIndex(x=>x.status===200),ack=results[good];
 assert.deepEqual(await send(writes[good]),ack);
 assert.equal((await send({op:'remove',base:a.revision})).status,409);
 assert.equal((await send({op:'read',base:null})).file,writes[good].file);
 assert((await send({op:'remove',base:ack.revision})).removed);
 assert((await send({...second,base:ack.revision})).missing);
 assert((await send({op:'read',base:null})).missing);
});
test('binary storage accepts a maximum v1 snapshot within D1 row limits',async t=>{
 const send=channel(t);
 const full=file(random(16),1800016);
 assert.equal((await send({op:'put',base:null,file:full})).status,200);
 assert.equal((await send({op:'read',base:null})).file,full);
 assert.equal((await send({op:'put',base:null,file:file(random(16),1800017)})).status,400);
});
test('the setup screen can check availability without returning a version, encrypted file, or another owner’s status',async t=>{
 const send=channel(t),probe={op:'exists',base:null};
 assert.deepEqual(await send(probe),{status:200,available:false});
 const a=await send({op:'put',base:null,file:file()});assert(a.revision);
 assert.deepEqual(await send(probe),{status:200,available:true});
 assert.deepEqual(await send(probe,{'oai-authenticated-user-id':'second-owner'}),{status:200,available:false});
 for(const change of [{origin:'https://elsewhere.example'},{'x-creator-sync':'0'},{'oai-authenticated-user-id':''},{'sec-fetch-site':'cross-site'}])
    assert.equal((await send(probe,change)).status,403);
 for(const bad of [{...probe,base:a.revision},{...probe,value:'no'}, {op:'exists'}])assert.equal((await send(bad)).status,400);
 assert.equal((await send({op:'read',base:null})).revision,a.revision);
 assert((await send({op:'remove',base:a.revision})).removed);
 assert.deepEqual(await send(probe),{status:200,available:false});
});
