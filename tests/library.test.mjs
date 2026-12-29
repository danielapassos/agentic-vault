import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash,randomUUID} from 'node:crypto';
import {Worker} from 'node:worker_threads';
import {once} from 'node:events';
import {Script} from 'node:vm';
import site from '../worker/index.js';
import {library} from '../scripts/library.mjs';

const origin='https://vault.example/';
async function visit(user){
  return site.fetch(new Request(origin,{headers:user?{'oai-authenticated-user-id':user}:{}}),{});
}
const sha=body=>createHash('sha256').update(body).digest('base64');
test('private library is actor scoped and permits only encrypted sync and fixed owner review calls without agent tools',async()=>{
  assert.equal((await visit()).status,403);
  const owner=randomUUID(),response=await visit(owner),page=await response.text();
  const headers=response.headers,csp=headers.get('content-security-policy');
  assert.equal(response.status,200);
  assert.equal(headers.get('cache-control'),'private, no-store');
  assert.equal(headers.get('referrer-policy'),'no-referrer');
  assert.equal(headers.get('x-frame-options'),'DENY');
  assert(csp.includes("connect-src https://vault.example/api/vault-sync https://vault.example/api/task-reviews;"));assert(csp.includes("form-action 'none'"));
  assert(!csp.includes('unsafe-'));assert(csp.includes("frame-ancestors 'none'"));
  assert(!/registerTool|modelContext|sendBeacon|XMLHttpRequest|localStorage|sessionStorage|innerHTML|document\.cookie|<script src|@import|\/api\/(?!vault-sync|task-reviews)/.test(page));
  assert.equal([...page.matchAll(/fetch\(/g)].length,2);
  assert(page.includes("fetch('/api/vault-sync'"));assert(page.includes("fetch('/api/task-reviews'"));
  assert.match(headers.get('permissions-policy'),/publickey-credentials-create=\(\)/);
  assert(!page.includes('credentials.create('));
  assert(!page.includes(owner));
  const partition=page.match(/name="partition" content="(.+?)"/)[1];
  assert.equal(partition,sha('creator-vault-library-v1:'+owner));
  assert.equal(page,library().page.replace('__VAULT_PARTITION__',()=>partition).replace('__SYNC_URL__',origin+'api/vault-sync '+origin+'api/task-reviews'));
  assert(!(await (await visit(randomUUID())).text()).includes(partition));
  const js=page.match(/<script>([\s\S]+)<\/script>/)[1];
  const css=page.match(/<style>([\s\S]+)<\/style>/)[1];
  new Script(js);
  assert(csp.includes('sha256-'+sha(js)));assert(csp.includes('sha256-'+sha(css)));
  const ids=[...page.split('<script>')[0].matchAll(/\sid="([^"]+)"/g)].map(m=>m[1]);
  assert.equal(ids.length,new Set(ids).size);
  for(const match of js.matchAll(/(?:\$|\bon|\btext|\bshow|\bmessage)\('([a-zA-Z0-9_-]+)'/g)){
    assert(ids.includes(match[1]),'Unknown UI control '+match[1]);
  }
  const agents=await (await site.fetch(new Request(origin+'agents'),{})).text();
  assert(!agents.includes('indexedDB'));assert(!agents.includes('creator-vault/v1'));
  assert(agents.includes('registerTool'));assert(agents.includes('href="/"'));
});
function vault(t){
  const src=['common','vault-worker'].map(n=>readFileSync('client/'+n+'.js','utf8')).join('\n');
  const time=new BigInt64Array(new SharedArrayBuffer(8));time[0]=59000n;
  const w=new Worker("const {parentPort,workerData}=require('node:worker_threads');"+
    "globalThis.self=globalThis;globalThis.postMessage=d=>parentPort.postMessage(d);"+
    "Date.now=()=>Number(Atomics.load(workerData,0));parentPort.on('message',data=>self.onmessage({data}));\n"+src,
    {eval:true,workerData:time});
  t.after(()=>w.terminate());
  return {time,async call(op,body={}){
    const reply=once(w,'message',{signal:AbortSignal.timeout(8000)});
    w.postMessage({op,...body});return (await reply)[0];
  }};
}
const sample=()=>({label:'Fictional Studio',username:'owner@example.invalid',password:randomUUID(),
 origin:'https://example.invalid',seed:'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'});
test('encrypted backup round trips, wrong key and tampering fail, password stays masked, RFC 6238 codes roll over',async t=>{
  const {time,call}=vault(t),input=sample(),pass=randomUUID();
  const {result}=await call('create',{input,pass});
  for(const s of [input.password,input.seed,pass])assert(!JSON.stringify(result).includes(s));
  for(const value of [input.username,input.label,input.origin])assert(!result.file.includes(value));
  const id=result.selected;
  assert.equal((await call('password',{id})).result.value,input.password);
  assert.deepEqual((await call('code',{id})).result,{value:'287082',expires:60000});
  time[0]=60000n;assert.equal((await call('code',{id})).result.value,'359152');
  const backupPass=randomUUID();
  const {file}=(await call('backup',{pass:backupPass})).result;
  assert.notEqual(file,result.file);
  const second=vault(t);
  assert.equal((await second.call('open',{pass,file})).error,true);
  const mutated=JSON.parse(file);mutated.data=(mutated.data[0]==='A'?'B':'A')+mutated.data.slice(1);
  assert.equal((await second.call('open',{pass:backupPass,file:JSON.stringify(mutated)})).error,true);
  const restored=await second.call('open',{pass:backupPass,file});
  assert.deepEqual(restored.result.items,result.items);
  assert.equal((await second.call('password',{id})).result.value,input.password);
  time[0]=360000n;
  assert.equal((await call('code',{id})).result.locked,true);
});
test('manual key and provisioning link are accepted, incompatible settings and recovery digits fail',async t=>{
  const {call}=vault(t);
  const input=sample(),secret=input.seed;
  const test=async seed=>(await call('validate',{input:{...input,seed}})).result.invalid;
  const prefix='otpauth://totp/Fixture?secret='+secret;
  assert.equal(await test(prefix+'&algorithm=sha1&digits=6&period=30&issuer=Fixture'),null);
  assert.equal(await test(secret.match(/.{4}/g).join(' ').toLowerCase()),null);
  for(const bad of ['123456','2345 6789','2345 2345 2345 2345',prefix+'&secret='+secret,
    prefix+'&period=60',prefix+'&algorithm=SHA256',prefix+'&digits=8',prefix+'&counter=3',
    prefix.replace('totp','hotp'),'https://example.invalid/foo','not a setup key']){
    assert.equal(await test(bad),'seed');
  }
  assert.equal((await call('validate',{input:{...input,password:'',seed:''}})).result.invalid,'empty');
});
test('editing preserves hidden fields, removal and deletion persist across reloads',async t=>{
  const {call}=vault(t),input=sample(),pass=randomUUID();
  const created=(await call('create',{input,pass})).result;
  const id=created.selected;
  const edit={...input,id,password:'',seed:'',username:'edited@example.invalid'};
  const changed=(await call('save',{input:edit})).result;
  assert.equal(changed.items[0].username,edit.username);
  assert.notEqual(JSON.parse(changed.file).iv,JSON.parse(created.file).iv);
  assert.equal((await call('password',{id})).result.value,input.password);
  assert.equal((await call('code',{id})).result.value,'287082');
  const cleared=(await call('save',{input:{...edit,clearCode:true}})).result;
  assert(!cleared.items[0].hasCode);assert(cleared.items[0].hasPassword);
  assert((await call('code',{id})).error);
  const deleted=(await call('delete',{id})).result;
  assert.deepEqual(deleted.items,[]);
  assert.deepEqual((await vault(t).call('open',{pass,file:deleted.file})).result.items,[]);
});
