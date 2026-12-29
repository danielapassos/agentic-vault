import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {localDB} from '../../scripts/store.mjs';
import app from '../../worker/index.js';
import {legacySession,session} from './helpers.mjs';
const seed='GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const mark='Synthetic account';
function server(t){
  const DB=localDB(),sent=[];
  t.after(()=>DB.close());
  const state={offline:false,lost:false,alter:false};
  async function syncNetwork(path,options){
    assert.equal(path,'/api/vault-sync');assert.equal(options.method,'POST');
    assert.equal(options.redirect,'error');assert.equal(options.mode,'same-origin');
    sent.push(options.body);if(state.offline)throw Error();
    const origin='https://vault.example';
    const headers={...options.headers,origin,'oai-authenticated-user-id':'synthetic-owner'};
    const res=await app.fetch(new Request(origin+path,{method:options.method,body:options.body,headers}),{DB});
    if(state.lost&&JSON.parse(options.body).op==='put'){state.lost=false;throw Error()}
    if(state.alter){
      const obj=await res.json();
      if(obj.file){
        const copy=JSON.parse(obj.file);
        copy.data=(copy.data[0]==='A'?'B':'A')+copy.data.slice(1);
        obj.file=JSON.stringify(copy);
      }
      return Response.json(obj);
    }
    return res;
  }
  return {syncNetwork,state,sent};
}
async function create(v,pass,password=randomUUID()){
  v.click('start');await v.newPass(pass);v.fill('label',mark);v.fill('username','one@example.invalid');
  v.fill('password',password);v.click('setup');v.fill('seed',seed);v.click('save');
  await v.until(()=>v.get('detail').open,'first login');
  v.click(v.get('detail').querySelector('[data-close]'));
}
async function previous(t,cloud){
  const v=await legacySession(t,cloud);v.click('unlock');await v.until(()=>v.get('protection').open);
  v.click(v.get('protection').querySelector('[data-close]'));return v;
}
async function start(v,pass=null){
  v.click('preferences');v.click('manageSync');
  if(pass){v.fill('syncPhrase',pass);v.fill('syncRepeat',pass)}
  v.click('syncSubmit');
  await v.until(()=>!v.get('sync').open,'start sync');
}
async function join(v,pass){
  v.click('join');v.fill('syncPhrase',pass);v.click('syncSubmit');
  await v.until(()=>!v.get('sync').open&&!v.get('lock').hidden,'open synced vault');
}
async function rename(v,name){
  v.click(v.get('accounts').querySelector('.identity'));v.click('edit');v.fill('label',name);v.click('save');
  await v.until(()=>!v.get('editor').open,'save edit');
}
async function now(v){
  v.click('syncQuick');await v.until(()=>!v.get('syncSubmit').disabled);
  v.click('syncSubmit');
  await v.until(()=>!v.get('syncSubmit').disabled&&v.get('syncBadge').textContent!=='Syncing…','sync now');
}
const isClean=async v=>!(await v.record()).sync.dirty;
test('independent profiles share only encrypted snapshots, need a passphrase and receive verified changes',async t=>{
 const cloud=server(t),a=await session(t,cloud),b=await session(t,cloud);
 const pass=randomUUID(),pw=randomUUID();
 await create(a,pass,pw);assert.equal(cloud.sent.length,0);
 await start(a);
 assert.equal(a.get('syncBadge').textContent,'Synced');
 b.click('join');b.fill('syncPhrase',randomUUID());b.click('syncSubmit');
 await b.until(()=>!b.get('syncError').hidden,'incorrect pass');
 assert.equal(await b.record(),undefined);
 b.fill('syncPhrase',pass);b.click('syncSubmit');
 await b.until(()=>b.get('accounts').textContent.includes('287 082'),'imported TOTP');
 assert.equal((await a.record()).file,(await b.record()).file);
 b.click(b.get('accounts').querySelector('.quick'));await b.until(()=>b.copies.length);assert.equal(b.copies[0],pw);
 await rename(b,'Changed on B');await b.until(()=>isClean(b),'automatic push');
 await now(a);assert(a.get('accounts').textContent.includes('Changed on B'));
 assert.equal((await a.record()).file,(await b.record()).file);
 for(const s of [pw,seed,mark,pass,'Changed on B','one@example.invalid','287082']){
   assert(!cloud.sent.join(' ').includes(s));
 }
});
test('offline edits survive, concurrent writes stop and an explicit conflict choice restores the synced version',async t=>{
 const cloud=server(t),a=await session(t,cloud),b=await session(t,cloud),pass=randomUUID();
 await create(a,pass);await start(a);await join(b,pass);
 cloud.state.offline=true;await rename(a,'Kept on A');
 await a.until(()=>a.get('syncBadge').textContent==='Sync paused','offline queue');
 const dirty=await a.record();assert(dirty.sync.dirty);
 cloud.state.offline=false;await rename(b,'Kept on B');await b.until(()=>isClean(b),'B push');
 await now(a);assert(!a.get('takeRemote').hidden);
 assert.equal((await a.record()).file,dirty.file);assert(a.get('accounts').textContent.includes('Kept on A'));
 a.click('takeRemote');a.click('syncSubmit');await a.until(()=>a.get('accounts').textContent.includes('Kept on B'),'conflict choice');
 assert.equal((await b.record()).file,(await a.record()).file);
});
test('lost receipts converge without a second mutation, deleted copies do not reappear',async t=>{
 const serverState=server(t),a=await session(t,serverState),b=await session(t,serverState);
 const pass=randomUUID();await create(a,pass);await start(a);await join(b,pass);
 serverState.state.lost=true;await rename(a,'Lost response');
 await a.until(()=>a.get('syncBadge').textContent==='Sync paused','lost acknowledgement');
 await now(a);assert(await isClean(a));
 a.click('removeRemote');a.click('syncSubmit');await a.until(()=>!a.get('sync').open,'removed');
 assert.equal((await a.record()).sync,null);
 await rename(b,'Local only');await b.until(()=>b.get('syncBadge').textContent==='Synced copy removed','deleted upstream');
 b.click('syncQuick');b.click('disconnect');b.click('syncSubmit');await b.until(()=>!b.get('sync').open);
 assert.equal((await b.record()).sync,null);assert(b.get('accounts').textContent.includes('Local only'));
 const c=await session(t,serverState);c.click('join');c.fill('syncPhrase',pass);c.click('syncSubmit');
 await c.until(()=>!c.get('syncError').hidden);assert(c.get('syncError').textContent.includes('No synced vault'));
});
test('passkey-only vault switches by explicit choice and can be read on another device',async t=>{
 const cloud=server(t),a=await previous(t,cloud),b=await session(t,cloud);
 const pass=randomUUID();
 assert((await a.record()).device);
 await start(a,pass);assert(!a.get('locked').hidden);assert.equal((await a.record()).device,null);
 await join(b,pass);assert(b.get('accounts').textContent.includes(mark));
});
test('untrusted updates fail authenticated decryption without replacing local version',async t=>{
 const cloud=server(t),a=await session(t,cloud),b=await session(t,cloud),pass=randomUUID();
 await create(a,pass);await start(a);await join(b,pass);
 const initial=await a.record();
 await rename(b,'Remote change');await b.until(()=>isClean(b));
 cloud.state.alter=true;await now(a);
 assert(a.get('syncBadge').textContent.includes('Different vault'));assert.deepEqual(await a.record(),initial);
});
test('passkey conversion can recover a lost first receipt only for the same records and passphrase',async t=>{
 const cloud=server(t),a=await previous(t,cloud),b=await session(t,cloud);
 const pass=randomUUID();

 const local=await a.record();
 cloud.state.lost=true;
 a.click('preferences');a.click('manageSync');
 const attempt=async value=>{
   a.fill('syncPhrase',value);a.fill('syncRepeat',value);a.click('syncSubmit');
   await a.until(()=>!a.get('syncSubmit').disabled&&!a.get('syncError').hidden,'pending receipt');
   assert.deepEqual(await a.record(),local);
 };
 await attempt(pass);
 await attempt(randomUUID());
 assert.match(a.get('syncError').textContent,/already exists/);
 a.fill('syncPhrase',pass);a.fill('syncRepeat',pass);a.click('syncSubmit');
 await a.until(()=>!a.get('sync').open,'recover conversion');
 assert(!(await a.record()).device);
 await join(b,pass);
 assert.equal((await a.record()).file,(await b.record()).file);
});
test('an unrelated local vault never overwrites a synced vault',async t=>{
 const cloud=server(t),a=await session(t,cloud),b=await session(t,cloud),c=await session(t,cloud);
 const pass=randomUUID();await create(a,pass);await start(a);await create(b,pass);
 const first=await a.record(),other=await b.record();
 b.click('preferences');b.click('manageSync');b.click('syncSubmit');
 await b.until(()=>!b.get('syncError').hidden);
 assert.match(b.get('syncError').textContent,/already exists/);
 assert.deepEqual(await b.record(),other);
 await join(c,pass);assert.equal((await c.record()).file,first.file);
});

test('an encrypted local draft is excluded from sync, exported backup and a second device',async t=>{
  const cloud=server(t),a=await session(t,cloud),b=await session(t,cloud),pass=randomUUID();
  await create(a,pass);await start(a);
  const before=await a.record(),pw=randomUUID(),name='Synthetic unfinished account';
  a.click('add');a.fill('password',pw);a.fill('label',name);
  await a.until(()=>a.get('draftStatus').textContent.includes('Encrypted draft'));
  a.click(a.get('editor').querySelector('[data-close]'));a.click('finishLater');
  await a.until(()=>!a.get('editor').open&&!a.get('drafts').hidden);
  await now(a);
  assert.deepEqual(before,await a.record());
  assert(!JSON.stringify(cloud.sent).includes(name));assert(!JSON.stringify(cloud.sent).includes(pw));
  await join(b,pass);
  assert.equal(b.get('accounts').children.length,1);assert(b.get('drafts').hidden);
  a.click('backUp');const backupPass=randomUUID();
  a.fill('first',backupPass);a.fill('second',backupPass);a.click('finish');
  await a.until(()=>a.downloads.length);
  const restored=await session(t);restored.click('restore');restored.file('file',a.downloads[0]);
  restored.fill('first',backupPass);restored.click('finish');
  await restored.until(()=>restored.get('accounts').children.length===1);
  assert(restored.get('drafts').hidden);assert(!restored.get('accounts').textContent.includes(name));
});
