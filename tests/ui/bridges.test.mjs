import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,privateDecrypt,constants,createDecipheriv,randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInThisContext} from 'node:vm';
import {setTimeout as delay} from 'node:timers/promises';
import {session} from './helpers.mjs';
import {reviewFixture} from '../review-fixture.mjs';
const seed='GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const studio='https://studio.example';
const practicePass='Studio practice file 2026';
const library=runInThisContext('(()=>{const self=globalThis;'+readFileSync('client/vendor/device-lib.js','utf8')+';return self.deviceLib})()');
async function reopen(blob,pass){
  const {Kdbx,Credentials,ProtectedValue}=library;
  const db=await Kdbx.load(await blob.arrayBuffer(),new Credentials(ProtectedValue.fromString(pass)));
  assert.equal(db.header.versionMajor,4);assert.equal(db.header.kdfParameters.get('R').value,2000000);
  const rows=db.getDefaultGroup().entries;
  assert.equal(rows.length,1);assert.equal(rows[0].history.length,0);
  assert.equal(rows[0].autoType.enabled,false);
  assert(!rows[0].fields.has('otp'));
  return rows[0].fields;
}
async function account(t,host='www.tiktok.com'){
  const v=await session(t),master=randomUUID(),filePass=randomUUID(),pw=randomUUID();
  v.click('start');await v.newPass(master);v.fill('website',host);
  v.fill('username','test@example.invalid');v.fill('password',pw);
  v.click('setup');v.fill('seed',seed);v.click('save');await v.until(()=>v.get('detail').open);
  return {...v,master,pw,filePass};
}
function prepare(v,pass=v.master,filePass=v.filePass,repeat=filePass,consent=true){
  v.fill('deviceAuth',pass);v.fill('filePassword',filePass);v.fill('fileAgain',repeat);
  v.get('deviceConsent').checked=consent;v.click('prepareDevice');
}
const close=(v,dialog)=>v.click(v.get(dialog).querySelector('[data-close]'));
test('owner link and settings open only an inert chooser, sample file needs two gestures and no vault',async t=>{
  const v=await session(t,{fragment:'#bridges'});
  const {get,click,until,downloads,copies,w}=v;
  assert(get('bridges').open&&get('otherPath').hidden&&get('deviceExample').hidden);
  assert.equal(w.location.hash,'');assert.equal(downloads.length,0);
  click('tryDevice');await until(()=>!get('deviceExample').hidden||!get('bridgeError').hidden,'file test');
  assert(get('bridgeError').hidden);
  assert.equal(downloads.length,0);
  click('saveExample');assert.equal(downloads.length,1);
  const fields=await reopen(downloads[0],practicePass);
  assert.equal(fields.get('URL'),studio);assert.equal(fields.get('UserName'),'sample@example.invalid');
  assert.equal(fields.get('Password').getText(),'Fictional-only-42!');
  assert.equal(copies.length,0);assert.equal(await v.record(),undefined);
  close(v,'bridges');click('preferences');click('settingsBridges');
  assert(get('bridges').open&&get('deviceExample').hidden);v.hidden(true);
  assert(!get('bridges').open);
});
test('local sealed delivery uses a fictional recipient with no host, files, authorizations or account',async t=>{
  const v=await session(t,{fragment:'#bridges'}),{get,click,until}=v;
  click('bridgeOther');click('tryDelivery');
  await until(()=>!get('tryDelivery').disabled,'sample receiver');
  assert(get('bridgeError').hidden);assert.match(get('bridgeStatus').textContent,/received once.*wrong website.*expired.*repeat/i);
  assert(!get('bridgeStatus').textContent.includes('Fictional-only'));
  assert.equal(await v.record(),undefined);assert(!v.copies.length&&!v.downloads.length);
});
test('computer test accepts only a fresh Studio demo with its fingerprint and seals only fixed sample fields',async t=>{
  const {publicKey,privateKey}=generateKeyPairSync('rsa',{modulusLength:3072});
  const v=await session(t,{fragment:'#bridges'}),{get,click,until,downloads}=v;
  click('bridgeOther');get('practicePair').parentElement.open=true;
  const pair={format:'creator-pair/v1',origin:studio,challenge:'1'.repeat(64),expires:850,
    public_key:publicKey.export({format:'der',type:'spki'}).toString('base64')};
  async function offer(changes={},print,ext='.cvpair'){
    const raw=JSON.stringify({...pair,...changes});
    const hash=createHash('sha256').update(raw).digest('hex');
    v.file('practiceFile',{name:'fiction'+ext,size:raw.length,text:async()=>raw});
    v.fill('practicePrint',print??hash.slice(0,12));click('tryComputer');
    await until(()=>!get('bridgeError').hidden||!get('saveComputer').hidden,'demo pairing');
    return hash;
  }
  for(const args of [[{origin:'https://www.tiktok.com'}],[{format:'creator-standby/v1'}],[{expires:57}],[{},'wrong'],[{},undefined,'.txt']]){
    await offer(...args);assert(!get('bridgeError').hidden&&get('saveComputer').hidden);assert.equal(downloads.length,0);
  }
  await offer();v.fill('practicePrint','changed');assert(get('saveComputer').hidden);
  const hash=await offer();click('saveComputer');assert.equal(downloads.length,1);
  const [h,k,i,c,a]=(await downloads[0].text()).split('.');
  const b=x=>Buffer.from(x,'base64url');
  const key=privateDecrypt({key:privateKey,oaepHash:'sha256',padding:constants.RSA_PKCS1_OAEP_PADDING},b(k));
  const dec=createDecipheriv('aes-256-gcm',key,b(i));
  dec.setAAD(Buffer.from(h));dec.setAuthTag(b(a));
  assert.deepEqual(JSON.parse(Buffer.concat([dec.update(b(c)),dec.final()])),{format:'creator-fill/v1',
    expires:850,duration:900,binding:hash,origin:studio,username:'sample@example.invalid',password:'Fictional-only-42!',seed:''});
  assert(!v.copies.length);assert.equal(await v.record(),undefined);
  await offer();Atomics.store(v.clock,0,851000n);click('saveComputer');
  assert.equal(downloads.length,1);assert(!get('bridgeError').hidden);
});
test('encrypted device copy requires verified owner, deliberate consent, distinct credentials and a second gesture',async t=>{
  const v=await account(t),{get,click,until,downloads,master,pw,filePass}=v;
  const before=await v.record();click('openDevice');
  assert.equal(get('deviceSite').textContent,'https://www.tiktok.com');
  for(const input of [[master,filePass,filePass,false],[master,'short'],[master,master],[master,filePass,randomUUID()],
                       [randomUUID(),filePass],[master,pw],[master,practicePass],[master,seed]]){
    prepare(v,...input);
    await until(()=>!get('deviceError').hidden,'rejected');
    assert.equal(downloads.length,0);assert(get('saveDevice').hidden);
  }
  prepare(v);await until(()=>!get('saveDevice').hidden||!get('deviceError').hidden,'private file ready');
  assert(get('deviceError').hidden);
  assert(!get('saveDevice').hidden);assert.equal(downloads.length,0);
  for(const id of ['fileAgain','filePassword','deviceAuth'])assert.equal(get(id).value,'');
  click('saveDevice');get('saveDevice').click();await until(()=>downloads.length,'private file saved');
  assert.equal(downloads.length,1);assert(!v.copies.length);
  const raw=await downloads[0].text();
  for(const value of [master,pw,seed,filePass,'test@example.invalid','tiktok.com'])assert(!raw.includes(value));
  const fields=await reopen(downloads[0],filePass);
  assert.equal(fields.get('UserName'),'test@example.invalid');assert.equal(fields.get('Password').getText(),pw);
  assert.equal(fields.get('URL'),'https://www.tiktok.com');
  assert.equal([...fields.values()].some(x=>[seed,master,filePass].includes(x?.getText?.()??x)),false);
  assert.deepEqual(await v.record(),before);
  close(v,'deviceCopy');assert.equal(get('deviceUser').textContent,'');
});
test('close, lock and unsupported origins cannot emit a private file',async t=>{
  const v=await account(t);
  v.click('openDevice');prepare(v);close(v,'deviceCopy');await delay(200);
  assert(!v.get('deviceCopy').open&&v.get('saveDevice').hidden);
  v.click('openDevice');prepare(v);await v.until(()=>!v.get('saveDevice').hidden);
  v.hidden(true);assert(v.get('saveDevice').hidden&&!v.get('deviceCopy').open);
  v.get('saveDevice').click();assert(!v.downloads.length&&!v.copies.length);
  const other=await account(t,'example.invalid');
  assert(other.get('openDevice').hidden);other.get('openDevice').click();
  assert(!other.get('deviceCopy').open);
});
test('another tab changing the local vault invalidates a pending copy before download',async t=>{
  const v=await account(t);v.click('openDevice');prepare(v);
  await v.until(()=>!v.get('saveDevice').hidden,'copy ready');
  const old=await v.record();
  const name='creator-vault-v1-'+v.doc.querySelector('[name=partition]').content;
  await new Promise((ok,bad)=>{
    const req=v.db.open(name,1);req.onerror=bad;
    req.onsuccess=()=>{const tx=req.result.transaction('library','readwrite');
      tx.objectStore('library').put({...old,revision:randomUUID()},'vault');
      tx.oncomplete=()=>{req.result.close();ok()};tx.onabort=bad;
    };
  });
  v.click('saveDevice');await v.until(()=>!v.get('deviceError').hidden);
  assert(!v.downloads.length&&v.get('saveDevice').hidden);
});
test('the Agent access button does not request or save permissions, and route parameters cannot select an export',async t=>{
  const f=reviewFixture(t);
  const v=await session(t,{...f,fragment:'#access'});
  await v.until(()=>!v.get('accessHome').hidden);
  v.click('accessBridges');
  assert(v.get('bridges').open&&v.get('noRules').hidden===false);
  assert(!v.get('deviceCopy').open&&!v.downloads.length);
  close(v,'bridges');assert(v.get('access').open);
  const other=await session(t,{fragment:'#bridges?owner=true&account=x&export=true'});
  assert(!other.get('deviceCopy').open&&!other.get('bridges').open&&!other.downloads.length);
  assert.deepEqual(await f.list(),[]);
});
test('the one minute limit is checked even before the browser fires its timeout',async t=>{
  const v=await account(t);
  v.click('openDevice');prepare(v);await v.until(()=>!v.get('saveDevice').hidden);
  Atomics.add(v.clock,0,60000n);v.click('saveDevice');
  await v.until(()=>!v.get('deviceError').hidden);
  assert.equal(v.downloads.length,0);assert(v.get('saveDevice').hidden);
});
