import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {allow} from './permissions-helper.mjs';
import {session} from './helpers.mjs';
import {reviewFixture,standard} from '../review-fixture.mjs';
const one=v=>v.get('pendingRows').querySelector('button');
const open=async v=>{
 v.click('requestList');await v.until(()=>one(v),'load inbox');v.click(one(v));
};
test('an empty library or locked tab can see an inbox link but cannot approve a handoff',async t=>{
 const f=reviewFixture(t);await f.setup();const r=await f.request();
 const v=await session(t,{...f,fragment:'#requests'});
 await v.until(()=>one(v),'review inbox');
 assert(v.get('inbox').open&&v.get('pendingRows').textContent.includes(r.reference));
 v.click(one(v));assert(v.get('allowHandoff').disabled);assert(v.get('pairFromReview').hidden);
 assert(v.get('reviewMatch').disabled);
 assert.equal(await v.record(),undefined);
 assert.equal(v.copies.length,0);
});
test('a matched login and explicit confirmation allow a private handoff that can be withdrawn',async t=>{
 const f=reviewFixture(t),v=await session(t,f);
 await add(v,'instagram',randomUUID(),randomUUID());
 const permit=await allow(v,f),r=await f.request(permit.input);
 await open(v);assert(v.get('allowHandoff').disabled);
 assert(v.get('reviewApp').hidden);assert(v.get('requestAccount').textContent.includes('fictional@instagram.invalid'));
 v.click('reviewMatch');v.click('allowHandoff');
 await v.until(()=>!v.get('recentPanel').hidden);
 assert.equal((await f.read(r.id)).status,'handoff');
 assert(v.get('reviewBlank').hidden===false);
 v.get('recentPanel').open=true;v.click(v.get('recentRows').querySelector('button'));
 v.click('cancelHandoff');await v.until(()=>v.get('recentRows').textContent.includes('Withdrawn'));
 assert.equal((await f.read(r.id)).status,'cancelled');
});
test('reviewer can decline before unlocking, and a stale second browser cannot reopen a decision',async t=>{
 const f=reviewFixture(t);await f.setup();const r=await f.request(),a=await session(t,f),b=await session(t,f);
 await open(a);await open(b);
 a.click('declineReview');await a.until(()=>a.get('recentRows').textContent.includes('Declined'));
 b.click('declineReview');
 await b.until(()=>!b.get('inboxError').hidden);
 assert.equal((await f.read(r.id)).status,'declined');
 assert.equal(b.downloads.length,0);
 b.click('backInbox');await b.until(()=>!b.get('recentPanel').hidden);
 assert.equal(one(b),null);
});
test('request errors and hidden windows clear metadata instead of showing a false empty result',async t=>{
 const f=reviewFixture(t);await f.setup();const r=await f.request();
 let fail=true;
 const v=await session(t,{syncNetwork:async(...args)=>{if(fail)throw Error();return f.syncNetwork(...args)}});
 v.click('requestList');
 await v.until(()=>!v.get('inboxError').hidden);
 assert(v.get('reviewBlank').hidden);fail=false;v.click('refreshInbox');
 await v.until(()=>one(v));v.click(one(v));v.hidden(true);
 assert(!v.get('inbox').open);assert(!v.get('inbox').textContent.includes(r.reference));
});
const {publicKey}=generateKeyPairSync('rsa',{modulusLength:3072});
const raw=JSON.stringify({format:'creator-pair/v1',origin:'https://www.instagram.com',
 challenge:'a'.repeat(64),expires:900,public_key:publicKey.export({format:'der',type:'spki'}).toString('base64')});
async function add(v,site,secret,phrase){
 v.click(phrase?'start':'add');if(phrase)await v.newPass(phrase);v.fill('website','https://www.'+site+'.com');
 v.fill('username','fictional@'+site+'.invalid');v.fill('password',secret);v.click('save');
 await v.until(()=>!v.get('editor').open&&!v.get('lock').hidden);
}
async function choose(v,r){
 v.click(one(v));v.click('reviewMatch');v.get('reviewApp').open=true;
 const select=v.get('reviewEntry');
 assert.equal(select.options.length,2);assert(!select.textContent.includes('tiktok'));
 assert(v.get('pairFromReview').disabled);
 v.fill('reviewEntry',select.options[1].value);
 v.click('pairFromReview');assert(v.get('fill').open);
 assert(v.get('fillReview').textContent.includes(r.reference));
 v.file('pairFile',{name:'demo.cvpair',size:raw.length,text:async()=>raw});
 await v.until(()=>!v.get('fillSubmit').disabled);
 v.fill('pairCheck',createHash('sha256').update(raw).digest('hex').slice(0,12));
}
test('review selection matches platform and unlock, sends only fixed metadata and prepares at most one download',async t=>{
 const f=reviewFixture(t),v=await session(t,f),pass=randomUUID(),secret=randomUUID();
 await add(v,'instagram',secret,pass);await add(v,'tiktok',randomUUID());
 assert.deepEqual(f.log,[]);const permit=await allow(v,f,{pair:true}),r=await f.request(permit.input);v.click('lock');await open(v);
 assert(!v.get('reviewUnlock').hidden);
 v.click('reviewUnlock');v.fill('unlockPhrase',pass);v.click('unlock');
 await v.until(()=>v.get('inbox').open&&one(v),'open pending after unlock');
 await choose(v,r);
 v.click('fillSubmit');await v.until(()=>v.downloads.length);
 assert(v.get('pairFile').disabled);assert.equal(v.downloads.length,1);
 assert.equal((await f.read(r.id)).status,'prepared');
 assert(!JSON.stringify(f.log).includes(secret)&&!JSON.stringify(f.log).includes(pass));
 assert(!JSON.stringify(f.log).includes('fictional@'));
 assert.deepEqual(f.log.at(-1),{op:'prepared',id:r.id,...standard,binding:permit.binding});
 assert(!(await v.downloads[0].text()).includes(secret));
 v.hidden(true);assert(!v.get('fill').open);assert(!v.get('fillLogin').textContent);
});
test('a decline after lookup prevents a stale app from releasing the encrypted approval',async t=>{
 const f=reviewFixture(t),v=await session(t,f);
 await add(v,'instagram',randomUUID(),randomUUID());
 const permit=await allow(v,f,{pair:true}),r=await f.request(permit.input);
 v.click('requestList');await v.until(()=>one(v));await choose(v,r);
 await f.decision(r.id,'declined');
 v.click('fillSubmit');await v.until(()=>!v.get('fillError').hidden,'changed decision');
 assert.equal(v.downloads.length,0);assert(v.get('pairFile').disabled);
 assert.equal((await f.read(r.id)).status,'declined');
});
test('an owner can approve a one-time handoff without creating an Agent access rule or giving a login to the task',async t=>{
 const f=reviewFixture(t),v=await session(t,f),pass=randomUUID(),secret=randomUUID();
 await add(v,'instagram',secret,pass);await add(v,'tiktok',randomUUID());
 const r=await f.rpc('request_one_time_handoff',standard);
 await open(v);assert(!v.get('onceSelect').hidden);assert(v.get('reviewApp').hidden);
 assert.equal(v.get('allowHandoff').textContent,'Allow handoff once');
 assert(!v.get('manualNotice').hidden);
 assert.match(v.get('manualNotice').textContent,/sign in yourself.*won’t fill the browser/);
 assert(v.get('allowHandoff').disabled&&v.get('reviewMatch').disabled);
 const picker=v.get('onceEntry');assert.equal(picker.value,'');assert.equal(picker.options.length,2);
 assert(!picker.textContent.includes('tiktok'));assert(picker.textContent.includes('fictional@instagram.invalid'));
 v.fill('onceEntry',picker.options[1].value);assert(v.get('allowHandoff').disabled);
 v.click('reviewMatch');assert(!v.get('allowHandoff').disabled);
 v.fill('onceEntry','');assert(!v.get('reviewMatch').checked&&v.get('allowHandoff').disabled);
 v.fill('onceEntry',picker.options[1].value);v.click('reviewMatch');v.click('allowHandoff');
 await v.until(()=>v.get('recentRows').textContent.includes('Handoff approved'));
 assert.equal((await f.read(r.id)).status,'approved_once');
 assert.deepEqual(f.log.map(x=>x.op),['list','approveOnce','list']);
 for(const s of [pass,secret,'fictional@instagram.invalid'])assert(!JSON.stringify(f.log).includes(s));
 assert.equal(f.DB.prepare('SELECT count(*) AS n FROM agent_permissions').bind().first().n,0);
 v.get('recentPanel').open=true;v.click(v.get('recentRows').querySelector('button'));
 v.click('cancelHandoff');await v.until(()=>v.get('recentRows').textContent.includes('Withdrawn'));
 assert.equal((await f.read(r.id)).status,'cancelled');
 assert.equal(v.copies.length+v.downloads.length,0);
});
test('one-time requests cannot be approved from an empty profile, a mismatched site or a login without an authenticator',async t=>{
 const f=reviewFixture(t),v=await session(t,f);
 await add(v,'tiktok',randomUUID(),randomUUID());await add(v,'instagram',randomUUID());
 const ask=await f.rpc('request_one_time_handoff',{...standard,signal:'two_factor'});
 await open(v);assert(v.get('onceSelect').hidden&&v.get('reviewMatch').disabled);
 assert(v.get('pairFromReview').hidden&&v.get('allowHandoff').disabled);
 const w=await session(t,f);await open(w);
 assert(w.get('allowHandoff').disabled&&w.get('reviewMatch').disabled&&w.get('onceSelect').hidden);
 assert.match(w.get('pairAdvice').textContent,/Sync is optional/);
 w.click('declineReview');await w.until(()=>w.get('recentRows').textContent.includes('Declined'));
 assert.equal((await f.read(ask.id)).status,'declined');
});
