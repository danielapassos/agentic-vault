import test from 'node:test';
import {randomUUID} from 'node:crypto';
import assert from 'node:assert/strict';
import {session} from './helpers.mjs';
import {reviewFixture,requestHandle} from '../review-fixture.mjs';
import {allow,action,close,permissions} from './permissions-helper.mjs';
const seed='GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const first='first@example.invalid',second='another@example.invalid';
async function login(v,{user=first,platform='instagram',pass,secret=randomUUID(),totp=false}={}){
 v.click(pass?'start':'add');
 if(pass)await v.newPass(pass);
 v.fill('website','https://www.'+platform+'.com');v.fill('username',user);
 v.fill('label','Private fixture '+user);v.fill('password',secret);
 if(totp){v.click('setup');v.fill('seed',seed)}
 v.click('save');await v.until(()=>!v.get('editor').open,'login');
 if(v.get('detail').open)close(v,'detail');
}
const row=v=>v.get('pendingRows').querySelector('button');
const own=v=>v.get('accounts').querySelector('.identity');
async function openReview(v){
 v.click('requestList');await v.until(()=>row(v));v.click(row(v));
}
test('direct access link has an empty state, offers password setup first and excludes unsupported domains',async t=>{
 const f=reviewFixture(t),v=await session(t,{...f,fragment:'#access'});
 await v.until(()=>!v.get('accessHome').hidden);
 assert(!v.get('accessAdd').hidden&&v.get('addRule').hidden);
 assert(!v.get('noRules').hidden);v.click('showEvents');assert(!v.get('noEvents').hidden);
 v.click('showRules');v.click('accessAdd');await v.newPass(randomUUID());
 v.fill('website','https://www.instagram.com.example.invalid');v.fill('username',first);v.fill('password',randomUUID());v.click('save');
 await v.until(()=>!v.get('editor').open);
 v.click(own(v));assert(v.get('entryAccess').hidden);close(v,'detail');await permissions(v);
 assert(v.get('addRule').hidden);assert(!v.get('accessAdd').hidden);
 assert.deepEqual(f.log,[{op:'permissions'},{op:'permissions'}]);
});
test('a specific saved login prefills the editor, task constraints apply, and no login fields travel to the agent or server',async t=>{
 const f=reviewFixture(t),v=await session(t,f),secret=randomUUID(),pass=randomUUID();
 await login(v,{secret,pass,totp:true});await login(v,{platform:'threads',user:second});
 const record=await v.record();assert.deepEqual(f.log,[]);
 await permissions(v);v.click('addRule');
 assert.equal(v.get('ruleLogin').value,'');assert(v.get('saveRule').disabled);
 let choice=Array.from(v.get('ruleLogin').options).find(o=>o.textContent.includes(first));
 v.fill('ruleLogin',choice.value);
 assert.equal(v.get('ruleTask').options.length,2);assert.equal(v.get('ruleDuration').value,'8');
 v.click('rulePair');assert(!v.get('pairLimit').hidden);
 v.click('ruleSignIn');assert(!v.get('rulePair').checked&&v.get('rulePair').disabled&&v.get('saveRule').disabled);
 v.click('ruleCode');assert(!v.get('saveRule').disabled);
 v.click('ruleBack');close(v);
 v.click(Array.from(v.get('accounts').querySelectorAll('.identity')).find(o=>o.textContent.includes(second)));
 v.click('entryAccess');await v.until(()=>!v.get('accessForm').hidden);
 assert(!v.get('detail').open);assert(v.get('ruleLogin').selectedOptions[0].textContent.includes(second));
 assert.deepEqual(Array.from(v.get('ruleTask').options).map(o=>o.value),['creator','trends','threads_reader']);
 v.fill('ruleTask','threads_reader');v.fill('ruleDuration','24');v.click('saveRule');
 await v.until(()=>!!action(v,'copy'));v.click(action(v,'copy'));await v.until(()=>v.copies.length);
 const message=v.copies[0];assert(message.includes('threads_reader'));assert(message.includes('platform=threads'));
 assert(!message.includes('two_factor'));assert(message.includes('permission='));
 const body=f.log.find(m=>m.op==='grant');
 assert.equal(body.hours,24);assert.equal(body.pairing,false);
 assert.equal(body.task,'threads_reader');assert.equal(body.platform,'threads');
 for(const x of [secret,pass,seed,first,second,'Private fixture','www.threads.com','www.instagram.com',body.binding]){
   assert(!message.includes(x));if(x!==body.binding)assert(!JSON.stringify(f.log).includes(x));
 }
 assert.deepEqual(await v.record(),record);
 v.hidden(true);assert(!v.get('access').open);
 assert(!v.get('access').textContent.includes(first)&&!v.get('access').textContent.includes(second));
});
test('two profiles for one service match exactly, replacement rotates authority, and an old tab cannot approve after revocation',async t=>{
 const f=reviewFixture(t),v=await session(t,f),pass=randomUUID();
 await login(v,{pass});await login(v,{user:second});
 const grant=await allow(v,f,{account:first,stay:true}),r=await f.request(grant.input);
 assert.equal(r.status,'pending');v.click(action(v,'edit'));
 assert(v.get('ruleLogin').disabled&&v.get('ruleTask').disabled);v.click('ruleCode');
 v.click('ruleSignIn');v.fill('ruleDuration','1');v.click('saveRule');
 await v.until(()=>!v.get('accessHome').hidden&&v.get('ruleList').textContent.includes('2FA help'));
 assert.equal((await f.read(r.id)).status,'revoked');
 assert.equal((await f.request(grant.input)).status,'blocked');
 const rule=(await (await f.inbox({op:'permissions'})).json()).grants[0];
 assert.equal(rule.expires-rule.created,3600000);assert.equal(rule.login,0);
 const permission=requestHandle(grant.binding,rule.id);v.click(action(v,'copy'));
 await v.until(()=>v.copies.length===2);
 assert(v.copies[1].includes(permission)&&v.copies[1].includes('two_factor'));
 assert(!v.copies[1].includes(grant.input.permission));
 const h=await f.request({...grant.input,permission,signal:'two_factor'});assert.equal(h.status,'pending');
 close(v);await openReview(v);
 assert(v.get('requestAccount').textContent.includes(first));assert(!v.get('requestAccount').textContent.includes(second));
 assert(v.get('reviewApp').hidden);v.click('reviewMatch');
 const locked=await session(t,{...f,db:v.db,fragment:'#access'});
 await locked.until(()=>!!action(locked,'revoke'));
 assert(!locked.get('accessUnlock').hidden&&action(locked,'copy').hidden&&action(locked,'edit').hidden);
 assert(!locked.get('access').textContent.includes(first));
 locked.click(action(locked,'revoke'));locked.click('keepRule');assert.equal((await f.read(h.id)).status,'pending');
 locked.click(action(locked,'revoke'));locked.click('confirmRevoke');
 await locked.until(()=>!locked.get('noRules').hidden);
 assert.equal((await f.read(h.id)).status,'revoked');
 v.click('allowHandoff');await v.until(()=>!v.get('inboxError').hidden);
 assert(v.get('allowHandoff').disabled);assert.equal(v.downloads.length,0);
 locked.click('showEvents');assert(locked.get('eventList').textContent.includes('Permission revoked'));
 assert(locked.get('eventList').textContent.includes(h.reference));
 assert(locked.get('eventList').textContent.includes('2FA help · 1 h'));
 assert(!locked.get('eventList').textContent.includes(first));
});
test('editing the username invalidates a request, keeps orphaned permission revocable and blocks the wrong login',async t=>{
 const f=reviewFixture(t),v=await session(t,f);
 await login(v,{pass:randomUUID()});
 const g=await allow(v,f);const receipt=await f.request(g.input);
 v.click(own(v));v.click('edit');v.fill('username',second);v.click('save');await v.until(()=>!v.get('editor').open);
 await openReview(v);assert(v.get('reviewMatch').disabled&&v.get('allowHandoff').disabled);
 assert(v.get('requestAccount').textContent.includes('unavailable'));close(v,'inbox');
 await permissions(v);assert(action(v,'copy').hidden&&action(v,'edit').hidden);
 v.click('revokeAll');v.click('confirmRevoke');await v.until(()=>!v.get('noRules').hidden);
 assert.equal((await f.read(receipt.id)).status,'revoked');
});
test('a synced second profile can review a matched login and revoke a handoff, and an unrelated profile cannot approve',async t=>{
 const f=reviewFixture(t),log=[];
 const options={syncNetwork:async(path,opts)=>{
   if(path==='/api/task-reviews')return f.syncNetwork(path,opts);
   assert.equal(path,'/api/vault-sync');log.push(opts.body);
   return f.send(path,JSON.parse(opts.body),{...opts.headers,origin:'https://vault.example'});
 }};
 const v=await session(t,options),w=await session(t,options),other=await session(t,options);
 const pass=randomUUID(),secret=randomUUID();
 await login(v,{pass,secret,totp:true});
 v.click('preferences');v.click('manageSync');v.click('syncSubmit');
 await v.until(()=>!v.get('sync').open,'sync on');
 const grant=await allow(v,f,{code:true,account:first});
 const r=await f.request({...grant.input,signal:'two_factor'});assert.equal(r.status,'pending');
 await login(other,{pass:randomUUID(),secret,totp:true});
 await openReview(other);assert(other.get('allowHandoff').disabled&&other.get('reviewMatch').disabled);
 w.click('join');await w.until(()=>!w.get('syncSecret').hidden,'existing copy');w.fill('syncPhrase',pass);w.click('syncSubmit');
 await w.until(()=>!w.get('sync').open&&w.get('accounts').textContent.includes('287 082'));
 await openReview(w);assert(w.get('requestAccount').textContent.includes(first));
 assert(w.get('reviewApp').hidden);w.click('reviewMatch');w.click('allowHandoff');
 await w.until(()=>!w.get('recentPanel').hidden);
 assert.equal((await f.read(r.id)).status,'handoff');
 await permissions(v);v.click('showEvents');assert(v.get('eventList').textContent.includes('Handoff allowed'));
 v.click('showRules');v.click('revokeAll');v.click('confirmRevoke');await v.until(()=>!v.get('noRules').hidden);
 assert.equal((await f.read(r.id)).status,'revoked');
 for(const x of [pass,secret,seed,first,grant.input.permission])assert(!JSON.stringify([log,f.log]).includes(x));
});
test('a lost reply leaves the result uncertain until refreshed, and closing while loading erases late data',async t=>{
 const f=reviewFixture(t);let lose=true,release,block=false;
 const v=await session(t,{syncNetwork:async(...args)=>{
   const res=await f.syncNetwork(...args);
   if(lose&&f.log.at(-1).op==='grant'){lose=false;throw Error()}
   if(block)await new Promise(r=>{release=r});
   return res;
 }});
 await login(v,{pass:randomUUID()});await permissions(v);v.click('addRule');v.click('saveRule');
 await v.until(()=>!v.get('accessRetry').hidden);assert(!v.get('accessError').hidden);
 v.click('accessRetry');await v.until(()=>!!action(v,'copy'));
 assert.equal(f.log.filter(x=>x.op==='grant').length,1);assert.equal(v.copies.length,0);
 block=true;v.click('reloadAccess');await v.until(()=>!!release);close(v);release();
 await new Promise(r=>setTimeout(r,35));
 assert(!v.get('access').open);assert(!v.get('access').textContent.includes(first));
});
test('a code-only record can request private 2FA help without a saved password or broadening to sign-in or pairing',async t=>{
 const f=reviewFixture(t),v=await session(t,f);
 await login(v,{pass:randomUUID(),secret:'',totp:true});
 v.click(own(v));assert(v.get('openFill').hidden);v.click('entryAccess');
 await v.until(()=>!v.get('accessForm').hidden);
 assert(v.get('ruleSignIn').disabled&&!v.get('ruleSignIn').checked&&v.get('rulePair').disabled);
 assert(v.get('saveRule').disabled&&!v.get('ruleCode').checked);
 v.click('ruleCode');v.click('saveRule');await v.until(()=>!!action(v,'copy'));
 const rule=(await (await f.inbox({op:'permissions'})).json()).grants[0];
 assert.equal(rule.login,0);assert.equal(rule.code,1);assert.equal(rule.pairing,0);
 const permission=requestHandle(f.log.find(m=>m.op==='grant').binding,rule.id);
 const args={task:'creator',platform:'instagram',permission};
 assert.equal((await f.request({...args,signal:'login'})).status,'blocked');
 const receipt=await f.request({...args,signal:'two_factor'});
 close(v);await openReview(v);assert(v.get('reviewApp').hidden);
 v.click('reviewMatch');v.click('allowHandoff');await v.until(()=>!v.get('recentPanel').hidden);
 assert.equal((await f.read(receipt.id)).status,'handoff');
 assert(!JSON.stringify(f.log).includes(seed));assert.equal(v.downloads.length,0);
});
