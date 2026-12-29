import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,privateDecrypt,constants,createDecipheriv,randomUUID} from 'node:crypto';
import {session} from './helpers.mjs';
const seed='GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const origin='https://studio.example';
const {publicKey,privateKey}=generateKeyPairSync('rsa',{modulusLength:3072});
const pair=changes=>JSON.stringify({format:'creator-pair/v1',origin,expires:950,challenge:'a'.repeat(64),
  public_key:publicKey.export({format:'der',type:'spki'}).toString('base64'),...changes});
const digest=raw=>createHash('sha256').update(raw).digest('hex');
function open(token){
 const [h,k,i,c,t]=token.split('.');
 const b=x=>Buffer.from(x,'base64url');
 assert.deepEqual(JSON.parse(b(h)),{alg:'RSA-OAEP-256',enc:'A256GCM',typ:'cv-fill+jwe'});
 const key=privateDecrypt({key:privateKey,oaepHash:'sha256',padding:constants.RSA_PKCS1_OAEP_PADDING},b(k));
 const dec=createDecipheriv('aes-256-gcm',key,b(i));
 dec.setAAD(Buffer.from(h));dec.setAuthTag(b(t));
 return JSON.parse(Buffer.concat([dec.update(b(c)),dec.final()]));
}
function offer(v,raw){
  v.file('pairFile',{name:'Creator-Access.cvpair',size:raw.length,text:async()=>raw});
}
async function entry(t,host=origin){
 const v=await session(t),pw=randomUUID();
 v.click('start');await v.newPass(randomUUID());v.fill('website',host);v.fill('username','owner@example.invalid');v.fill('password',pw);
 v.click('setup');v.fill('seed',seed);v.click('save');await v.until(()=>v.get('detail').open);
 assert(v.get('detail').open);return {...v,pw};
}
test('autofill sends one encrypted download, requires a fingerprint and excludes authenticator material by default',async t=>{
 const v=await entry(t);
 const {get,click,fill,until,downloads}=v;
 click('openFill');const raw=pair();offer(v,raw);await until(()=>!get('fillSubmit').disabled,'pairing');
 assert(!get('shareCode').checked);fill('pairCheck','000000000000');click('fillSubmit');
 await until(()=>!get('fillError').hidden,'fingerprint mismatch');assert(!downloads.length);
 fill('pairCheck',digest(raw).slice(0,12));click('fillSubmit');await until(()=>downloads.length,'encrypted download');
 const token=await downloads[0].text(),grant=open(token);
 assert.equal(grant.seed,'');assert.equal(grant.password,v.pw);assert.equal(grant.username,'owner@example.invalid');
 assert.equal(grant.binding,digest(raw));assert.equal(grant.duration,900);
 assert(!token.includes(v.pw)&&!token.includes(seed));
 assert.equal(get('pairCheck').value,'');assert(get('fillSubmit').disabled);
 offer(v,raw);await until(()=>!get('fillSubmit').disabled);
 fill('pairCheck',digest(raw).slice(0,12));click('shareCode');fill('fillDuration','28800');click('fillSubmit');
 await until(()=>downloads.length===2,'optional authenticator');
 const second=open(await downloads[1].text());
 assert.equal(second.seed,seed);assert.equal(second.duration,28800);
});
test('unsupported, wrong, malformed and expired pairing requests are refused without any grant',async t=>{
 const v=await entry(t);
 v.click('openFill');
 for(const bad of [{origin:'https://other.example'},{origin:'https://studio.example.evil.invalid'},
  {expires:55},{expires:30000},{extra:true},{public_key:'bogus'}]){
    offer(v,pair(bad));await v.until(()=>!v.get('fillError').hidden,'pair rejected');
    assert(v.get('fillSubmit').disabled);assert(v.get('fillOptions').hidden);
 }
 assert.equal(v.downloads.length,0);v.hidden(true);
 assert(!v.get('fill').open);assert(!v.get('fillLogin').textContent);
 const other=await entry(t,'https://unsupported.example');
 assert(other.get('openFill').hidden);
});
import {reviewFixture} from '../review-fixture.mjs';
import {allow,close} from './permissions-helper.mjs';
test('request-based pairing seals only the authorized login once for 15 minutes even if the separate manual form allows a code',async t=>{
 const f=reviewFixture(t),v=await session(t,f),pw=randomUUID(),site='https://www.instagram.com';
 v.click('start');await v.newPass(randomUUID());v.fill('website',site);
 v.fill('username','owner@example.invalid');v.fill('password',pw);
 v.click('setup');v.fill('seed',seed);v.click('save');await v.until(()=>v.get('detail').open);close(v,'detail');
 const permit=await allow(v,f,{code:true,pair:true}),req=await f.request(permit.input);
 const clickable=()=>v.get('pendingRows').querySelector('button');
 v.click('requestList');await v.until(()=>clickable());v.click(clickable());v.click('reviewMatch');
 v.get('reviewApp').open=true;v.fill('reviewEntry',v.get('reviewEntry').options[1].value);
 v.click('pairFromReview');
 const raw=pair({origin:site});offer(v,raw);
 await v.until(()=>!v.get('fillSubmit').disabled);
 assert(v.get('fillTotp').hidden);assert(v.get('fillDuration').disabled);
 v.get('shareCode').checked=true;v.get('fillDuration').value='28800';
 v.fill('pairCheck',digest(raw).slice(0,12));v.click('fillSubmit');
 await v.until(()=>v.downloads.length===1);
 const packet=open(await v.downloads[0].text());
 assert.equal(packet.seed,'');assert.equal(packet.duration,900);assert.equal(packet.password,pw);
 assert.equal(packet.username,'owner@example.invalid');assert.equal(packet.origin,site);
 assert.equal((await f.read(req.id)).status,'prepared');
 assert(v.get('pairFile').disabled);assert(v.get('fillSubmit').disabled);
});
