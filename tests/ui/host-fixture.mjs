import {createHash,randomUUID,generateKeyPairSync,randomBytes} from 'node:crypto';
import assert from 'node:assert/strict';
import {session} from './helpers.mjs';
import {reviewFixture} from '../review-fixture.mjs';
import {allow,close} from './permissions-helper.mjs';
import worker from '../../worker/index.js';

export const hex=(s)=>createHash('sha256').update(s).digest('hex');
export const unique=()=>randomBytes(16).toString('hex');
export const name='fictional@example.invalid',secret='fictional-password-for-local-tests',seed='GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
export async function hostRequest(f,payload,headers={},path='/api/standby-host'){
  return worker.fetch(new Request('https://vault.example'+path,{
    method:'POST',headers:{'content-type':'application/json','x-creator-host':'1',...headers},
    body:JSON.stringify(payload)
  }),{DB:f.DB});
}
export function registration(extra={}){
  const proof=randomBytes(32).toString('hex');
  const {publicKey}=generateKeyPairSync('rsa',{modulusLength:3072});
  const descriptor=JSON.stringify({format:'creator-standby/v1',origin:'https://www.instagram.com',task:'creator',
    expires:Math.floor(Date.now()/1000)+900,allow_code:true,challenge:hex(proof),
    public_key:publicKey.export({format:'der',type:'spki'}).toString('base64'),...extra});
  return {op:'register',descriptor,proof,host:hex(descriptor).slice(0,24)};
}
export async function prepare(t,{platform='instagram',task='creator',pair=true,code=true,hours=8}={}){
  const f=reviewFixture(t),v=await session(t,{...f}),pass=randomUUID();
  v.clock[0]=BigInt(Date.now());
  v.click('start');await v.newPass(pass);
  v.fill('website','https://www.'+platform+'.com');v.fill('username',name);
  v.fill('password',secret);v.click('setup');v.fill('seed',seed);v.click('save');
  await v.until(()=>v.get('detail').open);close(v,'detail');
  const owner=await allow(v,f,{task,pair,code,account:platform,hours,stay:true});
  v.click('showHosted');
  const button=(act)=>v.doc.querySelector('[data-hosted="'+act+'"]');
  const pairHost=async host=>{
    v.click(button('pair'));
    v.fill('hostedFinger',host.match(/.{4}/g).join('-'));
    v.click('standbySubmit');
    await v.until(()=>!v.get('hostedOptions').hidden||!v.get('accessError').hidden,'host pairing');
    assert(v.get('accessError').hidden,v.get('accessError').textContent);
  };
  async function arm(host,{include=false,immediate=false,duration=15,codeMode=""}={}){
    await pairHost(host);
    assert(v.get('standbySubmit').disabled&&!v.get('hostedCode').checked);
    if(include)v.click('hostedCode');
    if(immediate)v.fill('hostedStart','now');else v.fill('hostedDuration',String(duration));
    if(codeMode){
      assert(!v.get('hostedVerification').hidden&&v.get('hostedSeed').hidden);
      assert.equal(v.get('hostedCodeMode').value,'');
      v.fill('hostedCodeMode',codeMode);
      assert(v.get('hostedDuration').disabled&&v.get('standbySubmit').disabled);
    }
    v.click('hostedConsent');v.click('standbySubmit');
    await v.until(()=>button('stop')||!v.get('accessError').hidden,'sealed approval');
    assert(button('stop'),v.get('accessError').textContent);
    const claim=f.log.filter(log=>log.op==='standbyArm').at(-1);
    assert(claim&&claim.code===(include||!!codeMode)&&claim.immediate===immediate);
    const safe=JSON.stringify(f.log);
    for(const value of [pass,secret,seed,name])assert(!safe.includes(value));
    if(immediate){assert(!button('copy'));return null}
    v.click(button('copy'));
    await v.until(()=>v.copies.at(-1).includes('trigger='),'copy run');
    const copied=v.copies.at(-1);
    for(const value of [pass,secret,seed,host,name,claim.ticket,owner.binding,owner.input.permission])assert(!copied.includes(value));
    return {task,platform,run:claim.run,trigger:copied.match(/trigger=([a-f0-9]{32})/)[1]};
  }
  return {v,f,owner,button,pairHost,arm,pass};
}
