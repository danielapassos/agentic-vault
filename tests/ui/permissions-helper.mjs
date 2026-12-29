import assert from 'node:assert/strict';
import {requestHandle} from '../review-fixture.mjs';
export const action=(v,type,idx=0)=>v.get('ruleList').querySelectorAll('[data-permit="'+type+'"]')[idx];
export const close=(v,id='access')=>v.click(v.get(id).querySelector('button[data-close]'));
export async function permissions(v){
  v.click('accessList');
  await v.until(()=>!v.get('accessHome').hidden,'open permissions');
}
export async function allow(v,f,{pair=false,code=false,login=true,task='creator',account='instagram',hours=8,stay=false}={}){
  await permissions(v);
  v.click('addRule');
  const select=v.get('ruleLogin');
  if(select.options.length>1)assert.equal(select.value,'');
  const option=Array.from(select.options).find(o=>o.textContent.includes(account));
  assert(option);
  v.fill('ruleLogin',option.value);
  v.fill('ruleTask',task);
  assert.equal(v.get('rulePair').checked,false);assert.equal(v.get('ruleCode').checked,false);
  assert.equal(v.get('ruleSignIn').checked,true);
  if(!login)v.click('ruleSignIn');
  if(pair)v.click('rulePair');
  if(code)v.click('ruleCode');
  v.fill('ruleDuration',String(hours));
  const target=select.value;
  v.click('saveRule');
  await v.until(()=>v.get('accessForm').hidden&&!!action(v,'copy'),'permission saved');
  const grant=f.log.filter(x=>x.op==='grant').at(-1);
  const dashboard=await (await f.inbox({op:'permissions'})).json();
  const match=dashboard.grants.find(x=>x.task===task&&x.account===target);
  const permission=requestHandle(grant.binding,match.id);
  v.click(action(v,'copy'));
  await v.until(()=>v.copies.at(-1)?.includes(permission),'copy scoped permission');
  if(!stay)close(v);
  const {platform,binding}=grant;
  return {input:{task,platform,signal:login?'login':'two_factor',permission},binding,id:match.id};
}
