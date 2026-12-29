import {createHash,randomBytes} from 'node:crypto';
import {localDB} from '../scripts/store.mjs';
import app from '../worker/index.js';
import assert from 'node:assert/strict';
const origin='https://vault.example',actor='synthetic-owner';
// Model same-origin POSTs under the vault document's no-referrer default.
// Fetch §3.2 turns Origin into null if an explicit origin-safe policy is absent.
export function browserHeaders(opts){
 assert.equal(opts.method,'POST');assert.equal(opts.mode,'same-origin');
 assert.equal(opts.credentials,'same-origin');assert.equal(opts.redirect,'error');
 assert.equal(opts.cache,'no-store');assert(!new Headers(opts.headers).has('origin'));
 const policy=opts.referrerPolicy||'no-referrer';
 return {...opts.headers,'sec-fetch-site':'same-origin',origin:policy==='no-referrer'?'null':origin};
}
export const standard={task:'creator',platform:'instagram',signal:'login'};
export const requestHandle=(binding,id)=>createHash('sha256').update(JSON.stringify(['request-only/v1',binding,id])).digest('hex').slice(0,32);
export const grantBody=(params={})=>({op:'grant',binding:randomBytes(16).toString('hex'),task:'creator',platform:'instagram',
   login:true,code:false,pairing:false,hours:8,replace:null,...params});
export function reviewFixture(t){
 const DB=localDB(),log=[];t.after(()=>DB.close());
 const send=(path,body,headers={},method='POST')=>app.fetch(new Request(origin+path,{
    method,headers:{'content-type':'application/json','oai-authenticated-user-id':actor,...headers},
    ...method==='POST'?{body:JSON.stringify(body)}:{}
 }),{DB});
 async function rpc(name,args,owner=actor){
   const r=await send('/mcp',{jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}},{'oai-authenticated-user-id':owner});
   assert.equal(r.status,200);
   const data=await r.json();
   if(data.error||data.result?.isError)return {failed:true,data};
   const raw=data.result.content[0].text;
   const parsed=JSON.parse(raw);
   assert.equal(parsed.credentialAccess,false);assert.equal(parsed.signInVerified,false);
   return parsed;
 }
 let sample=null;
 const request=(args=sample?.input??standard,owner)=>rpc('request_signin_review',args,owner);
 const read=(id,owner)=>rpc('read_signin_review',{id},owner);
 const inbox=(payload,headers={},path='/api/task-reviews')=>send(path,payload,{origin,'x-creator-inbox':'1',...headers});
 const list=async()=>{const result=await inbox({op:'list'});assert.equal(result.status,200);return (await result.json()).items};
 async function grant(params={}){
   const body=grantBody(params);
   const res=await inbox(body);assert.equal(res.status,200);
   const {id,expires}=await res.json(),{task,platform,binding}=body;
   const permission=requestHandle(binding,id);
   const input={task,platform,signal:body.login?'login':'two_factor',permission};
   return {id,expires,binding,input,permission,body};
 }
 async function setup(){
   sample=await grant({code:true,pairing:true,hours:720});
   return sample;
 }
 const decision=(id,op,a=standard,headers={})=>inbox({
    ...((op==='handoff'||op==='prepared')&&sample?{binding:sample.binding}:{}),...a,id,op},headers);
 const syncNetwork=async(path,opts)=>{
   assert.equal(path,'/api/task-reviews');assert.equal(opts.method,'POST');assert.equal(opts.mode,'same-origin');
   assert.equal(opts.credentials,'same-origin');assert.equal(opts.cache,'no-store');assert.equal(opts.redirect,'error');
   assert.equal(opts.headers['x-creator-inbox'],'1');
   const body=JSON.parse(opts.body);log.push(body);
   return send(path,body,browserHeaders(opts));
 };
 return {send,inbox,list,decision,request,read,rpc,syncNetwork,log,grant,setup,DB};
}
