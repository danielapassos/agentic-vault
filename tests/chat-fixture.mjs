import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {standard,reviewFixture} from './review-fixture.mjs';
import {createCardSession} from '../client/card-session.mjs';
export const hex=()=>randomBytes(16).toString('hex');
export function chatFixture(t){
 const f=reviewFixture(t);
 const wire=async(method,params,owner='synthetic-owner')=>{
   const res=await f.send('/mcp',{jsonrpc:'2.0',id:'fixture',method,params},{'oai-authenticated-user-id':owner});
   assert.equal(res.status,200,method);
   const data=await res.json();
   return data.result||data.error;
 };
 const invoke=(name,args={},owner)=>wire('tools/call',{name,arguments:args},owner);
 const request=async(scope=standard)=>{
   const r=await invoke('request_one_time_handoff',scope);
   assert.equal(r.structuredContent.card.kind,'request');return r.structuredContent.card;
 };
 const connect=async(r,send=invoke)=>{
   const session=createCardSession(r,'https://vault.example/',send);
   const launch=await session.begin(),[prefix,ref,key,code]=new URL(launch.url).hash.split('/');
   assert.equal(prefix,'#card');assert.equal(ref,r.reference);assert.equal(code,launch.code);
   const body={op:'linkCard',task:r.task,platform:r.platform,signal:r.signal,id:r.id,
     key,code,binding:hex(),revision:null};
   return {session,launch,body,link:(delta={},headers={})=>f.inbox({...body,...delta},headers)};
 };
 return {...f,wire,invoke,requestCard:request,connect};
}
