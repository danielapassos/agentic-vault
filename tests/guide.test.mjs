import test from 'node:test';
import assert from 'node:assert/strict';
import {Script} from 'node:vm';
import {randomUUID,createHash} from 'node:crypto';
import site from '../worker/index.js';
const url='https://vault.example';
function send(path,body,owner=true){
  const headers=new Headers({'content-type':'application/json'});
  if(owner)headers.set('oai-authenticated-user-id','guide-fixture');
  return site.fetch(new Request(url+path,{method:body?'POST':'GET',headers,body:body?JSON.stringify(body):undefined}),{});
}
async function rpc(method,params,owner=true){
 const r=await send('/mcp',{jsonrpc:'2.0',id:4,method,params},owner);
 return (await r.json()).result;
}
const call=(name,args,owner)=>rpc('tools/call',{name,arguments:args},owner);
test('guide HTML, markdown and private plugin all agree and work independently of approval storage',async()=>{
  const r=await send('/guide'),md=await (await send('/guide.md')).text();
  assert.equal(r.status,200);
  assert.equal((await send('/guide',null,false)).status,403);
  assert.equal((await send('/guide.md',null,false)).status,403);
  const page=await r.text(),csp=r.headers.get('content-security-policy');
  assert(csp.includes("connect-src 'none'"));
  const js=page.match(/<script>([\s\S]+)<\/script>/)[1];
  new Script(js);
  assert(csp.includes('sha256-'+createHash('sha256').update(js).digest('base64')));
  assert(!/indexedDB|otpauth:|navigator\.credentials|registerTool|XMLHttpRequest|fetch\(|<script src/.test(page));
  assert(!/<!--\w+-->/.test(page));
  const guide=await call('get_agent_guide',{});
  assert.equal(guide.content[0].text,md);
  assert.equal((await call('get_agent_guide')).content[0].text,md);
  assert((await call('get_agent_guide',{},false)).isError);
  assert(md.includes('read_studio_result'));assert(md.includes('security warning'));
  assert((await rpc('initialize',{})).instructions.includes('review_access_warning'));
  for(const name of ['Apple Passwords','1Password for Agents','Google Authenticator','Time-based codes','Creator Vault']){
    assert(page.includes(name));assert(md.includes(name));
  }
});
test('all read-only signal combinations work without DB calls or unlocking the library',async()=>{
  const {tools}=await rpc('tools/list',{});
  for(const tool of tools.slice(0,2)){
    assert(tool.annotations.readOnlyHint);assert.equal(tool.annotations.openWorldHint,false);
    assert.equal(tool.inputSchema.additionalProperties,false);
  }
  const {properties}=tools[1].inputSchema;
  assert(properties.signal.enum.length>=12);
  for(const platform of properties.platform.enum)for(const signal of properties.signal.enum){
    const result=await call('review_access_warning',{platform,signal});
    assert(!result.isError);
    const body=JSON.parse(result.content[0].text);
    assert.equal(body.signal,signal);assert(body.scope.includes('No browser or account'));
    assert.equal(body.steps.length,3);assert(body.platformNote);
    if(signal==='unclear_warning'||signal==='startup'||signal==='pending_submission')assert.equal(body.classification,'Unknown');
    if(signal==='hold')assert.equal(body.classification,'Other access restriction');
    if(signal==='two_factor')assert.equal(body.classification,'Explicit 2FA challenge');
    if(signal==='pending_submission')assert.match(body.steps.join(' '),/Never send a duplicate/);
    if(signal==='unsafe_site')assert.match(body.steps.join(' '),/Never proceed/);
  }
});
test('unrecognized inputs, free text, anonymous callers and attempts to include a credential fail without echoing data',async()=>{
 const input={platform:'instagram',signal:'unclear_warning'},value=randomUUID();
 for(const args of [{...input,token:value},{...input,signal:value},{...input,platform:'constructor'},
   {...input,signal:'__proto__'},null,{},[],{url:value}]){
   const r=await call('review_access_warning',args);assert(r.isError);assert(!JSON.stringify(r).includes(value));
 }
 assert((await call('review_access_warning',input,false)).isError);
 const bad=await call('get_agent_guide',{data:value});assert(bad.isError);assert(!JSON.stringify(bad).includes(value));
});
