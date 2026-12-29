// Real compiled vault + card, synthetic MCP Apps parent and SQLite. No network.
// jsdom cannot create trusted hardware events. Positive cases invoke the real
// handler with an explicit test double. Ordinary programmatic clicks must fail.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {JSDOM,VirtualConsole} from 'jsdom';
import {runInContext} from 'node:vm';
import {webcrypto,randomUUID} from 'node:crypto';
import {setTimeout as wait} from 'node:timers/promises';
import {chatFixture} from '../chat-fixture.mjs';
import {standard} from '../review-fixture.mjs';
import {session,fixture} from './helpers.mjs';

async function mount(t,f,card,{caps={openLinks:{},serverTools:{}},legacy=false,drop=false}={}){
 const {resources:[{uri}]}=await f.wire('resources/list',{});
 const {contents:[{text}]}=await f.wire('resources/read',{uri});
 const errors=[],events=[],urls=[],log=[],vc=new VirtualConsole();
 vc.on('jsdomError',e=>errors.push(e));
 const dom=new JSDOM(text,{runScripts:'outside-only',url:'https://isolated.example.invalid/',pretendToBeVisual:true,virtualConsole:vc});
 const w=dom.window,doc=w.document,get=id=>doc.getElementById(id);
 const origin='https://application.invalid';
 const send=(m,o=origin,s=parent)=>w.dispatchEvent(new w.MessageEvent('message',{data:{jsonrpc:'2.0',...m},origin:o,source:s}));
 const deliver=(c=card,originOverride,originWindow)=>send({method:'ui/notifications/tool-result',params:{structuredContent:{card:c}}},originOverride,originWindow);
 const invoke=async(name,args)=>{
  log.push([name,args]);
  const output=await f.invoke(name,args);
  if(drop&&name==='submit_handoff_choice')throw Error('simulated disconnect');
  return output;
 };
 const parent={postMessage(m,target){
  events.push(m.method);
  queueMicrotask(async()=>{
   try{
    if(m.method==='ui/initialize'){
     assert.equal(target,'*');assert.equal(m.params.protocolVersion,'2026-01-26');assert.equal(m.params.appCapabilities.availableDisplayModes[0],'inline');
     send({id:m.id,result:{protocolVersion:'2026-01-26',hostCapabilities:caps,hostContext:{theme:'dark',safeAreaInsets:{bottom:9}}}});return;
    }
    assert.equal(target,origin);
    if(m.method==='ui/notifications/initialized'&&card)deliver();
    else if(m.method==='ui/open-link'){urls.push(m.params.url);send({id:m.id,result:{}})}
    else if(m.method==='tools/call'){
     try{send({id:m.id,result:await invoke(m.params.name,m.params.arguments)})}
     catch{send({id:m.id,error:{code:-32001}})}
    }
   }catch(error){errors.push(error)}
  });
 }};
 Object.defineProperty(w,'crypto',{value:webcrypto});
 Object.assign(w,{TextEncoder,TextDecoder,fetch:()=>{errors.push(Error('Unexpected network'));throw Error()}});
 if(legacy)w.openai={toolOutput:{card},openExternal:({href})=>urls.push(href),callTool:invoke};
 else Object.defineProperty(w,'parent',{value:parent});
 const until=async(check,label='state')=>{
  const limit=Date.now()+3500;
  do{if(errors.length)throw errors[0];if(check())return;await wait(8)}while(Date.now()<limit);
  throw Error('Timeout '+label+' '+get('title').textContent+' '+get('note').textContent);
 };
 const press=id=>{
  const b=get(id);
  assert(!b.closest('[hidden]')&&!b.disabled&&b.onclick,'unavailable '+id);
  b.onclick({isTrusted:true});
 };
 const active=label=>!get('actions').hidden&&!get('primary').disabled&&get('primary').textContent===label;
 t.after(()=>{w.dispatchEvent(new w.Event('pagehide'));w.close();assert.deepEqual(errors,[])});
 runInContext(doc.querySelector('script').textContent,dom.getInternalVMContext());
 if(legacy)w.dispatchEvent(new w.Event('openai:set_globals'));
 else await until(()=>events.includes('ui/notifications/initialized'),'host initialize');
 return {until,doc,get,send,deliver,urls,log,events,press,active,leave:()=>w.dispatchEvent(new w.Event('blur')),resume:()=>w.dispatchEvent(new w.Event('focus'))};
}
async function saved(t,f){
 const db=fixture(),v=await session(t,{db,syncNetwork:f.syncNetwork});
 const pass=randomUUID(),secret=randomUUID();
 v.click('start');await v.newPass(pass);v.fill('website','https://www.instagram.com');
 v.fill('username','fictional@instagram.invalid');v.fill('password',secret);
 v.click('save');await v.until(()=>!v.get('editor').open&&!v.get('lock').hidden);v.hidden(true);
 return {db,pass,secret};
}
async function choose(t,f,ui){
 await ui.until(()=>ui.active('Choose login'));
 assert.match(ui.get('note').textContent,/sign in yourself.*without filling/);
 ui.get('primary').click();assert.equal(ui.urls.length,0,'untrusted DOM clicks do not open a link');
 ui.press('primary');await ui.until(()=>ui.active('Check connection')&&ui.urls.length===1);
 return new URL(ui.urls[0]).hash;
}
test('MCP Apps card through locked Vault and back requires both matches and explicit approval',async t=>{
 const f=chatFixture(t),{db,pass,secret}=await saved(t,f);
 const r=await f.requestCard(),ui=await mount(t,f,r),fragment=await choose(t,f,ui);
 assert(!fragment.includes(r.id));
 ui.leave();
 const owner=await session(t,{db,syncNetwork:f.syncNetwork,fragment});
 await owner.until(()=>owner.get('inbox').open&&!owner.get('reviewOne').hidden&&!owner.get('reviewUnlock').hidden,'open one card locked');
 assert.equal(owner.w.location.hash,'');assert.equal(owner.get('requestRef').textContent,r.reference);
 assert.equal(owner.get('chatCode').textContent,ui.get('code').textContent);
 assert(owner.get('linkChat').disabled&&owner.get('reviewMatch').disabled);
 assert(f.log.every(a=>a.op==='list'),'no action on navigation');
 owner.click('reviewUnlock');owner.fill('unlockPhrase',pass);owner.click('unlock');
 await owner.until(()=>owner.get('inbox').open&&!owner.get('onceSelect').hidden&&!owner.get('cardReview').hidden,'resume exact request');
 const option=owner.get('onceEntry').options[1].value;
 owner.fill('onceEntry',option);assert(owner.get('linkChat').disabled&&owner.get('cardMatch').disabled);
 owner.click('reviewMatch');assert(owner.get('linkChat').disabled);
 owner.click('cardMatch');assert(!owner.get('linkChat').disabled);
 owner.fill('onceEntry','');assert(owner.get('linkChat').disabled&&!owner.get('cardMatch').checked);
 owner.fill('onceEntry',option);owner.click('reviewMatch');owner.click('cardMatch');owner.click('linkChat');
 await owner.until(()=>owner.get('inboxStatus').textContent.includes('Nothing is approved'),'owner link');
 assert.equal(f.log.filter(x=>x.op==='linkCard').length,1);
 assert.equal((await f.read(r.id)).status,'pending');
 ui.resume();ui.resume();await ui.until(()=>ui.active('Allow handoff once'),'ready for an owner decision');
 ui.get('primary').click();assert.equal(ui.log.length,1);assert.equal((await f.read(r.id)).status,'pending');
 ui.press('primary');await ui.until(()=>ui.get('title').textContent==='Handoff approved','decision received');
 assert.deepEqual(ui.log.map(x=>x[0]),['read_handoff_card','submit_handoff_choice']);
 assert.equal((await f.read(r.id)).status,'approved_once');
 assert.equal((await f.rpc('claim_one_time_handoff',{...standard,id:r.id})).status,'handoff');
 const publicData=JSON.stringify([ui.log,ui.urls,ui.doc.body.textContent]);
 for(const s of [secret,pass,'fictional@instagram.invalid',f.log.find(x=>x.op==='linkCard').binding])assert(!publicData.includes(s));
 assert.equal(owner.copies.length+owner.downloads.length,0);
});
test('a forged link, inactive vault and mismatched second factor cannot arm a chat',async t=>{
 const f=chatFixture(t),{db,pass}=await saved(t,f);
 const r=await f.requestCard({...standard,signal:'two_factor'}),{launch}=await f.connect(r);
 const href=new URL(launch.url).hash;
 const forged=await session(t,{...f,fragment:href.slice(0,-1)+(href.endsWith('A')?'B':'A')});
 await forged.until(()=>forged.get('inboxStatus').textContent.includes('No matching'));
 assert(forged.get('cardReview').hidden);
 const empty=await session(t,{...f,fragment:href});
 await empty.until(()=>!empty.get('cardReview').hidden);
 assert(empty.get('cardMatch').disabled&&empty.get('linkChat').disabled);
 const v=await session(t,{db,syncNetwork:f.syncNetwork,fragment:href});
 await v.until(()=>!v.get('reviewUnlock').hidden&&!v.get('reviewOne').hidden&&v.get('inbox').open);
 v.click('reviewUnlock');v.fill('unlockPhrase',pass);v.click('unlock');
 await v.until(()=>!v.get('cardReview').hidden&&!v.get('lock').hidden);
 assert(v.get('onceSelect').hidden&&v.get('linkChat').disabled);
 assert(f.log.every(a=>a.op==='list'));
 assert.equal((await f.read(r.id)).status,'pending');
});
test('a preview cannot create a real decision, including on repeated tool results',async t=>{
 const f=chatFixture(t),data=await f.invoke('preview_handoff_card');
 for(const action of ['primary','secondary']){
  const ui=await mount(t,f,data.structuredContent.card);
  await ui.until(()=>ui.active('Allow handoff once'));ui.press(action);
  assert.match(ui.get('title').textContent,/in preview/);assert(ui.get('actions').hidden);
  ui.deliver();assert(ui.get('actions').hidden);assert.deepEqual(ui.log,[]);assert.deepEqual(ui.urls,[]);
 }
 assert.equal((await f.list()).length,0);
});
test('the sync card points only to the fixed owner route and performs no tool calls',async t=>{
 const f=chatFixture(t),ui=await mount(t,f,{kind:'sync',url:'https://other.invalid/'});
 assert.equal(ui.get('open').hash,'#sync');
 assert.equal(ui.get('open').href,(await f.rpc('get_sync_link',{})).url);
 assert(ui.get('actions').hidden);assert.deepEqual(ui.log,[]);assert.deepEqual(ui.urls,[]);
});
test('bridge ignores unrelated windows and forged origins, no tool writes without owner enrollment',async t=>{
 const f=chatFixture(t),r=await f.requestCard(),ui=await mount(t,f,null);
 ui.deliver({kind:'preview'},'https://attacker.invalid');ui.deliver({kind:'preview'},undefined,null);
 assert(ui.get('actions').hidden);
 ui.deliver(r);const before=ui.get('ref').textContent;
 await choose(t,f,ui);
 ui.send({method:'tools/call',params:{name:'submit_handoff_choice'}});ui.deliver(r);
 assert.equal(ui.get('ref').textContent,before);
 ui.press('primary');await ui.until(()=>ui.active('Check connection'));
 assert.deepEqual(ui.log.map(x=>x[0]),['read_handoff_card']);
 assert.equal((await f.read(r.id)).status,'pending');
 ui.send({id:8,method:'ui/resource-teardown',params:{}});assert(ui.get('actions').hidden);
});
test('recycled card stops on a different result, and host layout cannot change authority',async t=>{
 const f=chatFixture(t),r=await f.requestCard(),ui=await mount(t,f,r);
 assert.equal(ui.doc.documentElement.dataset.theme,'dark');
 assert.equal(ui.doc.documentElement.style.getPropertyValue('--bottom'),'9px');
 ui.send({method:'ui/notifications/host-context-changed',params:{theme:'light',decision:'allow',safeAreaInsets:{bottom:-20}}});
 assert.equal(ui.doc.documentElement.dataset.theme,'light');assert.equal(ui.doc.documentElement.style.getPropertyValue('--bottom'),'0px');
 ui.deliver({...r,task:'trends'});assert.equal(ui.get('title').textContent,'Request changed');
 assert(ui.get('actions').hidden);assert.deepEqual(ui.log,[]);assert.deepEqual(ui.urls,[]);
});
test('clients with no UI transport keep a private fallback and no simulated buttons',async t=>{
 const f=chatFixture(t),r=await f.requestCard(),ui=await mount(t,f,r,{caps:{}});
 assert(ui.get('actions').hidden);assert(!ui.get('open').hidden);
 assert.equal(ui.get('open').href,(await f.read(r.id)).inbox);assert(!ui.get('open').href.includes(r.id));
 assert.equal((await f.read(r.id)).status,'pending');assert.equal(ui.log.length,0);
});
for(const drop of [false,true])test('legacy UI bridge supports decline'+(drop?' and fails closed on ambiguous delivery':''),async t=>{
 const f=chatFixture(t),r=await f.requestCard(),ui=await mount(t,f,r,{legacy:true,drop});
 const [,ref,key,code]=(await choose(t,f,ui)).split('/');
 assert.equal(ref,r.reference);
 const link=await f.inbox({op:'linkCard',id:r.id,...standard,binding:randomUUID().replaceAll('-',''),key,code,revision:null});
 assert.equal(link.status,200);
 ui.press('primary');await ui.until(()=>ui.active('Allow handoff once'));
 ui.press('secondary');await ui.until(()=>ui.get('actions').hidden);
 assert.equal(ui.get('title').textContent,drop?'Decision unconfirmed':'Declined');
 assert.equal((await f.read(r.id)).status,'declined');
 assert.equal(ui.log.filter(x=>x[0]==='submit_handoff_choice').length,1);
});

test('Agent access goes directly to Requests without creating a standing permission or write',async t=>{
 const f=chatFixture(t),r=await f.requestCard();
 const v=await session(t,{...f,fragment:'#access'});
 await v.until(()=>!v.get('accessHome').hidden);
 assert(!v.get('noRules').hidden);v.click('accessRequests');
 await v.until(()=>v.get('inbox').open&&v.get('pendingRows').textContent.includes(r.reference));
 assert(!v.get('access').open);assert.deepEqual(f.log.map(x=>x.op),['permissions','list']);
 assert.equal((await f.read(r.id)).status,'pending');
});
