// Run the shipped event handlers with small in-memory UI doubles. This is not browser QA.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {Worker as Thread,MessageChannel} from 'node:worker_threads';
import {randomUUID,webcrypto} from 'node:crypto';
import {localDB} from '../scripts/store.mjs';
import app from '../worker/index.js';
const origin='https://desk.example';
const tick=async predicate=>{
 for(let i=0;i<200;i++){
  if(await predicate())return;
  await new Promise(resolve=>setTimeout(resolve,8));
 }
 throw Error('Expected state timed out');
};
class Element {
 constructor(id=''){this.id=id;this.children=[];this.dataset={};this.listeners={};this.value='';this.textContent='';this.hidden=false}
 addEventListener(name,handler){this.listeners[name]=handler}
 setAttribute(k,v){this[k]=v}
 append(...values){this.children.push(...values)}
 replaceChildren(...values){this.children=values}
 querySelector(s){return this[s]??=new Element()}
 removeAttribute(k){delete this[k]}
 focus(){}
 close(){this.open=false}
 showModal(){assert(!this.open);this.open=true}
 async submit(){return this.listeners.submit({preventDefault(){}})}
 async click(){assert(!this.disabled,'Control disabled: '+this.id);return this.listeners.click()}
}
async function desk(t,kind='modern'){
 const DB=localDB(),inbox=new Map(),intervals=new Map(),live=new Set(),posted=[];
 const page=await (await app.fetch(new Request(origin+'/agents'),{DB})).text();
 const fields=new Map();
 for(const m of page.matchAll(/<[^<>]*\sid="([^"]+)"[^<>]*>/g)){
   assert(!fields.has(m[1]),'duplicate ID '+m[1]);
   const el=new Element(m[1]);el.hidden=m[0].includes(' hidden');el.disabled=m[0].includes(' disabled');
   fields.set(m[1],el);
 }
 const get=id=>{assert(fields.has(id),'missing element '+id);return fields.get(id)};
 get('agent').value='creator';get('scenario').value='normal';
 get('source').textContent=page.match(/<script type="application\/json" id="source">([\s\S]+?)<\/script>/)[1];
 const handlers={};
 const document={getElementById:get,createElement:()=>new Element(),body:new Element(),querySelectorAll:()=>[],
 addEventListener(k,fn){handlers[k]=fn},modelContext:{registerTool(tool,opts){
  if(kind==='throws')throw Error('Unsupported');
  if(kind==='rejects'&&inbox.size===1)return Promise.reject(Error('registration failed'));
  assert(!inbox.has(tool.name));inbox.set(tool.name,tool);opts.signal.addEventListener('abort',()=>inbox.delete(tool.name));
 }}};
 document.body.dataset.locked='';
 const registry=document.modelContext;
 if(kind==='absent'||kind==='legacy')delete document.modelContext;
 const navigator=kind==='legacy'?{modelContext:registry}:{};
 const ctx={document,navigator,crypto:webcrypto,TextEncoder,Uint8Array,AbortController,MessageChannel,console,atob,btoa,
    Date:class extends Date {static now(){return Date.now()}},addEventListener(k,fn){handlers[k]=fn},scrollTo(){},
    setTimeout,clearTimeout,setInterval(fn,ms){intervals.set(ms,fn);return ms},clearInterval(ms){intervals.delete(ms)},
    Blob:class {constructor(parts){this.text=parts.join('')}},
    URL:{createObjectURL:b=>b.text,revokeObjectURL(){}},
    Worker:class {
      constructor(js){
       this.w=new Thread(`
       const {parentPort}=require('node:worker_threads');
       globalThis.self=globalThis;globalThis.postMessage=m=>parentPort.postMessage(m);
       Date.now=()=>1800000000000+Math.min(4900,Math.floor(performance.now()));
       parentPort.on('message',e=>self.onmessage?.(e));
       `+js,{eval:true});
       this.w.on('message',data=>this.onmessage?.({data}));
       this.w.on('error',e=>{throw e});
       live.add(this.w);
      }
      postMessage(data,ports=[]){this.w.postMessage({data,ports},ports)}
      terminate(){this.w.terminate()}
    },
    async fetch(path,init){
      const headers=new Headers(init.headers);headers.set('origin',origin);headers.set('oai-authenticated-user-id','owner-test');
      posted.push({path,keys:Object.keys(JSON.parse(init.body)),body:init.body});
      return app.fetch(new Request(origin+path,{...init,headers}),{DB});
    }};
 // Keep the time of the request aligned with the two simulated workers.
 const boot=Date.now();
 const original=Date.now;
 let offset=0;const advance=ms=>{offset+=ms};
 const clock=()=>1800000000000+original()-boot+offset;
 Date.now=clock;
 t.after(async()=>{Date.now=original;await Promise.all([...live].map(w=>w.terminate()));DB.close()});
 ctx.window=ctx;vm.runInNewContext(page.match(/<script>([\s\S]+)<\/script>/)[1],ctx);
 const plugin=async(name,args)=>{
   const payload={jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}};
   const response=await app.fetch(new Request(origin+'/mcp',{method:'POST',body:JSON.stringify(payload),headers:{'content-type':'application/json','oai-authenticated-user-id':'owner-test'}}),{DB});
   return JSON.parse((await response.json()).result.content[0].text);
 };
 await tick(()=>!get('enableTools').disabled);
 const login=async(pass=randomUUID())=>{
   if(!get('gate').open)await get('enableTools').click();
   assert(get('gate').open);
   get('deskPassword').value=pass;get('deskConfirm').value=pass;
   await get('approvalForm').submit();
   assert(!posted.some(r=>r.body.includes(pass)));
   assert.equal(get('deskPassword').value,'');
   assert(!('locked' in document.body.dataset),get('gateError').textContent);
   await tick(()=>get('homeTitle').textContent==='No pending requests');
   return pass;
 };
 return {get,inbox,intervals,login,document,plugin,posted,handlers,advance,DB};
}
test('home has one useful action, no login challenge, no test banner or decorative footer',async t=>{
 const {get,inbox,posted}=await desk(t);
 assert.equal(posted.length,0);assert.equal(inbox.size,0);
 assert(!get('gate').open);assert.equal(get('homeTitle').textContent,'Studio checks');
 const text=await (await app.fetch(new Request(origin+'/agents'),{})).text();
 for(const label of ['Set your password','Practice with a sample account','Your passwords stay on your device','No social logins or paid services','Private test site','Owner-only workspace','<footer','Every sign-in'])assert(!text.includes(label),label);
 assert(text.includes('stroke-width="1.45"'));assert(text.includes('document.modelContext'));
 assert(!text.includes('gateintro'));
 await get('historyOpen').click();assert(get('activity').open);
 assert.equal(get('events').children[0].textContent,'No activity yet.');
 await get('historyClose').click();
 await get('settingsOpen').click();await get('labOpen').click();
 await get('run').click();await tick(()=>!get('choices').hidden);
 assert.equal(get('sourceName').textContent,'Local · Studio simulation');
 assert.equal(get('window').hidden,false);
 await get('deny').click();await tick(()=>get('jobTitle').textContent==='Request declined');
 await get('proceed').click();
 assert.equal(posted.length,0);assert.equal(inbox.size,0);assert(!get('home').hidden);
});
test('cancel and invalid input cannot enable tools, and cancel clears private fields',async t=>{
 const {get,inbox,posted}=await desk(t);
 await get('enableTools').click();assert(get('gate').open);
 assert.equal(get('gateHeading').textContent,'Protect approvals');
 assert(!get('deskRepeat').hidden);
 get('deskPassword').value='short';await get('approvalForm').submit();
 assert.match(get('gateError').textContent,/15 characters/);
 get('deskPassword').value=randomUUID();await get('approvalForm').submit();
 assert.match(get('gateError').textContent,/match/);
 await get('gateCancel').click();
 assert(!get('gate').open);assert.equal(get('deskPassword').value,'');
 assert.equal(inbox.size,0);assert.deepEqual(posted.map(e=>e.path),['/api/start']);
});
test('private plugin from initial visit to one approval and lock',async t=>{
 const {get,inbox,intervals,login,document,plugin,posted}=await desk(t);
 const ask=()=>plugin('request_studio_check',{task:'creator'});
 assert.equal((await ask()).status,'locked');
 await login();assert.equal(inbox.size,2);
 const job=await ask();assert.equal(job.status,'pending');
 await intervals.get(5000)();
 await tick(()=>!get('choices').hidden);
 assert.equal(get('window').hidden,true);
 assert.equal(get('reference').textContent,job.id);
 assert.match(get('sourceName').textContent,/Plugin/);
 await get('once').click();await tick(()=>get('jobTitle').textContent==='Check complete');
 await tick(async()=> (await plugin('read_studio_result',{id:job.id})).status==='verified');
 const result=await plugin('read_studio_result',{id:job.id});
 assert.deepEqual(Object.keys(result).sort(),['id','simulation','status']);
 assert.equal(posted.filter(e=>e.path==='/api/validate').length,1);
 await get('historyOpen').click();assert.equal(get('events').children.length,1);
 await get('historyClose').click();await get('lockSite').click();
 assert('locked' in document.body.dataset);
 assert.equal(inbox.size,0);assert.equal(get('reference').textContent,'');
 assert.equal(get('events').children.length,0);
 await tick(async()=> (await ask()).status==='locked');
});
for(const type of ['modern','legacy']){
 test('WebMCP '+type+' registry double validates input and returns the visible decision',async t=>{
  const {get,inbox,login}=await desk(t,type);
  assert.equal(inbox.size,0);await login();assert.equal(inbox.size,2);
  assert.equal(get('webState').textContent,'Registered');
  const request=inbox.get('request_studio_check'),read=inbox.get('read_studio_result');
  for(const invalid of [{task:'creator',extra:1},{task:'unknown'},null,'trends',[]])await assert.rejects(request.execute(invalid));
  assert(!get('home').hidden);
  const job=await request.execute({task:'trends'});
  assert.equal(job.result,'approval');assert.equal(get('jobAgent').textContent,'Cloud Trends and Culture');
  assert.equal(get('reference').textContent,job.id);
  assert.equal(get('window').hidden,true);
  assert.equal((await request.execute({task:'creator'})).result,'busy');
  await get('deny').click();await tick(()=>get('jobTitle').textContent==='Request declined');
  assert.equal((await read.execute({id:job.id})).result,'denied');
  await assert.rejects(read.execute({id:'invalid'}));
  await get('proceed').click();await get('enableTools').click();
  assert.equal(inbox.size,0);await assert.rejects(request.execute({task:'creator'}));
  await tick(()=>!get('enableTools').disabled);
  await get('enableTools').click();assert.equal(inbox.size,2);
  await assert.rejects(read.execute({id:job.id}));
  assert.equal((await inbox.get('read_studio_result').execute({id:job.id})).result,'missing');
 });
}
for(const type of ['absent','throws','rejects']){
 test('plugin fallback with browser registry state '+type,async t=>{
  const {get,inbox,login,plugin}=await desk(t,type);
  await login();assert.equal(inbox.size,0);
  assert.equal(get('webState').textContent,type==='absent'?'Unsupported here':'Unavailable');
  assert.equal((await plugin('request_studio_check',{task:'creator'})).status,'pending');
 });
}
test('WebMCP requires the current owner session before it can send or approve',async t=>{
 const {get,inbox,login,DB,document}=await desk(t);
 await login();const r=inbox.get('request_studio_check'),read=inbox.get('read_studio_result');
 const task=await r.execute({task:'creator'});
 DB.prepare('UPDATE desk SET session=NULL').bind().run();
 await get('once').click();
 assert.equal(inbox.size,0);assert('locked' in document.body.dataset);
 assert.equal(get('reference').textContent,'');
 await assert.rejects(read.execute({id:task.id}));
});
test('browser tool success contains only a status and the original request ID',async t=>{
 const {get,inbox,login,advance,intervals,document}=await desk(t);
 await login();const r=inbox.get('request_studio_check'),read=inbox.get('read_studio_result');
 const task=await r.execute({task:'creator'});await get('once').click();
 await tick(()=>get('jobTitle').textContent==='Check complete');
 const result=await read.execute({id:task.id});
 assert.deepEqual(Object.keys(result).sort(),['id','result','simulation']);
 assert.equal(result.result,'verified');assert.equal(result.id,task.id);
 advance(900001);intervals.get(500)();
 assert('locked' in document.body.dataset);assert.equal(inbox.size,0);
 await assert.rejects(r.execute({task:'creator'}));
});
test('owner can return after a lock using the original password without reenrolling',async t=>{
 const {get,inbox,login,advance,posted,document}=await desk(t);
 const pass=await login();await get('lockSite').click();
 await tick(()=>!get('enableTools').disabled);
 advance(2000);
 await get('enableTools').click();assert(get('deskRepeat').hidden);
 get('deskPassword').value=randomUUID();await get('approvalForm').submit();
 assert(!get('gateError').hidden);assert.equal(inbox.size,0);
 assert('locked' in document.body.dataset);
 await login(pass);assert.equal(inbox.size,2);
 assert.equal(posted.filter(x=>x.keys.includes('wrapped')).length,1);
});
test('an older tab cannot approve a closed plugin request',async t=>{
 const {get,login,plugin,intervals,DB,document,posted}=await desk(t);
 await login();const {id}=await plugin('request_studio_check',{task:'creator'});
 await intervals.get(5000)();await tick(()=>!get('choices').hidden);
 DB.prepare("UPDATE checks SET state='denied' WHERE id=?").bind(id).run();
 await get('once').click();assert('locked' in document.body.dataset);
 assert(!posted.some(x=>x.path==='/api/finish'));
 assert.equal((await plugin('read_studio_result',{id})).status,'denied');
});
