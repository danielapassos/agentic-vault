import {test} from 'node:test';
import assert from 'node:assert/strict';
import {JSDOM,VirtualConsole} from 'jsdom';
import {runInContext} from 'node:vm';
import app from '../../worker/index.js';
test('guide choices, warning presets and the copyable task prompt need no vault, DB or network',async t=>{
 const url='https://vault.example/guide';
 const page=await (await app.fetch(new Request(url,{headers:{'oai-authenticated-user-id':'guide-fixture'}}),{})).text();
 const errors=[],copies=[],vc=new VirtualConsole();vc.on('jsdomError',e=>errors.push(e));
 const dom=new JSDOM(page,{url,runScripts:'outside-only',virtualConsole:vc});
 const w=dom.window,doc=w.document,get=id=>doc.getElementById(id);
 t.after(()=>w.close());
 Object.defineProperty(w.navigator,'clipboard',{value:{writeText:async value=>copies.push(value)}});
 runInContext(doc.querySelector('script').textContent,dom.getInternalVMContext());
 assert.equal(get('state').textContent,'Unknown');
 const clickCase=name=>doc.querySelector('[data-case^="'+name+',"]').click();
 clickCase('threads');assert.equal(get('state').textContent,'Other access restriction');
 clickCase('tiktok');assert(get('steps').textContent.includes('Never send a duplicate'));
 clickCase('instagram');assert(get('action').textContent.includes('warning'));
 for(const opt of get('signal').options){
   get('signal').value=opt.value;get('signal').dispatchEvent(new w.Event('change'));
   assert(get('example').textContent.includes(opt.value));
   assert.equal(get('steps').children.length,3);
 }
 for(const anchor of doc.querySelectorAll('a[href^="#"]'))assert(get(anchor.hash.slice(1)));
 const privateLinks=doc.querySelectorAll('a[href="/"],a[href^="/#"],a[href$="/#access"]');
 assert.equal(privateLinks.length,9);
 assert.equal(doc.querySelectorAll('a[href="/#bridges"]').length,1);
 for(const link of privateLinks)assert.match(link.getAttribute('aria-label')||link.textContent,/^Owner only · /);
 assert.equal(doc.querySelector('header nav span').textContent,'Owner only');
 assert.match(doc.querySelector('a[href$="/#access"][target="_blank"]').textContent,/^Owner only · /);
 get('copyDirective').click();assert.equal(copies[0],get('directive').textContent);
 assert(copies[0].includes('review_access_warning'));
 assert(copies[0].includes('Never perform owner-only steps'));
 assert(copies[0].includes('END_PAGE marks only this page'));
 for(const id of ['vault','sync','autofill'])assert.match(doc.querySelector('#'+id+' h2').textContent,/^Owner only · /);
 assert.match(doc.querySelector('#linux h2').textContent,/^Owner or designated administrator only · /);
 assert(get('standby').textContent.includes('Owner only · Decide about 2FA'));
 assert(get('standby').textContent.includes('Agent preflight'));
 assert(get('requestDirective').textContent.includes('read-only'));
 assert(get('requestDirective').textContent.includes('connection_test'));
 assert(get('requestDirective').textContent.includes('requiredFields'));
 assert(get('requestDirective').textContent.includes('permission means incompatible'));
 const choose=(id,value)=>{get(id).value=value;get(id).dispatchEvent(new w.Event('change'))};
 choose('requestPermission','ask');choose('requestTask','trends');
 assert.match(get('requestPermission').selectedOptions[0].textContent,/^Owner only · /);
 assert.match(get('requestDirective').textContent,/^Owner only — /);
 assert(get('copyReviewDirective').hidden);
 assert(!get('openPermissions').hidden);
 assert.equal(get('openPermissions').getAttribute('href'),'/#access');
 assert(get('requestDirective').textContent.includes('Cloud Trends and Culture'));
 get('copyReviewDirective').click();assert.equal(copies.length,1);
 choose('requestTask','threads_reader');
 assert(get('requestDirective').textContent.includes('on Threads'));
 choose('requestTask','signins');assert(get('requestPermission').disabled);
 assert(get('requestDirective').textContent.includes('read-only'));
 assert(get('requestDirective').textContent.includes('connection_test'));
 assert(get('requestDirective').textContent.includes('Do not open'));
 assert.deepEqual(errors,[]);
});

test('Ask once prepares one scoped chat instruction without access, storage or automatic approval',async t=>{
 const url='https://vault.example/guide';
 const html=await (await app.fetch(new Request(url,{headers:{'oai-authenticated-user-id':'fictional-owner'}}),{})).text();
 const dom=new JSDOM(html,{url,runScripts:'outside-only'});
 const w=dom.window,doc=w.document,get=id=>doc.getElementById(id),copies=[];
 t.after(()=>w.close());
 Object.defineProperty(w.navigator,'clipboard',{value:{writeText:async text=>copies.push(text)}});
 const choose=(id,v)=>{get(id).value=v;get(id).dispatchEvent(new w.Event('change'))};
 runInContext(doc.querySelector('script').textContent,dom.getInternalVMContext());
 assert.equal(get('requestPermission').value,'check');
 assert(get('onceSiteRow').hidden);
 choose('requestPermission','once');
 assert(!get('onceSiteRow').hidden);
 assert(get('copyReviewDirective').hidden&&get('openPermissions').hidden);
 get('copyReviewDirective').click();assert.equal(copies.length,0);
 for(const task of ['creator','trends','threads_reader']){
   choose('requestTask',task);
   const reader=task==='threads_reader';
   assert.equal(get('onceSite').disabled,reader);
   assert.equal(get('onceSite').value,reader?'threads':'');
   for(const site of reader?['threads']:['instagram','threads','tiktok']){
     choose('onceSite',site);
     assert(!get('copyReviewDirective').hidden&&get('openPermissions').hidden);
     get('copyReviewDirective').click();
     // Let the DOM realm handle the clipboard promise returned by the test realm.
     await new Promise(resolve=>setImmediate(resolve));
     const msg=copies.at(-1);
     assert(msg.startsWith('For '+get('requestTask').selectedOptions[0].textContent+' on '+get('onceSite').selectedOptions[0].textContent+' only'));
     for(const s of ['this run','preflight','same authorized browser','request_one_time_handoff once','cannot replay',
       'Stop on any warning','No posting','Never ask for a password or code','Wait for my decision'])assert(msg.includes(s),s);
     assert.match(get('requestCopyStatus').textContent,/No request sent/);
   }
 }
 assert.equal(copies.length,7);
 choose('onceSite','tiktok'); // Invalid even if a disabled control is changed synthetically.
 get('onceSite').value='instagram';
 get('copyReviewDirective').click();assert.equal(copies.length,7);
 choose('requestTask','signins');choose('requestPermission','once');
 assert(get('onceSiteRow').hidden&&get('requestPermission').disabled);
 assert.equal(get('requestPermission').value,'check');
 assert(!get('requestDirective').textContent.includes('request_one_time_handoff'));
 assert.equal(copies.length,7);
});

test('secure form mode only prepares an owner instruction and never falls back to requesting a handoff',async t=>{
 const url='https://vault.example/guide#secure-form';
 const html=await (await app.fetch(new Request(url,{headers:{'oai-authenticated-user-id':'fictional-owner'}}),{})).text();
 const dom=new JSDOM(html,{url,runScripts:'outside-only'});
 const w=dom.window,doc=w.document,get=id=>doc.getElementById(id),copies=[],network=[];
 t.after(()=>w.close());
 Object.defineProperty(w.navigator,'clipboard',{value:{writeText:async v=>copies.push(v)}});
 w.fetch=async()=>{network.push('fetch');throw Error('no calls allowed')};
 w.open=()=>{network.push('open')};
 runInContext(doc.querySelector('script').textContent,dom.getInternalVMContext());
 const choose=(id,v)=>{get(id).value=v;get(id).dispatchEvent(new w.Event('change'))};
 assert.equal(get('requestPermission').value,'device');
 assert(get('secure-form')&&get('copyReviewDirective').hidden);
 get('copyReviewDirective').click();
 assert.equal(copies.length,0);
 for(const task of ['creator','trends','threads_reader']){
   choose('requestTask',task);
   for(const site of task==='threads_reader'?['threads']:['instagram','threads','tiktok']){
     choose('onceSite',site);
     assert(!get('copyReviewDirective').hidden&&get('openPermissions').hidden);
     get('copyReviewDirective').click();
     const text=copies.at(-1);
     assert(text.startsWith('For '+get('requestTask').selectedOptions[0].textContent+' on '+get('onceSite').selectedOptions[0].textContent+' only'));
     for(const phrase of ['original authorized tab','read-only work','pending or spent handoff','replay risk',
       'supported private sign-in form','If unavailable, tell me and stop','No Vault request, manual takeover',
       'Never enter or ask for credentials','No posting or retries','return control'])assert(text.includes(phrase),phrase);
     assert.doesNotMatch(text,/request_one_time_handoff|claim_one_time_handoff|start_hosted_check|https?:|[a-f0-9]{32}/);
   }
 }
 assert.equal(copies.length,7);
 get('onceSite').value='tiktok';
 get('copyReviewDirective').click();
 assert.equal(copies.length,7);
 choose('requestTask','creator');choose('onceSite','tiktok');
 get('requestDirective').textContent='wrong instructions';get('copyReviewDirective').click();
 assert.equal(copies.length,7);
 choose('requestPermission','once');get('copyReviewDirective').click();
 assert.match(copies.at(-1),/manual handoff request.*I will sign in myself/);
 choose('requestTask','signins');choose('requestPermission','device');
 assert(get('requestPermission').disabled);
 assert.equal(get('requestPermission').value,'check');
 assert(!get('requestDirective').textContent.includes('offer the form'));
 assert.equal(copies.length,8);
 assert.equal(w.localStorage.length+w.sessionStorage.length,0);
 assert.deepEqual(network,[]);
});

test('saved-login guide prepares only a separate browser request, never a grant or a start',async t=>{
 const url='https://vault.example/guide#saved-login';
 const page=await(await app.fetch(new Request(url,{headers:{'oai-authenticated-user-id':'guide-fixture'}}),{})).text();
 const dom=new JSDOM(page,{url,runScripts:'outside-only'}),w=dom.window,get=id=>w.document.getElementById(id);
 t.after(()=>w.close());
 const network=[],copies=[];
 w.fetch=async()=>{network.push('fetch');throw Error()};
 w.open=()=>network.push('open');
 Object.defineProperty(w.navigator,'clipboard',{value:{writeText:async v=>copies.push(v)}});
 runInContext(get('directive').ownerDocument.querySelector('script').textContent,dom.getInternalVMContext());
 const choose=(id,value)=>{get(id).value=value;get(id).dispatchEvent(new w.Event('change'))};
 assert.equal(get('requestPermission').value,'hosted');
 assert(get('copyReviewDirective').hidden);
 for(const task of ['creator','trends','threads_reader']){
   choose('requestTask',task);
   for(const platform of task==='threads_reader'?['threads']:['instagram','threads','tiktok']){
     choose('onceSite',platform);
     get('copyReviewDirective').click();
     const s=copies.at(-1);
     for(const x of ['request_hosted_signin once','task='+task,'platform='+platform,'permission to ask only',
       'separate Agents API browser','API cost','unresolved submission','reference','read_signin_review','Never open Vault',
       'hosted_report','readOnly=true','separate_agents_api','ownerAction=private_authenticator_form','closesAt','No browser takeover'])assert(s.includes(x),x);
     assert.doesNotMatch(s,/request_one_time_handoff|claim_one_time_handoff|start_hosted_check|[a-f0-9]{32}/);
   }
 }
 assert.equal(copies.length,7);assert.deepEqual(network,[]);
 choose('requestTask','signins');
 assert.equal(get('requestPermission').value,'check');
 assert(get('requestPermission').disabled);
});
