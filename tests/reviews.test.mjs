import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {reviewFixture,standard} from './review-fixture.mjs';
const other={'oai-authenticated-user-id':'other'};
const hour=3600000;
test('review tools accept only fixed labels and cannot decide or exfiltrate free text',async t=>{
 const f=reviewFixture(t);const sensitive=randomUUID();
 const all=[{},null,[],{...standard,platform:'other'},{...standard,task:'another_task'},
  {...standard,task:'threads_reader'},{...standard,signal:'hold'},{...standard,signal:'unclear_warning'},
  {...standard,url:sensitive},{...standard,signal:sensitive},{...standard,account:sensitive},
  {...standard,op:'handoff'}, {...standard,task:'constructor'},{...standard,signal:'public_feed'}];
 for(const input of all){
   const result=await f.request(input);
   assert(result.failed);assert(!JSON.stringify(result).includes(sensitive));
 }
 assert((await f.request(standard,'')).failed);
 assert((await f.read(sensitive)).failed);
 assert((await f.rpc('approve_signin_review',standard)).failed);
 assert.equal((await f.list()).length,0);
});
test('only a matching owner decision may act once and never returns a login to an agent',async t=>{
 const f=reviewFixture(t);await f.setup();
 const r=await f.request();assert.equal(r.status,'pending');
 assert.equal(r.reference,r.id.slice(0,8).toUpperCase());assert(r.inbox.endsWith('/#requests'));
 assert.equal((await f.read(r.id,'another')).status,'missing');
 assert.equal((await f.inbox({op:'list'},other).then(x=>x.json())).items.length,0);
 assert.equal((await f.decision(r.id,'handoff',standard,other)).status,409);
 for(const headers of [{origin:'https://other.example'},{'sec-fetch-site':'same-site'},
 {'x-creator-inbox':''},{'oai-authenticated-user-id':''}]){
   assert.equal((await f.decision(r.id,'handoff',standard,headers)).status,403);
   assert.equal((await f.inbox({op:'list'},headers)).status,403);
 }
 assert.equal((await f.inbox({op:'list',arg:'x'})).status,400);
 assert.equal((await f.inbox({op:'list'},{},'/api/task-reviews?other')).status,403);
 assert.equal((await f.send('/api/task-reviews',null,{},'GET')).status,403);
 assert.equal((await f.decision(r.id,'handoff',{...standard,platform:'tiktok'})).status,409);
 assert.equal((await f.decision(r.id,'approved')).status,400);
 assert.equal((await f.decision(r.id,'handoff',{...standard,secret:'x'})).status,400);
 assert.equal((await f.read(r.id)).status,'pending');
 const racing=await Promise.all(['handoff','declined'].map(op=>f.decision(r.id,op)));
 assert.deepEqual(racing.map(r=>r.status).sort(),[200,409]);
 const result=await f.read(r.id);
 assert.equal(result.status,racing[0].ok?'handoff':'declined');
 assert.equal((await f.decision(r.id,'prepared')).status,409);
 assert.equal((await f.request()).status,'cooldown');
 assert.equal((await f.list()).length,1);
 assert(!['file','username','credential','origin','login','seed','code','password','url'].some(k=>Object.hasOwn(result,k)));
});
test('repeat requests converge and mismatched prompts do not inherit earlier consent',async t=>{
 const f=reviewFixture(t),scope=await f.setup();
 const batch=await Promise.all(Array.from({length:7},()=>f.request()));
 assert.equal(new Set(batch.map(r=>r.id)).size,1);
 assert.equal((await f.list()).length,1);
 assert.equal((await f.request({...scope.input,signal:'two_factor'})).status,'conflict');
 const trends=await f.grant({task:'trends',binding:scope.binding});
 assert.equal((await f.request(trends.input)).status,'pending');
 const otherSite={...standard,platform:'threads',task:'threads_reader'};
 const grant=await f.grant({platform:'threads',task:'threads_reader',pairing:true});
 const threads=await f.request(grant.input);
 assert.equal((await f.decision(threads.id,'prepared',{...otherSite,binding:grant.binding})).status,200);
 assert.equal((await f.read(threads.id)).status,'prepared');
 assert.equal((await f.read(batch[0].id)).status,'pending');
 assert.equal((await f.list()).length,3);
});
test('handoffs expire, can be withdrawn and cannot authorize later attempts',async t=>{
 let now=Date.now();t.mock.method(Date,'now',()=>now);
 const f=reviewFixture(t);await f.setup();const r=await f.request();
 assert.equal((await f.decision(r.id,'handoff')).status,200);
 const ref=await f.read(r.id);
 assert.equal(Date.parse(ref.expiresAt),now+10*60000);
 assert.equal((await f.decision(r.id,'cancelled')).status,200);
 assert.equal((await f.read(r.id)).status,'cancelled');
 now+=2*hour;
 assert.equal((await f.request()).status,'cooldown');
 now+=11*hour;
 const newer=await f.request();assert.notEqual(newer.id,r.id);assert.equal(newer.status,'pending');
 assert.equal((await f.decision(newer.id,'handoff')).status,200);
 now+=10*60*1000;
 assert.equal((await f.read(newer.id)).status,'expired');
 assert.equal((await f.decision(newer.id,'cancelled')).status,409);
 const last=await f.request();assert.equal(last.status,'pending');assert.notEqual(last.id,newer.id);
 now+=12*hour;
 assert.equal((await f.decision(last.id,'prepared')).status,409);
 assert.equal((await f.read(last.id)).status,'expired');
 now+=49*hour;
 assert.deepEqual(await f.list(),[]);
 assert.equal((await f.read(r.id)).status,'missing');
});

test('connection test needs an authenticated caller, requires the review schema and never creates a request',async t=>{
 const f=reviewFixture(t);
 assert((await f.read('connection_test','')).failed);
 await f.setup();const before=await f.list();
 const status=await f.read('connection_test');
 assert.deepEqual(status,{status:'ready',reviewStore:'available',credentialAccess:false,signInVerified:false,
   currentBrowser:{vaultAutofill:false,ownerHandoffOnly:true,secureForm:'unverified',hostedSession:'separate'},
   statusReceipt:{tool:'read_signin_review',field:'id',readOnly:true,maxHours:24},hostLink:{store:'available',protocol:'creator-link/v1'},
   hostManagement:{read:'read_signin_review',prepare:['task','platform','preparation'],stop:['task','platform','run','trigger'],tools:['prepare_host_pairing','stop_hosted_check'],privateShell:false},
   hosted:{store:'available',requiredFields:['task','platform','run','trigger'],tools:['start_hosted_check','read_hosted_check'],hostVerified:false,runCreated:false},
   writePermissionVerified:false,requestCreated:false,hostSchemaVerified:false,requestTool:'request_signin_review',
   requiredFields:['task','platform','signal','permission'],next:status.next});
 assert.match(status.next,/Missing permission means incompatible/);
 const names=await f.send('/mcp',{jsonrpc:'2.0',id:4,method:'tools/list',params:{}});
 const tool=(await names.json()).result.tools.find(t=>t.name===status.requestTool);
 assert.deepEqual(status.requiredFields,tool.inputSchema.required);
 assert.deepEqual(Object.keys(tool.inputSchema.properties),status.requiredFields);
 assert.deepEqual(await f.list(),before);
 const r=await f.request();
 const subsequent=await f.read('connection_test');
 assert.deepEqual(subsequent,status);assert(!JSON.stringify(subsequent).includes(r.id));
 assert.equal((await f.list()).length,1);
 const invalid=await f.rpc('read_signin_review',{id:'connection_test',extra:'private'});
 assert(invalid.failed&&!JSON.stringify(invalid).includes('extra'));
});
