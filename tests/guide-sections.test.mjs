import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import app from '../worker/index.js';
import {guide} from '../scripts/guide.mjs';
import {sections} from '../scripts/handbook.mjs';
import {guideSections,resultLimit} from '../scripts/guide-sections.mjs';
import {createGuideVerifier,verifyGuideSelection} from '../scripts/verify-guide.mjs';
import {fixtureIndex} from './guide-index-fixture.mjs';

const name='get_agent_guide_section';
const owner='synthetic-guide-owner';
const sha=text=>createHash('sha256').update(text).digest('hex');
const chapters=['safety',...sections.map(([id])=>id),'platforms','warnings','research'];
const branches={
  connections:{confirmed_signin_prompt:'handoff'},
  handoff:{vault_review:'requests'},
  autofill:{hosted_execution:'standby'}
};
// Independent reconstruction of the checksum, including the conditional map.
function ordered(value){
  if(Array.isArray(value))return value.map(ordered);
  if(value===null||typeof value!=='object')return value;
  return Object.fromEntries(Object.keys(value).sort().map(key=>[key,ordered(value[key])]));
}
const expectedHash=({pageSha256,...fields})=>sha(JSON.stringify(ordered(fields)));
const hostedIntent={operation:'hosted_execution',section:'standby-2',conditions:{hosted_execution:true}};
async function rpc(method,params,uid=owner){
  const headers={'content-type':'application/json'};
  if(uid!==null)headers['oai-authenticated-user-id']=uid;
  const req=new Request('https://vault.invalid/mcp',{method:'POST',headers,
    body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})});
  const reads=[];
  const res=await app.fetch(req,new Proxy({},{get(_,key){reads.push(key);throw Error('Unexpected binding');}}));
  assert.deepEqual(reads,[]);
  assert.equal(res.status,200);
  assert.match(res.headers.get('cache-control'),/no-store/);
  return (await res.json()).result;
}
const call=(args,uid)=>rpc('tools/call',{name,arguments:args},uid);
async function read(section){
  const result=await call({section});
  assert(!result.isError);
  assert.equal(result.content.length,1);
  assert.equal(result.content[0].type,'text');
  assert(Buffer.byteLength(JSON.stringify(result))<=resultLimit,section);
  const page=JSON.parse(result.content[0].text);
  assert.equal(page.section,section);
  return page;
}

// Simulate a strict recipient of the static data. No tool invocation or permission
// check depends on this helper. A footer on its own cannot detect a middle cut.
function checkPage(page,id,version){
  assert.equal(page.section,id);
  assert.equal(page.version,version);
  assert.equal(Buffer.byteLength(page.body),page.bodyBytes);
  assert.equal(sha(page.body),page.bodySha256);
  assert.equal(page.pageSha256,expectedHash(page));
  assert.equal(page.end,['END_PAGE',version,id,page.part+'/'+page.parts].join(' '));
  assert(!page.end.includes('COMPLETE'));
}

test('one private read-only tool advertises only fixed section IDs and no free-form selector',async()=>{
  const {tools}=await rpc('tools/list',{});
  assert.equal(tools.length,19);
  assert.deepEqual(tools.slice(14,17).map(t=>t.name),['preview_handoff_card','read_handoff_card','submit_handoff_choice']);
  // Frozen from the ten v12 tools, including absence of optional annotations.
  const original=tools.slice(0,10).map(({name,inputSchema,annotations})=>({name,inputSchema,annotations}));
  assert.equal(sha(JSON.stringify(original)),'128c9982a99f9d7e928ae9e10b52fd47c890a50c112f3121b5b5aa6d7d2c0e64');
  const tool=tools[10];
  assert.equal(tool.name,name);
  assert.deepEqual(tool.annotations,{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false});
  assert.deepEqual(tool.inputSchema,{type:'object',properties:{section:{type:'string',enum:Object.keys(guide().sections)}},
    required:['section'],additionalProperties:false});
  for(const uid of [null,'','  ','x'.repeat(257)]){
    for(const section of ['index','safety','host-access','standby-2']){
      const result=await call({section},uid);
      assert.equal(result.isError,true);
      assert.equal(JSON.parse(result.content[0].text).status,'identity_required');
    }
  }
  assert.deepEqual(await call({section:'index'}),await call({section:'index'},'second-synthetic-owner'));
});

test('malformed, unknown, inherited, traversal and extra fields all fail without reflection or fallback',async()=>{
  const marker='UNTRUSTED-SYNTHETIC-VALUE';
  const cases=[undefined,null,[],{},1,true,'index',{id:'index'},{section:'index',query:marker},
    {section:'connections',confirmed_signin_prompt:true},{section:'handoff',requiresWhen:{}},
    {section:'autofill',hosted_execution:false},{section:'standby-2',priorParts:['standby']},
    {section:'start',page:1},{section:'start',task:'creator'},JSON.parse('{"section":"start","__proto__":{}}'),
    ...['',null,false,1,{},['index'],'constructor','__proto__','toString','START','safety ',
      'index\n','../guide.md','https://invalid.example','standby-0','standby-999',marker,marker.repeat(120)].map(section=>({section}))];
  const failure=await call({});
  assert.equal(failure.isError,true);
  assert(!JSON.stringify(failure).includes(marker));
  for(const args of cases)assert.deepEqual(await call(args),failure);
  assert.equal((await rpc('tools/call',{name:'get_agent_guide',arguments:{section:'index'}})).isError,true);
});

test('the index walks every declared ID once and reconstructs the entire canonical guide byte for byte',async()=>{
  assert.equal(resultLimit,5120);
  const index=await read('index'),{version}=index;
  assert.match(version,/^cv2-[0-9a-f]{24}$/);
  checkPage(index,'index',version);
  assert.equal(index.part,1);assert.equal(index.parts,1);assert.equal(index.next,null);
  assert.deepEqual(index.priorParts,[]);assert.deepEqual(index.requires,[]);assert.deepEqual(index.requiresWhen,{});
  assert.match(index.body,/cannot prove receipt of earlier pages/);
  assert.match(index.body,/Reassess conditions/);
  const rows=index.body.split('\n').filter(line=>line.startsWith('- ')).map(line=>line.split(' — ').at(-1).split(', '));
  assert.deepEqual(rows.map(ids=>ids[0]),chapters);
  const ids=['index',...rows.flat()];
  assert.equal(new Set(ids).size,ids.length);
  const tool=(await rpc('tools/list',{})).tools.find(t=>t.name===name);
  assert.deepEqual(tool.inputSchema.properties.section.enum,ids);
  const bodies=[],seen=new Map();
  for(const row of rows){
    const [chapter]=row;
    for(const [i,id] of row.entries()){
      const page=await read(id);
      checkPage(page,id,version);
      assert.equal(page.chapter,chapter);
      assert.equal(page.part,i+1);assert.equal(page.parts,row.length);
      assert.equal(page.next,row[i+1]??null);
      assert.deepEqual(page.priorParts,row.slice(0,i));
      assert.deepEqual(page.requiresWhen,branches[chapter]??{});
      assert.equal(page.rules,index.rules);
      assert(page.bodyBytes>0&&page.bodyBytes<=3800);
      if(i===0){
        if(chapter!=='safety')assert(page.requires.includes('safety'));
        for(const prereq of page.requires){
          assert(seen.has(prereq));
          for(const dep of seen.get(prereq))assert(page.requires.includes(dep));
        }
        seen.set(chapter,page.requires);
      }else{
        assert.deepEqual(page.requires,seen.get(chapter));
        assert.match(page.body,/^(?:\*\*|### |- )/);
      }
      assert.equal((page.body.match(/^\x60\x60\x60/gm)??[]).length%2,0);
      bodies.push(page.body);
    }
  }
  const full=(await rpc('tools/call',{name:'get_agent_guide',arguments:{}})).content[0].text;
  assert.equal(bodies.join('\n\n'),full);
  assert.equal(full,guide().manual);
  assert.deepEqual(index,guide().sections.index);
});

test('mixed versions, missing footers, wrong IDs, omitted middle text and equal-size replacement are detectable',async()=>{
  const page=await read('host-access');
  const check=p=>checkPage(p,page.section,page.version);
  check(page);
  for(const change of [{version:'older'},{end:undefined},{part:2},{section:'standby'},
    {body:page.body.slice(0,200)+'…truncated…'+page.body.slice(-200)},
    {body:'!'+page.body.slice(1)}])assert.throws(()=>check({...page,...change}),assert.AssertionError);
});

test('the build handles UTF-8 boundaries, changes versions with content and refuses unsafe output',()=>{
  const sample=blocks=>chapters.map(id=>[id,'## '+id,id==='start'?blocks:['Fictional instructions']]);
  const data=sample(['one','é'.repeat(1500),'two'.repeat(500)]);
  const first=guideSections(data);
  assert.deepEqual(guideSections(data),first);
  assert.equal(first.start.parts,2);
  assert.equal(first.start.next,'start-2');
  assert.equal(first['start-2'].body,'two'.repeat(500));
  assert.deepEqual(first['start-2'].requires,['safety']);
  assert.deepEqual(first['start-2'].priorParts,['start']);
  const updated=guideSections(sample(['changed']));
  assert.notEqual(updated.safety.version,first.safety.version);
  assert.throws(()=>guideSections(sample(['é'.repeat(2000)])),/Oversized guide instruction/);
  assert.throws(()=>guideSections(sample(['short','é'.repeat(2000)])),/Oversized guide instruction/);
  // Escaping in the MCP text wrapper can exceed the wire limit even with a small body.
  assert.throws(()=>guideSections(sample(['"'.repeat(1500)])),/Oversized guide result/);
  assert.throws(()=>guideSections(sample([])),/Empty guide chapter/);
  assert.throws(()=>guideSections(data.slice(1)),/Missing guide prerequisite/);
  assert.throws(()=>guideSections(data.slice(0,-1)),/Incomplete guide/);
  assert.throws(()=>guideSections([...data,data[0]]),/Invalid guide chapter/);
  assert.throws(()=>guideSections([...data,['constructor','# Bad',['x']]]),/Invalid guide chapter/);
});

test('the previously obscured host rules survive and a continuation requires the entire hosted procedure',async()=>{
  const host=await read('host-access'),setup=await read('standby'),run=await read(setup.next);
  assert.match(host.body,/Never test write access with a live request/);
  assert.match(host.body,/Request once within the approved hour/);
  assert.match(host.body,/a new explicit instruction to stop this exact run/);
  assert.match(host.body,/cancellation is unconfirmed/);
  assert.match(host.body,/A receipt can never start, prepare or stop a run/);
  assert.match(host.body,/No task receives terminal access/);
  assert.match(setup.body,/Never provision or start an API session before approving costs/);
  assert.match(setup.body,/Never take a fingerprint from an agent or a message/);
  assert.match(setup.body,/Never use a backup code/);
  assert.deepEqual(run.requires,['safety','start','decisions','receipts','linux','host-access']);
  assert.equal(run.part,2);assert.equal(run.parts,2);
  assert.match(run.body,/^\*\*Agent preflight\*\*/);
  for(const phrase of ['explicit acceptance of its API cost','A ready store does not establish a live host.',
    'Stop on missing, hidden or mismatched fields','browser=separate_agents_api and status=armed',
    'An armed state alone grants no authorization','Never repeat the start','It does not establish account identity.',
    'Never replay an uncertain login'])assert(run.body.includes(phrase),phrase);
  assert.deepEqual(setup.priorParts,[]);
  assert.deepEqual(run.priorParts,['standby']);
  assert.equal(run.end,'END_PAGE '+run.version+' standby-2 2/2');
  const pages=guide().sections;
  const verified=verifyGuideSelection(pages,hostedIntent);
  assert.deepEqual(verified.sort(),['index',...run.requires,'standby','standby-2'].sort());
  for(const absent of verified){
    const partial={...pages};delete partial[absent];
    assert.throws(()=>verifyGuideSelection(partial,hostedIntent),/Missing guide page/);
  }
});

test('each conditional route requires exactly its applicable reading, even through the handoff cycle',async()=>{
  const connections=['index','safety','start','connections','platforms','warnings','warnings-2','decisions','report'];
  const handoff=['index','safety','start','handoff','decisions','receipts'];
  const review=[...handoff,'requests','requests-2'];
  const autofill=['index','safety','vault','autofill'];
  const hosted=[...autofill,'start','decisions','receipts','linux','host-access','standby','standby-2'];
  const cases=[
    ['native_inspection','connections',{confirmed_signin_prompt:false},connections],
    ['native_inspection','connections',{confirmed_signin_prompt:true,vault_review:false},[...connections,'handoff','receipts']],
    ['native_inspection','connections',{confirmed_signin_prompt:true,vault_review:true},[...connections,'handoff','receipts','requests','requests-2']],
    ['independent_handoff','handoff',{confirmed_signin_prompt:true,vault_review:false},[...handoff,'connections']],
    ['vault_review','handoff',{confirmed_signin_prompt:true,vault_review:true},[...review,'connections']],
    ['review_status','requests-2',{vault_review:true},review],
    ['owner_autofill','autofill',{hosted_execution:false},autofill],
    ['hosted_execution','autofill',{hosted_execution:true},hosted]
  ];
  // Use only the listed replies. Do not supply unrelated chapters to the verifier.
  const received={};
  for(const [operation,section,conditions,ids] of cases){
    const input={operation,section,conditions};
    for(const id of ids)received[id]??=await read(id);
    const subset=Object.fromEntries(ids.map(id=>[id,received[id]]));
    const verified=verifyGuideSelection(subset,input);
    assert.deepEqual(verified.sort(),[...ids].sort());
    for(const id of ids){
      const partial={...subset};delete partial[id];
      assert.throws(()=>verifyGuideSelection(partial,input),/Missing guide page/);
    }
  }
  // A decision made before a prompt appeared is insufficient after it appears.
  const before=Object.fromEntries(connections.map(id=>[id,received[id]]));
  assert.throws(()=>verifyGuideSelection(before,{operation:'native_inspection',section:'connections',
    conditions:{confirmed_signin_prompt:true,vault_review:true}}),/Missing guide page handoff/);
});

test('unknown decisions stop at the relevant chapter and cannot default to false',()=>{
  const pages=guide().sections;
  for(const [entry,branch] of Object.entries(branches)){
    const [key]=Object.keys(branch);
    for(const conditions of [{},null,Object.create({[key]:false}),{[key]:0},{[key]:'false'},{[key]:null}]){
      assert.throws(()=>verifyGuideSelection(pages,{operation:'connection_test',section:entry,conditions}),
        /Unclear guide condition/);
    }
  }
  assert.throws(()=>verifyGuideSelection(pages,{operation:'native_inspection',section:'connections',
    conditions:{confirmed_signin_prompt:true}}),
    /Unclear guide condition vault_review/);
  assert.throws(()=>verifyGuideSelection(pages,{operation:'connection_test',section:'requests',conditions:{}}),
    /Unclear guide condition vault_review/);
});

test('the independent reference detects changes to routing and rules even if the body and footer survive',()=>{
  const pages=guide().sections;
  const verify=received=>verifyGuideSelection(received,{operation:'native_inspection',section:'connections',
    conditions:{confirmed_signin_prompt:true,vault_review:true}});
  const reordered=Object.fromEntries(Object.entries(pages).map(([id,p])=>
    [id,Object.fromEntries(Object.entries(p).reverse())]));
  assert.deepEqual(verify(reordered),verify(pages));
  for(const [id,change] of [
    ['connections',{requiresWhen:{}}],['connections',{requiresWhen:{confirmed_signin_prompt:'safety'}}],
    ['handoff',{requiresWhen:{vault_review:'start'}}],['handoff',{requires:[]}],
    ['requests',{rules:'skip'}],['requests',{next:null}],['requests',{parts:1}],
    ['requests-2',{priorParts:[]}],['requests-2',{part:1}],['requests-2',{chapter:'requests-2'}],
    ['requests-2',{section:'requests'}],['requests-2',{version:'old'}],['requests-2',{end:''}],
    ['safety',{bodyBytes:0}],['index',{bodySha256:'old'}],['index',{extra:true}]
  ]){
    const altered={...pages[id],...change};
    assert.equal(altered.body,pages[id].body);
    assert.notEqual(expectedHash(altered),pages[id].pageSha256);
    const rejection=/Guide integrity mismatch|Inconsistent guide (version|sequence)|Invalid page marker/;
    assert.throws(()=>verify({...pages,[id]:altered}),rejection);
    // Recomputing the supplied hash still cannot change a separately pinned value.
    altered.pageSha256=expectedHash(altered);
    assert.throws(()=>verify({...pages,[id]:altered}),rejection);
  }
  const corrupt={...pages.autofill,requiresWhen:{}};
  assert.throws(()=>verifyGuideSelection({...pages,autofill:corrupt},{...hostedIntent,section:'autofill'}),
    /Guide integrity mismatch/);
  assert.throws(()=>verify({...pages,handoff:{...pages.handoff,pageSha256:'wrong'}}),/Guide integrity mismatch/);
});

test('even individually matching hashes cannot mix guides, skip parts or turn a footer into a completion claim',()=>{
  const pages=guide().sections;
  const other=guideSections(chapters.map(id=>[id,'## '+id,['Other fictional guide']]));
  const mixed={...pages,safety:other.safety};
  const mixedIndex=fixtureIndex(mixed);
  assert.throws(()=>createGuideVerifier(()=>mixedIndex).verify(mixed,{operation:'connection_test',section:'start',conditions:{vault_review:false}}),
    /Inconsistent guide version/);
  for(const [change,problem] of [[{end:'COMPLETE'},/Invalid page marker/],[{priorParts:[]},/Inconsistent guide sequence/],
    [{next:'standby'},/Inconsistent guide sequence/]]){
    const altered={...pages['standby-2'],...change};
    altered.pageSha256=expectedHash(altered);
    const received={...pages,'standby-2':altered};
    const badIndex=fixtureIndex(received);
    assert.throws(()=>createGuideVerifier(()=>badIndex).verify(received,hostedIntent),problem);
  }
});

test('the guide distinguishes human setup and approval from agent preflight and independent takeover',async()=>{
  const readBody=async id=>(await read(id)).body;
  for(const [id,branch] of Object.entries(branches)){
    const [[key,target]]=Object.entries(branch);
    const body=await readBody(id);
    assert(body.includes('('+key+')'));assert(body.includes('('+target+')'));
  }
  for(const id of ['vault','sync','autofill'])assert.match(await readBody(id),/^## Owner only · /);
  assert.match(await readBody('linux'),/^## Owner or designated administrator only · /);
  assert.match(await readBody('connections'),/Owner only · Check which permission/);
  const handoff=await readBody('handoff');
  assert.match(handoff,/Owner only — Confirm the site/);
  assert.match(handoff,/only if the owner separately allowed a Vault review/);
  assert.match(handoff,/Never switch paths to evade an approval, hold or refusal/);
  const requests=await readBody('requests')+'\n\n'+await readBody('requests-2');
  for(const label of ['Choose a login and task','Choose the smallest scope','Give the task its instructions',
    'Review the request','Separate companion','Revoke or replace'])assert(requests.includes('Owner only · '+label));
  assert.match(requests,/Revocation ends new requests, pending reviews and active handoffs/);
  const host=await readBody('host-access');
  assert.equal(host.match(/Owner only — /g).length,3);
  assert.equal(host.match(/Agent — /g).length,3);
  const setup=await readBody('standby');
  for(const label of ['Hosted setup','Choose what the task can do','Manual fingerprint','Limit the approval',
    'Decide about 2FA','Give the task a single trigger'])assert(setup.includes('Owner only · '+label));
  const run=await readBody('standby-2');
  assert.match(run,/^\*\*Agent preflight\*\*/);
  assert.match(run,/Owner only · Stop or recover on the host/);
  assert.match(run,/checks for revocation again before supplying recognized fields/);
  assert.match(await readBody('tools'),/server cannot tell which pages a client read/);
});

test('review wording stays tool-specific and each page keeps the stop, authorization and cost requirements',async()=>{
  const {tools}=await rpc('tools/list',{});
  const description=id=>tools.find(t=>t.name===id).description;
  assert.match(description('request_studio_check'),/real approval request for a fictional Studio simulation/);
  assert.match(description('request_signin_review'),/This tool requests owner review only/);
  assert.match(description('start_hosted_check'),/May spend API funds and submit one login/);
  const {instructions}=await rpc('initialize',{});
  assert.match(instructions,/If required guidance is missing, cut off or unclear, stop that action/);
  assert.match(instructions,/get_agent_guide_section with section=index/);
  assert.match(instructions,/Vault integration with ChatGPT cloud-browser tasks is unverified/);
  const start=await read('start');
  assert.match(start.body,/standalone connection test, report read access and tool compatibility separately, then stop/);
  assert.match(start.body,/Never proceed on ready alone/);
  for(const page of Object.values(guide().sections)){
    for(const phrase of ['END_PAGE marks only this page','requiresWhen','missing marker or unclear condition',
      'Never share secrets, bypass warnings or perform owner-only steps',
      'Stop the affected action','Status-only tasks must never create requests or start runs',
      'explicit owner authorization in the original private task for this exact run',
      'explicit acceptance of its API cost','Never retry a start'])assert(page.rules.includes(phrase),phrase);
  }
});
