import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {guide} from '../scripts/guide.mjs';
import {guideSections,pageDigest} from '../scripts/guide-sections.mjs';
import reviewed from '../scripts/guide-index.json' with {type:'json'};
import {createGuideVerifier,verifyGuideSelection} from '../scripts/verify-guide.mjs';
import {fixtureIndex,fixturePin} from './guide-index-fixture.mjs';

const {sections:pages,manual}=guide();
const only=(source,ids)=>Object.fromEntries(ids.map(id=>[id,source[id]]));
const without=(source,id)=>{const subset={...source};delete subset[id];return subset;};
const hostPages=['index','safety','start','decisions','receipts','linux','host-access','standby','standby-2'];
// Expected from the standalone task instructions and handbook, independent of the reader's roots.
const connectionPages=['index','safety','start','decisions','receipts','handoff','requests','requests-2',
  'tools','linux','host-access','standby','standby-2'];
const hosted={operation:'hosted_execution',section:'index',conditions:{hosted_execution:true}};
const inspection={operation:'native_inspection',section:'connections',conditions:{confirmed_signin_prompt:false}};

test('the separately reviewed index still matches every page and the entire public manual',()=>{
  assert.deepEqual(fixtureIndex(pages).manifest,reviewed);
  assert.equal(createHash('sha256').update(manual).digest('hex'),
    'c25f520eb5d9d5001686c68f65349c2e674a0bd6bbe8f1edf8d8b8ca7c78fad6');
  assert.equal(Object.keys(pages).length,23);
  assert.deepEqual(verifyGuideSelection(pages,hosted),hostPages);
});

test('standalone receipt comparison and stop rule stay separate from setup and hosted preflight',()=>{
  const start=pages.start.body,setup=pages.requests.body,preflight=pages['standby-2'].body;
  for(const sentence of [
    'Compare the response with the tool definitions exposed in this task without making another call.',
    'Check that statusReceipt.tool is exactly the string read_signin_review.',
    'A match confirms only the advertised tool name.',
    'Report the name check as unverified if the value is missing, hidden or unreadable, and as incompatible if a visible value differs.',
    'Keep requests paused on any mismatch or uncertainty.',
    'Do not refresh tools, retry, probe access or escalate.'
  ])assert(start.includes(sentence),sentence);
  assert(start.includes('report read access and tool compatibility separately, then stop.'));
  assert(start.includes('If a separately authorized procedure requires this check, follow that procedure in full, including every stop condition.'));
  assert(setup.includes('Pause requests in each case. Standalone tests end with the report.'));
  assert(setup.includes('Only for separately authorized request setup may you refresh this task’s tools if available and repeat the check.'));
  assert(!manual.includes('refresh the task’s tools if available, then repeat this read-only check.'));
  assert(preflight.includes('Stop on missing, hidden or mismatched fields, unavailable access or unclear instructions.'));
  assert(preflight.includes('Require explicit owner authorization for this exact run and explicit acceptance of its API cost before calling.'));
});

test('starting at connections or any other page cannot skip a single hosted dependency',()=>{
  const start={...hosted,section:'connections',conditions:{hosted_execution:true,confirmed_signin_prompt:false}};
  const unrelated=only(pages,['index','safety','start','connections']);
  assert.throws(()=>verifyGuideSelection(unrelated,start),/Missing guide page standby/);
  const selected=verifyGuideSelection(pages,start);
  assert.deepEqual(selected.filter(id=>id!=='connections'),hostPages);
  assert(selected.includes('connections'));
  for(const section of Object.keys(pages)){
    const request={...start,section,conditions:{...start.conditions,vault_review:false}};
    const ids=verifyGuideSelection(pages,request);
    assert(ids.includes(section));
    assert.deepEqual(ids.filter(id=>hostPages.includes(id)),hostPages);
    const required=only(pages,ids);
    for(const id of ids){
      assert.throws(()=>verifyGuideSelection(without(required,id),request),/Missing guide page/,section+' needs '+id);
    }
  }
});

test('standalone compatibility needs the entire reference set from every starting page',()=>{
  assert.match(pages.requests.body,/Compare requiredFields with the actual request_signin_review/);
  assert.match(pages['host-access'].body,/Never infer access from hostManagement/);
  assert.match(pages['standby-2'].body,/read_hosted_check and start_hosted_check each expose exactly task, platform, run and trigger/);
  const extra={
    report:['report'],connections:['connections'],vault:['vault'],sync:['vault','sync'],
    autofill:['vault','autofill'],platforms:['platforms'],warnings:['warnings','warnings-2'],
    research:['research','research-2']
  };
  const order=Object.keys(pages);
  for(const section of order){
    const conditions={vault_review:false};
    if(section==='connections')conditions.confirmed_signin_prompt=false;
    if(section==='autofill')conditions.hosted_execution=false;
    const input={operation:'connection_test',section,conditions};
    const additional=extra[section.replace(/-2$/,'')]??[];
    const expected=order.filter(id=>connectionPages.includes(id)||additional.includes(id));
    const supplied=only(pages,expected);
    assert.deepEqual(verifyGuideSelection(supplied,input),expected,section);
    for(const id of expected){
      assert.throws(()=>verifyGuideSelection(without(supplied,id),input),
        {message:'Missing guide page '+id},section+' needs '+id);
    }
    for(const key of Object.keys(conditions)){
      assert.throws(()=>verifyGuideSelection(supplied,{...input,conditions:without(conditions,key)}),
        {message:'Unclear guide condition '+key});
    }
  }
});

test('a standalone check and Studio keep distinct requirements across cache reuse',()=>{
  const reader=createGuideVerifier();
  const basic=['index','safety','start','tools'];
  const studio={operation:'studio_simulation',section:'index'};
  const check={operation:'connection_test',section:'index',conditions:{vault_review:false}};
  assert.deepEqual(reader.verify(only(pages,basic),studio),basic);
  assert.throws(()=>reader.verify({},check),/Missing guide page requests/);
  assert.deepEqual(reader.verify(pages,check),connectionPages);
  assert.deepEqual(reader.verify({},studio),basic);
  for(const key of ['vault_review','confirmed_signin_prompt','hosted_execution']){
    const conditions={...check.conditions,[key]:true};
    assert.throws(()=>verifyGuideSelection(pages,{...check,conditions}),/Conflicting guide operation/);
  }
});

test('every operation retains its mandatory reading for every initial lookup',()=>{
  const cases=[
    ['connection_test',connectionPages,{vault_review:false}],
    ['native_inspection',['connections','warnings','warnings-2','platforms','report'],{confirmed_signin_prompt:false}],
    ['warning_review',['warnings','warnings-2','tools']],
    ['independent_handoff',['connections','handoff','receipts'],{confirmed_signin_prompt:true,vault_review:false}],
    ['vault_review',['connections','handoff','requests','requests-2'],{confirmed_signin_prompt:true,vault_review:true}],
    ['review_status',['handoff','requests','requests-2'],{vault_review:true}],
    ['studio_simulation',['tools','start']],
    ['host_status',['host-access','linux']],
    ['host_preparation',['host-access','linux']],
    ['hosted_status',hostPages],
    ['hosted_stop',hostPages],
    ['hosted_execution',hostPages,{hosted_execution:true}],
    ['owner_vault',['vault']],
    ['owner_sync',['vault','sync']],
    ['owner_autofill',['vault','autofill'],{hosted_execution:false}],
    ['linux_setup',['linux']]
  ];
  for(const [operation,required,conditions={}] of cases){
    for(const section of Object.keys(pages)){
      const flags={confirmed_signin_prompt:false,vault_review:false,hosted_execution:false,...conditions};
      const found=verifyGuideSelection(pages,{operation,section,conditions:flags});
      for(const id of ['index','safety',section,...required])assert(found.includes(id),operation+' from '+section+' needs '+id);
    }
    const input={operation,section:'research-2',conditions};
    const result=verifyGuideSelection(pages,input);
    assert(Array.isArray(result)&&result.every(id=>typeof id==='string'));
    for(const id of new Set(['index','safety','research','research-2',...required])){
      assert(result.includes(id),operation+' needs '+id);
      assert.throws(()=>verifyGuideSelection(without(pages,id),input),/Missing guide page/);
    }
  }
});

test('missing, inherited, ambiguous and conflicting operations have no default or legacy fallback',()=>{
  for(const operation of [undefined,null,false,42,{},['hosted_execution'],['connection_test','hosted_execution'],
    '','__proto__','constructor','hosted_execution ','HOSTED_EXECUTION','hosted_execution,connection_test','standby']){
    assert.throws(()=>verifyGuideSelection(pages,{...hosted,operation}),/guide operation/);
  }
  for(const request of [undefined,null,'hosted_execution',[],{},Object.create(hosted),{section:'standby'},
    Object.defineProperty({...hosted},'operations',{value:['connection_test']}),
    {...hosted,get operation(){throw Error('Should not evaluate this property');}},
    {...hosted,operations:['hosted_execution']},{...hosted,roots:['start']},{...hosted,manifest:reviewed},
    {...hosted,conditions:{hosted_execution:true,permission:true}}]){
    assert.throws(()=>verifyGuideSelection(pages,request),/guide operation|Unknown guide condition/);
  }
  assert.throws(()=>verifyGuideSelection({},pages,'standby',{}),/guide operation/);
  const indirect={get hosted_execution(){throw Error('Should not evaluate this condition');}};
  assert.throws(()=>verifyGuideSelection(pages,{...hosted,conditions:indirect}),/Unclear guide conditions/);
  for(const section of ['standby-0','standby-3','toString','__proto__',null,['standby'],{},'']){
    assert.throws(()=>verifyGuideSelection(pages,{...hosted,section}),/guide index|guide page/);
  }
  for(const input of [
    {...hosted,conditions:{hosted_execution:false}},
    {...hosted,conditions:{hosted_execution:true,vault_review:true}},
    {...hosted,conditions:{hosted_execution:true,confirmed_signin_prompt:true}},
    {...hosted,operation:'connection_test'},
    {...inspection,conditions:{confirmed_signin_prompt:false,vault_review:true}},
    {operation:'independent_handoff',section:'index',conditions:{confirmed_signin_prompt:true,vault_review:true}},
    {operation:'vault_review',section:'index',conditions:{confirmed_signin_prompt:false,vault_review:true}}
  ])assert.throws(()=>verifyGuideSelection(pages,input),/Conflicting guide operation/);
});

test('a cached selection cannot carry decisions forward after a prompt or an operation change',()=>{
  const reader=createGuideVerifier();
  const before=reader.verify(pages,inspection);
  assert(!before.includes('handoff')&&!before.includes('standby'));
  const prompt={...inspection,conditions:{confirmed_signin_prompt:true,vault_review:true}};
  assert.throws(()=>reader.verify({},prompt),/Missing guide page handoff/);
  reader.verify(pages,inspection);
  const next={...hosted,section:'connections',conditions:{hosted_execution:true,confirmed_signin_prompt:false}};
  assert.throws(()=>reader.verify({},next),/Missing guide page standby/);
  reader.verify(pages,prompt);
  assert.throws(()=>reader.verify({},{...prompt,conditions:{confirmed_signin_prompt:true}}),
    /Unclear guide condition vault_review/);
});

test('conditions must be supplied for the operation and every selected branch, including the lookup',()=>{
  for(const input of [
    {operation:'hosted_execution',section:'start'},
    {...hosted,section:'connections'},
    {...hosted,section:'requests-2'},
    {...hosted,conditions:{hosted_execution:'true'}},
    {...inspection,conditions:{}},
    {...inspection,conditions:{confirmed_signin_prompt:true}},
    {operation:'vault_review',section:'index',conditions:{vault_review:true}},
    {operation:'independent_handoff',section:'safety',conditions:{confirmed_signin_prompt:true}},
    {operation:'owner_autofill',section:'index'}
  ])assert.throws(()=>verifyGuideSelection(pages,input),/Unclear guide condition/);
});

// Both releases have genuine hashes and internally complete chapter sets.
function edition(parts,chapter='standby'){
  return guideSections(reviewed.chapters.map(([id])=>[id,'## Fictional '+id,
    id===chapter?Array.from({length:parts},(_,i)=>String(i).repeat(2100)):['Synthetic guidance']]));
}

test('a chapter shrinking from three pages to one retires both continuations and the entire old cache',()=>{
  const old=edition(3),fresh=edition(1);
  const first=fixtureIndex(old),second=fixtureIndex(fresh);
  assert.equal(old.standby.parts,3);assert.equal(fresh.standby.parts,1);
  let trusted=first;
  const reader=createGuideVerifier(()=>trusted);
  const last={...hosted,section:'standby-3'};
  const original=reader.verify(old,last);
  assert(original.includes('standby-2')&&original.includes('standby-3'));
  assert.deepEqual(reader.verify({},last),original);
  trusted=second;
  // Fresh index, fresh first part, missing transitive page. No stale cache fallback.
  assert.throws(()=>reader.verify(without(fresh,'linux'),hosted),/Missing guide page linux/);
  assert.deepEqual(reader.verify(fresh,hosted),hostPages.filter(id=>id!=='standby-2'));
  for(const id of ['standby-2','standby-3']){
    const mixed={...fresh,[id]:old[id]};
    assert.throws(()=>reader.verify(mixed,{...hosted,section:id}),/outside current guide index/);
    assert.throws(()=>reader.verify(mixed,hosted),/outside current guide index/);
    assert.throws(()=>reader.verify(fresh,{...hosted,section:id}),/outside current guide index/);
  }
  assert.throws(()=>reader.verify({...fresh,standby:old.standby},hosted),/Inconsistent guide version/);
  trusted=first;
  assert.throws(()=>reader.verify(old,last),/retired guide version/);
});

test('an orphaned requested continuation is rejected even if its old hash is still in a mixed manifest',()=>{
  const old=edition(2),fresh=edition(1);
  const {manifest}=fixtureIndex(fresh);
  manifest.chapters.find(([id])=>id==='standby').push(old['standby-2'].pageSha256);
  const mixed=fixturePin(manifest);
  const reader=createGuideVerifier(()=>mixed);
  assert.throws(()=>reader.verify({...fresh,'standby-2':old['standby-2']},{...hosted,section:'standby-2'}),
    /contents disagree with trusted index/);
  assert.throws(()=>reader.verify({'standby-2':old['standby-2']},{...hosted,section:'standby-2'}),
    /Inconsistent guide version/);
});

test('trust updates are independent, reject silent replacement and clear the cache on errors',()=>{
  const valid=fixtureIndex(pages);
  let current=valid;
  const reader=createGuideVerifier(()=>current);
  const loaded=structuredClone(pages);
  const ids=reader.verify(loaded,hosted);
  loaded.standby.body='changed after verification';
  assert.deepEqual(reader.verify({},hosted),ids);
  assert.throws(()=>reader.verify(loaded,hosted),/integrity mismatch/);
  assert.throws(()=>reader.verify({},hosted),/Missing guide page index/);
  reader.verify(pages,hosted);
  current=structuredClone(valid);
  current.manifest.chapters[0][1]='0'.repeat(64);
  assert.throws(()=>reader.verify({},hosted),/Untrusted guide index/);
  current=fixturePin(current.manifest);
  assert.throws(()=>reader.verify(pages,hosted),/Conflicting or retired guide version/);
  current=valid;
  assert.throws(()=>reader.verify({},hosted),/Missing guide page index/);
  assert.deepEqual(reader.verify(pages,hosted),ids);
  assert.throws(()=>reader.verify({},without(hosted,'conditions')),/Unclear guide condition/);
  assert.throws(()=>reader.verify({},hosted),/Missing guide page index/);
});

test('trusted order, membership, prior parts and body hashes are enforced even on extra pages',()=>{
  const make=change=>{
    const altered={...pages['requests-2'],...change};
    altered.pageSha256=pageDigest(altered);
    const synthetic={...pages,'requests-2':altered};
    const trusted=fixtureIndex(synthetic);
    return ()=>createGuideVerifier(()=>trusted).verify(synthetic,hosted);
  };
  for(const change of [{chapter:'standby'},{part:1},{parts:1},{section:'requests'},{next:'requests-3'},{priorParts:[]}]){
    assert.throws(make(change),/Inconsistent guide sequence/);
  }
  for(const change of [{bodyBytes:1},{bodySha256:'0'.repeat(64)}])assert.throws(make(change),/integrity mismatch/);
  const {manifest}=fixtureIndex(pages);
  [manifest.chapters[1],manifest.chapters[2]]=[manifest.chapters[2],manifest.chapters[1]];
  assert.throws(()=>createGuideVerifier(()=>fixturePin(manifest)).verify(pages,hosted),/contents disagree/);
  manifest.chapters.push(manifest.chapters[1]);
  assert.throws(()=>createGuideVerifier(()=>fixturePin(manifest)).verify(pages,hosted),/Invalid trusted chapter/);
});
