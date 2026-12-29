// Offline only. No Site handler imports this module. A verified set of pages
// says nothing about who read them, a login, permission or acceptance of cost.
import {createHash} from 'node:crypto';
import reviewed from './guide-index.json' with {type:'json'};
import {pageDigest} from './guide-sections.mjs';

const sha=text=>createHash('sha256').update(text,'utf8').digest('hex');
const hash=value=>typeof value==='string'&&/^[0-9a-f]{64}$/.test(value);
const record=value=>value!==null&&typeof value==='object'&&
  [Object.prototype,null].includes(Object.getPrototypeOf(value));
// Accept plain data only. Hidden fields and computed values make intent ambiguous.
const plain=value=>record(value)&&Reflect.ownKeys(value).every(key=>{
  const field=Object.getOwnPropertyDescriptor(value,key);
  return typeof key==='string'&&field.enumerable&&Object.hasOwn(field,'value');
});
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);

// This pin is from the reviewed build. Never construct the trust source from
// received replies. A future client needs an independent release channel.
const localIndex=()=>({manifest:reviewed,
  digest:'df850323afcea3004d95f3228495341c7742f39d657368cf4202955b3a2dde3b'});

// Each operation adds mandatory chapters, even when the lookup starts elsewhere.
// "facts" require explicit booleans. No operation is inferred from a tool or ID.
const operations={
  // Compare request, host-management and hosted tool fields without calling them.
  // Reading the compatibility instructions never authorizes a request or a run.
  connection_test:{roots:['start','tools','requests','host-access','standby']},
  native_inspection:{roots:['connections','platforms','warnings','report']},
  warning_review:{roots:['warnings','tools']},
  independent_handoff:{roots:['connections','handoff'],facts:{confirmed_signin_prompt:true,vault_review:false}},
  vault_review:{roots:['connections','requests'],facts:{confirmed_signin_prompt:true,vault_review:true}},
  review_status:{roots:['requests'],facts:{vault_review:true}},
  studio_simulation:{roots:['tools']},
  host_status:{roots:['host-access']},
  host_preparation:{roots:['host-access']},
  hosted_status:{roots:['standby']},
  hosted_stop:{roots:['host-access','standby']},
  hosted_execution:{roots:['standby'],facts:{hosted_execution:true}},
  owner_autofill:{roots:['autofill'],facts:{hosted_execution:false}},
  owner_vault:{roots:['vault']},
  owner_sync:{roots:['sync']},
  linux_setup:{roots:['linux']}
};
const knownConditions=['confirmed_signin_prompt','vault_review','hosted_execution'];
function decision(conditions,key){
  if(!Object.hasOwn(conditions,key)||typeof conditions[key]!=='boolean')
    throw Error('Unclear guide condition '+key);
  return conditions[key];
}
function intent(input){
  if(!plain(input)||!Object.hasOwn(input,'operation')||!Object.hasOwn(input,'section')||
     Object.keys(input).some(k=>!['operation','section','conditions'].includes(k)))
    throw Error('Missing or ambiguous guide operation');
  const {operation,section,conditions={}}=input;
  if(typeof operation!=='string'||!Object.hasOwn(operations,operation))
    throw Error('Unknown or ambiguous guide operation');
  if(typeof section!=='string')throw Error('Unknown guide page');
  if(!plain(conditions))throw Error('Unclear guide conditions');
  const {roots,facts={}}=operations[operation];
  for(const [key,value] of Object.entries(facts)){
    if(decision(conditions,key)!==value)throw Error('Conflicting guide operation');
  }
  for(const key of Object.keys(conditions)){
    if(!knownConditions.includes(key))throw Error('Unknown guide condition');
    if(!decision(conditions,key)||facts[key]===true)continue;
    // Inspection can encounter a prompt. Additional reading never changes
    // the intended operation into a request, handoff or hosted execution.
    if(operation==='native_inspection'&&key!=='hosted_execution'&&
       decision(conditions,'confirmed_signin_prompt'))continue;
    throw Error('Conflicting guide operation');
  }
  return {section,roots,conditions};
}

// Each trusted row is [chapter ID, first page hash, second page hash, ...].
// Derive membership and part counts from this snapshot, never a reply's parts.
function compileIndex(manifest){
  if(!record(manifest)||!same(Object.keys(manifest).sort(),['chapters','index','version'])||
     typeof manifest.version!=='string'||!/^cv2-[0-9a-f]{24}$/.test(manifest.version)||
     !hash(manifest.index)||!Array.isArray(manifest.chapters))throw Error('Invalid trusted guide index');
  const rows=new Map(),members=new Map();
  function add(chapter,hashes){
    if(typeof chapter!=='string'||!/^[a-z]+(?:-[a-z]+)*$/.test(chapter)||rows.has(chapter)||
       !hashes.length||!hashes.every(hash))throw Error('Invalid trusted chapter');
    const ids=hashes.map((_,i)=>i===0?chapter:chapter+'-'+(i+1));
    rows.set(chapter,ids);
    ids.forEach((id,i)=>members.set(id,{chapter,ids,i,digest:hashes[i]}));
  }
  add('index',[manifest.index]);
  for(const row of manifest.chapters){
    if(!Array.isArray(row))throw Error('Invalid trusted chapter');
    add(row[0],row.slice(1));
  }
  if(manifest.chapters[0]?.[0]!=='safety'||Object.values(operations).some(op=>op.roots.some(id=>!rows.has(id))))
    throw Error('Missing trusted guide chapter');
  return {version:manifest.version,rows,members};
}

function checkPage(current,id,p){
  const entry=current.members.get(id);
  if(!entry)throw Error('Page outside current guide index');
  const {chapter,ids,i,digest}=entry;
  if(!record(p)||p.version!==current.version)throw Error('Inconsistent guide version');
  if(p.section!==id||p.chapter!==chapter||p.part!==i+1||p.parts!==ids.length||
     p.next!==(ids[i+1]??null)||!same(p.priorParts,ids.slice(0,i)))
    throw Error('Inconsistent guide sequence');
  if(p.end!==['END_PAGE',current.version,id,(i+1)+'/'+ids.length].join(' '))
    throw Error('Invalid page marker for '+id);
  if(p.pageSha256!==digest||pageDigest(p)!==digest||typeof p.body!=='string'||
     Buffer.byteLength(p.body)!==p.bodyBytes||sha(p.body)!==p.bodySha256)
    throw Error('Guide integrity mismatch for '+id);
  if(id==='index'){
    const listed=p.body.split('\n').filter(s=>s.startsWith('- ')).map(s=>s.split(' — ').at(-1).split(', '));
    if(!same(listed,[...current.rows.values()].slice(1)))throw Error('Guide contents disagree with trusted index');
  }
}

// The trusted source is bound at construction, outside the per-request API.
// Only successful sets of static pages are cached. Never cache task decisions.
export function createGuideVerifier(loadCurrent=localIndex){
  let current,cache=new Map();
  const retired=new Set();
  function refresh(){
    const {manifest,digest}=loadCurrent();
    const json=JSON.stringify(manifest);
    if(!hash(digest)||!json||sha(json)!==digest)throw Error('Untrusted guide index');
    if(current?.digest===digest)return;
    const next=compileIndex(JSON.parse(json));
    if(current?.version===next.version||retired.has(next.version))
      throw Error('Conflicting or retired guide version');
    if(current)retired.add(current.version);
    cache.clear();
    current={...next,digest};
  }

  function verify(received,input){
    try{
      refresh();
      const {section,roots,conditions}=intent(input);
      if(!current.members.has(section))throw Error('Page outside current guide index');
      if(!plain(received))throw Error('Missing guide pages');
      // Validate every newly supplied page, even a late, surplus continuation.
      // Private copies prevent later changes to the caller's objects.
      const batch=new Map();
      for(const [id,value] of Object.entries(received)){
        const p=structuredClone(value);
        checkPage(current,id,p);
        batch.set(id,p);
      }
      const verified=new Map();
      function read(id){
        if(verified.has(id))return verified.get(id);
        const p=batch.get(id)??cache.get(id);
        if(!p)throw Error('Missing guide page '+id);
        if(!batch.has(id))checkPage(current,id,p);
        verified.set(id,p);
        return p;
      }
      read('index');
      const lookup=read(section);
      const chapters=new Set(['safety',...roots,lookup.chapter]);
      // Set iteration also visits newly discovered chapters, once per selection.
      for(const chapter of chapters){
        const row=current.rows.get(chapter);
        if(!row)throw Error('Missing trusted guide chapter');
        for(const id of row){
          const p=read(id);
          for(const dep of p.requires)chapters.add(dep);
          for(const [key,target] of Object.entries(p.requiresWhen)){
            if(!knownConditions.includes(key))throw Error('Unknown guide condition');
            if(decision(conditions,key))chapters.add(target);
          }
        }
      }
      cache=verified;
      return [...current.members.keys()].filter(id=>verified.has(id));
    }catch(error){
      cache.clear();
      throw error;
    }
  }
  return Object.freeze({verify});
}

// One-shot entry point. The caller must provide all required pages every time.
export function verifyGuideSelection(received,input){
  return createGuideVerifier().verify(received,input);
}
