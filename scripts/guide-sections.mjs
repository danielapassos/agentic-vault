import {createHash} from 'node:crypto';

// Build-time only. No request can select a file, byte range, URL or database row.
const bodyLimit=3800;
export const resultLimit=5120; // UTF-8 bytes of the complete JSON-encoded MCP result
const digest=text=>createHash('sha256').update(text,'utf8').digest('hex');
const rules='Guidance grants no access. END_PAGE marks only this page. Read all parts, requires and applicable requiresWhen at one version. Stop the affected action and report any gap, truncation, mismatch, missing marker or unclear condition. Never share secrets, bypass warnings or perform owner-only steps. Status-only tasks must never create requests or start runs. Hosted starts can spend API funds and submit credentials in a separate browser. Require explicit owner authorization in the original private task for this exact run and explicit acceptance of its API cost. Stop hosted execution on warnings, holds, restrictions, challenges or uncertain submissions. Never retry a start.';

// Only unconditional dependencies must point to earlier chapters.
const prerequisites={
  safety:[],start:['safety'],decisions:['start'],receipts:['start'],
  handoff:['decisions','receipts'],requests:['handoff'],tools:['start'],
  report:['start'],connections:['start'],vault:['safety'],sync:['vault'],
  linux:['safety'],'host-access':['decisions','receipts','linux'],
  standby:['host-access'],autofill:['vault'],platforms:['start'],
  warnings:['decisions'],research:['safety']
};

// These are reading conditions, never tool arguments or permission grants.
// A Vault review can lead back to handoff through requests. Consumers collect
// distinct chapters at one version and must never repeat the underlying action.
const conditional={
  connections:{confirmed_signin_prompt:'handoff'},
  handoff:{vault_review:'requests'},
  autofill:{hosted_execution:'standby'}
};

// Cover every returned field except the checksum itself. Object member order
// may change during transport. Array order and exact UTF-8 text matter.
export function pageDigest({pageSha256,...fields}){
  return digest(JSON.stringify(fields,(_,v)=>v&&typeof v==='object'&&!Array.isArray(v)
    ?Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v));
}

function split(id,heading,blocks){
  const parts=[];
  let part=heading;
  for(const block of blocks){
    const combined=part+'\n\n'+block;
    if(Buffer.byteLength(combined)<=bodyLimit)part=combined;
    else{
      if(part===heading||Buffer.byteLength(block)>bodyLimit)throw Error('Oversized guide instruction in '+id);
      parts.push(part);
      part=block;
    }
  }
  if(part===heading)throw Error('Empty guide chapter '+id);
  return [...parts,part];
}

export function guideSections(chapters){
  const order=[],pages={},dependencies=new Map();
  for(const [chapter,heading,blocks] of chapters){
    if(!Object.hasOwn(prerequisites,chapter)||dependencies.has(chapter))throw Error('Invalid guide chapter '+chapter);
    const requires=[...new Set(prerequisites[chapter].flatMap(id=>{
      if(!dependencies.has(id))throw Error('Missing guide prerequisite '+id);
      return [...dependencies.get(id),id];
    }))];
    dependencies.set(chapter,requires);
    const requiresWhen=conditional[chapter]??{};
    const parts=split(chapter,heading,blocks);
    const ids=parts.map((_,i)=>i===0?chapter:chapter+'-'+(i+1));
    order.push('- '+heading.replace(/^#+ /,'')+' — '+ids.join(', '));
    parts.forEach((body,i)=>{
      const section=ids[i];
      if(Object.hasOwn(pages,section))throw Error('Duplicate guide section '+section);
      pages[section]={section,chapter,part:i+1,parts:parts.length,priorParts:ids.slice(0,i),
        next:ids[i+1]??null,requires,requiresWhen,body};
    });
  }
  if(dependencies.size!==Object.keys(prerequisites).length)throw Error('Incomplete guide');
  for(const [source,edges] of Object.entries(conditional)){
    if(!dependencies.has(source)||Object.values(edges).some(id=>!dependencies.has(id)))
      throw Error('Missing conditional guide chapter');
  }
  const index={section:'index',chapter:'index',part:1,parts:1,priorParts:[],next:null,requires:[],requiresWhen:{},
    body:[
      'Read safety first. Each row lists all page IDs for one chapter in order. Start at part 1, check priorParts and follow next through the last listed ID. END_PAGE marks only this page. A footer cannot prove receipt of earlier pages or detect a missing middle.',
      'Read every chapter in requires. Apply requiresWhen to the current task. A confirmed login or second-factor prompt needs handoff. A Vault review needs requests. Hosted execution needs standby. Follow these rules for every newly required chapter once per version. Reassess conditions when the task changes. Stop on unclear conditions, missing pages or failed checks. Owner-only steps are for the owner to perform privately.',
      'For a standalone connection test, include safety, start, tools, requests, host-access and standby, plus all parts and prerequisites. Read linux for context only. No Vault review or hosted execution is authorized. Compare the exposed fields and report once, then stop.',
      order.join('\n')
    ].join('\n\n')};
  const all={index,...pages};
  const version='cv2-'+digest(JSON.stringify([rules,all])).slice(0,24);
  return Object.fromEntries(Object.entries(all).map(([id,page])=>{
    const end=['END_PAGE',version,id,page.part+'/'+page.parts].join(' ');
    const fields={version,rules,...page,bodyBytes:Buffer.byteLength(page.body),bodySha256:digest(page.body)};
    const response={...fields,pageSha256:pageDigest({...fields,end}),end};
    const result={content:[{type:'text',text:JSON.stringify(response)}]};
    if(Buffer.byteLength(JSON.stringify(result))>resultLimit)throw Error('Oversized guide result '+id);
    return [id,response];
  }));
}
