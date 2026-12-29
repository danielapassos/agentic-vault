// A private Site relays only a sealed, owner-approved single-use ticket.
// Browser owners, task triggers and the outbound host have disjoint routes.
// No route here signs into the ChatGPT browser or returns a login to an agent.
const hostId=s=>typeof s==='string'&&/^[a-f0-9]{24}$/.test(s);
const secretId=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const shaHex=async s=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',utf.encode(s))),b=>b.toString(16).padStart(2,'0')).join('');
const standbyResults=['observed','signed_out','verification','approval','blocked','unknown','uncertain','review','unreachable','recycled','budget','expired','changed'];
const activeStates="('armed','queued','running')";
const hostSilence=120000;
const currentGrant="EXISTS (SELECT 1 FROM agent_permissions p WHERE p.owner=standby_checks.owner AND p.id=standby_checks.grant_id "+
 "AND p.task=standby_checks.task AND p.platform=standby_checks.platform AND p.revoked IS NULL AND p.login=1 AND p.pairing=1 AND p.code>=standby_checks.code AND p.expires>=standby_checks.expires)";
const usableHost="expires>? AND seen>? AND "+currentGrant;
const standbySchema={type:'object',properties:{
 task:{type:'string',enum:reviewTasks},platform:{type:'string',enum:reviewSites},
 run:{type:'string',pattern:'^[a-f0-9]{32}$',description:'One-run ID from the owner’s private hosted check.'},
 trigger:{type:'string',pattern:'^[a-f0-9]{32}$',description:'Private, single-run reference from the original task only. Never use a password, a code or an ordinary review reference.'}
},required:['task','platform','run','trigger'],additionalProperties:false};
const standbyTools=[
 {name:'start_hosted_check',description:'May spend API funds and submit one login on a SEPARATE Agents API browser. Only when the owner explicitly directs this task to start this exact preauthorized check and accepts cost. Never for a status-only task, security warning, hold or uncertain submission. Never send credentials. Cannot sign into this ChatGPT browser. Do not retry.',
  inputSchema:standbySchema,annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:true,openWorldHint:true}},
 {name:'read_hosted_check',description:'Read a redacted status for a single hosted check from its original task instructions. Never guesses, queues work or verifies a different session. No credentials.',
  inputSchema:standbySchema,annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false}}
];
function standbySweep(query,now,host=null){
 // Fail closed on a missing heartbeat. Only the process that holds the
 // ephemeral private key can receive the ticket. A lost claim never requeues.
 const one=host?"host=? AND ":"",params=host?[host]:[];
 return [
  query("DELETE FROM standby_checks WHERE "+one+"((state='waiting' AND (pair_end<=? OR seen<=?)) OR finished<=?)",...params,now,now-hostSilence,now-historyWindow),
  query("UPDATE standby_checks SET ticket=NULL,lease=NULL,finished=?,state=CASE WHEN expires<=? THEN 'expired' WHEN seen<=? THEN 'interrupted' ELSE 'cancelled' END "+
    "WHERE "+one+"state IN "+activeStates+" AND NOT ("+usableHost+")",now,now,now-hostSilence,...params,now,now-hostSilence)
 ];
}
async function standbyDashboard(query,owner,now){
 for(const step of standbySweep(query,now))await step.run();
 const rows=await query("SELECT run,grant_id AS permission,task,platform,armed,expires,started,finished,state,result,code,seen,allow_stop AS allowStop,"+
   "(trigger_hash IS NOT NULL) AS byTask,CASE WHEN report_end>? THEN report_nonce END AS reportNonce,CASE WHEN report_end>? THEN report_end END AS reportEnd "+
   "FROM standby_checks WHERE owner=? AND armed>? ORDER BY (state IN ('armed','queued','running')) DESC,armed DESC,run LIMIT 80",now,now,owner,now-historyWindow).all();
 return rows.results;
}
function looksSealed(s){
 if(typeof s!=='string'||s.length>16384)return false;
 const [header,key,iv,ct,tag,...extra]=s.split('.');
 return !extra.length&&header==='eyJhbGciOiJSU0EtT0FFUC0yNTYiLCJlbmMiOiJBMjU2R0NNIiwidHlwIjoiY3YtZmlsbCtqd2UifQ'&&
   key?.length===512&&iv?.length===16&&ct?.length>150&&tag?.length===22&&
   [key,iv,ct,tag].every(part=>/^[A-Za-z0-9_-]+$/.test(part));
}
async function standbyOwner(db,query,owner,b,now,changed){
 if(b.op==='standbyStop'){
   if(!exact(b,['op','run'])||!validId(b.run))return wrongShape();
   const row=await query("UPDATE standby_checks SET ticket=NULL,lease=NULL,finished=?,state='cancelled' WHERE owner=? AND run=? AND state IN "+activeStates,now,owner,b.run).run();
   return row.meta.changes===1?json({stopped:true}):changed();
 }
 const keys=['op','host','binding','id'];
 const arm=b.op==='standbyArm';
 const stopping=arm&&Object.hasOwn(b,'allowStop');
 if(stopping){
   if(typeof b.allowStop!=='boolean'||(b.immediate&&b.allowStop))return wrongShape();
   keys.push('allowStop');
 }
 const linked=Object.hasOwn(b,'device');
 if(linked){
   if(!validId(b.device))return wrongShape();
   keys.push('device');
 }
 if(arm)keys.push('run','expires','ticket','code','immediate','acceptCost');
 if(!exact(b,keys)||!hostId(b.host)||!validId(b.binding)||!validId(b.id))return wrongShape();
 const account=await permissionAccount(b.binding);
 const scope="host=? AND state='waiting' AND pair_end>? AND seen>? AND EXISTS (SELECT 1 FROM agent_permissions p "+
   "WHERE p.id=? AND p.owner=? AND p.account=? AND p.task=standby_checks.task AND p.platform=standby_checks.platform "+
   "AND p.revoked IS NULL AND p.login=1 AND p.pairing=1 AND p.expires>=? AND p.code>=?)";
 const fields=[b.host,now,now-hostSilence,b.id,owner,account];
 const connected=linked?" AND EXISTS (SELECT 1 FROM linked_hosts l WHERE l.owner=? AND l.device=? AND l.slot=standby_checks.host AND l.state='waiting' "+
    "AND l.task=standby_checks.task AND l.platform=standby_checks.platform AND l.seen>? AND l.until>=?)":"";
 const live=linked?[owner,b.device,now-linkFresh,arm?b.expires:now+1]:[];
 if(!arm){
   const r=await query("SELECT descriptor FROM standby_checks WHERE "+scope+connected,...fields,now+1,0,...live).first();
   return r?json({pair:r.descriptor}):changed();
 }
 if(!validId(b.run)||!Number.isSafeInteger(b.expires)||b.expires<=now||b.expires>now+8*hourMs||
    !looksSealed(b.ticket)||typeof b.code!=='boolean'||typeof b.immediate!=='boolean'||b.acceptCost!==true)return wrongShape();
 const trigger=b.immediate?null:await hash(await standbyRef(b.binding,b.id,b.run));
 const state=b.immediate?'queued':'armed';
 const [,,update]=await db.batch([...standbySweep(query,now),
   query("UPDATE standby_checks SET descriptor=NULL,owner=?,grant_id=?,run=?,trigger_hash=?,code=?,armed=?,expires=?,ticket=?,state=?,linked_device=?,allow_stop=? WHERE "+
    scope+connected+" AND allow_code>=? AND NOT EXISTS (SELECT 1 FROM standby_checks s WHERE s.owner=? AND s.grant_id=? AND s.state IN "+activeStates+")",
    owner,b.id,b.run,trigger,+b.code,now,b.expires,b.ticket,state,linked?b.device:null,b.allowStop===true?1:0,...fields,b.expires,+b.code,...live,+b.code,owner,b.id)
 ]);
 return update.meta.changes===1?json({run:b.run,state}):changed();
}
async function handleStandbyTool(db,uid,name,args,answer){
 if(!exact(args,standbySchema.required)||!validId(args.run)||!validId(args.trigger)||
    !reviewTasks.includes(args.task)||!reviewSites.includes(args.platform)||(args.task==='threads_reader'&&args.platform!=='threads'))
   return answer('Use the original private hosted-check instructions only.',true);
 const owner=await reviewOwner(uid),query=(sql,...p)=>db.prepare(sql).bind(...p);
 const where="owner=? AND task=? AND platform=? AND run=? AND trigger_hash=? AND armed>?";
 const now=Date.now(),params=[owner,args.task,args.platform,args.run,await hash(args.trigger),now-historyWindow];
 // The read-only tool never writes. A duplicate start cannot enqueue twice.
 if(name==='start_hosted_check')await query("UPDATE standby_checks SET state='queued' WHERE state='armed' AND "+where+" AND "+usableHost,...params,now,now-hostSilence).run();
 if(name==='stop_hosted_check'){
   const stopped=await query("UPDATE standby_checks SET ticket=NULL,lease=NULL,finished=?,state='cancelled' "+
     "WHERE state IN "+activeStates+" AND allow_stop=1 AND "+where+" AND "+usableHost,now,...params,now,now-hostSilence).run();
   return answer(JSON.stringify({status:stopped.meta.changes===1?'cancelled':'unconfirmed',credentialAccess:false,signInVerified:false,
     next:'Read the original run once. A submitted sign-in cannot be undone. Never retry or send another command.'}));
 }
 const row=await query("SELECT state,result,expires,seen,"+currentGrant+" AS allowed FROM standby_checks WHERE "+where,...params).first();
 const status=effectiveRunState(row,now);
 const next=({armed:'Start only once with explicit owner authorization for this exact run and explicit acceptance of API cost. The separate Agents API browser may submit credentials and incur charges.',
    queued:'Read this same check later. Do not start it again.',running:'Read this same check later. Do not start it again.',
    done:'Report this outcome for the separate hosted browser only. Do not retry or infer account identity.'
  })[status]||'Stop. Leave this platform paused and review with the owner.';
 return answer(JSON.stringify({status,result:status==='done'?row.result:null,browser:'separate_agents_api',credentialAccess:false,signInVerified:false,next}));
}
async function registerStandby(query,b,now,digest){
 if(!exact(b,['op','host','proof','descriptor'])||typeof b.descriptor!=='string'||b.descriptor.length>2200||
    (await shaHex(b.descriptor)).slice(0,24)!==b.host)return wrongShape();
 let d;
 try{d=JSON.parse(b.descriptor)}catch{return wrongShape()}
 if(!exact(d,['format','origin','task','expires','challenge','public_key','allow_code'])||d.format!=='creator-standby/v1'||
    !reviewTasks.includes(d.task)||!Number.isSafeInteger(d.expires)||d.expires*1000<=now||d.expires*1000>now+910000||
    d.challenge!==digest||typeof d.allow_code!=='boolean'||typeof d.public_key!=='string'||!/^[A-Za-z0-9+/]{540,850}={0,2}$/.test(d.public_key))return wrongShape();
 const platform=reviewSites.find(p=>['https://'+p+'.com','https://www.'+p+'.com'].includes(d.origin));
 if(!platform||(d.task==='threads_reader'&&platform!=='threads'))return wrongShape();
 // Only a small number of live host slots can be created on the private Site.
 for(const step of standbySweep(query,now))await step.run();
 const res=await query("INSERT OR IGNORE INTO standby_checks(host,proof_hash,descriptor,created,seen,pair_end,task,platform,allow_code) "+
   "SELECT ?,?,?,?,?,?,?,?,? WHERE (SELECT COUNT(*) FROM standby_checks WHERE state='waiting')<16",
   b.host,digest,b.descriptor,now,now,d.expires*1000,d.task,platform,+d.allow_code).run();
 return res.meta.changes===1?json({state:'waiting'}):unavailable();
}
async function handleStandbyHost(request,url,db){
 // Sites dispatch consumes the private Site's service token. A visitor or
 // browser-origin request is never a host, even with the right token.
 const h=request.headers;
 if(request.method!=='POST'||url.search||url.protocol!=='https:'||h.get('x-creator-host')!=='1'||
    ['origin','sec-fetch-site','cookie','oai-authenticated-user-id','oai-authenticated-user-email'].some(k=>h.has(k)))return unavailable();
 if(!/^application\/json(?:\s*;|$)/i.test(h.get('content-type')||'')||Number(h.get('content-length'))>4096)return wrongShape();
 let b;
 try{const raw=await request.text();if(raw.length>4096)return wrongShape();b=JSON.parse(raw)}catch{return wrongShape()}
 if(b?.op==='ready'&&exact(b,['op'])){
   // Only check the deployed schema. No record selection, writes or login.
   await db.prepare('SELECT run,host,trigger_hash,lease FROM standby_checks WHERE host=? AND 0').bind('ready').first();
   return json({protocol:'creator-standby/v1',store:'available',runCreated:false});
 }
 if(b?.op==='presence'||b?.op==='probe')return hostPresence(db,(sql,...args)=>db.prepare(sql).bind(...args),b,Date.now());
 if(!hostId(b?.host)||!secretId(b.proof))return wrongShape();
 const digest=await shaHex(b.proof),query=(sql,...args)=>db.prepare(sql).bind(...args),now=Date.now();
 if(b.op==='register')return registerStandby(query,b,now,digest);
 const keys=['op','host','proof'],match="host=? AND proof_hash=?",values=[b.host,digest];
 if(b.op==='close'&&exact(b,keys)){
   await db.batch([query("DELETE FROM standby_checks WHERE "+match+" AND state='waiting'",...values),
    query("UPDATE standby_checks SET state='interrupted',ticket=NULL,lease=NULL,finished=? WHERE "+match+" AND state IN "+activeStates,now,...values)]);
   return json({closed:true});
 }
 if(b.op==='poll'&&exact(b,keys)){
   const lease=randomId();
   // Claim, copy and erase the ciphertext atomically. A lost reply results
   // in interruption, never redelivery to this or any other host.
   const [,,,selection,claim]=await db.batch([
    ...standbySweep(query,now,b.host),
    query("UPDATE standby_checks SET seen=? WHERE "+match+" AND state IN ('waiting','armed','queued')",now,...values),
    query("SELECT state,CASE WHEN state='queued' THEN ticket END AS ticket,run,expires,code FROM standby_checks WHERE "+match,...values),
    query("UPDATE standby_checks SET state='running',lease=?,started=?,ticket=NULL WHERE "+match+" AND state='queued' AND "+usableHost,lease,now,...values,now,now-hostSilence)
   ]);
   const r=selection.results[0];
   if(!r||(r.state==='queued'&&claim.meta.changes!==1))return unavailable();
   if(r.state==='queued')return json({state:'claimed',lease,run:r.run,expires:r.expires,code:!!r.code,ticket:r.ticket});
   return json({state:['waiting','armed'].includes(r.state)?r.state:'closed'});
 }
 if(!['guard','finish'].includes(b.op)||!validId(b.lease)||!validId(b.run))return wrongShape();
 const finish=b.op==='finish';
 if(!exact(b,[...keys,'run','lease',...(finish?['result']:[])])||(finish&&!standbyResults.includes(b.result)))return wrongShape();
 const row=await query("UPDATE standby_checks SET seen=?"+(finish?",state='done',lease=NULL,finished=?,result=?":"")+
   " WHERE "+match+" AND run=? AND lease=? AND state='running' AND "+usableHost,
   now,...(finish?[now,b.result]:[]),...values,b.run,b.lease,now,now-hostSilence).run();
 return row.meta.changes===1?json(finish?{finished:true}:{authorized:true}):unavailable();
}
