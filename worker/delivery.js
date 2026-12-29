// A status receipt can only be created by the owner, after pairing. Never
// dispatch commands from read_signin_review, even for older plugin clients.
const reportLifetime=24*hourMs;
async function shareHostedReport(query,owner,b,now,changed){
 if(b.op==='stopReport'){
   if(!exact(b,['op','run','nonce'])||!validId(b.run)||!validId(b.nonce))return wrongShape();
   const remove=await query('UPDATE standby_checks SET report_nonce=NULL,report_hash=NULL,report_end=NULL WHERE owner=? AND run=? AND report_nonce=?',
    owner,b.run,b.nonce).run();
   return remove.meta.changes===1?json({shared:false}):changed();
 }
 if(!exact(b,['op','run','id','binding'])||![b.run,b.id,b.binding].every(validId))return wrongShape();
 const nonce=randomId(),digest=await hash(await reportRef(b.binding,b.id,b.run,nonce));
 const account=await permissionAccount(b.binding);
 // A request-only handle cannot enable a report or derive its private receipt.
 // Only one live receipt at a time. A replacement never revives the old one.
 const res=await query("UPDATE standby_checks SET report_nonce=?,report_hash=?,report_end=MIN(?,(SELECT expires FROM agent_permissions WHERE id=? AND owner=?)) "+
   "WHERE owner=? AND run=? AND grant_id=? AND armed>? AND (report_end IS NULL OR report_end<=?) AND "+currentGrant+
   " AND EXISTS (SELECT 1 FROM agent_permissions WHERE owner=? AND id=? AND account=? AND expires>?)",
   nonce,digest,now+reportLifetime,b.id,owner,owner,b.run,b.id,now-historyWindow+reportLifetime,now,owner,b.id,account,now).run();
 return res.meta.changes===1?json({shared:true}):changed();
}
function effectiveRunState(row,now){
 let status=row?.state||'unavailable';
 if(['armed','queued','running'].includes(status)){
   if(row.expires<=now)status='expired';
   else if(!row.allowed)status='cancelled';
   else if(row.seen<=now-hostSilence)status='interrupted';
 }
 return status;
}
async function readHostedReport(query,owner,id,now){
 // All output fields come from a fixed vocabulary. A result applies to this
 // run at its observation time only. Never echo IDs, activity or free text.
 const row=await query("SELECT task,platform,state,result,expires,seen,armed,started,finished,report_end,1 AS allowed"+promptStatusColumns+" FROM standby_checks "+
   "WHERE owner=? AND report_hash=? AND report_end>? AND armed>? AND "+currentGrant+
   " AND EXISTS (SELECT 1 FROM agent_permissions p WHERE p.owner=standby_checks.owner AND p.id=standby_checks.grant_id AND p.expires>=standby_checks.report_end)",
   owner,await hash(id),now,now-historyWindow).first();
 if(!row)return null;
 const state=effectiveRunState(row,now);
 return JSON.stringify({
   status:'hosted_report',readOnly:true,task:row.task,platform:row.platform,
   browser:'separate_agents_api',state,result:state==='done'&&standbyResults.includes(row.result)?row.result:null,
   recordedAt:new Date(row.finished??row.started??row.armed).toISOString(),
   expiresAt:new Date(row.report_end).toISOString(),
   credentialAccess:false,signInVerified:false,runCreated:false,
   next:'Report this one separate browser result with its timestamp. Never use it to start a check, request access or infer the current account or session.',
   ...privatePromptHint(row,state,now)
 });
}
// Device discovery is separate from an approved standby ticket. A fresh signed
// presence can request only the preparation of a new *public* pairing key.
// It never submits a login, issues a grant, supplies a key or starts a browser.
const linkWindow=30*24*hourMs,linkFresh=90000,linkDrift=60000;
const dropLinkRights="read_nonce=NULL,read_hash=NULL,read_end=NULL,prepare_hash=NULL,prepare_grant=NULL,prepare_end=NULL,request_id=NULL,request_end=NULL";
async function hostPresence(db,query,b,now){
 if(!exact(b,['op','device','key','task','platform','stamp','state','slot','signature'])||
   !validId(b.device)||!Number.isSafeInteger(b.stamp)||Math.abs(b.stamp-now)>linkDrift||!await verifyLinkProof(b))return wrongShape();
 if(b.op==='probe'){
   if(b.state!=='link_only')return wrongShape();
   await query("SELECT public_key,signature,request_end FROM linked_hosts WHERE device=? AND 0",b.device).first();
   return json({protocol:'creator-link/v1',signatureVerified:true,store:'available',runCreated:false,linked:false});
 }
 const pulse=randomId(),keys=[b.device,b.task,b.platform,b.key,pulse];
 const validSlot="EXISTS(SELECT 1 FROM standby_checks s WHERE s.host=? AND s.task=? AND s.platform=? AND s.state='waiting' AND s.pair_end>? AND s.seen>?)";
 const hasSlot=b.state==='waiting';
 // A matching signed P-256 heartbeat, restricted to the original scope, can
 // replace a pairing window. Replayed heartbeats cannot extend its lifetime.
 const insert=query(
   "INSERT INTO linked_hosts(device,task,platform,public_key,pulse,stamp,seen,state,slot,signature) "+
   "SELECT ?,?,?,?,?,?,?,?,?,? WHERE ((SELECT COUNT(*) FROM linked_hosts)<32 OR EXISTS (SELECT 1 FROM linked_hosts WHERE device=?)) "+
   (hasSlot?"AND "+validSlot+" ":"")+
   "ON CONFLICT(device) DO UPDATE SET pulse=excluded.pulse,stamp=excluded.stamp,seen=excluded.seen,state=excluded.state,slot=excluded.slot,signature=excluded.signature "+
   "WHERE excluded.stamp>linked_hosts.stamp AND linked_hosts.public_key=excluded.public_key AND linked_hosts.platform=excluded.platform AND linked_hosts.task=excluded.task",
   ...keys,b.stamp,now,b.state,b.slot,b.signature,b.device,...(hasSlot?[b.slot,b.task,b.platform,now,now-hostSilence]:[]));
 const match="device=? AND pulse=?";
 const params=[b.device,pulse];
 const [,,write,ask]=await db.batch([
    query("DELETE FROM linked_hosts WHERE (owner IS NULL AND seen<?) OR (until IS NOT NULL AND until<=? AND seen<?)",now-180000,now,now-180000),
    query("UPDATE linked_hosts SET owner=NULL,linked=NULL,until=NULL,"+dropLinkRights+" WHERE device=? AND until<=?",b.device,now),
    insert,
    query("SELECT CASE WHEN owner IS NOT NULL AND until>? AND state='available' AND request_end>? THEN request_id END AS request FROM linked_hosts WHERE "+match,now,now,...params),
    // At most once. A lost reply requires an explicit owner action. A
    // duplicate heartbeat cannot read or consume another pending request.
    query("UPDATE linked_hosts SET request_id=NULL,request_end=NULL WHERE "+match+" AND request_id IS NOT NULL",...params)
 ]);
 if(write.meta.changes!==1||ask.results.length!==1)return unavailable();
 return json({accepted:true,prepare:ask.results[0].request!==null});
}
async function linkedDashboard(query,owner,now){
 const rows=await query("SELECT device,platform,task,public_key AS key,stamp,state,slot,signature,seen,until,request_end AS pending, "+
   "CASE WHEN read_end>? THEN read_nonce END AS readNonce, CASE WHEN read_end>? THEN read_end END AS readEnd, "+
   "CASE WHEN prepare_end>? AND prepare_hash IS NOT NULL THEN prepare_grant END AS prepareGrant, "+
   "CASE WHEN prepare_end>? AND prepare_hash IS NOT NULL THEN prepare_end END AS prepareEnd "+
   "FROM linked_hosts WHERE owner=? AND until>? ORDER BY linked DESC,device LIMIT 12",now,now,now,now,owner,now).all();
 return rows.results;
}
async function hostLinkOwner(db,query,owner,b,now,changed){
 if(!validId(b.device))return wrongShape();
 if(b.op==='linkDevice'){
   if(!exact(b,['op','device']))return wrongShape();
   const added=await query("UPDATE linked_hosts SET owner=?,linked=?,until=?,"+dropLinkRights+" "+
    "WHERE device=? AND (owner IS NULL OR until<=?) AND seen>? AND stamp>? AND state!='offline' "+
    "AND (SELECT COUNT(*) FROM linked_hosts WHERE owner=? AND until>?)<12",owner,now,now+linkWindow,b.device,now,now-linkFresh,now-linkFresh-linkDrift,owner,now).run();
   return added.meta.changes===1?json({linked:true}):changed();
 }
 if(b.op==='forgetDevice'){
   if(!exact(b,['op','device']))return wrongShape();
   const [result]=await db.batch([
     query("UPDATE linked_hosts SET owner=NULL,linked=NULL,until=NULL,"+dropLinkRights+" WHERE device=? AND owner=? RETURNING device",b.device,owner),
     query("UPDATE standby_checks SET ticket=NULL,lease=NULL,finished=?,state='cancelled' WHERE owner=? AND linked_device=? AND state IN "+activeStates,now,owner,b.device)
   ]);
   return result.results?.length===1&&result.results[0].device===b.device?json({linked:false}):changed();
 }
 if(!exact(b,['op','device','binding','id'])||!validId(b.binding)||!validId(b.id))return wrongShape();
 const account=await permissionAccount(b.binding);
 const asked=await query("UPDATE linked_hosts SET request_id=?,request_end=?,prepare_hash=NULL,prepare_grant=?,prepare_end=NULL WHERE device=? AND owner=? AND until>? AND state='available' "+
    "AND seen>? AND stamp>? AND (request_end IS NULL OR request_end<=?) "+
    "AND EXISTS (SELECT 1 FROM agent_permissions p WHERE p.id=? AND p.owner=? AND p.task=linked_hosts.task AND p.platform=linked_hosts.platform "+
    "AND p.account=? AND p.login=1 AND p.pairing=1 AND p.revoked IS NULL AND p.expires>?) "+
    "AND NOT EXISTS (SELECT 1 FROM standby_checks s WHERE s.owner=? AND s.linked_device=? AND s.state IN "+activeStates+")",
    randomId(),now+linkFresh,b.id,b.device,owner,now+linkFresh,now-linkFresh,now-linkFresh-linkDrift,now,b.id,owner,account,now,owner,b.device).run();
 return asked.meta.changes===1?json({requested:true}):changed();
}
// Reading host availability, requesting ONE temporary public key, and
// stopping a specifically delegated run are independent capabilities.
// The original start trigger cannot cancel a run unless its owner opted in.
const linkTools=[
 {name:'prepare_host_pairing',description:'Request one temporary public pairing key on the owner’s linked host. Only for an explicitly authorized task, after a fresh host availability check. Never initiates a login, provides credentials or starts a browser. Cannot bypass prompts or holds. Do not retry.',
  inputSchema:{type:'object',properties:{
   task:standbySchema.properties.task,platform:standbySchema.properties.platform,
   preparation:{type:'string',pattern:'^[a-f0-9]{32}$',description:'Private one-use preparation reference from the owner for this task. Never use a status receipt, login, trigger, or code.'}
  },required:['task','platform','preparation'],additionalProperties:false},
  annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:true,openWorldHint:true}},
 {name:'stop_hosted_check',description:'Stop further submissions for one exact hosted run, only when the original task has owner permission to stop and explicit stop instructions. Does not log out, cancel external actions or undo a submission. Read the same run to verify. Never retry.',
  inputSchema:standbySchema,annotations:{readOnlyHint:false,destructiveHint:true,idempotentHint:true,openWorldHint:false}}
];
async function hostRightOwner(query,owner,b,now,changed){
 if(!validId(b.device))return wrongShape();
 if(b.op==='endHostShare'){
   if(!exact(b,['op','device','nonce'])||!validId(b.nonce))return wrongShape();
   const remove=await query("UPDATE linked_hosts SET "+dropLinkRights+" WHERE owner=? AND device=? AND read_nonce=?",owner,b.device,b.nonce).run();
   return remove.meta.changes===1?json({shared:false}):changed();
 }
 const prepare=b.id!==null;
 if(!exact(b,['op','device','hours','id','binding'])||![1,24,168].includes(b.hours)||
    (prepare?(!validId(b.id)||!validId(b.binding)):b.binding!==null))return wrongShape();
 const nonce=randomId(),readHash=await hash(await hostReadRef(b.device,nonce));
 const askHash=prepare?await hash(await hostAskRef(b.binding,b.id,b.device,nonce)):null;
 // A preparation grant lasts at most one hour. It cannot outlive the
 // matching login permission. Reading availability has its own deadline.
 const end=now+b.hours*hourMs;
 const row=await query(
    "UPDATE linked_hosts SET read_nonce=?,read_hash=?,read_end=MIN(?,until),prepare_hash=?,prepare_grant=?,prepare_end="+
    (prepare?"MIN(?,until,(SELECT expires FROM agent_permissions WHERE id=? AND owner=?))":"NULL")+
    " WHERE owner=? AND device=? AND until>? AND (read_end IS NULL OR read_end<=?) "+
    (prepare?"AND state='available' AND seen>? AND (request_end IS NULL OR request_end<=?) "+
    "AND EXISTS(SELECT 1 FROM agent_permissions p WHERE p.owner=? AND p.id=? AND p.account=? "+
    "AND p.task=linked_hosts.task AND p.platform=linked_hosts.platform AND p.revoked IS NULL AND p.login=1 AND p.pairing=1 AND p.expires>?)":""),
    nonce,readHash,end,askHash,b.id,...(prepare?[now+hourMs,b.id,owner]:[]),owner,b.device,now,now,
    ...(prepare?[now-linkFresh,now,owner,b.id,await permissionAccount(b.binding),now]:[])).run();
 return row.meta.changes===1?json({shared:true}):changed();
}
async function readHostStatus(query,owner,id,now){
 const row=await query("SELECT task,platform,seen,state,slot,stamp,signature,public_key AS key,device,read_end FROM linked_hosts "+
   "WHERE owner=? AND read_hash=? AND read_end>? AND until>=read_end",owner,await hash(id),now).first();
 if(!row||!await verifyLinkProof(row))return null;
 const state=row.seen<=now-linkFresh||Math.abs(row.stamp-row.seen)>linkDrift?'offline':row.state;
 return JSON.stringify({status:'host_status',readOnly:true,task:row.task,platform:row.platform,
    state,lastSeen:new Date(row.seen).toISOString(),expiresAt:new Date(row.read_end).toISOString(),
    credentialAccess:false,signInVerified:false,runCreated:false,
    next:'This is host availability only. It cannot confirm account access or authorize work. No login, prompts, credentials or browser checks.'});
}
async function handlePrepareTool(db,uid,args,answer){
 if(!exact(args,linkTools[0].inputSchema.required)||!validId(args.preparation)||!reviewTasks.includes(args.task)||
   !reviewSites.includes(args.platform)||(args.task==='threads_reader'&&args.platform!=='threads'))
    return answer('Use the original one-time pairing instructions only.',true);
 const owner=await reviewOwner(uid),now=Date.now();
 const res=await db.prepare(
    "UPDATE linked_hosts SET request_id=?,request_end=MIN(?,prepare_end),prepare_hash=NULL,prepare_end=NULL "+
    "WHERE owner=? AND task=? AND platform=? AND prepare_hash=? AND prepare_end>? AND read_end>? AND until>? "+
    "AND state='available' AND seen>? AND (request_end IS NULL OR request_end<=?) "+
    "AND EXISTS (SELECT 1 FROM agent_permissions p WHERE p.owner=linked_hosts.owner AND p.id=linked_hosts.prepare_grant "+
    "AND p.task=linked_hosts.task AND p.platform=linked_hosts.platform AND p.login=1 AND p.pairing=1 AND p.expires>? AND p.revoked IS NULL) "+
    "AND NOT EXISTS (SELECT 1 FROM standby_checks s WHERE s.owner=linked_hosts.owner AND s.linked_device=linked_hosts.device AND s.state IN "+activeStates+")"
   ).bind(randomId(),now+linkFresh,owner,args.task,args.platform,await hash(args.preparation),now,now,now,now-linkFresh,now,now).run();
 return answer(JSON.stringify({status:res.meta.changes===1?'preparation_requested':'unavailable',credentialAccess:false,signInVerified:false,
   runCreated:false,next:'Do not repeat. The owner can check the pairing in Agent access. No login was authorized.'}));
}
