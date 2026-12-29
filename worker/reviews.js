// Request coordination only. Labels are self-reported. Saved rules require
// a private reference. One-time requests require a separate owner decision.
// Both paths require the site's authenticated user connection.
// A card can relay a choice only after a separate, exact owner authorization.
// No tool can bind a login, issue a standing permission or mark a session signed in.
const ownerHome='https://vault.example.invalid/';
const reviewTasks=['creator','trends','threads_reader'];
const reviewSites=['instagram','threads','tiktok'];
const reviewSignals=['login','two_factor'];
const reviewTools=[
 {name:'request_signin_review',
  description:'Manual owner review only. Never request this for browser autofill. Only with explicit permission from the owner in the original task. Send its request-only permission reference and exact task, platform and observed login or two_factor signal. Never use for status-only tasks, warnings, holds or unknown prompts. Never guess a reference. On pending, show the owner the short review reference and inbox link once. This tool requests owner review only. It cannot sign in, verify sign-in or return account credentials.',
  inputSchema:{type:'object',properties:{task:{type:'string',enum:reviewTasks},platform:{type:'string',enum:reviewSites},signal:{type:'string',enum:reviewSignals},permission:{type:'string',pattern:'^[0-9a-f]{32}$',description:'Request-only reference from the owner’s private task instructions. Never use a password, token or verification code.'}},required:['task','platform','signal','permission'],additionalProperties:false},
  annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:false,openWorldHint:false}},
 {name:'read_signin_review',
  description:'With id connection_test, ready confirms review-store read access only. Host, permissions, sign-in and identity remain unverified. Compare these with the request tool available to this task without submitting a request. Otherwise read only the original receipt id. For host_status or hosted_report, report only the availability or separate browser result with its timestamp. This read cannot start a run. For a one-time request, approved_once still needs an exact, successful claim. Only a current handoff permits offering takeover through Vault in the original browser if supported. A result never supplies credentials, proves sign-in or authorizes other actions.',
  inputSchema:{type:'object',properties:{id:{type:'string',pattern:'^(connection_test|[0-9a-f]{32})$'}},required:['id'],additionalProperties:false},
  annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false}}
];
const hourMs=3600000,reviewWindow=12*hourMs,handoffWindow=600000,retainWindow=48*hourMs,historyWindow=720*hourMs;
const accessHours=[1,8,24,168,720];
const reviewOwner=uid=>hash('creator-vault-review-v1:'+uid);
const reviewStatus=(r,now)=>{
 if(!r)return 'missing';
 if(!['pending','handoff'].includes(r.state))return r.state;
 if(!r.grant_id||!r.account||r.revoked!=null)return 'revoked';
 return r.end<=now?'expired':r.state;
};
const reviewInstructions={
 pending:'Explain that the owner completes sign-in. Vault cannot autofill the current browser. Show the short reference and inbox link once. Only the owner should open the inbox. Pause this platform.',
 handoff:'Recheck the original request immediately before offering owner takeover. Require a current handoff and a supported, authorized browser in the original session. Verify visible controls after the owner returns.',
 declined:'The owner declined. Do not repeat the request.',
 cancelled:'The handoff was withdrawn. Leave this platform paused.',
 prepared:'The owner prepared a separate companion approval. Do not attempt a login or request a file.',
 expired:'This request expired. No action is authorized.',
 revoked:'Access is no longer active. Leave this platform paused.',
 blocked:'This request is not permitted. Do not guess another reference, task, account or signal. Leave this platform paused.',
 missing:'No current request on this connection. Do not create a replacement automatically.',
 conflict:'A different prompt is already pending. Keep this platform paused.',
 cooldown:'A recent request was decided. Do not repeat it. Use only the original receipt.'
};
function reviewReply(status,r){
 const result={status,signInVerified:false,credentialAccess:false,next:reviewInstructions[status]};
 if(r){
   result.id=r.id;result.reference=r.id.slice(0,8).toUpperCase();
   if(status==='pending')result.inbox=ownerHome+'#requests';
   if(status==='pending'||status==='handoff')result.expiresAt=new Date(r.end).toISOString();
 }
 return JSON.stringify(result);
}
const reviewSelect="SELECT r.id,r.task,r.platform,r.signal,r.state,r.created,r.decided,r.grant_id,p.account,p.revoked,p.pairing,"+
 "MIN(CASE WHEN r.state='handoff' THEN r.decided+600000 ELSE r.expires END,COALESCE(p.expires,r.expires)) AS end "+
 "FROM signin_reviews r LEFT JOIN agent_permissions p ON r.owner=p.owner AND r.grant_id=p.id AND r.task=p.task AND r.platform=p.platform ";
const rightSignal="((?='login' AND p.login=1) OR (?='two_factor' AND p.code=1))";
async function handleReviewTool(db,uid,name,args,answer){
 const owner=await reviewOwner(uid);
 const query=(sql,...values)=>db.prepare(sql).bind(...values);
 if(name==='read_signin_review'){
   if(exact(args,['id'])&&args.id==='connection_test'){
     try{
       if(await query('SELECT device,pulse,stamp,state,seen,until,slot,signature,read_hash,read_nonce,read_end,prepare_grant,prepare_end,prepare_hash FROM linked_hosts WHERE device=? AND 0','connection_test').first())throw Error();
       if(await query('SELECT id,owner,task,platform,signal,state,created,expires,decided,account FROM owner_prompts WHERE id=? AND 0','connection_test').first())throw Error();
       if(await query('SELECT id,owner,task,platform,receipt_hash,state,expires FROM hosted_requests WHERE id=? AND 0','connection_test').first())throw Error();
       const test=await query('SELECT r.id,r.owner,r.task,r.platform,r.signal,r.state,r.created,r.expires,r.decided,r.withdrawn,r.retired,p.account,p.handle,p.login,p.code,p.pairing,p.revoked,p.expires,p.replacement FROM signin_reviews r LEFT JOIN agent_permissions p ON p.id=r.grant_id WHERE r.id=? AND 0','connection_test').first();
       if(test||await query('SELECT host,lease,trigger_hash,allow_stop,linked_device,report_hash,report_end,report_nonce,code_mode,prompt_id,prompt_end,prompt_packet,answer_packet,request_ref FROM standby_checks WHERE run=? AND 0','connection_test').first())throw Error();
     }catch{return answer('The review store is unavailable. Leave this platform paused.',true)}
     const tool=reviewTools.find(t=>t.name==='request_signin_review');
     return answer(JSON.stringify({status:'ready',reviewStore:'available',credentialAccess:false,
       signInVerified:false,writePermissionVerified:false,requestCreated:false,
       currentBrowser:browserSignIn,
       statusReceipt:{tool:'read_signin_review',field:'id',readOnly:true,maxHours:24},hostLink:{store:'available',protocol:'creator-link/v1'},
       hostManagement:{read:'read_signin_review',prepare:linkTools[0].inputSchema.required,stop:standbySchema.required,
          tools:linkTools.map(t=>t.name),privateShell:false},
       hosted:{store:'available',requiredFields:standbySchema.required,tools:standbyTools.map(t=>t.name),hostVerified:false,runCreated:false},
       requestTool:tool.name,requiredFields:tool.inputSchema.required,hostSchemaVerified:false,
       next:'Ready confirms only review-store read access here. Host availability, permissions, browser authentication and account identity remain unverified. Confirm the request tool in this task exposes task, platform, signal and permission without calling it. Report read access separately. Missing permission means incompatible. Hidden fields mean unverified. Stop in either case. Vault cannot autofill this browser. For automatic sign-in here, stop before creating any handoff or hosted run. Only an explicit separate-browser request can use request_hosted_signin after full preflight.'}));
   }
   if(!exact(args,['id'])||!validId(args.id))return answer('Use only the original review ID or connection_test.',true);
   const row=await query(reviewSelect+'WHERE r.id=? AND r.owner=? AND r.created>?',args.id,owner,Date.now()-retainWindow).first();
   if(!row){
     const once=await readPrompt(query,owner,args.id,Date.now());
     if(once)return answer(once);
     const report=await readHostedReport(query,owner,args.id,Date.now());
     if(report)return answer(report);
     const invitation=await readPendingHosted(query,owner,args.id,Date.now());
     if(invitation)return answer(invitation);
     const device=await readHostStatus(query,owner,args.id,Date.now());
     if(device)return answer(device);
   }
   return answer(reviewReply(reviewStatus(row,Date.now()),row));
 }
 if(!exact(args,['task','platform','signal','permission'])||!validId(args.permission)||
    !reviewTasks.includes(args.task)||!reviewSites.includes(args.platform)||!reviewSignals.includes(args.signal)||
    (args.task==='threads_reader'&&args.platform!=='threads')){
   return answer('Use the exact owner-issued request reference, task, platform and signal. Read-only tasks cannot submit requests.',true);
 }
 const {task,platform,signal}=args;
 const handle=await hash(args.permission),now=Date.now();
 const scope='p.owner=? AND p.handle=? AND p.task=? AND p.platform=? AND p.revoked IS NULL AND p.expires>? AND '+rightSignal;
 const values=[owner,handle,task,platform,now,signal,signal];
 // Authorize within the insert itself. The same atomic batch handles duplicate
 // submissions and reads the resulting receipt without exposing the grant.
 const [,,result]=await db.batch([
   query("UPDATE signin_reviews SET retired=expires WHERE owner=? AND state='pending' AND expires<=? AND retired IS NULL AND "+
     "grant_id IN (SELECT p.id FROM agent_permissions p WHERE "+scope+")",owner,now,...values),
   query("INSERT OR IGNORE INTO signin_reviews(id,owner,task,platform,signal,state,created,expires,grant_id) "+
     "SELECT ?,p.owner,p.task,p.platform,?,'pending',?,MIN(p.expires,?),p.id FROM agent_permissions p WHERE "+scope+
     " AND NOT EXISTS (SELECT 1 FROM signin_reviews r WHERE r.owner=p.owner AND r.grant_id=p.id AND "+
     "(r.decided>? OR r.withdrawn>? OR (r.state IN ('declined','cancelled') AND r.expires>?)))",
     randomId(),signal,now,now+reviewWindow,...values,now-handoffWindow,now-handoffWindow,now),
   query("SELECT r.id,r.signal,r.expires AS end FROM agent_permissions p LEFT JOIN signin_reviews r ON r.owner=p.owner AND r.grant_id=p.id AND r.state='pending' AND r.retired IS NULL WHERE "+scope,...values)
 ]);
 const row=result.results[0];
 if(!row)return answer(reviewReply('blocked'));
 if(!row.id)return answer(reviewReply('cooldown'));
 if(row.end<=Date.now())return answer(reviewReply('expired'));
 if(row.signal!==signal)return answer(reviewReply('conflict'));
 return answer(reviewReply('pending',row));
}
function permissionShape(b){
 return exact(b,['op','binding','platform','task','login','code','pairing','hours','replace'])&&validId(b.binding)&&
   (b.replace===null||validId(b.replace))&&reviewTasks.includes(b.task)&&reviewSites.includes(b.platform)&&
   (b.task!=='threads_reader'||b.platform==='threads')&&accessHours.includes(b.hours)&&
   ['login','code','pairing'].every(key=>typeof b[key]==='boolean')&&(b.login||b.code)&&(!b.pairing||b.login);
}
async function permissionDashboard(query,owner,now){
 const grants=(await query('SELECT id,account,task,platform,login,code,pairing,created,expires FROM agent_permissions WHERE owner=? AND revoked IS NULL AND expires>? ORDER BY created DESC,id',owner,now).all()).results;
 // Build a minimal chronological history from the immutable scope, request,
 // decision and withdrawal timestamps. No login, secrets or free text.
 const events=(await query(
   "SELECT * FROM ("+
   "SELECT owner,account,task,platform,'granted' AS event,created AS at,NULL AS signal,NULL AS ref,login,code,pairing,expires FROM agent_permissions "+
   "UNION ALL SELECT owner,account,task,platform,CASE WHEN revoked IS NULL OR revoked>=expires THEN 'expired' ELSE 'revoked' END,MIN(COALESCE(revoked,expires),expires),NULL,NULL,login,code,pairing,expires FROM agent_permissions "+
   "UNION ALL SELECT r.owner,p.account,r.task,r.platform,'requested',r.created,r.signal,substr(r.id,1,8),NULL,NULL,NULL,NULL FROM signin_reviews r JOIN agent_permissions p ON p.id=r.grant_id AND p.owner=r.owner "+
   "UNION ALL SELECT r.owner,p.account,r.task,r.platform,CASE WHEN r.state='cancelled' THEN 'handoff' ELSE r.state END,r.decided,r.signal,substr(r.id,1,8),NULL,NULL,NULL,NULL FROM signin_reviews r JOIN agent_permissions p ON p.id=r.grant_id AND p.owner=r.owner "+
   "UNION ALL SELECT r.owner,p.account,r.task,r.platform,'cancelled',r.withdrawn,r.signal,substr(r.id,1,8),NULL,NULL,NULL,NULL FROM signin_reviews r JOIN agent_permissions p ON p.id=r.grant_id AND p.owner=r.owner "+
   ") WHERE owner=? AND at>? AND at<=? ORDER BY at DESC LIMIT 80",owner,now-historyWindow,now).all()).results;
 const standby=await standbyDashboard(query,owner,now);
 const devices=await linkedDashboard(query,owner,now);
 const requests=await pendingHosted(query,owner,now);
 return json({grants,...(requests.length?{hostedRequests:requests}:{}),events:events.map(({owner,...event})=>event),...(standby.length?{standby}:{}),...(devices.length?{devices}:{})});
}
async function handleInbox(request,url,db){
 const h=request.headers,uid=h.get('oai-authenticated-user-id');
 if(request.method!=='POST'||url.search||!uid?.trim()||uid.length>256||h.get('origin')!==url.origin||
    h.get('x-creator-inbox')!=='1'||(h.has('sec-fetch-site')&&h.get('sec-fetch-site')!=='same-origin'))return unavailable();
 if(!/^application\/json(?:\s*;|$)/i.test(h.get('content-type')||'')||Number(h.get('content-length'))>18000)return wrongShape();
 let b;
 try{const raw=await request.text();if(raw.length>18000)return wrongShape();b=JSON.parse(raw);if(raw.length>512&&b?.op!=='standbyArm'&&!(b?.op==='standbyAnswer'&&raw.length<=1536))return wrongShape()}catch{return wrongShape()}
 const owner=await reviewOwner(uid),query=(sql,...args)=>db.prepare(sql).bind(...args),now=Date.now();
 const changed=()=>json({error:'changed'},409);
 if(b?.op==='declineHosted')return declineHosted(query,owner,b,now,changed);
 if(b?.op==='linkCard')return linkCard(query,uid,owner,b,changed);
 if(['approveOnce','declineOnce','withdrawOnce'].includes(b?.op))return decidePrompt(query,owner,b,now,changed);
 if(['shareHost','endHostShare'].includes(b?.op))return hostRightOwner(query,owner,b,now,changed);
 if(b?.op==='linkedStatus'&&exact(b,['op']))return json({devices:await linkedDashboard(query,owner,now)});
 if(['linkDevice','forgetDevice','prepareDevice'].includes(b?.op))return hostLinkOwner(db,query,owner,b,now,changed);
 if(['shareReport','stopReport'].includes(b?.op))return shareHostedReport(query,owner,b,now,changed);
 if(['standbyPrompt','standbyAnswer'].includes(b?.op))return ownerCodeExchange(query,owner,b,now,changed);
 if(['standbyFind','standbyArm','standbyStop'].includes(b?.op))return standbyOwner(db,query,owner,b,now,changed);
 if(exact(b,['op'])&&b.op==='permissions')return permissionDashboard(query,owner,now);
 if(b?.op==='grant'){
   if(!permissionShape(b))return wrongShape();
   const id=randomId(),account=await permissionAccount(b.binding),handle=await hash(await permissionRef(b.binding,id));
   const expire=now+b.hours*hourMs;
   const [,,,insert]=await db.batch([
     query('DELETE FROM signin_reviews WHERE owner=? AND created<=?',owner,now-historyWindow),
     query('DELETE FROM agent_permissions WHERE owner=? AND COALESCE(revoked,expires)<=?',owner,now-historyWindow),
     query("UPDATE agent_permissions SET revoked=?,replacement=? WHERE owner=? AND account=? AND task=? AND platform=? AND revoked IS NULL AND "+
       "((id=? AND expires>?) OR (? IS NULL AND expires<=?))",now,id,owner,account,b.task,b.platform,b.replace,now,b.replace,now),
     query("INSERT INTO agent_permissions (id,owner,account,handle,task,platform,login,code,pairing,created,expires) "+
      "SELECT ?,?,?,?,?,?,?,?,?,?,? WHERE (? IS NULL OR EXISTS(SELECT 1 FROM agent_permissions WHERE owner=? AND id=? AND replacement=?)) "+
      "AND NOT EXISTS(SELECT 1 FROM agent_permissions WHERE owner=? AND account=? AND task=? AND revoked IS NULL) "+
      "AND (SELECT COUNT(*) FROM agent_permissions WHERE owner=? AND revoked IS NULL AND expires>?)<48",
      id,owner,account,handle,b.task,b.platform,+b.login,+b.code,+b.pairing,now,expire,b.replace,owner,b.replace,id,owner,account,b.task,owner,now),
     query("UPDATE owner_prompts SET state='cancelled',decided=?,chat_card=NULL WHERE owner=? AND task=? AND platform=? "+
       "AND state IN ('pending','approved_once') AND expires>? AND EXISTS(SELECT 1 FROM agent_permissions WHERE owner=? AND id=?)",
       now,owner,b.task,b.platform,now,owner,id)
   ]);
   return insert.meta.changes===1?json({id,expires:expire}):changed();
 }
 if(b?.op==='revoke'&&exact(b,['op','id'])&&validId(b.id)){
   const row=await query('UPDATE agent_permissions SET revoked=? WHERE id=? AND owner=? AND revoked IS NULL AND expires>? RETURNING id',now,b.id,owner,now).first();
   return row?.id===b.id?json({revoked:true}):changed();
 }
 if(b?.op==='revokeAll'&&exact(b,['op'])){
   const [row]=await db.batch([
     query('UPDATE agent_permissions SET revoked=? WHERE owner=? AND revoked IS NULL AND expires>? RETURNING id',now,owner,now),
     query("UPDATE owner_prompts SET state='cancelled',decided=?,chat_card=NULL WHERE owner=? AND state IN ('pending','approved_once') AND expires>?",now,owner,now),
     query('UPDATE linked_hosts SET '+dropLinkRights+' WHERE owner=?',owner)
   ]);
   return json({revoked:true,count:row.results.length});
 }
 if(exact(b,['op'])&&b.op==='list'){
   const list=await query(reviewSelect+'WHERE r.owner=? AND r.created>? AND r.retired IS NULL ORDER BY (r.state=\'pending\' AND p.revoked IS NULL AND p.expires>? AND r.expires>?) DESC,r.created DESC LIMIT 48',owner,now-retainWindow,now,now).all();
   const items=list.results.map(r=>({id:r.id,task:r.task,platform:r.platform,signal:r.signal,state:reviewStatus(r,now),
     created:r.created,expires:r.end,decided:r.decided,account:r.account,pairing:!!r.pairing}));
   const rank=r=>r.state==='pending'?2:['approved_once','handoff'].includes(r.state)?1:0;
   items.push(...await listPrompts(query,owner,now));
   return json({items:items.sort((a,b)=>rank(b)-rank(a)||b.created-a.created).slice(0,48)});
 }
 const approve=b?.op==='handoff'||b?.op==='prepared',cancel=b?.op==='cancelled';
 const keys=['op','id','task','platform','signal'];
 if(approve)keys.push('binding');
 if(!exact(b,keys)||!validId(b.id)||!reviewTasks.includes(b.task)||!reviewSites.includes(b.platform)||
    !reviewSignals.includes(b.signal)||!['handoff','declined','prepared','cancelled'].includes(b.op)||
    (approve&&!validId(b.binding)))return wrongShape();
 const account=approve?await permissionAccount(b.binding):null;
 const row=await query("UPDATE signin_reviews AS r SET state=?,"+(cancel?'withdrawn':'decided')+"=? "+
   "WHERE r.owner=? AND r.id=? AND r.task=? AND r.platform=? AND r.signal=? AND r.state=? AND "+
   (cancel?"r.decided>?":"r.expires>?")+" AND EXISTS (SELECT 1 FROM agent_permissions p WHERE "+
   "p.id=r.grant_id AND p.owner=r.owner AND p.platform=r.platform AND p.task=r.task AND p.revoked IS NULL AND p.expires>? "+
   "AND (? IS NULL OR p.account=?) AND (?!='prepared' OR (p.pairing=1 AND r.signal='login')) AND "+rightSignal+")",
   b.op,now,owner,b.id,b.task,b.platform,b.signal,cancel?'handoff':'pending',cancel?now-handoffWindow:now,now,account,account,b.op,b.signal,b.signal).run();
 if(row.meta.changes!==1)return changed();
 return json({status:b.op});
}
