// A chat may ask for an owner-run check. It cannot select a login or a host,
// use a handoff, trigger a run, receive a code, or add a permission. A task
// name describes the request. It is not a verified conversation identity.
const hostedRequestTool={
 name:'request_hosted_signin',
 description:'Ask once for an owner-run saved login on a SEPARATE Agents API browser. Only at the owner’s explicit request for this task and platform after full hosted preflight. No run, API spend, credentials or permission from this call. Owner must match the reference, select the login and linked host, approve this run, charges and short status sharing in Vault. Never for this chat browser, a handoff, status-only checks, warnings, holds, uncertain submissions, replay risk or an existing attempt. Never retry. Show only the reference and owner link. Keep id for read_signin_review only.',
 inputSchema:promptSchema({task:promptFields.task,platform:promptFields.platform}),
 annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:false,openWorldHint:false}
};
const hostedRequestTtl=15*60000;
const hostedConflict=(platform='?')=>
 "NOT EXISTS (SELECT 1 FROM standby_checks s WHERE s.owner=? AND s.platform="+platform+" AND s.state IN "+activeStates+")"+
 " AND NOT EXISTS (SELECT 1 FROM owner_prompts p WHERE p.owner=? AND p.platform="+platform+" AND p.expires>? AND p.state IN ('pending','approved_once','claimed'))"+
 " AND NOT EXISTS (SELECT 1 FROM signin_reviews r WHERE r.owner=? AND r.platform="+platform+" AND r.retired IS NULL AND "+
 " ((r.state='pending' AND r.expires>?) OR (r.state='handoff' AND r.decided>?)))";
const conflictArgs=(owner,platform,now)=>[owner,platform,owner,platform,now,owner,platform,now,now-handoffWindow];
async function requestHostedSignIn(db,uid,args,answer){
 if(!exact(args,['task','platform'])||!reviewTasks.includes(args.task)||!reviewSites.includes(args.platform)||
    (args.task==='threads_reader'&&args.platform!=='threads'))return answer('Choose one supported task and website. No additional fields.',true);
 const owner=await reviewOwner(uid),query=(sql,...args)=>db.prepare(sql).bind(...args);
 const {task,platform}=args,now=Date.now(),id=randomId(),receipt=randomId();
 const expires=now+hostedRequestTtl;
 // This is a precondition only. The owner UI verifies the signed key and the
 // server checks the live link, exact permission and task again at approval.
 const [,made]=await db.batch([
   query("DELETE FROM hosted_requests WHERE owner=? AND created<=?",owner,now-retainWindow),
   query("INSERT INTO hosted_requests(id,owner,task,platform,created,expires,receipt_hash,state) "+
     "SELECT ?,?,?,?,?,?,?,'pending' WHERE EXISTS (SELECT 1 FROM agent_permissions WHERE owner=? AND task=? AND platform=? "+
     "AND login=1 AND pairing=1 AND revoked IS NULL AND expires>?) "+
     "AND EXISTS (SELECT 1 FROM linked_hosts WHERE owner=? AND task=? AND platform=? AND seen>? AND stamp>? AND until>? "+
     "AND state IN ('available','waiting')) AND "+hostedConflict()+
     " AND NOT EXISTS (SELECT 1 FROM hosted_requests WHERE owner=? AND platform=? AND (expires>? OR (state='declined' AND created>?)))"+
     " AND (SELECT COUNT(*) FROM hosted_requests WHERE owner=? AND created>?)<6",
     id,owner,task,platform,now,expires,await hash(receipt),owner,task,platform,now,owner,task,platform,
     now-linkFresh,now-linkFresh-linkDrift,now,...conflictArgs(owner,platform,now),owner,platform,now,now-reviewWindow,owner,now-hourMs)
 ]);
 const result={task,platform,browser:'separate_agents_api',ownerUrl:ownerHome+'#hosted',authorized:false,credentialAccess:false,signInVerified:false,runCreated:false};
 if(made.meta.changes!==1)return answer(JSON.stringify({...result,status:'not_requested',requestCreated:false,
    next:'No request created. Stop. Owner can check Hosted privately for a matching permission, online linked browser host or existing attempt. Never retry, create a handoff or start a run.'}));
 return answer(JSON.stringify({...result,status:'pending_owner',requestCreated:true,id:receipt,reference:id.slice(0,8).toUpperCase(),expiresAt:new Date(expires).toISOString(),
    next:'Show the owner only the reference and link. Match in Hosted, review the task, login, linked host, API charges and status sharing. The owner starts one check in Vault. Keep the receipt private. Use only read_signin_review with that id after the owner’s decision. Do not request a secret or use start_hosted_check.'}));
}
async function pendingHosted(query,owner,now){
 return (await query("SELECT id,task,platform,expires FROM hosted_requests WHERE owner=? AND state='pending' AND expires>? ORDER BY created DESC LIMIT 3",owner,now).all()).results;
}
async function declineHosted(query,owner,b,now,changed){
 if(!exact(b,['op','id'])||!validId(b.id))return wrongShape();
 const row=await query("UPDATE hosted_requests SET state='declined',receipt_hash=NULL WHERE owner=? AND id=? AND state='pending' AND expires>?",owner,b.id,now).run();
 return row.meta.changes===1?json({declined:true}):changed();
}
async function readPendingHosted(query,owner,id,now){
 const row=await query("SELECT task,platform,expires FROM hosted_requests WHERE owner=? AND receipt_hash=? AND expires>? AND state='pending'",
   owner,await hash(id),now).first();
 return row?JSON.stringify({status:'pending_owner',task:row.task,platform:row.platform,browser:'separate_agents_api',expiresAt:new Date(row.expires).toISOString(),
   readOnly:true,runCreated:false,credentialAccess:false,signInVerified:false,next:'Wait for the owner. No retry or separate start.'}):null;
}
