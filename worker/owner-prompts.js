// An authenticated agent can ask for help, never decide for the owner. Keep the opaque receipt in its original task. A name alone
// is not a task identity. The private UI binds the owner's choice at approval.
const promptFields={task:{type:'string',enum:reviewTasks},platform:{type:'string',enum:reviewSites},signal:{type:'string',enum:reviewSignals}};
const promptSchema=properties=>({type:'object',properties,required:Object.keys(properties),additionalProperties:false});
const promptMutation={readOnlyHint:false,destructiveHint:false,idempotentHint:false,openWorldHint:false};
const promptTools=[
 {name:'get_sync_link',description:'For an owner asking to sync trusted personal devices, ask in this same chat and show the private setup link. Never open it as an agent. The owner confirms on the device with the saved logins. No data read, permission, automatic sync or sign-in. Never ask for a passphrase.',
  inputSchema:promptSchema({}),annotations:{...promptMutation,readOnlyHint:true,idempotentHint:true}},
 {name:'request_one_time_handoff',description:'Manual handoff only. Never for autofill. Confirm the owner wants to finish sign-in personally before requesting. Ask once in this private chat after the full preflight. One real request only for explicit owner help, no saved rule issued and a confirmed login or two_factor prompt in the original authorized browser with private takeover. No standing rule needed. Freeze earlier comments missing only receipts. Stop on replay risk, active or other unresolved submissions, uncertainty, holds, warnings, status-only tasks or denied access. Show the short reference and private link. Only the owner uses the card. No secrets, posting or retries.',
  inputSchema:promptSchema(promptFields),annotations:promptMutation},
 {name:'claim_one_time_handoff',description:'Only after reading approved_once for this same receipt. Consume the single approval immediately before offering private owner takeover in the original authorized browser and chat. Check the same task, platform and prompt. Recheck every stop condition. Never on warnings, holds, active submissions, replay risk, other uncertainty or status-only tasks. A frozen past comment alone does not prevent a separate handoff. No posting, sync, credentials or hosted run. Never retry.',
  inputSchema:promptSchema({...promptFields,id:{type:'string',pattern:'^[0-9a-f]{32}$'}}),annotations:{...promptMutation,destructiveHint:true}}
];
const promptWindow=15*60000;
const promptFlags={credentialAccess:false,signInVerified:false,syncEnabledByTool:false,runCreated:false};
const promptState=(r,now)=>['pending','approved_once'].includes(r.state)&&r.expires<=now?'expired':r.state;
function promptResult(status,r){
 const next={
  pending:'Manual handoff only. You must explain that the owner will sign in and Vault cannot fill the browser. Ask once in the originating conversation. Show only the short reference and inbox link. The owner chooses the account privately. Never operate the card, sign a choice or treat a chat reply as authorization. Pause here. Never ask for a passphrase or code.',
  approved_once:'Handoff approved, no credentials filled. No handoff yet. Recheck the same prompt, session and account scope. Stop on a warning, hold, possible replay or uncertainty. Use claim_one_time_handoff once only if private takeover is supported. Do not retry.',
  handoff:'Offer private owner takeover now, once, in the original session. The owner completes sign-in. Vault cannot autofill this tab. No credential, sign-in, sync or posting authority. Keep unconfirmed comments frozen. Stop if the prompt or session changed or an action could replay.',
  claimed:'The one-time approval has been consumed. Do not repeat it. Wait for control to return, then verify the original session within scope. No sign-in confirmed.'
 }[status]||'Leave this platform paused. Do not retry, change tasks or substitute another permission.';
 const out={status,oneTime:true,...promptFlags,next};
 if(r){
  out.id=r.id;out.reference=r.id.slice(0,8).toUpperCase();
  out.task=r.task;out.platform=r.platform;out.signal=r.signal;
  if(status==='pending')out.inbox=ownerHome+'#requests';
  if(['pending','approved_once','handoff'].includes(status))out.expiresAt=new Date(r.expires).toISOString();
 }
 return JSON.stringify(out);
}
function promptScope(a){
 return reviewTasks.includes(a.task)&&reviewSites.includes(a.platform)&&reviewSignals.includes(a.signal)&&
  (a.task!=='threads_reader'||a.platform==='threads');
}
// Never fall through from an active/revoked permission or a denied review into
// an unscoped request. Check at creation, owner approval and final consumption.
const noStandingScope="NOT EXISTS(SELECT 1 FROM agent_permissions WHERE owner=? AND task=? AND platform=? AND (expires>? OR revoked>?)) "+
 "AND NOT EXISTS(SELECT 1 FROM signin_reviews WHERE owner=? AND task=? AND platform=? AND (expires>? OR decided>? OR withdrawn>?))";
const noStandingArgs=(owner,a,now)=>[owner,a.task,a.platform,now,now-reviewWindow,owner,a.task,a.platform,now,now-handoffWindow,now-handoffWindow];
const onceWhere='owner=? AND id=? AND task=? AND platform=? AND signal=? AND expires>?';
const onceArgs=(owner,a,now)=>[owner,a.id,a.task,a.platform,a.signal,now];
async function handlePromptTool(db,uid,name,args,answer){
 if(name==='get_sync_link'){
   if(args!==undefined&&!exact(args,[]))return answer('This tool takes no input.',true);
   return answer(JSON.stringify({...promptFlags,status:'owner_setup',url:ownerHome+'#sync',
    next:'Ask in this chat if the owner wants encrypted sync on their trusted devices. Show this link once. Only the owner may open it and confirm on the original browser. The link contains no secret. Never open the vault, ask for a passphrase, sync to an agent browser or infer completion.'}));
 }
 const claim=name==='claim_one_time_handoff';
 if(!exact(args,claim?['id','task','platform','signal']:['task','platform','signal'])||!promptScope(args)||(claim&&!validId(args.id)))return answer('Use only the exact supported task, platform, prompt and original receipt when claiming.',true);
 const owner=await reviewOwner(uid),query=(sql,...values)=>db.prepare(sql).bind(...values),now=Date.now();
 if(claim){
  // A single conditional write chooses the winner. An old read or a concurrent
  // duplicate must never mint another handoff, even if a response was lost.
  const [update,read]=await db.batch([
   query("UPDATE owner_prompts SET state='claimed' WHERE "+onceWhere+
     " AND state='approved_once' AND account IS NOT NULL AND "+noStandingScope,
     ...onceArgs(owner,args,now),...noStandingArgs(owner,args,now)),
   query("SELECT id,task,platform,signal,expires FROM owner_prompts WHERE "+onceWhere+
     " AND state='claimed'",...onceArgs(owner,args,now))
  ]);
  const row=read.results[0];
  return answer(update.meta.changes===1&&row&&row.expires>Date.now()?promptResult('handoff',row):promptResult('blocked'));
 }
 const id=randomId(),expires=now+promptWindow;
 const [,insert]=await db.batch([
   query('DELETE FROM owner_prompts WHERE owner=? AND created<=?',owner,now-retainWindow),
   query("INSERT INTO owner_prompts(id,owner,task,platform,signal,state,created,expires) "+
    "SELECT ?,?,?,?,?,'pending',?,? WHERE "+noStandingScope+
    " AND NOT EXISTS(SELECT 1 FROM owner_prompts WHERE owner=? AND task=? AND platform=? AND "+
    "(expires>? OR created>? OR (state IN ('declined','cancelled') AND decided>?))) "+
    "AND (SELECT COUNT(*) FROM owner_prompts WHERE owner=? AND created>?)<6",
    id,owner,args.task,args.platform,args.signal,now,expires,...noStandingArgs(owner,args,now),
    owner,args.task,args.platform,now,now-promptWindow,now-reviewWindow,owner,now-hourMs)
 ]);
 if(insert.meta.changes!==1)return answer(promptResult('blocked'));
 return answer(promptResult('pending',{...args,id,expires}));
}
async function readPrompt(query,owner,id,now){
 const row=await query('SELECT id,task,platform,signal,state,expires FROM owner_prompts WHERE owner=? AND id=? AND created>?',owner,id,now-retainWindow).first();
 return row?promptResult(promptState(row,now),row):null;
}
async function listPrompts(query,owner,now){
 const data=await query("SELECT id,task,platform,signal,state,created,expires,decided,account,json_extract(chat_card,'$.until') AS cardUntil FROM owner_prompts WHERE owner=? AND created>? "+
  "ORDER BY (state='pending' AND expires>?) DESC, created DESC LIMIT 48",owner,now-retainWindow,now).all();
 return data.results.map(({cardUntil,...row})=>({...row,state:promptState(row,now),pairing:false,once:true,
   ...(row.state==='pending'&&cardUntil>now?{cardUntil}:{})}));
}
async function decidePrompt(query,owner,b,now,changed){
 const approve=b.op==='approveOnce',withdraw=b.op==='withdrawOnce';
 if(!exact(b,['op','id','task','platform','signal',...(approve?['binding']:[])])||!promptScope(b)||!validId(b.id)||
    (approve&&!validId(b.binding)))return wrongShape();
 const state=approve?'approved_once':withdraw?'cancelled':'declined';
 const account=approve?await permissionAccount(b.binding):null;
 const result=await query("UPDATE owner_prompts SET state=?,decided=?,account=?,chat_card=NULL,expires=COALESCE(?,expires) WHERE "+onceWhere+
    " AND state=?"+(approve?' AND '+noStandingScope:''),state,now,account,approve?now+handoffWindow:null,
    ...onceArgs(owner,b,now),withdraw?'approved_once':'pending',...(approve?noStandingArgs(owner,b,now):[])).run();
 return result.meta.changes===1?json({status:b.op}):changed();
}
