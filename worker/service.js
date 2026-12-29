// Owner-private Site. Sync accepts sealed envelopes only. No agent tool can call the sync route.
const utf=new TextEncoder();
const enc=bytes=>btoa(String.fromCharCode(...new Uint8Array(bytes)));
const dec=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const hash=async(value)=>enc(await crypto.subtle.digest('SHA-256',utf.encode(value)));
const randomId=()=>crypto.randomUUID().replaceAll('-','');
const validId=s=>typeof s==='string'&&/^[a-f0-9]{32}$/.test(s);
const json=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{
 'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff','referrer-policy':'no-referrer'
}});
const unavailable=()=>json({error:'unavailable'},403);
const names=['creator','trends'];
const validObj=o=>o&&typeof o==='object'&&!Array.isArray(o);
const exact=(o,keys)=>validObj(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));
const tools=[
 {name:'get_agent_guide',description:'Start here before creator sign-in checks. Read the private guide for session evidence, security warnings, owner handoff and uncertain submissions. Requires no vault unlock. No account access or action.',inputSchema:{type:'object',properties:{},additionalProperties:false},annotations:{readOnlyHint:true,destructiveHint:false,openWorldHint:false}},
 {name:'review_access_warning',description:'Classify an observed warning and find the safe next step before retrying or escalating a creator task. Supply only platform and signal. Never submit page text, credentials or URLs. This guidance cannot inspect an account or approve a prompt.',inputSchema:{type:'object',properties:{platform:{type:'string',enum:Object.keys(platforms)},signal:{type:'string',enum:Object.keys(signals)}},required:['platform','signal'],additionalProperties:false},annotations:{readOnlyHint:true,destructiveHint:false,openWorldHint:false}},
 {name:'request_studio_check',description:'Create one real approval request for a fictional Studio simulation. Only when explicitly requested. Never use for read-only checks. No social network access.',inputSchema:{type:'object',properties:{task:{type:'string',enum:names}},required:['task'],additionalProperties:false}},
 {name:'read_studio_result',description:'Read the redacted outcome of an owner-approved test by its request ID.',inputSchema:{type:'object',properties:{id:{type:'string',pattern:'^[0-9a-f]{32}$'}},required:['id'],additionalProperties:false},annotations:{readOnlyHint:true}},
 ...reviewTools,...linkTools,...standbyTools,
 {name:'get_agent_guide_section',
  description:'Read one private guide page. Start with section=index. Read all parts, requires and applicable requiresWhen chapters at one version. END_PAGE marks only this page. Stop on incomplete, unclear or inconsistent guidance. No vault access or authorization.',
  inputSchema:{type:'object',properties:{section:{type:'string',enum:Object.keys(GUIDE_SECTIONS)}},required:['section'],additionalProperties:false},
  annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false}},
 ...promptTools.map(t=>t.name==='claim_one_time_handoff'?t:{...t,_meta:renderMeta,outputSchema:cardOutput(t.name==='get_sync_link'?'sync':'request')}),...cardTools,
 {name:'get_signin_bridges',
  description:'Read sign-in options before asking for a handoff. Static information only. Cannot inspect a browser, access logins, grant permission or start a run. Never treat as sign-in evidence.',
  inputSchema:{type:'object',properties:{},required:[],additionalProperties:false},
  annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false}},
 hostedRequestTool
].map(tool=>tool._meta===appMeta?tool:{...tool,_meta:{...tool._meta,
  ui:{...tool._meta?.ui,visibility:['model']},'openai/widgetAccessible':false}});
async function verify(pub,signature,nonce){
 try{
  if(typeof pub!=='string'||pub.length>200||typeof signature!=='string'||signature.length>120)return false;
  const key=await crypto.subtle.importKey('spki',dec(pub),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
  return await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,dec(signature),utf.encode('creator-access|v1|'+nonce));
 }catch{return false}
}
async function handle(request,env){
 const url=new URL(request.url),path=url.pathname;
 if(path==='/api/standby-host')return handleStandbyHost(request,url,env.DB);
 if(path==='/api/task-reviews')return handleInbox(request,url,env.DB);
 if(path==='/api/vault-sync')return handleSync(request,url,env.DB);
 if(path==='/creator-access.zip'&&request.method==='GET'){
   const uid=request.headers.get('oai-authenticated-user-id');
   if(!uid||!uid.trim()||uid.length>256||url.search)return unavailable();
   return new Response(dec(COMPANION),{headers:{
     'Content-Type':'application/zip','Content-Disposition':'attachment; filename="Creator-Access.zip"',
     'Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'",
     'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Cache-Control':'private, no-store'
   }});
 }
 if(['/guide','/guide/','/guide.md'].includes(path)&&request.method==='GET'){
   const uid=request.headers.get('oai-authenticated-user-id');
   if(!uid||!uid.trim()||uid.length>256)return unavailable();
   const md=path==='/guide.md';
   return new Response(md?MANUAL:GUIDE,{headers:{
     'Content-Type':md?'text/plain; charset=utf-8':'text/html; charset=utf-8',
     'Content-Security-Policy':md?"default-src 'none'; frame-ancestors 'none'":GUIDE_CSP,
     'X-Content-Type-Options':'nosniff','Cache-Control':'private, no-store','Referrer-Policy':'no-referrer',
     'Permissions-Policy':'camera=(), microphone=(), geolocation=()'
   }});
 }
 if(path==='/'&&request.method==='GET'){
   const uid=request.headers.get('oai-authenticated-user-id');
   if(!uid||!uid.trim()||uid.length>256)return unavailable();
   const partition=await hash('creator-vault-library-v1:'+uid);
   const endpoint=url.origin+'/api/vault-sync '+url.origin+'/api/task-reviews';
   const library=LIBRARY.replace('__VAULT_PARTITION__',()=>partition).replace('__SYNC_URL__',()=>endpoint);
   return new Response(library,{headers:{
     'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':LIBRARY_CSP.replace('__SYNC_URL__',()=>endpoint),
     'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Cache-Control':'private, no-store',
     'Referrer-Policy':'no-referrer','Cross-Origin-Opener-Policy':'same-origin',
     'Permissions-Policy':'camera=(), microphone=(), geolocation=(), publickey-credentials-create=(), publickey-credentials-get=(self)'
   }});
 }
 if((path==='/agents'||path==='/agents/')&&request.method==='GET'){
   return new Response(PAGE,{headers:{'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':CSP,'X-Content-Type-Options':'nosniff','Cache-Control':'private, no-store','Referrer-Policy':'same-origin','Permissions-Policy':'camera=(), microphone=(), geolocation=()'}});
 }
 if(path==='/favicon.ico')return new Response(null,{status:204});
 if(request.method!=='POST'||!['/mcp','/api/start','/api/unlock','/api/poll','/api/finish','/api/lock','/api/tools','/api/validate'].includes(path))return json({error:'missing'},404);
 if(!/^application\/json(?:\s*;|$)/i.test(request.headers.get('content-type')||'')||Number(request.headers.get('content-length'))>4096)return json({error:'format'},400);
 const raw=await request.text();if(raw.length>4096)return json({error:'format'},400);
 let b;try{b=JSON.parse(raw)}catch{return json({error:'format'},400)}
 if(!validObj(b))return json({error:'format'},400);
 const mcp=path==='/mcp';
 const msgId=(typeof b.id==='string'||Number.isSafeInteger(b.id))?b.id:null;
 const answer=result=>json({jsonrpc:'2.0',id:msgId,result});
 const rpcError=(code,message)=>json({jsonrpc:'2.0',id:msgId,error:{code,message}});
 const verdict=(status,id,fail=false)=>answer({content:[{type:'text',text:JSON.stringify({simulation:true,status,...(id?{id}:{})})}],...(fail?{isError:true}:{})});
 if(mcp){
  if(b.jsonrpc!=='2.0'||typeof b.method!=='string')return rpcError(-32600,'Invalid request');
  const capabilities={tools:{},resources:{}},serverInfo={name:'creator-vault',version:'0.14.0'};
  if(b.method==='server/discover')return answer({supportedVersions:['2026-07-28'],capabilities,serverInfo});
  if(b.method==='initialize'){
    const protocolVersion=b.params?.protocolVersion==='2025-11-25'?'2025-11-25':'2025-06-18';
    return answer({instructions:directive,protocolVersion,capabilities,serverInfo});
  }
  if(['resources/list','resources/templates/list','resources/read'].includes(b.method))
    return cardRpc(b.method,b.params,request.headers.get('oai-authenticated-user-id'),answer,rpcError);
  if(b.method==='notifications/initialized')return new Response(null,{status:202});
  if(b.method==='tools/list')return answer({tools});
  if(b.method==='ping')return answer({});
  if(b.method!=='tools/call')return rpcError(-32601,'Unsupported method');
 }else{
  const origin=request.headers.get('origin');
  if(!origin||origin!==url.origin ||request.headers.get('x-creator-desk')!=='1')return unavailable();
 }
 const uid=request.headers.get('oai-authenticated-user-id');
 if(!uid||!uid.trim()||uid.length>256)return mcp?verdict('identity_required',null,true):unavailable();
 if(mcp){
   const name=b.params?.name,args=b.params?.arguments;
   const guidance=(value,isError=false)=>answer({content:[{type:'text',text:value}],...(isError?{isError:true}:{})});
   if(name==='request_hosted_signin')return requestHostedSignIn(env.DB,uid,args,guidance);
   if(name==='prepare_host_pairing')return handlePrepareTool(env.DB,uid,args,guidance);
   if(name==='stop_hosted_check'||standbyTools.some(tool=>tool.name===name))return handleStandbyTool(env.DB,uid,name,args,guidance);
   if(cardTools.some(tool=>tool.name===name))return handleCardTool(env.DB,uid,name,args,answer);
   if(promptTools.some(tool=>tool.name===name))return handlePromptTool(env.DB,uid,name,args,(value,failed)=>answer(presentPrompt(name,value,failed)));
   if(reviewTools.some(tool=>tool.name===name))return handleReviewTool(env.DB,uid,name,args,guidance);
   if(name==='get_signin_bridges'){
     if(args!==undefined&&!exact(args,[]))return guidance('This tool takes no arguments.',true);
     return guidance(JSON.stringify({
       status:'options_only',authorized:false,sessionChecked:false,requestCreated:false,
       currentBrowser:{vaultAutofill:false,secureForm:'unverified',ownerAction:'Only if the original browser offers its own secure sign-in form, the owner may use a compatible phone password manager or enter one code privately if prompted. A remote screen alone is insufficient. If takeover is declined, stop.'},
       ownerOnly:{url:ownerHome+'#bridges',use:'Show this link to the owner only. Never open it as an agent. Fictional tests do not verify live access. A .kdbx is a permanent private copy, never an agent approval.'},
       manual:'Only if the owner explicitly chooses personal takeover. A handoff cannot fill credentials.',
       separateBrowser:{originalTab:false,hostVerified:false,request:'request_hosted_signin',ownerUrl:ownerHome+'#hosted',
         flow:'Only if the owner explicitly wants a separate check. Requires a linked online browser host, pairing permission and owner approval in Hosted. Creator Access 0.7 with --owner-code supports one saved or privately entered authenticator code. No code or secret in chat. Never substitute a handoff.',
         requires:'A paired Creator Access client and separate exact one-run owner authorization with explicit API cost acceptance. May submit credentials and spend funds.'},
       stop:'Follow the task and current guide. Stop on a warning, hold, replay risk, unclear scope or existing request. For automatic Vault fill in this tab, report unavailable and stop. Never switch methods, repeat a claim, request files or secrets, or infer permission to post.'
     }));
   }
   if(name==='get_agent_guide'){
     if(args!==undefined&&!exact(args,[]))return guidance('This tool takes no arguments.',true);
     return guidance(MANUAL);
   }
   if(name==='get_agent_guide_section'){
     if(!exact(args,['section'])||typeof args.section!=='string'||!Object.hasOwn(GUIDE_SECTIONS,args.section))
       return guidance('Supply only a listed section ID. Begin with index. Stop the affected action if guidance is unavailable.',true);
     return guidance(JSON.stringify(GUIDE_SECTIONS[args.section]));
   }
   if(name==='review_access_warning'){
     if(!exact(args,['platform','signal'])||typeof args.platform!=='string'||typeof args.signal!=='string'||
        !Object.hasOwn(platforms,args.platform)||!Object.hasOwn(signals,args.signal))return guidance('Choose a supported platform and signal. No other inputs are accepted.',true);
     return guidance(JSON.stringify(reviewWarning(args.platform,args.signal)));
   }
 }
 const actor=await hash('creator-vault:'+uid),db=env.DB,now=Date.now();
 const query=(sql,...args)=>db.prepare(sql).bind(...args);
 const desk=()=>query('SELECT * FROM desk WHERE singleton=1 AND actor=?',actor).first();
 if(path==='/api/start'){
  if(!exact(b,[]))return unavailable();
  const nonce=randomId()+randomId();
  await query('INSERT OR IGNORE INTO desk(singleton,actor) VALUES (1,?)',actor).run();
  const wrote=await query('UPDATE desk SET challenge=?,pending_until=?,last_try=? WHERE actor=? AND last_try<?',nonce,now+90000,now,actor,now-1200).run();
  if(!wrote.meta.changes)return json({error:'retry'},429);
  const d=await desk();
  return json({setup:!d.pub,nonce,salt:d.salt,iv:d.iv,wrapped:d.wrapped});
 }
 const d=await desk();
 if(mcp){
  const name=b.params?.name,args=b.params?.arguments;
  if(!tools.some(x=>x.name===name))return rpcError(-32602,'Unsupported tool');
  if(name==='read_studio_result'){
    if(!exact(args,['id'])||!validId(args.id))return verdict('invalid',null,true);
    if(!d?.pub)return verdict('locked',null,true);
    const row=await query('SELECT state,expires FROM checks WHERE id=? AND actor=? AND created>?',args.id,actor,now-86400000).first();
    if(!row)return verdict('missing',null,true);
    return verdict(row.expires<=now&&['pending','opened'].includes(row.state)?'expired':row.state,args.id);
  }
  if(!exact(args,['task'])||!names.includes(args.task))return verdict('invalid',null,true);
  if(!d?.pub||d.expires<=now||!d.enabled||!d.session)return verdict('locked',null,true);
  const id=randomId();
  await query("UPDATE checks SET state='expired' WHERE actor=? AND expires<=? AND state IN ('pending','opened')",actor,now).run();
  const sent=await query("INSERT OR IGNORE INTO checks SELECT ?,actor,?,session,?,?,'pending' FROM desk WHERE actor=? AND enabled=1 AND expires>? AND session=? AND NOT EXISTS(SELECT 1 FROM checks WHERE actor=? AND created>?)",
    id,args.task,now,Math.min(now+120000,d.expires),actor,now,d.session,actor,now-5000).run();
  if(!sent.meta.changes)return verdict('busy',null,true);
  return verdict('pending',id);
 }
 if(!d)return unavailable();
 if(path==='/api/unlock'){
  if(!validObj(b)||!d.challenge||d.pending_until<now||b.nonce!==d.challenge)return unavailable();
  const registering=!d.pub;
  if(!exact(b,registering?['nonce','signature','pub','salt','iv','wrapped']:['nonce','signature']))return unavailable();
  if(registering)try{if(![b.pub,b.iv,b.salt,b.wrapped].every(x=>typeof x==='string'&&x.length<=600&&/^[a-zA-Z0-9+/]+={0,2}$/.test(x))||dec(b.salt).length!==16||dec(b.iv).length!==12||dec(b.wrapped).length<96||dec(b.wrapped).length>256)return unavailable()}catch{return unavailable()}
  if(!await verify(d.pub||b.pub,b.signature,b.nonce))return unavailable();
  const token=randomId()+randomId(),sess=await hash(token);
  const expires=now+15*60000;
  const res=await query(`UPDATE desk SET pub=?,salt=?,iv=?,wrapped=?,challenge=NULL,session=?,expires=?,enabled=0
   WHERE actor=? AND challenge=? AND pending_until>=?`,d.pub||b.pub,d.salt||b.salt,d.iv||b.iv,d.wrapped||b.wrapped,sess,expires,actor,b.nonce,now).run();
  if(!res.meta.changes)return unavailable();
  await db.batch([query("UPDATE checks SET state='expired' WHERE actor=? AND session<>? AND state IN ('pending','opened','unknown')",actor,sess),query('DELETE FROM checks WHERE created<?',now-86400000)]);
  return json({token,expires});
 }
 const token=request.headers.get('x-desk-session');
 if(!d.pub||!d.session||!token||token.length!==64||d.expires<=now||await hash(token)!==d.session)return unavailable();
 const session=d.session;
 if(path==='/api/lock'||path==='/api/tools'){
   const logout=path==='/api/lock',on=!logout&&b.enable===true;
   if(!exact(b,logout?[]:['enable'])||(!logout&&typeof b.enable!=='boolean'))return unavailable();
   const plan=[query('UPDATE desk SET enabled=?,session=?,expires=? WHERE actor=? AND session=? AND expires>?',on?1:0,logout?null:session,logout?0:d.expires,actor,session,now)];
   if(!on)plan.push(query("UPDATE checks SET state='denied' WHERE actor=? AND session=? AND state IN ('pending','opened')",actor,session));
   const [wrote]=await db.batch(plan);
   if(!wrote.meta.changes)return unavailable();
   return json({enabled:on});
 }
 if(!d.enabled)return unavailable();
 if(path==='/api/validate'){
   if(exact(b,[]))return json({current:true});
   if(!exact(b,['id'])||!validId(b.id))return unavailable();
   const job=await query("SELECT 1 FROM checks WHERE id=? AND actor=? AND session=? AND expires>? AND state='opened'",b.id,actor,session,now).first();
   return json({current:!!job});
 }
 if(path==='/api/poll'){
   if(!exact(b,[]))return unavailable();
   const job=await query(`UPDATE checks SET state='opened' WHERE actor=? AND session=? AND expires>? AND state='pending'
    AND EXISTS(SELECT 1 FROM desk WHERE actor=? AND session=? AND enabled=1 AND expires>?) RETURNING id,task,expires`,actor,session,now,actor,session,now).first();
   return json({job:job||null});
 }
 if(path==='/api/finish'){
   if(!exact(b,['id','result'])||!validId(b.id)||!['denied','verified','unknown','reconciled','expired','unavailable','refused','device'].includes(b.result))return unavailable();
   const res=await query('UPDATE checks SET state=? WHERE actor=? AND session=? AND id=? AND state=? AND expires>? AND EXISTS(SELECT 1 FROM desk WHERE actor=? AND session=? AND enabled=1 AND expires>?)',
    b.result,actor,session,b.id,b.result==='reconciled'?'unknown':'opened',now,actor,session,now).run();
   return json({saved:!!res.meta.changes});
 }
 return unavailable();
}
export default {async fetch(request,env){try{return await handle(request,env)}catch{return json({error:'unavailable'},503)}}};
