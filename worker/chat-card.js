// The MCP connection can relay a signed choice. It cannot link a card.
// The owner binds a single live request and selected local login on the Site.
// A host's app-only filtering is a UX hint, never an authorization check.
const chatTTL=180000,cardURI='ui://creator-vault/handoff-v1.html';
const appMeta={ui:{visibility:['app']},'openai/visibility':'private','openai/widgetAccessible':true};
const renderMeta={ui:{resourceUri:cardURI},'ui/resourceUri':cardURI,'openai/outputTemplate':cardURI};
const cardInputs={id:{type:'string',pattern:'^[a-f0-9]{32}$'},key:{type:'string',pattern:'^B[A-Za-z0-9_-]{86}$'}};
const readHints={readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false};
const cardOutput=kind=>promptSchema({card:kind==='request'?{type:'object',oneOf:[
  promptSchema({kind:{type:'string',enum:['unavailable']}}),promptSchema({
   kind:{type:'string',enum:['request']},id:cardInputs.id,...promptFields,
   reference:{type:'string',pattern:'^[A-F0-9]{8}$'},expires:{type:'integer'}})
 ]}:promptSchema({kind:{type:'string',enum:[kind]}})});
const cardReply=(read=false)=>({type:'object',properties:{
  status:{type:'string',enum:read?['linked','unavailable']:['approved_once','declined','unavailable']},
  ...(read?{nonce:{type:'string',pattern:'^[a-f0-9]{32}$'},until:{type:'integer'}}:{}),
  ...Object.fromEntries(Object.keys(promptFlags).map(k=>[k,{type:'boolean',enum:[false]}]))
 },required:['status',...Object.keys(promptFlags)],additionalProperties:false});
const cardTools=[
 {name:'preview_handoff_card',description:'Show a fictional, interactive preview only on explicit request. No inbox, login, sync, host, decision or live request. Buttons in this preview are local examples.',
  inputSchema:promptSchema({}),outputSchema:cardOutput('preview'),annotations:readHints,_meta:renderMeta},
 {name:'read_handoff_card',description:'Private card UI only. Check a specific linked card. Agents must not call this. No credential or authority is returned.',
  inputSchema:promptSchema(cardInputs),outputSchema:cardReply(true),annotations:readHints,_meta:appMeta},
 {name:'submit_handoff_choice',description:'Private card UI only. Relay one signed decision for a single owner-linked request. Agents must never invoke, sign or retry this. No credential, direct sign-in, sync or hosted run.',
  inputSchema:promptSchema({...cardInputs,choice:{type:'string',enum:['allow','decline']},signature:{type:'string',pattern:'^[A-Za-z0-9_-]{86}$'}}),
  outputSchema:cardReply(),annotations:{...promptMutation,destructiveHint:true},_meta:appMeta}
];
const uiResource={uri:cardURI,name:'Creator Vault handoff',mimeType:'text/html;profile=mcp-app'};
const chatPreview={kind:'preview',status:'preview',...promptFlags,
 next:'This is a preview. If the buttons are missing, this client can use the private Vault link for real requests. No sign-in or approval was requested.'};
function withCard(result,card){
 return {...result,structuredContent:{card},_meta:{'openai/outputTemplate':cardURI}};
}
function presentPrompt(name,value,failed){
 const result={content:[{type:'text',text:value}],...(failed?{isError:true}:{})};
 if(failed||name==='claim_one_time_handoff')return result;
 const data=JSON.parse(value);
 if(name==='get_sync_link'&&data.status==='owner_setup')return withCard(result,{kind:'sync'});
 if(name!=='request_one_time_handoff'||data.status!=='pending')return withCard(result,{kind:'unavailable'});
 const {id,task,platform,signal,reference,expiresAt}=data;
 return withCard(result,{kind:'request',id,task,platform,signal,reference,expires:Date.parse(expiresAt)});
}
async function cardRpc(method,params,uid,answer,rpcError){
 if(typeof uid!=='string'||!uid.trim()||uid.length>256)return rpcError(-32001,'Authentication required');
 if(method==='resources/list')return answer({resources:[uiResource]});
 if(method==='resources/templates/list')return answer({resourceTemplates:[]});
 if(params?.uri!==cardURI)return rpcError(-32002,'Resource unavailable');
 const ui={prefersBorder:true,csp:{connectDomains:[],resourceDomains:[]}};
 return answer({contents:[{...uiResource,text:CHAT_CARD_HTML,_meta:{ui,'openai/ui':{availableDisplayModes:['inline'],preferredDisplayMode:'inline'},'openai/widgetPrefersBorder':true,
  'openai/widgetCSP':{connect_domains:[],resource_domains:[],redirect_domains:[new URL(ownerHome).origin]},
  'openai/widgetDescription':'One private handoff. The owner must confirm the matching login and card in Creator Vault. No password, account or verification code is shown.'}}]});
}
const importCard=key=>crypto.subtle.importKey('raw',cardBytes(key),cardAlgorithm,false,['verify']);
// A changed synced revision invalidates a pending link, even if the card is
// still open. Only compare revision metadata. Never retrieve an envelope.
const chatSyncOwner=uid=>hash('creator-vault-sync-v1:'+uid);
const sameCardVault='(SELECT revision FROM vault_copies WHERE owner=?) IS ?';
async function linkCard(query,uid,owner,b,changed){
 if(!exact(b,['op','id','task','platform','signal','binding','key','code','revision'])||
   !promptScope(b)||!validId(b.id)||!validId(b.binding)||!cardKeyValid(b.key)||
   typeof b.code!=='string'||!/^[A-F0-9]{12}$/.test(b.code)||!(b.revision===null||validId(b.revision)))return wrongShape();
 try{await importCard(b.key)}catch{return wrongShape()}
 const r=await query('SELECT id,task,platform,signal,expires FROM owner_prompts WHERE '+onceWhere+
   " AND state='pending' AND chat_card IS NULL",...onceArgs(owner,b,Date.now())).first();
 if(!r||await cardCode(r,b.key)!==b.code)return changed();
 const account=await permissionAccount(b.binding),partition=await chatSyncOwner(uid);
 const now=Date.now(),until=Math.min(r.expires,now+chatTTL);
 const claim=JSON.stringify({key:b.key,nonce:randomId(),account,until,revision:b.revision});
 const write=await query("UPDATE owner_prompts SET chat_card=? WHERE "+onceWhere+
   " AND state='pending' AND expires=? AND chat_card IS NULL AND account IS NULL AND "+noStandingScope+
   " AND "+sameCardVault,claim,...onceArgs(owner,b,now),r.expires,...noStandingArgs(owner,b,now),partition,b.revision).run();
 return write.meta.changes===1?json({status:'linked',until}):changed();
}
async function handleCardTool(db,uid,name,args,answer){
 const send=(v,failed=false)=>answer({content:[{type:'text',text:JSON.stringify(v)}],structuredContent:v,...(failed?{isError:true}:{})});
 const denied=()=>send({status:'unavailable',...promptFlags},true);
 if(name==='preview_handoff_card'){
   if(args!==undefined&&!exact(args,[]))return answer({isError:true,content:[{type:'text',text:'No arguments expected.'}]});
   return answer(withCard({content:[{type:'text',text:JSON.stringify(chatPreview)}]},{kind:'preview'}));
 }
 const read=name==='read_handoff_card';
 if(!exact(args,read?['id','key']:['id','key','choice','signature'])||!validId(args.id)||!cardKeyValid(args.key))return denied();
 if(!read&&(!['allow','decline'].includes(args.choice)||typeof args.signature!=='string'||
    !/^[A-Za-z0-9_-]{86}$/.test(args.signature)||cardB64(cardBytes(args.signature))!==args.signature))return denied();
 const owner=await reviewOwner(uid),partition=await chatSyncOwner(uid);
 const query=(sql,...values)=>db.prepare(sql).bind(...values);
 const r=await query("SELECT id,task,platform,signal,expires,chat_card FROM owner_prompts "+
   "WHERE owner=? AND id=? AND state='pending' AND account IS NULL AND expires>?",owner,args.id,Date.now()).first();
 const c=r&&JSON.parse(r.chat_card||'null');
 if(!c||c.key!==args.key||!validId(c.account)||!validId(c.nonce)||!Number.isSafeInteger(c.until)||
    c.until>r.expires||c.until<=Date.now()||!(c.revision===null||validId(c.revision)))return denied();
 const authorize=" AND state='pending' AND account IS NULL AND expires=? AND chat_card=? AND "+noStandingScope+" AND "+sameCardVault;
 const values=now=>[...onceArgs(owner,r,now),r.expires,r.chat_card,...noStandingArgs(owner,r,now),partition,c.revision];
 if(read){
   if(!await query("SELECT 1 AS ok FROM owner_prompts WHERE "+onceWhere+authorize,...values(Date.now())).first()||Date.now()>=c.until)return denied();
   return send({status:'linked',nonce:c.nonce,until:c.until,...promptFlags});
 }
 let verified=false;
 try{verified=await crypto.subtle.verify(cardVerify,await importCard(c.key),cardBytes(args.signature),cardMessage(r,c.nonce,c.until,args.choice))}catch{}
 const now=Date.now();
 if(!verified||now>=c.until)return denied();
 const allow=args.choice==='allow',state=allow?'approved_once':'declined';
 // Compare and consume the exact original owner authorization in one write.
 // A competing owner change, cancellation or replay cannot win again.
 const result=await query("UPDATE owner_prompts SET chat_card=NULL,state=?,decided=?,account=?,expires=? WHERE "+
   onceWhere+authorize+" AND CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)<?",
   state,now,allow?c.account:null,allow?now+handoffWindow:r.expires,...values(now),c.until).run();
 if(result.meta.changes!==1)return denied();
 return send({status:state,...promptFlags});
}
