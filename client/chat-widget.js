// The bridge never accepts a decision from a message or tool argument.
// Only the paired, ephemeral client can sign after an owner click.
const el=id=>document.getElementById(id),put=(id,v)=>{el(id).textContent=v};
const pending=new Map(),parentWindow=window.parent;
let awaitingReturn=false,leftChat=false,initialCheck=false;
let shownCard='';
let peer=null,cap={},transport='',shown=false,session=null,deadline=0,watch,ready=false,closed=false,received=null;
const sites={instagram:'Instagram',tiktok:'TikTok',threads:'Threads'};
const jobs={creator:'Creator engagement',trends:'Cloud Trends and Culture',threads_reader:'Collect and verify Threads posts'};
function post(message){
 parentWindow.postMessage({jsonrpc:'2.0',...message},peer&&peer!=='null'?peer:'*');
}
function rpc(method,params){
 return new Promise((resolve,reject)=>{
   const id=crypto.randomUUID();
   const timer=setTimeout(()=>{pending.delete(id);reject(Error('No response'))},12000);
   pending.set(id,{resolve:result=>{clearTimeout(timer);resolve(result)},reject:()=>{clearTimeout(timer);reject(Error('Unavailable'))}});
   post({method,id,params});
 });
}
function invoke(name,args){
 if(transport==='app')return rpc('tools/call',{name,arguments:args});
 return window.openai.callTool(name,args);
}
function closeChoice(){
 awaitingReturn=false;closed=true;ready=false;session?.stop();session=null;clearTimeout(watch);
 for(const id of ['primary','secondary']){el(id).onclick=null;el(id).disabled=true}
 el('actions').hidden=el('match').hidden=true;
}
function finish(title,note){
 closeChoice();put('title',title);put('note',note);size();
}
function size(){
 const height=Math.ceil(document.querySelector('main').getBoundingClientRect().height);
 if(height>0&&transport==='app')post({method:'ui/notifications/size-changed',params:{height}});
 if(height>0&&transport==='legacy')window.openai?.notifyIntrinsicHeight?.(height);
}
function hostLayout(context){
 const root=document.documentElement;
 if(['light','dark'].includes(context?.theme))root.dataset.theme=context.theme;
 for(const side of ['top','left','right','bottom']){
  const inset=context?.safeAreaInsets?.[side];
  if(Number.isFinite(inset))root.style.setProperty('--'+side,Math.max(0,Math.min(inset,150))+'px');
 }
 size();
}
function safeClick(event){return event.isTrusted&&!document.hidden&&!closed}
function buttons(label,action,decline){
 for(const [id,fn] of [['primary',action],['secondary',decline]]){
  const button=el(id);button.hidden=!fn;button.disabled=false;button.onclick=fn?e=>{
   if(!safeClick(e)||button.disabled)return;
   el('primary').disabled=el('secondary').disabled=true;
   fn();
  }:null;
 }
 put('primary',label);el('actions').hidden=false;size();
}
function expire(at){
 deadline=at;clearTimeout(watch);
 if(at<=Date.now()){finish('Time’s up','Check this request in Vault.');return false}
 watch=setTimeout(()=>finish('Time’s up','Check this request in Vault.'),Math.min(at-Date.now(),900000));
 return true;
}
async function openLink(url){
 if(transport==='app'&&cap.openLinks){
   const result=await rpc('ui/open-link',{url});if(result?.isError)throw Error();return;
 }
 if(window.openai?.openExternal){await window.openai.openExternal({href:url,redirectUrl:false});return}
 throw Error('No browser');
}
function inbox(url,label){
 const a=el('open');a.hidden=false;a.href=url;put('open',label);
 a.onclick=e=>{
   if(!e.isTrusted||document.hidden){e.preventDefault();return}
   if((transport==='app'&&cap.openLinks)||window.openai?.openExternal){
     e.preventDefault();openLink(url).catch(()=>put('note','Use the private link in your conversation.'));
   }
 };
}
function showCard(c){
 if(closed||!c)return;
 const stamp=JSON.stringify([c.kind,c.id,c.reference,c.task,c.platform,c.signal,c.expires]);
 if(shown){
   if(stamp!==shownCard){el('open').hidden=true;finish('Request changed','Use the original private inbox.');}
   return;
 }
 shown=true;shownCard=stamp;
 if(c.kind==='preview'){
   put('ref','Preview');put('title','Try a one-time decision');put('task','Fictional request');
   put('note','These buttons only change this preview.');
   const done=word=>finish(word+' in preview','No real request, permission or sign-in.');
   buttons('Allow handoff once',()=>done('Allowed'),()=>done('Declined'));return;
 }
 if(c.kind==='sync'){
   put('title','Sync your devices?');put('task','Encrypted sync');
   put('note','Open Vault on the device with your saved logins. Only you can turn on sync there.');
   inbox(HOME+'#sync','Open sync settings');size();return;
 }
 if(!validCard(c)){finish('No active card','Check the original request in Vault.');return}
 put('title',sites[c.platform]+(c.signal==='two_factor'?' verification handoff':' sign-in handoff'));
 put('task',jobs[c.task]);put('ref',c.reference);
 inbox(HOME+'#requests','Review in Vault');
 if(!expire(c.expires))return;
 if(!crypto.subtle||!(transport==='app'?cap.serverTools&&cap.openLinks:window.openai?.callTool&&window.openai?.openExternal)){
   finish('Review in Vault','You’ll sign in yourself. Match the reference in your private inbox.');return;
 }
 put('note','You’ll sign in yourself. Vault checks the account without filling the browser.');
 session=createCardSession(c,HOME,invoke);
 buttons('Choose login',async()=>{
   try{
     const link=await session.begin();if(closed)return;
     put('code',link.code.match(/.{4}/g).join(' '));el('match').hidden=false;
     put('note','Check the match in Vault, then choose Use chat buttons and return here.');
     size();awaitingReturn=true;await openLink(link.url);
     if(!closed&&!initialCheck)buttons('Check connection',check);
   }catch{if(!closed)finish('Review in Vault','Open your private inbox and match the reference.')}
 });
}
// One read on return from the explicit owner link, never a write or a poll.
function onReturn(){
 if(!awaitingReturn||!leftChat||initialCheck||document.hidden||closed)return;
 check();
}
window.addEventListener('blur',()=>{if(awaitingReturn)leftChat=true});
window.addEventListener('focus',onReturn);
document.addEventListener('visibilitychange',()=>{
 if(document.hidden&&awaitingReturn)leftChat=true;
 else onReturn();
});
async function check(){
 if(closed||ready||!session)return;
 initialCheck=true;awaitingReturn=false;el('primary').disabled=true;
 try{
   const until=await session.check();
   if(closed||!expire(until))return;
   ready=true;el('match').hidden=true;
   put('note','You’ll complete sign-in. This allows one handoff for 10 minutes. Decide by '+new Date(until).toLocaleTimeString([], {hour:'numeric',minute:'2-digit',second:'2-digit'})+'.');
   buttons('Allow handoff once',()=>decide('allow'),()=>decide('decline'));
 }catch{
   if(closed)return;
   put('note','No active link. Finish choosing the login in Vault or decide there.');
   buttons('Check connection',check);
 }
}
async function decide(choice){
 if(!ready||closed||Date.now()>=deadline){finish('Time’s up','Check this request in Vault.');return}
 ready=false;put('note','Saving your decision…');
 try{
   const status=await session.decide(choice);
   if(closed)return;
   if(status==='approved_once')finish('Handoff approved','Return to this task to finish sign-in. No password or code was sent.');
   else finish('Declined','This request is closed.');
 }catch{if(!closed)finish('Decision unconfirmed','Check the status in Vault. Don’t submit it again.')}
}
function legacy(){
 if(closed||!window.openai?.toolOutput?.card)return;
 transport='legacy';showCard(window.openai.toolOutput.card);
}
window.addEventListener('message',e=>{
 if(parentWindow===window||e.source!==parentWindow||closed||(peer!==null&&peer!==e.origin))return;
 const m=e.data;
 if(!m||m.jsonrpc!=='2.0'||typeof m!=='object')return;
 if(m.method==='ui/notifications/host-context-changed'&&peer!==null){hostLayout(m.params);return}
 if(m.method==='ui/notifications/tool-cancelled'&&peer!==null){finish('Request interrupted','Check its status in Vault.');return}
 if(m.method==='ui/notifications/tool-result'&&peer!==null){
   if(m.params?.isError){finish('Request unavailable','Leave this action paused.');return}
   if(transport==='app')showCard(m.params?.structuredContent?.card);
   else received=m.params?.structuredContent?.card;
   return;
 }
 if(m.method==='ui/resource-teardown'&&peer!==null){closeChoice();if(m.id!=null)post({id:m.id,result:{}});return}
 if(m.method||!pending.has(m.id))return;
 const call=pending.get(m.id);pending.delete(m.id);
 if(peer===null)peer=e.origin;
 if(m.error)call.reject();else call.resolve(m.result);
});
window.addEventListener('pagehide',closeChoice);
window.addEventListener('openai:set_globals',()=>{if(transport!=='app')legacy()});
if(parentWindow!==window)rpc('ui/initialize',{appInfo:{name:'Creator Vault',version:'1.0.0'},appCapabilities:{availableDisplayModes:['inline']},protocolVersion:'2026-01-26'}).then(r=>{
 if(closed||shown||r?.protocolVersion!=='2026-01-26'||!r.hostCapabilities){legacy();return}
 cap=r.hostCapabilities;transport='app';post({method:'ui/notifications/initialized',params:{}});hostLayout(r.hostContext);
 if(received)showCard(received);size();
}).catch(legacy);
setTimeout(()=>{if(transport!=='app')legacy()},1200);
