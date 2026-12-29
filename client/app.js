'use strict';
(() => {
const $ = id => document.getElementById(id);
const bind = (id,fn) => $(id).addEventListener('click',fn);
const show = (id,on=true) => { $(id).hidden = !on };
const set = (id,text) => { $(id).textContent = String(text) };
const node = (tag,text='',className='') => {
  const n=document.createElement(tag);
  n.textContent=text;n.className=className;
  return n;
};
const displayTime = ms => {
  const n=Math.max(0,Math.ceil(ms/1000));
  return Math.floor(n/60)+':'+String(n%60).padStart(2,'0');
};
let noticeTimer;
function notify(text){
  set('notice',text);show('notice');clearTimeout(noticeTimer);
  noticeTimer=setTimeout(()=>show('notice',false),5500);
}
const popups=['settings','activity','lab','gate'];
function closePanels(){
  for(const id of popups)if($(id).open)$(id).close();
}
function openPanel(id){
  closePanels();
  $(id).showModal();
}
function download(name,content){
  const url=URL.createObjectURL(new Blob([content],{type:'application/json'}));
  const anchor=node('a');anchor.href=url;anchor.download=name;document.body.append(anchor);
  anchor.click();anchor.remove();setTimeout(()=>URL.revokeObjectURL(url),20000);
}
const sources=JSON.parse($('source').textContent);
function createWorker(name){
  const file=new Blob([sources.common,'\n',sources[name]],{type:'text/javascript'});
  const url=URL.createObjectURL(file);
  try{return new Worker(url,{name:'Creator Vault '+name})}
  finally{URL.revokeObjectURL(url)}
}
const tasks={creator:'Creator engagement',trends:'Cloud Trends and Culture'};
const channels={desk:'Local',bridge:'Plugin',web:'WebMCP'};
const outcomes={
  approval:['Pending','Allow this sign-in?','Studio will verify a disposable password and a time-based code.'],
  verified:['Approved','Check complete','Studio confirmed the sign-in. The agent receives only the status.'],
  device:['Device needed','Device confirmation needed','This service requires the account owner to confirm on a trusted device.'],
  refused:['Stopped','Account mismatch','The account or destination changed. This request was stopped.'],
  denied:['Declined','Request declined','This request is closed.'],
  expired:['Expired','Request expired','This request can no longer be approved.'],
  waiting:['Waiting','Waiting for a fresh code','The current code was used or is about to expire.'],
  offline:['Disconnected','Connection lost','Reconnect to the same session to check whether the sign-in is still valid.'],
  unknown:['Unconfirmed','Did the check finish?','Check the original receipt before trying again.'],
  reconciled:['Confirmed','Check confirmed','Studio received the original submission. No duplicate was sent.'],
  revoked:['Revoked','Permissions revoked','Local approvals and sessions were cleared.'],
  clock:['Stopped','Check your device clock','The clock changed. Check the time and reload this page.'],
  unavailable:['Unavailable','Check unavailable','No further attempt will run automatically.']
};
let broker,service,latest=null,busy=true,brokerReady=false,events=[],perms={},tickTimer,engine=0;
let token='',until=0,toolsOn=false,sessionVersion=0,pollTimer,polling=false,sending=false;
const validDesk=()=>token!==''&&Date.now()<until;
const active=()=>validDesk()&&toolsOn&&brokerReady;
const pending=()=>['approval','waiting','offline'].includes(latest?.status);
const held=()=>latest?.status==='unknown';
function setBusy(on){
  busy=on;
  for(const id of ['once','deny','proceed','window','cancel'])$(id).disabled=on;
  $('run').disabled=$('labOpen').disabled=on||pending()||held()||!brokerReady||sending;
  $('enableTools').disabled=on||!brokerReady;
}
function ask(message){
  if(!brokerReady)return;
  setBusy(true);broker.postMessage(message);
}
function refreshClock(){
  if(token&&!validDesk()){lockDesk('Access expired.');return}
  if(validDesk())set('gateTime',displayTime(until-Date.now())+' left');
  if(pending())set('clock',latest.status==='waiting'?'Ready in '+displayTime(latest.wait-Date.now()):displayTime(latest.expires-Date.now())+' left');
  if(!latest) return;
  const grant=perms[latest.task];
  if(latest.source==='desk'&&latest.status==='verified'){
    const text=grant&&grant.uses>0&&grant.until>Date.now()
      ?grant.uses+' local '+(grant.uses===1?'check':'checks')+' left · '+displayTime(grant.until-Date.now())
      :'';
    set('limit',text);show('limit',!!text);
  }
}
function renderHome(){
  const on=active(),unlocked=validDesk();
  show('desk',false);show('home');show('control',unlocked);
  set('homeTitle',on?'No pending requests':unlocked?'Requests paused':'Studio checks');
  set('homeDetail',on?'Keep this tab open to receive requests.':'Fictional Studio checks only. Saved logins stay private.');
  set('enableTools',on?'Pause requests':unlocked?'Resume requests':'Enable for 15 min');
  $('enableTools').className=on?'secondary':'primary';
  if(unlocked)$('enableTools').removeAttribute('aria-haspopup');
  else $('enableTools').setAttribute('aria-haspopup','dialog');
  refreshClock();
}
function backHome(){
  latest=null;renderHome();setBusy(!brokerReady);
  $('enableTools').focus({preventScroll:true});
}
function renderHistory(){
  $('events').replaceChildren();show('exportLog',events.length>0);
  if(!events.length)$('events').append(node('p','No activity yet.','empty'));
  for(const row of events){
    const line=node('div','','event');
    const info=node('div',tasks[row.task]);
    const at=new Date(row.at).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'});
    info.append(node('small',channels[row.source]+' · '+at+' · Simulation'));
    line.append(info,node('span',row.label));$('events').append(line);
  }
}
function record(d,label){
  if(!d.id)return;
  const previous=events.find(row=>row.id===d.id);
  if(previous){previous.label=label;previous.status=d.status}
  else events.unshift({id:d.id,source:d.source,task:d.task,at:new Date().toISOString(),status:d.status,label});
  events=events.slice(0,100);
  if($('activity').open)renderHistory();
}
function update(d){
  if(d.status==='ready'){
    brokerReady=true;setBusy(false);show('startupError',false);renderHome();return;
  }
  if(['held','busy','repeat'].includes(d.status)){
    if(d.source==='web')webReply(d);
    if(d.source==='bridge')publish(d);
    setBusy(false);notify('Finish the current request first.');return;
  }
  if(d.status==='revoked'){
    perms={};backHome();notify('Local permissions revoked.');return;
  }
  if(d.source!=='desk'&&!active())return;
  latest=d;perms=d.grants||{};
  const [label,title,detail]=outcomes[d.status]||outcomes.unavailable;
  const session=d.route==='session';
  const approval=d.status==='approval';
  const local=d.source==='desk';
  record(d,label);
  if(approval)closePanels();
  show('home',false);show('desk');
  set('sourceName',channels[d.source]+' · Studio simulation');
  set('clock','');
  set('jobTitle',session&&approval?'Allow this check?':title);
  set('explain',session&&approval?'The session is still valid. This request only reads its status.'
      :session&&d.status==='verified'?'Studio reused the active session. No new code was needed.':detail);
  set('jobAgent',tasks[d.task]);
  show('scope',approval||pending()||held());show('requestRef',!local&&!!d.id);
  set('reference',local?'':d.id);
  const note=approval?(local?'Timed access applies only to this local scenario.':'Match the ID with your request. The caller chooses the task label.'):'';
  set('limit',note);show('limit',!!note);
  show('choices',approval);show('decision',!approval);
  show('cancel',['offline','waiting'].includes(d.status));
  set('proceed',({offline:'Reconnect',unknown:'Check receipt',waiting:'Waiting for code'})[d.status]||'Done');
  show('window',local&&approval);
  setBusy(false);$('proceed').disabled=d.status==='waiting';
  refreshClock();
  if(d.source==='bridge')publish(d);
  if(d.source==='web')webReply(d);
}
async function decide(scope){
  if(busy||latest?.status!=='approval')return;
  const d=latest;
  if(d.source!=='desk'){
    if(scope!=='once'||!active())return;
    setBusy(true);
    const allowed=await validateSession(d.source==='bridge'?d.id:null);
    if(!allowed||latest!==d||!active())return;
  }
  if(d.expires<=Date.now()){ask({op:'tick'});return}
  ask({op:'allow',scope,id:d.id});
}
bind('once',()=>decide('once'));bind('window',()=>decide('window'));
for(const id of ['deny','cancel'])bind(id,()=>{if(!busy&&pending())ask({op:'deny',id:latest.id})});
bind('proceed',()=>{
  if(busy||!latest)return;
  if(latest.status==='offline')ask({op:'recover',id:latest.id});
  else if(held())ask({op:'reconcile'});
  else if(!pending())backHome();
});
bind('run',()=>{
  if(busy||pending()||held()||!brokerReady||sending)return;
  const task=$('agent').value,mode=$('scenario').value;
  if(!Object.hasOwn(tasks,task)||!['normal','fresh','disconnect','wrong','step','lost'].includes(mode))return;
  closePanels();ask({op:'request',mode,task});
});
bind('historyOpen',()=>{renderHistory();openPanel('activity')});
bind('settingsOpen',()=>{
  set('toolStatus',active()?'Enabled':'Off');
  show('pause',active());
  show('revoke',!!Object.keys(perms).length||events.some(r=>r.source==='desk'&&r.status==='verified'));
  $('revoke').disabled=busy||pending()||held();
  openPanel('settings');
});
for(const [button,id] of [['historyClose','activity'],['settingsClose','settings'],['labClose','lab']]){
  bind(button,()=>$(id).close());
}
bind('labOpen',()=>openPanel('lab'));
bind('exportLog',()=>download('creator-activity.json',JSON.stringify({simulation:true,events},null,2)));
bind('revoke',()=>{closePanels();if(!busy&&!pending()&&!held())ask({op:'revoke'})});
function stopEngine(){
  engine++;brokerReady=false;setBusy(true);clearInterval(tickTimer);
  broker?.terminate();service?.terminate();broker=service=null;
}
function fail(){
  stopEngine();
  if(token)lockDesk('Requests stopped.',false);
  renderHome();show('startupError');set('startupError','Reload this page in a browser with Web Crypto and workers enabled.');
}
function start(){
  if(!globalThis.crypto?.subtle||!window.Worker){fail();return}
  setBusy(true);const current=++engine;
  service=createWorker('provider');broker=createWorker('broker');
  for(const w of [broker,service])w.onerror=()=>{if(engine===current)fail()};
  const pipe=new MessageChannel();
  service.postMessage({op:'init'},[pipe.port1]);
  broker.onmessage=e=>{if(engine===current)update(e.data)};
  broker.postMessage({op:'boot'},[pipe.port2]);
  tickTimer=setInterval(()=>{refreshClock();if(brokerReady)broker.postMessage({op:'tick'})},500);
}
/*CONNECTOR*/
try{start()}catch{fail()}
})();
