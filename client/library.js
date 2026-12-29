(()=>{
'use strict';
const $=id=>document.getElementById(id);
const on=(id,fn)=>$(id).addEventListener('click',fn);
const show=(id,flag=true)=>{$(id).hidden=!flag};
const text=(id,value)=>{$(id).textContent=value};
const message=(id,value='')=>{text(id,value);show(id,!!value)};
// Fetch §3.2 can serialize Origin as null on non-CORS POSTs with
// no-referrer. Keep the document private and send only the origin to
// these two same-origin routes. Never relax the server's Origin check.
const privatePost=Object.freeze({method:'POST',mode:'same-origin',credentials:'same-origin',
  redirect:'error',cache:'no-store',referrerPolicy:'strict-origin'});
const siteDenied='This Site denied the request. Reload the private Site in this browser and sign in if asked.';
function requireSiteAccess(response){
  if(response.status===401||response.status===403)throw Error('siteDenied');
}
const workerSource=/*WORKER*/;
/*STORAGE*/

let revision=null,device=null,unlocked=false,canScan=false;
let entries=[],selected=null,editing=null,onlyCodes=false,mode='',busy=false;
let lastTouch=0,worker=null,seq=0,epoch=0,noticeTimer,revealTimer,authController=null,lastActivity=0;
const pending=new Map();
const timers=new Map();
const hiddenPassword='••••••••••';
const maxIdle=5*60*1000;
/*SYNC*/
/*FILL*/
/*BRIDGES*/
/*INBOX*/
/*ACCESS*/
/*DRAFTS*/
const expired=()=>lastActivity&&Date.now()-lastActivity>=maxIdle;
function terminate(){
  worker?.terminate();worker=null;
  for(const {reject} of pending.values())reject(Error('locked'));
  pending.clear();
}
function ask(op,params={},transfer=[]){
  if(!worker){
    const url=URL.createObjectURL(new Blob([workerSource],{type:'text/javascript'}));
    try{worker=new Worker(url)}finally{URL.revokeObjectURL(url)}
    worker.onmessage=({data})=>{
      if(data.autoLock){lock('Locked after 5 minutes of inactivity.');return}
      const task=pending.get(data.seq);
      pending.delete(data.seq);
      if(!task)return;
      if(data.error)task.reject(Error('worker'));
      else if(data.result.locked){task.reject(Error('locked'));lock('Vault locked.')}
      else task.resolve(data.result);
    };
    worker.onerror=()=>lock('The secure worker stopped. Unlock to try again.');
  }
  return new Promise((resolve,reject)=>{
    const request=++seq;
    pending.set(request,{resolve,reject});
    try{worker.postMessage({op,seq:request,...params},transfer)}
    catch{pending.delete(request);reject(Error('worker'))}
  });
}
function busyState(active){
  busy=active;
  for(const id of ['save','finish','confirmDelete','unlock','generate','scan','keepEditing','finishLater','discardChanges'])$(id).disabled=active;
  if(!active){$('save').disabled=readingQr;$('scan').disabled=readingQr||$('dropCode').checked}
  $('editFields').disabled=active;
  for(const button of document.querySelectorAll('[data-close]'))button.disabled=active;
}
function clearNotice(){
  clearTimeout(noticeTimer);$('notice').hidden=true;text('notice','');
}
function notify(value){
  clearNotice();
  const target=Array.from(document.querySelectorAll('dialog[open]')).at(-1)||document.body;
  target.append($('notice'));text('notice',value);show('notice');
  noticeTimer=setTimeout(clearNotice,2800);
}
function coverPassword(){
  clearTimeout(revealTimer);
  text('detailPassword',hiddenPassword);
  setEye('reveal',false);
}
function setEye(id,visible){
  const button=$(id);
  button.setAttribute('aria-pressed',String(visible));
  button.title=visible?'Hide password':'Show password';
  button.setAttribute('aria-label',button.title);
}
function maskEntry(){
  $('password').type='password';setEye('showEntry',false);
}
function resetEditor(){
  stopScan();clearDraft();
  text('editHint','');
  $('editForm').reset();$('accountSelect').replaceChildren();
  maskEntry();
  $('password').disabled=$('seed').disabled=false;
  message('editError');editing=null;
}
function closeDialog(el){
  clearNotice();
  el.close();
  switch(el.id){
    case 'editor':resetEditor();break;
    case 'sync':resetSyncForm();break;
    case 'inbox':hideReviews();break;
    case 'access':clearAccess();break;
    case 'bridges':closeBridges();break;
    case 'deviceCopy':resetDevice();break;
    case 'fill':
      if(reviewPair||!$('detail').open)selected=null;
      clearPair();break;
    case 'detail':
      coverPassword();selected=null;
      for(const id of ['detailTitle','detailMark','detailSite','detailUser','current'])$(id).replaceChildren();
      break;
    case 'protection':
      if(!unlocked)lastActivity=0;
      pendingAdd='';$('protectForm').reset();message('protectError');mode='';break;
  }
}
for(const el of document.querySelectorAll('dialog')){
  function dismiss(){
    if(busy)return;
    if(el.id==='editor')cancelEditor();
    else closeDialog(el);
  }
  el.addEventListener('cancel',event=>{event.preventDefault();dismiss()});
  for(const btn of el.querySelectorAll('[data-close]'))btn.addEventListener('click',dismiss);
}
function clearScreen(){
  epoch++;cancelSync();clearDraftList();returnInbox=returnAccess=false;message('inboxCount');
  authController?.abort();authController=null;
  terminate();busyState(false);clearNotice();
  for(const el of Array.from(document.querySelectorAll('dialog[open]')).reverse())closeDialog(el);
  resetEditor();coverPassword();timers.clear();
  for(const id of ['unlockForm','protectForm'])$(id).reset();
  $('query').value='';$('accounts').replaceChildren();
  text('count','');text('codeCount','');text('unlockMethod','');
  message('unlockError');message('protectError');
  selected=null;entries=[];unlocked=false;lastActivity=0;mode='';onlyCodes=false;
  for(const id of ['library','locked','lock','blocked','loading'])show(id,false);
  $('preferences').disabled=true;
}
function unavailable(value){
  clearScreen();show('blocked');text('failure',value);
}
function lock(reason=''){
  clearScreen();
  if(!revision){
    home();if(reason)notify(reason);return;
  }
  $('recovery').open=false;show('locked');text('reason',reason||(device?'Use your original device verification to open this older vault.':'Enter your vault passphrase.'));
  show('phraseRow',!device);text('unlock',device?'Unlock existing vault':'Unlock');
  $(device?'unlock':'unlockPhrase').focus({preventScroll:true});
}
async function reload(reason=''){
  clearScreen();show('loading');const at=epoch;
  try{
    if(!window.isSecureContext||!crypto.subtle||!window.Worker||!window.indexedDB||!window.HTMLDialogElement)throw Error();
    if(!/^[a-zA-Z0-9+/]{43}=$/.test(document.querySelector('meta[name="partition"]').content))throw Error();
    const record=await transact();
    if(at!==epoch)return;
    if(record!==null&&!validRecord(record))throw Error();
    revision=record?.revision??null;device=record?.device??null;link=record?.sync??null;
    lock(reason);
    $('accessList').disabled=$('requestList').disabled=false;
    if(!reason)routeVault();
  }catch{
    if(at===epoch)unavailable('Open the private Site in a secure browser with site storage enabled. No vault data was changed.');
  }
}
function activity(){
  if(document.hidden||(!unlocked&&!$('editor').open&&!$('protection').open))return;
  if(expired()){lock('Locked after 5 minutes of inactivity.');return}
  if(unlocked&&Date.now()-lastTouch>5000){lastTouch=Date.now();ask('touch').catch(()=>{})}
  lastActivity=Date.now();
}
for(const event of ['pointerdown','keydown','input','wheel'])document.addEventListener(event,activity,{passive:true});
on('retry',()=>reload());on('lock',()=>lock());
window.addEventListener('pagehide',()=>clearScreen());
window.addEventListener('pageshow',e=>{if(e.persisted){document.body.classList.remove('shielded');reload()}});
function editingScreen(){
  return $('editor').open||($('protection').open&&mode==='phrase');
}
window.addEventListener('blur',()=>{maskEntry();coverPassword()});
document.addEventListener('visibilitychange',()=>{
  if(document.hidden){
    maskEntry();coverPassword();$('unlockPhrase').value='';
    if($('sync').open)$('syncPhrase').value=$('syncRepeat').value='';
    if($('bridges').open)closeDialog($('bridges'));
    if($('deviceCopy').open)closeDialog($('deviceCopy'));
    if($('inbox').open)closeDialog($('inbox'));
    if($('access').open)closeDialog($('access'));
    // A file picker or another app can briefly hide the page. Cover the
    // editor without destroying its input. The idle deadline still applies.
    if(editingScreen()&&!expired()){
      document.body.classList.add('shielded');
      return;
    }
    if(!authController&&(unlocked||$('protection').open||busy))lock();
  }else{
    if(expired())lock('Locked after 5 minutes of inactivity.');
    document.body.classList.remove('shielded');
    if(unlocked)tick();
  }
});
async function useDevice(description){
  authController=new AbortController();
  const mine=authController;
  try{
    const result=await deviceSecret(description,mine.signal);
    if(mine.signal.aborted||document.hidden)throw Error('cancelled');
    return result;
  }finally{if(mine===authController)authController=null}
}
async function persist(data,protection=device,sync=link?{...link,dirty:true}:null,finish=null){
  const at=epoch;
  const next={revision:crypto.randomUUID(),file:data.file,device:protection,sync};
  if(!validRecord(next))throw Error('storage');
  try{
    await transact(next,revision,()=>epoch===at,finish);
    if(at!==epoch)return false;
    revision=next.revision;device=protection;link=sync;
    return true;
  }catch(e){
    if(at===epoch&&data.staged&&e.message!=='conflict'){
      message('editError','This browser couldn’t save the login. Your form is still here. Check available storage and try again.');
      return false;
    }
    if(at===epoch)await reload(e.message==='conflict'?
      'Another tab changed this vault. Your edit was not saved.':
      'Storage failed. Your edit was not saved. Check available space.');
    return false;
  }
}
function enter(result){
  entries=result.items;unlocked=true;lastTouch=lastActivity=Date.now();
  show('locked',false);show('loading',false);show('lock');
  home();listDrafts();scheduleSync();
}
$('unlockForm').addEventListener('submit',async event=>{
  event.preventDefault();
  if(busy||unlocked||!revision)return;
  const at=epoch;busyState(true);message('unlockError');
  try{
    const pass=device?(await useDevice(device)).pass:$('unlockPhrase').value;
    $('unlockPhrase').value='';
    const record=await transact();
    if(at!==epoch)return;
    if(record?.revision!==revision){await reload('Vault changed. Unlock the latest version.');return}
    const result=await ask('open',{file:record.file,pass});
    if(at===epoch){enter(result);if(device&&!returnSync)protect('convert')}
  }catch{
    if(at===epoch){
      terminate();
      message('unlockError',device?'Use the original device verification or restore an encrypted backup in an empty browser.':'Couldn’t open this vault. Check your passphrase and try again.');
      if(!device)$('unlockPhrase').focus();
    }
  }finally{
    if(at===epoch){
      busyState(false);
      if(unlocked&&returnSync){returnSync=false;reviewSync()}
      else if(unlocked&&returnInbox){const target=returnInbox;returnInbox=false;if(!device)openInbox(false,target===true?null:target)}
      else if(unlocked&&returnAccess){const tab=returnAccess;returnAccess=false;if(!device)openAccess(null,tab==='hosted'?'hosted':false)}
      else if(unlocked&&pendingAdd&&!device)startEntry(pendingAdd==='code');
    }
  }
});
function home(){
  $('preferences').disabled=false;show('library');show('loading',false);
  render();
}
function iconFor(node,item){
  node.textContent=Array.from(item.label)[0].toLocaleUpperCase();
  node.dataset.tone=String(Array.from(item.label).reduce((n,c)=>n+c.codePointAt(0),0)%5);
}
function siteName(item){return item.origin?new URL(item.origin).host:''}
function render(){
  const query=$('query').value.trim().toLocaleLowerCase();
  const category=entries.filter(x=>!onlyCodes||x.hasCode);
  const list=category.filter(x=>[x.label,x.username,x.origin].some(s=>s.toLocaleLowerCase().includes(query)))
    .sort((a,b)=>a.label.localeCompare(b.label)||a.username.localeCompare(b.username));
  const addText=onlyCodes?'Add code':'Add password';
  text('title',onlyCodes?'Codes':'Passwords');
  text('addText',addText);text('startText',addText);
  $('all').setAttribute('aria-pressed',String(!onlyCodes));
  $('codes').setAttribute('aria-pressed',String(onlyCodes));
  text('count',String(entries.length));text('codeCount',String(entries.filter(x=>x.hasCode).length));
  show('count',entries.length>0);show('codeCount',entries.length>0);
  show('find',entries.length>0);show('add',list.length>0||!!query);
  show('listing',list.length>0);show('empty',!list.length);
  show('listGuide',onlyCodes);show('restore',!revision&&!query&&!onlyCodes);
  show('start',!query);show('art',!query);show('join',!revision&&!query&&!onlyCodes);paintSync();
  text('emptyTitle',query?'No matches':onlyCodes?'No verification codes yet':'No passwords yet');
  text('emptyText',query?'Try another name, username or website.':onlyCodes?
    (revision?'Use an authenticator setup key or QR image to get a new code every 30 seconds.':'First, create your vault. Then add an authenticator setup key or QR image.'):
    revision?'Save a password and its verification code together.':
    'Add a password and its verification code. First, choose a vault passphrase to encrypt them.');
  $('accounts').replaceChildren();
  for(const entry of list){
    const row=$('accountTemplate').content.firstElementChild.cloneNode(true);
    iconFor(row.querySelector('.mark'),entry);
    const [label,sub]=row.querySelectorAll('bdi');
    label.textContent=entry.label;
    sub.textContent=entry.username||siteName(entry)||(entry.hasPassword?'Password':'Verification code');
    row.querySelector('.identity').addEventListener('click',()=>{if(!busy)details(entry.id)});
    const quick=row.querySelector('.quick');
    quick.hidden=onlyCodes||!entry.hasPassword;
    quick.setAttribute('aria-label','Copy password for '+entry.label);
    quick.addEventListener('click',()=>copy('password',entry));
    $('accounts').append(row);
    if(entry.hasCode)clock(row.querySelector('.codeArea'),entry);
  }
  tick();
}
function category(codes){
  onlyCodes=codes;$('query').value='';render();
}
on('all',()=>category(false));on('codes',()=>category(true));
$('query').addEventListener('input',render);
document.addEventListener('keydown',e=>{
  if((e.metaKey||e.ctrlKey)&&e.key.toLowerCase()==='k'&&!$('find').hidden&&!$('library').hidden&&!document.querySelector('dialog[open]')){
    e.preventDefault();$('query').focus();$('query').select();
  }
});
function clock(host,entry){
  const button=$('clockTemplate').content.firstElementChild.cloneNode(true);
  button.addEventListener('click',()=>copy('code',entry));
  button.setAttribute('aria-label','Copy verification code for '+entry.label);
  host.replaceChildren(button);
  timers.set(button,{id:entry.id,end:0,working:false});
}
function tick(){
  if(expired()){lock('Locked after 5 minutes of inactivity.');return}
  if(document.hidden||busy)return;
  const now=Date.now();
  for(const [node,clock] of timers){
    if(!node.isConnected){timers.delete(node);continue}
    if(!unlocked)continue;
    const seconds=Math.ceil((clock.end-now)/1000);
    if(seconds<1||seconds>30){
      node.querySelector('.digits').textContent='••• •••';
      node.querySelector('.seconds').textContent='';
      node.disabled=true;
      if(clock.working)continue;
      clock.working=true;
      const at=epoch;
      ask('code',{id:clock.id}).then(({value,expires})=>{
        if(at!==epoch||!node.isConnected||expires<=Date.now())return;
        clock.end=expires;
        node.querySelector('.digits').textContent=value.slice(0,3)+' '+value.slice(3);
        node.disabled=false;
        paintClock(node,Math.ceil((expires-Date.now())/1000));
      }).catch(()=>{if(at===epoch)lock('Couldn’t refresh codes. Unlock to retry.')})
        .finally(()=>{clock.working=false});
    }else paintClock(node,seconds);
  }
}
function paintClock(node,seconds){
  node.querySelector('.progress').setAttribute('stroke-dashoffset',String(30-seconds));
  node.querySelector('.seconds').textContent=seconds+'s';
  node.classList.toggle('expiring',seconds<=5);
}
setInterval(tick,500);
async function copy(type,entry){
  if(busy||!unlocked||!entry||expired())return;
  if(type==='code'&&Date.now()%30000>=29000){notify('Wait for the code to refresh.');return}
  const at=epoch;
  const get=async()=>{
    const result=type==='username'?{value:entry.username}:await ask(type,{id:entry.id});
    if(at!==epoch||!unlocked||document.hidden||expired())throw Error();
    if(result.expires&&result.expires<=Date.now()+1000)throw Error('refresh');
    return result.value;
  };
  try{
    // Safari requires the write call to start inside the click handler.
    if(window.ClipboardItem&&navigator.clipboard?.write){
      const parts=get().then(v=>new Blob([v],{type:'text/plain'}));
      parts.catch(()=>{});
      await navigator.clipboard.write([new ClipboardItem({'text/plain':parts})]);
    }else await navigator.clipboard.writeText(await get());
    if(at===epoch)notify(({code:'Code',password:'Password',username:'Username'})[type]+' copied');
  }catch(e){
    if(at===epoch)notify(e.message==='refresh'?'Wait for the code to refresh.':'Copy unavailable. Select the value in details.');
  }
}
function details(id,confirm=false){
  const item=entries.find(x=>x.id===id);if(!item||!unlocked)return;
  selected=item;coverPassword();iconFor($('detailMark'),item);
  text('detailTitle',item.label);text('detailSite',siteName(item));show('detailSite',!!item.origin);
  text('detailUser',item.username);show('userRow',!!item.username);
  show('secretRow',item.hasPassword);show('verification',item.hasCode);show('addToAccount',!item.hasCode);
  show('confirmationHint',item.hasCode&&confirm);show('openFill',supportedEntry(item));show('openDevice',!device&&supportedEntry(item));
  show('entryAccess',!!entryPlatform(item));
  if(item.hasCode)clock($('current'),item);
  $('detail').showModal();tick();
}
on('copyUser',()=>copy('username',selected));
on('copyPassword',()=>copy('password',selected));
on('copyCode',()=>copy('code',selected));
on('reveal',async()=>{
  if(!selected||expired())return;
  if($('reveal').getAttribute('aria-pressed')==='true'){coverPassword();return}
  const entry=selected,at=epoch;
  try{
    const {value}=await ask('password',{id:entry.id});
    if(at===epoch&&entry===selected&&$('detail').open&&!document.hidden){
      text('detailPassword',value);setEye('reveal',true);
      revealTimer=setTimeout(coverPassword,15000);
    }
  }catch{if(at===epoch)coverPassword()}
});
on('remove',()=>{coverPassword();$('deletion').showModal()});
on('confirmDelete',async()=>{
  if(busy||!selected)return;
  const at=epoch;busyState(true);
  try{
    if(syncTask)await syncTask;
    if(at!==epoch||!selected)return;
    const result=await ask('delete',{id:selected.id});
    if(at!==epoch||!await persist(result))return;
    closeDialog($('deletion'));closeDialog($('detail'));
    $('query').value='';enter(result);notify('Login deleted');
  }catch{if(at===epoch)lock('Couldn’t delete this login. Unlock to retry.')}
  finally{if(at===epoch)busyState(false)}
});

function displayKey(open){
  show('setup',!open);show('seedRow',open);show('scan',canScan&&open);show('pasteHelp',canScan);
  $('setup').setAttribute('aria-expanded',String(open));
}
function pickAccount(){
  const linked=$('accountSelect').value;
  show('accountFields',!linked);
  editing=entries.find(x=>x.id===linked)||null;
}
function editor(entry=null,codeOnly=false,draft=null){
  if(busy||!unlocked||$('editor').open)return;
  if($('detail').open)closeDialog($('detail'));
  resetEditor();lastActivity=Date.now();setupDraft(draft);
  editing=entry;
  const others=entries.filter(x=>!x.hasCode);
  const choose=codeOnly&&!entry&&others.length>0;
  show('accountRow',choose);show('accountFields',!codeOnly||!entry);
  if(codeOnly&&entry)text('editHint','For '+entry.label+(entry.username?' · '+entry.username:''));
  else text('editHint','Editing a saved login won’t change the password or two-factor settings on the website.');
  if(choose){
    $('accountSelect').append(new Option('New account',''));
    for(const x of others)$('accountSelect').append(new Option(x.label+(x.username?' · '+x.username:''),x.id));
  }
  $('editor').dataset.code=String(codeOnly);
  text('editTitle',codeOnly?'Add verification code':entry?'Edit login':'Add password');
  $('label').value=entry?.label||'';
  $('username').value=entry?.username||'';
  $('website').value=entry?.origin||'';
  $('password').placeholder=entry?.hasPassword?'Leave blank to keep password':'Enter password';
  $('seed').placeholder=entry?.hasCode?'Leave blank to keep setup key':'Enter setup key';
  show('dropPasswordRow',!!entry?.hasPassword);
  show('dropCodeRow',!!entry?.hasCode);
  show('passwordFields',!codeOnly);show('editHint',!!entry);
  text('save',codeOnly?'Save code':entry?'Save changes':'Save');
  displayKey(codeOnly||!!entry?.hasCode);
  $('editor').showModal();$('editor').scrollTop=0;
  $(choose?'accountSelect':codeOnly&&entry?'seed':'label').focus();
}
let pendingAdd='';
function startEntry(codeOnly=false){
  if(busy||document.querySelector('dialog[open]'))return;
  pendingAdd=codeOnly?'code':'password';
  if(!revision){lastActivity=Date.now();protect('phrase');return}
  if(!unlocked){
    text('reason','Unlock to add a '+(codeOnly?'verification code.':'password.'));
    $(device?'unlock':'unlockPhrase').focus();return;
  }
  pendingAdd='';editor(null,codeOnly);
}
function routeVault(){
  const route=location.hash;
  const card=route.startsWith('#card/');
  if(!card&&!['#requests','#access','#hosted','#add','#code','#sync','#bridges'].includes(route))return;
  if(document.querySelector('dialog[open]')){if(card)try{history.replaceState(null,'',location.pathname+location.search)}catch{}return}
  try{history.replaceState(null,'',location.pathname+location.search)}catch{}
  if(route==='#bridges'){openBridges();return}
  if(route==='#sync'){reviewSync();return}
  returnSync=false;
  if(card){
    const target=parseChat(route);
    if(!target||document.hidden||busy||$('unlockPhrase').value||$('query').value){notify('Open the original request in Vault.');return}
    openInbox(false,target);return;
  }
  if(route==='#requests'){openInbox(true);return}
  if(route==='#hosted'){openAccess(null,'hosted');return}
  if(route==='#access'){openAccess();return}
  startEntry(route==='#code');
}
window.addEventListener('hashchange',routeVault);
on('add',()=>startEntry(onlyCodes));on('start',()=>startEntry(onlyCodes));
on('edit',()=>editor(selected));on('addToAccount',()=>editor(selected,true));
on('setup',()=>{displayKey(true);$('seed').focus()});
$('accountSelect').addEventListener('change',()=>{pickAccount();queueDraft()});
on('showEntry',()=>{
  const hidden=$('password').type==='password';
  $('password').type=hidden?'text':'password';setEye('showEntry',hidden);
});
on('generate',async()=>{
  const at=epoch,draft=activeDraft,previous=$('password').value;
  try{
    const result=await ask('generate');
    if(at!==epoch||!$('editor').open||busy||draft!==activeDraft||previous!==$('password').value)return;
    $('dropPassword').checked=$('password').disabled=false;
    $('password').value=result.value;$('password').type='password';setEye('showEntry',false);
    queueDraft();notify('Generated a 24-character password');
  }catch{if(at===epoch)message('editError','Password generation is unavailable.')}
});
for(const [id,input] of [['dropCode','seed'],['dropPassword','password']]){
  $(id).addEventListener('change',()=>{
    $(input).disabled=$(id).checked;
    if($(id).checked)$(input).value='';
    if(id==='dropCode'){
      stopScan();$('scan').disabled=$(id).checked;$('save').disabled=busy;
    }
    queueDraft();
  });
}
/*QR*/
function readInput(){
  const codeOnly=$('editor').dataset.code==='true';
  const existing=codeOnly&&editing;
  let label=existing?editing.label:$('label').value.trim();
  let origin=existing?editing.origin:$('website').value.trim();
  if(origin){
    try{
      const u=new URL(origin.includes('://')?origin:'https://'+origin);
      if(u.protocol!=='https:'||!u.hostname||u.username||u.password||u.hostname.endsWith('.')||u.origin.length>260)throw Error();
      origin=u.origin;
      if(!label)label=u.hostname.replace(/^www\./,'');
    }catch{return {invalid:'site'}}
  }
  if(!label)return {invalid:'name'};
  if(codeOnly&&!$('seed').value.trim())return {invalid:'seed'};
  const input={id:editing?.id||'',label,origin,username:existing?editing.username:$('username').value,
    password:codeOnly?'':$('password').value,seed:$('seed').value,
    clearPassword:$('dropPassword').checked,clearCode:$('dropCode').checked};
  return {input};
}
function rejectEdit(invalid){
  const reason={
    site:'Enter a valid HTTPS website, such as instagram.com.',
    name:'Enter the account name or website.',
    seed:'Use a Base32 setup key or a compatible authenticator link. Only six-digit SHA-1 codes every 30 seconds are supported.',
    empty:'Add a password or set up a verification code.',
    reused:'Choose a login password different from your vault passphrase.',
    capacity:'This vault holds up to 300 logins.',
    record:'Check the length and characters in each field.'
  };
  message('editError',reason[invalid]||'Couldn’t save this login. Check the fields.');
  if(invalid==='seed')displayKey(true);
  const focus={site:'website',name:'label',seed:'seed',empty:'password',reused:'password'}[invalid];
  if(focus)$(focus).focus();
}
function saved(result,confirm){
  closeDialog($('editor'));$('query').value='';
  const selected=result.items.find(x=>x.id===result.selected);
  if(!selected?.hasCode)onlyCodes=false;
  enter(result);
  if(selected?.hasCode&&confirm)details(selected.id,true);
  else notify(link?'Saved locally. Sync pending.':'Saved in this browser');
}
$('editForm').addEventListener('submit',async event=>{
  event.preventDefault();
  if(busy||!unlocked||expired()||readingQr||!$('editor').open||!$('closeChoices').hidden)return;
  const {invalid,input}=readInput();
  if(invalid){rejectEdit(invalid);return}
  message('editError');busyState(true);
  const at=epoch;
  try{
    if(syncTask)await syncTask;
    if(at!==epoch)return;
    const d=activeDraft;
    if(d?.running)await d.running;
    if(at!==epoch||!d||d!==activeDraft)return;
    if(d.conflict){message('editError','This draft changed in another tab. Check that tab before saving.');return}
    const result=await ask('stageSave',{input});
    if(at!==epoch)return;
    if(result.invalid){rejectEdit(result.invalid);return}
    const sync=link?{...link,dirty:true}:null;
    if(!await persist({...result,staged:true},device,sync,d.version?d:null))return;
    try{
      const fresh=await ask('refresh',{file:result.file});
      if(at===epoch)saved({...fresh,selected:result.selected},!!input.seed.trim());
    }catch{if(at===epoch)await reload('Login saved. Unlock to reopen your vault.');}
  }catch{if(at===epoch)rejectEdit('record')}
  finally{if(at===epoch)busyState(false)}
});

function protect(choice){
  if($('settings').open)closeDialog($('settings'));
  mode=choice;
  const [heading,body,button]={
    convert:['Use a vault passphrase','Move this older vault to a passphrase. Your logins and codes stay in this browser. This will lock the vault. You can also close this window and switch later in Settings.','Save passphrase and lock'],
    phrase:['Create your vault','Set one passphrase to encrypt all your passwords and codes. You’ll use it to unlock this vault. Agents never need it.',pendingAdd==='code'?'Continue to add code':'Continue to add password'],
    backup:['Back up your vault','Choose a passphrase for the encrypted file. Save the file outside this browser and keep the passphrase separately.','Download backup'],
    verify:['Verify backup','Check the file against your current vault without changing saved logins.','Verify backup'],
    restore:['Restore your vault','Choose a Creator Vault file. Its passphrase will unlock the restored vault in this browser.','Restore backup']
  }[mode];
  text('protectTitle',heading);text('protectBody',body);text('finish',button);
  const reading=mode==='restore'||mode==='verify';
  show('setupCaption',mode==='phrase');
  $('first').autocomplete=mode==='phrase'?'new-password':'off';
  $('second').autocomplete=mode==='phrase'?'new-password':'off';
  text('phraseText',mode==='backup'||reading?'Backup passphrase':'Vault passphrase');
  $('protectForm').reset();message('protectError');
  show('restoreRow',reading);
  show('confirmRow',!reading);show('phraseNote',!reading);
  if(!$('protection').open)$('protection').showModal();
  $(reading?'file':'first').focus();
}
on('convert',()=>{if(!busy&&device&&unlocked)protect('convert')});
on('restore',()=>protect('restore'));on('backUp',()=>protect('backup'));
function preferences(status=''){
  paintSync();
  show('verifyAction',!!revision);message('verifyStatus',status);
  text('unlockMethod',revision?device?'Original device':'Vault passphrase':'Vault passphrase');
  show('convert',!!device);
  text('backupAction',revision?'Export encrypted backup':'Restore encrypted backup');
  $('settings').showModal();
}
on('preferences',()=>preferences());
on('verifyAction',()=>protect('verify'));
on('backupAction',()=>protect(revision?'backup':'restore'));
function download(file,name=null){
  const url=URL.createObjectURL(new Blob([file],{type:'application/octet-stream'}));
  try{
    const link=document.createElement('a');
    link.href=url;link.download=name||'Creator-Vault-'+new Date().toISOString().slice(0,10)+'.cvault';
    link.rel='noopener';document.body.append(link);link.click();link.remove();
  }finally{setTimeout(()=>URL.revokeObjectURL(url),30000)}
}
$('protectForm').addEventListener('submit',async event=>{
  event.preventDefault();
  if(busy||!mode||expired())return;
  const at=epoch,choice=mode;
  const pass=$('first').value;
  const error=value=>message('protectError',value);
  if(pass.trim().length<15){error('Use at least 15 characters.');return}
  if(!['restore','verify'].includes(choice)&&pass!==$('second').value){error('Passphrases don’t match.');return}
  const file=$('file').files[0];
  if(choice==='verify'&&(!file||file.size>2800000)){error('Choose a valid .cvault file.');return}
  if(choice==='restore'&&(revision||!file||file.size>2800000)){error('Select a valid .cvault backup in an empty browser profile.');return}
  message('protectError');busyState(true);
  $('first').value=$('second').value='';
  try{
    if(choice==='convert'){
      if(!unlocked||!device||link||!revision)throw Error();
      const result=await ask('convert',{pass});
      if(at!==epoch)return;
      if(result.reused){error('Choose a passphrase different from your saved passwords.');return}
      const check=await ask('verifyBackup',{file:result.file,pass});
      if(at!==epoch)return;
      if(!check.matches)throw Error();
      if(!await persist(result,null,null))return;
      lock('Unlock with your new vault passphrase.');
    }else if(choice==='backup'){
      const result=await ask('backup',{pass});
      if(at!==epoch)return;
      download(result.file);closeDialog($('protection'));notify('Check Downloads for your encrypted file.');
    }else if(choice==='verify'){
      const encrypted=await file.text();
      if(at!==epoch)return;
      const result=await ask('verifyBackup',{file:encrypted,pass});
      if(at!==epoch)return;
      const latest=await transact();
      if(at!==epoch)return;
      if(latest?.revision!==revision){await reload('Another tab changed your vault. Reopen it to check this backup.');return}
      closeDialog($('protection'));
      preferences(result.matches?'Verified. This backup matches your current vault.':'This file opens, but its contents differ from this vault. Export a new backup.');
    }else if(choice==='restore'){
      const encrypted=await file.text();
      if(at!==epoch)return;
      const result=await ask('open',{pass,file:encrypted});
      if(at!==epoch||!await persist({file:encrypted},null))return;
      closeDialog($('protection'));enter(result);notify('Backup restored in this browser');
    }else{
      if(choice!=='phrase')throw Error();
      if(revision||unlocked)throw Error();
      const codeOnly=pendingAdd==='code';
      const result=await ask('initialize',{pass});
      if(at!==epoch||!await persist(result,null,null))return;
      closeDialog($('protection'));enter(result);busyState(false);
      startEntry(codeOnly);
    }
  }catch(e){
    if(at!==epoch)return;
    if(choice==='phrase'||choice==='restore')terminate();
    if(choice==='convert'){
      error('Conversion could not be verified. Your previous vault is still in place.');
    }else if(choice==='restore'){
      error('Couldn’t restore this file. Check the file and its passphrase.');
    }else if(choice==='verify')error('Couldn’t verify this file. Check the file and its passphrase.');
    else if(choice==='backup')error('Couldn’t create the backup. Try again.');
    else error('Couldn’t create the vault. Check this browser’s storage and try again.');
  }finally{if(at===epoch)busyState(false)}
});
reload();
})();
