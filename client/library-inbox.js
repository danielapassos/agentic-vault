// No login fields, links, addresses or third-party text are accepted here.
// The owner matches a reference against the originating task before deciding.
const taskNames={creator:'Creator engagement',trends:'Cloud Trends and Culture',signins:'Check creator sign-ins',threads_reader:'Collect and verify Threads posts'};
const siteNames={instagram:'Instagram',threads:'Threads',tiktok:'TikTok'};
const signals={login:'Sign-in',two_factor:'Two-factor verification'};
const stateNames={approved_once:'Handoff approved',claimed:'Handoff claimed',pending:'Awaiting review',handoff:'Handoff allowed',declined:'Declined',prepared:'Approval prepared',cancelled:'Withdrawn',expired:'Expired',revoked:'Permission revoked'};
const outcomes={
 approved_once:'Handoff approved. Return to the original chat to finish sign-in. You can withdraw before the task claims it.',
 claimed:'The task claimed this handoff. Finish in the same tab. A handoff doesn’t confirm sign-in.',
 handoff:'Return to your original task. Use its private takeover if offered. Verify the website before signing in. This decision alone cannot sign you in.',
 declined:'No handoff was allowed. The task should leave this platform paused.',
 prepared:'An approval was prepared for a separate app. This receipt cannot confirm download or sign-in. Stop the paired app to cancel a pending grant.',
 cancelled:'Handoff withdrawn. This does not sign out a browser or undo any activity.',
 revoked:'The permission was removed or replaced. This request can no longer be approved.',
 expired:'The handoff window has closed. This does not sign out a browser.'
};
let reviewAccounts=new Map(),viewing=null,reviewEpoch=0,inboxBusy=false,returnInbox=false;
const ref=r=>r.id.slice(0,8).toUpperCase();
const dateLabel=time=>new Date(time).toLocaleString([],{
 month:'short',day:'numeric',hour:'numeric',minute:'2-digit'
});
const validReview=r=>!!r&&typeof r.id==='string'&&/^[a-f0-9]{32}$/.test(r.id)&&
  (r.once===undefined||r.once===true&&r.pairing===false&&
    ['pending','approved_once','claimed','declined','cancelled','expired'].includes(r.state)&&
    (r.state!=='pending'||r.account===null)&&(r.cardUntil===undefined||Number.isSafeInteger(r.cardUntil)&&r.cardUntil<=r.expires))&&
  typeof r.task==='string'&&Object.hasOwn(taskNames,r.task)&&
  typeof r.platform==='string'&&Object.hasOwn(siteNames,r.platform)&&
  typeof r.signal==='string'&&Object.hasOwn(signals,r.signal)&&Object.hasOwn(stateNames,r.state)&&
  Number.isSafeInteger(r.created)&&Number.isSafeInteger(r.expires)&&
  (r.decided===null||Number.isSafeInteger(r.decided))&&(r.account===null||refValid(r.account))&&typeof r.pairing==='boolean';
async function reviewCall(op,r,binding){
  if(!['list','handoff','declined','prepared','cancelled'].includes(op))throw Error();
  const data={op};
  if(op!=='list'){
    if(!validReview(r))throw Error();
    Object.assign(data,{id:r.id,task:r.task,platform:r.platform,signal:r.signal});
  }
  if(op==='handoff'||op==='prepared'){
    if(!refValid(binding))throw Error();
    data.binding=binding;
  }
  if(r?.once){
    if(!['handoff','declined','cancelled'].includes(op))throw Error();
    data.op=({handoff:'approveOnce',declined:'declineOnce',cancelled:'withdrawOnce'})[op];
  }
  return inboxPost(data);
}
async function inboxPost(data){
  const {op}=data;
  const controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),10000);
  try{
    const result=await fetch('/api/task-reviews',{...privatePost,signal:controller.signal,
      headers:{'content-type':'application/json','x-creator-inbox':'1'},body:JSON.stringify(data)});
    requireSiteAccess(result);
    if(!result.ok)throw Error(result.status===409?'changed':'connection');
    const out=await result.json();
    if(op==='list'){
      if(!Array.isArray(out?.items)||out.items.length>48||!out.items.every(validReview))throw Error();
    }else if(['declined','prepared','handoff','cancelled','approveOnce','declineOnce','withdrawOnce'].includes(op)&&out?.status!==op)throw Error();
    return out;
  }finally{clearTimeout(timer)}
}
function wipeReview(){
  clearChat();viewing=null;
  $('onceEntry').replaceChildren();show('onceSelect',false);show('onceDetail',false);
  $('reviewEntry').replaceChildren();$('reviewMatch').checked=false;
  $('reviewApp').open=false;
  for(const id of ['requestScope','requestAccount','requestLabel','requestTime','requestRef','reviewWindow','pairAdvice','recentAdvice'])text(id,'');
}
function hideReviews(){
  reviewEpoch++;inboxBusy=false;reviewAccounts.clear();wipeReview();
  for(const id of ['pendingRows','recentRows'])$(id).replaceChildren();
  $('recentPanel').open=false;message('inboxError');message('inboxStatus');
}
const matchesReview=(scope,r)=>!!scope&&scope.platform===r.platform&&(r.signal==='two_factor'||!!scope.entry.hasPassword);
function selectedReviewAccount(r){
  if(!r||!unlocked)return null;
  const item=reviewAccounts.get(r.once&&r.state==='pending'?$('onceEntry').value:r.account);
  return matchesReview(item,r)&&(!r.once||r.signal!=='two_factor'||item.entry.hasCode)?item:null;
}
function updateReviewButtons(){
  $('refreshInbox').disabled=$('backInbox').disabled=$('declineReview').disabled=$('cancelHandoff').disabled=inboxBusy;
  const known=!!selectedReviewAccount(viewing);
  $('onceEntry').disabled=inboxBusy;
  $('reviewMatch').disabled=!known||inboxBusy;
  const matched=known&&$('reviewMatch').checked&&!inboxBusy&&viewing?.state==='pending';
  updateChat(matched);$('allowHandoff').disabled=!matched;
  $('pairFromReview').disabled=!matched||!$('reviewEntry').value||!viewing.pairing||viewing.signal!=='login';
}
function reviewRow(r){
  const button=document.createElement('button');button.className='row manage';button.type='button';
  const description=document.createElement('span'),caption=document.createElement('span'),stamp=document.createElement('span');
  caption.className='caption';stamp.className='reviewRef';
  caption.textContent=taskNames[r.task]+', '+dateLabel(r.decided??r.created);
  description.append(caption,siteNames[r.platform]+', '+(r.state==='pending'?(r.once?'one-time ':'')+signals[r.signal]:stateNames[r.state]));
  stamp.textContent=ref(r);button.append(description,stamp);
  button.addEventListener('click',()=>{if(!inboxBusy)showReview(r)});
  return button;
}
const canPairReview=(item,r)=>r.pairing&&r.signal==='login'&&entryPlatform(item)===r.platform&&
  reviewAccounts.get(r.account)?.entry===item;
function showReview(r,launch=null){
  wipeReview();viewing=r;
  const pending=r.state==='pending',handoff=r.state==='handoff'||r.state==='approved_once';
  const once=!!(r.once&&pending);
  show('onceDetail',once);show('handoffDetail',!once);
  show('manualNotice',pending);
  text('allowHandoff',once?'Allow handoff once':'Allow private handoff');
  message('inboxError');message('inboxStatus');
  text('inboxTitle',pending?'Review handoff':stateNames[r.state]);
  show('reviewHome',false);show('reviewOne');
  text('requestScope',siteNames[r.platform]+', '+signals[r.signal]);
  text('requestLabel',taskNames[r.task]);text('requestRef',ref(r));
  text('requestTime',dateLabel(r.created));
  message('reviewWindow',pending||handoff?'Expires '+dateLabel(r.expires):'');
  show('pendingActions',pending);show('cancelHandoff',handoff);
  message('recentAdvice',pending?'':outcomes[r.state]);
  const account=unlocked&&reviewAccounts.get(r.account);
  const known=matchesReview(account,r);
  text('requestAccount',known?accountLabel(account):unlocked?'Matching login unavailable':'Locked');
  show('reviewUnlock',!!(pending&&revision&&!unlocked));
  message('pairAdvice',pending&&!known?(revision&&!unlocked?'Unlock to verify the saved login before approving.':'Open the vault with the exact saved login to approve this request.'):'');
  if(once){
    text('inboxTitle','One-time handoff');
    const pick=$('onceEntry');
    pick.add(new Option('Select a login',''));
    for(const [id,item] of reviewAccounts)if(matchesReview(item,r)&&(r.signal!=='two_factor'||item.entry.hasCode))
      pick.add(new Option(accountLabel(item),id));
    const hasChoices=unlocked&&pick.options.length>1;
    show('onceSelect',hasChoices);
    if(hasChoices){text('requestAccount','Choose below');message('pairAdvice')}
    else if(!revision)message('pairAdvice','Open this request on the device with your saved login. Sync is optional.');
  }
  presentChat(r,launch);
  const pair=!!(!r.once&&pending&&known&&canPairReview(account.entry,r));
  show('reviewApp',pair);show('reviewSelect',pair);show('pairFromReview',pair);
  if(pair){
    $('reviewEntry').add(new Option('Choose a login',''));
    $('reviewEntry').add(new Option(accountLabel(account),account.entry.id));
  }
  updateReviewButtons();
  $(once&&!$('onceSelect').hidden?'onceEntry':pending&&known?'reviewMatch':'backInbox').focus();
}
async function loadReviews(notice='',launch=null){
  if(inboxBusy||!$('inbox').open)return;
  hideReviews();
  const generation=reviewEpoch;
  inboxBusy=true;updateReviewButtons();
  text('inboxTitle','Agent requests');show('reviewHome');show('reviewOne',false);show('reviewBlank',false);show('recentPanel',false);
  message('inboxStatus','Checking requests…');
  try{
    const [{items},accounts]=await Promise.all([reviewCall('list'),localAccounts()]);
    if(generation!==reviewEpoch)return;
    const current=launch?await findChat(items,launch):null;
    if(generation!==reviewEpoch)return;
    reviewAccounts=accounts;
    const pending=items.filter(r=>r.state==='pending');
    for(const r of items)$(r.state==='pending'?'pendingRows':'recentRows').append(reviewRow(r));
    show('recentPanel',items.length>pending.length);show('reviewBlank',!pending.length);
    message('inboxCount',pending.length?String(pending.length):'');
    message('inboxStatus',launch&&!current?'No matching live card. Review the original request here.':notice);
    if(current)showReview(current,launch);
  }catch(err){
    if(generation!==reviewEpoch)return;
    message('inboxCount');message('inboxStatus',notice);message('inboxError',err.message==='siteDenied'?siteDenied:'Couldn’t check requests. Refresh when connected.');
  }finally{if(generation===reviewEpoch){inboxBusy=false;updateReviewButtons()}}
}
async function openInbox(fromLink=false,launch=null){
  if(fromLink===true){
    // An old inbox bookmark is also a useful way back to the library.
    // Never interrupt typing to open an empty or delayed review dialog.
    const at=epoch;
    const generation=reviewEpoch;
    const start=lastActivity;
    let count;
    try{count=(await reviewCall('list')).items.filter(r=>r.state==='pending').length}
    catch(err){
      if(at===epoch&&!document.hidden&&!document.querySelector('dialog[open]'))notify(err.message==='siteDenied'?siteDenied:'Couldn’t check agent requests. Try again from Agent requests.');
      return;
    }
    if(at!==epoch||document.hidden||generation!==reviewEpoch)return;
    message('inboxCount',count?String(count):'');
    if(!count||lastActivity!==start||$('unlockPhrase').value||$('query').value)return;
  }
  if(busy||$('inbox').open||$('requestList').disabled)return;
  if($('settings').open)closeDialog($('settings'));
  if(document.querySelector('dialog[open]'))return;
  $('inbox').showModal();loadReviews('',launch);
}
async function decideReview(op){
  const r=viewing,generation=reviewEpoch;
  if(inboxBusy||!r||!$('inbox').open||!['handoff','declined','cancelled'].includes(op))return;
  const scope=op==='handoff'&&selectedReviewAccount(r);
  if(op==='handoff'&&(r.state!=='pending'||!$('reviewMatch').checked||!matchesReview(scope,r)||!unlocked))return;
  inboxBusy=true;updateReviewButtons();message('inboxError');
  try{
    if(scope)await verifyLocalAccount(scope);
    if(generation!==reviewEpoch)return;
    if(scope&&(viewing!==r||!$('reviewMatch').checked||selectedReviewAccount(r)!==scope||expired()||document.hidden))throw Error('changed');
    await reviewCall(op,r,scope?.binding);
    if(generation!==reviewEpoch)return;
    inboxBusy=false;await loadReviews(outcomes[r.once&&op==='handoff'?'approved_once':op]);
  }catch(e){
    if(generation!==reviewEpoch)return;
    inboxBusy=false;updateReviewButtons();
    $('allowHandoff').disabled=$('pairFromReview').disabled=$('declineReview').disabled=$('cancelHandoff').disabled=true;
    $('reviewMatch').checked=false;viewing=null;
    message('inboxError',e.message==='siteDenied'?siteDenied:e.message==='changed'?'Already handled, revoked or expired. Return to all requests.':e.message==='sync'||e.message==='version'?'Review the latest vault and sync changes before approving.':'Couldn’t confirm the decision. Refresh all requests before trying again.');
  }
}
on('requestList',openInbox);on('manageInbox',openInbox);on('inboxAccess',()=>openAccess());
on('refreshInbox',()=>loadReviews());on('backInbox',()=>loadReviews());
on('allowHandoff',()=>decideReview('handoff'));on('declineReview',()=>decideReview('declined'));
on('cancelHandoff',()=>decideReview('cancelled'));
$('reviewMatch').addEventListener('change',()=>{$('cardMatch').checked=false;updateReviewButtons()});
$('reviewEntry').addEventListener('change',updateReviewButtons);
$('onceEntry').addEventListener('change',()=>{
  if(!viewing?.once||inboxBusy)return;
  $('reviewMatch').checked=$('cardMatch').checked=false;
  const choice=selectedReviewAccount(viewing);
  text('requestAccount',choice?accountLabel(choice):'Choose below');
  updateReviewButtons();
});
on('reviewUnlock',()=>{
  if(inboxBusy||unlocked||!revision)return;
  const target=chatLink;closeDialog($('inbox'));returnAccess=false;pendingAdd='';returnInbox=target||true;$(device?'unlock':'unlockPhrase').focus();
});
on('pairFromReview',()=>{
  const r=viewing;
  if(!unlocked||busy||inboxBusy||!r||!$('reviewMatch').checked||r.state!=='pending')return;
  const item=entries.find(x=>x.id===$('reviewEntry').value);
  if(!item||!canPairReview(item,r))return;
  if(link&&(needsReview()||syncState==='waiting')){message('inboxError','Review sync changes first.');return}
  closeDialog($('inbox'));selected=item;openPair(r);
});
on('inboxAdd',()=>{
  if(busy||inboxBusy||!$('inbox').open)return;
  closeDialog($('inbox'));startEntry(false);
});
