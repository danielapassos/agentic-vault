// The encrypted owner worker alone seals the login. Only the private trigger,
// never the host fingerprint or the sealed ticket, may go into a task.
const hostedStates={armed:'Ready for task',queued:'Queued',running:'Checking',done:'Completed',
  cancelled:'Stopped',expired:'Expired',interrupted:'Host disconnected'};
const hostedOutcomes={observed:'Signed-in controls observed',signed_out:'Sign-in still required',verification:'Verification required',
  approval:'Owner review required',blocked:'Security restriction',unknown:'Status unknown',uncertain:'Submission uncertain. Do not retry.',
  review:'Check the original session privately',unreachable:'Browser unavailable',recycled:'Browser was replaced',
  budget:'Spending limit reached',expired:'Time expired',changed:'Session changed'};
const isActiveRun=r=>['armed','queued','running'].includes(r.state);
const standbyValid=rows=>Array.isArray(rows)&&rows.length<=80&&rows.every(r=>r&&refValid(r.run)&&refValid(r.permission)&&
  scopeValid(r.task,r.platform)&&[0,1].includes(r.code)&&[0,1].includes(r.byTask)&&[0,1].includes(r.allowStop)&&(!r.allowStop||r.byTask)&&Object.hasOwn(hostedStates,r.state)&&
  (r.codeMode==null||r.code===1&&['saved','manual'].includes(r.codeMode))&&[r.armed,r.expires,r.seen].every(Number.isSafeInteger)&&r.armed<r.expires&&
  [r.started,r.finished].every(n=>n===null||Number.isSafeInteger(n))&&
  (r.reportNonce==null&&r.reportEnd==null||refValid(r.reportNonce)&&Number.isSafeInteger(r.reportEnd))&&
  (r.state==='done'?Object.hasOwn(hostedOutcomes,r.result):r.result===null));
let standbyPlan=null;
function clearStandby(resetLists=false){
  standbyPlan=null;$('standbyForm').reset();show('hostedVerification',false);
  show('hostedInvite',false);text('hostedReference','');show('hostedStartLabel');
  for(const id of ['hostedLogin','hostedOrigin','hostedTask','hostedMatch','hostedLimit'])text(id,'');
  if(resetLists){
    pausePrivateCodes();message('hostedAdvice');message('requestAvailability');
    for(const id of ['hostedRequests','hostedActive','hostedRecent','hostedChoices','hostedHistory'])$(id).replaceChildren();
  }
  for(const id of ['hostedFields','standbyBack','standbySubmit'])$(id).disabled=false;
  $('hostedFinger').readOnly=false;text('hostedHint','Copy this from your trusted host. Never use a fingerprint sent by an agent or a website.');show('hostedHint');show('hostedOptions',false);
  show('hostedSeed',false);show('stopChoice');text('standbySubmit','Check host');
}
async function standbyEntries(data,accounts){
  return Promise.all((data.standby||[]).map(async r=>{
    const g=data.grants.find(grant=>grant.id===r.permission&&grant.task===r.task&&grant.platform===r.platform);
    const scope=g&&accounts.get(g.account);
    const receipt=scope&&r.reportNonce&&!r.requestStatus?await reportRef(scope.binding,g.id,r.run,r.reportNonce):null;
    return {...r,scope,receipt,canReport:!!scope&&r.armed>Date.now()-29*86400000,trigger:scope&&r.byTask&&r.state==='armed'?await standbyRef(scope.binding,g.id,r.run):null};
  }));
}
function hostedInstructions(r){
  return [
    'For '+taskNames[r.task]+' only. I authorize ONE separate Agents API sign-in check on '+siteNames[r.platform]+
      ' before '+new Date(r.expires).toISOString()+' and accept API charges for that check.',
    'Never run this for a status-only task or to get past a warning, restriction, challenge or unresolved submission.',
    'Use the Creator Vault plugin only. Check read_signin_review with id=connection_test. Require ready and hosted.store available. This proves only review-store read access. Verify that read_hosted_check and start_hosted_check expose exactly task, platform, run and trigger. Stop on missing, hidden or incompatible fields.',
    'Call read_hosted_check first with task='+r.task+', platform='+r.platform+', run='+r.run+', trigger='+r.trigger+'.',
    'Starting can spend API funds and submit credentials on the separate browser. Require my explicit authorization for this exact run and acceptance of its API cost. Only if armed, call start_hosted_check once with these exact fields. For queued, running or a lost response, use read_hosted_check only. Never retry a start.',
    ...(r.allowStop?['Only if I explicitly ask you to stop this exact run, verify read access and that stop_hosted_check exposes the same four fields. If available, use it once and read the status once. If unavailable or unconfirmed, tell me to check Agent access → Hosted and choose Stop on that exact active run. Never retry or assume a submitted action can be undone.']:[]),
    ...(r.codeMode?['The owner already selected private verification on their device. Only Creator Access may send approved fields. Never collect codes, open Vault, use the current chat browser or take over. Tell the owner to keep their original Vault tab open on Hosted.']:[]),
    ...(r.codeMode==='manual'?['Only while running with ownerAction=private_authenticator_form, show me the private Hosted link and closesAt time. I’ll enter one code in Vault on the device and browser I approved from. No browser takeover.']:[]),
    'Keep the two private references inside those tools and this private task. Do not echo or share them, open my vault, request a password or approve a prompt.',
    'Report the redacted status for the separate hosted browser. This never signs in your ChatGPT tab or verifies the account identity. Do not change accounts, post or engage.'
  ].join(' ');
}
function standbyLine(tag,content,cl=''){
  const el=document.createElement(tag);el.textContent=content;el.className=cl;return el;
}
function standbyAction(parent,label,action,handler){
  const button=standbyLine('button',label,['stop','endReport','forgetLink','endHostShare'].includes(action)?'danger':'text');
  button.type='button';button.dataset.hosted=action;
  button.addEventListener('click',()=>{
    if(!button.isConnected||accessBusy||!currentAccess(accessGeneration)||button.closest('[hidden]')||$('accessHome').hidden)return;
    handler();
  });
  parent.append(button);
}
function standbyRow(r,history=false){
  const node=standbyLine('article','',history?'accessEvent':'permission');
  const when=r.finished||r.started||r.armed;
  const note=history?dateLabel(when):'Until '+dateLabel(r.expires);
  const account=r.scope?' · '+r.scope.entry.username:'';
  node.append(standbyLine('span',siteNames[r.platform]+' · '+note,'caption'),
    standbyLine('strong',hostedOutcomes[r.result]||hostedStates[r.state]),
    standbyLine('bdi',taskNames[r.task]+account),
    ...(r.requestStatus&&r.reportNonce?[standbyLine('p','Chat request '+r.reportNonce.slice(0,8).toUpperCase(),'small')]:[]),
    standbyLine('p','Hosted · '+(r.codeMode==='saved'?'Password + one saved code':r.codeMode==='manual'?'Password + private prompt':r.code?'Password and authenticator':'Password only')+' · '+r.run.slice(0,8).toUpperCase(),'small'));
  if(history||!isActiveRun(r)){
    if(r.result==='observed')node.append(standbyLine('p','Separate browser only. Check the account privately.','small'));
    if(r.started&&r.state!=='done')node.append(standbyLine('p','The sign-in may have started. Check privately before another attempt.','small'));
    reportControls(node,r);
    return node;
  }
  if(r.codeMode)privateCodeControls(node,r);
  node.append(standbyLine('p','Host last seen '+dateLabel(r.seen)+'. Refresh for current status.','small'));
  const actions=standbyLine('div','','permissionActions');
  if(r.trigger)standbyAction(actions,'Copy one-run instructions','copy',async()=>{
    if(!unlocked||expired()||Date.now()>=r.expires){await loadAccess('Unlock and check the run first.',null,'hosted');return}
    const n=accessGeneration;
    try{
      await navigator.clipboard.writeText(hostedInstructions(r));
      if(currentAccess(n))notify('Copied. Paste only into the intended private task.');
    }catch{if(currentAccess(n))message('accessError','Allow clipboard access for the private task.')}
  });
  standbyAction(actions,'Stop','stop',async()=>{
    const n=accessGeneration;accessBusy=true;message('accessStatus','Stopping…');
    try{
      const result=await inboxPost({op:'standbyStop',run:r.run});
      if(result?.stopped!==true)throw Error();
      if(currentAccess(n))await loadAccess('Stopped. A sign-in already submitted can’t be recalled.',null,'hosted');
    }catch{if(currentAccess(n))await loadAccess('Couldn’t confirm the stop. Check the latest status.',null,'hosted')}
  });
  node.append(actions);reportControls(node,r);return node;
}
on('hostedUnlock',()=>$('accessUnlock').click());
on('hostedRules',()=>accessTab(false));
function renderHostedRequests(requests,choices,devices){
  if(!Array.isArray(requests)||requests.length>3||requests.some(r=>!refValid(r?.id)||!scopeValid(r.task,r.platform)||
    !Number.isSafeInteger(r.expires)))throw Error();
  for(const r of requests){
    if(r.expires<=Date.now())continue;
    const node=standbyLine('article','','permission');
    node.append(standbyLine('strong',siteNames[r.platform]+' · '+r.id.slice(0,8).toUpperCase()),
      standbyLine('p',taskNames[r.task]+' requested one separate sign-in. Match the chat reference before '+dateLabel(r.expires)+'.','small'));
    let matched=false;
    for(const rule of choices.filter(p=>p.task===r.task&&p.platform===r.platform)){
      const scope=accountIndex.get(rule.account),actions=standbyLine('div','','permissionActions');
      linkedChoices(actions,devices,rule,scope,r);
      if(!actions.childElementCount)continue;
      matched=true;
      node.append(standbyLine('bdi',accountLabel(scope)),actions);
    }
    if(!matched)node.append(standbyLine('p',unlocked?'No matching linked browser is ready. Check the host and permission.':'Unlock to choose a saved login.','small'));
    standbyAction(node,'Decline','declineHosted',async()=>{
      const n=accessGeneration;accessBusy=true;
      try{
        const result=await inboxPost({op:'declineHosted',id:r.id});
        if(!result?.declined)throw Error();
        if(currentAccess(n))await loadAccess('Declined. No sign-in started.',null,'hosted');
      }catch{if(currentAccess(n))await loadAccess('Couldn’t confirm the decision. Check the status.',null,'hosted')}
    });
    $('hostedRequests').append(node);
  }
}
function renderStandby(rows,devices,requests){
  const active=rows.filter(isActiveRun);
  for(const run of privateBoxes.keys())if(!active.some(r=>r.run===run))privateBoxes.delete(run);
  for(const r of rows){
    $('hostedHistory').append(standbyRow(r,true));
    if(isActiveRun(r))$('hostedActive').append(standbyRow(r));
  }
  const latest=rows.filter(r=>!isActiveRun(r)).sort((a,b)=>b.finished-a.finished)[0];
  if(latest&&!active.length)$('hostedRecent').append(standbyLine('span','Last hosted check','small'),standbyRow(latest,true));
  const choices=activePermissions.filter(p=>p.login&&p.pairing&&accountIndex.get(p.account)?.entry.hasPassword&&
    !active.some(r=>r.permission===p.id));
  const connected=devices.filter(d=>linkOnline(d)&&['available','waiting'].includes(d.state));
  message('requestAvailability',active.length||requests.length?'':!connected.length?
    'Chat requests need a linked browser host online. A setup-only connection can’t run a sign-in.':
    !unlocked?'Unlock to check saved logins and pairing permissions.':
    choices.some(rule=>connected.some(d=>rule.task===d.task&&rule.platform===d.platform))?
    'You can ask from chat. Match the request here before approving a login and API charges.':
    'Choose a matching saved login, task and pairing permission. For codes, also enable 2FA help.');
  renderHostedRequests(requests,choices,devices);
  for(const rule of choices){
    if(requests.some(r=>r.task===rule.task&&r.platform===rule.platform&&r.expires>Date.now()))continue;
    const scope=accountIndex.get(rule.account),node=standbyLine('article','','permission');
    const actions=standbyLine('div','','permissionActions');
    node.append(standbyLine('strong',taskNames[rule.task]),standbyLine('bdi',accountLabel(scope)),actions);
    linkedChoices(actions,devices,rule,scope);
    standbyAction(actions,actions.childElementCount?'Use fingerprint':'Pair trusted host','pair',()=>startStandby(rule,scope));
    $('hostedChoices').append(node);
  }
  show('hostedUnlock',!unlocked&&!!revision);
  show('hostedRules',!(revision&&!unlocked)&&!active.length&&!choices.length);
  message('hostedAdvice',!unlocked&&revision?'Unlock to pair a host. You can stop active checks while locked.':
    active.length?'Stopping a check prevents further submissions. It can’t undo a sign-in. Stop before editing or deleting this login.':
    !choices.length?'In Permissions, choose a saved login and enable sign-in help and one-time pairing. You’ll approve the hosted check here.':
    'Only someone with your plugin connection and the private one-run instructions can trigger a task check.');
}
function startStandby(rule,scope,device=null,request=null){
  if(!unlocked||expired()||rule.expires<=Date.now()){message('accessError','Unlock and refresh permissions before pairing.');return}
  if(request&&(!device||request.task!==rule.task||request.platform!==rule.platform||request.expires<=Date.now())){
    message('accessError','The chat request changed or expired. Refresh Hosted.');return;
  }
  cancelLinkWait();clearStandby();standbyPlan={rule,scope,device,request};
  if(request){
    show('hostedInvite');show('hostedStartLabel',false);$('hostedStart').value='now';
    text('hostedReference','Chat request '+request.id.slice(0,8).toUpperCase());
  }
  text('hostedTask',taskNames[rule.task]);text('hostedLogin',accountLabel(scope));text('hostedOrigin',scope.entry.origin);
  message('accessError');message('accessStatus');accessPanel('Pair trusted host','standbyForm');
  if(device){
    $('hostedFinger').value=device.slot;$('hostedFinger').readOnly=true;
    text('hostedHint','From linked host '+shortLink(device)+'.');
    $('standbySubmit').click();
  }else $('hostedFinger').focus();
}
function adjustStandby(){
  if(!standbyPlan?.proof)return;
  const {rule,proof,request}=standbyPlan;
  const now=$('hostedStart').value==='now';
  const mode=$('hostedCodeMode').value;
  if(now||mode)$('hostedDuration').value='15';
  if(now)$('hostedStop').checked=false;
  show('stopChoice',!now);
  $('hostedDuration').disabled=now||!!mode;
  const until=Math.min(Date.now()+Number($('hostedDuration').value)*60000,rule.expires,standbyPlan.device?.until??Infinity);
  text('hostedLimit','Use before '+dateLabel(until)+'. Approval ends after one attempt. Locking the vault leaves this approval active.');
  message('hostedManual',mode?(mode==='saved'?'Keep this tab open on Hosted and unlocked. Vault sends one code only if needed.':
    'Enter one code here within 90 seconds of the prompt. Use this same browser if you reopen Vault. Encrypted response keys expire within 15 minutes. Vault never saves the code.')+
    ' Your setup key stays here.':$('hostedCode').checked?'':'The host will pause if a verification code is needed.');
  text('standbySubmit',request?'Run once & share status':now?'Run once':'Authorize once');
  $('standbySubmit').disabled=!$('hostedConsent').checked||!!(request&&(!$('hostedShare').checked||request.expires<=Date.now()))||until<=Date.now()||proof.expires*1000<=Date.now();
  if(proof.expires*1000<=Date.now())message('accessError','Pairing timed out. Cancel and get a fresh fingerprint.');
}
for(const id of ['hostedStart','hostedDuration','hostedCode','hostedCodeMode','hostedShare','hostedStop','hostedConsent'])$(id).addEventListener('change',()=>{
  if(id!=='hostedConsent')$('hostedConsent').checked=false;
  adjustStandby();
});
on('standbyBack',()=>{
  if(accessBusy)return;
  clearStandby();message('accessStatus');message('accessError');accessPanel('Agent access','accessHome');accessTab('hosted');
});
$('standbyForm').addEventListener('submit',async event=>{
  event.preventDefault();
  const plan=standbyPlan,n=accessGeneration;
  if(!plan||!currentAccess(n)||!unlocked||expired()||accessBusy||$('standbyForm').hidden||$('standbySubmit').disabled)return;
  const {scope,rule,proof,request}=plan;
  const host=$('hostedFinger').value.toLowerCase().replace(/[\s-]/g,'');
  if(!/^[0-9a-f]{24}$/.test(host)){
    message('accessError','Enter the 24-character fingerprint from Creator Access.');return;
  }
  const current=()=>currentAccess(n)&&plan===standbyPlan&&unlocked&&!expired();
  const check={id:scope.entry.id,origin:scope.entry.origin,task:rule.task,host};
  if(plan.device&&plan.device.slot!==host){message('accessError','Host selection changed. Cancel and refresh.');return}
  const owner={id:rule.id,binding:scope.binding,host,...(plan.device?{device:plan.device.device}:{})};
  accessBusy=true;$('hostedFields').disabled=$('standbyBack').disabled=$('standbySubmit').disabled=true;
  message('accessError');message('accessStatus',proof?'Sealing this login…':'Checking host…');
  let submitted=false;
  try{
    await verifyLocalAccount(scope);if(!current())return;
    if(!proof){
      if(plan.device&&(!linkOnline(plan.device)||!await verifyLinkProof(plan.device)))throw Error();
      const {pair}=await inboxPost({op:'standbyFind',...owner});
      if(!current())return;
      const info=await ask('inspectStandby',{...check,pair});
      if(!current())return;
      plan.pair=pair;plan.proof=info;plan.host=host;
      $('hostedFinger').readOnly=true;show('hostedHint',false);show('hostedOptions');
      show('hostedSeed',!request&&!!rule.code&&info.supportedCode);
      show('hostedVerification',!!rule.code&&!!info.oneCode);
      $('hostedSaved').disabled=!info.savedCode;
      show('hostedSaved',!!info.savedCode);
      text('accessTitle','Authorize one check');
      text('hostedMatch',(plan.device?'Linked host '+shortLink(plan.device)+' verified. ':'Fingerprint matched. ')+'Confirm before '+new Date(info.expires*1000).toLocaleTimeString()+'.');
      $(request?'hostedShare':'hostedStart').focus();
    }else{
      const immediate=$('hostedStart').value==='now',minutes=Number($('hostedDuration').value);
      const keyApproved=$('hostedCode').checked,codeMode=$('hostedCodeMode').value;
      const code=keyApproved||!!codeMode,run=crypto.randomUUID().replaceAll('-','');
      const extra=codeMode?{codeMode}:{};
      const allowStop=!immediate&&$('hostedStop').checked;
      const expires=Math.min(Date.now()+minutes*60000,rule.expires,standbyPlan.device?.until??Infinity);
      if(plan.host!==host||!$('hostedConsent').checked||![15,60,480].includes(minutes)||(immediate&&minutes!==15)||
        (code&&!rule.code)||(keyApproved&&(!proof.supportedCode||codeMode))||
        (codeMode&&(!proof.oneCode||!['saved','manual'].includes(codeMode)||minutes!==15||
         (codeMode==='saved'&&!proof.savedCode)))||Date.now()>=expires)throw Error();
      if(request&&(!immediate||keyApproved||!$('hostedShare').checked||!plan.device||request.expires<=Date.now()))throw Error();
      const result=await ask('sealStandby',{...check,pair:plan.pair,run,until:expires,includeCode:keyApproved,...extra});
      if(!current())return;
      await verifyLocalAccount(scope);
      if(!current()||Date.now()>=proof.expires*1000)return;
      if(codeMode&&!result.box)throw Error();
      const ref=codeMode?{host,box:result.box,until:expires,manual:codeMode==='manual',revision}:null;
      if(ref?.manual){
        await manualFormRecord('save',run,ref);
        if(!current()||revision!==ref.revision||Date.now()>=proof.expires*1000){discardManualForm(run);return}
      }
      submitted=true;
      const saved=await inboxPost({op:'standbyArm',...owner,run,expires,code,immediate,allowStop,acceptCost:true,ticket:result.ticket,...extra,...(request?{request:request.id,shareStatus:true}:{})});
      if(saved.run!==run||saved.state!==(immediate?'queued':'armed'))throw Error();
      if(current()&&ref)rememberPrivateRun(run,ref);
      if(current())await loadAccess(immediate?'Queued once. Refresh for status.':'Ready. Copy the one-run instructions to your private task.',null,'hosted');
    }
  }catch{
    if(!current())return;
    if(submitted){await loadAccess('Check the status before trying again. The response was unclear.',null,'hosted');return}
    message('accessError',proof?'Approval couldn’t be sealed. Check the login and pairing window.':
      'Check the fingerprint, task, exact website and permission. Make sure the host is online.');
  }finally{
    if(current()){
      accessBusy=false;message('accessStatus');
      $('hostedFields').disabled=$('standbyBack').disabled=$('standbySubmit').disabled=false;
      adjustStandby();
    }
  }
});
