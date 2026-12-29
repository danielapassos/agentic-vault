// Read-only status receipts and private host controls.
const connectionInstructions=[
 'Check this task’s Creator Vault connection once, read-only. Use read_signin_review with id=connection_test only.',
 'A ready response confirms review-store read access only. Host availability, permissions, browser authentication and account identity remain unverified.',
 'Report read access, whether the statusReceipt read is supported, and which tools are actually available in this task.',
 'Compare request_signin_review with requiredFields and both hosted tools with hosted.requiredFields. Compare hostManagement with the actual prepare_host_pairing and stop_hosted_check declarations. Mark missing tools unavailable and hidden fields unverified. Never infer a tool is usable from a server listing.',
 'Do not submit a request, open a site, start a browser, sign in, approve anything or change a schedule. Never infer a login from this check.'
].join(' ');
on('connectionCopy',async()=>{
 if(!currentAccess(accessGeneration)||$('connectionCopy').closest('[hidden]')||!$('taskConnect').open)return;
 const n=accessGeneration;
 try{
   await navigator.clipboard.writeText(connectionInstructions);
   if(currentAccess(n))notify('Connection check copied.');
 }catch{if(currentAccess(n))message('accessError','Allow clipboard access to copy the check.')}
});
function reportInstructions(r){
 return [
   'For '+taskNames[r.task]+' only. Read one existing '+siteNames[r.platform]+' result before '+new Date(r.reportEnd).toISOString()+'.',
   'Use only Creator Vault read_signin_review with id='+r.receipt+'. Never echo this receipt or send it anywhere else.',
   'Expect status=hosted_report, readOnly=true, task='+r.task+', platform='+r.platform+' and browser=separate_agents_api. Otherwise stop and report unavailable.',
   ...(r.codeMode==='manual'?['Only while running with ownerAction=private_authenticator_form, show me the private Hosted link and closesAt time. I’ll enter one code in Vault on the device and browser I approved from. No browser takeover.']:[]),
   'Give the state, result and recordedAt time. A result applies only to that separate browser at that time. Account identity and this task’s browser are unverified.',
   'This is read-only. Do not start a run, request access, visit the vault or a social site, approve a prompt, change a task or try to sign in.'
 ].join(' ');
}
function reportControls(node,r){
 if(!r.reportNonce&&!r.canReport)return;
 const box=standbyLine('details','','hostSection reportSharing');
 const actions=standbyLine('div','','permissionActions');
 box.append(standbyLine('summary',r.reportNonce?'Status shared until '+dateLabel(r.reportEnd):'Share status with a task'),
   standbyLine('p',r.requestStatus?'The chat already has a read-only receipt for this check’s status and time.':r.reportNonce?'Only this check’s status and time are shared. '+(r.receipt?'Copy the receipt into the intended private task.':'Unlock with the original login to copy the receipt.'):
   'A task with your plugin and this receipt can read the result for up to 24 hours, until the permission expires or you stop sharing. It can’t start a sign-in.','small'),actions);
 box.open=!!r.reportNonce;
 const reload=(msg,tab)=>loadAccess(msg,null,tab);
 async function update(stop){
   const n=accessGeneration,tab=$('hostedPanel').hidden?true:'hosted';
   accessBusy=true;message('accessError');message('accessStatus',stop?'Stopping access…':'Creating a read-only receipt…');
   try{
     if(!stop)await verifyLocalAccount(r.scope);
     if(!currentAccess(n)||(!stop&&(!unlocked||expired())))throw Error();
     const result=await inboxPost(stop?{op:'stopReport',run:r.run,nonce:r.reportNonce}:
        {op:'shareReport',run:r.run,id:r.permission,binding:r.scope.binding});
     if(result?.shared!==!stop)throw Error();
     if(currentAccess(n))await reload(stop?'Status sharing stopped.':'Receipt ready. Copy the read-only instructions.',tab);
   }catch{if(currentAccess(n))await reload('Couldn’t confirm the change. Check the latest status.',tab)}
   finally{if(n===accessGeneration)accessBusy=false}
 }
 if(!r.reportNonce)standbyAction(actions,'Create read-only receipt','shareReport',()=>update(false));
 if(r.receipt)standbyAction(actions,'Copy status instructions','copyReport',async()=>{
   const n=accessGeneration;
   if(!unlocked||expired()||Date.now()>=r.reportEnd){message('accessError','Refresh and unlock before copying.');return}
   try{
     await navigator.clipboard.writeText(reportInstructions(r));
     if(currentAccess(n))notify('Copied. Paste only into the intended private task.');
   }catch{if(currentAccess(n))message('accessError','Allow clipboard access for the private task.')}
 });
 if(r.reportNonce)standbyAction(actions,'Stop sharing','endReport',()=>update(true));
 node.append(box);
}
// Linked hosts advertise availability, never automatic authority. Connecting
// a host is possible with a locked vault. Preparing a key requires a matching
// unlocked account and permission. Sending a credential is a later decision.
const shortLink=row=>row.device.slice(0,8).toUpperCase();
const linkOnline=d=>d.state!=='offline'&&d.seen>Date.now()-90000&&d.seen<=Date.now()+60000&&
    Math.abs(d.stamp-d.seen)<=60000&&d.until>Date.now();
const linkNames={available:'Host online',link_only:'Connected for setup',review:'Needs review',
    offline:'Offline',waiting:'Pairing ready',busy:'Check in progress'};
const linkAdvice={available:'You can prepare a one-time pairing.',link_only:'The host can check its connection. Browser access is off.',
    review:'Check the original browser on the host before continuing.',offline:'Check the service on the host, then refresh.',
    waiting:'Review the account before you approve.',busy:'Refresh for a result. Avoid starting another check.'};
let linkTimer=null,waitingDevice='';
async function verifiedLinks(devices){
 if(!Array.isArray(devices)||devices.length>12)throw Error();
 const ids=new Set(),rows=[];
 for(const d of devices){
   if(!d||!Number.isSafeInteger(d.seen)||!Number.isSafeInteger(d.until)||ids.has(d.device)||
       !((d.readNonce===null&&d.readEnd===null)||(refValid(d.readNonce)&&Number.isSafeInteger(d.readEnd)&&d.readEnd<=d.until))||
       !((d.prepareGrant===null&&d.prepareEnd===null)||(refValid(d.prepareGrant)&&Number.isSafeInteger(d.prepareEnd)&&d.prepareEnd<=d.readEnd))||
       !(d.pending===null||Number.isSafeInteger(d.pending))||!await verifyLinkProof(d))throw Error();
   ids.add(d.device);
   const receipt=d.readNonce?await hostReadRef(d.device,d.readNonce):null;
   rows.push({...d,receipt});
 }
 return rows;
}
function cancelLinkWait(){
 clearTimeout(linkTimer);linkTimer=null;waitingDevice='';message('linkPending');
 for(const btn of $('hostedChoices').querySelectorAll('[data-hosted="prepare"]'))btn.disabled=false;
}
function clearLinks(){
 cancelLinkWait();$('linkedDevices').replaceChildren();
 $('deviceForm').reset();$('deviceCode').value='';$('connectDevice').disabled=false;
 $('deviceSetup').open=$('taskConnect').open=false;
}
function renderDevices(rows){
 text('linkSummary',rows.length?'Link another host':'Link a host');
 for(const d of rows){
   const card=standbyLine('article','','permission'),line=standbyLine('div','','hostLine');
   const state=linkOnline(d)?d.state:'offline';
   line.append(standbyLine('strong',linkNames[state]));
   const confirm=standbyLine('div','','permissionActions');
   const prompt=standbyLine('p','Unlink this host and stop its active linked checks? A submitted sign-in can’t be undone.','small');
   confirm.hidden=prompt.hidden=true;
   standbyAction(line,'Unlink','disconnect',()=>{cancelLinkWait();confirm.hidden=prompt.hidden=false;line.lastChild.hidden=true});
   standbyAction(confirm,'Keep host','keepLink',()=>{confirm.hidden=prompt.hidden=true;line.lastChild.hidden=false});
   standbyAction(confirm,'Unlink and stop','forgetLink',async()=>{
     const n=accessGeneration;accessBusy=true;
     try{
       const status=await inboxPost({op:'forgetDevice',device:d.device});
       if(status?.linked!==false)throw Error();
       if(currentAccess(n))await loadAccess('Host unlinked. Linked checks stopped.',null,'hosted');
     }catch{if(currentAccess(n))await loadAccess('Couldn’t confirm. Check the host status.',null,'hosted')}
     finally{if(n===accessGeneration)accessBusy=false}
   });
   card.append(standbyLine('span',siteNames[d.platform]+' · '+taskNames[d.task]+' · '+shortLink(d),'caption'),line,
     standbyLine('p',linkAdvice[state]+' Last seen '+dateLabel(d.seen)+'.','small'),
     standbyLine('p','Linked until '+dateLabel(d.until)+'.','small'),prompt,confirm);
   hostRights(card,d,state);
   $('linkedDevices').append(card);
 }
}
$('deviceForm').addEventListener('submit',async event=>{
 event.preventDefault();
 const n=accessGeneration;
 if(accessBusy||!currentAccess(n)||!$('deviceSetup').open||$('deviceSetup').closest('[hidden]'))return;
 const value=$('deviceCode').value.trim().toLowerCase();
 const device=value.slice(4).replace(/[\s-]/g,'');
 if(!value.startsWith('cvh-')||!refValid(device)){
   message('accessError','Use the CVH host ID from your own Creator Access terminal.');return;
 }
 accessBusy=true;$('connectDevice').disabled=true;
 message('accessError');message('accessStatus','Checking the signed host ID…');
 try{
   const reply=await inboxPost({op:'linkDevice',device});
   if(reply?.linked!==true)throw Error();
   if(currentAccess(n))await loadAccess('Linked for 30 days. No sign-in was started.',null,'hosted');
 }catch{
   if(currentAccess(n)){
     message('accessStatus');message('accessError','Couldn’t link this ID. Check that the service is online, then refresh to see connected hosts.');
   }
 }finally{if(n===accessGeneration){accessBusy=false;$('connectDevice').disabled=false}}
});
function linkedChoices(actions,devices,rule,scope,request=null){
 for(const d of devices){
   if(!linkOnline(d)||d.task!==rule.task||d.platform!==rule.platform)continue;
   if(d.state==='waiting')standbyAction(actions,'Review pairing · '+shortLink(d),'reviewDevice',()=>startStandby(rule,scope,d,request));
   if(d.state==='available')standbyAction(actions,'Prepare · '+shortLink(d),'prepare',()=>prepareDevice(d,rule,scope,request));
 }
}
async function prepareDevice(d,rule,scope,request=null){
 if(waitingDevice||!linkOnline(d)||!unlocked||expired()){message('accessError','Unlock and refresh the host first.');return}
 const n=accessGeneration,until=Date.now()+90000;
 waitingDevice=d.device;
 const current=()=>n===accessGeneration&&waitingDevice===d.device&&currentAccess(n)&&!$('hostedPanel').closest('[hidden]')&&unlocked&&!expired();
 const stop=()=>{if(n===accessGeneration&&waitingDevice===d.device)cancelLinkWait()};
 const fail=msg=>{if(current()){stop();message('accessError',msg)}else stop()};
 for(const btn of $('hostedChoices').querySelectorAll('[data-hosted="prepare"]'))btn.disabled=true;
 message('accessError');message('linkPending','Waiting for the host to prepare a key. No password has been sent.');
 async function check(){
   if(!current()){stop();return}
   if(Date.now()>=until){fail('The host hasn’t replied. Refresh to check its status.');return}
   try{
     const rows=await verifiedLinks((await inboxPost({op:'linkedStatus'})).devices);
     if(!current()){stop();return}
     const live=rows.find(row=>row.device===d.device&&row.platform===rule.platform&&row.task===rule.task);
     if(!live||!linkOnline(live)||!['available','waiting'].includes(live.state)){
       fail('The host needs attention. Refresh to check it.');return;
     }
     if(live.state==='waiting'){
       stop();
       if(!accessBusy&&!$('deviceSetup').open&&!$('taskConnect').open)startStandby(rule,scope,live,request);
       else message('accessStatus','A pairing is ready. Refresh when you’re ready to review it.');
       return;
     }
     linkTimer=setTimeout(check,4500);
   }catch{fail('Couldn’t confirm the pairing. Check the host and refresh.')}
 }
 try{
   await verifyLocalAccount(scope);
   if(!current()){stop();return}
   const reply=await inboxPost({op:'prepareDevice',device:d.device,binding:scope.binding,id:rule.id});
   if(reply?.requested!==true)throw Error();
   if(current())linkTimer=setTimeout(check,2000);else stop();
 }catch{fail('Couldn’t request a key. Check the host and permission, then refresh.')}
}
function hostReadText(d){
 return [
  'For '+taskNames[d.task]+'. Check whether my '+siteNames[d.platform]+' host is reachable until '+new Date(d.readEnd).toISOString()+'.',
  'Use Creator Vault read_signin_review with id='+d.receipt+' only. Keep the receipt private. Expect status=host_status, readOnly=true, task='+d.task+' and platform='+d.platform+'.',
  'Report the state and lastSeen time only. This is host availability. Social sign-in and this browser remain unverified.',
  'No browser visits, requests, credential access, approvals or task edits. If unavailable, stop.'
 ].join(' ');
}
function hostPrepareText(d){
 return [
  'For '+taskNames[d.task]+' only. I allow one public pairing key request for '+siteNames[d.platform]+' before '+new Date(d.prepareEnd).toISOString()+'.',
  'Use Creator Vault read_signin_review with id='+d.receipt+' first. Require status=host_status, readOnly=true, task='+d.task+', platform='+d.platform+' and state=available.',
  'If I asked only for status or there is a warning, hold or uncertain result, stop.',
  'If prepare_host_pairing exposes exactly task, platform and preparation, call it once with task='+d.task+', platform='+d.platform+', preparation='+d.preparation+'. Otherwise report preparation unavailable and stop. The owner can verify the linked host and login under Agent access → Hosted and choose Prepare privately if available. If an attempt is uncertain, the owner should refresh status without repeating it.',
  'Do not retry, sign in, approve, change a task or open a site. Keep both references private. Report if preparation was requested. I review the pairing privately.'
 ].join(' ');
}
function hostRights(card,d,state){
 const group=standbyLine('details','','hostSection reportSharing');
 const actions=standbyLine('div','','permissionActions');
 const label=d.readNonce?'Agent access until '+dateLabel(d.readEnd):'Give a task access';
 group.append(standbyLine('summary',label));
 const update=async(remove,hours,grant)=>{
   const n=accessGeneration;
   accessBusy=true;message('accessError');message('accessStatus',remove?'Removing access…':'Preparing instructions…');
   try{
     const scope=grant&&accountIndex.get(grant.account);
     if(grant)await verifyLocalAccount(scope);
     if(!currentAccess(n)||grant&&(!unlocked||expired()))throw Error();
     const result=await inboxPost(remove?{op:'endHostShare',device:d.device,nonce:d.readNonce}:
       {op:'shareHost',device:d.device,hours,id:grant?.id??null,binding:scope?.binding??null});
     if(result?.shared!==!remove)throw Error();
     if(currentAccess(n))await loadAccess(remove?'Host access removed.':'Copy the instructions into the intended private task.',null,'hosted');
   }catch{
     if(currentAccess(n))await loadAccess('Couldn’t confirm the change. Check the host before continuing.',null,'hosted');
   }finally{if(n===accessGeneration)accessBusy=false}
 };
 const copy=async prepare=>{
   const n=accessGeneration;
   if(Date.now()>=d.readEnd||prepare&&(!d.preparation||!unlocked||expired()||Date.now()>=d.prepareEnd)){
     message('accessError','Refresh the status and check the time limit.');return;
   }
   try{
     await navigator.clipboard.writeText(prepare?hostPrepareText(d):hostReadText(d));
     if(currentAccess(n))notify('Copied. Use only in the intended private task.');
   }catch{if(currentAccess(n))message('accessError','Allow clipboard access for the private task.')}
 };
 if(d.readNonce){
   group.open=true;
   group.append(standbyLine('p','The task can check this host’s availability. It can’t see credentials, open a terminal or authorize sign-ins.','small'));
   standbyAction(actions,'Copy host status check','readLink',()=>copy(false));
   if(d.prepareGrant){
     group.append(standbyLine('p','One key request allowed before '+dateLabel(d.prepareEnd)+'. '+(d.preparation?'Send it separately if needed.':'Unlock with the original login to copy it.'),'small'));
     if(d.preparation)standbyAction(actions,'Copy key request','copyAsk',()=>copy(true));
   }
   standbyAction(actions,'Remove access','endHostShare',()=>update(true));
 }else{
   const duration=document.createElement('select');
   const durationLabel=standbyLine('label','Share host availability for','timeChoice');
   for(const [value,name] of [[1,'1 hour'],[24,'24 hours'],[168,'7 days']])duration.add(new Option(name,String(value)));
   durationLabel.append(duration);duration.dataset.link='duration';
   group.append(standbyLine('p','Anyone with the private receipt and your plugin connection can see this host’s status. Access ends when the link expires.','small'),durationLabel);
   const rules=state==='available'?activePermissions.filter(r=>r.task===d.task&&r.platform===d.platform&&r.login&&r.pairing&&accountIndex.has(r.account)):[];
   const right=document.createElement('select');
   if(rules.length){
     const rightLabel=standbyLine('label','Task permissions','timeChoice');
     right.dataset.link='grant';
     right.add(new Option('Read status only',''));
     for(const r of rules)right.add(new Option('Also prepare once · '+accountIndex.get(r.account).entry.username,r.id));
     const more=standbyLine('p','The task may ask for one temporary public key within an hour. You must still approve a login and its cost.','small');
     more.hidden=true;
     right.addEventListener('change',()=>{more.hidden=!right.value});
     rightLabel.append(right);group.append(rightLabel,more);
   }
   standbyAction(actions,'Create private instructions','shareHost',()=>update(false,Number(duration.value),rules.find(r=>r.id===right.value)));
 }
 group.append(actions);card.append(group);
}
