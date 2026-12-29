// A passive visit needs no session or challenge. Only owner interaction starts enrollment.
let gateVersion=0,challenge=null,signing=false,changing=false;
async function api(name,body={},key=token){
  const reply=await fetch('/api/'+name,{
    method:'POST',headers:{'content-type':'application/json','x-creator-desk':'1',...(key?{'x-desk-session':key}:{})},
    body:JSON.stringify(body),cache:'no-store',credentials:'same-origin',redirect:'error',
    ...(typeof AbortSignal!=='undefined'&&AbortSignal.timeout?{signal:AbortSignal.timeout(9000)}:{})
  });
  if(!reply.ok){const err=Error('Request failed');err.status=reply.status;throw err}
  return reply.json();
}
function message(t=''){show('gateError',!!t);set('gateError',t)}
function clearGate(){
  ++gateVersion;challenge=null;signing=false;
  $('deskPassword').value='';$('deskConfirm').value='';$('why').open=false;
}
function cancelGate(){
  if(signing)return;
  clearGate();$('gate').close();
}
function gateForm(d){
  challenge={...d,at:Date.now()};
  show('gateEntry');show('deskRepeat',d.setup);
  $('deskPassword').autocomplete=d.setup?'new-password':'current-password';
  $('deskConfirm').disabled=!d.setup;
  set('gateHeading',d.setup?'Protect approvals':'Unlock approvals');
  set('gatePrompt',d.setup?'This password only approves fictional Studio checks. Use a unique password.':'Enter your approval password to receive requests for 15 minutes.');
  set('gateAction','Enable for 15 min');$('gateAction').disabled=false;
  $('deskPassword').focus();
}
async function beginGate(){
  if(signing||validDesk()||busy||pending()||held()||!brokerReady)return;
  clearGate();message();show('gateEntry',false);
  const version=gateVersion;
  set('gateHeading','Enable requests');set('gatePrompt','Checking access…');
  set('gateAction','Enable for 15 min');$('gateAction').disabled=true;
  if(!$('gate').open)openPanel('gate');
  try{
    const d=await api('start',{},'');
    if(version===gateVersion&&$('gate').open)gateForm(d);
  }catch(err){
    if(version!==gateVersion)return;
    const prompt=err.status===429?'Please wait a moment before trying again.':err.status===403?
      'Open this page from the ChatGPT account that owns Creator Vault.':'Could not connect. Check your connection and try again.';
    set('gatePrompt',prompt);set('gateAction','Try again');$('gateAction').disabled=false;
  }
}
async function unlockDesk(){
  if(signing||!$('gate').open||$('gateAction').disabled)return;
  if(!challenge){await beginGate();return}
  const pass=$('deskPassword').value;
  if(pass.trim().length<15){message('Use at least 15 characters.');$('deskPassword').focus();return}
  if(challenge.setup&&pass!==$('deskConfirm').value){message('The passwords don’t match.');$('deskConfirm').focus();return}
  signing=true;message();
  $('gateAction').disabled=$('gateCancel').disabled=true;set('gateAction','Unlocking…');
  $('deskPassword').value='';$('deskConfirm').value='';
  const version=gateVersion;
  try{
    const d=Date.now()-challenge.at<75000?challenge:await api('start',{},'');
    if(version!==gateVersion)return;
    if(d.setup!==challenge.setup){gateForm(d);return}
    const signed=await proof(d,pass);
    if(version!==gateVersion)return;
    challenge.at=0;
    const accepted=await api('unlock',signed,'');
    if(!/^[a-f0-9]{64}$/.test(accepted.token)||!Number.isSafeInteger(accepted.expires)||accepted.expires<=Date.now())throw Error();
    if(version!==gateVersion){
      try{await api('lock',{},accepted.token)}catch{}
      return;
    }
    token=accepted.token;until=accepted.expires;sessionVersion++;
    delete document.body.dataset.locked;
    $('gate').close();clearGate();
    await changeAccess(true);
  }catch{
    if(version===gateVersion){
      message('Couldn’t unlock. Check your password and try again.');
      $('deskPassword').focus();
    }
  }finally{
    signing=false;$('gateAction').disabled=$('gateCancel').disabled=false;set('gateAction','Enable for 15 min');
  }
}
function eraseUI(){
  closePanels();clearGate();
  clearInterval(pollTimer);stopWeb();stopEngine();
  events=[];latest=null;perms={};sending=false;polling=false;changing=false;
  $('events').replaceChildren();set('reference','');set('jobAgent','');set('limit','');set('sourceName','');
  set('clock','');set('jobTitle','');set('explain','');set('gateTime','');
  $('agent').value='creator';$('scenario').value='normal';$('usage').open=false;
  show('notice',false);set('toolStatus','Off');document.body.dataset.locked='';
  renderHome();
}
function lockDesk(text='',restart=true,unload=false){
  const old=token;
  token='';until=0;toolsOn=false;sessionVersion++;
  eraseUI();
  if(old){
    const call=unload?fetch('/api/lock',{method:'POST',keepalive:true,credentials:'same-origin',
      headers:{'content-type':'application/json','x-creator-desk':'1','x-desk-session':old},body:'{}',redirect:'error'})
      :api('lock',{},old);
    call.catch(e=>{if(!unload&&!token&&e.status!==403)notify('Locked here. The server session expires within 15 minutes.')});
  }
  if(text)notify(text);
  if(restart){try{start()}catch{fail()}}
}
async function changeAccess(enable){
  if(!validDesk()||changing)return;
  const version=++sessionVersion;changing=true;
  closePanels();setBusy(true);clearInterval(pollTimer);
  if(!enable){toolsOn=false;stopWeb()}
  try{
    const result=await api('tools',{enable});
    if(version!==sessionVersion)return;
    if(!validDesk()||result.enabled!==enable)throw Error();
    toolsOn=enable;set('toolStatus',enable?'Enabled':'Off');
    if(!enable){
      // Dropping the workers invalidates local approvals and pending simulated requests.
      if(pending())record({...latest,status:'denied'},'Cancelled');
      stopEngine();latest=null;perms={};renderHome();start();
    }else{
      setBusy(false);renderHome();registerWeb();
      pollTimer=setInterval(pollInbox,5000);await pollInbox();
    }
  }catch{
    if(version===sessionVersion)lockDesk('Requests stopped. Check your connection and try again.');
  }finally{if(version===sessionVersion)changing=false}
}
async function validateSession(id){
  if(!active())return false;
  const version=sessionVersion;
  try{
    const d=await api('validate',id?{id}:{});
    if(version!==sessionVersion||!active())return false;
    if(d.current===true)return true;
  }catch{}
  if(version===sessionVersion)lockDesk('This request is no longer available.');
  return false;
}
async function pollInbox(){
  if(!active()||polling||busy||pending()||held()||sending||webChecking)return;
  const version=sessionVersion;polling=true;
  try{
    const {job}=await api('poll');
    if(version!==sessionVersion||!active()||!job)return;
    if(!['creator','trends'].includes(job.task)||typeof job.id!=='string'||!/^[0-9a-f]{32}$/.test(job.id)||!Number.isSafeInteger(job.expires))throw Error();
    if(busy||pending()||held()||webChecking){await api('finish',{id:job.id,result:'denied'});return}
    ask({op:'request',task:job.task,mode:'normal',id:job.id,source:'bridge',deadline:job.expires});
  }catch(err){
    if(version!==sessionVersion)return;
    if(err.status===403)lockDesk('Your session ended.');
    else notify('Connection interrupted. Pending requests expire automatically.');
  }finally{if(version===sessionVersion)polling=false}
}
async function publish(d){
  if(!active()||['approval','waiting','offline'].includes(d.status))return;
  const version=sessionVersion;
  sending=true;
  const result=['verified','denied','expired','refused','device','unknown','reconciled'].includes(d.status)?d.status:'unavailable';
  try{
    const outcome=await api('finish',{id:d.id,result});
    if(version===sessionVersion&&!outcome.saved)notify('The request closed before delivery. No retry was sent.');
  }catch{
    if(version===sessionVersion)notify('Couldn’t confirm delivery. Check the original request ID.');
  }finally{
    if(version===sessionVersion){sending=false;$('labOpen').disabled=busy||pending()||held()}
  }
}
bind('enableTools',()=>validDesk()?changeAccess(!toolsOn):beginGate());
bind('lockSite',()=>lockDesk('Locked.'));bind('pause',()=>changeAccess(false));
bind('gateCancel',cancelGate);
$('gate').addEventListener('cancel',e=>{e.preventDefault();cancelGate()});
$('approvalForm').addEventListener('submit',e=>{e.preventDefault();return unlockDesk()});
document.addEventListener('visibilitychange',()=>{
  if(!document.hidden){refreshClock();if(active())pollInbox()}
});
window.addEventListener('pagehide',()=>lockDesk('',false,true));
window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
