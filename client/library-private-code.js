// Saved-code approvals stay in the original page's memory. Only an encrypted
// manual response box can be recovered by the same owner profile on unlock.
const privateBoxes=new Map(),privateWatchers=new Set();
function rememberPrivateRun(run,ref){
  if(privateBoxes.get(run)?.box===ref.box)return;
  privateBoxes.set(run,ref);
  setTimeout(()=>{
    if(privateBoxes.get(run)===ref)privateBoxes.delete(run);
    if(ref.manual)discardManualForm(run);
  },Math.max(0,ref.until-Date.now()));
}
function watchPrivateCodes(active){
  for(const w of privateWatchers)active?w.start():w.pause();
}
function pausePrivateCodes(){
  watchPrivateCodes(false);privateWatchers.clear();
}
window.addEventListener('pagehide',()=>privateBoxes.clear());
function privateCodeControls(parent,r){
  const ref=privateBoxes.get(r.run);
  const note=standbyLine('p','','small');
  note.setAttribute('role','status');
  parent.append(note);
  if(!r.scope||!unlocked||!ref||ref.revision!==revision||ref.manual!==(r.codeMode==='manual')){
    note.textContent=r.codeMode==='manual'?'For a pending prompt, unlock Vault in the browser profile where you approved. If already sent, check status.':
      'For a saved code, keep the original Vault tab open on Hosted. A reload ends automatic verification.';
    return;
  }
  const owner={run:r.run,host:ref.host,id:r.permission,binding:r.scope.binding};
  const info={run:r.run,host:ref.host,task:r.task,origin:r.scope.entry.origin,id:r.scope.entry.id,
    until:r.expires,codeMode:r.codeMode,box:ref.box};
  let generation=0,timer,form,input,action,verified,waiting=false,used=false;
  const current=n=>n===generation&&currentAccess(accessGeneration)&&unlocked&&!expired()&&
    parent.isConnected&&!parent.closest('[hidden]')&&ref.revision===revision&&privateBoxes.get(r.run)===ref&&Date.now()<r.expires;
  function pause(){
    generation++;clearTimeout(timer);waiting=false;verified=null;
    if(input)input.value='';
    form?.remove();form=input=action=null;
  }
  function finish(message){
    pause();used=true;privateBoxes.delete(r.run);if(ref.manual)discardManualForm(r.run);note.textContent=message;
  }
  const stop='Verification unavailable. Refresh the status. Never resend a code.';
  const later=(fn,ms)=>{clearTimeout(timer);timer=setTimeout(fn,ms)};
  async function submit(n){
    if(!current(n)||!verified||waiting||used||accessBusy)return;
    if(verified.end<=Date.now()+4000)return finish('Verification expired. Check the original run.');
    if(Date.now()%30000>=18000){if(input)input.value='';return tick(n)}
    const args={...info,...verified};
    if(r.codeMode==='manual'){
      if(!input||!/^\d{6}$/.test(input.value)){note.textContent='Enter all six digits.';return}
      args.value=input.value;input.value='';input.disabled=action.disabled=true;
    }
    waiting=true;clearTimeout(timer);
    note.textContent='Encrypting one code…';
    try{
      await verifyLocalAccount(r.scope);
      if(!current(n))return;
      const result=await ask('answerVerification',args);
      delete args.value;
      if(!current(n))return;
      await verifyLocalAccount(r.scope);
      if(!current(n)||accessBusy)throw Error();
      if(ref.manual)await manualFormRecord('take',r.run,ref);
      if(!current(n)||accessBusy)throw Error();
      // Consume our copy before the write. A lost response is never retried.
      const payload={op:'standbyAnswer',...owner,challenge:verified.challenge,packet:result.packet};
      finish('Sending one encrypted code…');
      const accepted=await inboxPost(payload);
      note.textContent=accepted?.sealed===true?'Encrypted code queued once. Refresh for the sign-in result.':stop;
    }catch{if(used||n===generation)finish(stop)}
    finally{delete args.value}
  }
  function tick(n){
    if(!current(n)){pause();return}
    const left=Math.ceil((verified.end-Date.now())/1000);
    if(left<=4){finish('Verification expired. Check the original run.');return}
    const rollover=Date.now()%30000>=18000;
    if(input){
      action.disabled=input.disabled=rollover||accessBusy;
      if(rollover)input.value='';
    }
    if(rollover)note.textContent='Waiting for the next fresh code…';
    else if(r.codeMode==='saved'&&!accessBusy){submit(n);return}
    else note.textContent='Use the current code. This request closes at '+new Date(verified.end).toLocaleTimeString()+'.';
    later(()=>tick(n),500);
  }
  function manual(n){
    form=standbyLine('form','','privateCode');
    form.autocomplete='off';
    const label=standbyLine('label','Authenticator code for '+info.origin);
    input=document.createElement('input');
    input.type='password';input.inputMode='numeric';input.maxLength=6;input.required=true;
    input.autocomplete='off';input.spellcheck=false;input.pattern='[0-9]{6}';
    label.append(input);
    action=standbyLine('button','Send code once','primary wide');action.type='submit';
    form.addEventListener('submit',e=>{e.preventDefault();submit(n)});
    form.append(label,action);note.after(form);
  }
  async function poll(n){
    if(!current(n)){pause();return}
    if(accessBusy){later(()=>poll(n),500);return}
    try{
      const response=await inboxPost({op:'standbyPrompt',...owner});
      if(!current(n))return;
      if(response.status==='waiting'){later(()=>poll(n),3000);return}
      if(response.status==='closed'){
        finish('Verification closed. Refresh for the result.');
        await loadAccess('Check the result for this run.',null,'hosted');return;
      }
      if(response.status!=='prompt')throw Error();
      const {challenge,end,packet}=response;
      await verifyLocalAccount(r.scope);
      if(!current(n))return;
      const check=await ask('inspectVerification',{...info,challenge,end,packet});
      if(!current(n))return;
      if(check?.verified!==true)throw Error();
      verified={challenge,end,packet};
      if(r.codeMode==='manual')manual(n);
      tick(n);
    }catch{if(n===generation)finish(stop)}
  }
  function start(){
    if(used)return;
    pause();
    note.textContent=r.codeMode==='saved'?'Keep Vault open. One saved code can be used if needed.':'Keep Vault open. A private prompt will appear here if needed.';
    const n=generation;
    later(()=>poll(n),150);
  }
  privateWatchers.add({start,pause});
}
