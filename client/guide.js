const get=id=>document.getElementById(id);
function update(){
  const platform=get('platform').value,signal=get('signal').value;
  const result=reviewWarning(platform,signal);
  get('state').textContent=result.classification;
  get('action').textContent=result.action;
  get('steps').replaceChildren(...result.steps.map(step=>{
    const li=document.createElement('li');li.textContent=step;return li;
  }));
  get('context').textContent=result.platformNote;
  get('example').textContent='review_access_warning('+JSON.stringify({platform,signal})+')';
  for(const button of document.querySelectorAll('[data-case]')){
    button.setAttribute('aria-pressed',String(button.dataset.case===platform+','+signal));
  }
}
get('platform').addEventListener('change',update);
get('signal').addEventListener('change',update);
for(const button of document.querySelectorAll('[data-case]')){
  button.addEventListener('click',()=>{
    const [platform,signal]=button.dataset.case.split(',');
    get('platform').value=platform;get('signal').value=signal;update();
  });
}
get('copyDirective').addEventListener('click',async()=>{
  const status=get('guideStatus');
  try{
    await navigator.clipboard.writeText(get('directive').textContent);
    status.textContent='Copied. Add these instructions to an agent task to use the guide.';
  }catch{
    get('taskText').open=true;status.textContent='Select the instructions below to copy them.';
  }
  status.hidden=false;
});
update();

const taskChooser=get('requestTask'),modeChooser=get('requestPermission');
function taskInstruction(){
 const task=taskChooser.value;
 if(task==='signins')modeChooser.value='check';
 modeChooser.disabled=task==='signins';
 const test=modeChooser.value==='check';
 get('taskLimit').textContent=task==='signins'?
   'The original sign-in check is observation-only. Test the plugin independently.':
   test?'Try the read-only check in the intended task before enabling requests.':'Only the vault owner can issue a private request reference.';
 get('openPermissions').hidden=test;
 get('copyReviewDirective').hidden=!test;
 get('requestDirective').textContent=test?
   'Run a read-only Creator Vault connection test in this task. Call only read_signin_review with {"id":"connection_test"}. A ready response confirms review-store read access only. Host availability, permissions, browser authentication and account identity remain unverified. Without calling request_signin_review, compare its actual fields to requiredFields. Require exactly task, platform, signal and permission. Missing permission means incompatible. Mark hidden fields unverified and absent tools unavailable. Pause requests for any mismatch or uncertainty. Compare hosted and hostManagement with the actual tools, including prepare_host_pairing and stop_hosted_check. Check that statusReceipt uses read_signin_review. Report read access and tool compatibility separately, including any approval prompt. Do not open a browser, the vault or a social site, create a request, approve anything, change a task or disclose private data.':
   'Owner only — Open Agent access and choose a saved login'+(task==='threads_reader'?' on Threads':'')+'. Select '+taskChooser.selectedOptions[0].textContent+', choose the allowed prompts and expiry, and save. Choose Copy task instructions there and paste them only into your private task.';
 get('requestCopyStatus').hidden=true;
}
taskChooser.addEventListener('change',taskInstruction);
modeChooser.addEventListener('change',taskInstruction);
get('copyReviewDirective').addEventListener('click',async()=>{
 if(modeChooser.value!=='check')return;
 const message=get('requestCopyStatus');
 try{
  await navigator.clipboard.writeText(get('requestDirective').textContent);
  message.textContent='Copied. You can add these instructions to the chosen task.';
 }catch{message.textContent='Select and copy the instructions above.'}
 message.hidden=false;
});
taskInstruction();
