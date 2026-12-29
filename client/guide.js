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
const onceSite=get('onceSite');
const taskLabels={creator:'Creator engagement',trends:'Cloud Trends and Culture',threads_reader:'Collect and verify Threads posts'};
const siteLabels={instagram:'Instagram',threads:'Threads',tiktok:'TikTok'};
// Prepare owner instructions only. Never place a site URL, receipt or credential in a chat link.
function deviceFormText(task,site){
 if(!Object.hasOwn(taskLabels,task)||!Object.hasOwn(siteLabels,site)||(task==='threads_reader'&&site!=='threads'))return '';
 return [
   'For '+taskLabels[task]+' on '+siteLabels[site]+' only, I want the browser’s own secure sign-in form for this run.',
   'Keep the original authorized tab. Follow the current guide and all task limits. If already signed in, verify the intended profile within scope and stop.',
   'Stop for read-only work, another pending or spent handoff, any refusal, alert, hold, mismatch, active submit, replay risk or uncertainty. Keep old unconfirmed comments frozen.',
   'Only for a confirmed native login prompt and a supported private sign-in form on the correct origin, offer the form to me once so I can use my device password manager.',
   'If unavailable, tell me and stop. No Vault request, manual takeover, new session or hosted run. Never enter or ask for credentials or codes. No posting or retries.',
   'Wait for me to return control, then verify only the original session and profile.'
 ].join(' ');
}
// This builds a private instruction for the owner to copy. No approval, network call or stored grant.
function oneTimeText(task,site){
 if(!Object.hasOwn(taskLabels,task)||!Object.hasOwn(siteLabels,site)||(task==='threads_reader'&&site!=='threads'))return '';
 return [
   'For '+taskLabels[task]+' on '+siteLabels[site]+' only, I authorize one manual handoff request in this private chat for this run. I will sign in myself. Vault cannot autofill this tab.',
   'Use the complete current Creator Vault guide, including preflight, Hand off and resume and Connect a task.',
   'Require a confirmed login or two_factor prompt in the same authorized browser with private takeover.',
   'If no rule was issued, use request_one_time_handoff once. Never bypass a missing, expired, revoked, refused or blocked permission.',
   'Freeze earlier comments missing only receipts if they cannot replay. Stop on any warning, hold, account mismatch, status-only task, active or other unresolved submission, replay risk or other uncertainty.',
   'Show me the short reference and private Requests link here. Wait for my decision. A chat reply cannot approve a handoff.',
   'No posting, engagement, resubmission, hosted run or credential access. Never ask for a password or code.'
 ].join(' ');
}
function taskInstruction(){
 const task=taskChooser.value;
 if(task==='signins')modeChooser.value='check';
 modeChooser.disabled=task==='signins';
 const test=modeChooser.value==='check',once=modeChooser.value==='once',device=modeChooser.value==='device';
 const needsSite=once||device;
 const reader=task==='threads_reader';
 get('onceSiteRow').hidden=!needsSite;
 onceSite.disabled=!needsSite||reader;
 if(needsSite&&reader)onceSite.value='threads';
 if(!needsSite)onceSite.value='';
 const prompt=device?deviceFormText(task,onceSite.value):once?oneTimeText(task,onceSite.value):'';
 get('taskLimit').textContent=task==='signins'?
   'The original sign-in check is observation-only. Test the plugin independently.':
   device?'For a new sign-in in the original chat. A supported device password manager can fill the secure form if offered. This uses no Vault request.':
   once?'You’ll sign in yourself. This approval lets the agent offer the tab to you.':
   test?'Try the read-only check in the intended task before enabling requests.':'Only the vault owner can issue a private request reference.';
 get('openPermissions').hidden=modeChooser.value!=='ask';
 get('copyReviewDirective').hidden=!test&&!prompt;
 get('requestDirective').textContent=needsSite?(prompt||'Choose one website to prepare instructions.'):test?
   'Run a read-only Creator Vault connection test in this task. Call only read_signin_review with {"id":"connection_test"}. A ready response confirms review-store read access only. Host availability, permissions, browser authentication and account identity remain unverified. Without calling request_signin_review, compare its actual fields to requiredFields. Require exactly task, platform, signal and permission. Missing permission means incompatible. Mark hidden fields unverified and absent tools unavailable. Pause requests for any mismatch or uncertainty. Compare hosted and hostManagement with the actual tools, including prepare_host_pairing and stop_hosted_check. Check that statusReceipt uses read_signin_review. Report read access and tool compatibility separately, including any approval prompt. Do not open a browser, the vault or a social site, create a request, approve anything, change a task or disclose private data.':
   'Owner only — Open Agent access and choose a saved login'+(task==='threads_reader'?' on Threads':'')+'. Select '+taskChooser.selectedOptions[0].textContent+', choose the allowed prompts and expiry, and save. Choose Copy task instructions there and paste them only into your private task.';
 get('requestCopyStatus').hidden=true;
}
taskChooser.addEventListener('change',()=>{onceSite.value='';taskInstruction()});
onceSite.addEventListener('change',taskInstruction);
modeChooser.addEventListener('change',taskInstruction);
get('copyReviewDirective').addEventListener('click',async()=>{
 const once=modeChooser.value==='once',device=modeChooser.value==='device';
 if(modeChooser.value!=='check'&&!once&&!device)return;
 const instruction=get('requestDirective').textContent;
 const builder=device?deviceFormText:oneTimeText;
 if((device||once)&&(taskChooser.value==='signins'||!instruction||instruction!==builder(taskChooser.value,onceSite.value)))return;
 const message=get('requestCopyStatus');
 try{
  await navigator.clipboard.writeText(instruction);
  if(get('requestDirective').textContent!==instruction)return;
  message.textContent=once||device?'Copied. No request sent.':'Copied. You can add these instructions to the chosen task.';
 }catch{message.textContent='Select and copy the instructions above.'}
 message.hidden=false;
});
if(location.hash==='#secure-form')modeChooser.value='device';
taskInstruction();
