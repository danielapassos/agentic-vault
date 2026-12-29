// Only the private library can resolve an account to a saved login. A task
// gets a different request reference for every permission and replacement.
const availableTasks=['creator','trends','threads_reader'];
const entryPlatform=item=>item?.username&&(item.hasPassword||item.hasCode)&&Object.keys(siteNames).find(p=>
  ['https://'+p+'.com','https://www.'+p+'.com'].includes(item.origin));
const scopeValid=(task,platform)=>availableTasks.includes(task)&&Object.hasOwn(siteNames,platform)&&
  (task!=='threads_reader'||platform==='threads');
const refValid=id=>typeof id==='string'&&/^[a-f0-9]{32}$/.test(id);
async function loginScope(entry){
  const platform=entryPlatform(entry);
  if(!platform||!unlocked)return null;
  const binding=await opaqueRef('vault-login/v1',document.querySelector('meta[name="partition"]').content,
    entry.id,entry.origin,entry.username);
  return {entry,platform,binding,account:await permissionAccount(binding)};
}
async function localAccounts(){
  const accounts=new Map();
  if(unlocked)for(const item of await Promise.all(entries.filter(entryPlatform).map(loginScope))){
    accounts.set(item.account,item);
  }
  return accounts;
}
function accountLabel({entry}){
  return siteName(entry)+' · '+entry.username+' · '+entry.label;
}
async function verifyLocalAccount(scope){
  if(!scope||!unlocked||expired()||document.hidden)throw Error('locked');
  if(link&&(needsReview()||syncState==='waiting'))throw Error('sync');
  const current=await transact();
  if(!unlocked||!current||current.revision!==revision||!entries.includes(scope.entry))throw Error('version');
}
const activityNames={granted:'Permission added',revoked:'Permission revoked',expired:'Permission expired',
  requested:'Requested help',handoff:'Handoff allowed',prepared:'Pairing prepared',declined:'Request declined',cancelled:'Handoff withdrawn'};
const permissionFlags=r=>[r.login,r.code,r.pairing].every(v=>v===1||v===0)&&(r.login||r.code)&&(!r.pairing||r.login);
const allowedHelp=r=>[r.login?'Sign-in help':'',r.code?'2FA help':'',r.pairing?'Password pairing':''].filter(Boolean).join(' · ');
function validDashboard(data){
  const scoped=r=>r&&refValid(r.account)&&scopeValid(r.task,r.platform);
  return Array.isArray(data?.grants)&&data.grants.length<=48&&data.grants.every(r=>
    scoped(r)&&refValid(r.id)&&Number.isSafeInteger(r.created)&&Number.isSafeInteger(r.expires)&&r.expires>r.created&&
    permissionFlags(r))&&
    Array.isArray(data.events)&&data.events.length<=80&&data.events.every(r=>scoped(r)&&
      Object.hasOwn(activityNames,r.event)&&Number.isSafeInteger(r.at)&&
      (r.expires===null||permissionFlags(r)&&Number.isSafeInteger(r.expires))&&(r.signal===null||Object.hasOwn(signals,r.signal))&&
      (r.ref===null||typeof r.ref==='string'&&/^[a-f0-9]{8}$/.test(r.ref)));
}
let accessGeneration=0,accessBusy=false,returnAccess=false,activePermissions=[],accountIndex=new Map();
let editRule=null,revokeTarget=null,preferredAccount='';
function clearAccess(){
  clearStandby(true);clearLinks();accessGeneration++;accessBusy=false;activePermissions=[];accountIndex.clear();
  editRule=revokeTarget=null;preferredAccount='';
  $('accessForm').reset();$('ruleFields').disabled=false;
  for(const id of ['ruleList','eventList','ruleLogin','ruleTask'])$(id).replaceChildren();
  text('revokePrompt','');text('accessTitle','Agent access');
  for(const id of ['accessHome','accessConfirm','accessForm','standbyForm','accessRetry'])show(id,false);
  for(const id of ['accessStatus','accessError','accessAdvice'])message(id);
  for(const id of ['saveRule','ruleBack','confirmRevoke','keepRule'])$(id).disabled=false;
}
const currentAccess=n=>n===accessGeneration&&$('access').open&&!document.hidden;
function accessPanel(title,id){
  if(id!=='accessHome')watchPrivateCodes(false);
  text('accessTitle',title);
  for(const panel of ['accessHome','accessConfirm','accessForm','standbyForm'])show(panel,panel===id);
  $('access').scrollTop=0;
  $('accessTitle').focus({preventScroll:true});
}
function accessTab(activity){
  const hosted=activity==='hosted';
  if(!hosted)cancelLinkWait();
  watchPrivateCodes(hosted);
  $('showRules').setAttribute('aria-pressed',String(!activity));
  $('showHosted').setAttribute('aria-pressed',String(hosted));
  $('showEvents').setAttribute('aria-pressed',String(activity===true));
  show('hostedPanel',hosted);show('rulePanel',!activity);show('eventPanel',activity===true);
}
function requestInstructions(r,permission){
  const allowed=[r.login?'login':'',r.code?'two_factor':''].filter(Boolean).join(' or ');
  return ['For '+taskNames[r.task]+' only, I will sign in privately. Vault cannot autofill this tab. I allow you to request my help through Creator Vault until '+new Date(r.expires).toISOString()+'.',
    'Use only the existing session in a separately available, authorized browser. If unavailable, report unknown and stop. A read-only assignment cannot create a request. Before requesting help, check read_signin_review with id=connection_test. A ready result proves review-store read access only. Verify this task exposes exactly task, platform, signal and permission for request_signin_review. Stop on missing or unknown fields.',
    'Only for an explicit '+allowed+' prompt on '+siteNames[r.platform]+', use request_signin_review with task='+r.task+', platform='+r.platform+', signal set to the observed allowed value, and permission='+permission+'.',
    'If blocked, stop on that platform. Never retry without the permission field.',
    'Keep the permission reference private. Use it only in this tool. Do not echo it, use it for another task or put it in a URL.',
    'For pending, show me the short receipt reference and inbox link once. Pause that platform. Recheck the original receipt with read_signin_review immediately before offering private takeover. Only a current, unexpired handoff allows that offer in the original browser if supported. A browser’s own takeover needs separate authorization and cannot override a missing handoff or refusal.',
    'Never open my vault, ask for credentials, approve a warning, or assume a sign-in succeeded. Pause for warnings, restrictions, active submissions, replay risk or uncertainty. Only an earlier comment missing its receipt stays frozen separately under Prevent duplicate actions. No posting or resubmission is authorized. All existing task limits remain in force.'].join(' ');
}
function permissionCard(r,permission){
  const scope=accountIndex.get(r.account),label=taskNames[r.task],platform=siteNames[r.platform];
  const node=$('permissionRow').content.firstElementChild.cloneNode(true);
  node.querySelector('.caption').textContent=platform+' · Expires '+dateLabel(r.expires);
  node.querySelector('strong').textContent=label;
  node.querySelector('bdi').textContent=scope?accountLabel(scope):(unlocked?'Login unavailable on this device':'Unlock to see the login');
  node.querySelector('p').textContent=allowedHelp(r);
  const button=action=>node.querySelector('[data-permit="'+action+'"]');
  button('edit').hidden=!scope;
  button('copy').hidden=!scope||!!(r.login&&!scope.entry.hasPassword);
  button('copy').addEventListener('click',async()=>{
    if(!scope||accessBusy||!unlocked||expired()||!permission||!node.isConnected||document.hidden||button('copy').hidden)return;
    if(r.expires<=Date.now()){await loadAccess('Permission expired.');return}
    const n=accessGeneration;
    try{
      await navigator.clipboard.writeText(requestInstructions(r,permission));
      if(currentAccess(n))notify('Copied. Paste only into the private task.');
    }catch{if(currentAccess(n))message('accessError','Allow clipboard access to copy task instructions.')}
  });
  button('edit').addEventListener('click',()=>configureRule(r));
  button('revoke').addEventListener('click',()=>confirmRemoval(r));
  return node;
}
function activityRow(r){
  const node=document.createElement('div'),caption=document.createElement('span'),title=document.createElement('strong'),name=document.createElement('bdi');
  node.className='accessEvent';caption.className='caption';
  caption.textContent=dateLabel(r.at)+(r.ref?' · '+r.ref.toUpperCase():'');
  title.textContent=activityNames[r.event]+(r.signal?' · '+signals[r.signal]:'');
  const scope=accountIndex.get(r.account);
  name.textContent=taskNames[r.task]+' · '+siteNames[r.platform]+(scope?' · '+scope.entry.username:'');
  node.append(caption,title,name);
  if(r.expires!==null){
    const rights=document.createElement('p');rights.className='small';
    rights.textContent=allowedHelp(r)+(r.event==='granted'?' · '+((r.expires-r.at)/3600000)+' h':'');
    node.append(rights);
  }
  return node;
}
async function loadAccess(notice='',preferred=null,activity=false){
  if(!$('access').open)return;
  clearAccess();
  const n=accessGeneration;
  accessBusy=true;message('accessStatus',notice||'Checking permissions…');
  try{
    const [data,accounts]=await Promise.all([inboxPost({op:'permissions'}),localAccounts()]);
    if(!currentAccess(n))return;
    if(!validDashboard(data)||!standbyValid(data.standby??[]))throw Error();
    const [hosted,devices]=await Promise.all([standbyEntries(data,accounts),verifiedLinks(data.devices??[])]);
    const handles=new Map(await Promise.all(data.grants.map(async r=>{
      const scope=accounts.get(r.account);
      if(scope&&scope.platform!==r.platform)throw Error();
      return [r.id,scope?await permissionRef(scope.binding,r.id):null];
    })));
    if(!currentAccess(n))return;
    try{await resumeManualForms(hosted,n)}catch{/* Keep stop and revocation available. */}
    if(!currentAccess(n))return;
    activePermissions=[...data.grants];accountIndex=accounts;
    preferredAccount=Array.from(accounts.values()).find(s=>s.entry===preferred)?.account||'';
    if(preferredAccount)activePermissions.sort((a,b)=>Number(b.account===preferredAccount)-Number(a.account===preferredAccount));
    for(const r of activePermissions) $('ruleList').append(permissionCard(r,handles.get(r.id)));
    for(const d of devices){
      const rule=activePermissions.find(r=>r.id===d.prepareGrant&&r.task===d.task&&r.platform===d.platform);
      const scope=rule&&accountIndex.get(rule.account);
      if(scope&&d.readNonce)d.preparation=await hostAskRef(scope.binding,rule.id,d.device,d.readNonce);
    }
    if(!currentAccess(n))return;
    renderDevices(devices);
    renderStandby(hosted,devices,data.hostedRequests??[]);
    for(const event of data.events)$('eventList').append(activityRow(event));
    const locked=!!revision&&!unlocked,full=activePermissions.length>=48;
    show('noEvents',!data.events.length&&!hosted.length);show('noRules',!activePermissions.length);
    show('revokeAll',!!activePermissions.length||devices.some(d=>d.readNonce));
    show('accessUnlock',locked);show('accessAdd',!locked&&!accounts.size);
    show('addRule',!!accounts.size&&!full);
    message('accessAdvice',locked?'Unlock to add or edit permissions. You can revoke access now.':
      full?'The vault has 48 active permissions. Revoke one before adding another.':
      !accounts.size?'Save an Instagram, Threads or TikTok login with its website, username and a password or verification code first.':
      activePermissions.length?'Copy instructions only to the intended private task. Anyone with the reference and your plugin connection can ask for help.':'');
    accessPanel('Agent access','accessHome');accessTab(activity);message('accessStatus',notice);
    accessBusy=false;
    if(!activity&&preferredAccount&&!full&&!activePermissions.some(r=>r.account===preferredAccount))configureRule();
  }catch(err){
    if(!currentAccess(n))return;
    accessBusy=false;message('accessStatus',notice);
    message('accessError',err.message==='siteDenied'?siteDenied:'Couldn’t load permissions. Refresh to check again.');
    show('accessRetry');
  }
}
function openAccess(entry=null,tab=false){
  if(busy||$('accessList').disabled||$('access').open)return;
  for(const id of ['settings','detail','inbox'])if($(id).open)closeDialog($(id));
  if(document.querySelector('dialog[open]'))return;
  returnInbox=false;pendingAdd='';$('access').showModal();loadAccess('',entry,tab);
}
function permissionOptions(){
  const scope=accountIndex.get($('ruleLogin').value),task=$('ruleTask');
  task.replaceChildren();
  task.disabled=!scope||!!editRule;
  if(!scope)task.add(new Option('Choose a login first',''));
  const codeOnly=!!scope&&!scope.entry.hasPassword;
  $('ruleSignIn').disabled=codeOnly;
  if(codeOnly)$('ruleSignIn').checked=false;
  message('onlyCodeAdvice',codeOnly?'This login has a verification code only. Select 2FA help below to allow requests.':'');
  for(const name of availableTasks){
    if(!scope||!scopeValid(name,scope.platform))continue;
    const exists=activePermissions.some(r=>r.account===scope.account&&r.task===name&&r.id!==editRule?.id);
    const option=new Option(taskNames[name]+(exists?' · Already added':''),name);
    option.disabled=exists;task.add(option);
  }
  if(editRule)task.value=editRule.task;
  else task.value=Array.from(task.options).find(opt=>!opt.disabled)?.value||'';
  updateRuleOptions();
}
function updateRuleOptions(){
  const login=$('ruleSignIn').checked,code=$('ruleCode').checked;
  if(!login)$('rulePair').checked=false;
  $('rulePair').disabled=!login||$('ruleSignIn').disabled;show('pairLimit',$('rulePair').checked);
  $('saveRule').disabled=accessBusy||(!login&&!code)||!$('ruleTask').value;
  message('accessError',!$('ruleLogin').value?'':!$('ruleTask').value?'All available tasks already have permissions. Edit an existing one or choose another login.':
    !login&&!code?'Choose at least one type of request.':'');
}
function configureRule(rule=null){
  if(accessBusy||!unlocked||!accountIndex.size||expired())return;
  editRule=rule;
  $('accessForm').reset();$('ruleLogin').replaceChildren();
  if(!rule&&!preferredAccount&&accountIndex.size>1)$('ruleLogin').add(new Option('Choose a login',''));
  for(const scope of accountIndex.values())$('ruleLogin').add(new Option(accountLabel(scope),scope.account));
  if(rule||preferredAccount)$('ruleLogin').value=rule?.account||preferredAccount;
  $('ruleLogin').disabled=$('ruleTask').disabled=!!rule;
  if(rule){
    $('ruleSignIn').checked=!!rule.login;$('ruleCode').checked=!!rule.code;$('rulePair').checked=!!rule.pairing;
    $('ruleDuration').value=String((rule.expires-rule.created)/3600000);
  }
  text('saveRule',rule?'Replace permission':'Save permission');
  text('ruleHint',rule?'Saving cancels the old instructions, pending requests and open handoffs. Copy fresh instructions to the task.':
    'Each request needs your approval. After saving, copy the instructions to this private task.');
  message('accessStatus');permissionOptions();
  accessPanel(rule?'Edit permission':'Add permission','accessForm');
}
function confirmRemoval(rule){
  if(accessBusy)return;
  revokeTarget=rule||'all';
  const scope=rule&&accountIndex.get(rule.account);
  text('revokePrompt',rule?'Remove '+taskNames[rule.task]+' from '+siteNames[rule.platform]+(scope?' for '+scope.entry.username:'')+'?':'Remove every active permission across all tasks and logins?');
  text('confirmRevoke',rule?'Revoke':'Revoke all');
  message('accessStatus');message('accessError');
  accessPanel(rule?'Revoke permission?':'Revoke all access?','accessConfirm');
}
async function changeAccess(body,notice,scope=null){
  if(accessBusy||!$('access').open||document.hidden)return;
  const n=accessGeneration;
  accessBusy=true;$('ruleFields').disabled=true;message('accessError');message('accessStatus','Saving…');
  for(const id of ['saveRule','ruleBack','keepRule','confirmRevoke'])$(id).disabled=true;
  try{
    if(scope)await verifyLocalAccount(scope);
    if(!currentAccess(n))return;
    const result=await inboxPost(body);
    if(!currentAccess(n))return;
    if(body.op==='grant'?!refValid(result?.id):result?.revoked!==true)throw Error();
    message('inboxCount');
    await loadAccess(notice,scope?.entry);
  }catch(err){
    if(!currentAccess(n))return;
    message('accessStatus');accessBusy=false;
    message('accessError',({siteDenied,changed:'This permission changed or expired. Refresh before continuing.',
      version:'This vault changed. Lock and unlock to review the latest logins.',
      sync:'Review sync changes before adding a permission.'})[err.message]||'Couldn’t confirm the change. Refresh before trying again.');
    show('accessRetry');show('accessForm',false);show('accessConfirm',false);
  }
}
$('accessForm').addEventListener('submit',e=>{
  e.preventDefault();
  if(!unlocked||expired()||accessBusy||$('accessForm').hidden||$('saveRule').disabled)return;
  const scope=accountIndex.get($('ruleLogin').value),task=$('ruleTask').value;
  if(!scope||!scopeValid(task,scope.platform)||($('ruleSignIn').checked&&!scope.entry.hasPassword))return;
  changeAccess({op:'grant',task,platform:scope.platform,binding:scope.binding,login:$('ruleSignIn').checked,
    code:$('ruleCode').checked,pairing:$('rulePair').checked,hours:Number($('ruleDuration').value),replace:editRule?.id||null},
    editRule?'Updated. Copy new instructions to your task.':'Saved. Copy the instructions to your task.',scope);
});
$('ruleLogin').addEventListener('change',()=>{
  if(!editRule){
    $('ruleSignIn').checked=true;$('ruleCode').checked=false;$('rulePair').checked=false;
    $('ruleDuration').value='8';
  }
  permissionOptions();
});
for(const id of ['ruleTask','ruleSignIn','ruleCode','rulePair'])$(id).addEventListener('change',updateRuleOptions);
on('accessList',()=>openAccess());on('manageAccess',()=>openAccess());on('entryAccess',()=>openAccess(selected));
on('showRules',()=>accessTab(false));on('showEvents',()=>accessTab(true));
on('addRule',()=>configureRule());on('revokeAll',()=>confirmRemoval(null));
on('confirmRevoke',()=>{
  if(!revokeTarget||$('accessConfirm').hidden)return;
  if(revokeTarget==='all')changeAccess({op:'revokeAll'},'All permissions revoked.');
  else changeAccess({op:'revoke',id:revokeTarget.id},'Permission revoked.');
});
on('showHosted',()=>accessTab('hosted'));
on('reloadAccess',()=>loadAccess('',null,!$('hostedPanel').hidden?'hosted':!$('eventPanel').hidden));
on('accessRetry',()=>loadAccess());
for(const id of ['ruleBack','keepRule'])on(id,()=>{
  if(accessBusy)return;
  message('accessError');message('accessStatus');
  accessPanel('Agent access','accessHome');
});
on('accessUnlock',()=>{
  if(unlocked||!revision)return;
  returnAccess=$('hostedPanel').hidden?true:'hosted';closeDialog($('access'));
  text('reason','Unlock to manage agent permissions.');$(device?'unlock':'unlockPhrase').focus();
});
on('accessRequests',()=>{if(!accessBusy&&!busy){closeDialog($('access'));openInbox()}});
on('accessAdd',()=>{closeDialog($('access'));startEntry(false)});
