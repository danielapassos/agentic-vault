// The sync server receives v1 ciphertext only. The existing revision in the
// local transaction is separate from the opaque version of the cloud copy.
let returnSync=false,syncCheck=0;
let link=null,syncTask=null,syncTimer=0,syncController=null,syncView='',syncState='idle';
const versionOK=value=>typeof value==='string'&&/^[0-9a-f]{32}$/.test(value);
const needsReview=()=>['changed','gone','unreadable'].includes(syncState);
function resetSyncForm(){
  syncCheck++;$('syncForm').reset();message('syncError');syncView='';$('sync').querySelector('details').open=false;
}
function cancelSync(){
  returnSync=false;clearTimeout(syncTimer);syncController?.abort();syncController=null;
  syncState='idle';syncTask=null;resetSyncForm();
}
function paintSync(){
  const label=link?({
    checking:'Syncing…',denied:'Sync paused',changed:'Changes on both devices',gone:'Synced copy removed',
    unreadable:'Different vault detected',offline:'Sync paused',waiting:'Update available'
  })[syncState]||(link.dirty?'Waiting to sync':'Synced'):'Set up sync';
  text('syncBadge',label);text('syncSetting',link?label:'This browser only');
  text('syncAction',!revision?'Open':link?'Manage':'Set up');
  $('syncQuick').dataset.alert=String(needsReview()||syncState==='offline'||syncState==='denied');
}
function setSync(value){
  syncState=value;paintSync();
  if($('sync').open&&syncView==='manage')showSync('manage');
}
function showSync(view){
  if($('settings').open)closeDialog($('settings'));
  syncView=view;
  const manage=view==='manage',join=view==='join',enable=view==='enable';
  const change=enable&&!!device;
  const summary={
    checking:'Checking for changes…',denied:siteDenied,offline:'Couldn’t reach your private Site. Your local changes are safe. Try again when connected.',
    changed:'Both devices made changes. Nothing was overwritten. Back up this browser before switching copies, or disconnect to keep these edits here.',
    unreadable:'This browser can’t unlock the synced copy. Your local vault is intact. Open the other copy in a new browser profile with its passphrase.',
    gone:'The synced copy no longer exists. This browser has kept its local vault. Stop sync here before creating another sync copy.',
    waiting:'A newer copy is waiting. Sync now to load it.',
    idle:link?.dirty?'Your edits are saved on this device and waiting to upload.':'Your vault syncs while unlocked. On a second device, open this private Site, choose Open synced vault, then enter your vault passphrase.'
  };
  const [title,body,button]={
    probe:['Encrypted sync','Checking for a synced vault…','Check again'],
    join:['Open synced vault','Use the vault passphrase from the first device. This browser will keep its own encrypted copy.','Open & sync'],
    enable:['Sync across devices',change?
      'Choose one vault passphrase for all devices. This replaces your previous device unlock. Only your encrypted vault is uploaded to this private Site.':
      'Save an encrypted copy to this private Site. Open this same URL on your other trusted device with the same account and vault passphrase. The passphrase stays on your device.','Turn on sync'],
    manage:['Encrypted sync',summary[syncState],'Sync now'],
    disconnect:['Stop syncing here?','This browser will keep its local copy. Other devices and the synced copy will stay as they are.','Stop syncing'],
    remove:['Delete synced copy?','This removes the encrypted copy from this Site for all devices. Local vaults and downloaded backups remain.','Delete synced copy'],
    replace:['Use the synced copy?','This replaces unsynced edits on this browser. A backup lets you recover them later. The cloud copy will stay unchanged.','Replace on this device']
  }[view];
  text('syncTitle',title);text('syncDetail',body);
  message('syncStamp',manage&&link?'Last synced '+new Date(link.modified).toLocaleString():'');
  show('syncSecret',join||change);show('syncRepeatRow',change);show('syncPhraseNote',change);
  text('syncLabel',change?'New vault passphrase':'Vault passphrase');
  show('syncBackup',manage&&needsReview());show('takeRemote',manage&&syncState==='changed');
  show('disconnect',manage);show('removeRemote',manage&&!needsReview()&&!link?.dirty);
  show('syncCancel',!manage&&!enable&&!join&&view!=='probe');
  show('syncSubmit',view!=='probe'&&!(manage&&needsReview()));
  text('syncSubmit',button);
  $('syncSubmit').className=['remove','replace'].includes(view)?'destructive wide':'primary wide';
  $('syncSubmit').disabled=!!syncTask;
  if(!$('sync').open)$('sync').showModal();
  if(join||change)$('syncPhrase').focus();
}
async function syncCall(op,base,file){
  if(!['exists','read','put','remove'].includes(op))throw Error('invalid');
  const body={op,base};
  if(op==='put'){
    const x=JSON.parse(file);
    if(!x||x.format!=='creator-vault/v1'||typeof x.salt!=='string'||typeof x.iv!=='string'||
      typeof x.data!=='string'||!Object.values(x).every(v=>typeof v==='string')||
      ![x.salt,x.iv,x.data].every(v=>/^[a-zA-Z0-9+/]+={0,2}$/.test(v)))throw Error('invalid');
    body.file=JSON.stringify({format:x.format,salt:x.salt,iv:x.iv,data:x.data});
  }
  const controller=new AbortController();syncController=controller;
  const timer=setTimeout(()=>controller.abort(),10000);
  try{
    const res=await fetch('/api/vault-sync',{...privatePost,signal:controller.signal,
      headers:{'content-type':'application/json','x-creator-sync':'1'},body:JSON.stringify(body)});
    requireSiteAccess(res);
    if(!res.ok&&res.status!==409)throw Error('offline');
    const response=await res.json();
    if(op==='exists'){
      if(!res.ok||typeof response?.available!=='boolean')throw Error('offline');
      return {available:response.available};
    }
    if(response?.missing===true)return {missing:true};
    if(res.status===409)return {conflict:true};
    if(op==='remove'&&response?.removed===true)return {removed:true};
    if(!versionOK(response?.revision)||!Number.isSafeInteger(response.modified)||
      (response.file!==undefined&&(typeof response.file!=='string'||response.file.length>2400256)))throw Error('offline');
    return response;
  }finally{clearTimeout(timer);if(syncController===controller)syncController=null}
}
const linkedTo=reply=>({base:reply.revision,modified:reply.modified,dirty:false});
function scheduleSync(ms=150){
  clearTimeout(syncTimer);
  if(!link||!unlocked||document.hidden||needsReview()||syncState==='denied')return;
  syncTimer=setTimeout(()=>syncNow(false),ms);
}
function canRefresh(){
  return !busy&&!document.hidden&&!$('editor').open&&!$('detail').open&&!$('protection').open&&
    (!$('sync').open||syncView==='manage')&&!document.querySelector('dialog[open]:not(#sync):not(#settings)');
}
async function refreshFromCloud(result,at){
  const alreadyBusy=busy;busyState(true);
  try{
    const next=await ask('refresh',{file:result.file});
    if(at!==epoch)return;
    if(!await persist(result,null,linkedTo(result)))return;
    if(at!==epoch)return;
    // Always re-render metadata and code controls from the authenticated file.
    if($('detail').open)closeDialog($('detail'));
    entries=next.items;render();setSync('idle');
    message('verifyStatus');notify('Synced changes from another device');
  }catch{if(at===epoch)setSync('unreadable')}
  finally{if(at===epoch&&!alreadyBusy)busyState(false)}
}
async function exchange(at){
  const current=await transact();
  if(epoch!==at)return;
  if(!current||current.revision!==revision){await reload('A different tab changed your vault.');return}
  const writing=link.dirty;
  const result=await syncCall(writing?'put':'read',link.base,current.file);
  if(at!==epoch)return;
  if(result.missing){setSync('gone');return}
  if(result.conflict){setSync('changed');return}
  if(writing){
    if(await persist(current,null,linkedTo(result)))setSync('idle');
  }else if(result.revision===link.base){
    setSync('idle');
  }else if(result.file){
    if(!canRefresh()){setSync('waiting');return}
    await refreshFromCloud(result,at);
  }else setSync('offline');
}
async function syncNow(manual=false){
  if(syncTask)return syncTask;
  if(!unlocked||!link||document.hidden||needsReview())return;
  if(busy||(!link.dirty&&!canRefresh())){scheduleSync(3500);return}
  const at=epoch;
  setSync('checking');
  syncTask=exchange(at).catch(err=>{if(at===epoch)setSync(err.message==='siteDenied'?'denied':'offline')}).finally(()=>{
    if(at!==epoch)return;
    syncTask=null;$('syncSubmit').disabled=false;
    scheduleSync(syncState==='waiting'?3500:30000);
    if(manual&&syncState==='idle')notify('Vault is up to date');
  });
  $('syncSubmit').disabled=true;
  return syncTask;
}
window.addEventListener('online',()=>scheduleSync());
on('syncQuick',reviewSync);
// A setup link is only navigation. Opening it cannot upload, download or
// replace a vault. Check for the owner's snapshot before asking for a secret.
async function reviewSync(){
  if(busy||document.hidden)return;
  if(revision){
    if(unlocked){showSync(link?'manage':'enable');return}
    returnInbox=returnAccess=false;pendingAdd='';returnSync=true;
    text('reason','Unlock this browser to review encrypted sync.');
    $(device?'unlock':'unlockPhrase').focus();return;
  }
  if(unlocked||syncTask)return;
  resetSyncForm();showSync('probe');
  const attempt=syncCheck,at=epoch;
  const active=()=>at===epoch&&attempt===syncCheck&&!revision&&!unlocked&&
    $('sync').open&&syncView==='probe';
  try{
    const result=await syncCall('exists',null);
    if(!active())return;
    if(result.available&&!document.hidden){showSync('join');return}
    if(result.available){text('syncDetail','Check again to open the synced vault.');show('syncSubmit');return}
    text('syncDetail','Use the same private Site and ChatGPT account on both devices.');
    message('syncError','No synced vault yet. In the browser with your saved logins, unlock the vault and choose Set up sync, then Turn on sync. Wait for Synced before checking again here.');
  }catch(err){
    if(!active())return;
    text('syncDetail',err.message==='siteDenied'?siteDenied:'Couldn’t check this Site. Check your connection and sign-in.');
  }
  if(active())show('syncSubmit');
}
on('manageSync',reviewSync);
on('join',reviewSync);
on('disconnect',()=>{if(!syncTask&&!busy)showSync('disconnect')});
on('removeRemote',()=>{if(!syncTask&&!busy)showSync('remove')});
on('takeRemote',()=>{if(!syncTask&&!busy)showSync('replace')});
on('syncCancel',()=>{if(!busy&&link)showSync('manage')});
on('syncBackup',()=>{if(!busy){closeDialog($('sync'));protect('backup')}});
$('syncForm').addEventListener('submit',async event=>{
  event.preventDefault();
  if(busy||syncTask)return;
  message('syncError');
  if(syncView==='probe'){if(!$('syncSubmit').hidden)await reviewSync();return}
  if(syncView==='manage'){await syncNow(true);return}
  const action=syncView,at=epoch;
  const pass=$('syncPhrase').value,repeat=$('syncRepeat').value;
  if((action==='join'||(action==='enable'&&device))&&pass.trim().length<15){
    message('syncError','Enter at least 15 characters.');return;
  }
  if(action==='enable'&&device&&pass!==repeat){message('syncError','Passphrases don’t match.');return}
  $('syncPhrase').value=$('syncRepeat').value='';
  busyState(true);$('syncSubmit').disabled=true;
  clearTimeout(syncTimer);
  try{
    if(action==='join'){
      if(revision||unlocked)throw Error('state');
      const remote=await syncCall('read',null);
      if(at!==epoch)return;
      if(remote.missing)throw Error('missing');
      const result=await ask('open',{file:remote.file,pass});
      if(at!==epoch||!await persist(remote,null,linkedTo(remote)))return;
      closeDialog($('sync'));syncState='idle';enter(result);notify('Sync is on');return;
    }
    const local=await transact();
    if(at!==epoch)return;
    if(!unlocked||local?.revision!==revision)throw Error('state');
    if(action==='enable'&&!link){
      const change=!!device;
      let snapshot=change?await ask('convert',{pass}):local;
      if(snapshot.reused)throw Error('reused');
      if(at!==epoch)return;
      let result=await syncCall('put',null,snapshot.file);
      if(at!==epoch)return;
      // A first-device conversion uses a fresh salt and IV on each try.
      // Recover a missing receipt only after comparing decrypted records here.
      if(change&&result.conflict){
        const saved=await syncCall('read',null);
        if(at!==epoch)return;
        if(saved.file){
          const check=await ask('verifyBackup',{file:saved.file,pass}).catch(()=>null);
          if(at!==epoch)return;
          if(check?.matches){result=saved;snapshot=saved}
        }
      }
      if(result.conflict||result.missing)throw Error('exists');
      if(!await persist(snapshot,null,linkedTo(result)))return;
      closeDialog($('sync'));setSync('idle');
      if(change){lock('Sync is on. Use your new vault passphrase.');return}
      notify('Encrypted sync is on');return;
    }
    if(!link)throw Error('state');
    if(action==='replace'&&syncState==='changed'){
      const remote=await syncCall('read',null);
      if(at!==epoch)return;
      if(!remote.file){setSync('gone');showSync('manage');return}
      await refreshFromCloud(remote,at);
      if(at===epoch)showSync('manage');
      return;
    }
    if(!['disconnect','remove'].includes(action))throw Error('state');
    if(action==='remove'){
      const removed=await syncCall('remove',link.base);
      if(at!==epoch)return;
      if(!removed.removed)throw Error('stale');
    }
    if(!await persist(local,device,null))return;
    closeDialog($('sync'));setSync('idle');
    notify(action==='remove'?'Synced copy deleted. Local copy kept.':'Sync stopped on this browser');
  }catch(err){
    if(at!==epoch)return;
    if(action==='join')terminate();
    const reasons={
      siteDenied,
      reused:'Choose a vault passphrase different from your saved passwords.',
      missing:'No synced vault yet. Turn on sync in Settings on the device with your saved logins.',
      exists:'A synced vault already exists. Neither copy was overwritten. Open it in an empty browser profile to compare them.',
      state:'This vault changed in another tab. Reload before continuing.',
      stale:'The synced version changed. Close this panel and sync again before removing it.',
      worker:'Couldn’t open the encrypted copy. Check the vault passphrase and try again.'
    };
    message('syncError',reasons[err.message]||'Sync could not be confirmed. Check your connection and try again.');
  }finally{
    if(at===epoch){busyState(false);$('syncSubmit').disabled=false;scheduleSync(30000)}
  }
});
