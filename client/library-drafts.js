// This in-memory queue serializes small encrypted writes. The browser can
// suspend a page without warning, so start encryption on input, not unload.
let activeDraft=null,draftListVersion=0,draftExpiry;
function clearDraftList(){
  clearTimeout(draftExpiry);draftListVersion++;
  $('drafts').replaceChildren();show('drafts',false);
}
function clearDraft(){
  activeDraft=null;
  show('closeChoices',false);show('editButtons');show('draftStatus',false);
  text('draftStatus','');message('closeError');
}
function setupDraft(meta=null){
  clearDraft();
  activeDraft={id:meta?.id||crypto.randomUUID(),version:meta?.version||null,
    dirty:!!meta,serial:0,flushed:0,running:null,failed:false,conflict:false};
  if(meta)draftNotice('Draft restored. Save to update your vault.');
}
function draftNotice(value,warning=false){
  $('draftStatus').classList.toggle('error',warning);
  message('draftStatus',value);
}
function editorSnapshot(){
  return {target:editing?.id||'',label:$('label').value,website:$('website').value,
    username:$('username').value,password:$('password').value,seed:$('seed').value,
    clearCode:$('dropCode').checked,clearPassword:$('dropPassword').checked,
    showKey:!$('seedRow').hidden,codeOnly:$('editor').dataset.code==='true',choose:!$('accountRow').hidden};
}
async function storeEdits(d){
  while(d===activeDraft&&d.flushed<d.serial&&!d.conflict&&unlocked){
    const update=d.serial;
    const meta={id:d.id,version:crypto.randomUUID(),expires:Date.now()+3600000};
    try{
      const sealed=await ask('sealDraft',{draft:editorSnapshot(),meta});
      if(d!==activeDraft)return;
      await draftStorage(d.id,d.version,{...meta,iv:sealed.iv,data:sealed.data});
      d.version=meta.version;d.flushed=update;d.failed=false;
      if(d===activeDraft&&update===d.serial)draftNotice('Encrypted draft saved in this browser for 1 hour.');
    }catch(e){
      if(d!==activeDraft)return;
      d.failed=true;d.conflict=e.message==='conflict';
      if(!d.conflict&&d.serial!==update)continue;
      draftNotice(d.conflict?'This draft changed in another tab. Keep this window open and review the other tab.':
        'Draft couldn’t be saved. Keep this tab open until you save.',true);
      return;
    }
  }
}
function queueDraft(){
  const d=activeDraft;
  if(!d||!unlocked||!$('editor').open||d.conflict||expired()||busy)return;
  d.dirty=true;d.serial++;
  if(!$('closeChoices').hidden){show('editButtons');show('closeChoices',false);message('closeError')}
  if(!d.running){
    draftNotice('Saving draft…');
    d.running=storeEdits(d).finally(()=>{d.running=null});
  }
}
function cancelEditor(){
  if(busy)return;
  if(!activeDraft?.dirty){closeDialog($('editor'));return}
  if(!$('closeChoices').hidden){continueEditing();return}
  clearNotice();maskEntry();
  show('editButtons',false);show('closeChoices');message('closeError');
  $('keepEditing').focus();
}
function continueEditing(){
  show('editButtons');show('closeChoices',false);message('closeError');
  $('save').focus({preventScroll:true});
}
async function leaveEdit(discard){
  const d=activeDraft;
  if(!d||busy)return;
  const at=epoch;busyState(true);
  try{
    if(d.running)await d.running;
    if(d!==activeDraft)return;
    if(!discard&&(d.failed||!d.version||d.flushed!==d.serial)){
      message('closeError','This draft couldn’t be saved. Keep editing to avoid losing your changes.');return;
    }
    if(discard&&d.version&&!d.conflict){
      try{await draftStorage(d.id,d.version)}
      catch(e){if(e.message!=='conflict')throw e}
    }
    if(d!==activeDraft)return;
    closeDialog($('editor'));listDrafts();
    notify(discard?'Edits discarded':'Draft kept in this browser for 1 hour');
  }catch{if(d===activeDraft)message('closeError','Couldn’t remove this draft. Try again.')}
  finally{if(at===epoch)busyState(false)}
}
async function resumeDraft(meta,row){
  if(!unlocked||busy||document.hidden||document.querySelector('dialog[open]'))return;
  const at=epoch;busyState(true);
  try{
    if(syncTask)await syncTask;
    if(at!==epoch)return;
    const current=(await draftStorage()).find(d=>d.id===meta.id);
    if(at!==epoch)return;
    if(current?.version!==meta.version){listDrafts();notify('Draft updated or expired. Check the list.');return}
    const {draft:d,changed}=await ask('readDraft',{meta:current});
    if(at!==epoch)return;
    const entry=!changed&&d.target?entries.find(x=>x.id===d.target):null;
    // A changed/deleted record must not be overwritten or silently relinked.
    busyState(false);
    editor(d.choose||changed?null:entry,d.codeOnly,meta);
    if(d.choose&&entry&&![...$('accountSelect').options].some(o=>o.value===entry.id))throw Error();
    if(d.choose&&entry){$('accountSelect').value=entry.id;pickAccount()}
    if(!d.choose&&entry&&d.codeOnly)show('accountFields',false);
    if(changed&&d.codeOnly){show('accountRow',false);show('accountFields');editing=null}
    for(const name of ['label','website','username','password','seed'])$(name).value=d[name];
    $('dropPassword').checked=$('password').disabled=!!entry&&d.clearPassword;
    $('dropCode').checked=$('seed').disabled=!!entry&&d.clearCode;
    displayKey(d.showKey||d.codeOnly||!!d.seed);
    if(changed)message('editError','The original login changed or was deleted. Review these fields before saving a new login. Unchanged secrets were not copied.');
    $(d.codeOnly&&entry?'seed':'label').focus();
  }catch{
    if(at===epoch){
      if($('editor').open)closeDialog($('editor'));
      row.querySelector('p').textContent='This draft can’t be opened. Your saved logins are intact.';
    }
  }finally{if(at===epoch)busyState(false)}
}
async function listDrafts(){
  clearDraftList();
  if(!unlocked)return;
  const generation=draftListVersion;
  try{
    const drafts=await draftStorage();
    if(generation!==draftListVersion||!unlocked||!window.document)return;
    for(const meta of drafts){
      const row=$('draftTemplate').content.firstElementChild.cloneNode(true);
      const [resume,remove,keep,discard]=row.querySelectorAll('button');
      const title=row.querySelector('p'),actions=row.querySelector('.draftActions'),confirm=row.querySelector('.draftChoices');
      const describe=()=>{title.textContent='Available until '+new Date(meta.expires).toLocaleTimeString([],{hour:'numeric',minute:'2-digit'})+' in this browser.'};
      describe();
      resume.addEventListener('click',()=>resumeDraft(meta,row));
      remove.addEventListener('click',()=>{
        title.textContent='Discard this draft? Saved logins won’t change.';
        actions.hidden=true;confirm.hidden=false;keep.focus();
      });
      keep.addEventListener('click',()=>{confirm.hidden=true;actions.hidden=false;describe();resume.focus()});
      discard.addEventListener('click',async()=>{
        if(!unlocked||busy)return;
        try{await draftStorage(meta.id,meta.version);if(unlocked)listDrafts()}
        catch{if(unlocked){listDrafts();notify('Draft changed or unavailable. Check the list.')}}
      });
      $('drafts').append(row);
    }
    show('drafts',!!drafts.length);
    if(drafts.length){
      const delay=Math.min(3600000,Math.max(1000,drafts.at(-1).expires-Date.now()+50));
      draftExpiry=setTimeout(listDrafts,delay);
    }
  }catch{if(window.document&&generation===draftListVersion)notify('Couldn’t check local drafts.')}
}
on('keepEditing',continueEditing);
on('finishLater',()=>leaveEdit(false));on('discardChanges',()=>leaveEdit(true));
$('editForm').addEventListener('input',e=>{
  if(e.target.matches('input:not([type=file]):not([type=checkbox])'))queueDraft();
});
window.addEventListener('beforeunload',event=>{
  const d=activeDraft;
  if(d?.dirty&&(d.failed||d.running||d.serial!==d.flushed)){
    event.preventDefault();event.returnValue=true;
  }
});
