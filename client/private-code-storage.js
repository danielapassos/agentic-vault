// Only the manual form can resume in another tab of this owner profile. The
// encrypted box holds two short-lived channel keys, never a saved login, OTP,
// reusable seed or passphrase. A local transaction consumes it before sending.
async function manualFormRecord(action,run,ref){
  const db=await database();
  try{
    return await new Promise((resolve,reject)=>{
      const tx=db.transaction('library','readwrite'),store=tx.objectStore('library');
      let output=null;
      const name='verification:'+run;
      if(action==='save')store.add(ref,name);
      else if(action==='delete')store.delete(name);
      else if(action==='take'){
        const read=store.get(name);
        read.onsuccess=()=>{
          const old=read.result;
          if(!old||old.box!==ref.box||old.host!==ref.host||old.revision!==revision||old.until<=Date.now()){
            tx.abort();return;
          }
          store.delete(name);
        };
      }else{
        output=[];
        const read=store.openCursor();
        read.onsuccess=()=>{
          const c=read.result;
          if(!c)return;
          if(typeof c.key==='string'&&c.key.startsWith('verification:')){
            const saved=c.value,handle=c.key.slice('verification:'.length);
            if(!refValid(handle)||!saved||!Number.isSafeInteger(saved.until)||saved.until<=Date.now()||
              saved.until>Date.now()+900000||saved.revision!==revision||typeof saved.host!=='string'||
              !/^[a-f0-9]{24}$/.test(saved.host)||typeof saved.box!=='string'||saved.box.length!==124)c.delete();
            else output.push([handle,saved]);
          }
          c.continue();
        };
      }
      tx.oncomplete=()=>resolve(output);
      tx.onabort=()=>reject(Error('Verification unavailable.'));
    });
  }finally{db.close()}
}
async function resumeManualForms(rows,n){
  if(!unlocked||expired())return;
  const records=await manualFormRecord('read');
  if(!currentAccess(n)||!unlocked||expired())return;
  for(const [run,ref] of records){
    const row=rows.find(r=>r.run===run&&r.codeMode==='manual'&&r.expires===ref.until);
    if(row&&isActiveRun(row)&&row.scope)rememberPrivateRun(run,ref);
    else if(row&&!isActiveRun(row))discardManualForm(run);
  }
}
function discardManualForm(run){
  manualFormRecord('delete',run).catch(()=>{});
}
