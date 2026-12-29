// One saved library per browser profile and Site identity. A stale tab must never
// replace newer local edits, even during first enrollment or file restore.
const storageName='creator-vault-v1-'+document.querySelector('meta[name="partition"]').content;
const database=()=>new Promise((resolve,reject)=>{
  const request=indexedDB.open(storageName,1);
  request.onupgradeneeded=()=>request.result.createObjectStore('library');
  request.onerror=()=>reject(Error('storage'));
  request.onblocked=()=>reject(Error('storage'));
  request.onsuccess=()=>resolve(request.result);
});
async function transact(next=null,expected=null,stillCurrent=()=>true,finish=null){
  const db=await database();
  try{
    return await new Promise((resolve,reject)=>{
      const tx=db.transaction('library',next?'readwrite':'readonly');
      const table=tx.objectStore('library');
      let failure='storage',stored=null;
      const read=table.get('vault');
      read.onsuccess=()=>{
        stored=read.result??null;
        if(!next)return;
        if(!stillCurrent()||(stored?.revision??null)!==expected){
          failure='conflict';tx.abort();return;
        }
        const commit=()=>{table.put(next,'vault');stored=next};
        if(!finish){commit();return}
        // Consume exactly this draft version in the same commit as the login.
        const k='draft:'+finish.id,check=table.get(k);
        check.onsuccess=()=>{
          if(!stillCurrent()||check.result?.version!==finish.version){
            failure='conflict';tx.abort();return;
          }
          table.delete(k);commit();
        };
      };
      tx.oncomplete=()=>resolve(stored);
      tx.onabort=()=>reject(Error(failure));
    });
  }finally{db.close()}
}
// Only opaque handles, expiry, IV and ciphertext go into this store. A
// second tab cannot silently change or resurrect a draft after consumption.
async function draftStorage(id=null,expected=null,next=null){
  const db=await database();
  try{
    return await new Promise((resolve,reject)=>{
      const tx=db.transaction('library','readwrite');
      const table=tx.objectStore('library');
      let failure='storage';
      const active=[];
      if(id){
        const k='draft:'+id,read=table.get(k);
        read.onsuccess=()=>{
          if((read.result?.version??null)!==expected){failure='conflict';tx.abort();return}
          if(next)table.put(next,k);else table.delete(k);
        };
      }else{
        const read=table.openCursor();
        read.onsuccess=()=>{
          const cursor=read.result;
          if(!cursor)return;
          if(typeof cursor.key==='string'&&cursor.key.startsWith('draft:')){
            const d=cursor.value;
            if(!d||'draft:'+d.id!==cursor.key||!Number.isSafeInteger(d.expires)||d.expires<=Date.now())cursor.delete();
            else active.push(d);
          }
          cursor.continue();
        };
      }
      tx.oncomplete=()=>resolve(active.sort((a,b)=>b.expires-a.expires));
      tx.onabort=()=>reject(Error(failure));
    });
  }finally{db.close()}
}
const bytesToText=b=>btoa(String.fromCharCode(...new Uint8Array(b)));
const textToBytes=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const challenge=()=>crypto.getRandomValues(new Uint8Array(32));
function validRecord(data){
  if(!data||typeof data.file!=='string'||data.file.length>2800000||!data.revision)return false;
  if(data.sync!=null&&(data.device!=null||!versionOK(data.sync.base)||
     !Number.isSafeInteger(data.sync.modified)||typeof data.sync.dirty!=='boolean'))return false;
  const device=data.device;
  return device===null||!!(device&&typeof device.id==='string'&&device.id.length<=2048&&
    textToBytes(device.id).length>0&&typeof device.salt==='string'&&device.salt.length===44&&textToBytes(device.salt).length===32);
}
// Compatibility only. No new device credentials can be created. A legacy
// record must verify with its original authenticator before local migration.
async function deviceSecret(device,signal){
  if(!device||!navigator.credentials?.get||window.top!==window)throw Error('unsupported');
  const credential=await navigator.credentials.get({signal,publicKey:{
    challenge:challenge(),userVerification:'required',timeout:60000,
    allowCredentials:[{type:'public-key',id:textToBytes(device.id)}],
    extensions:{prf:{eval:{first:textToBytes(device.salt)}}}
  }});
  if(!credential||bytesToText(credential.rawId)!==device.id)throw Error('unsupported');
  const value=credential.getClientExtensionResults()?.prf?.results?.first;
  if(value?.byteLength!==32||signal.aborted)throw Error('unsupported');
  const bytes=new Uint8Array(value);
  try{return {pass:bytesToText(bytes)}}finally{bytes.fill(0)}
}
