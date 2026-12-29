// Explicit owner gestures only. No URL, tool call or review can select or export a login.
const deviceSource=/*DEVICE_WORKER*/;
const sampleSource=/*BRIDGE_WORKER*/;
let bridgeJob=null;
function retireBridge(){
  const job=bridgeJob;
  bridgeJob=null;
  if(!job)return;
  clearTimeout(job.timer);
  job.worker?.terminate();
  job.port?.close();
  if(job.bytes)new Uint8Array(job.bytes).fill(0);
  job.bytes=job.ticket=null;
}
function bridgeReady(job){
  const active=job===bridgeJob&&job.at===epoch&&$(job.dialog).open&&!document.hidden&&
    Date.now()>=job.created&&Date.now()-job.created<60000;
  if(!active||job.dialog!=='deviceCopy')return active;
  return unlocked&&!device&&!expired()&&!busy&&$('detail').open&&selected===job.item&&
    supportedEntry(selected)&&revision===job.version&&(!link||(!link.dirty&&syncState==='idle'));
}
function resetPractice(){
  retireBridge();
  $('practicePair').reset();
  for(const id of ['tryDevice','tryDelivery','tryComputer'])$(id).disabled=false;
  for(const id of ['deviceExample','saveComputer'])show(id,false);
  show('saveExample');
  message('bridgeStatus');message('bridgeError');
}
function resetDevice(){
  retireBridge();
  $('autoCopyForm').reset();$('prepareDevice').disabled=false;
  show('autoCopyForm');show('saveDevice',false);
  for(const id of ['deviceSite','deviceUser'])text(id,'');
  message('deviceStatus');message('deviceError');
}
function closeBridges(){
  resetPractice();
  for(const detail of $('bridges').querySelectorAll('details'))detail.open=false;
}
function chooseBridge(other){
  closeBridges();
  $('bridgePhone').setAttribute('aria-pressed',String(!other));
  $('bridgeOther').setAttribute('aria-pressed',String(other));
  show('phonePath',!other);show('otherPath',other);
}
function openBridges(){
  if(document.hidden||busy||$('bridges').open||$('deviceCopy').open)return;
  chooseBridge(false);$('bridges').showModal();$('bridgesTitle').focus();
}
on('bridgePhone',()=>chooseBridge(false));
on('bridgeOther',()=>chooseBridge(true));
on('accessBridges',openBridges);on('settingsBridges',openBridges);
function bridgeFailure(job,reason){
  if(bridgeJob!==job)return;
  if(job.dialog==='deviceCopy'){
    retireBridge();$('autoCopyForm').reset();$('prepareDevice').disabled=false;
    show('autoCopyForm');show('saveDevice',false);message('deviceStatus');
    message('deviceError',reason||'No file saved. Check your passphrase, saved login and sync status. Use a new file password.');
  }else{
    resetPractice();
    message('bridgeError',reason||'The local test didn’t finish. No sign-in started.');
  }
}
function startBridge(dialog){
  retireBridge();
  const job={dialog,created:Date.now(),at:epoch,item:dialog==='deviceCopy'?selected:null,version:revision};
  bridgeJob=job;
  job.timer=setTimeout(()=>bridgeFailure(job,'Timed out. Nothing was saved.'),60000);
  return job;
}
function bridgeWork(job,source,input,receive){
  const url=URL.createObjectURL(new Blob([source],{type:'text/javascript'}));
  try{job.worker=new Worker(url)}finally{URL.revokeObjectURL(url)}
  job.worker.onerror=job.worker.onmessageerror=()=>bridgeFailure(job);
  job.worker.onmessage=({data})=>{
    job.worker.terminate();
    if(!bridgeReady(job)||!data||data.failed){bridgeFailure(job,job.failure);return}
    receive(data);
  };
  if(input?.port)job.worker.postMessage(input.port,[input.port]);
  else job.worker.postMessage(input);
}
function validDeviceFile(bytes){
  if(!bytes||bytes.byteLength<256||bytes.byteLength>65536)return false;
  const header=new DataView(bytes);
  return header.getUint32(0,true)===0x9aa2d903&&header.getUint32(4,true)===0xb54bfb67&&header.getUint16(10,true)===4;
}
function practice(other){
  if(!$('bridges').open||document.hidden||$('otherPath').hidden===other)return;
  resetPractice();
  const job=startBridge('bridges');
  $(other?'tryDelivery':'tryDevice').disabled=true;
  message('bridgeStatus',other?'Checking encrypted delivery…':'Encrypting and reopening a sample…');
  try{
    bridgeWork(job,other?sampleSource:deviceSource,other?'loopback':'practice',data=>{
      $(other?'tryDelivery':'tryDevice').disabled=false;
      if(other&&data.checked===true){
        retireBridge();
        message('bridgeStatus','Sample received once. The local test rejected a changed file, wrong website, expired request and repeat. No live host or browser was checked.');
      }else if(!other&&validDeviceFile(data.bytes)){
        job.bytes=data.bytes;show('deviceExample');
        message('bridgeStatus','Sample encrypted and reopened here. Your phone’s AutoFill still needs a device test.');
      }else bridgeFailure(job);
    });
  }catch{bridgeFailure(job)}
}
on('tryDevice',()=>practice(false));on('tryDelivery',()=>practice(true));
on('saveExample',()=>{
  const job=bridgeJob;
  if(job?.dialog!=='bridges'||!job.bytes||$('phonePath').hidden)return;
  if(!bridgeReady(job))return bridgeFailure(job,'The sample expired. Nothing was saved.');
  try{download(job.bytes,'Studio-sample.kdbx');retireBridge();show('saveExample',false)}
  catch{bridgeFailure(job)}
});
function dropPracticePair(){
  if(!bridgeJob?.computer)return;
  retireBridge();$('tryComputer').disabled=false;show('saveComputer',false);message('bridgeStatus');
}
$('practiceFile').addEventListener('change',dropPracticePair);
$('practicePrint').addEventListener('input',dropPracticePair);
$('practicePair').addEventListener('submit',async event=>{
  event.preventDefault();
  if(!$('bridges').open||$('otherPath').hidden||document.hidden||$('tryComputer').disabled)return;
  const file=$('practiceFile').files[0],verifier=$('practicePrint').value;
  const job=startBridge('bridges');job.computer=true;
  job.failure='Use the current studio.example demo request and its exact fingerprint. No login was sent.';
  $('tryComputer').disabled=true;$('tryDelivery').disabled=false;show('saveComputer',false);
  message('bridgeError');message('bridgeStatus','Checking the demo request…');
  try{
    if(!file||file.size>3000||!file.name.endsWith('.cvpair')||!verifier)throw Error();
    const pair=await file.text();
    if(!bridgeReady(job))return bridgeFailure(job);
    bridgeWork(job,sampleSource,{pair,verifier},data=>{
      if(!data.ticket||!Number.isSafeInteger(data.expires)||data.expires*1000<=Date.now())return bridgeFailure(job);
      job.ticket=data.ticket;job.expires=data.expires*1000;
      show('saveComputer');message('bridgeStatus','Ready for your offline Studio demo only. Save within a minute.');
    });
  }catch{bridgeFailure(job,job.failure)}
});
on('saveComputer',()=>{
  const job=bridgeJob;
  if(!job?.computer||!job.ticket)return;
  if(!bridgeReady(job)||job.expires<=Date.now())return bridgeFailure(job,job.failure);
  try{
    download(job.ticket,'Studio-sample.cvfill');resetPractice();
    message('bridgeStatus','Open this sample in the same offline demo to verify receipt.');
  }catch{bridgeFailure(job)}
});
on('openDevice',()=>{
  if(!unlocked||device||!selected||!supportedEntry(selected)||!$('detail').open||busy||document.hidden||expired())return;
  if(link&&(link.dirty||syncState!=='idle'))return notify('Finish syncing before making a copy.');
  coverPassword();resetDevice();
  text('deviceSite',selected.origin);text('deviceUser',selected.username);
  $('deviceCopy').showModal();
});
async function deviceCurrent(job){
  if(!bridgeReady(job))return false;
  const stored=await transact();
  return bridgeReady(job)&&stored?.revision===job.version;
}
$('autoCopyForm').addEventListener('submit',async event=>{
  event.preventDefault();
  if(!$('deviceCopy').open||$('prepareDevice').disabled||!selected||!$('deviceConsent').checked){
    if($('deviceCopy').open)message('deviceError','Confirm that you want a permanent copy.');
    return;
  }
  const pass=$('deviceAuth').value,filePass=$('filePassword').value;
  if(!pass||filePass.trim().length<20||filePass.trim()!==filePass||filePass!==$('fileAgain').value||filePass===pass){
    message('deviceError','Enter the vault passphrase and a different file password of at least 20 characters. Match both file passwords without spaces at the ends.');
    return;
  }
  const job=startBridge('deviceCopy');
  $('autoCopyForm').reset();$('prepareDevice').disabled=true;show('autoCopyForm',false);
  message('deviceError');message('deviceStatus','Verifying and encrypting…');
  try{
    if(!await deviceCurrent(job)||!bridgeReady(job))return bridgeFailure(job);
    const channel=new MessageChannel();
    job.port=channel.port1;
    const done=async()=>{
      if(!job.bytes||!job.authorized||job.finishing)return;
      job.finishing=true;
      try{
        if(!await deviceCurrent(job)||!bridgeReady(job))return bridgeFailure(job);
        message('deviceStatus','One encrypted login is ready. Save within a minute or close to discard.');
        show('saveDevice');
      }catch{bridgeFailure(job)}
    };
    bridgeWork(job,deviceSource,{port:channel.port2},data=>{
      if(!validDeviceFile(data.bytes))return bridgeFailure(job);
      job.bytes=data.bytes;done();
    });
    const response=await ask('sendDeviceCopy',{id:job.item.id,origin:job.item.origin,username:job.item.username,
      pass,filePass,consent:true,port:channel.port1},[channel.port1]);
    if(!bridgeReady(job)||response.sent!==true)return bridgeFailure(job);
    job.authorized=true;done();
  }catch{bridgeFailure(job)}
});
on('saveDevice',async()=>{
  const job=bridgeJob;
  if(job?.dialog!=='deviceCopy'||!job.bytes||!job.authorized||job.saving||$('saveDevice').hidden)return;
  job.saving=true;
  try{
    if(!await deviceCurrent(job)||!bridgeReady(job))return bridgeFailure(job);
    download(job.bytes,'AutoFill.kdbx');retireBridge();
    show('saveDevice',false);
    message('deviceStatus','Download started. Open the file privately in your KeePass app. Remove extra copies you don’t need.');
  }catch{bridgeFailure(job)}
});
