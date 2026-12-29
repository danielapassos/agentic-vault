let pairing='',pairVersion=0,reviewPair=null;
function clearPair(){
  pairing='';pairVersion++;reviewPair=null;message('fillReview');
  $('fillForm').reset();$('pairFile').disabled=false;
  for(const name of ['fillOrigin','fillLogin','fillExpiry'])text(name,'');
  message('fillError');message('fillStatus');
  show('fillOptions',false);$('fillSubmit').disabled=true;
}
function supportedEntry(item){
  return item?.hasPassword&&!!item.username&&(/^https:\/\/(www\.)?(instagram\.com|threads\.com|tiktok\.com)$/.test(item.origin)||item.origin==='https://studio.example');
}
on('openFill',()=>openPair());
function openPair(review=null){
  if(!unlocked||!supportedEntry(selected)||busy)return;
  if(link&&(needsReview()||syncState==='waiting')){
    notify('Review sync changes before allowing a sign-in.');return;
  }
  coverPassword();clearPair();reviewPair=review;
  $('fillDuration').disabled=!!reviewPair;
  text('manualCode',reviewPair?'For agent requests, verification codes stay in your vault. Complete any 2FA step privately.':
    'This authenticator key is unsupported for autofill. You’ll need to handle any code prompt yourself.');
  if(reviewPair)message('fillReview',taskNames[review.task]+' · '+ref(review)+' · Password only. One sign-in within 15 minutes of loading the approval.');
  text('fillOrigin',selected.origin);text('fillLogin',selected.username);
  $('fill').showModal();
}
$('pairFile').addEventListener('change',async()=>{
  const file=$('pairFile').files[0],id=selected?.id,at=epoch,generation=++pairVersion;
  pairing='';$('pairCheck').value='';$('shareCode').checked=false;
  show('fillOptions',false);message('fillError');message('fillStatus');$('fillSubmit').disabled=true;
  if(!file||!id)return;
  try{
    if(file.size>3000||!file.name.endsWith('.cvpair'))throw Error();
    const raw=await file.text();
    if(epoch!==at||pairVersion!==generation)return;
    const result=await ask('inspectPair',{pair:raw,id});
    if(epoch!==at||pairVersion!==generation||selected?.id!==id||!$('fill').open)return;
    pairing=raw;
    text('fillExpiry','Open the approval in Creator Access before '+new Date(result.expires*1000).toLocaleTimeString()+'. Stop the app to cancel earlier.');
    show('fillTotp',!reviewPair&&result.supportedCode);show('manualCode',selected.hasCode&&(!result.supportedCode||!!reviewPair));
    show('fillOptions');$('fillSubmit').disabled=false;
    $('pairCheck').focus();
  }catch{
    if(epoch===at&&pairVersion===generation)message('fillError','Use a current Creator Access request for this exact website. Check the hostname, including www.');
  }
});
$('fillForm').addEventListener('submit',async e=>{
  e.preventDefault();
  if(!pairing||busy||!selected||!unlocked||!$('fill').open||expired())return;
  const at=epoch,generation=pairVersion;
  $('fillSubmit').disabled=true;message('fillError');
  try{
    const stored=await transact();
    if(at!==epoch||generation!==pairVersion||!$('fill').open)return;
    if(!stored||stored.revision!==revision){await reload('Review the latest login before allowing a sign-in.');return}
    if(link&&(needsReview()||syncState==='waiting')){
      message('fillError','Review sync changes before allowing a sign-in.');return;
    }
    const review=reviewPair,scope=review&&await loginScope(selected);
    if(at!==epoch||generation!==pairVersion||!$('fill').open)return;
    if(review&&(!review.pairing||review.signal!=='login'||!scope||scope.account!==review.account||scope.platform!==review.platform))throw Error();
    const result=await ask('sealFill',{id:selected.id,pair:pairing,verifier:$('pairCheck').value,includeCode:!review&&$('shareCode').checked,duration:review?900:Number($('fillDuration').value)});
    if(at!==epoch||generation!==pairVersion||!$('fill').open)return;
    if(review){
      try{
        await verifyLocalAccount(scope);
        if(at!==epoch||generation!==pairVersion||!$('fill').open)return;
        // A race with decline or expiry cannot release the encrypted file.
        await reviewCall('prepared',review,scope.binding);
      }catch{
        if(at!==epoch||generation!==pairVersion)return;
        clearPair();$('pairFile').disabled=true;
        message('fillError','The decision could not be confirmed. No download was started. Check Requests before continuing.');
        return;
      }
      if(at!==epoch||generation!==pairVersion||!$('fill').open||document.hidden||expired())return;
      message('inboxCount');
    }
    download(result.ticket,'Creator-Access.cvfill');
    clearPair();
    if(review)$('pairFile').disabled=true;
    message('fillStatus','Open the encrypted .cvfill file in the same trusted app. Never paste it into chat.');
  }catch{
    if(at!==epoch||generation!==pairVersion)return;
    $('fillSubmit').disabled=false;
    message('fillError','Check the fingerprint on your trusted computer and make sure this request has not expired.');
  }
});
