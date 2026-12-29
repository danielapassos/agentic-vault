// Only a vault-encrypted channel box leaves the worker for the owner page.
// A manual form can reopen locally. Neither keys nor codes go to sync or chat.
function codeBinding(item,m){
  if(!item?.password||item.id!==m.id||item.origin!==m.origin||!['saved','manual'].includes(m.codeMode)||
    !['creator','trends','threads_reader'].includes(m.task)||typeof m.run!=='string'||!/^[0-9a-f]{32}$/.test(m.run)||
    typeof m.host!=='string'||!/^[0-9a-f]{24}$/.test(m.host)||!Number.isSafeInteger(m.until)||
    m.until<=Date.now()||m.until>Date.now()+900000)throw Error();
  return utf.encode(JSON.stringify(['creator-authenticator/keys/v1',item.id,item.username,m.origin,m.host,m.task,m.run,m.until,m.codeMode]));
}
async function verifyOnce(item,m,vaultKey){
  const {challenge,end,packet}=m;
  if(typeof challenge!=='string'||!/^[0-9a-f]{32}$/.test(challenge)||!Number.isSafeInteger(end)||end>m.until||
     end<=Date.now()||end>Date.now()+93000||typeof packet!=='string'||packet.length>1024||
     typeof m.box!=='string'||m.box.length>150)throw Error();
  const box=fromText(m.box),cipher=fromText(packet);
  if(box.length!==92||cipher.length<128)throw Error();
  const keys=new Uint8Array(await subtle.decrypt({name:'AES-GCM',iv:box.subarray(0,12),additionalData:codeBinding(item,m)},vaultKey,box.subarray(12)));
  try{
    const ask=await subtle.importKey('raw',keys.subarray(0,32),'AES-GCM',false,['decrypt']);
    const clear=await subtle.decrypt({name:'AES-GCM',iv:cipher.subarray(0,12),
      additionalData:utf.encode('creator-authenticator/request/v1')},ask,cipher.subarray(12));
    const scope={run:m.run,host:m.host,mode:m.codeMode,challenge,end};
    const body=JSON.parse(decode.decode(clear));
    if(!body||Object.keys(body).length!==5||!Object.entries(scope).every(([k,v])=>body[k]===v)||
       end<=Date.now()||key!==vaultKey||deadline<=Date.now())throw Error();
    if(m.op==='inspectVerification')return {verified:true};
    if(m.op!=='answerVerification'||(m.codeMode==='saved'&&Object.hasOwn(m,'value')))throw Error();
    const now=Math.floor(Date.now()/1000),step=Math.floor(now/30);
    if(now%30>=18||end<=Date.now()+4000)throw Error();
    let value;
    if(m.codeMode==='saved'){
      const seed=readSeed(item.seed);
      try{
        if(seed.byteLength<16||!/^[A-Z2-7]{16,128}$/.test(item.seed))throw Error();
        value=await totp(seed,now);
      }finally{seed.fill(0)}
    }else{
      if(typeof m.value!=='string'||!/^\d{6}$/.test(m.value))throw Error();
      value=m.value;
    }
    const reply=await subtle.importKey('raw',keys.subarray(32),'AES-GCM',false,['encrypt']);
    const nonce=random(12),data=utf.encode(JSON.stringify({...scope,step,value}));
    try{
      const sealed=await subtle.encrypt({name:'AES-GCM',iv:nonce,
        additionalData:utf.encode('creator-authenticator/answer/v1')},reply,data);
      if(key!==vaultKey||deadline<=Date.now()||end<=Date.now()||Math.floor(Date.now()/30000)!==step)throw Error();
      return {packet:asText(new Uint8Array([...nonce,...new Uint8Array(sealed)]))};
    }finally{data.fill(0)}
  }finally{keys.fill(0)}
}
