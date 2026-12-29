// Only the dedicated owner worker handles unsealed material. Standard JWE
// compact serialization with an ephemeral recipient key from the private host.
const supportedOrigins=['instagram.com','threads.com','tiktok.com'].flatMap(host=>['https://'+host,'https://www.'+host]).concat('https://studio.example');
const base64url=bytes=>asText(new Uint8Array(bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
async function checkPair(item,raw,standby=false){
  if(typeof raw!=='string'||raw.length>3000||!item?.username||!item?.password||!supportedOrigins.includes(item.origin))throw Error();
  const p=JSON.parse(raw);
  const now=Math.floor(Date.now()/1000);
  const fields=standby?'allow_code,challenge,expires,format,origin,public_key,task':'challenge,expires,format,origin,public_key';
  const oneCode=standby&&p.format==='creator-standby/v2'&&p.allow_code===true;
  if(Object.keys(p).sort().join()!==fields||(!oneCode&&p.format!==(standby?'creator-standby/v1':'creator-pair/v1'))||
    (standby&&(typeof p.allow_code!=='boolean'||!['creator','trends','threads_reader'].includes(p.task)||p.origin==='https://studio.example'))||
    p.origin!==item.origin||typeof p.challenge!=='string'||!/^[0-9a-f]{64}$/.test(p.challenge)||
    !Number.isSafeInteger(p.expires)||p.expires<=now||p.expires>now+910||
    typeof p.public_key!=='string'||p.public_key.length>1000)throw Error();
  const recipient=await subtle.importKey('spki',fromText(p.public_key),
    {name:'RSA-OAEP',hash:'SHA-256'},false,['wrapKey']);
  const algorithm=recipient.algorithm;
  if(algorithm.modulusLength!==3072||asText(algorithm.publicExponent)!=='AQAB')throw Error();
  const binding=Array.from(new Uint8Array(await subtle.digest('SHA-256',utf.encode(raw))),x=>x.toString(16).padStart(2,'0')).join('');
  return {recipient,binding,expires:p.expires,task:p.task,allowCode:p.allow_code&&!oneCode,oneCode};
}
async function prepareFill(item,m,vaultKey){
  const standby=['inspectStandby','sealStandby'].includes(m.op);
  const {recipient,binding,expires,task,allowCode,oneCode}=await checkPair(item,m.pair,standby);
  if(standby&&(m.host!==binding.slice(0,24)||m.task!==task||m.origin!==item.origin))throw Error();
  const setup=item.seed?readSeed(item.seed):null;
  const supportedCode=!!setup&&setup.byteLength>=16&&/^[A-Z2-7]{16,128}$/.test(item.seed);
  setup?.fill(0);
  if(m.op==='inspectStandby')return {expires,origin:item.origin,supportedCode:allowCode&&supportedCode,
    ...(oneCode?{oneCode:true,savedCode:supportedCode}:{})};
  if(m.op==='inspectPair')return {expires,origin:item.origin,supportedCode};
  if(standby){
    if(m.op!=='sealStandby'||typeof m.run!=='string'||!/^[a-f0-9]{32}$/.test(m.run)||
      !Number.isSafeInteger(m.until)||m.until<=Date.now()||m.until>Date.now()+28800000||
      typeof m.includeCode!=='boolean'||(m.includeCode&&(!allowCode||!supportedCode)))throw Error();
  }else if(m.op!=='sealFill'||typeof m.verifier!=='string'||m.verifier.trim().toLowerCase().replace(/[\s-]/g,'')!==binding.slice(0,12)||
     ![900,28800].includes(m.duration)||typeof m.includeCode!=='boolean'||(m.includeCode&&!supportedCode))throw Error();
  const header=base64url(utf.encode(JSON.stringify({alg:'RSA-OAEP-256',enc:'A256GCM',typ:'cv-fill+jwe'})));
  const key=await subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt']);
  const wrapped=await subtle.wrapKey('raw',key,recipient,{name:'RSA-OAEP'});
  const iv=random(12);
  const envelope=standby?{format:'creator-standby-fill/v1',run:m.run,expires:m.until}:
    {format:'creator-fill/v1',expires,duration:m.duration};
  let box;
  if(Object.hasOwn(m,'codeMode')){
    if(!standby||!oneCode||m.includeCode||!vaultKey||!['manual','saved'].includes(m.codeMode)||
       (m.codeMode==='saved'&&!supportedCode)||m.until>Date.now()+900000)throw Error();
    const raw=random(64),nonce=random(12);
    try{
      const aad=codeBinding(item,m);
      const wrapped=await subtle.encrypt({name:'AES-GCM',iv:nonce,additionalData:aad},vaultKey,raw);
      box=asText(new Uint8Array([...nonce,...new Uint8Array(wrapped)]));
      envelope.format='creator-standby-fill/v2';
      envelope.authenticator={mode:m.codeMode,ask:asText(raw.subarray(0,32)),reply:asText(raw.subarray(32))};
    }finally{raw.fill(0)}
  }
  const content=utf.encode(JSON.stringify({...envelope,binding,origin:item.origin,
    username:item.username,password:item.password,seed:m.includeCode?item.seed:''}));
  try{
    const sealed=new Uint8Array(await subtle.encrypt({name:'AES-GCM',iv,additionalData:utf.encode(header),tagLength:128},key,content));
    if(expires<=Date.now()/1000)throw Error();
    return {...(box?{box}:{}),ticket:[header,base64url(wrapped),base64url(iv),base64url(sealed.subarray(0,-16)),base64url(sealed.subarray(-16))].join('.')};
  }finally{content.fill(0)}
}
