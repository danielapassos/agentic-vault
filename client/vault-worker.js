// Owner vault. The page persists only a sealed v1 file and public unlock parameters.
const FORMAT='creator-vault/v1';
const rounds=600000;
const header=utf.encode('creator-vault/v1|PBKDF2-SHA256|600000|AES-256-GCM');
const MAX_AGE=5*60*1000;
let items=[],key=null,salt=null,deadline=0;
const fields=['id','label','username','password','seed','origin','tasks'];
const safeText=(v,m)=>typeof v==='string' && v.length<=m && !/[\u0000-\u001F\u007F\u202A-\u202E\u2066-\u2069]/.test(v);
function validate(x){
  if(!x||typeof x!=='object'||Object.keys(x).length!==fields.length||
     !fields.every(f=>Object.hasOwn(x,f))||!safeText(x.id,32)||!/^[a-f0-9]{32}$/.test(x.id)||
     !safeText(x.label,90)|| !x.label.trim()|| !safeText(x.username,180)||
     !safeText(x.password,512)|| !safeText(x.seed,200)||(!x.password&&!x.seed)) throw Error();
  if(x.seed) readSeed(x.seed).fill(0);
  if(!safeText(x.origin,260)||!Array.isArray(x.tasks)||x.tasks.length>2||
    !x.tasks.every(s=>['creator','trends'].includes(s))||new Set(x.tasks).size!==x.tasks.length)throw Error();
  if(x.origin){
    const u=new URL(x.origin);
    if(u.protocol!=='https:'||x.origin!==u.origin||!u.hostname||u.hostname.endsWith('.'))throw Error();
  }else if(x.tasks.length)throw Error();
}
async function derive(pass,bytes){
  if(typeof pass!=='string'||pass.trim().length<15||pass.length>512) throw Error();
  const encoded=utf.encode(pass);
  try{
    const p=await subtle.importKey('raw',encoded,'PBKDF2',false,['deriveKey']);
    return await subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:bytes,iterations:rounds},p,
      {name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  }finally{encoded.fill(0)}
}
async function seal(records,secret,bytes){
  if(records.length>300) throw Error();
  const iv=random(12);
  const plain=utf.encode(JSON.stringify({items:records}));
  if(plain.length>1800000) throw Error();
  try{
    const ciphertext=await subtle.encrypt({name:'AES-GCM',iv,additionalData:header,tagLength:128},secret,plain);
    return JSON.stringify({format:FORMAT,salt:asText(bytes),iv:asText(iv),data:asText(new Uint8Array(ciphertext))});
  }finally{plain.fill(0)}
}
function lock(){
  key=null;items=[];salt=null;deadline=0;
}
function bump(){deadline=Date.now()+MAX_AGE}
const metadata=()=>({items:items.map(({id,label,username,password,seed,origin})=>({id,label,username,origin,hasPassword:!!password,hasCode:!!seed})),deadline});
async function decryptFile(file,pass,existing=false){
  if(typeof file!=='string'||file.length>2800000) throw Error();
  const env=JSON.parse(file);
  if(env.format!==FORMAT || Object.keys(env).sort().join()!=='data,format,iv,salt') throw Error();
  const bytes=fromText(env.salt),iv=fromText(env.iv),cipher=fromText(env.data);
  if(bytes.length!==16||iv.length!==12||cipher.length<16||cipher.length>1800016) throw Error();
  if(existing&&(!key||!salt||env.salt!==asText(salt)))throw Error();
  const secret=existing?key:await derive(pass,bytes);
  const plain=await subtle.decrypt({name:'AES-GCM',iv,additionalData:header,tagLength:128},secret,cipher);
  try{
    const records=JSON.parse(decode.decode(plain)).items;
    if(!Array.isArray(records)||records.length>300) throw Error();
    records.forEach(validate);
    if(new Set(records.map(i=>i.id)).size!==records.length) throw Error();
    return {records,secret,bytes};
  }finally{new Uint8Array(plain).fill(0)}
}

// Accept only the profile the UI actually generates. A recovery code, a
// six-digit value and an OTP input requiring different parameters must fail.
function setupKey(value){
  let key=value.trim();
  if(!key)return '';
  if(/^otpauth:/i.test(key)){
    const url=new URL(key);
    if(url.protocol!=='otpauth:'||url.host!=='totp'||url.username||url.password||url.hash)throw Error();
    const params=new Map();
    for(const [raw,val] of url.searchParams){
      const name=raw.toLowerCase();
      if(params.has(name)||!['secret','issuer','algorithm','digits','period'].includes(name))throw Error();
      params.set(name,val);
    }
    if((params.get('algorithm')??'SHA1').toUpperCase()!=='SHA1'||
      (params.get('digits')??'6')!=='6'||(params.get('period')??'30')!=='30')throw Error();
    key=params.get('secret')||'';
  }
  const compact=key.replace(/[\s-]/g,'').toUpperCase();
  if(/^\d+=*$/.test(compact))throw Error();
  readSeed(compact).fill(0);
  return compact.replace(/=+$/,'');
}
function prepare(input){
  const current=items.find(i=>i.id===input.id);
  if(input.id&&!current)throw Error();
  let seed;
  try{
    seed=input.clearCode?'':(setupKey(input.seed)||current?.seed||'');
  }catch{return {invalid:'seed'}}
  const record={id:current?.id||identifier(),label:input.label.trim(),username:input.username.trim(),
    origin:input.origin,tasks:current?.origin===input.origin?current.tasks:[],
    password:input.clearPassword?'':(input.password||current?.password||''),seed};
  if(!record.password&&!record.seed)return {invalid:'empty'};
  if(!current&&items.length>=300)return {invalid:'capacity'};
  try{validate(record)}catch{return {invalid:'record'}}
  return {record};
}
async function update(records,selected){
  const file=await seal(records,key,salt);
  items=records;
  return {...metadata(),file,selected};
}
// Drafts never enter the v1 vault, its export, or its sync stream. Authenticate
// their purpose, random handle, revision, and expiry independently of that file.
const draftHeader=({id,version,expires})=>{
  const uuid=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
  if(!uuid.test(id)||!uuid.test(version)||!Number.isSafeInteger(expires)||
    expires<=Date.now()||expires>Date.now()+3600000)throw Error();
  return utf.encode('creator-vault/local-draft/v1|'+id+'|'+version+'|'+expires);
};
function validDraft(d){
  if(!d||Object.keys(d).length!==11||!safeText(d.target,32)||
    (d.target&&!/^[a-f0-9]{32}$/.test(d.target))||
    !safeText(d.label,90)||!safeText(d.website,500)||!safeText(d.username,180)||
    typeof d.password!=='string'||d.password.length>512||
    typeof d.seed!=='string'||d.seed.length>2048||
    !['codeOnly','showKey','choose','clearCode','clearPassword'].every(f=>typeof d[f]==='boolean'))throw Error();
}
async function originalEntry(d){
  if(!d.target)return '';
  const original=items.find(item=>item.id===d.target);
  if(!original)return null;
  const buf=utf.encode(JSON.stringify(original));
  try{return asText(new Uint8Array(await subtle.digest('SHA-256',buf)))}finally{buf.fill(0)}
}
async function sealDraft(d,meta){
  validDraft(d);
  const original=await originalEntry(d);
  if(original===null)throw Error();
  const iv=random(12),plain=utf.encode(JSON.stringify({d,original}));
  try{
    const data=await subtle.encrypt({name:'AES-GCM',iv,additionalData:draftHeader(meta)},key,plain);
    return {iv:asText(iv),data:asText(new Uint8Array(data))};
  }finally{plain.fill(0)}
}
async function readDraft(meta){
  if(typeof meta.data!=='string'||meta.data.length>36000||meta.iv?.length!==16)throw Error();
  const plain=await subtle.decrypt({name:'AES-GCM',iv:fromText(meta.iv),additionalData:draftHeader(meta)},key,fromText(meta.data));
  try{
    const {d,original}=JSON.parse(decode.decode(plain));
    validDraft(d);
    return {draft:d,changed:original!==await originalEntry(d)};
  }finally{new Uint8Array(plain).fill(0)}
}
// Preserve the separate-password check without keeping the passphrase
// after setup. Use a fresh, short-lived authenticated message for this save.
async function samePassphrase(value){
  if(!value||value.trim().length<15)return false;
  const candidate=await derive(value,salt);
  const iv=random(12),additionalData=utf.encode('creator-vault/pass-check/v1');
  const probe=await subtle.encrypt({name:'AES-GCM',iv,additionalData},key,new Uint8Array());
  try{
    await subtle.decrypt({name:'AES-GCM',iv,additionalData},candidate,probe);
    return true;
  }catch(e){if(e.name==='OperationError')return false;throw e}
}
async function run(m){
  if(key&&Date.now()>=deadline){lock();return {locked:true}}
  switch(m.op){
    case 'generate':return {value:randomPassword()};
    case 'validate':return {invalid:prepare(m.input).invalid||null};
    case 'open':
      if(key)throw Error();
      {
        const data=await decryptFile(m.file,m.pass);
        items=data.records;key=data.secret;salt=data.bytes;bump();
        return metadata();
      }
    case 'initialize':{
      if(key||items.length)throw Error();
      const bytes=random(16),fresh=await derive(m.pass,bytes);
      key=fresh;salt=bytes;bump();
      try{return await update([],null)}catch(e){lock();throw e}
    }
    case 'create':{
      if(key)throw Error();
      const {record,invalid}=prepare(m.input);
      if(invalid)return {invalid};
      const bytes=random(16),fresh=await derive(m.pass,bytes);
      key=fresh;salt=bytes;bump();
      try{return await update([record],record.id)}catch(e){lock();throw e}
    }
  }
  if(!key)return {locked:true};
  if(!['code','refresh','sealDraft','readDraft','qrSeed','inspectVerification','answerVerification'].includes(m.op))bump();
  const entry=items.find(i=>i.id===m.id);
  switch(m.op){
    case 'sealDraft':return sealDraft(m.draft,m.meta);
    case 'readDraft':return readDraft(m.meta);
    case 'qrSeed':{
      if(typeof m.value!=='string'||m.value.length>2048||!/^otpauth:\/\/totp\//i.test(m.value))throw Error();
      const seed=setupKey(m.value);
      if(!seed)throw Error();
      return {seed};
    }
    case 'sendDeviceCopy':{
      // A separate permanent copy always needs fresh owner verification. Never
      // forward the vault passphrase, a setup key or other entries to the writer.
      if(!(m.port instanceof MessagePort)||m.consent!==true||!entry?.password||!entry.username||
        entry.origin!==m.origin||entry.username!==m.username||!supportedOrigins.includes(entry.origin)||
        !safeText(m.filePass,512)||m.filePass.trim().length<20||m.filePass.trim()!==m.filePass||
        m.filePass.toLowerCase()==='studio practice file 2026'||!safeText(m.pass,512)||m.pass.trim()===m.filePass||
        !await samePassphrase(m.pass)||items.some(i=>i.password.trim()===m.filePass||
          i.seed&&i.seed===m.filePass.toUpperCase().replace(/[\s=-]/g,''))||
        !key||Date.now()>=deadline)throw Error();
      m.port.postMessage({origin:entry.origin,username:entry.username,password:entry.password,filePass:m.filePass});
      m.port.close();
      return {sent:true};
    }
    case 'inspectStandby':case 'sealStandby':
    case 'inspectPair':case 'sealFill':return prepareFill(entry,m,key);
    case 'inspectVerification':case 'answerVerification':return verifyOnce(entry,m,key);
    case 'touch':return {deadline};
    case 'refresh':{
      const {records}=await decryptFile(m.file,null,true);
      items=records;
      return metadata();
    }
    case 'password':
      if(!entry?.password)throw Error();
      return {value:entry.password};
    case 'code':{
      if(!entry?.seed)throw Error();
      const now=Math.floor(Date.now()/1000);
      const bytes=readSeed(entry.seed);
      try{
        return {value:await totp(bytes,now),expires:(now-now%30+30)*1000};
      }finally{bytes.fill(0)}
    }
    case 'verifyBackup':{
      const {records}=await decryptFile(m.file,m.pass);
      return {matches:JSON.stringify(records)===JSON.stringify(items)};
    }
    case 'convert':
    case 'backup':{
      if(m.op==='convert'&&items.some(entry=>entry.password===m.pass))return {reused:true};
      const bytes=random(16);
      return {file:await seal(items,await derive(m.pass,bytes),bytes)};
    }
    case 'stageSave':
    case 'save':{
      const {record,invalid}=prepare(m.input);
      if(invalid)return {invalid};
      if(await samePassphrase(m.input.password))return {invalid:'reused'};
      const updated=m.input.id?items.map(x=>x.id===record.id?record:x):[record,...items];
      if(m.op==='stageSave')return {file:await seal(updated,key,salt),selected:record.id};
      return update(updated,record.id);
    }
    case 'delete':
      if(!entry)throw Error();
      return update(items.filter(x=>x!==entry));
    default:throw Error();
  }
}
let work=Promise.resolve();
self.onmessage=({data:m})=>{
  work=work.then(async()=>{
    try{postMessage({seq:m.seq,result:await run(m)})}
    catch{postMessage({seq:m.seq,error:true})}
  });
};
setInterval(()=>{
  if(key&&Date.now()>=deadline){lock();postMessage({autoLock:true})}
},1000);
