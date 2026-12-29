// This endpoint sees a v1 AES-GCM file envelope, never a decryption key.
// The revision is only a compare-and-swap token. It is not an access grant.
const vaultBytes=1800016;
const wrongShape=()=>json({error:'invalid'},400);
function encodeLarge(value){
  const b=new Uint8Array(value);
  let ascii='';
  for(let i=0;i<b.length;i+=8192)ascii+=String.fromCharCode(...b.subarray(i,i+8192));
  return btoa(ascii);
}
function decodeEnvelope(file){
  if(typeof file!=='string'||file.length>2400256)throw Error();
  const obj=JSON.parse(file);
  if(!exact(obj,['format','salt','iv','data'])||obj.format!=='creator-vault/v1'||
    typeof obj.salt!=='string'||obj.salt.length!==24||typeof obj.iv!=='string'||obj.iv.length!==16||
    typeof obj.data!=='string'||obj.data.length>2400024)throw Error();
  const salt=dec(obj.salt),iv=dec(obj.iv),data=dec(obj.data);
  if(salt.length!==16||iv.length!==12||data.length<16||data.length>vaultBytes||
     encodeLarge(salt)!==obj.salt||encodeLarge(iv)!==obj.iv||encodeLarge(data)!==obj.data)throw Error();
  return {salt:obj.salt,nonce:obj.iv,ciphertext:data};
}
const envelopeFor=row=>JSON.stringify({format:'creator-vault/v1',salt:row.salt,iv:row.nonce,data:encodeLarge(row.ciphertext)});
async function handleSync(request,url,db){
  const h=request.headers,id=h.get('oai-authenticated-user-id');
  if(!id||!id.trim()||id.length>256||request.method!=='POST'||url.search||
    h.get('origin')!==url.origin||h.get('x-creator-sync')!=='1'||
    (h.get('sec-fetch-site')&&h.get('sec-fetch-site')!=='same-origin'))return unavailable();
  if(!/^application\/json(?:\s*;|$)/i.test(h.get('content-type')||'')||
    Number(h.get('content-length'))>2410000)return wrongShape();
  let body;
  try{
    const raw=await request.text();
    if(raw.length>2410000)return wrongShape();
    body=JSON.parse(raw);
  }catch{return wrongShape()}
  if(!validObj(body)||!['exists','read','put','remove'].includes(body.op)||
    !exact(body,body.op==='put'?['op','base','file']:['op','base'])||
    (body.base!==null&&!validId(body.base)))return wrongShape();
  const owner=await hash('creator-vault-sync-v1:'+id);
  const query=(sql,...args)=>db.prepare(sql).bind(...args);
  const current=()=>query('SELECT revision,modified,salt,nonce,ciphertext FROM vault_copies WHERE owner=?',owner).first();
  const conflict=()=>json({error:'conflict'},409);
  if(body.op==='exists'){
    if(body.base!==null)return wrongShape();
    const found=await query('SELECT 1 AS available FROM vault_copies WHERE owner=?',owner).first();
    return json({available:!!found});
  }
  if(body.op==='read'){
    const head=await query('SELECT revision,modified FROM vault_copies WHERE owner=?',owner).first();
    if(!head)return json({missing:true});
    if(head.revision===body.base)return json(head);
    const row=await current();
    return row?json({revision:row.revision,modified:row.modified,file:envelopeFor(row)}):json({missing:true});
  }
  if(body.op==='remove'){
    if(body.base===null)return wrongShape();
    const removed=await query('DELETE FROM vault_copies WHERE owner=? AND revision=?',owner,body.base).run();
    return removed.meta.changes?json({removed:true}):conflict();
  }
  let value;
  try{value=decodeEnvelope(body.file)}catch{return wrongShape()}
  const {salt,nonce,ciphertext}=value;
  const revision=randomId(),modified=Date.now();
  const update=body.base===null?
    query('INSERT INTO vault_copies(owner,revision,salt,nonce,ciphertext,modified) VALUES(?,?,?,?,?,?) ON CONFLICT(owner) DO NOTHING',
      owner,revision,salt,nonce,ciphertext,modified):
    query('UPDATE vault_copies SET revision=?,nonce=?,ciphertext=?,modified=? WHERE owner=? AND revision=? AND salt=? AND nonce<>?',
      revision,nonce,ciphertext,modified,owner,body.base,salt,nonce);
  const wrote=await update.run();
  if(wrote.meta.changes)return json({revision,modified});
  // An acknowledgement can be lost after commit. A byte-identical resubmission
  // returns the original receipt, even on first upload. Never force a write.
  const found=await current();
  if(found&&found.salt===salt&&found.nonce===nonce&&encodeLarge(found.ciphertext)===encodeLarge(ciphertext)){
    return json({revision:found.revision,modified:found.modified});
  }
  return found?conflict():json({missing:true},409);
}
