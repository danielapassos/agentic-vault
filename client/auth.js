// Unlock an encrypted, site-specific signing key. Only the public key, encrypted
// private key and one-use proofs go to the desk. This is unrelated to any social login.
async function proof(data,password){
 if(typeof password!=='string'||password.trim().length<15||password.length>256)throw Error();
 const utf=new TextEncoder(),subtle=crypto.subtle;
 const enc=a=>btoa(String.fromCharCode(...new Uint8Array(a)));
 const dec=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
 const random=n=>crypto.getRandomValues(new Uint8Array(n));
 const salt=data.setup?random(16):dec(data.salt),iv=data.setup?random(12):dec(data.iv);
 const material=utf.encode(password);
 const base=await subtle.importKey('raw',material,'PBKDF2',false,['deriveKey']);material.fill(0);
 const wrap=await subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:600000},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
 const params={name:'AES-GCM',iv,additionalData:utf.encode('Creator desk signing key v1')};
 const alg={name:'ECDSA',namedCurve:'P-256'};
 let key;
 const answer={nonce:data.nonce};
 if(data.setup){
   const pair=await subtle.generateKey(alg,true,['sign','verify']);
   const pk=new Uint8Array(await subtle.exportKey('pkcs8',pair.privateKey));
   try{
    answer.wrapped=enc(await subtle.encrypt(params,wrap,pk));
   }finally{pk.fill(0)}
   answer.pub=enc(await subtle.exportKey('spki',pair.publicKey));
   answer.salt=enc(salt);answer.iv=enc(iv);key=pair.privateKey;
 }else{
   const raw=new Uint8Array(await subtle.decrypt(params,wrap,dec(data.wrapped)));
   try{key=await subtle.importKey('pkcs8',raw,alg,false,['sign'])}finally{raw.fill(0)}
 }
 answer.signature=enc(await subtle.sign({name:'ECDSA',hash:'SHA-256'},key,utf.encode('creator-access|v1|'+data.nonce)));
 return answer;
}
