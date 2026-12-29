// The host signs a constrained status message with its P-256 device key.
// Pin the fingerprint shown in the operator's terminal before trusting any
// ephemeral pairing key. The Site and the owner client both verify the proof.
const linkStates=['link_only','available','waiting','busy','review','offline'];
const linkTasks=['creator','trends','threads_reader'];
const linkPlatforms=['instagram','threads','tiktok'];
const linkHex=(x,n)=>typeof x==='string'&&x.length===n&&/^[a-f0-9]+$/.test(x);
const linkBytes=s=>Uint8Array.from(s.match(/../g),v=>parseInt(v,16));
const linkMaterial=(k,task,platform)=>JSON.stringify(['creator-link/v1',k,task,platform]);
async function linkDigest(k,task,platform){
 const data=new TextEncoder().encode(linkMaterial(k,task,platform));
 const digest=await crypto.subtle.digest('SHA-256',data);
 return Array.from(new Uint8Array(digest,0,16),v=>v.toString(16).padStart(2,'0')).join('');
}
async function verifyLinkProof(row){
 if(!row||!linkHex(row.key,130)||!row.key.startsWith('04')||!linkHex(row.signature,128)||
    !linkTasks.includes(row.task)||!linkPlatforms.includes(row.platform)||
    (row.task==='threads_reader'&&row.platform!=='threads')||
    !Number.isSafeInteger(row.stamp)||!linkStates.includes(row.state)||
    (row.state==='waiting'?!linkHex(row.slot,24):row.slot!==null))return false;
 try{
   if(await linkDigest(row.key,row.task,row.platform)!==row.device)return false;
   const publicKey=await crypto.subtle.importKey('raw',linkBytes(row.key),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
   const message=JSON.stringify(['creator-presence/v1',row.device,row.stamp,row.state,row.slot]);
   return await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},publicKey,linkBytes(row.signature),new TextEncoder().encode(message));
 }catch{return false}
}
