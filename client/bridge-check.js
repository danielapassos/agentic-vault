// Practice is a different worker. It has no vault state, receipt or network path.
// Use the same sender as an owner pairing, with an immutable fictional record.
'use strict';
const studioItem=Object.freeze({origin:'https://studio.example',username:'sample@example.invalid',
  password:'Fictional-only-42!',seed:''});
const demoOpts=Object.freeze({op:'sealFill',duration:900,includeCode:false});
function urlBytes(value){
  const standard=value.replaceAll('-','+').replaceAll('_','/');
  return fromText(standard.padEnd(Math.ceil(value.length/4)*4,'='));
}
async function sampleDelivery(){
  const kp=await subtle.generateKey({name:'RSA-OAEP',hash:'SHA-256',modulusLength:3072,
    publicExponent:new Uint8Array([1,0,1])},false,['wrapKey','unwrapKey']);
  const expires=Math.floor(Date.now()/1000)+900;
  const pair=JSON.stringify({format:'creator-pair/v1',origin:studioItem.origin,expires,
    challenge:identifier()+identifier(),public_key:asText(new Uint8Array(await subtle.exportKey('spki',kp.publicKey)))});
  const {binding}=await checkPair(studioItem,pair);
  const request={...demoOpts,pair,verifier:binding.slice(0,12)};
  const {ticket}=await prepareFill(studioItem,request);
  async function refuses(action){
    try{await action()}catch{return true}
    return false;
  }
  const wrongOrigin=await refuses(()=>prepareFill({...studioItem,origin:'https://www.tiktok.com'},request));
  const expired=await refuses(()=>checkPair(studioItem,JSON.stringify({...JSON.parse(pair),expires:1})));
  const [header,wrapped,iv,body,tag]=ticket.split('.');
  const key=await subtle.unwrapKey('raw',urlBytes(wrapped),kp.privateKey,{name:'RSA-OAEP'},
    {name:'AES-GCM'},false,['decrypt']);
  const content=new Uint8Array([...urlBytes(body),...urlBytes(tag)]);
  const read=bytes=>subtle.decrypt({name:'AES-GCM',iv:urlBytes(iv),additionalData:utf.encode(header)},key,bytes);
  const changed=content.slice();changed[changed.length-1]^=1;
  const tamper=await refuses(()=>read(changed));
  let available=true;
  async function consume(){
    if(!available||Date.now()/1000>=expires)throw Error();
    available=false;
    const bytes=new Uint8Array(await read(content));
    try{
      const row=JSON.parse(decode.decode(bytes));
      if(row.format!=='creator-fill/v1'||row.binding!==binding||row.expires!==expires||row.duration!==900||
        row.origin!==studioItem.origin||row.username!==studioItem.username||row.password!==studioItem.password||
        row.seed!=='')throw Error();
    }finally{bytes.fill(0)}
  }
  await consume();
  const repeat=await refuses(consume);
  if(!wrongOrigin||!expired||!tamper||!repeat)throw Error();
  return {checked:true};
}
self.onmessage=async({data})=>{
  self.onmessage=null;
  try{
    if(data==='loopback'){self.postMessage(await sampleDelivery());return}
    if(!data||Object.keys(data).sort().join()!=='pair,verifier')throw Error();
    const {expires}=await checkPair(studioItem,data.pair);
    const {ticket}=await prepareFill(studioItem,{...demoOpts,pair:data.pair,verifier:data.verifier});
    self.postMessage({ticket,expires});
  }catch{self.postMessage({failed:true})}
};
