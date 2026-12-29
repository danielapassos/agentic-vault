// Shared by the two offline workers. The parent UI never imports this file.
'use strict';
const subtle = crypto.subtle;
const utf = new TextEncoder();
const decode = new TextDecoder('utf-8',{fatal:true});
const random = n => crypto.getRandomValues(new Uint8Array(n));
const identifier = () => Array.from(random(16),x=>x.toString(16).padStart(2,'0')).join('');
const asText = bytes => {
  let s='';
  for (let i=0;i<bytes.length;i+=8192) s+=String.fromCharCode(...bytes.subarray(i,i+8192));
  return btoa(s);
};
const fromText = s => {
  if(typeof s!=='string'||s.length>2800000||s.length%4) throw Error();
  const raw=atob(s);
  if(btoa(raw)!==s) throw Error();
  return Uint8Array.from(raw,c=>c.charCodeAt(0));
};
async function totp(keyBytes, seconds) {
  const k = await subtle.importKey('raw',keyBytes,{name:'HMAC',hash:'SHA-1'},false,['sign']);
  const counter = new DataView(new ArrayBuffer(8));
  counter.setBigUint64(0, BigInt(Math.floor(seconds/30)));
  const mac = new DataView(await subtle.sign('HMAC',k,counter));
  const bits = mac.getUint32(mac.getUint8(mac.byteLength-1) & 15) & 0x7fffffff;
  return (bits%1000000).toString().padStart(6,'0');
}
const b32='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function readSeed(input) {
  const src=input.replace(/[\s-]/g,'').toUpperCase();
  const s=src.replace(/=+$/,'');
  if(!/^[A-Z2-7]{16,128}$/.test(s)||![0,2,4,5,7].includes(s.length%8)||
    (src!==s && (src.length%8 || src.length-s.length>6))) throw Error();
  let value=0,bits=0;
  const buf=[];
  for(const ch of s){
    value=(value<<5)|b32.indexOf(ch);bits+=5;
    if(bits>=8){bits-=8;buf.push((value>>>bits)&255)}
  }
  if(bits && (value & ((1<<bits)-1))) throw Error();
  return Uint8Array.from(buf);
}
function randomPassword() {
  const chars='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-!@%+_=?';
  let s='';
  while(s.length<24){
    const n=random(1)[0];
    if(n<256-(256%chars.length)) s+=chars[n%chars.length];
  }
  return s;
}
