// Shared byte encoding for the card, the authenticated vault and Worker.
// A launch link conveys only public data. It never conveys a decision.
export const cardB64=data=>btoa(String.fromCharCode(...new Uint8Array(data))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
export const cardBytes=str=>Uint8Array.from(atob(str.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
export const cardKeyValid=value=>typeof value==='string'&&/^B[A-Za-z0-9_-]{86}$/.test(value)&&
  cardBytes(value)[0]===4&&cardB64(cardBytes(value))===value;
export const cardAlgorithm={name:'ECDSA',namedCurve:'P-256'};
export const cardVerify={name:'ECDSA',hash:'SHA-256'};
export const cardEncode=a=>new TextEncoder().encode(JSON.stringify(a));
export const cardCode=async(r,key)=>{
 const bytes=await crypto.subtle.digest('SHA-256',cardEncode(['creator-chat-link/v1',r.id,r.task,r.platform,r.signal,r.expires,key]));
 return Array.from(new Uint8Array(bytes,0,6),n=>n.toString(16).padStart(2,'0')).join('').toUpperCase();
};
export const cardMessage=(r,nonce,until,action)=>cardEncode([
 'creator-chat-choice/v1',r.id,r.task,r.platform,r.signal,r.expires,nonce,until,action
]);
