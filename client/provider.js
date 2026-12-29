// Fictional relying party. All test credentials cross a private worker port.
// It has no browser profile, outbound web adapter or configurable target.
let server, login, seed, scope, proof=null, checked=false, enrolled=false, last=-1;
const sessions=new Map(), receipts=new Map();
async function hash(bytes){return new Uint8Array(await subtle.digest('SHA-256',bytes))}
const allowed=task=>['creator','trends'].includes(task);
async function dispatch(m){
 if(m.type==='register'&&!enrolled){
   login=await hash(m.password);seed=m.seed;enrolled=true;scope=m.scope;
   return {registered:true};
 }
 if(!enrolled) throw Error();
 if(m.type==='clear'){sessions.clear();proof=null;return {cleared:true}}
 if(m.type==='end'){sessions.delete(m.task);proof=null;return {cleared:true}}
 if(m.type==='receipt')return {receipt:receipts.get(m.id)||'unknown'};
 if(m.type==='prepare'){
   if(!allowed(m.task)||receipts.has(m.id))throw Error();
   const now=Date.now();
   if(m.mode==='disconnect')return {offline:true};
   if(['fresh','lost','wrong','step'].includes(m.mode))sessions.delete(m.task);
   const validSession=(sessions.get(m.task)||0)>now;
   const route=validSession?'session':m.mode==='step'?'device':'totp';
   proof={...scope,id:m.id,task:m.task,issued:now,expires:now+120000,
     account:m.mode==='wrong'?'different':scope.account,mode:m.mode,nonce:identifier(),route};
   return {challenge:proof};
 }
 if(m.type==='current'){
   if(!proof||proof.id!==m.id)throw Error();
   return {challenge:proof};
 }
 if(m.type!=='verify'||!proof||m.id!==proof.id||proof.nonce!==m.nonce)throw Error();
 const p=proof;proof=null;
 const now=Date.now();
 if(p.expires<=now || now<p.issued || receipts.has(m.id)||p.account!==scope.account)return {refused:true};
 if(p.route==='totp'){
   const interval=Math.floor(now/30000);
   if(interval<=last||!m.password||typeof m.code!=='string'||m.code.length!==6)return {refused:true};
   const attempt=await hash(m.password);
   if(!login.every((b,i)=>b===attempt[i])||m.code!==await totp(seed,Math.floor(now/1000)))return {refused:true};
   last=interval;
   sessions.set(p.task,now+300000);
 }else if(p.route!=='session'||(sessions.get(p.task)||0)<=now)return {refused:true};
 receipts.set(p.id,'verified');
 if(receipts.size>100)receipts.delete(receipts.keys().next().value);
 if(p.mode==='lost')return {interrupted:true};
 return {verified:true};
}
self.onmessage=e=>{
 if(server||!e.ports[0])return;
 server=e.ports[0];self.onmessage=null;
 let chain=Promise.resolve();
 server.onmessage=event=>{
  const {seq,...message}=event.data;
  chain=chain.then(async()=>{
    try{server.postMessage({seq,reply:await dispatch(message)})}
    catch{server.postMessage({seq,reply:{failed:true}})}
  });
 };
};
