// Domain-separated random identifiers only. No password, setup key or
// passphrase is an input. A request reference cannot prove a login binding.
async function opaqueRef(domain,...parts){
  const bytes=new TextEncoder().encode(JSON.stringify([domain,...parts]));
  try{
    const digest=await crypto.subtle.digest('SHA-256',bytes);
    return Array.from(new Uint8Array(digest,0,16),v=>v.toString(16).padStart(2,'0')).join('');
  }finally{bytes.fill(0)}
}
const permissionAccount=binding=>opaqueRef('vault-account/v1',binding);
// A private trigger is distinct from the ordinary request reference and
// bound to one host pairing. A permission alone never starts a paid check.
const standbyRef=(binding,id,run)=>opaqueRef('standby-once/v1',binding,id,run);
// A report discloses a single run's outcome only. Rotating its nonce makes a previously copied receipt invalid.
const reportRef=(binding,id,run,nonce)=>opaqueRef('hosted-report/v1',binding,id,run,nonce);
const permissionRef=(binding,id)=>opaqueRef('request-only/v1',binding,id);
// Device availability and a one-time public key request have different references.
const hostReadRef=(device,nonce)=>opaqueRef('host-state/v1',device,nonce);
const hostAskRef=(binding,id,device,nonce)=>opaqueRef('host-prepare/v1',binding,id,device,nonce);
