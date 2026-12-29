// Portable UI adapter. Import in an isolated owner-facing client, never in
// an agent tool or a bot backend. Supply a fixed trusted origin and a scoped
// MCP transport. Only the human's controls should call begin, check or decide.
import {cardAlgorithm,cardB64,cardCode,cardMessage,cardVerify} from './card-protocol.js';
export function validCard(r){
 return !!r&&r.kind==='request'&&typeof r.id==='string'&&/^[a-f0-9]{32}$/.test(r.id)&&
   r.id.slice(0,8).toUpperCase()===r.reference&&Number.isSafeInteger(r.expires)&&
   ['instagram','threads','tiktok'].includes(r.platform)&&['login','two_factor'].includes(r.signal)&&
   ['creator','trends','threads_reader'].includes(r.task)&&(r.task!=='threads_reader'||r.platform==='threads');
}
export function createCardSession(card,home,call){
 if(!validCard(card)||typeof home!=='string'||!home.startsWith('https://')||
    new URL(home).origin+'/'!==home||typeof call!=='function')throw Error('Invalid request');
 const r=Object.freeze({...card});
 let pair=null,key='',proof=null,stage='new';
 const stop=()=>{pair=proof=null;key='';stage='closed'};
 const active=()=>Date.now()<r.expires&&stage!=='closed';
 async function begin(){
   if(!active()||stage!=='new')throw Error('Unavailable');
   stage='opening';
   try{
     const keys=await crypto.subtle.generateKey(cardAlgorithm,false,['sign','verify']);
     const pub=cardB64(await crypto.subtle.exportKey('raw',keys.publicKey)),code=await cardCode(r,pub);
     if(!active()||stage!=='opening'||keys.privateKey.extractable)throw Error();
     pair=keys;key=pub;stage='waiting';
     return {code,url:home+'#card/'+r.reference+'/'+pub+'/'+code};
   }catch{stop();throw Error('Use the private inbox')}
 }
 async function check(){
   if(!active()||stage!=='waiting')throw Error('Unavailable');
   stage='checking';
   try{
     const reply=await call('read_handoff_card',{id:r.id,key});
     if(!active()||stage!=='checking')throw Error();
     const v=reply?.structuredContent;
     if(reply?.isError||!v||v.status!=='linked'||typeof v.nonce!=='string'||!/^[a-f0-9]{32}$/.test(v.nonce)||
        !Number.isSafeInteger(v.until)||v.until>r.expires||v.until<=Date.now())throw Error();
     proof=Object.freeze({nonce:v.nonce,until:v.until});stage='ready';
     return proof.until;
   }catch{if(active())stage='waiting';throw Error('No active link')}
 }
 async function decide(choice){
   if(stage!=='ready'||!active()||Date.now()>=proof.until||!['allow','decline'].includes(choice))throw Error('Unavailable');
   const args={id:r.id,key,choice},until=proof.until,signer=pair.privateKey;
   const bytes=cardMessage(r,proof.nonce,until,choice);
   // Spend the local opportunity before the first await. Never replay a
   // decision, including after a lost response or a client re-render.
   stage='signing';pair=proof=null;key='';
   try{
     args.signature=cardB64(await crypto.subtle.sign(cardVerify,signer,bytes));
     if(!active()||stage!=='signing'||Date.now()>=until)throw Error();
     stage='sending';
     const reply=await call('submit_handoff_choice',args);
     const status=choice==='allow'?'approved_once':'declined';
     if(stage!=='sending'||reply?.isError||reply?.structuredContent?.status!==status)throw Error();
     return status;
   }catch{throw Error('Unconfirmed. Check the private inbox.')}
   finally{stop()}
 }
 return Object.freeze({begin,check,decide,stop});
}
