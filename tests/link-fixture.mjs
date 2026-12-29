import {generateKeyPairSync,sign} from 'node:crypto';
import {hostRequest,hex} from './ui/host-fixture.mjs';
export function createDevice(f,task='creator',platform='instagram'){
 const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'P-256'});
 const {x,y}=publicKey.export({format:'jwk'});
 const key='04'+Buffer.from(x,'base64url').toString('hex')+Buffer.from(y,'base64url').toString('hex');
 const device=hex(JSON.stringify(['creator-link/v1',key,task,platform])).slice(0,32);
 let last=Date.now()-50;
 function ping(state='link_only',slot=null,stamp=Math.max(last+1,Date.now())){
    last=stamp;
    const signature=sign('sha256',Buffer.from(JSON.stringify(['creator-presence/v1',device,stamp,state,slot])),
      {key:privateKey,dsaEncoding:'ieee-p1363'}).toString('hex');
    return {op:'presence',key,device,task,platform,stamp,state,slot,signature};
 }
 return {key,device,ping,send:(...args)=>hostRequest(f,ping(...args)),
   connect:()=>f.inbox({op:'linkDevice',device}),forget:()=>f.inbox({op:'forgetDevice',device}),
   ask:(g,h={})=>f.inbox({op:'prepareDevice',device,id:g.id,binding:g.binding},h)};
}
