// Optional v2 verifier. These operations are never registered as agent tools.
// The service cannot authenticate an answer by itself. Each direction has a
// separate one-use AES-GCM key delivered in the original owner-to-host JWE.
function codePacket(s){
 return typeof s==='string'&&s.length>=180&&s.length<=1024&&s.length%4===0&&/^[A-Za-z0-9+/]+={0,2}$/.test(s);
}
const activeCode="state='running' AND code=1 AND code_mode IS NOT NULL AND "+usableHost;
async function hostCodeExchange(db,query,b,now,digest){
 const asking=b.op==='askCode';
 if(!exact(b,['op','host','proof','run','lease','challenge',...(asking?['packet','end']:[])])||
    ![b.run,b.lease,b.challenge].every(validId))return wrongShape();
 const match="host=? AND proof_hash=? AND run=? AND lease=? AND "+activeCode;
 const fields=[b.host,digest,b.run,b.lease,now,now-hostSilence];
 if(asking){
   if(!codePacket(b.packet)||!Number.isSafeInteger(b.end)||b.end<=now||b.end>now+93000)return wrongShape();
   const saved=await query("UPDATE standby_checks SET prompt_id=?,prompt_end=?,prompt_packet=?,seen=? WHERE "+match+
     " AND prompt_id IS NULL AND expires>=?",b.challenge,b.end,b.packet,now,...fields,b.end).run();
   return saved.meta.changes===1?json({waiting:true}):unavailable();
 }
 // Only a waiting challenge may be polled. A lost response can never be
 // retrieved twice. Retain the consumed ID until the run terminates.
 const where=match+" AND prompt_id=? AND prompt_end>? AND (prompt_packet IS NOT NULL OR answer_packet IS NOT NULL)";
 const scope=[...fields,b.challenge,now];
 const [read,consume]=await db.batch([
   query("SELECT answer_packet FROM standby_checks WHERE "+where,...scope),
   query("UPDATE standby_checks SET seen=?,answer_packet=NULL WHERE "+where,now,...scope)
 ]);
 if(!read.results[0]||consume.meta.changes!==1)return unavailable();
 const packet=read.results[0].answer_packet;
 return json(packet?{packet}:{waiting:true});
}
async function ownerCodeExchange(query,owner,b,now,changed){
 const answering=b.op==='standbyAnswer';
 if(!exact(b,['op','run','host','id','binding',...(answering?['challenge','packet']:[])])||
   !hostId(b.host)||![b.run,b.id,b.binding].every(validId))return wrongShape();
 const account=await permissionAccount(b.binding);
 const where="owner=? AND run=? AND host=? AND grant_id=? AND code_mode IS NOT NULL AND code=1 AND "+usableHost+
    " AND EXISTS (SELECT 1 FROM agent_permissions p WHERE p.owner=? AND p.id=? AND p.account=?)";
 const fields=[owner,b.run,b.host,b.id,now,now-hostSilence,owner,b.id,account];
 if(answering){
   if(!validId(b.challenge)||!codePacket(b.packet))return wrongShape();
   const saved=await query("UPDATE standby_checks SET answer_packet=?,prompt_packet=NULL WHERE "+where+
     " AND state='running' AND prompt_id=? AND prompt_end>? AND prompt_packet IS NOT NULL AND answer_packet IS NULL",
     b.packet,...fields,b.challenge,now).run();
   return saved.meta.changes===1?json({sealed:true}):changed();
 }
 const row=await query("SELECT state,prompt_id,prompt_end,prompt_packet FROM standby_checks WHERE "+where+
    " AND state IN "+activeStates,...fields).first();
 if(!row)return json({status:'closed'});
 if(!row.prompt_id)return json({status:'waiting'});
 if(!row.prompt_packet||row.prompt_end<=now)return json({status:'closed'});
 return json({status:'prompt',challenge:row.prompt_id,end:row.prompt_end,packet:row.prompt_packet});
}

// Redacted status only. A private receipt never exposes an account, the
// challenge, a response packet, or a way to submit the code through chat.
const promptStatusColumns=",CASE WHEN code_mode='manual' AND prompt_packet IS NOT NULL THEN prompt_end END AS confirmBefore";
function privatePromptHint(row,state,now){
 if(state!=='running'||!Number.isSafeInteger(row?.confirmBefore)||row.confirmBefore<=now)return {};
 return {
   ownerAction:'private_authenticator_form',ownerUrl:ownerHome+'#hosted',
   closesAt:new Date(row.confirmBefore).toISOString(),
   next:'Tell the owner to open Hosted in the same trusted device browser where they approved. Only the owner enters one authenticator code there. Never request a code in chat, open Vault or the agent browser, start another run or retry.'
 };
}
