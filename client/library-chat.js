// Launch data comes from an untrusted fragment. Never submit on navigation.
// Show a card only after the pending row, login, reference and code match.
let chatLink=null;
function parseChat(route){
 const found=/^#card\/([A-F0-9]{8})\/([A-Za-z0-9_-]{87})\/([A-F0-9]{12})$/.exec(route);
 if(!found||!cardKeyValid(found[2]))return null;
 return {ref:found[1],key:found[2],code:found[3]};
}
function clearChat(){
 chatLink=null;
 $('cardMatch').checked=false;
 $('linkChat').disabled=true;show('cardReview',false);
 text('chatCode','');message('chatStatus');
}
function presentChat(r,launch){
 if(!r.once||r.state!=='pending')return;
 if(r.cardUntil){
   message('chatStatus','Chat buttons linked until '+new Date(r.cardUntil).toLocaleTimeString()+'. Decline here to cancel or decide below.');
   return;
 }
 if(!launch)return;
 chatLink=launch;show('cardReview');
 text('chatCode',launch.code.match(/.{4}/g).join(' '));
}
function updateChat(verified){
 const allowed=!!chatLink&&verified&&!inboxBusy;
 $('cardMatch').disabled=!allowed;
 $('linkChat').disabled=!allowed||!$('cardMatch').checked;
}
async function findChat(items,launch){
 const rows=items.filter(r=>r.once&&r.state==='pending'&&r.expires>Date.now()&&ref(r)===launch.ref);
 if(rows.length!==1||await cardCode(rows[0],launch.key)!==launch.code)return null;
 return rows[0];
}
$('cardMatch').addEventListener('change',updateReviewButtons);
on('linkChat',async()=>{
 const target=chatLink,r=viewing,scope=selectedReviewAccount(r),n=reviewEpoch;
 const valid=()=>target&&chatLink===target&&n===reviewEpoch&&viewing===r&&scope&&
   selectedReviewAccount(r)===scope&&unlocked&&!expired()&&!document.hidden&&$('inbox').open&&
   r.once&&r.state==='pending'&&r.expires>Date.now()&&$('cardMatch').checked&&$('reviewMatch').checked;
 if(inboxBusy||!valid())return;
 inboxBusy=true;updateReviewButtons();message('inboxError');
 try{
   await verifyLocalAccount(scope);
   if(!valid()||link&&(link.dirty||syncTask||syncState!=='idle'))throw Error('sync');
   const data=await inboxPost({op:'linkCard',id:r.id,task:r.task,platform:r.platform,signal:r.signal,
     binding:scope.binding,key:target.key,code:target.code,revision:link?.base??null});
   if(n!==reviewEpoch)return;
   if(data.status!=='linked'||!Number.isSafeInteger(data.until)||data.until<=Date.now()||data.until>r.expires)throw Error();
   inboxBusy=false;
   await loadReviews('Return to the same card. If needed, tap Check connection. Decide by '+
     new Date(data.until).toLocaleTimeString()+'. Nothing is approved yet.');
 }catch(e){
   if(n!==reviewEpoch)return;
   inboxBusy=false;
   const note=e.message==='siteDenied'?siteDenied:e.message==='sync'||e.message==='version'?
     'Check the latest vault and sync status before continuing.':'Link unconfirmed. Review the original request in Vault before continuing.';
   await loadReviews(note);
 }
});
