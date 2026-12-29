// This worker never receives private vault records or a passphrase.
// Only the fixed fictional provider worker receives the synthetic factors.
let remote,record,scope,active=null,hold=null,promiseSeq=0,queue=Promise.resolve();
let lastWindow=-1,grants=new Map(),seen=new Set(),anchorWall=Date.now(),anchorMono=performance.now();
let logins=0,checks=0,blocks=0;
const maxUses=3,life=900000;
const scenarios=['normal','fresh','step','wrong','disconnect','lost'];
const rpc=new Map();
function call(message){
 const seq=++promiseSeq;
 return new Promise((resolve,reject)=>{
   const timer=setTimeout(()=>{rpc.delete(seq);reject(Error())},4000);
   rpc.set(seq,reply=>{clearTimeout(timer);if(reply.failed)reject(Error());else resolve(reply)});
   remote.postMessage({seq,...message});
 });
}
async function boot(port){
 remote=port;remote.onmessage=e=>{
   const fn=rpc.get(e.data.seq);rpc.delete(e.data.seq);if(fn)fn(e.data.reply);
 };
 const password=random(32),seed=random(20);
 const key=await subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
 const iv=random(12);
 scope={origin:'https://studio.example',account:'test_creator',session:identifier(),permission:'read_status'};
 const data=await subtle.encrypt({name:'AES-GCM',iv},key,new Uint8Array([...password,...seed]));
 record={key,iv,data};
 const response=await call({type:'register',password,seed,scope});
 password.fill(0);seed.fill(0);
 if(!response.registered)throw Error();
 emit('ready');
}
function clockOK(){
 return Math.abs(Date.now()-anchorWall-(performance.now()-anchorMono))<3000;
}
function grantFor(task){
 const g=grants.get(task);
 if(!g||g.until<=Date.now()||g.uses<=0||!clockOK()){grants.delete(task);return null}
 return g;
}
function emit(status,job=active,extra={}){
 const grantsByTask={};
 for(const task of ['creator','trends']){
  const grant=grantFor(task);
  if(grant)grantsByTask[task]={...grant};
 }
 const view={status,id:job?.id||'',task:job?.task||'creator',mode:job?.mode||'normal',
   expires:job?.expires||0,source:job?.source||'desk',grants:grantsByTask,
   logins,checks,blocks,...extra};
 postMessage(view);
}
function finish(status,extra={}){
 const job=active;active=null;
 if(['refused','expired','denied','device','clock','unavailable'].includes(status))blocks++;
 emit(status,job,extra);
}
function approvedScope(p,job){
 return p && p.origin===scope.origin&&p.account===scope.account&&p.session===scope.session&&
  p.permission===scope.permission&&p.id===job.id&&p.task===job.task&&p.mode===job.mode&&
  p.issued<=Date.now()&&p.expires> Date.now()&&p.expires-p.issued===120000&&
  ['session','totp'].includes(p.route);
}
async function prepare(){
 const job=active;
 const res=await call({type:'prepare',id:job.id,task:job.task,mode:job.mode});
 if(job.expires<=Date.now()){finish('expired');return}
 if(res.offline){emit('offline');return}
 const c=res.challenge;
 if(c?.route==='device'){grants.delete(job.task);finish('device');return}
 if(!approvedScope(c,job)){grants.delete(job.task);finish('refused');return}
 job.challenge=c;job.expires=Math.min(job.expires,c.expires);
 if(job.source==='desk'&&grantFor(job.task))return complete();
 emit('approval',job,{route:c.route});
}
function uncertain(){
 grants.clear();hold=active;active=null;blocks++;emit('unknown',hold);
}
async function complete(){
 const job=active;
 if(!job||!job.challenge)return;
 const grant=job.source==='desk'?grantFor(job.task):null;
 if(!grant&&!job.once){finish('expired');return}
 const {challenge:c}=await call({type:'current',id:job.id});
 if(!clockOK()){grants.clear();finish('clock');return}
 if(!approvedScope(c,job)||JSON.stringify(c)!==JSON.stringify(job.challenge)){
   grants.delete(job.task);finish('refused');return
 }
 const now=Date.now(),interval=Math.floor(now/30000);
 if(job.expires-now<5000){finish('expired');return}
 const ticket={type:'verify',id:job.id,nonce:c.nonce};
 if(c.route==='totp'){
   if(interval<=lastWindow||30000-now%30000<5000){
     job.wait=(Math.max(lastWindow,interval)+1)*30000+50;
     if(job.wait+5000>=job.expires){finish('expired');return}
     emit('waiting',job,{wait:job.wait});return
   }
   const raw=new Uint8Array(await subtle.decrypt({name:'AES-GCM',iv:record.iv},record.key,record.data));
   try{
    ticket.password=raw.slice(0,32);
    ticket.code=await totp(raw.subarray(32),Math.floor(now/1000));
   }finally{raw.fill(0)}
   if(Math.floor(Date.now()/30000)!==interval || !clockOK() || Date.now()>=job.expires){
     ticket.password.fill(0);
     finish('expired');return;
   }
   lastWindow=interval;
 }
 if(!job.once && grantFor(job.task)!==grant){ticket.password?.fill(0);finish('expired');return}
 if(grant)grant.uses--;
 job.submitted=true;
 if(c.route==='totp')logins++;
 const reply=call(ticket);
 ticket.password?.fill(0);
 const response=await reply;
 if(response.refused){grants.delete(job.task);finish('refused');return}
 if(response.verified!==true){uncertain();return}
 checks++;
 finish('verified',{route:c.route});
}
async function handle(m){
 if(m.op==='boot'&&!remote)return boot(m.port);
 if(!record)return;
 if(m.op==='reconcile'&&hold){
    const result=await call({type:'receipt',id:hold.id});
    if(result.receipt!=='verified'){emit('unknown',hold);return}
    const job=hold;hold=null;checks++;await call({type:'clear'});
    emit('reconciled',job);return;
 }
 if(m.op==='revoke'){
    grants.clear();
    if(active)finish('denied');
    await call({type:'clear'});
    emit(hold?'unknown':'revoked',hold);return;
 }
 if(m.op==='endSession'&&!active&&!hold){
   if(!['creator','trends'].includes(m.task))return;
   await call({type:'end',task:m.task});emit('ended',m);return;
 }
 if(m.op==='tick'){
    if(!clockOK()){
     if(grants.size||active){grants.clear();if(active)finish('clock');else emit('clock')}
     return;
    }
    if(active&&active.expires<=Date.now()){finish('expired');return}
    if(active?.wait&&Date.now()>=active.wait){active.wait=null;await complete();return}
    if(grants.size){
      for(const t of [...grants.keys()])grantFor(t);
    }
    return;
 }
 if(m.op==='request'){
   if(!['creator','trends'].includes(m.task)||!scenarios.includes(m.mode))return;
   const job={id:m.id||identifier(),task:m.task,mode:m.mode,expires:Date.now()+120000,source:['bridge','web'].includes(m.source)?m.source:'desk'};
   if(!/^[0-9a-f]{32}$/.test(job.id))return;
   if(active||hold||seen.has(job.id)||seen.size>=500||!clockOK()){
     emit(hold?'held':!clockOK()?'clock':seen.has(job.id)?'repeat':'busy',job);
     return;
   }
   if(job.source!=='desk'&&job.mode!=='normal'){emit('refused',job);return}
   if(job.source==='bridge'){
     if(!Number.isSafeInteger(m.deadline)||m.deadline<=Date.now()){emit('expired',job);return}
     job.expires=Math.min(job.expires,m.deadline);
   }
   seen.add(job.id);active=job;await prepare();return;
 }
 if(!active||active.id!==m.id)return;
 if(m.op==='deny'){grants.delete(active.task);finish('denied');return}
 if(active.expires<=Date.now()){finish('expired');return}
 if(m.op==='recover'&&active.mode==='disconnect'){
   active.mode='normal';await prepare();return;
 }
 if(m.op==='allow'&&active.challenge&&!active.wait){
   if(m.scope==='window'&&active.source==='desk')grants.set(active.task,{until:Date.now()+life,uses:maxUses});
   else if(m.scope==='once')active.once=true;
   else return;
   await complete();
 }
}
self.onmessage=e=>{
 const message=e.data;
 if(e.ports.length)message.port=e.ports[0];
 queue=queue.then(()=>handle(message)).catch(()=>{
   grants.clear();
   if(active?.submitted){uncertain();return}
   if(hold)emit('unknown',hold);
   else if(active)finish('unavailable');
   else emit('unavailable');
 });
};
