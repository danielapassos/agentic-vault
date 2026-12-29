// Only the two fictional Studio operations. This registry has no approval or vault access.
let webLife=null,webChecking=false,webReady=false;
const cache=new Map(),pendingWeb=new Map();
const keyFor=()=>Array.from(crypto.getRandomValues(new Uint8Array(16)),n=>n.toString(16).padStart(2,'0')).join('');
const exactKey=(o,k)=>!!o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===1&&Object.hasOwn(o,k);
function webReply(d){
  if(!webReady||!active()||!webLife||webLife.signal.aborted)return;
  const output={id:d.id,result:d.status,simulation:true};
  cache.set(d.id,output);
  if(cache.size>100)cache.delete(cache.keys().next().value);
  if(pendingWeb.has(d.id)){pendingWeb.get(d.id)({...output});pendingWeb.delete(d.id)}
}
function stopWeb(label='Off'){
  webReady=false;webChecking=false;
  webLife?.abort();webLife=null;cache.clear();
  for(const finish of pendingWeb.values())finish({result:'locked',simulation:true});
  pendingWeb.clear();
  set('webState',label);
}
function registerWeb(){
  if(webLife||!active())return;
  let mc;
  try{mc=document.modelContext||globalThis.navigator?.modelContext}
  catch{stopWeb('Unavailable');return}
  if(typeof mc?.registerTool!=='function'){stopWeb('Unsupported here');return}
  const lifecycle=new AbortController();
  webLife=lifecycle;
  const signal=lifecycle.signal;
  const ready=()=>webReady&&!signal.aborted&&webLife===lifecycle&&active();
  const idle=()=>!busy&&!pending()&&!held()&&!sending&&!polling&&!changing;
  const defs=[
    {name:'request_studio_check',
     description:'Create one real approval request for the fictional Studio simulation. Only on explicit request. The owner decides on this page. Returns an ID and status. Never use for a read-only connection test.',
     inputSchema:{type:'object',properties:{task:{type:'string',enum:['creator','trends']}},required:['task'],additionalProperties:false},
     async execute(args){
       if(!ready())throw Error('Locked');
       if(!exactKey(args,'task')||!['creator','trends'].includes(args.task))throw Error('Invalid task');
       if(webChecking||!idle())return {result:'busy',simulation:true};
       const task=args.task;
       webChecking=true;
       try{
         if(!(await validateSession(null))||!ready())throw Error('Locked');
         if(!idle())return {result:'busy',simulation:true};
         const id=keyFor();
         return await new Promise(resolve=>{
           const timeout=setTimeout(()=>{
             pendingWeb.delete(id);
             if(latest?.source==='web'&&latest.id===id&&pending())ask({op:'deny',id});
             resolve({id,result:'unavailable',simulation:true});
           },6000);
           pendingWeb.set(id,output=>{clearTimeout(timeout);resolve(output)});
           ask({op:'request',task,mode:'normal',source:'web',id});
         });
       }finally{if(webLife===lifecycle)webChecking=false}
     }},
    {name:'read_studio_result',
     description:'Read a status-only result by its WebMCP Studio request ID in this session.',
     annotations:{readOnlyHint:true},
     inputSchema:{type:'object',properties:{id:{type:'string',pattern:'^[0-9a-f]{32}$'}},required:['id'],additionalProperties:false},
     async execute(args){
       if(!ready())throw Error('Locked');
       if(!exactKey(args,'id')||typeof args.id!=='string'||!/^[0-9a-f]{32}$/.test(args.id))throw Error('Invalid reference');
       const id=args.id;
       if(!(await validateSession(null))||!ready())throw Error('Locked');
       const output=cache.get(id);
       return output?{...output}:{result:'missing',simulation:true};
     }}
  ];
  set('webState','Connecting…');
  try{
    void Promise.all(defs.map(tool=>mc.registerTool(tool,{signal}))).then(()=>{
      if(signal.aborted||webLife!==lifecycle)return;
      if(!active()){stopWeb();return}
      webReady=true;set('webState','Registered');
    }).catch(()=>{if(webLife===lifecycle)stopWeb('Unavailable')});
  }catch{if(webLife===lifecycle)stopWeb('Unavailable')}
}
