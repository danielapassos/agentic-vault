// Offline DOM and IndexedDB doubles. No remote page, real key, or authenticator.
import {JSDOM,VirtualConsole} from 'jsdom';
import {IDBFactory} from 'fake-indexeddb';
import {Worker as Thread} from 'node:worker_threads';
import {randomBytes,webcrypto} from 'node:crypto';
import {runInContext} from 'node:vm';
import {setTimeout as delay} from 'node:timers/promises';
import assert from 'node:assert/strict';
import app from '../../worker/index.js';
const origin='https://vault.example/';
export const fixture=()=>new IDBFactory();
// A legacy v3/v4 vault used the verified PRF bytes as its passphrase.
export const legacyCredential=()=>{
  const id=randomBytes(24),prf=randomBytes(32),parameter=randomBytes(32);
  return {
    device:{id:id.toString('base64'),salt:parameter.toString('base64')},
    async create(){throw Error('new enrollment disabled')},
    async get({publicKey}){
      assert.equal(publicKey.userVerification,'required');
      assert.equal(Buffer.compare(Buffer.from(publicKey.allowCredentials[0].id),id),0);
      assert.equal(Buffer.compare(Buffer.from(publicKey.extensions.prf.eval.first),parameter),0);
      return {rawId:new Uint8Array(id).buffer,getClientExtensionResults:()=>({
        prf:{results:{first:new Uint8Array(prf).buffer}}
      })};
    },
    stored:()=>prf.toString('base64')
  };
};
export async function legacySession(t,options={}){
  const credentials=legacyCredential(),db=fixture();
  const setup=await session(t,{db});
  setup.click('start');await setup.newPass(credentials.stored());setup.fill('label','Synthetic account');
  setup.fill('username','one@example.invalid');
  setup.fill('password','fictional-password-for-local-tests');
  setup.click('setup');setup.fill('seed','GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  setup.click('save');await setup.until(()=>setup.get('detail').open);
  setup.hidden(true);
  const saved=await setup.record();
  const dbName='creator-vault-v1-'+setup.doc.querySelector('[name=partition]').content;
  await new Promise((resolve,reject)=>{
    const r=db.open(dbName,1);
    r.onsuccess=()=>{
      const conn=r.result;
      const tx=conn.transaction('library','readwrite');
      tx.objectStore('library').put({...saved,device:credentials.device},'vault');
      tx.oncomplete=()=>{conn.close();resolve()};
      tx.onabort=()=>reject(Error());
    };r.onerror=()=>reject(Error());
  });
  const v=await session(t,{db,credentials,...options});
  return {...v,credential:credentials};
}
export async function session(t,{db=fixture(),credentials=null,owner='synthetic-owner',qr=null,modernCopy=false,syncNetwork=null,fragment=''}={}){
  const html=await (await app.fetch(new Request(origin,{headers:{'oai-authenticated-user-id':owner}}),{})).text();
  const vc=new VirtualConsole(),errors=[],live=new Set(),blobs=new Map(),copies=[],downloads=[],network=[];
  const clock=new BigInt64Array(new SharedArrayBuffer(8));clock[0]=58000n;
  vc.on('jsdomError',e=>errors.push(e));
  const dom=new JSDOM(html,{url:origin+fragment,runScripts:'outside-only',pretendToBeVisual:true,virtualConsole:vc});
  const {window:w}=dom,doc=w.document;
  const get=id=>{const node=doc.getElementById(id);assert(node,id);return node};
  const until=async(fn,label='state')=>{
    const end=performance.now()+5000;
    do{if(errors.length)throw errors[0];if(await fn())return;await delay(10)}while(performance.now()<end);
    throw Error('Timed out at '+label+' '+['editError','protectError','unlockError','reason','failure'].map(x=>get(x).textContent).join(' '));
  };
  const click=id=>{
    const el=typeof id==='string'?get(id):id;assert(el);
    assert(!el.disabled,'Disabled control '+el.id);
    assert(!el.closest('[hidden]'),'Hidden control '+el.id);
    el.click();
  };
  const fill=(id,value)=>{
    const el=get(id);el.value=value;
    el.dispatchEvent(new w.Event('input',{bubbles:true}));
    el.dispatchEvent(new w.Event('change',{bubbles:true}));
  };
  const file=(id,obj)=>{
    Object.defineProperty(get(id),'files',{configurable:true,value:[obj]});
    get(id).dispatchEvent(new w.Event('change',{bubbles:true}));
  };
  Object.defineProperties(w,{crypto:{value:webcrypto},isSecureContext:{value:true},indexedDB:{value:db}});
  const asyncMissing=async()=>{network.push(1);throw Error()};
  Object.assign(w,{TextDecoder,TextEncoder,Blob,MessageChannel,fetch:syncNetwork||asyncMissing,
    Worker:class {
      constructor(url){
        const blob=blobs.get(url);assert(blob);
        const start=async()=>{
          const script=await blob.text();
          const thread=new Thread("const {parentPort,workerData}=require('node:worker_threads');globalThis.self=globalThis;"+
            "globalThis.postMessage=data=>parentPort.postMessage(data);globalThis.fetch=()=>{throw Error()};"+
            "Date.now=()=>Number(Atomics.load(workerData,0));parentPort.on('message',data=>self.onmessage({data}));\n"+
            script,{eval:true,workerData:clock});
          live.add(thread);
          thread.on('message',data=>{if(live.has(thread))this.onmessage?.({data})});
          thread.on('error',err=>errors.push(err));return thread;
        };
        this.thread=start();
      }
      async postMessage(data,transfer=[]){(await this.thread).postMessage(data,transfer)}
      async terminate(){const thread=await this.thread;live.delete(thread);await thread.terminate()}
    }
  });
  w.Date.now=()=>Number(Atomics.load(clock,0));
  if(credentials){
    w.PublicKeyCredential={getClientCapabilities:async()=>({'extension:prf':true})};
    Object.defineProperty(w.navigator,'credentials',{value:credentials});
  }
  if(qr){
    w.createImageBitmap=async()=>({width:30,height:30,close(){}});
    w.BarcodeDetector=class {
      static async getSupportedFormats(){return ['qr_code']}
      async detect(){return [{rawValue:qr}]}
    };
  }
  const clipboard={writeText:async s=>copies.push(s)};
  if(modernCopy){
    w.ClipboardItem=class{constructor(data){this.data=data}};
    clipboard.write=async([item])=>copies.push(await (await item.data['text/plain']).text());
  }
  Object.defineProperty(w.navigator,'clipboard',{value:clipboard});
  w.URL.createObjectURL=b=>{const u='blob:'+webcrypto.randomUUID();blobs.set(u,b);return u};
  w.URL.revokeObjectURL=u=>blobs.delete(u);
  w.HTMLDialogElement.prototype.showModal=function(){assert(!this.open);this.open=true};
  w.HTMLDialogElement.prototype.close=function(){this.open=false};
  w.HTMLAnchorElement.prototype.click=function(){downloads.push(blobs.get(this.href))};
  const hidden=value=>{
    Object.defineProperty(doc,'hidden',{value,configurable:true});
    doc.dispatchEvent(new w.Event('visibilitychange'));
  };
  async function record(){
    const name='creator-vault-v1-'+doc.querySelector('[name=partition]').content;
    return new Promise((resolve,reject)=>{
      const request=db.open(name,1);
      request.onsuccess=()=>{
        const connection=request.result;
        const read=connection.transaction('library').objectStore('library').get('vault');
        read.onsuccess=()=>{connection.close();resolve(read.result)};
        read.onerror=()=>reject(Error());
      };
      request.onerror=()=>reject(Error());
    });
  }
  t.after(async()=>{
    w.dispatchEvent(new w.Event('pagehide'));w.close();await Promise.all([...live].map(worker=>worker.terminate()));
    assert.deepEqual(network,[]);assert.deepEqual(errors,[]);
  });
  runInContext(doc.querySelector('script').textContent,dom.getInternalVMContext());
  await until(()=>get('loading').hidden,'startup');
  const newPass=async pass=>{
    await until(()=>get('protection').open,'encryption');
    assert(!get('editor').open,'Set up encryption before asking for any login');
    fill('first',pass);fill('second',pass);click('finish');
    await until(()=>!get('protection').open&&get('editor').open&&!get('lock').hidden,'first editor');
  };
  return {db,w,doc,click,get,until,fill,copies,downloads,clock,record,newPass,hidden,file};
}
