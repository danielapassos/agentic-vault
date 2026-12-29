import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {session,fixture} from './helpers.mjs';
import {reviewFixture} from '../review-fixture.mjs';
import {rows} from './qr-fixture.mjs';

const seed='GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const title='Fixture for interrupted edit';
const event=(view,type,init={})=>new view.w.Event(type,{cancelable:true,bubbles:true,...init});
const stored=v=>v.until(()=>v.get('draftStatus').textContent.startsWith('Encrypted draft'),'local draft');
const unlock=async(v,pass)=>{
  v.fill('unlockPhrase',pass);v.click('unlock');await v.until(()=>!v.get('lock').hidden,'unlock');
};
const populate=(v,pw)=>{
  v.fill('label',title);v.fill('website','www.example.invalid');
  v.fill('username','synthetic@example.invalid');v.fill('password',pw);
};
const start=async(t,options={})=>{
  const v=await session(t,options),pass=randomUUID();
  v.click('start');await v.newPass(pass);return {v,pass};
};
async function drafts(v,edit){
  const name='creator-vault-v1-'+v.doc.querySelector('[name=partition]').content;
  return new Promise((resolve,reject)=>{
    const req=v.db.open(name,1);
    req.onsuccess=()=>{
      const c=req.result,tx=c.transaction('library','readwrite'),table=tx.objectStore('library');
      const out=[];
      const read=table.openCursor();
      read.onsuccess=()=>{
        const row=read.result;
        if(!row)return;
        if(row.key.startsWith('draft:')){
          const item=row.value;out.push(item);
          if(edit){edit(item);row.update(item)}
        }
        row.continue();
      };
      tx.oncomplete=()=>{c.close();resolve(out)};tx.onabort=reject;
    };req.onerror=reject;
  });
}
const resume=async v=>{
  await v.until(()=>v.get('drafts').querySelector('.draftActions button'),'draft prompt');
  v.click(v.get('drafts').querySelector('.draftActions button'));
  await v.until(()=>v.get('editor').open,'editor resumed');
};

test('an empty request bookmark leaves Passwords accessible, with a direct path from the inbox',async t=>{
  const f=reviewFixture(t),v=await session(t,{...f,fragment:'#requests'});
  await v.until(()=>f.log.length,'link read');
  assert.equal(v.w.location.hash,'');assert(!v.get('inbox').open);assert(!v.get('library').hidden);
  assert(!v.get('start').hidden);v.click('requestList');await v.until(()=>!v.get('reviewBlank').hidden);
  v.click('inboxAdd');assert(!v.get('inbox').open);assert(v.get('protection').open);
  assert(!v.get('editor').open);assert.equal(await v.record(),undefined);
});
test('first-time setup precedes account entry and cannot be reused as the account password',async t=>{
  const v=await session(t,{fragment:'#add'});const pass=randomUUID();
  assert(v.get('protection').open);assert(!v.get('editor').open);assert(!v.get('setupCaption').hidden);
  v.fill('first',pass);v.hidden(true);assert(v.doc.body.classList.contains('shielded'));
  v.hidden(false);assert.equal(v.get('first').value,pass);
  v.fill('second','a different fictional phrase');v.click('finish');
  assert(!v.get('protectError').hidden);assert.equal(await v.record(),undefined);
  await v.newPass(pass);assert(v.get('editor').open);assert(!v.get('protection').open);
  assert.equal(v.get('first').value,'');assert.equal(v.get('second').value,'');
  populate(v,pass);v.click('save');await v.until(()=>!v.get('editError').hidden,'passphrase reuse blocked');
  assert.match(v.get('editError').textContent,/different/);
  v.fill('password',randomUUID());v.click('save');
  await v.until(()=>!v.get('editor').open);assert(!v.get('protection').open);
  v.click('add');assert(v.get('editor').open);assert(!v.get('protection').open);
});
test('click away, background tab, Escape and a short trip to a QR image keep the full entry',async t=>{
  const {v}=await start(t,{qr:'otpauth://totp/Fixture?secret='+seed});const password=randomUUID();
  populate(v,password);v.click('setup');v.click('showEntry');
  v.w.dispatchEvent(event(v,'blur'));assert.equal(v.get('password').type,'password');
  v.get('editor').dispatchEvent(event(v,'click'));assert(v.get('editor').open);
  v.hidden(true);v.clock[0]+=90000n;v.hidden(false);
  assert(v.get('editor').open);assert.equal(v.get('password').value,password);
  v.file('qrFile',{type:'image/png',size:300});await v.until(()=>v.get('seed').value===seed);
  const esc=event(v,'cancel');v.get('editor').dispatchEvent(esc);
  assert(esc.defaultPrevented);assert(!v.get('closeChoices').hidden);
  v.click('keepEditing');assert.equal(v.get('label').value,title);
  v.click('save');await v.until(()=>v.get('detail').open);
  assert.equal((await drafts(v)).length,0);
  assert(v.get('confirmationHint').hidden===false);
  assert(!v.get('protection').open);v.hidden(true);
  assert(!v.get('locked').hidden);assert(!v.get('detail').open);
});
test('encrypted partial login survives idle lock and reload, with no plaintext or cross-owner restore',async t=>{
  const db=fixture(),{v,pass}=await start(t,{db}),password=randomUUID();
  populate(v,password);v.click('setup');v.fill('seed',seed);await stored(v);
  const entries=await drafts(v);assert.equal(entries.length,1);
  assert.deepEqual(Object.keys(entries[0]).sort(),['data','expires','id','iv','version']);
  for(const s of [pass,password,title,seed,'example.invalid'])assert(!JSON.stringify(entries).includes(s));
  const initial=await v.record();v.hidden(true);v.clock[0]+=301000n;v.hidden(false);
  assert(!v.get('locked').hidden);assert.equal(v.get('password').value,'');assert.equal(v.get('seed').value,'');
  assert.equal(v.get('drafts').textContent,'');assert.deepEqual(initial,await v.record());
  v.w.dispatchEvent(event(v,'pagehide'));
  const owner2=await session(t,{db,owner:'somebody-else'});assert.equal((await drafts(owner2)).length,0);
  const w=await session(t,{db});w.clock[0]+=301000n;
  w.fill('unlockPhrase',randomUUID());w.click('unlock');await w.until(()=>!w.get('unlockError').hidden);
  assert(!w.get('editor').open&&w.get('drafts').hidden);
  await unlock(w,pass);await resume(w);
  for(const [id,value] of Object.entries({label:title,password,seed,website:'www.example.invalid',username:'synthetic@example.invalid'})){
    assert.equal(w.get(id).value,value);
  }
  assert.equal(w.get('password').type,'password');assert(!w.get('seedRow').hidden);
  w.click('save');await w.until(()=>w.get('detail').open);
  assert.equal((await drafts(w)).length,0);assert.notEqual((await w.record()).revision,initial.revision);
});
test('cancel, resume, discard and expiry preserve saved entries and never reveal discarded fields',async t=>{
  const {v}=await start(t);const first=await v.record();
  v.fill('label','draft for later');await stored(v);
  v.click(v.get('editor').querySelector('[data-close]'));v.click('finishLater');
  await v.until(()=>!v.get('editor').open);await resume(v);
  assert.equal(v.get('label').value,'draft for later');
  v.click(v.get('editButtons').querySelector('[data-close]'));v.click('discardChanges');
  await v.until(()=>!v.get('editor').open);
  assert.equal((await drafts(v)).length,0);assert.deepEqual(first,await v.record());
  v.click('start');v.fill('password',randomUUID());await stored(v);
  v.click(v.get('editButtons').querySelector('[data-close]'));v.click('finishLater');
  await v.until(()=>v.get('drafts').querySelector('button'));v.clock[0]+=3601000n;
  const w=await session(t,{db:v.db});w.clock[0]=v.clock[0];
  const initial=w.get('drafts').textContent;assert.equal(initial,'');
  v.hidden(true);v.hidden(false);
  assert(!v.get('locked').hidden);
});
test('expired draft pruned on unlock and modified ciphertext fails closed',async t=>{
  const {v,pass}=await start(t);populate(v,randomUUID());await stored(v);
  await drafts(v,d=>{d.data=(d.data[0]==='A'?'B':'A')+d.data.slice(1)});
  const w=await session(t,{db:v.db});await unlock(w,pass);
  await w.until(()=>w.get('drafts').querySelector('button'));
  w.click(w.get('drafts').querySelector('button'));
  await w.until(()=>w.get('drafts').textContent.includes('can’t be opened'));
  assert(!w.get('editor').open);assert.equal(w.get('password').value,'');
  w.click('lock');w.clock[0]+=3601000n;await unlock(w,pass);
  await w.until(async()=>!(await drafts(w)).length,'expiry cleanup');
  assert(w.get('drafts').hidden);
});
test('two tabs resuming the same draft cannot save or discard each other’s versions',async t=>{
  const {v,pass}=await start(t);populate(v,randomUUID());await stored(v);
  v.click(v.get('editButtons').querySelector('[data-close]'));v.click('finishLater');
  await v.until(()=>!v.get('editor').open);
  const w=await session(t,{db:v.db});await unlock(w,pass);
  await resume(v);await resume(w);
  v.fill('label','first update');await stored(v);
  w.fill('label','obsolete');await w.until(()=>w.get('draftStatus').textContent.includes('another tab'));
  w.click('save');await w.until(()=>!w.get('editError').hidden);
  assert(w.get('editor').open);assert.equal((await drafts(v)).length,1);
  v.click('save');await v.until(()=>!v.get('editor').open);
  assert.equal((await drafts(v)).length,0);assert(v.get('accounts').textContent.includes('first update'));
});

test('a real QR pixel matrix can be pasted and decoded by the isolated fallback without BarcodeDetector',async t=>{
  const {v}=await start(t,{qr:'unused'});
  delete v.w.BarcodeDetector;
  const n=rows.length,size=(n+8)*5;
  v.w.createImageBitmap=async()=>({width:size,height:size,close(){}});
  v.w.HTMLCanvasElement.prototype.getContext=()=>({
    fillRect(){},drawImage(){},getImageData(){
      const data=new Uint8ClampedArray(size*size*4);
      for(let y=0;y<size;y++)for(let x=0;x<size;x++){
        const dark=rows[Math.floor(y/5)-4]?.[Math.floor(x/5)-4]==='1',i=(y*size+x)*4;
        data[i]=data[i+1]=data[i+2]=dark?0:255;data[i+3]=255;
      }
      return {data};
    }
  });
  const ev=event(v,'paste');Object.defineProperty(ev,'clipboardData',{value:{files:[{type:'image/png',size:1240}]}});
  v.get('label').dispatchEvent(ev);
  assert(ev.defaultPrevented);await v.until(()=>v.get('seed').value===seed,'real QR');
  assert(!v.get('seedRow').hidden);assert.equal(v.get('seed').type,'password');
  await stored(v);assert(!JSON.stringify(await drafts(v)).includes(seed));
});
test('unrelated QR images and wrong file types do not overwrite a manually entered key',async t=>{
  const {v}=await start(t,{qr:'https://untrusted.invalid'});
  v.click('setup');v.fill('seed',seed);v.file('qrFile',{type:'image/png',size:100});
  await v.until(()=>!v.get('editError').hidden);
  assert.equal(v.get('seed').value,seed);
  v.file('qrFile',{type:'image/svg+xml',size:50});
  await v.until(()=>v.get('editError').textContent.includes('PNG'));
  assert.equal(v.get('seed').value,seed);assert(v.get('editor').open);
});

test('a failed save keeps the editor open, supports retry, and commits exactly once',async t=>{
  const {v}=await start(t);
  const password=randomUUID();populate(v,password);await stored(v);
  const initial=await v.record();
  const open=v.db.open.bind(v.db);
  let fail=true;
  v.db.open=(...args)=>{
    if(fail){fail=false;throw new Error('storage full')}
    return open(...args);
  };
  v.click('save');await v.until(()=>!v.get('editError').hidden,'write blocked');
  assert.match(v.get('editError').textContent,/still here/);assert(v.get('editor').open);
  assert.equal(v.get('password').value,password);assert.deepEqual(await v.record(),initial);
  assert.equal((await drafts(v)).length,1);
  v.click('save');await v.until(()=>!v.get('editor').open);
  assert.equal(v.get('accounts').children.length,1);
  assert.equal((await drafts(v)).length,0);
});
test('a changed login is never silently replaced by a restored draft',async t=>{
  const {v,pass}=await start(t);
  populate(v,randomUUID());v.click('save');await v.until(()=>!v.get('editor').open);
  v.click(v.get('accounts').querySelector('.identity'));v.click('edit');v.fill('label','Old draft');
  await stored(v);v.click(v.get('editor').querySelector('[data-close]'));v.click('finishLater');
  await v.until(()=>!v.get('editor').open);
  const w=await session(t,{db:v.db});await unlock(w,pass);
  w.click(w.get('accounts').querySelector('.identity'));w.click('edit');w.fill('label','New saved name');
  w.click('save');await w.until(()=>!w.get('editor').open);
  await resume(w);
  assert.match(w.get('editError').textContent,/original login changed/);
  assert.equal(w.get('password').value,'');assert.equal(w.get('label').value,'Old draft');
  assert.equal(w.get('editTitle').textContent,'Add password');
  w.click('save');await w.until(()=>w.get('editError').textContent.includes('Add a password'));
  assert.equal(w.get('accounts').children.length,1);
  assert(w.get('accounts').textContent.includes('New saved name'));
});
test('code-only draft keeps its correct linked account, and pressing Escape twice keeps editing',async t=>{
  const {v}=await start(t);
  populate(v,randomUUID());v.click('save');await v.until(()=>!v.get('editor').open);
  v.click('codes');v.click('start');
  const id=v.get('accountSelect').options[1].value;
  v.fill('accountSelect',id);v.fill('seed',seed);await stored(v);
  v.get('editor').dispatchEvent(event(v,'cancel'));v.get('editor').dispatchEvent(event(v,'cancel'));
  assert(v.get('closeChoices').hidden);assert(v.get('editor').open);
  v.click(v.get('editor').querySelector('[data-close]'));v.click('finishLater');
  await v.until(()=>!v.get('editor').open);await resume(v);
  assert(v.get('accountFields').hidden);assert.equal(v.get('accountSelect').value,id);
  assert.equal(v.get('seed').value,seed);v.click('save');
  await v.until(()=>v.get('detail').open);
  assert.equal(v.get('detailTitle').textContent,title);
  assert.equal(v.get('accounts').children.length,1);
});
test('a late QR scan never replaces a newly typed key or a different entry',async t=>{
  const {v}=await start(t,{qr:'otpauth://totp/Fixture?secret='+seed});
  let release;
  v.w.createImageBitmap=()=>new Promise(resolve=>{release=()=>resolve({width:20,height:20,close(){}})});
  v.click('setup');v.file('qrFile',{type:'image/png',size:300});
  v.fill('seed','MANUAL');release();await v.until(()=>!v.get('scan').disabled);
  assert.equal(v.get('seed').value,'MANUAL');
  v.file('qrFile',{type:'image/png',size:300});
  v.click(v.get('editor').querySelector('[data-close]'));v.click('discardChanges');
  await v.until(()=>!v.get('editor').open);
  v.click('start');release();await new Promise(r=>setTimeout(r,10));
  assert.equal(v.get('seed').value,'');assert(!v.get('save').disabled);
});
