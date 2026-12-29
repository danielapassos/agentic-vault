// Local child process only. No HTTP server. Uses the real owner UI, Worker,
// SQL migrations and tools with a synthetic identity and in-memory data.
import assert from 'node:assert/strict';
import {createInterface} from 'node:readline';
import {hostRequest,prepare,secret,seed,name} from './host-fixture.mjs';
import {session} from './helpers.mjs';
import {close,permissions} from './permissions-helper.mjs';

const cleanups=[],t={after:fn=>cleanups.push(fn)};
const [platform,mode]=process.argv.slice(2);
const single=mode.startsWith('private_');
const manual=['private_manual','private_resume','private_form','private_tampered'].includes(mode);
const sample='031457';
const invite=mode==='private_chat'||mode==='private_form';
try{
 let {v,f,arm,owner,button,pass}=await prepare(t,{platform});
 const setupCopies=[...v.copies];
 let signup,args,report;
 const read=()=>invite?f.read(report):f.rpc('read_hosted_check',args);
 const send=data=>process.stdout.write(JSON.stringify(data)+'\n');
 for await (const line of createInterface({input:process.stdin})){
  const request=JSON.parse(line);
  if(request.op==='clock-local'){
    assert(single);const time=request.time;Date.now=()=>time;v.clock[0]=BigInt(time);
    send({set:true});
  }else if(request.op==='link-local'){
    v.get('deviceSetup').open=true;v.fill('deviceCode',request.device);v.click('connectDevice');
    await v.until(()=>button('prepare'),'connected host');
    if(invite){
      const pending=await f.rpc('request_hosted_signin',{platform,task:'creator'});
      assert.equal(pending.status,'pending_owner');
      report=pending.id;
      assert.equal((await read()).status,'pending_owner');
      close(v);await permissions(v);v.click('showHosted');
      assert(v.get('hostedRequests').textContent.includes(pending.reference));
      assert(!v.get('hostedChoices').querySelector('button[data-hosted="prepare"]'));
      assert(!f.log.some(op=>op.op==='prepareDevice'||op.op==='standbyArm'));
    }
    v.click(button('prepare'));await v.until(()=>f.log.some(op=>op.op==='prepareDevice'),'ready to prepare');
    send({linked:true});
  }else if(request.op==='arm-local'){
    if(invite){
      await v.until(()=>!v.get('hostedOptions').hidden,'owner review');
      assert(v.get('hostedFinger').readOnly&&!v.get('hostedInvite').hidden&&v.get('hostedSeed').hidden);
      assert(v.get('hostedStartLabel').hidden&&v.get('hostedStart').value==='now');
      assert(!v.get('hostedConsent').checked&&!v.get('hostedShare').checked&&v.get('standbySubmit').disabled);
      v.fill('hostedCodeMode',manual?'manual':'saved');
      v.click('hostedConsent');assert(v.get('standbySubmit').disabled);
      v.click('hostedShare');assert(v.get('standbySubmit').disabled&&!v.get('hostedConsent').checked);
      v.click('hostedConsent');v.click('standbySubmit');
      await v.until(()=>button('stop')||!v.get('accessError').hidden,'immediate owner start');
      assert(button('stop'),v.get('accessError').textContent);
      assert(!button('copy')&&!button('copyReport')&&button('endReport'));
      assert.deepEqual(v.copies,setupCopies);assert(!v.get('hostedRequests').textContent);
      const queued=await read();
      assert.equal(queued.status,'hosted_report');assert.equal(queued.state,'queued');
      for(const x of [name,seed,secret,report])assert(!JSON.stringify(f.log).includes(x));
    }else if(mode==='ok'){
      await v.until(()=>!v.get('hostedOptions').hidden,'linked pairing');
      assert(v.get('hostedFinger').readOnly&&v.get('standbySubmit').disabled);
      v.click('hostedCode');v.click('hostedConsent');v.click('standbySubmit');
      await v.until(()=>button('copy'),'armed');v.click(button('copy'));
      await v.until(()=>v.copies.at(-1)?.includes('trigger='));
      const message=v.copies.at(-1);
      args={task:'creator',platform,run:message.match(/run=([a-f0-9]{32})/)[1],trigger:message.match(/trigger=([a-f0-9]{32})/)[1]};
      v.click(button('shareReport'));await v.until(()=>button('copyReport'));v.click(button('copyReport'));
      await v.until(()=>v.copies.at(-1)?.includes('hosted_report'));
      report=v.copies.at(-1).match(/id=([a-f0-9]{32})/)[1];
      assert.equal((await f.read(report)).state,'armed');
    }else if(single){
      args=await arm(signup.host,{codeMode:manual?'manual':'saved'});
      assert.match(v.copies.at(-1),/Never collect codes/);
    }else args=await arm(signup.host,{include:mode!=='manual'});
    if(!invite)assert.equal((await read()).status,'armed');
    if(!single){close(v);v.click('lock')}
    send({ready:true});
  }else if(request.op==='trigger-local'){
    assert.equal((await f.rpc('start_hosted_check',args)).status,'queued');
    send({ready:true});
  }else if(request.op==='revoke-local'){
    assert.equal((await f.inbox({op:'revoke',id:owner.id})).status,200);
    send({stopped:true});
  }else if(request.op==='outcome-local'){
    const result=await read();
    if(invite){
      assert.equal(result.status,'hosted_report');assert.equal(result.state,'done');
      assert.equal(result.browser,'separate_agents_api');assert(result.readOnly);
      assert(!JSON.stringify(result).includes(report));
    }else if(report){
      const receipt=await f.read(report);
      assert.equal(receipt.state,result.status);assert.equal(receipt.result,result.result);
      assert.equal(receipt.platform,platform);assert(receipt.readOnly);
      for(const x of [report,signup.host,signup.proof,args.run,args.trigger,owner.binding,owner.id,name,secret,seed])assert(!JSON.stringify(receipt).includes(x));
    }
    if(!invite)assert.deepEqual(await f.rpc('start_hosted_check',args),result);
    const stored=f.DB.prepare('SELECT * FROM standby_checks').bind().all().results;
    assert.equal(stored.length,1);assert.equal(stored[0].ticket,null);assert.equal(stored[0].lease,null);
    assert.equal(stored[0].prompt_packet,null);assert.equal(stored[0].answer_packet,null);
    assert.equal(stored[0].prompt_id,null);
    const safe=JSON.stringify({stored,result});
    for(const value of [name,seed,secret,signup.proof,args?.trigger||report])assert(!safe.includes(value));
    send(result);
  }else{
    if(request.op==='register')signup=request;
    if(request.op==='askCode')assert(single);
    if(request.op==='takeCode'&&mode==='private_tampered'){
      await v.until(()=>v.get('hostedActive').textContent.includes('Verification unavailable.'),'tampered challenge rejected');
      assert(!v.doc.querySelector('#hostedActive .privateCode input'));
      assert(!f.log.some(x=>x.op==='standbyAnswer'));
    }else if(request.op==='takeCode'){
      assert(single);
      const action=await read();
      assert.equal(action.ownerAction,manual?'private_authenticator_form':undefined);
      if(manual){
        assert.equal(new URL(action.ownerUrl).hash,'#hosted');
        assert(!JSON.stringify(action).includes(request.challenge));
        assert.equal(new URL(action.ownerUrl).search,'');
      }
      if(manual){
        const active=()=>v.doc.querySelector('#hostedActive .privateCode input');
        await v.until(()=>active(),'a verified private prompt');
        if(mode==='private_form'){
          // The link opened a fresh tab on the original approving device.
          const old=v;old.hidden(true);
          v=await session(t,{...f,db:old.db,fragment:'#hosted'});
          v.clock[0]=old.clock[0];
          await v.until(()=>v.get('access').open&&!v.get('hostedUnlock').hidden,'locked link');
          assert(!active());
          v.click('hostedUnlock');v.fill('unlockPhrase',pass);v.click('unlock');
          await v.until(()=>active(),'resume from protected local box');
        }
        if(mode==='private_resume'){
          const old=active();old.value=sample;
          v.hidden(true);assert(!active()&&!v.get('access').open);assert.equal(old.value,'');
          v.hidden(false);v.fill('unlockPhrase',pass);v.click('unlock');
          await v.until(()=>!v.get('lock').hidden,'unlocked');
          await permissions(v);v.click('showHosted');await v.until(()=>active(),'resume original run');
          assert.equal(active().value,'');
        }
        assert.equal(active().type,'password');assert.equal(active().name,'');
        active().value=sample;v.click(active().closest('form').querySelector('button'));
      }
      await v.until(()=>f.log.some(x=>x.op==='standbyAnswer'),'one encrypted answer');
      assert.equal(f.log.filter(x=>x.op==='standbyAnswer').length,1);
      assert(!JSON.stringify(f.log).includes(sample));
      assert(!JSON.stringify(f.log).includes(seed));
      assert(!JSON.stringify(f.log).includes(secret));
      const relay=await read();
      assert(!JSON.stringify(relay).includes(request.challenge));
      assert(!('packet' in relay));assert(!('ownerAction' in relay));
      if(mode==='private_revoked')assert.equal((await f.inbox({op:'revoke',id:owner.id})).status,200);
    }
    const result=await hostRequest(f,request);
    send({status:result.status,body:await result.json()});
  }
 }
}finally{for(const cleanup of cleanups.reverse())await cleanup()}
