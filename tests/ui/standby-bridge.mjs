// Local child process only. No HTTP server. Uses the real owner UI, Worker,
// SQL migrations and tools with a synthetic identity and in-memory data.
import assert from 'node:assert/strict';
import {createInterface} from 'node:readline';
import {hostRequest,prepare,secret,seed,name} from './host-fixture.mjs';
import {close} from './permissions-helper.mjs';

const cleanups=[],t={after:fn=>cleanups.push(fn)};
const [platform,mode]=process.argv.slice(2);
try{
 const {v,f,arm,owner,button}=await prepare(t,{platform});
 let signup,args,report;
 const read=()=>f.rpc('read_hosted_check',args);
 const send=data=>process.stdout.write(JSON.stringify(data)+'\n');
 for await (const line of createInterface({input:process.stdin})){
  const request=JSON.parse(line);
  if(request.op==='link-local'){
    v.get('deviceSetup').open=true;v.fill('deviceCode',request.device);v.click('connectDevice');
    await v.until(()=>button('prepare'),'connected host');
    v.click(button('prepare'));await v.until(()=>f.log.some(op=>op.op==='prepareDevice'),'ready to prepare');
    send({linked:true});
  }else if(request.op==='arm-local'){
    if(mode==='ok'){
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
    }else args=await arm(signup.host,{include:mode!=='manual'});
    assert.equal((await read()).status,'armed');
    close(v);v.click('lock');
    send({ready:true});
  }else if(request.op==='trigger-local'){
    assert.equal((await f.rpc('start_hosted_check',args)).status,'queued');
    send({ready:true});
  }else if(request.op==='revoke-local'){
    assert.equal((await f.inbox({op:'revoke',id:owner.id})).status,200);
    send({stopped:true});
  }else if(request.op==='outcome-local'){
    const result=await read();
    if(report){
      const receipt=await f.read(report);
      assert.equal(receipt.state,result.status);assert.equal(receipt.result,result.result);
      assert.equal(receipt.platform,platform);assert(receipt.readOnly);
      for(const x of [report,signup.host,signup.proof,args.run,args.trigger,owner.binding,owner.id,name,secret,seed])assert(!JSON.stringify(receipt).includes(x));
    }
    assert.deepEqual(await f.rpc('start_hosted_check',args),result);
    const stored=f.DB.prepare('SELECT * FROM standby_checks').bind().all().results;
    assert.equal(stored.length,1);assert.equal(stored[0].ticket,null);assert.equal(stored[0].lease,null);
    const safe=JSON.stringify({stored,result});
    for(const value of [name,seed,secret,signup.proof,args.trigger])assert(!safe.includes(value));
    send(result);
  }else{
    if(request.op==='register')signup=request;
    const result=await hostRequest(f,request);
    send({status:result.status,body:await result.json()});
  }
 }
}finally{for(const cleanup of cleanups.reverse())await cleanup()}
