// Round-trip fixture for the offline companion test. Only synthetic data.
import {createHash,randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {session} from './helpers.mjs';
const callbacks=[];
try {
 const raw=readFileSync(0,'utf8');
 const demo=JSON.parse(raw).origin==='https://studio.example';
 const v=await session({after:fn=>callbacks.push(fn)});
 v.clock[0]=BigInt(Date.now());
 v.click('start');await v.newPass(randomUUID());v.fill('website',demo?'https://studio.example':'https://www.tiktok.com');v.fill('username','fictional@example.invalid');
 v.fill('password','fictional-password-for-local-tests');v.click('setup');
 v.fill('seed','GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');v.click('save');await v.until(()=>v.get('detail').open);
 v.click('openFill');
 v.file('pairFile',{name:'synthetic.cvpair',size:raw.length,text:async()=>raw});
 await v.until(()=>!v.get('fillSubmit').disabled,'trusted pairing');
 v.fill('pairCheck',createHash('sha256').update(raw).digest('hex').slice(0,12));
 if(!demo){v.click('shareCode');v.fill('fillDuration','28800')}
 v.click('fillSubmit');
 await v.until(()=>v.downloads.length,'download');
 assert.equal(v.downloads.length,1);
 process.stdout.write(await v.downloads[0].text());
} finally {
 for(const close of callbacks)await close();
}
