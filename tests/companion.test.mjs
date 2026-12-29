import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import app from '../worker/index.js';
const fetchHere=(path,owner=true,method='GET')=>app.fetch(new Request('https://vault.example'+path,{
  method,headers:owner?{'oai-authenticated-user-id':'fixture-owner'}:{}
}),{});
test('companion download requires a Site identity and serves only a fixed, non-executable archive',async()=>{
 const path='/creator-access.zip';
 assert.equal((await fetchHere(path,false)).status,403);
 assert.equal((await fetchHere(path+'?x=1')).status,403);
 assert.equal((await fetchHere(path,true,'POST')).status,404);
 const res=await fetchHere(path);
 assert.equal(res.status,200);
 assert.equal(res.headers.get('content-type'),'application/zip');
 assert.match(res.headers.get('content-disposition'),/^attachment; filename="Creator-Access.zip"$/);
 assert.match(res.headers.get('cache-control'),/no-store/);
 assert.equal(res.headers.get('x-content-type-options'),'nosniff');
 const archive=Buffer.from(await res.arrayBuffer());
 assert.equal(archive.compare(readFileSync('companion/Creator-Access.zip')),0);
 assert(archive.includes('Creator-Access/README.md')&&archive.includes('creator_access/autofill.py'));
 for(const filename of ['creator_access/standby.py','creator_access/private_code.py','creator_access/relay.py','STANDBY.md','creator-standby@.service','tests/test_standby.py','creator_access/device.py','creator-link@.service','host_runner.py','linux_setup.py','linux-runtime.lock','linux-release.json','LINUX.md','tests/test_linux.py']){
   assert(archive.includes('Creator-Access/'+filename));
 }
 for(const marker of ['.env.local','.sqlite','__pycache__','.cvfill','.cvpair','.coverage']){
   assert(!archive.includes('Creator-Access/'+marker));
 }
});
test('the owner has matching sync and autofill setup instructions, separate from agent permissions',async()=>{
 const guide=await (await fetchHere('/guide')).text();
 const text=await (await fetchHere('/guide.md')).text();
 for(const page of [guide,text]){
   for(const item of ['Open synced vault','Turn on sync','autofill-demo','/creator-access.zip','Never accept','Ctrl-C','owner approval of costs'])assert(page.includes(item),item);
 }
 assert(guide.includes('<section id="autofill">')&&guide.includes('<section id="sync">'));
 assert(guide.includes('href="/creator-access.zip" download'));
});
