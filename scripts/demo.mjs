// Offline example. Both selections use fictional data and the bundled Worker.
// No browser, server, enrollment or live tool is involved.
import assert from 'node:assert/strict';
import app from '../worker/index.js';
import {localDB} from './store.mjs';
import {verifyGuideSelection} from './verify-guide.mjs';

const DB = localDB();
const calls = [];
async function rpc(method, params) {
  const body = JSON.stringify({jsonrpc:'2.0', id:calls.length + 1, method, params});
  calls.push(params.name ?? method);
  const request = new Request('https://vault.example.invalid/mcp', {
    method:'POST', body, headers:{
      'content-type':'application/json', 'oai-authenticated-user-id':'fictional-demo'
    }
  });
  const response = await app.fetch(request, {DB});
  assert.equal(response.status, 200);
  const {result} = await response.json();
  assert(result && !result.isError);
  return result;
}

async function read(name, args) {
  assert(name === 'get_agent_guide_section' ||
    (name === 'read_signin_review' && args.id === 'connection_test'));
  const result = await rpc('tools/call', {name, arguments:args});
  return JSON.parse(result.content[0].text);
}

async function selection(ids) {
  const pages = {};
  for (const section of ids) {
    pages[section] = await read('get_agent_guide_section', {section});
  }
  return pages;
}

try {
  // 2 extra pages of background can hide a gap in the required reading.
  const sample = ['index','safety','start','tools','report','connections',
    'requests','requests-2','decisions','receipts','handoff'];
  const required = ['index','safety','start','decisions','receipts','handoff',
    'requests','requests-2','tools','linux','host-access','standby','standby-2'];
  const intent = {operation:'connection_test', section:'index', conditions:{vault_review:false}};
  const missing = required.filter(id => !sample.includes(id));
  const partial = await selection(sample);
  // The reader visits the mandatory host-access chapter before its linux prerequisite.
  assert.throws(() => verifyGuideSelection(partial, intent), {message:'Missing guide page host-access'});
  assert(!calls.includes('read_signin_review'));
  console.log('Offline example 1    ' + sample.length + ' pages returned, ' +
    (required.length - missing.length) + '/' + required.length + ' required pages present');
  console.log('Stopped before check    Missing ' + missing.join(', '));

  // Independent complete fixture. This is never an automatic retry of a live check.
  const complete = await selection(required);
  assert.deepEqual(verifyGuideSelection(complete, intent), required);
  const {tools} = await rpc('tools/list', {});
  const status = await read('read_signin_review', {id:'connection_test'});
  assert.equal(status.status, 'ready');
  assert.equal(status.reviewStore, 'available');
  assert.equal(status.statusReceipt.tool, 'read_signin_review');
  assert.equal(status.requestTool, 'request_signin_review');
  const fields = {
    read_signin_review:['id'], request_signin_review:['task','platform','signal','permission'],
    get_sync_link:[], request_one_time_handoff:['task','platform','signal'],
    claim_one_time_handoff:['task','platform','signal','id'],
    prepare_host_pairing:['task','platform','preparation'],
    stop_hosted_check:['task','platform','run','trigger'],
    read_hosted_check:['task','platform','run','trigger'],
    start_hosted_check:['task','platform','run','trigger']
  };
  for (const [name, keys] of Object.entries(fields)) {
    const tool = tools.find(t => t.name === name);
    assert.deepEqual(tool.inputSchema.required, keys);
    assert.deepEqual(Object.keys(tool.inputSchema.properties), keys);
  }
  assert.deepEqual(status.requiredFields, fields.request_signin_review);
  assert.deepEqual(status.hosted.requiredFields, fields.start_hosted_check);
  assert.deepEqual(status.hostManagement.prepare, fields.prepare_host_pairing);
  assert.deepEqual(status.hostManagement.stop, fields.stop_hosted_check);
  for (const flag of [status.requestCreated, status.credentialAccess, status.signInVerified,
    status.writePermissionVerified, status.hosted.hostVerified, status.hosted.runCreated]) {
    assert.equal(flag, false);
  }
  assert.equal(calls.filter(name => name === 'read_signin_review').length, 1);
  console.log('Offline example 2    ' + required.length + '/' + required.length +
    ' required pages verified, local tool fields match');
  console.log('ready    The local review store is readable. No login or host was checked.');
} finally {
  DB.close();
}
