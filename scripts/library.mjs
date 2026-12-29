import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const read=name=>readFileSync('client/'+name,'utf8').replaceAll('\r\n','\n');
const integrity=content=>"'sha256-"+createHash('sha256').update(content).digest('base64')+"'";
const paths={
  inbox:'M3 14 6.35 5.4Q6.65 5 7.35 5h9.3q.7 0 1 .4L21 14v4q0 1.25-1.3 1.25H4.3Q3 19.25 3 18zM3 14h5.3l1.65 2h4.1l1.65-2H21',
  settings:'M3 7h3m5 0h10M3 17h10m5 0h3 M6 7a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0-5 0 M13 17a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0-5 0',
  lock:'M7 10V7a5 5 0 0 1 10 0v3M6.5 10h11q2 0 2 2v7q0 2-2 2h-11q-2 0-2-2v-7q0-2 2-2M12 14v3',
  plus:'M5 12h14M12 5v14',close:'M5.5 5.5l13 13m0-13-13 13',down:'M6 9l6 6 6-6',
  key:'M13.7 14.3a6.1 6.1 0 1 0-4-4L2.8 17v4h4v-2.8h2.8v-2.7h2.8zM15.4 7.6a.96.96 0 1 0 1.92 0a.96.96 0 1 0-1.92 0',
  timer:'M9.5 2h5M12 2v3M18.4 6.8l1.8-1.9M12 9v4l2.6 1.6M4 13a8 8 0 1 0 16 0a8 8 0 1 0-16 0',
  search:'M3.4 10.4a7 7 0 1 0 14 0a7 7 0 1 0-14 0M15.7 15.7l5 5',
  device:'M5 4h14q2 0 2 2v10H3V6q0-2 2-2M2 19h20',
  spark:'M10 4c0 5.4 2.6 8 8 8-5.4 0-8 2.6-8 8 0-5.4-2.6-8-8-8 5.4 0 8-2.6 8-8M19 2v6m-3-3h6',
  eye:'M2 12s3.8-7 10-7 10 7 10 7-3.8 7-10 7S2 12 2 12Zm7 0a3 3 0 1 0 6 0 3 3 0 1 0-6 0',
  qr:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h3v3h4v4m-7 0h2m5-7h.1',
  copy:'M9 8h10q2 0 2 2v9q0 2-2 2H9q-2 0-2-2v-9q0-2 2-2ZM3 15V5q0-2 2-2h10'
};
export function library(){
  const worker=read('common.js')+'\n'+read('fill-worker.js')+'\n'+read('private-code-worker.js')+'\n'+read('vault-worker.js');
  const decoder=read('vendor/jsQR-1.4.0.js');
  if(createHash('sha256').update(decoder).digest('hex')!=='bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859')throw Error('Unexpected QR decoder');
  const qrWorker='/* jsQR 1.4.0, github.com/cozmo/jsQR\n'+read('vendor/jsQR-LICENSE.txt')+'\n*/\n'+
    '(function(){const module=undefined,exports=undefined,define=undefined;\n'+decoder+'\n})();\n'+read('qr-worker.js');
  const deviceLib=read('vendor/device-lib.js');
  if(createHash('sha256').update(deviceLib).digest('hex')!=='34b0f74bf84853cc958518e8d69a731983d1091ee6394c385bcdf5536817a4ec')throw Error('Unexpected AutoFill library');
  const deviceWorker='/*\n'+read('vendor/device-LICENSE.txt')+'*/\n'+deviceLib+'\n'+read('device-worker.js');
  const practiceWorker=read('common.js')+'\n'+read('fill-worker.js')+'\n'+read('bridge-check.js');
  const js=read('library.js')
    .replace('/*BRIDGES*/',()=>read('library-bridges.js'))
    .replace('/*BRIDGE_WORKER*/',()=>JSON.stringify(practiceWorker).replaceAll('<','\\u003c'))
    .replace('/*DEVICE_WORKER*/',()=>JSON.stringify(deviceWorker).replaceAll('<','\\u003c'))
    .replace('/*DRAFTS*/',()=>read('library-drafts.js'))
    .replace('/*QR*/',()=>read('library-qr.js'))
    .replace('/*QR_WORKER*/',()=>JSON.stringify(qrWorker).replaceAll('<','\\u003c'))
    .replace('/*INBOX*/',()=>read('card-protocol.js').replace(/^export /gm,'')+'\n'+read('library-inbox.js')+'\n'+read('library-chat.js'))
    .replace('/*ACCESS*/',()=>read('permission-ids.js')+'\n'+read('library-access.js')+'\n'+read('library-standby.js')+'\n'+read('library-private-code.js')+'\n'+read('private-code-storage.js')+'\n'+read('host-proof.js')+'\n'+read('library-delivery.js'))
    .replace('/*FILL*/',()=>read('library-fill.js'))
    .replace('/*SYNC*/',()=>read('library-sync.js'))
    .replace('/*STORAGE*/',()=>read('library-storage.js'))
    .replace('/*WORKER*/',()=>JSON.stringify(worker).replaceAll('<','\\u003c'));
  const css=read('library.css');
  const csp="default-src 'none'; script-src "+integrity(js)+"; style-src "+integrity(css)+
    "; worker-src blob:; img-src data:; connect-src __SYNC_URL__; frame-src 'none'; object-src 'none'; form-action 'none'; base-uri 'none'";
  const lock=read('lock.svg').trim();
  const page=read('library.html').replace('<!--BRIDGES_DIALOG-->',()=>read('bridges.html')).replace('<!--ACCESS_DIALOG-->',()=>read('access.html')).replace('<!--INBOX_DIALOG-->',()=>read('inbox.html')).replace('<!--FILL_DIALOG-->',()=>read('fill.html')).replace('<!--SYNC_DIALOG-->',()=>read('sync.html')).replace('<!--POLICY-->',()=>csp)
   .replaceAll('<!--LOCK-->',lock).replace('<!--ICON-->',()=>encodeURIComponent(lock.replace('currentColor','#175aff')))
   .replace('<!--CARDS-->',()=>read('cards.svg'))
   .replace(/<!--i:(\w+)-->/g,(_,name)=>{
     if(!paths[name])throw Error('Unknown icon '+name);
     return '<svg class="line" viewBox="0 0 24 24" aria-hidden="true"><path d="'+paths[name]+'"/></svg>';
   })
   .replace('/*STYLE*/',()=>css).replace('/*APP*/',()=>js);
  if(/registerTool|modelContext|sendBeacon|XMLHttpRequest|\/api\/(?!vault-sync|task-reviews)|<script\s+src|<\/script/i.test(js)||
    /<!--\w+-->|\/\*[A-Z]+\*\//.test(page))throw Error('Unexpected library content');
  return {page,csp:csp+"; frame-ancestors 'none'"};
}
