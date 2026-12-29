import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
const text=f=>readFileSync('client/'+f,'utf8');
const close='<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m6 6 12 12M6 18 18 6"/></svg>';
export function render(){
 const js=text('app.js').replace('/*CONNECTOR*/',()=>['webmcp.js','auth.js','connector.js'].map(text).join('\n'));
 const digest=createHash('sha256').update(js).digest('base64');
 const files=Object.fromEntries(['common','broker','provider'].map(f=>[f,text(f+'.js')]));
 const lock=text('lock.svg').trim();
 const page=text('index.html').replace('<!--GATE-->',()=>text('gate.html'))
  .replace('<!--LOCK-->',()=>lock)
  .replace('<!--ICON-->',()=>encodeURIComponent(lock.replace('currentColor','#175aff')))
  .replace('<!--CARDS-->',()=>text('cards.svg')).replaceAll('<!--CLOSE-->',close)
  .replace('/*STYLE*/',()=>text('style.css')+'\n'+text('gate.css'))
  .replace('/*BUNDLE*/',()=>JSON.stringify(files).replaceAll('<','\\u003c'))
  .replace('/*APP*/',()=>js)
  .replace('APPHASH',digest).replace('CONNECTIONS',"'self'");
 const csp=page.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)[1];
 if(/pass2|id="vault"|id="seed"|vault\.js|id="vaultFile"/.test(page))throw Error('Unintended vault content');
 if(!page.includes('registerTool')||/<!--[A-Z]+-->|\/\*[A-Z]+\*\//.test(page))throw Error('Incomplete client assembly');
 return {page,csp};
}
