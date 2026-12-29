import {readFileSync} from 'node:fs';
const read=file=>readFileSync(file,'utf8').replaceAll('\r\n','\n');
export function chatCard(){
 const home=read('worker/reviews.js').match(/^const ownerHome='(https:\/\/[a-z0-9.-]+\/)';$/m)?.[1];
 if(!home||new URL(home).origin+'/'!==home)throw Error('Set a fixed HTTPS owner origin.');
 const core=read('client/card-protocol.js')+'\n'+read('client/card-session.mjs').replace(/^import .* from '\.\/card-protocol\.js';$/m,'');
 const js="(()=>{'use strict';const HOME="+JSON.stringify(home)+';\n'+core.replace(/^export /gm,'')+'\n'+read('client/chat-widget.js')+'\n})();';
 if(/<\/script|\b(?:fetch|eval|XMLHttpRequest|sendBeacon|localStorage|sessionStorage|indexedDB|innerHTML|document\.cookie)\b|^import /mi.test(js))throw Error('Unexpected card privilege');
 return read('client/chat-widget.html').replace('/*APP*/',()=>js);
}
