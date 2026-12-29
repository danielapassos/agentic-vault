import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {sections,research} from './handbook.mjs';
import {guideSections} from './guide-sections.mjs';
const read=name=>readFileSync('client/'+name,'utf8').replaceAll('\r\n','\n');
const digest=value=>"'sha256-"+createHash('sha256').update(value).digest('base64')+"'";
const escape=text=>text.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const options=values=>Object.entries(values).map(([value,{name}])=>'<option value="'+value+'">'+escape(name)+'</option>').join('');
const block=([title,body,links])=>'<h3>'+escape(title)+'</h3><p>'+escape(body)+'</p>'+
 (links?'<div class="sources">'+links.map(([name,url])=>'<a rel="noopener noreferrer" target="_blank" href="'+url+'">'+
   (title.startsWith('Owner only · ')?'Owner only · ':'')+escape(name)+'</a>').join('')+'</div>':'');
const taskSetup=`<div class="taskSetup" id="secure-form"><span id="saved-login"></span>
 <div class="choices">
   <label>Task<select id="requestTask"><option value="creator">Creator engagement</option><option value="trends">Cloud Trends and Culture</option><option value="threads_reader">Collect and verify Threads posts</option><option value="signins">Check creator sign-ins</option></select></label>
   <label>Step<select id="requestPermission"><option value="check">Test plugin access</option><option value="hosted">Use a saved login in a separate browser</option><option value="device">Use the browser’s secure form</option><option value="once">Request a manual handoff</option><option value="ask">Owner only · Save a permission</option></select></label>
   <label id="onceSiteRow" hidden>Website<select id="onceSite" disabled><option value="">Choose a website</option><option value="instagram">Instagram</option><option value="threads">Threads</option><option value="tiktok">TikTok</option></select></label>
 </div>
 <p class="small" id="taskLimit"></p>
 <code id="requestDirective"></code>
 <div class="links"><button class="primary" id="copyReviewDirective">Copy instructions</button><a href="/#access" id="openPermissions" hidden>Owner only · Manage permissions</a><a href="/#requests">Owner only · Review requests</a><a href="/#bridges">Owner only · Test sign-in bridges</a></div>
 <p role="status" class="small" id="requestCopyStatus" hidden></p>
</div>`;
const downloadPath='/creator-access.zip';
const example=['python3 -m venv .venv','.venv/bin/python -m pip install -r requirements-tested.txt','.venv/bin/python -m creator_access autofill-demo'].join('\n');
function chapter([id,title,items],plain=false){
  const body=items.map((item,i)=>{
    const normal=plain?'**'+item[0]+'**  \n'+item[1]:block(item);
    if(id==='requests'&&i===0&&!plain)return normal+taskSetup;
    if(id==='linux'&&i===1){
      const sha=createHash('sha256').update(readFileSync('companion/Creator-Access.zip')).digest('hex');
      const prep=['/usr/bin/python3 -I linux_setup.py check','/usr/bin/python3 -I linux_setup.py prepare','/usr/bin/python3 -I -B -S linux-stage/runtime/host_runner.py check-runtime'].join('\n');
      if(plain)return normal+'\n\n[Download Creator Access]('+downloadPath+') · [Open Hosted](/#hosted)\n\nZIP SHA-256 '+sha+'\n\n```sh\n'+prep+'\n```';
      return normal+'<div class="links"><a href="'+downloadPath+'" download>Download Creator Access</a><a href="/#hosted">Owner only · Open Hosted</a></div>'+
        '<p class="small">ZIP SHA-256</p><code class="digest">'+sha+'</code><code>'+escape(prep)+'</code>';
    }
    if(id==='standby'&&i===1){
      if(plain)return normal+'\n\n[Download Creator Access]('+downloadPath+') · [Open Hosted](/#hosted)';
      return normal+'<div class="links"><a href="'+downloadPath+'" download>Download Creator Access</a><a href="/#hosted">Owner only · Open Hosted</a></div>';
    }
    if(id!=='autofill'||i!==1)return normal;
    if(plain)return normal+'\n\n[Download Creator Access]('+downloadPath+')\n\n```sh\n'+example+'\n```';
    return normal+'<p class="getApp"><a href="'+downloadPath+'" download>Download Creator Access <span>ZIP · Python 3.11+</span></a></p><code>'+escape(example)+'</code>';
  });
  if(plain&&id==='standby'){
    // Never page between the preflight and the start, result and recovery rules.
    const first=items.findIndex(([label])=>label==='Agent preflight');
    if(first<1)throw Error('Missing hosted preflight');
    const procedure=body.splice(first);
    body.push(procedure.join('\n\n'));
  }
  return plain?[id,'## '+title,body]:'<section id="'+id+'"><h2>'+escape(title)+'</h2>'+body.join('')+'</section>';
}
export function guide(){
  const logic=read('guide-data.js');
  const {platforms,signals,directive}=Function(logic+'\nreturn {platforms,signals,directive};')();
  const js="(()=>{\n'use strict';\n"+logic+read('guide.js')+'\n})();';
  const css=read('library.css')+'\n'+read('guide.css');
  const lock=read('lock.svg').trim();
  const csp="default-src 'none'; script-src "+digest(js)+"; style-src "+digest(css)+
    "; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'";
  const links=[...sections.map(([k,name])=>[k,name]),['reference','Research & sources']];
  const page=read('guide.html').replace('<!--POLICY-->',()=>csp)
    .replace('<!--LOCK-->',()=>lock)
    .replace('<!--ICON-->',()=>encodeURIComponent(lock.replace('currentColor','#175aff')))
    .replace('<!--DIRECTIVE-->',()=>escape(directive))
    .replace('<!--PLATFORMS-->',()=>options(platforms)).replace('<!--SIGNALS-->',()=>options(signals))
    .replace('<!--CONTENTS-->',()=>links.map(([k,name])=>'<a href="#'+k+'">'+escape(name)+'</a>').join(''))
    .replace('<!--CHAPTERS-->',()=>sections.map(section=>chapter(section)).join(''))
    .replace('<!--RESEARCH-->',()=>research.map(block).join(''))
    .replace('/*STYLE*/',()=>css).replace('/*APP*/',()=>js);
  // Preserve the exact Markdown blocks, including embedded links and fenced examples.
  const chapters=[['safety','# Creator Vault agent guide',[directive]],
    ...sections.map(section=>chapter(section,true)),
    ['platforms','## Platforms',Object.entries(platforms).map(([k,p])=>'- '+k+' — '+p.note)],
    ['warnings','## Warning categories',Object.entries(signals).map(([k,s])=>'### '+k+' — '+s.name+'\n\n'+s.status+' · '+s.action+'\n\n'+s.steps.map((v,i)=>(i+1)+'. '+v).join('\n'))],
    ['research','## Research and sources',research.map(([title,body,links])=>'### '+title+'\n\n'+body+'\n\n'+links.map(([name,url])=>'['+name+']('+url+')').join(' · '))]
  ];
  const manual=chapters.flatMap(([,heading,blocks])=>[heading,...blocks]).join('\n\n');
  return {page,csp:csp+"; frame-ancestors 'none'",logic,manual,sections:guideSections(chapters)};
}
