import {readFileSync,writeFileSync} from 'node:fs';
import {render} from './page.mjs';
import {library} from './library.mjs';
import {guide} from './guide.mjs';
const agents=render(),vault=library(),docs=guide();
const constants={PAGE:agents.page,CSP:agents.csp,LIBRARY:vault.page,LIBRARY_CSP:vault.csp,GUIDE:docs.page,GUIDE_CSP:docs.csp,MANUAL:docs.manual};
constants.GUIDE_SECTIONS=docs.sections;
constants.COMPANION=readFileSync('companion/Creator-Access.zip').toString('base64');
writeFileSync('worker/index.js',Object.entries(constants).map(([key,value])=>'const '+key+'='+JSON.stringify(value)+';\n').join('')+docs.logic+'\n'+readFileSync('client/permission-ids.js','utf8')+'\n'+readFileSync('worker/sync.js','utf8')+'\n'+readFileSync('worker/reviews.js','utf8')+'\n'+readFileSync('worker/owner-prompts.js','utf8')+'\n'+readFileSync('worker/standby.js','utf8')+'\n'+readFileSync('client/host-proof.js','utf8')+'\n'+readFileSync('worker/delivery.js','utf8')+'\n'+readFileSync('worker/service.js','utf8'));
