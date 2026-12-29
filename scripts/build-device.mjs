// Run only in the isolated build directory described in client/vendor/README.md.
import {build} from 'esbuild';
import {readFileSync,writeFileSync} from 'node:fs';
const read=path=>readFileSync(path,'utf8').trimEnd();
const out=await build({
  stdin:{resolveDir:process.cwd(),contents:`
    import {DOMParser,XMLSerializer} from '@xmldom/xmldom';
    import {Kdbx,Credentials,ProtectedValue,Consts,Int64,VarDictionary} from './package/lib/index.ts';
    self.DOMParser=DOMParser;self.XMLSerializer=XMLSerializer;
    self.deviceLib={Kdbx,Credentials,ProtectedValue,Consts,Int64,VarDictionary};
  `},
  bundle:true,write:false,platform:'browser',mainFields:['module','main'],
  charset:'ascii',target:'es2022',minify:true,format:'iife',legalComments:'inline',
  drop:['console'],define:{global:'globalThis'},alias:{crypto:'./web-only.js'}
});
writeFileSync('device-lib.js',out.outputFiles[0].text);
writeFileSync('device-LICENSE.txt',[
 'kdbxweb 2.1.1',read('package/LICENSE'),'@xmldom/xmldom 0.9.12',read('node_modules/@xmldom/xmldom/LICENSE'),
 'fflate 0.8.4',read('node_modules/fflate/LICENSE')
].join('\n\n')+'\n');
