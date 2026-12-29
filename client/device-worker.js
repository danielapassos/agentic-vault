// Runs once in a disposable worker. The only input for a real export is a
// private MessagePort from the unlocked vault worker. No database imports.
'use strict';
const demoUnlock = 'Studio practice file 2026';
const demoDevice = Object.freeze({origin:'https://studio.example',username:'sample@example.invalid',
  password:'Fictional-only-42!',filePass:demoUnlock});
function deviceCheck(row){
  if(!row||Object.keys(row).sort().join()!=='filePass,origin,password,username'||
    typeof row.origin!=='string'||(row.origin!==demoDevice.origin&&
    !/^https:\/\/(?:www\.)?(?:instagram|threads|tiktok)\.com$/.test(row.origin)))throw Error();
  for(const [value,limit] of [[row.username,180],[row.password,512],[row.filePass,512]]){
    if(typeof value!=='string'||!value.trim()||value.length>limit||
      /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069\ufffe\uffff]/.test(value))throw Error();
  }
  if(row.filePass.trim().length<20||row.filePass===row.password||
     (row.filePass===demoUnlock&&Object.keys(demoDevice).some(k=>row[k]!==demoDevice[k])))throw Error();
}
async function deviceFile(row){
  deviceCheck(row);
  if(!self.crypto?.subtle)throw Error();
  const {Kdbx,Credentials,ProtectedValue,Consts,Int64,VarDictionary}=self.deviceLib;
  const credentials=()=>new Credentials(ProtectedValue.fromString(row.filePass));
  const db=Kdbx.create(credentials(),'AutoFill');
  db.setVersion(4);
  db.setKdf(Consts.KdfId.Aes);
  db.header.kdfParameters.set('R',VarDictionary.ValueType.UInt64,new Int64(2000000));
  const entry=db.createEntry(db.getDefaultGroup());
  entry.autoType.enabled=false;
  entry.fields.set('Title',row.origin.slice(8));
  entry.fields.set('URL',row.origin);
  entry.fields.set('UserName',row.username);
  entry.fields.set('Password',ProtectedValue.fromString(row.password));
  const bytes=await db.save();
  // Only re-open the bytes just created. No untrusted KDBX/XML inputs.
  const check=await Kdbx.load(bytes.slice(0),credentials());
  const rows=check.getDefaultGroup().entries;
  const got=rows[0]?.fields;
  if(check.header.versionMajor!==4||rows.length!==1||got.get('URL')!==row.origin||
     got.get('UserName')!==row.username||got.get('Password').getText()!==row.password||
     rows[0].autoType.enabled||got.has('otp'))throw Error();
  return bytes;
}
let started=false;
self.onmessage=async({data})=>{
  if(started)return;
  started=true;
  try{
    let record;
    if(data==='practice')record=demoDevice;
    else if(data instanceof MessagePort){
      record=await new Promise((resolve,reject)=>{
        data.onmessage=event=>{data.close();resolve(event.data)};
        data.onmessageerror=()=>{data.close();reject(Error())};
      });
    }else throw Error();
    const bytes=await deviceFile(record);
    self.postMessage({bytes},[bytes]);
  }catch{self.postMessage({failed:true})}
};
