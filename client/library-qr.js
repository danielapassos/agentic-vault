// QR images stay local. A fallback decoder receives only RGBA pixels,
// in a disposable worker without a reference to the vault worker or the DOM.
const qrSource=/*QR_WORKER*/;
let qrStop=null,qrSequence=0,readingQr=false;
canScan=typeof window.createImageBitmap==='function'||!!(window.FileReader&&window.Image&&window.HTMLCanvasElement);
async function decodeImage(file){
  if(typeof window.createImageBitmap==='function')return createImageBitmap(file);
  const image=new Image();
  try{
    await new Promise((resolve,reject)=>{
      const reader=new FileReader();
      reader.onerror=reader.onabort=image.onerror=()=>reject(Error('image'));
      image.onload=()=>resolve();
      reader.onload=()=>{image.src=reader.result};
      reader.readAsDataURL(file);
    });
    return image;
  }catch{image.removeAttribute('src');throw Error('image')}
}
function stopScan(){
  qrSequence++;qrStop?.();qrStop=null;readingQr=false;
  message('qrStatus');$('qrFile').value='';$('scan').disabled=false;
}
function readPixels(bitmap){
  const scale=Math.min(1,2048/Math.max(bitmap.width,bitmap.height));
  const canvas=document.createElement('canvas');
  const width=canvas.width=Math.round(bitmap.width*scale),height=canvas.height=Math.round(bitmap.height*scale);
  const ctx=canvas.getContext('2d',{willReadFrequently:true});
  if(!ctx)throw Error();
  let pixels;
  try{
    ctx.fillStyle='#fff';ctx.fillRect(0,0,width,height);
    ctx.drawImage(bitmap,0,0,width,height);
    pixels=ctx.getImageData(0,0,width,height).data;
  }finally{canvas.width=canvas.height=0}
  return new Promise((resolve,reject)=>{
    const url=URL.createObjectURL(new Blob([qrSource],{type:'text/javascript'}));
    let qr;
    try{qr=new Worker(url)}finally{URL.revokeObjectURL(url)}
    const finish=value=>{
      clearTimeout(timer);qr.terminate();qrStop=null;
      if(value)resolve(value);else reject(Error());
    };
    const timer=setTimeout(()=>finish(null),7000);
    qrStop=()=>finish(null);qr.onerror=qrStop;
    qr.onmessage=e=>finish(e.data);
    try{qr.postMessage({pixels,width,height},[pixels.buffer])}catch{finish(null)}
  });
}
async function scanImage(file){
  if(!file||!canScan||busy||!unlocked||!$('editor').open||readingQr||$('dropCode').checked)return;
  const stamp=++qrSequence;
  const before=$('seed').value;
  const current=()=>stamp===qrSequence&&unlocked&&$('editor').open&&!expired();
  readingQr=true;$('save').disabled=$('scan').disabled=true;
  displayKey(true);message('qrStatus','Reading image on this device…');message('editError');
  let bitmap;
  try{
    if(!['image/png','image/jpeg','image/webp'].includes(file.type)||file.size>6000000)throw Error('image');
    bitmap=await decodeImage(file);
    if(!current())return;
    if(!bitmap.width||!bitmap.height||bitmap.width*bitmap.height>16000000)throw Error('image');
    let value;
    if(window.BarcodeDetector){
      let results;
      try{results=await new BarcodeDetector({formats:['qr_code']}).detect(bitmap)}catch{}
      if(!current())return;
      if(results?.length>1)throw Error('many');
      value=results?.[0]?.rawValue;
    }
    if(!value)value=await readPixels(bitmap);
    if(!current())return;
    const {seed}=await ask('qrSeed',{value});
    if(!current())return;
    if($('seed').value!==before||$('dropCode').checked){message('qrStatus','Your typed key was kept.');return}
    $('seed').value=seed;message('qrStatus','Authenticator key added. Save to see the code.');
    queueDraft();
  }catch(err){
    if(!current())return;
    message('qrStatus');
    message('editError',err.message==='image'?'Choose a PNG, JPEG or WebP image up to 6 MB and 16 megapixels.':
      err.message==='many'?'Crop the image to just one authenticator QR code.':
      'Couldn’t read an authenticator QR code. Crop the image or enter the setup key.');
  }finally{
    bitmap?.close?.();bitmap?.removeAttribute?.('src');
    if(stamp===qrSequence){
      readingQr=false;$('save').disabled=busy;$('scan').disabled=busy||$('dropCode').checked;
    }
  }
}
on('scan',()=>$('qrFile').click());
$('qrFile').addEventListener('change',()=>{
  const file=$('qrFile').files[0];$('qrFile').value='';scanImage(file);
});
$('editor').addEventListener('paste',event=>{
  if(!canScan||!$('closeChoices').hidden)return;
  const file=Array.from(event.clipboardData?.files||[]).find(x=>x.type.startsWith('image/'));
  if(file){event.preventDefault();scanImage(file)}
});
$('seed').addEventListener('input',()=>message('qrStatus'));
