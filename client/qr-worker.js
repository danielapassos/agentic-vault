// Runs apart from the vault worker. Restrict to one bounded image per worker.
self.onmessage=event=>{
  const {pixels,width,height}=event.data;
  try{
    if(!Number.isInteger(width)||!Number.isInteger(height)||width<21||height<21||
       width>2048||height>2048||pixels.length!==4*width*height)throw Error();
    const result=jsQR(pixels,width,height,{inversionAttempts:'attemptBoth'});
    const value=result?.data;
    postMessage(typeof value==='string'&&value.length<=2048&&/^otpauth:\/\/totp\//i.test(value)?value:null);
  }catch{postMessage(null)}
  finally{pixels.fill(0)}
};
