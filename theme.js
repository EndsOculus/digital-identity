(()=>{
 const system=matchMedia('(prefers-color-scheme: dark)');
 let choice='auto';
 try{choice=localStorage.getItem('eo-theme')||'auto'}catch{}
 function apply(){
   document.documentElement.dataset.mode=choice==='auto'?(system.matches?'dark':'light'):choice;
 }
 apply();
 system.addEventListener('change',apply);
 document.addEventListener('DOMContentLoaded',()=>{
  const menu=document.getElementById('theme');
  menu.value=choice;
  menu.onchange=()=>{
   choice=menu.value;
   apply();
   try{localStorage.setItem('eo-theme',choice)}catch{}
  };
 });
})();
let pgpLoad;
function loadPGP(){
  if(window.openpgp)return Promise.resolve();
  if(!pgpLoad)pgpLoad=new Promise((resolve,reject)=>{
    const script=document.createElement('script');
    const timer=setTimeout(done,45000);
    function done(){
      clearTimeout(timer);
      script.onload=script.onerror=null;script.remove();
      if(window.openpgp)resolve();
      else{pgpLoad=null;reject(Error('pgpLoad'))}
    }
    script.src='openpgp.min.js';
    script.integrity='sha384-jKDuyUFRJ2AxmzMjqWxr0OAs3+6BqnZdQLftfRT1KEXtBjeUgg1rX8rI0bvd/z9f';
    script.referrerPolicy='no-referrer';
    script.onload=script.onerror=done;
    document.head.append(script);
  });
  return pgpLoad;
}

function eoLocalTime(epochMillis,precision=19){
  const date=new Date(epochMillis);
  if(!Number.isFinite(date.getTime()))return '';
  let minutes=0;
  try{
    if(Intl.DateTimeFormat().resolvedOptions().timeZone){
      const offset=-date.getTimezoneOffset();
      if(Number.isInteger(offset)&&Math.abs(offset)<=840)minutes=offset;
    }
  }catch{}
  const abs=Math.abs(minutes);
  const zone=minutes?(minutes>0?'+':'-')+Math.floor(abs/60)+(abs%60?':'+String(abs%60).padStart(2,'0'):''):'';
  return new Date(date.getTime()+minutes*60000).toISOString().slice(0,precision).replace('T',' ')+' UTC'+zone;
}
