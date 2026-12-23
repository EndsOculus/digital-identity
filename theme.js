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
