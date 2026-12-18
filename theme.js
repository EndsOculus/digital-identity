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
