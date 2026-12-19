const $=s=>document.querySelector(s), F='98A1FD328BFFCD3B8F4E33A9F5D1E1C5B60F842B';
function route(){
 const id=['check','keys','about'].includes(location.hash.slice(1))?location.hash.slice(1):'me';
 document.querySelectorAll('section').forEach(el=>el.hidden=el.id!==id);
 document.querySelectorAll('nav a').forEach(el=>el.toggleAttribute('aria-current',el.hash==='#'+(id==='about'?'me':id)));
 window.scrollTo(0,0);
}
window.addEventListener('hashchange',route);
route();
const field=$('#bars'),ns='http://www.w3.org/2000/svg';
const reduced=matchMedia('(prefers-reduced-motion: reduce)');
let paused=reduced.matches,elapsed=0,previous=0;
function node(tag,attr,parent){
 const el=document.createElementNS(ns,tag);
 for(const [k,v] of Object.entries(attr))el.setAttribute(k,v);
 parent.append(el);return el;
}
const swings=F.match(/..../g).map((group,n)=>{
 const pair=document.createElement('div');pair.className='pair';field.append(pair);
 const num=document.createElement('i');num.textContent=group;pair.append(num);
 const svg=node('svg',{viewBox:'0 0 52 99','aria-hidden':true},pair);
 const L=54+parseInt(group.slice(0,2),16)*.13,phase=parseInt(group.slice(2),16)/256*Math.PI*2;
 const limit=.24,dx=L*Math.sin(limit),bottom=5+L*Math.cos(limit);
 node('path',{d:`M${26-dx} ${bottom} A${L} ${L} 0 0 0 ${26+dx} ${bottom}`,class:'track'},svg);
 node('circle',{cx:26,cy:5,r:1.65,class:'pin'},svg);
 const pend=node('g',{},svg);
 node('path',{d:'M26 5 V'+(5+L),class:'wire'},pend);
 node('circle',{cx:26,cy:5+L,r:5.2,class:'bob'},pend);
 node('circle',{cx:24.4,cy:3.4+L,r:1.25,class:'glint'},pend);
 // Small-angle equation with ten SVG units per decimetre.
 const omega=Math.sqrt(9.81/(L/100));
 return t=>pend.setAttribute('transform','rotate('+(limit*180/Math.PI*Math.cos(omega*t+phase))+' 26 5)');
});
let frame;
function tick(now){
 if(previous)elapsed+=Math.min(now-previous,60)/1000;
 previous=now;
 swings.forEach(draw=>draw(elapsed));
 if(!paused && !$('#me').hidden && !document.hidden)frame=requestAnimationFrame(tick);
}
function sync(){
 cancelAnimationFrame(frame);previous=0;tick(performance.now());
 const b=$('#motion');b.title=paused?'继续摆动':'暂停摆动';b.setAttribute('aria-label',b.title);
 b.innerHTML=paused?'<svg viewBox="0 0 24 24"><path d="M6 3L20 12L6 21Z"/></svg>':'<svg viewBox="0 0 24 24"><path d="M8 5v14M16 5v14"/></svg>';
}
$('#motion').onclick=()=>{paused=!paused;sync()};
reduced.addEventListener('change',()=>{paused=reduced.matches;sync()});
window.addEventListener('hashchange',sync);document.addEventListener('visibilitychange',sync);sync();
$('#copy').onclick=async()=>{try{await navigator.clipboard.writeText(F);$('#copy span').textContent='已复制';setTimeout(()=>$('#copy span').textContent='复制',1800)}catch{prompt('复制指纹',F)}};
const res = $('#result');
const MAX_FILE = 64 * 1024 * 1024;
const SIGN_FPR = '72847ca0bfbc0bc5c8a0c3db54b69557fcc7fa4d';
const strict = {maxDecompressedMessageSize: MAX_FILE, ignoreUnsupportedPackets: false};
let cancelMedia,engineLoad,docLoad,cancelDoc;
// Keep the actual File objects for each selection. FileList order and filenames
// are display hints, never evidence of a signature, a match or a signer.
const dataInput=$('#data'), sigInput=$('#sig');
let filesNow=[], selection=0, picking=null;
const START_CLEAR='-----BEGIN PGP SIGNED MESSAGE-----';
const START_SIG='-----BEGIN PGP SIGNATURE-----';
const START_MESSAGE='-----BEGIN PGP MESSAGE-----';
const MAX_SIG=1024*1024;
async function fileInfo(file){
  if(file.size>MAX_FILE)throw new Note('单个文件超过 64 MiB，请使用桌面版验签。');
  const head=new Uint8Array(await file.slice(0,96).arrayBuffer());
  const str=new TextDecoder().decode(head),ext=extOf(file.name);
  let type='raw';
  if(str.startsWith(START_CLEAR))type='clear';
  else if(str.startsWith(START_SIG))type='detached';
  else if(str.startsWith(START_MESSAGE))type='armored';
  else if(/^-----BEGIN PGP (?:PUBLIC|PRIVATE) KEY BLOCK-----/.test(str))type='key';
  else if(['sig','asc','gpg','pgp'].includes(ext)&&
         (head[0]===0xc2||(head[0]&0xfc)===0x88))type='detached-binary';
  else if(['gpg','pgp'].includes(ext))type='packet';
  else if(['sig','asc'].includes(ext))type='unrecognized';
  return {file,ext,type};
}
function pairedPlan(list){
  if(list.length===1)return {mode:list[0].type,first:list[0]};
  const detached=list.filter(i=>i.type.startsWith('detached'));
  const clear=list.filter(i=>i.type==='clear');
  if(detached.length===1){
    const first=detached[0],other=list.find(i=>i!==first);
    if(other.type==='key')throw new Note('请选择签名对应的原文件。本站已内置用于核对的公钥。');
    return {mode:'detachedPair',first,other};
  }
  if(clear.length===1&&list.some(i=>i.type==='raw'))
    return {mode:'clearPair',first:clear[0],other:list.find(i=>i!==clear[0])};
  throw new Note('这两个文件无法自动配对。请选一份原件和一份签名，或单独验证一个已签文件。');
}
function fileLabel(i,plan){
  if(!plan)return '文件';
  if(plan.other===i)return '原文件';
  if(i.type==='clear')return '明文签名';
  if(i.type.startsWith('detached'))return '分离签名';
  if(i.type==='armored'||i.type==='packet')return '签名包';
  return plan.other?'原文件':'已选择';
}
function drawSelection(plan,list=[]){
  const [first,second]=filesNow;
  $('#dataName').textContent=first?fileLabel(list[0],plan):'选择文件';
  $('#data+em').textContent=first?.name||'或拖到这里';
  $('#second').hidden=!second;
  $('#role2').textContent=second?fileLabel(list[1],plan):'';
  $('#name2').textContent=second?.name||'';
  $('#pair').hidden=!first||!!second;
  let go='开始验签',add='再添加一个文件',hint='';
  if(plan){
    const {mode,first:{ext}}=plan;
    if(mode==='clear'){
      hint='明文签名已包含正文，单独这一份就能验签。';
      go='验证正文签名';add='对照原始 TXT（可选）';
    }else if(mode==='clearPair'){
      hint='已识别明文签名，将同时对照所选原文件。';go='验签并对照';
    }else if(mode==='detachedPair'){
      hint='已识别分离签名，将核对原文件的完整内容。';go='验证分离签名';
    }else if(mode.startsWith('detached')){
      hint='分离签名不含正文，还需要对应的原文件。';add='添加原文件';
    }else if(mode==='raw'&&ext==='txt'){
      hint='这份 TXT 没有内嵌签名。请再选择对应的签名文件。';add='添加签名文件';
    }else if(mode==='raw'&&['jpg','jpeg','png'].includes(ext)){
      hint='先验照片签名，未通过时再找隐形水印。'+(traceLoad?'':'首次识别水印需加载约 64.6 MiB。');go='核对照片';add='另有 OpenPGP 签名？';
    }else if(mode==='raw'&&(docTypes.has(ext)||ext==='mp4')){
      go='验证内嵌签名';add='另有 OpenPGP 签名？';
    }else if(mode==='packet'||mode==='armored'){
      hint='已选择 OpenPGP 签名包，验证后可提取文件。';add='另有分离签名？';
    }else if(mode==='key'){
      hint='这里需要已签文件。公钥已内置，请勿选择私钥。';
    }else if(mode==='unrecognized'){
      hint='未识别到完整的 OpenPGP 文件头，请核对所选文件。';
    }else add='添加对应的签名文件';
  }
  $('#hint').textContent=hint;
  $('#pairTitle').textContent=add;
  $('#go').textContent=go;
}
function choose(files){
  const current=++selection;
  clearResult();
  dataInput.value=sigInput.value='';
  filesNow=files.length>2?[]:[...files];
  picking=null;
  drawSelection(null);
  if(files.length>2){fail('请一次选择一个已签文件，或一组原文件和签名。');return}
  if(!files.length)return;
  picking=Promise.all(filesNow.map(fileInfo)).then(list=>{
    if(selection!==current)return;
    const p=pairedPlan(list);
    drawSelection(p,list);
    return p;
  }).catch(e=>{
    if(selection===current){
      const text=e instanceof Note?e.message:'文件读取失败，请重新选择文件。';
      fail(text);
      return {error:text};
    }
  });
}
dataInput.onchange=()=>{if(dataInput.files.length)choose([...dataInput.files])};
sigInput.onchange=()=>{if(sigInput.files.length)choose([...filesNow.slice(0,1),sigInput.files[0]])};
$('#remove').onclick=()=>choose(filesNow.slice(0,1));
$('#reset').onclick=()=>choose([]);

const docTypes = new Map([['pdf','PDF'],['docx','Word'],['xlsx','Excel'],['pptx','PowerPoint'],
                          ['exe','EXE'],['dll','DLL'],['msi','MSI']]);
function extOf(name){
  return /\.([a-z\d]+)$/i.exec(name)?.[1]?.toLowerCase()||'';
}

// Check the header as well as the suffix, before sending anything to a parser.
function embeddedType(head,file){
  const ext=extOf(file.name);
  const magic=(...a)=>a.every((v,i)=>head[i]===v);
  const pdf=magic(37,80,68,70,45), pe=magic(77,90), zip=magic(80,75,3,4);
  const compound=magic(208,207,17,224,161,177,26,225);
  if(['doc','ppt','xls'].includes(ext))throw new Note('暂不支持旧版 Office 文件。请索取签署时的 DOCX、XLSX 或 PPTX 原件。');
  if(['docm','xlsm','pptm','dotx','xltx','ppsx'].includes(ext))throw new Note('此 Office 格式尚未支持。网页可验证 DOCX、XLSX 和 PPTX 的内嵌签名。');
  if(['docx','xlsx','pptx'].includes(ext)&&compound)throw new Note('无法直接读取加密或旧版 Office 文件，请使用签署时未加密的原件。');
  if(docTypes.has(ext)){
    if(!(ext==='pdf'?pdf:ext==='msi'?compound:ext==='exe'||ext==='dll'?pe:zip))
      throw new Note('文件内容与扩展名不符，请确认拿到的是完整原件。');
    return ext;
  }
  if(pdf)return 'pdf';
  if(pe)return 'exe';
  return '';
}
function docEngine(){
  if(window.EOVerify8)return Promise.resolve(window.EOVerify8);
  if(!docLoad)docLoad=new Promise((resolve,reject)=>{
    const script=document.createElement('script');
    const timer=setTimeout(bad,45000);
    function bad(){
      clearTimeout(timer);script.remove();docLoad=null;
      reject(new Note('验签组件未能加载，请刷新页面或使用离线版。'));
    }
    script.src='verify-v8.js';
    script.integrity='sha384-FADZy8Udyb4yMSc52M3qFnFXF1lY/GUB6xPWmKzs/eAWuCSEyUe7+BPWBGdu9yGk';
    script.onload=()=>{clearTimeout(timer); if(window.EOVerify8)resolve(window.EOVerify8);else bad()};
    script.onerror=bad;
    document.head.append(script);
  });
  return docLoad;
}
function localCheck(engine,buffer,ext){
  return new Promise(resolve=>{
    const url=URL.createObjectURL(new Blob([engine.worker],{type:'text/javascript'}));
    let worker,done=false,timer;
    function finish(result){
      if(done)return;
      done=true;clearTimeout(timer);worker?.terminate();URL.revokeObjectURL(url);
      cancelDoc=null;resolve(result);
    }
    function crashed(){finish({message:'无法启动本地验签。请用新版 Safari、Chrome 或 Edge 打开。'})}
    try{
      worker=new Worker(url);
      cancelDoc=()=>finish(null);
      timer=setTimeout(()=>finish({message:'文件解析超时，已停止验签。'}),60000);
      worker.onmessage=e=>finish(e.data);
      worker.onmessageerror=worker.onerror=crashed;
      worker.postMessage({ext,buffer},[buffer]);
    }catch{crashed()}
  });
}
function displayTime(iso){
  const t=Date.parse(iso);
  if(!Number.isFinite(t))return '';
  return new Date(t+28800000).toISOString().slice(0,19).replace('T',' ')+'  UTC+8';
}
function line(parent,tag,cls,text){
  const item=document.createElement(tag);item.className=cls;item.textContent=text;
  parent.append(item);return item;
}
function showVerified(ext,out){
  const program=['exe','dll','msi'].includes(ext);
  const trust=program?'82 程序证书':'9C 文档证书';
  res.style.color='var(--ok)';res.replaceChildren();
  line(res,'strong','verified',docTypes.get(ext)+' 验签通过 · 风信子☨');
  line(res,'span','coverage',out.info);
  if(out.stamp){
    line(res,'span','stamp',out.stamp.authority+' 时间戳已验证');
    line(res,'span','when',displayTime(out.stamp.time));
  }else{
    line(res,'span','coverage','未附第三方时间戳。');
  }
  const more=line(res,'details','proof','');
  line(more,'summary','',trust+' · 核对详情');
  line(more,'span','coverage','签名证书 SHA-256');
  line(more,'code','',out.fp.match(/.{4}/g).join(' '));
  if(!out.stamp&&out.time&&displayTime(out.time))line(more,'span','coverage','文件声明的签署时间 '+displayTime(out.time)+'，未经时间戳机构确认。');
  line(more,'span','coverage','仅按本站公布的证书核对，未联网查询吊销状态。');
  if(program)line(res,'span','coverage','仅核对 Authenticode 签名覆盖的内容。验签通过不代表 Windows 信任或程序安全。');
}
async function checkEmbedded(file,ext,id){
  if(!window.crypto?.subtle||typeof Worker==='undefined')
    throw new Note('请用新版浏览器通过 HTTPS 或离线 HTML 打开验签页。');
  res.textContent='正在加载本地验签组件…';
  const engine=await docEngine();
  if(run!==id)return;
  res.textContent='正在核对 '+docTypes.get(ext)+' 内容、签名和时间戳…';
  const buffer=await file.arrayBuffer();
  if(run!==id)return;
  const out=await localCheck(engine,buffer,ext);
  if(run!==id)return;
  if(out?.ok!==true)throw new Note(out?.message||'未能完成内嵌验签。');
  showVerified(ext,out);
}
// The same signed Identity.pdf that is linked by the public records page.
$('#demoPDF').onclick=()=>{
  $('#reset').click();
  const exampleFile=new File([Uint8Array.from(atob('JVBERi0xLjQKJZOMi54gUmVwb3J0TGFiIEdlbmVyYXRlZCBQREYgZG9jdW1lbnQgKG9wZW5zb3VyY2UpCjEgMCBvYmoKPDwKL0YxIDIgMCBSIC9GMiAzIDAgUiAvRjMgNCAwIFIgL0Y0KzAgMTAgMCBSIC9GNSA1IDAgUgo+PgplbmRvYmoKMiAwIG9iago8PAovQmFzZUZvbnQgL0hlbHZldGljYSAvRW5jb2RpbmcgL1dpbkFuc2lFbmNvZGluZyAvTmFtZSAvRjEgL1N1YnR5cGUgL1R5cGUxIC9UeXBlIC9Gb250Cj4+CmVuZG9iagozIDAgb2JqCjw8Ci9CYXNlRm9udCAvVGltZXMtSXRhbGljIC9FbmNvZGluZyAvV2luQW5zaUVuY29kaW5nIC9OYW1lIC9GMiAvU3VidHlwZSAvVHlwZTEgL1R5cGUgL0ZvbnQKPj4KZW5kb2JqCjQgMCBvYmoKPDwKL0Jhc2VGb250IC9UaW1lcy1Sb21hbiAvRW5jb2RpbmcgL1dpbkFuc2lFbmNvZGluZyAvTmFtZSAvRjMgL1N1YnR5cGUgL1R5cGUxIC9UeXBlIC9Gb250Cj4+CmVuZG9iago1IDAgb2JqCjw8Ci9CYXNlRm9udCAvQ291cmllciAvRW5jb2RpbmcgL1dpbkFuc2lFbmNvZGluZyAvTmFtZSAvRjUgL1N1YnR5cGUgL1R5cGUxIC9UeXBlIC9Gb250Cj4+CmVuZG9iago2IDAgb2JqCjw8Ci9Db250ZW50cyAxNCAwIFIgL01lZGlhQm94IFsgMCAwIDU5NSA4NDIgXSAvUGFyZW50IDEzIDAgUiAvUmVzb3VyY2VzIDw8Ci9Gb250IDEgMCBSIC9Qcm9jU2V0IFsgL1BERiAvVGV4dCAvSW1hZ2VCIC9JbWFnZUMgL0ltYWdlSSBdCj4+IC9Sb3RhdGUgMCAvVHJhbnMgPDwKCj4+IAogIC9UeXBlIC9QYWdlCj4+CmVuZG9iago3IDAgb2JqCjw8Ci9GaWx0ZXIgWyAvRmxhdGVEZWNvZGUgXSAvTGVuZ3RoIDEwMzMKPj4Kc3RyZWFtCnicjdbBbuM2EAbgu59CxxaLwiKH5JBAEICSJSCHdot6X8BrK6mBRDFk+5C3X/3zB1uglzZAgt/JiPpIRiNu+6fd03y+Nds/l/fjfro1z+f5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MCBSIC9UeXBlIC9Gb250IC9XaWR0aHMgWyAxMDAwIDEwMDAgMTAwMCAxMDAwIDEwMDAgMTAwMCAxMDAwIDEwMDAgMTAwMCAxMDAwIAogIDEwMDAgMTAwMCAxMDAwIDEwMDAgMTAwMCAxMDAwIDEwMDAgMTAwMCAxMDAwIDEwMDAgCiAgMTAwMCAxMDAwIDEwMDAgMTAwMCAxMDAwIDEwMDAgMTAwMCAxMDAwIDEwMDAgMTAwMCAKICAxMDAwIDEwMDAgMjI0IDMyNyA0ODMgNTU4IDU1OCA5MjUgNjg1IDI4MiAKICAzNDIgMzQyIDQ3MCA1NTggMjgyIDM0OSAyODIgMzkxIDU1OCA1NTggCiAgNTU4IDU1OCA1NTggNTU4IDU1OCA1NTggNTU4IDU1OCAyODIgMjgyIAogIDU1OCA1NTggNTU4IDQ3OCA5NTEgNjEwIDY1OSA2MzkgNjkwIDU5MSAKICA1NTQgNjkyIDczMCAyOTYgNTM4IDY1MCA1NDYgODE1IDcyNSA3NDUgCiAgNjM2IDc0NSA2MzkgNTk5IDYwMSA3MjMgNTc5IDg4MSA1NzggNTM1IAogIDYwMyAzNDIgMzkxIDM0MiA1NTggNTU5IDYwOCA1NjYgNjIxIDUxMSAKICA2MjIgNTU2IDMyOSA1NjYgNjEwIDI3NyAyNzggNTU2IDI4NyA5MzAgCiAgNjEzIDYwOCA2MjIgNjIyIDM5MiA0NzAgMzgxIDYxMCA1MjYgODA4IAogIDUwNCA1MjYgNDc4IDM0MiAyNzIgMzQyIDU1OCAxMDAwIDEwMDAgMTAwMCAKICAxMDAwIDEwMDAgMTAwMCAxMDAwIDEwMDAgMTAwMCAxMDAwIDEwMDAgMTAwMCAxMDAwIAogIDEwMDAgMTAwMCAxMDAwIDEwMDAgMTAwMCAxMDAwIDEwMDAgMTAwMCAxMDAwIDEwMDAgCiAgMTAwMCAxMDAwIDEwMDAgMTAwMCAxMDAwIDEwMDAgMTAwMCAxMDAwIDEwMDAgMTAwMCAKICAxMDAwIDEwMDAgMTAwMCAxMDAwIDEwMDAgMTAwMCAxMDAwIDEwMDAgMTAwMCAxMDAwIAogIDEwMDAgMTAwMCBdCj4+CmVuZG9iagoxMSAwIG9iago8PAovUGFnZU1vZGUgL1VzZU5vbmUgL1BhZ2VzIDEzIDAgUiAvVHlwZSAvQ2F0YWxvZwo+PgplbmRvYmoKMTIgMCBvYmoKPDwKL0F1dGhvciAoRW5kc09jdWx1cykgL0NyZWF0aW9uRGF0ZSAoRDoyMDI2MTIxODEzNDA0NS0wOCcwMCcpIC9DcmVhdG9yIChhbm9ueW1vdXMpIC9LZXl3b3JkcyAoKSAvTW9kRGF0ZSAoRDoyMDI2MTIxODEzNDA0NS0wOCcwMCcpIC9Qcm9kdWNlciAoUmVwb3J0TGFiIFBERiBMaWJyYXJ5IC0gXChvcGVuc291cmNlXCkpIAogIC9TdWJqZWN0ICh1bnNwZWNpZmllZCkgL1RpdGxlIChcMzc2XDM3N1wyMzBcMzE2T1wzNDFbUFwwMDAgXDAwMFwyNjdcMDAwIFwwMDBFXDAwMG5cMDAwZFwwMDBzXDAwME9cMDAwY1wwMDB1XDAwMGxcMDAwdVwwMDBzXDAwMCBcMDAwfFwwMDAgTipOXDI3MmVwW1dcMjE2XDI1M05cMzc1WFwzNjBmXDAxNikgL1RyYXBwZWQgL0ZhbHNlCj4+CmVuZG9iagoxMyAwIG9iago8PAovQ291bnQgMSAvS2lkcyBbIDYgMCBSIF0gL1R5cGUgL1BhZ2VzCj4+CmVuZG9iagoxNCAwIG9iago8PAovRmlsdGVyIFsgL0FTQ0lJODVEZWNvZGUgL0ZsYXRlRGVjb2RlIF0gL0xlbmd0aCAxMzU3Cj4+CnN0cmVhbQpHYXRuJjlpRThxJjtLWk9NRVszISh0PlxWPj1QQzhrLS8mX0pXRiZsbUhjbGZANE1fTmIubDknKSZqKVpIIiFfJ2xDaz5CZVpEP0RtWTQ8bFFcWGFFOTleMzY/QzRpLm5KQUhFJG5YWUBeR29yLyhNYjNQbSIsbUhOQDVmOWthc0xVX2NNTjBlWldZKEFHNmd0bzU4W2FhOVAubC9ZMlRaWDcpW0lPMTEyLUoiYWo9Wy5uY0dTTzNzKlorPD0qZ0M7bzs0S1libjNdKCxKLz0pVzJxOT5wQl9oJmRYMXM+ZGBlO0NPJ21uIjBeY1BzJj1YQVwnZVpxLU4qOkA4PFZTXjxcKG5VbCFYPTBIai1oJzZ1YGlrMVo5J1QmZTE5NSRaYnEiLmA9TCdVMTclKWJJUGAqWSNxRGwsN29rQm84QWoxdWVLLVtROEslIiMnJ0NOSDckSy1SOVMwU25jK2dIZ1pAIWZVPCdUb1FHPDYvKWlhSG5gSi1XNGBbVzM2bDBeNSFNZVNcKTVqYT4oNT9bRHNuY0w1OUInWTsvJjZcViQ/N2sjREwnJyohWWFObGspR0E/cG05XDs/MFU2RS5ZV1BcVW9HSV1bcUQzblFvO0QodDRrSTBoOXU8PyFZTUtbM3UyZUxkM2Y4NVYwaT5XWj0vXzpuPW8oNWNyYlVyTVEhKDZHbmhNRUNZV2QpTEInK1ZrOmArbWstZS9kJ1lRVDdNI21MTjJwXWNkPSUsXVhFREZzYG0/SytYRyZ0akt0PT8hS2pvQVZcckJbKkInUXE1UGFqMztOMjUtTy8tKFdSV1x0QktPdU09UCpATDoscWRWQ25xIktAampoIlBqLl1GWVhKPjxTSmZdZXAxXGBAXWFYZidUaUdkSmdEYGFmJ1tgKU8tSVFxVTRvN2tmcCI/ZFhoIiNYQE1GZDxHRGRWMkksTWJXRmZeQHJbV3EvYGtWJjE9OWlPO3NqbnMwZ1RHPmRBMC9aPiFrbDUtYXBdOSduUVdqTThaTlNLR2ZtZDdtcyFDckc3a1RvKyNCX0IjMyE6KkpaKDctLFQ/WmJZK1RjLl8+QCFXRmAwK05rSjdBWGVTb0E9VGhZM1EvV0ZFaEljJUAjTkJQVFszYWM9IiMiM2hdJVRZKjw0WWNHVU83LyROQnFQPWM2YXRnLzBpOTpicCJTaHIvO202MClKIWsoOj9yVExDY1RfSldLUUtScDUxRz0pNypUcFMwOU9cMmdISiw5OCpjNkNkbUdeJSVNbG1NIzZwS1ZfMFlWRF00XCIzX2hYUCFUP1kzUnIxQExoMHE+bmQ5O1haP2VdR2hOcz4oYyhgR1BHUjRDTmQkNzM+I2xsOE1kJVRqa0lUaXA1MmVVPTsyay5HQWdOcmBSXjk8YEJvZ2E/VXApUlkzaCxuX2I3ITl1VG1FK0c7OzxnNSIpYzhAWk9OLjZjNyJuOjJjc10tZlpEVDt1OklrdF08IU9oKkZfMF10QSRRV09Cc1pZdFVvRm0yJURJQSRVWD1oTGY9dVJpckNibDBHbCtkQlssTVJAIWowUWlaRUwrNS5CbyQ1OSwnIydfXEdGVFo9Y21lN0wlK3NUVT9CSzE0aHRiQypVJyNCVltPQmtsKjQyOkpbbl1VMnRWP0w7TUA6ODZzbEhJN2piYm1NXj1caS9yUlwjK2gyQ05kMkNlWyE2TSNnMmJUNzg2XDZlNG0/T1Q+RmcqPmIhLmxeTEVNKExLPm8mMlo/YzZBcGgrR0JjT1k8XkkncGZjYzBhMXJbRCUiPzRUJSxtOUlLaUI8MVdETH4+ZW5kc3RyZWFtCmVuZG9iagp4cmVmCjAgMTUKMDAwMDAwMDAwMCA2NTUzNSBmIAowMDAwMDAwMDYxIDAwMDAwIG4gCjAwMDAwMDAxMzUgMDAwMDAgbiAKMDAwMDAwMDI0MiAwMDAwMCBuIAowMDAwMDAwMzUyIDAwMDAwIG4gCjAwMDAwMDA0NjEgMDAwMDAgbiAKMDAwMDAwMDU2NiAwMDAwMCBuIAowMDAwMDAwNzYxIDAwMDAwIG4gCjAwMDAwMDE4NzAgMDAwMDAgbiAKMDAwMDAyMjExMyAwMDAwMCBuIAowMDAwMDIyMzQ5IDAwMDAwIG4gCjAwMDAwMjMzNTQgMDAwMDAgbiAKMDAwMDAyMzQyNCAwMDAwMCBuIAowMDAwMDIzODE5IDAwMDAwIG4gCjAwMDAwMjM4NzkgMDAwMDAgbiAKdHJhaWxlcgo8PAovSUQgCls8MWI3YmM1N2M2N2I0NDkwMGIyNjg3NTdlZjFkMWJhYzk+PDFiN2JjNTdjNjdiNDQ5MDBiMjY4NzU3ZWYxZDFiYWM5Pl0KJSBSZXBvcnRMYWIgZ2VuZXJhdGVkIFBERiBkb2N1bWVudCAtLSBkaWdlc3QgKG9wZW5zb3VyY2UpCgovSW5mbyAxMiAwIFIKL1Jvb3QgMTEgMCBSCi9TaXplIDE1Cj4+CnN0YXJ0eHJlZgoyNTMyOAolJUVPRgo2IDAgb2JqCjw8Ci9Db250ZW50cyAxNCAwIFIKL01lZGlhQm94IFsgMCAwIDU5NSA4NDIgXQovUGFyZW50IDEzIDAgUgovUmVzb3VyY2VzIDw8Ci9Gb250IDEgMCBSCi9Qcm9jU2V0IFsgL1BERiAvVGV4dCAvSW1hZ2VCIC9JbWFnZUMgL0ltYWdlSSBdCj4+Ci9Sb3RhdGUgMAovVHJhbnMgPDwKPj4KL1R5cGUgL1BhZ2UKL0Fubm90cyBbIDE3IDAgUiBdCj4+CmVuZG9iagoxMSAwIG9iago8PAovUGFnZU1vZGUgL1VzZU5vbmUKL1BhZ2VzIDEzIDAgUgovVHlwZSAvQ2F0YWxvZwovVmVyc2lvbiAvMi4wCi9BY3JvRm9ybSAxNiAwIFIKL0V4dGVuc2lvbnMgPDwKL0VTSUMgPDwKL1R5cGUgL0RldmVsb3BlckV4dGVuc2lvbnMKL0Jhc2VWZXJzaW9uIC8xLjcKL0V4dGVuc2lvbkxldmVsIDEKPj4KL0lTT18gWyA8PAovVHlwZSAvRGV2ZWxvcGVyRXh0ZW5zaW9ucwovQmFzZVZlcnNpb24gLzIuMAovRXh0ZW5zaW9uTGV2ZWwgMzIwMDIKL1VSTCAoaHR0cHNcMDcyXDA1N1wwNTd3d3dcMDU2aXNvXDA1Nm9yZ1wwNTdzdGFuZGFyZFwwNTc0NTg3NVwwNTZodG1sKQovRXh0ZW5zaW9uUmV2aXNpb24gKFwwNzIyMDIyKQo+PiBdCj4+Ci9NZXRhZGF0YSAxOSAwIFIKPj4KZW5kb2JqCjEyIDAgb2JqCjw8Ci9BdXRob3IgKEVuZHNPY3VsdXMpCi9DcmVhdGlvbkRhdGUgKERcMDcyMjAyNjEyMTgxMzQwNDVcMDU1MDhcMDQ3MDBcMDQ3KQovQ3JlYXRvciAoYW5vbnltb3VzKQovS2V5d29yZHMgKCkKL01vZERhdGUgKERcMDcyMjAyNjEyMTkwNTQ3MjlcMDUzMDhcMDQ3MDBcMDQ3KQovUHJvZHVjZXIgKFJlcG9ydExhYiBQREYgTGlicmFyeSBcMDU1IFwwNTBvcGVuc291cmNlXDA1MVwwNzMgcHlIYW5rbyAwXDA1NjM4XDA1NjIpCi9TdWJqZWN0ICh1bnNwZWNpZmllZCkKL1RpdGxlIChcMzc2XDM3N1wyMzBcMzE2T1wzNDFcMTMzUFwwMDAgXDAwMFwyNjdcMDAwIFwwMDBFXDAwMG5cMDAwZFwwMDBzXDAwME9cMDAwY1wwMDB1XDAwMGxcMDAwdVwwMDBzXDAwMCBcMDAwXDE3NFwwMDAgTlwwNTJOXDI3MmVwXDEzM1dcMjE2XDI1M05cMzc1WFwzNjBmXDAxNikKL1RyYXBwZWQgL0ZhbHNlCj4+CmVuZG9iagoxNiAwIG9iago8PAovRmllbGRzIFsgMTcgMCBSIF0KL1NpZ0ZsYWdzIDMKPj4KZW5kb2JqCjE3IDAgb2JqCjw8Ci9GVCAvU2lnCi9UIChFbmRzT2N1bHVzNmFkNGYyMjQpCi9UeXBlIC9Bbm5vdAovU3VidHlwZSAvV2lkZ2V0Ci9GIDEzMgovUmVjdCBbIDAgMCAwIDAgXQovUCA2IDAgUgovViAxOCAwIFIKPj4KZW5kb2JqCjE4IDAgb2JqCjw8Ci9Db250ZW50cyA8MzA4MjE1OEEwNjA5MkE4NjQ4ODZGNzBEMDEwNzAyQTA4MjE1N0IzMDgyMTU3NzAyMDEwMTMxMEYzMDBEMDYwOTYwODY0ODAxNjUwMzA0MDIwMjA1MDAzMDBCMDYwOTJBODY0ODg2RjcwRDAxMDcwMUEwODIwMTZGMzA4MjAxNkIzMDgxRjNBMDAzMDIwMTAyMDIxNDc3NEZDNTI4RkQ3OUQ1QTlDOEVENENBMUNCODc1Q0MzM0FBNjg5OUYzMDBBMDYwODJBODY0OENFM0QwNDAzMDMzMDE3MzExNTMwMTMwNjAzNTUwNDAzMEMwQ0U5QTM4RUU0QkZBMUU1QUQ5MEUyOThBODMwMjAxNzBEMzIzNjMxMzIzMTM4MzIzMDM0MzEzNDMzNUExODBGMzkzOTM5MzkzMTMyMzMzMDMyMzMzNTM5MzUzOTVBMzAxNzMxMTUzMDEzMDYwMzU1MDQwMzBDMENFOUEzOEVFNEJGQTFFNUFEOTBFMjk4QTgzMDc2MzAxMDA2MDcyQTg2NDhDRTNEMDIwMTA2MDUyQjgxMDQwMDIyMDM2MjAwMDRGRURFNEYzOTY4ODNGQzY1MzdCNkYxNDkxMkI0NTlEMzdBN0UzMEIwRjQ1MjhGMzkwQjZBMDBFNTU1RjgwMDdCOTNGREI1MUZFRjhFREJDQThDMURFRTQyRjVCMDE0M0UzNEEzRUJCM0VENjNFMjFDNTNCNDU2QTE1RTc2NThDMjc1OEE4QTg5RTBBQUFFN0YyN0UyMjA2OTYxREQwMURFMURDQTU2MUQ5Nzc2MjQ2NjJFNDE1QTE3NzZEM0UzQTUzMDBBMDYwODJBODY0OENFM0QwNDAzMDMwMzY3MDAzMDY0MDIzMDM0RTlGOTEzQjQ1ODJBNUFDNEI4MUQxRkYwOTRFQTBGNkJBMzJEREM1MzM3NjUyQ0I1RTNFODg5MUEwRjIxNUYxNEQzMjQwMkQzMTNBQjJEMTI4OUQzOTUyQkVDMTlERjAyMzA3OTg3MjcxRjFEMzc5RDQ4MkMzMzg0MDk5ODBEQ0YwOEQxREQxMDAwRUU3NTYxMzA2NzFFRjRENTlDMTlCNDVCODc3ODE0QTYxRjM2QUNGQTIyNEY5MzI4QjRFOEI4NTYzMTgyMTNERjMwODIxM0RCMDIwMTAxMzAyRjMwMTczMTE1MzAxMzA2MDM1NTA0MDMwQzBDRTlBMzhFRTRCRkExRTVBRDkwRTI5OEE4MDIxNDc3NEZDNTI4RkQ3OUQ1QTlDOEVENENBMUNCODc1Q0MzM0FBNjg5OUYzMDBEMDYwOTYwODY0ODAxNjUwMzA0MDIwMjA1MDBBMDgxQzkzMDE4MDYwOTJBODY0ODg2RjcwRDAxMDkwMzMxMEIwNjA5MkE4NjQ4ODZGNzBEMDEwNzAxMzAzRjA2MDkyQTg2NDg4NkY3MEQwMTA5MDQzMTMyMDQzMDJGNzgwMjBGNTZERjlGQkU1ODFDNzZFQkI0RjQxNzZBQkE5NkNDQzMwNkJCMUY4MzVERUVFNDFFNzU1RkQxOTk5MDczOTI5REZCOEY1ODU0MTNERjVCMTIwOTczRDY5RjMwNkMwNjBCMkE4NjQ4ODZGNzBEMDEwOTEwMDIyRjMxNUQzMDVCMzA1OTMwNTcwNDIwMkJENUQ5QzQ0OTUzQUJEQzcyODg0M0Q0OTRCQkI5NTRCMjg3MTVFNzA4ODMwQjI5MUE2OTRCQjkwMTkxRTM3RTMwMzMzMDFCQTQxOTMwMTczMTE1MzAxMzA2MDM1NTA0MDMwQzBDRTlBMzhFRTRCRkExRTVBRDkwRTI5OEE4MDIxNDc3NEZDNTI4RkQ3OUQ1QTlDOEVENENBMUNCODc1Q0MzM0FBNjg5OUYzMDBBMDYwODJBODY0OENFM0QwNDAzMDMwNDY4MzA2NjAyMzEwMDk3OUE4QTRCREZFOEMxQjMxQ0Q5NkNFNkI1NjY0ODNCNEE3MjE5ODQ3RjE5Qzg3RDg5N0VCMjgxQjU2RDVGQkNDREM3NkQ0RkMxQzEyNTJENjdBRDE1QjkyNjBGNzRFQjAyMzEwMEExRDg5NUMxNzYwMjk1NzQyQTNEQ0IxNzNBMTk4MUU2Q0REMDdCQ0UxRDRGMkNDNzFFOTcwOTgwMUM2RUMyODU2NTEyQzk1QzQ1OUQwRDUyN0E2MkM3Q0QzN0ZCNTA4OUExODIxMjUyMzA4MjEyNEUwNjBCMkE4NjQ4ODZGNzBEMDEwOTEwMDIwRTMxODIxMjNEMzA4MjEyMzkwNjA5MkE4NjQ4ODZGNzBEMDEwNzAyQTA4MjEyMkEzMDgyMTIyNjAyMDEwMzMxMEYzMDBEMDYwOTYwODY0ODAxNjUwMzA0MDIwMzA1MDAzMDgyMDFBNzA2MEIyQTg2NDg4NkY3MEQwMTA5MTAwMTA0QTA4MjAxOTYwNDgyMDE5MjMwODIwMThFMDIwMTAxMDYwNDJBMDMwNDAxMzA0MTMwMEQwNjA5NjA4NjQ4MDE2NTAzMDQwMjAyMDUwMDA0MzBGNkUzOTExQTg2NjIzRUMyRDQwNThCRTUxNDU1MjBBM0Q1OTE0N0M3NEExQzkxMkMyMjJGOTg2QUZCNjE3NTUyNEI2MTYzRjhDOUJCNUEzRTE3REVDRUYwNUM3Q0E3OTIwMjA0MEFGMEZCODExODEzMzIzMDMyMzYzMTMyMzEzODMyMzEzNDM3MzQzOTJFMzIzNzMzNUEzMDA0ODAwMjAxRjQwMjA4MDEwRDUyRDZGNEVGMTZFMkEwODIwMTEzQTQ4MjAxMEYzMDgyMDEwQjMxMTEzMDBGMDYwMzU1MDQwQTBDMDg0NjcyNjU2NTIwNTQ1MzQxMzEwQzMwMEEwNjAzNTUwNDBCMEMwMzU0NTM0MTMxNzYzMDc0MDYwMzU1MDQwRDBDNkQ1NDY4Njk3MzIwNjM2NTcyNzQ2OTY2Njk2MzYxNzQ2NTIwNjQ2OTY3Njk3NDYxNkM2Qzc5MjA3MzY5Njc2RTczMjA2NDZGNjM3NTZENjU2RTc0NzMyMDYxNkU2NDIwNzQ2OTZENjUyMDczNzQ2MTZENzAyMDcyNjU3MTc1NjU3Mzc0NzMyMDZENjE2NDY1MjA3NTczNjk2RTY3MjA3NDY4NjUyMDY2NzI2NTY1NzQ3MzYxMkU2RjcyNjcyMDZGNkU2QzY5NkU2NTIwNzM2NTcyNzY2OTYzNjU3MzMxMTgzMDE2MDYwMzU1MDQwMzBDMEY3Nzc3NzcyRTY2NzI2NTY1NzQ3MzYxMkU2RjcyNjczMTI0MzAyMjA2MDkyQTg2NDg4NkY3MEQwMTA5MDExNjE1NjI3NTczNjk2QzY1N0E2MTczNDA2RDYxNjk2QzYyNkY3ODJFNkY3MjY3MzExMjMwMTAwNjAzNTUwNDA3MEMwOTU3NzU2NTcyN0E2Mjc1NzI2NzMxMEIzMDA5MDYwMzU1MDQwNjEzMDI0NDQ1MzEwRjMwMEQwNjAzNTUwNDA4MEMwNjQyNjE3OTY1NzI2RUEwODIwRTY3MzA4MjA2NjAzMDgyMDQ0OEEwMDMwMjAxMDIwMjA5MDBDMkU5ODYxNjBEQThFOUNEMzAwRDA2MDkyQTg2NDg4NkY3MEQwMTAxMEQwNTAwMzA4MTk1MzExMTMwMEYwNjAzNTUwNDBBMTMwODQ2NzI2NTY1MjA1NDUzNDEzMTEwMzAwRTA2MDM1NTA0MEIxMzA3NTI2RjZGNzQyMDQzNDEzMTE4MzAxNjA2MDM1NTA0MDMxMzBGNzc3Nzc3MkU2NjcyNjU2NTc0NzM2MTJFNkY3MjY3MzEyMjMwMjAwNjA5MkE4NjQ4ODZGNzBEMDEwOTAxMTYxMzYyNzU3MzY5NkM2NTdBNjE3MzQwNjc2RDYxNjk2QzJFNjM2RjZEMzExMjMwMTAwNjAzNTUwNDA3MTMwOTU3NzU2NTcyN0E2Mjc1NzI2NzMxMEYzMDBEMDYwMzU1MDQwODEzMDY0MjYxNzk2NTcyNkUzMTBCMzAwOTA2MDM1NTA0MDYxMzAyNDQ0NTMwMUUxNzBEMzIzNjMwMzIzMTM1MzEzOTM0MzQzMjMyNUExNzBEMzQzMDMwMzIzMDMyMzEzOTM0MzQzMjMyNUEzMDgyMDEwQjMxMTEzMDBGMDYwMzU1MDQwQTBDMDg0NjcyNjU2NTIwNTQ1MzQxMzEwQzMwMEEwNjAzNTUwNDBCMEMwMzU0NTM0MTMxNzYzMDc0MDYwMzU1MDQwRDBDNkQ1NDY4Njk3MzIwNjM2NTcyNzQ2OTY2Njk2MzYxNzQ2NTIwNjQ2OTY3Njk3NDYxNkM2Qzc5MjA3MzY5Njc2RTczMjA2NDZGNjM3NTZENjU2RTc0NzMyMDYxNkU2NDIwNzQ2OTZENjUyMDczNzQ2MTZENzAyMDcyNjU3MTc1NjU3Mzc0NzMyMDZENjE2NDY1MjA3NTczNjk2RTY3MjA3NDY4NjUyMDY2NzI2NTY1NzQ3MzYxMkU2RjcyNjcyMDZGNkU2QzY5NkU2NTIwNzM2NTcyNzY2OTYzNjU3MzMxMTgzMDE2MDYwMzU1MDQwMzBDMEY3Nzc3NzcyRTY2NzI2NTY1NzQ3MzYxMkU2RjcyNjczMTI0MzAyMjA2MDkyQTg2NDg4NkY3MEQwMTA5MDExNjE1NjI3NTczNjk2QzY1N0E2MTczNDA2RDYxNjk2QzYyNkY3ODJFNkY3MjY3MzExMjMwMTAwNjAzNTUwNDA3MEMwOTU3NzU2NTcyN0E2Mjc1NzI2NzMxMEIzMDA5MDYwMzU1MDQwNjEzMDI0NDQ1MzEwRjMwMEQwNjAzNTUwNDA4MEMwNjQyNjE3OTY1NzI2RTMwNzYzMDEwMDYwNzJBODY0OENFM0QwMjAxMDYwNTJCODEwNDAwMjIwMzYyMDAwNEEyMTVFMUExQjJENkNCODcxOEIxRDI4RTE0MDJFOThENEIwMUQ0NTI1MzlFREMzMDZGQjNDN0Q4QjM5RjM0QzAwMEQ2RTdEQTJBMTkyMEIxRDc5NkU5RUI1NEQyOTk3OTMwMkU2RDQ5NUI4RjE3OURCMkNCOEIzM0ZBNjZEOERDQkVDODU1REM3RjZFQ0Y2NkQyRTc3QjIwMEQ3ODYwRDcwMkRCMjIxMDJEQURBMEJFN0M3MEIyQjQ3N0FFNTVBQkEzODIwMUU2MzA4MjAxRTIzMDA5MDYwMzU1MUQxMzA0MDIzMDAwMzAxRDA2MDM1NTFEMEUwNDE2MDQxNDE1QzBCRDI2RUJENDVEODJEMTVEOTMyNjMxMkZFRjcwQjI4QjQ2NUUzMDFGMDYwMzU1MUQyMzA0MTgzMDE2ODAxNEZBNTUwRDhDMzQ2NjUxNDM0Q0Y3RTdCM0E3NkM5NUFGN0FFNkE0OTczMDBCMDYwMzU1MUQwRjA0MDQwMzAyMDZDMDMwMTYwNjAzNTUxRDI1MDEwMUZGMDQwQzMwMEEwNjA4MkIwNjAxMDUwNTA3MDMwODMwNkMwNjA4MkIwNjAxMDUwNTA3MDEwMTA0NjAzMDVFMzAzMzA2MDgyQjA2MDEwNTA1MDczMDAyODYyNzY4NzQ3NDcwM0EyRjJGNzc3Nzc3MkU2NjcyNjU2NTc0NzM2MTJFNkY3MjY3MkY2NjY5NkM2NTczMkY2MzYxNjM2NTcyNzQyRTcwNjU2RDMwMjcwNjA4MkIwNjAxMDUwNTA3MzAwMTg2MUI2ODc0NzQ3MDNBMkYyRjc3Nzc3NzJFNjY3MjY1NjU3NDczNjEyRTZGNzI2NzNBMzIzNTM2MzAzMDM3MDYwMzU1MUQxRjA0MzAzMDJFMzAyQ0EwMkFBMDI4ODYyNjY4NzQ3NDcwM0EyRjJGNzc3Nzc3MkU2NjcyNjU2NTc0NzM2MTJFNkY3MjY3MkY2MzcyNkMyRjcyNkY2Rjc0NUY2MzYxMkU2MzcyNkMzMDgxQzgwNjAzNTUxRDIwMDQ4MUMwMzA4MUJEMzA4MUJBMDYwMzJCMDUwODMwODFCMjMwMzMwNjA4MkIwNjAxMDUwNTA3MDIwMTE2Mjc2ODc0NzQ3MDNBMkYyRjc3Nzc3NzJFNjY3MjY1NjU3NDczNjEyRTZGNzI2NzJGNjY3MjY1NjU3NDczNjE1RjYzNzA3MzJFNjg3NDZENkMzMDMyMDYwODJCMDYwMTA1MDUwNzAyMDExNjI2Njg3NDc0NzAzQTJGMkY3Nzc3NzcyRTY2NzI2NTY1NzQ3MzYxMkU2RjcyNjcyRjY2NzI2NTY1NzQ3MzYxNUY2MzcwNzMyRTcwNjQ2NjMwNDcwNjA4MkIwNjAxMDUwNTA3MDIwMjMwM0IxQTM5NDY3MjY1NjU1NDUzNDEyMDc0NzI3NTczNzQ2NTY0MjA3NDY5NkQ2NTczNzQ2MTZENzA2OTZFNjcyMDUzNkY2Njc0Nzc2MTcyNjUyMDYxNzMyMDYxMjA1MzY1NzI3NjY5NjM2NTIwMjg1MzYxNjE1MzI5MzAwRDA2MDkyQTg2NDg4NkY3MEQwMTAxMEQwNTAwMDM4MjAyMDEwMDZCMzE1NEJGNjFGOURGMzJCRDMzODk5OURFQjAxNTBFQUMzMzUxQUNEMzYwQjc3MjIwMzBEMEYwMzYxQzI1RUE4Mjk2MUQ1MjIxOTU4OUNDRkY5NkU4OTYzN0RCQTU5NEMwNkVBQkYxMUM4REYzQjUzRDNGQjMwQzUwM0FBNERBQjc5QTgxMjUxMDE4RkQ1MUY1OUZGNEY4MzNEQjgzOEQyQkFFREVBN0UxRDE5MUY5M0NCRjQ0MzZBQTE1NUI4RTIyRTRENEZGQ0U3NDFFQkY2MzA2NUNFMDA3QzMzRjY0NjcwQzMzQ0ZEMzA1NUZBODVCMUExMDZBNTlBRkE3OTQwQTlCRUQ4RUY2Mjg1Q0UzREY3OUI1Mzk1MUYxNTc2NUE1RTE4MEZEN0ZERDVCNjUzMTY5NTA0MTk2RTBBQjVCOTI2QzY5N0ZGODg2MjBGNjlGRTE2MUU5QTAxNUJGM0JBMTMzQTFGMzBBNjI1Q0Y4Qzk3Qzg0MDYxRDMwNDUxNTcyNUU1QjRCQUUzRjhDMTQ3QUExN0JFM0VDMzAxOTY1QUJGNzQyNjhFRTE2RkM1RjgwQjg3MTI1QkJCNjk0NjE2MzAwNDlFOTY5ODU2MDA5ODk0QjBEMzJCRTQ3MDI4NzgyNDkyODIyOTZBN0Y1MDkyQTE2MEJFOTNBN0I4REY3RTA1Q0E2Rjg4Q0I4NzJDMzFFQzdFM0M2RTJCNDlEQTk3MjU1NDNFMDE2MTFENDVBOEQyM0NBODdCQzgzN0U5MzY0NzY3M0JBQ0FBNDA5RkVENDlERDc1NUQwRTVDMkY0MzNEOEQ2QjgyMEY1Q0M3OTYwMDNFQkJFNDc2NzJCQ0I3Q0E4REI3OEMzRUVBNEM2MkUxNjZBNTJGNUMyQzk2OEEwMUY3RDNGNDNGNDU3OEUzMEYwQURDRTAzMjYyNDNFODExNjM0MTYxNzUzNjJBOTZGODBDMDRGQUY4MkRDMjRBOUNEOTJDOEFGNzYzRkE0NkYzRURCNTUyNkVCMDQwQ0QxODlBQ0NBRjY1RjM4RDdGRTU3MzJEM0ZEMDZGMEY0ODRBMEE5NDA1QkNGRjRGNEEwMDgyRjA0NDI3MkFBODEyN0I2RTg1NDg5MDVBMDEwNzAwRTUzOUNBRjBEMTc4OEU0NkM0OTQxQzVGRkYzQ0ExRUNGREM4OEM3QjI4REY5OEVEODE0NTgzRDdGOEFEODNEMDQ5NTlCNjE0QzA5RTJEN0M4MkU5MDc2MTc0QzFCOTM1MTlDNjQzMDgzNjY4Qzk2REQ3N0Y3QjZCMDI5Q0ZGNjVERjc3ODA1REUzQTFDRjQ3ODdENDQ1QkRFMjkxQ0Q2NDNCNzVENTJERERFODEzMDgyMDdGRjMwODIwNUU3QTAwMzAyMDEwMjAyMDkwMEMxRTk4NjE2MERBOEU5ODAzMDBEMDYwOTJBODY0ODg2RjcwRDAxMDEwRDA1MDAzMDgxOTUzMTExMzAwRjA2MDM1NTA0MEExMzA4NDY3MjY1NjUyMDU0NTM0MTMxMTAzMDBFMDYwMzU1MDQwQjEzMDc1MjZGNkY3NDIwNDM0MTMxMTgzMDE2MDYwMzU1MDQwMzEzMEY3Nzc3NzcyRTY2NzI2NTY1NzQ3MzYxMkU2RjcyNjczMTIyMzAyMDA2MDkyQTg2NDg4NkY3MEQwMTA5MDExNjEzNjI3NTczNjk2QzY1N0E2MTczNDA2NzZENjE2OTZDMkU2MzZGNkQzMTEyMzAxMDA2MDM1NTA0MDcxMzA5NTc3NTY1NzI3QTYyNzU3MjY3MzEwRjMwMEQwNjAzNTUwNDA4MTMwNjQyNjE3OTY1NzI2RTMxMEIzMDA5MDYwMzU1MDQwNjEzMDI0NDQ1MzAxRTE3MEQzMTM2MzAzMzMxMzMzMDMxMzUzMjMxMzM1QTE3MEQzNDMxMzAzMzMwMzczMDMxMzUzMjMxMzM1QTMwODE5NTMxMTEzMDBGMDYwMzU1MDQwQTEzMDg0NjcyNjU2NTIwNTQ1MzQxMzExMDMwMEUwNjAzNTUwNDBCMTMwNzUyNkY2Rjc0MjA0MzQxMzExODMwMTYwNjAzNTUwNDAzMTMwRjc3Nzc3NzJFNjY3MjY1NjU3NDczNjEyRTZGNzI2NzMxMjIzMDIwMDYwOTJBODY0ODg2RjcwRDAxMDkwMTE2MTM2Mjc1NzM2OTZDNjU3QTYxNzM0MDY3NkQ2MTY5NkMyRTYzNkY2RDMxMTIzMDEwMDYwMzU1MDQwNzEzMDk1Nzc1NjU3MjdBNjI3NTcyNjczMTBGMzAwRDA2MDM1NTA0MDgxMzA2NDI2MTc5NjU3MjZFMzEwQjMwMDkwNjAzNTUwNDA2MTMwMjQ0NDUzMDgyMDIyMjMwMEQwNjA5MkE4NjQ4ODZGNzBEMDEwMTAxMDUwMDAzODIwMjBGMDAzMDgyMDIwQTAyODIwMjAxMDBCNjAyOEUwRTMwMzJGMTExMTBEOTY0Q0RBOTRCOUQwMjc4RTE5NDJBRTkxM0FBQTU5OTA3Q0RBNjk3OTM5OTVCRDlBQzdFMzNCQUQ5RkUzNzA0REExQzAxQTk4RDIxQUZFM0Y1OTFBNTlENzA2NzcwNTE2Nzk5OEY1MDE2NzIyRTBBQjQ2MkIyMUY0MzkxNzFEMkNGQ0M0NTkzRjM3MzVBRjc5NEE1QUIzMTFGNkMwMTBDNzg5OERFMzNENzVDNDUxMEVFNzZGNEJEMUQxNDk4Q0YxN0QzMDNGMDZBNUREOUY3OTZDQzZDQTlCNjU3QTU2RkUzRUE0RkVGQkU3Q0U2QjZBMThEM0UzNUEzMENFRTVGRjE3MEQxQ0YzOUEzMzNEM0ZEQTg5NjREMjJEQjY4NUIyOUU1NjFCRTg5MEYwQUE4NDU4NzNCMkU4NEFCMjZBQjgzOUZGRThGQURFOUQyM0JCMzFFNjFEMjczQ0M5Qjg4MDY0OTE4NUZBQkVDRkEwNTM0NjAwQUJBOTAxQjYxNEUyRTg1NDU4MkRFQTIyMjZGQzE5Q0Q3REY1MkJFRDUwRDg3NzdDRDk5ODhDMDUzQTNGQzdEQzMyODdBMDY4QTRGRjEyQjcxM0NEOTgwMzY2NkU5NTUzODU0NTZGRjM4RjgwMjk4Q0Y2QjkzODU2RTkyMjQ3NzRBNjZDRjFDREQxMUMyRjhFRkQ4NTIwM0Q3NDU4QjI1NjY0QjEzRUQ2MzlDREVENEZGODExM0Q2Q0M1MzUzRDI3Mjk0NzNDM0MzMDcxNTdDNzIyQUE1QjVERDBCRkIyRDZDMzhCMUI5Mzc0OUM4ODFFQzYwMDI2RDA4OTUxQjM4MjRCRDcxQkFDQkNFNDczQUVCRDYzNkYwQjkxOEI0QTJDOEZGNDY5NEYwNzQ1N0FGMkQ2RjFDRjgyNTU0RDE3NzBGRDc5RkY1RDMxNERDRDEwNENERENBQkM5NDEzODA1NkRGQ0YwMTdFN0VCODU3MkZENTJGNzAxNDRGMTg4REEwNUY1ODIzRjU4REQwNjI5N0U3Mzg3QkVEMkQ3NzJDMTNEQTgyNjY2MDEwNDVGRTQxMkRENzA5ODZDMEM5ODdCQTczNDRCOTAzNzM4NzUxNkQyNThFNzg4NUI1MUY4OTY4QjdGMjYwMTIxM0JDNENCNEM4NUY4RkYwQjg0QUY2QTk4ODMzN0NERkI4MTg2OEY3RUNGMzFEQ0E2NzE2RDdFQzJERDgwMkMxNjcyNjI5RTVDMDA1MkNCMzU3REQyOUFBRkM0M0Y2MTVCM0IxRkY5RDRFMUNFMDhDNzFDNzNFMUZFQkI3REM1NkEzMzYyMTMyOUU5RUQ2QzIzMDIwMzAxMDAwMUEzODIwMjRFMzA4MjAyNEEzMDBDMDYwMzU1MUQxMzA0MDUzMDAzMDEwMUZGMzAwRTA2MDM1NTFEMEYwMTAxRkYwNDA0MDMwMjAxQzYzMDFEMDYwMzU1MUQwRTA0MTYwNDE0RkE1NTBEOEMzNDY2NTE0MzRDRjdFN0IzQTc2Qzk1QUY3QUU2QTQ5NzMwODFDQTA2MDM1NTFEMjMwNDgxQzIzMDgxQkY4MDE0RkE1NTBEOEMzNDY2NTE0MzRDRjdFN0IzQTc2Qzk1QUY3QUU2QTQ5N0ExODE5QkE0ODE5ODMwODE5NTMxMTEzMDBGMDYwMzU1MDQwQTEzMDg0NjcyNjU2NTIwNTQ1MzQxMzExMDMwMEUwNjAzNTUwNDBCMTMwNzUyNkY2Rjc0MjA0MzQxMzExODMwMTYwNjAzNTUwNDAzMTMwRjc3Nzc3NzJFNjY3MjY1NjU3NDczNjEyRTZGNzI2NzMxMjIzMDIwMDYwOTJBODY0ODg2RjcwRDAxMDkwMTE2MTM2Mjc1NzM2OTZDNjU3QTYxNzM0MDY3NkQ2MTY5NkMyRTYzNkY2RDMxMTIzMDEwMDYwMzU1MDQwNzEzMDk1Nzc1NjU3MjdBNjI3NTcyNjczMTBGMzAwRDA2MDM1NTA0MDgxMzA2NDI2MTc5NjU3MjZFMzEwQjMwMDkwNjAzNTUwNDA2MTMwMjQ0NDU4MjA5MDBDMUU5ODYxNjBEQThFOTgwMzAzMzA2MDM1NTFEMUYwNDJDMzAyQTMwMjhBMDI2QTAyNDg2MjI2ODc0NzQ3MDNBMkYyRjc3Nzc3NzJFNjY3MjY1NjU3NDczNjEyRTZGNzI2NzJGNzI2RjZGNzQ1RjYzNjEyRTYzNzI2QzMwODFDRjA2MDM1NTFEMjAwNDgxQzczMDgxQzQzMDgxQzEwNjBBMkIwNjAxMDQwMTgxRjIyNDAxMDEzMDgxQjIzMDMzMDYwODJCMDYwMTA1MDUwNzAyMDExNjI3Njg3NDc0NzAzQTJGMkY3Nzc3NzcyRTY2NzI2NTY1NzQ3MzYxMkU2RjcyNjcyRjY2NzI2NTY1NzQ3MzYxNUY2MzcwNzMyRTY4NzQ2RDZDMzAzMjA2MDgyQjA2MDEwNTA1MDcwMjAxMTYyNjY4NzQ3NDcwM0EyRjJGNzc3Nzc3MkU2NjcyNjU2NTc0NzM2MTJFNkY3MjY3MkY2NjcyNjU2NTc0NzM2MTVGNjM3MDczMkU3MDY0NjYzMDQ3MDYwODJCMDYwMTA1MDUwNzAyMDIzMDNCMUEzOTQ2NzI2NTY1NTQ1MzQxMjA3NDcyNzU3Mzc0NjU2NDIwNzQ2OTZENjU3Mzc0NjE2RDcwNjk2RTY3MjA1MzZGNjY3NDc3NjE3MjY1MjA2MTczMjA2MTIwNTM2NTcyNzY2OTYzNjUyMDI4NTM2MTYxNTMyOTMwMzcwNjA4MkIwNjAxMDUwNTA3MDEwMTA0MkIzMDI5MzAyNzA2MDgyQjA2MDEwNTA1MDczMDAxODYxQjY4NzQ3NDcwM0EyRjJGNzc3Nzc3MkU2NjcyNjU2NTc0NzM2MTJFNkY3MjY3M0EzMjM1MzYzMDMwMEQwNjA5MkE4NjQ4ODZGNzBEMDEwMTBEMDUwMDAzODIwMjAxMDA2OEFGN0VCRjkzODU2MkVGNENFQjNCNTgwQkUyRkFGNkNDMzVBMjY3NzI5NjJGM0Q5NTkwMUZBNTYzMEM4N0QwOTE5ODk4NENFOEEwNkEzM0Y4QTlDMjgyRUQ5RjFDQjExQUM2QzIzRTE3MTA4RUU0RUZDRTZGQjI5NERFOTVDMTMzMjYyMjU1NzI1NTIyQ0E2MTk3MUQ0QTNCN0Y3ODI1MERGQjhENEFFRUMwRkIxOTU5QjE2NDEwMDUyMEI5QzEwRTY0QzYyNjYyRTRBRDREMEFCQUUyMjk4RkM5NDhGQzRFOTlFOEQ5RTZCOEZEQkU0NDA0MTIxRUM3QzE0MjJFQUNCMkM5RDczMjhFMDczOTZFNjBCNEYzQkI4MDNBRDRBNTU1QzgwRkVGQjUzRjg1RTc3NjRBMEE5RkI0QUZDMzk5RjRDRDJGNUZCRjU4NzEwNUM2MDgxQ0YzRDA1MzM3QjZCQjdEMUIwMTBCNzQ5RjQ4ODhDOTEyRjM2OTZCQTFCNjkwMkQ3N0I3REZDMDQ2QzA0QTBDQzFFQzRGOEQxODVFMkRBNTVERkI3QkMyQTIwMzZDNjIxOTI0NkE0Rjk5RERCQjZGMUY4MjkzOThGM0I4MDNEQzBBRDkwRENCNTlCRUY0QzI3Qzc3NDA0Qjk5MDQzQjc4MjcxODY3OTkxMTUyQzM5OUYxMkNCRkM0QzYyNUFEQzA5NjM1NUFFNDRFMzQyMTAwRUM1MTdBNTAyRTJGMDZGOTQwQjhENDM1OTlCQkMxMTU0RjhBRTc2MUEwQjBENTU1RkI0QTEzOTFENEYzNDIwQUY4REJGMTJGMkQ3RERCOUQ3N0RDRTE1Mzc4MDQwNzRBRjE3NUU0RjJENkQ1NUIzNEI1RDZGN0RDQkREMzE3MzBBRjU2NDgwRDRDMENGRjE0M0Y5RTgzQkMxNTE4NjZEMEJBMEYwQkJEQzQ3RkUyNzg2NDE3NkJCRDZDMUFCODVERjMyNUVERjc3Nzg4OUJDNDQ3MUJGM0ZBNzNFNTZDQzU5MUU4QjE2MENEQTdCMDc4NkExRUMwNEFDM0IyNEZBMkUyOEQ1RDE5RTVFNDgwMDRENUUxNjZBODNDODJFQzZGRDU0RkIzODVFQkFGNzEzM0E4NUI1MkRFNDZEQjUyNDRFMUMzNEFFOEQzNkU3MTJGOUZDRTBENDkzRDdEM0VERDU4NkM2MTk4RTNFQzNFNkU5NjM0NkY0MTdBQzlGMjIxRTBBRkYzM0E4RjZBMEIxRUY0QzAyMzYzMEI3NkFEQUE4RDkxNDMzODI1RUNDNDFDNDlBNUI5OEIxODFDN0RBMzBFOTk3QUI5NTRDNzNDMkNEODA1QUZEQTk5MzE4MjAxRjgzMDgyMDFGNDAyMDEwMTMwODFBMzMwODE5NTMxMTEzMDBGMDYwMzU1MDQwQTEzMDg0NjcyNjU2NTIwNTQ1MzQxMzExMDMwMEUwNjAzNTUwNDBCMTMwNzUyNkY2Rjc0MjA0MzQxMzExODMwMTYwNjAzNTUwNDAzMTMwRjc3Nzc3NzJFNjY3MjY1NjU3NDczNjEyRTZGNzI2NzMxMjIzMDIwMDYwOTJBODY0ODg2RjcwRDAxMDkwMTE2MTM2Mjc1NzM2OTZDNjU3QTYxNzM0MDY3NkQ2MTY5NkMyRTYzNkY2RDMxMTIzMDEwMDYwMzU1MDQwNzEzMDk1Nzc1NjU3MjdBNjI3NTcyNjczMTBGMzAwRDA2MDM1NTA0MDgxMzA2NDI2MTc5NjU3MjZFMzEwQjMwMDkwNjAzNTUwNDA2MTMwMjQ0NDUwMjA5MDBDMkU5ODYxNjBEQThFOUNEMzAwRDA2MDk2MDg2NDgwMTY1MDMwNDAyMDMwNTAwQTA4MUM0MzAxQTA2MDkyQTg2NDg4NkY3MEQwMTA5MDMzMTBEMDYwQjJBODY0ODg2RjcwRDAxMDkxMDAxMDQzMDFDMDYwOTJBODY0ODg2RjcwRDAxMDkwNTMxMEYxNzBEMzIzNjMxMzIzMTM4MzIzMTM0MzczNDM5NUEzMDM3MDYwQjJBODY0ODg2RjcwRDAxMDkxMDAyMkYzMTI4MzAyNjMwMjQzMDIyMDQyMDMyRTg0MUE5NUNDMTE2NDEwMUZGREU0MTI5OEVGMkZDNzVDMUM0MzcyRUYwOTVFODhBNkJCRDQ3REZCMTkxRkMzMDRGMDYwOTJBODY0ODg2RjcwRDAxMDkwNDMxNDIwNDQwRkYzRTM3RDQxRDc1MTY5MTk2ODAxODc2QjU4MjQ5Q0FFRjEyNkYxNkJFQjZDMzg5NDQ2QTFFRkFEM0I1RkVEQUEyM0RCMjg2NzVEQ0RCQ0RDRTRBQUZFMkYxM0Q4RjkzNTVEQTE0RjhDMTYzMkVDNzg1MzlCQURCMjNFODQzRDQzMDBBMDYwODJBODY0OENFM0QwNDAzMDQwNDY3MzA2NTAyMzA0REZFQzkxOEFGRENCOEY5MUJGRjNBMURGMTRBQjFCMTg5NzExMENGRjVFOTY2QzBFNkM4NTcxOTI3NzczQjU4QUZDOERBMTkyOTJCMDFERjhFQTkwRjI0RTlDQzVBOUYwMjMxMDBDMUQ4RUJEREQ5N0NCQTUzNkIyQzI1MTgxRkNDN0U2OEI1MDEyQzY2MERFQUVBNTY0NjcyODExRDQ1OUEzQkFCNzQ4Rjk2ODk1RTVGNThFOUY3NkJFODY2RTIyRkFFNDcwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwPgovQnl0ZVJhbmdlIFswIDI3MTEzIDQzNjY5IDEwODZdICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgCi9UeXBlIC9TaWcKL0ZpbHRlciAvQWRvYmUuUFBLTGl0ZQovU3ViRmlsdGVyIC9FVFNJLkNBZEVTLmRldGFjaGVkCi9NIChEXDA3MjIwMjYxMjE5MDU0NzI4XDA1MzA4XDA0NzAwXDA0NykKPj4KZW5kb2JqCjE5IDAgb2JqCjw8Ci9UeXBlIC9NZXRhZGF0YQovU3VidHlwZSAvWE1MCi9MZW5ndGggNDY4Cj4+CnN0cmVhbQo8P3hwYWNrZXQgYmVnaW49Iu+7vyIgaWQ9Ilc1TTBNcENlaGlIenJlU3pOVGN6a2M5ZCI/Pgo8eDp4bXBtZXRhIHhtbG5zOng9ImFkb2JlOm5zOm1ldGEvIiB4OnhtcHRrPSJweUhhbmtvIDAuMzguMiI+CjxyZGY6UkRGIHhtbG5zOnJkZj0iaHR0cDovL3d3dy53My5vcmcvMTk5OS8wMi8yMi1yZGYtc3ludGF4LW5zIyI+CjxyZGY6RGVzY3JpcHRpb24geG1sbnM6cmRmPSJodHRwOi8vd3d3LnczLm9yZy8xOTk5LzAyLzIyLXJkZi1zeW50YXgtbnMjIiB4bWxuczp4bXA9Imh0dHA6Ly9ucy5hZG9iZS5jb20veGFwLzEuMC8iIHhtbG5zOnBkZj0iaHR0cDovL25zLmFkb2JlLmNvbS9wZGYvMS4zLyIgeG1wOk1vZGlmeURhdGU9IjIwMjYtMTItMTlUMDU6NDc6MjkrMDg6MDAiIHBkZjpQcm9kdWNlcj0icHlIYW5rbyAwLjM4LjIiIHJkZjphYm91dD0iIi8+CjwvcmRmOlJERj4KPC94OnhtcG1ldGE+Cjw/eHBhY2tldCBlbmQ9InIiPz4KZW5kc3RyZWFtCmVuZG9iagp4cmVmCjAgMQowMDAwMDAwMDAwIDY1NTM1IGYgCjYgMQowMDAwMDI1ODQ0IDAwMDAwIG4gCjExIDIKMDAwMDAyNjA1NCAwMDAwMCBuIAowMDAwMDI2NDQ5IDAwMDAwIG4gCjE2IDQKMDAwMDAyNjkwOSAwMDAwMCBuIAowMDAwMDI2OTYyIDAwMDAwIG4gCjAwMDAwMjcwOTEgMDAwMDAgbiAKMDAwMDA0Mzg2MSAwMDAwMCBuIAp0cmFpbGVyCjw8Ci9JRCBbIDwxYjdiYzU3YzY3YjQ0OTAwYjI2ODc1N2VmMWQxYmFjOT4gPGY0MzhhNDUxNzIwNWFkOGNjMWVhZmY3MTEwMzk0MWZlPiBdCi9JbmZvIDEyIDAgUgovUm9vdCAxMSAwIFIKL1NpemUgMjAKL1ByZXYgMjUzMjgKPj4Kc3RhcnR4cmVmCjQ0NDExCiUlRU9GCg=='),c=>c.charCodeAt(0))],'Identity.pdf',{type:'application/pdf'});
  choose([exampleFile]);verify(false);
};

function mediaEngine(){
  if(window.EOMedia)return Promise.resolve(window.EOMedia);
  if(!engineLoad)engineLoad=new Promise((resolve,reject)=>{
    const script=document.createElement('script');
    const timeout=setTimeout(bad,45000);
    function bad(){
      clearTimeout(timeout); script.remove(); engineLoad=null;
      reject(new Note('媒体验签组件加载失败。请刷新网页后重试，或用离线版验签。'));
    }
    script.src='media-v7.js';
    script.integrity='sha384-kF0Ll7dHpkPbNLkE3KilnsLALDjRdRlg9x7isFR0+Pd8gtVQMalHyNuBhf8ZxTfr';
    script.onload=()=>{clearTimeout(timeout);if(window.EOMedia)resolve(window.EOMedia);else bad()};
    script.onerror=bad;
    document.head.append(script);
  });
  return engineLoad;
}
function mediaMime(head){
  if(head[0]===255 && head[1]===216 && head[2]===255)return 'image/jpeg';
  if([137,80,78,71,13,10,26,10].every((n,i)=>head[i]===n))return 'image/png';
  if(String.fromCharCode(...head.slice(4,8))==='ftyp'){
    if(/^(heic|mif1|heix|avif|avis|hevc|msf1|qt  )$/i.test(String.fromCharCode(...head.slice(8,12))))
      throw new Note('此格式暂不支持。请直接选择签名后的 JPG、PNG 或 MP4，转存会改变文件。');
    return 'video/mp4';
  }
  return '';
}
function checkMedia(file,mime,engine){
  return new Promise(resolve=>{
    const url=URL.createObjectURL(new Blob([engine.worker],{type:'text/javascript'}));
    let worker,done=false,timer;
    function end(code){
      if(done)return;
      done=true;clearTimeout(timer);worker?.terminate();
      URL.revokeObjectURL(url);cancelMedia=null;
      resolve(code);
    }
    try{
      worker=new Worker(url);
      cancelMedia=()=>end('cancelled');
      timer=setTimeout(()=>end('timeout'),60000);
      worker.onmessage=e=>end(e.data);
      worker.onerror=()=>end('engine');
      worker.onmessageerror=()=>end('engine');
      if(location.protocol==='file:'){
        file.arrayBuffer().then(bytes=>{
          if(!done)worker.postMessage({bytes,mime,pack:engine.pack},[bytes]);
        }).catch(()=>end('broken'));
      }else worker.postMessage({file,mime,pack:engine.pack});
    }catch{end('engine')}
  });
}
// Photos keep the C2PA result even when a second, weaker clue is available.
let cancelTrace,traceLoad;
function traceEngine(){
  if(traceLoad)return traceLoad;
  traceLoad=new Promise((resolve,reject)=>{
    const script=document.createElement('script');
    let done=false;
    function finish(ok){
      if(done)return;
      done=true;clearTimeout(timer);script.remove();
      if(ok&&typeof window.EOTrace?.detect==='function')resolve(window.EOTrace);
      else{traceLoad=null;reject(new Error('trace load'))}
    }
    const timer=setTimeout(()=>finish(false),90000);
    script.src='trace-v10.js';
    script.integrity='sha384-LSxi+FbID4afZ3nHxqRflmkTwMILptD24NxOUOBTKxCgQ7Yk3U1cAnIo1an6Xvdt';
    script.referrerPolicy='no-referrer';
    script.onload=()=>finish(true);
    script.onerror=()=>finish(false);
    document.head.append(script);
  });
  return traceLoad;
}
async function readGallery(signal){
  // Static, shared URL. Never send a selected image, identifier or fingerprint.
  const limit=4*1024*1024;
  const response=await fetch('gallery-v10.json',{signal,cache:'no-cache',credentials:'omit',
    mode:'same-origin',redirect:'error',referrerPolicy:'no-referrer'});
  if(!response.ok||!response.body||Number(response.headers.get('content-length'))>limit)
    throw new Error('gallery unavailable');
  let total=0,raw='';
  const reader=response.body.getReader(),decoder=new TextDecoder('utf-8',{fatal:true});
  while(true){
    const {value,done}=await reader.read();
    if(done)break;
    total+=value.byteLength;
    if(total>limit){await reader.cancel();throw new Error('gallery too large')}
    raw+=decoder.decode(value,{stream:true});
  }
  return JSON.parse(raw+decoder.decode());
}
async function photoTrace(file,id,code,reason){
  res.replaceChildren();
  res.style.color='var(--ink)';
  const empty=code==='empty';
  line(res,'strong',empty?'photo-empty':'photo-error',empty?'未找到 C2PA 签名':reason);
  const panel=line(res,'div','photo-trace','');
  const title=line(panel,'strong','','正在识别隐形水印…');
  const copy=line(panel,'span','coverage',traceLoad?'照片始终留在本机。':'首次识别需加载约 64.6 MiB 的组件。照片留在本机。');
  const control=new AbortController(),signal=control.signal;
  let expired=false,timer;
  cancelTrace=()=>control.abort();
  const messages={
    none:['未识别到水印','转发、压缩或裁剪可能破坏签名和水印。可以向分享者索取原文件。'],
    unknown:['读到了水印，未找到公开记录','有些照片没有公开登记。仅凭水印无法确认来源。'],
    exact:['与公开登记的文件一致','已核对风信子☨ 的记录签名，整个文件的 SHA-256 与记录一致。'],
    similar:['画面与登记的照片相似','已核对风信子☨ 的记录签名。画面可能来自同一张照片，无法证明这份文件未经修改。'],
    uncertain:['无法确定画面是否相符','已核对记录签名，画面相似度不足以确认来源。请索取原文件。'],
    different:['画面与记录不符','请勿以水印判断来源。建议向分享者索取原文件。'],
    load:['水印组件加载失败','请联网刷新后重试。'],
    limit:['图片超过水印识别上限','仅支持不超过 4,800 万像素、长边不超过 16,384 像素的照片。'],
    format:['无法读取这张照片','水印识别支持完整的 JPG 或 PNG 文件。'],
    device:['浏览器无法识别水印','请改用新版桌面浏览器，或直接索取带签名的原件。'],
    detect:['水印识别未完成','请检查图片是否可正常打开，或换用新版桌面浏览器。'],
    registry:['未能读取公开名录','请联网后重试。仅凭水印无法确认来源。'],
    invalid:['公开记录的签名无效','请勿依赖这份记录。仅凭水印无法确认来源。'],
    proof:['无法核实登记记录','记录签名或画面对照未能完成，无法确认来源。'],
    timeout:['水印核对超时','请稍后重试，或向分享者索取原文件。']
  };
  let stage='load';
  async function lookup(){
    const engine=await traceEngine();
    if(signal.aborted)return;
    stage='detect';
    copy.textContent='正在本机查找转发后可能保留的水印。';
    const mark=await engine.detect(file,signal).catch(error=>{
      if(['LIMIT','FORMAT','DEVICE'].includes(error?.code))stage=error.code.toLowerCase();
      throw error;
    });
    if(signal.aborted)return;
    if(!mark)return {status:'none'};
    if(!/^[A-F0-9]{14}$/.test(mark.code))throw new Error('invalid code');
    stage='registry';
    title.textContent='正在核对公开名录…';
    copy.textContent='浏览器下载整份公开名录，照片编号不会发送出去。';
    const index=await readGallery(signal);
    if(signal.aborted)return;
    stage='proof';
    const bytes=new Uint8Array(await file.arrayBuffer());
    if(signal.aborted)return;
    const record=await window.EORecords.lookup(mark.code,bytes,index).catch(error=>{
      if(error?.message==='公开记录的 9C 签名无效，请勿依赖这份记录。')stage='invalid';
      throw error;
    });
    if(!['unknown','exact','similar','uncertain','different'].includes(record.status)||
        (record.status!=='unknown'&&record.code!==mark.code))throw new Error('record result');
    return record;
  }
  try{
    timer=setTimeout(()=>{expired=true;control.abort()},150000);
    const stop=new Promise(resolve=>signal.addEventListener('abort',()=>resolve({status:'timeout'}),{once:true}));
    const result=await Promise.race([stop,lookup().catch(()=>({status:stage}))]);
    if(run!==id||!result)return;
    const status=expired?'timeout':result.status;
    const [heading,description]=messages[status];
    title.textContent=heading;
    copy.textContent=description;
    if(['similar','uncertain','different','exact'].includes(status)){
      line(panel,'code','photo-id','公开记录 · '+result.code);
    }
    panel.dataset.outcome=status;
  }finally{
    clearTimeout(timer);control.abort();
    if(run===id)cancelTrace=null;
  }
}

async function checkSingle(file,id){
  const head=new Uint8Array(await file.slice(0,64).arrayBuffer());
  if(id!==run)return true;
  if(!file.size)throw new Note('这是空文件，请重新选择。');
  const format=embeddedType(head,file);
  if(format){await checkEmbedded(file,format,id);return true}
  const mime=mediaMime(head);
  if(!mime){
    if(!file.size)throw new Note('这是空文件，请重新选择。');
    if(/\.(jpg|jpeg|png|mp4)$/i.test(file.name))throw new Note('文件内容与媒体格式不符。请检查下载是否完整。');
    if(/\.sig$/i.test(file.name))throw new Note('你选了单独的签名文件。请先选原件，再展开下方选项添加签名。');
    return false;
  }
  let code='engine';
  if(typeof Worker!=='undefined'&&typeof WebAssembly!=='undefined'&&typeof DecompressionStream!=='undefined'){
    res.textContent=window.EOMedia?'正在检查内嵌签名…':'正在载入媒体验签组件，文件留在本机…';
    try{
      const engine=await mediaEngine();
      if(run!==id)return true;
      res.textContent='正在核对 C2PA 签名和文件内容…';
      code=await checkMedia(file,mime,engine);
    }catch(error){
      if(mime==='video/mp4')throw error;
    }
  }
  if(run!==id)return true;
  const problems={
    other:'内容与签名相符，但签名证书与风信子☨ 公布的媒体证书不匹配。',
    empty:'未找到内嵌的 C2PA 签名。请选签名后的原文件，截图、压缩和转码可能移除签名。',
    remote:'文件只引用了外部凭证。本页仅核验内嵌签名，不会联网获取凭证。',
    changed:'验签未通过 · 文件内容与签名记录不一致。请核对收到的原文件。',
    invalid:'验签未通过 · 签名或内容凭证未通过完整性检查。',
    broken:'无法读取媒体文件或内嵌凭证。请检查文件是否完整。',
    engine:'媒体组件无法启动。请用新版 Safari、Edge 或 Chrome 打开，或用桌面版验签。',
    timeout:'验签超时。请用桌面版检查这个文件。'
  };
  if(code!=='match'){
    const reason=problems[code]||'未能完成媒体验签。';
    if(mime!=='image/jpeg'&&mime!=='image/png')throw new Note(reason);
    await photoTrace(file,id,code,reason);
    return true;
  }
  res.style.color='var(--ok)';
  res.textContent='C2PA 验签通过 · 内容完整，已核对风信子☨ 的媒体证书。';
  return true;
}

let run = 0, downloadUrl;
function clearResult() {
  ++run;
  cancelTrace?.();cancelTrace=null;
  cancelMedia?.();
  cancelDoc?.();
  if (downloadUrl) URL.revokeObjectURL(downloadUrl);
  downloadUrl = null;
  res.textContent = '';
}

class Note extends Error {}
function fail(text) {
  res.style.color = 'var(--wine)';
  res.textContent = text;
}
async function publicKey() {
  const key = await openpgp.readKey({armoredKey: identity[0]});
  if (key.isPrivate() || key.getFingerprint().toUpperCase() !== F ||
      !key.getSubkeys().some(k => k.getFingerprint() === SIGN_FPR))
    throw new Note('公钥与登记的指纹不符。');
  return key;
}
function readUtf8(bytes,original=false){
  let s;
  try{
    // A BOM inside the signed text is part of the original.
    s=new TextDecoder('utf-8',{fatal:true,ignoreBOM:original}).decode(bytes);
  }catch{throw new Note(original?'对照文件无法按 UTF-8 读取，请选择签名时的文本原件。':'签名文本编码无效，请使用未经转存的签名副本。')}
  if(s.includes('\0'))throw new Note('检测到二进制内容，请选择 UTF-8 文本原件和对应的签名。');
  return s;
}
function checkArmored(raw,clear){
  const text=raw.replace(/\r\n/g,'\n');
  const header=clear?START_CLEAR:START_SIG;
  const tail='\n-----END PGP SIGNATURE-----';
  const end=text.indexOf(tail);
  if(!text.startsWith(header+'\n')||text.includes('\r')||end<0||
     !['','\n'].includes(text.slice(end+tail.length)))
    throw new Note('签名文件不完整，或含有签名以外的附加内容。请重新选择签名原件。');
  if(clear){
    const marker='\n'+START_SIG+'\n';
    const begin=text.indexOf(marker);
    if(begin<0||begin>end||text.indexOf(marker,begin+1)!==-1||
       text.indexOf('\n'+START_CLEAR)!==-1)
      throw new Note('无法确认唯一的明文签名，请核对文件是否完整。');
    const split=text.indexOf('\n\n');
    if(split===-1||split>=begin||split>8192||
       text.slice(0,split).split('\n').slice(1).some(s=>!/^Hash: [A-Za-z0-9 ,_-]+$/.test(s)))
      throw new Note('无法读取明文签名的标头。请选择完整的签名副本。');
    // Do not let a second unescaped armor delimiter truncate a signed body.
    if(/\n-(?! )/.test(text.slice(split+1,begin)))
      throw new Note('明文签名的正文边界异常，请使用原始签名副本。');
  }else if(text.indexOf('\n'+START_SIG)>=0)
    throw new Note('请提供单份分离签名。');
  return text;
}
async function pgpSingle(first){
  const {type,file}=first;
  if(type==='key')throw new Note('请选择签名后的文件，不需要提供密钥。');
  if(type==='unrecognized')throw new Note('签名格式无法识别。请确认文件已下载完整。');
  if(type.startsWith('detached'))throw new Note('这份分离签名还需要原文件。点击「添加原文件」即可继续。');
  if(!['packet','clear','armored'].includes(type))
    throw new Note(first.ext==='txt'?'普通 TXT 未包含签名。请添加签名文件，或直接选择 .signed.asc。':'未识别到支持的内嵌签名。如果另有签名文件，请将它和原件一起选择。');
  const bytes=new Uint8Array(await file.arrayBuffer());
  if(type==='clear'){
    const armored=checkArmored(readUtf8(bytes),true);
    const message=await openpgp.readCleartextMessage({cleartextMessage:armored,config:strict});
    if(message.signature.packets.length!==1)throw new Note('请提供只有一份签名的明文文件。');
    return {message,clear:true};
  }
  const params=type==='armored'?{armoredMessage:readUtf8(bytes)}:{binaryMessage:bytes};
  return {message:await openpgp.readMessage({...params,config:strict}),clear:false};
}
async function twoFiles(file,sig,demo,text){
  if(!demo&&sig.size>MAX_SIG)throw new Note('请选择单份分离签名（上限 1 MiB）。');
  const buf=demo?null:new Uint8Array(await sig.arrayBuffer());
  const params=demo?{armoredSignature:identity[1]}:
    (buf[0]===45||buf[0]===239)?{armoredSignature:checkArmored(readUtf8(buf),false)}:{binarySignature:buf};
  const signature=await openpgp.readSignature({...params,config:strict});
  if(signature.packets.length!==1||signature.packets[0].signatureType!==0)
    throw new Note('请选择单份二进制文档的分离签名。');
  const data=demo?(text??new TextEncoder().encode(identity[3])):new Uint8Array(await file.arrayBuffer());
  return {message:await openpgp.createMessage({binary:data}),signature,clear:false};
}
function compareText(raw,verified){
  // GnuPG --clearsign uses one terminal line break as a separator. It may be
  // supplied by GPG or already present in the source. Preserve extra blank lines.
  const source=raw.replace(/\r\n/g,'\n');
  if(source.includes('\r'))throw new Note('对照文本包含单独的回车符，无法可靠比较。请使用原始 UTF-8 文件。');
  const normal=source.replace(/\n$/,'').replace(/[ \t]+/g,(run,at,s)=>{
    const next=at+run.length;
    return next===s.length||s[next]==='\n'?'':run;
  });
  return {match:normal===verified,normal};
}
function showMismatch(original,signed){
  res.style.color='var(--wine)';res.replaceChildren();
  line(res,'strong','mismatch','原文件与已签正文不一致');
  line(res,'span','kind','明文签名本身有效，但无法用它确认你选的这份原文件。');
  let pos=0,row=1;
  while(pos<signed.length && pos<original.length && signed[pos]===original[pos]){
    if(signed[pos]==='\n')row++;
    pos++;
  }
  if(pos&&signed.charCodeAt(pos-1)>=0xd800&&signed.charCodeAt(pos-1)<=0xdbff)pos--;
  const proof=line(res,'details','proof','');
  line(proof,'summary','','查看首处差异 · 第 '+row+' 行');
  const items=line(proof,'div','delta','');
  for(const [title,text] of [['已签正文',signed],['所选原件',original]]){
    line(items,'b','',title);
    const at=pos===text.length?'':String.fromCodePoint(text.codePointAt(pos));
    const ctx=line(items,'bdi','',text.slice(Math.max(0,pos-8),pos).split('\n').pop());
    const label=({'\n':'换行',' ':'空格','\t':'制表符','\ufeff':'BOM','':'文末'})[at]||
      (/[\p{C}\p{Z}]/u.test(at)?'U+'+at.codePointAt(0).toString(16).toUpperCase():at);
    line(ctx,'mark','',label);
    if(at!=='\n')ctx.append(text.slice(pos+at.length,pos+at.length+8).split('\n')[0]);
  }
}
function showOpenPGP(result,mode,comparison){
  const clear=mode==='clear'||mode==='clearPair';
  res.style.color='var(--ok)';res.replaceChildren();
  const what=mode==='demo'?'身份声明':clear?'签署正文':mode==='detachedPair'?'原文件':'签名包内文件';
  line(res,'strong','verified',what+'验签通过 · 风信子☨');
  if(clear){
    if(comparison)line(res,'span','coverage','已对照原文件，正文一致。');
    line(res,'span','kind','明文签名只核对正文。换行格式和行尾空格等可能不同。');
  }
  if(clear||['packet','armored'].includes(mode)){
    const link=line(res,'a','',clear?'保存已签正文 ↓':'提取已签文件 ↓');
    link.download=clear?'verified.txt':'content.verified';
    downloadUrl=URL.createObjectURL(new Blob([result.data],{type:'application/octet-stream'}));
    link.href=downloadUrl;
  }
}
async function verify(demo){
  clearResult();
  const id=run;
  if(!demo&&!picking)return fail('请选择签名后的文件，或把原件和签名一起拖入。');
  res.style.color='var(--muted)';
  res.textContent='正在验签…';
  let mode;
  try{
    const p=demo?{mode:'demo'}:await picking;
    if(id!==run)return;
    if(!p||p.error)throw new Note(p?.error||'请重新选择文件。');
    mode=p.mode;
    if(mode.startsWith('detached')&&mode!=='detachedPair'||(mode==='raw'&&p.first.ext==='txt')){
      res.textContent='请点击上方的「'+$('#pairTitle').textContent+'」继续。';return;
    }
    if(mode==='raw'&&await checkSingle(p.first.file,id))return;
    if(id!==run)return;
    const row=demo?await twoFiles(null,null,true):mode==='detachedPair'?
      await twoFiles(p.other.file,p.first.file,false):await pgpSingle(p.first);
    if(id!==run)return;
    const {message,signature,clear}=row;
    const key=await publicKey();
    const result=await openpgp.verify({message,...(signature?{signature}:{}),verificationKeys:key,
      ...(clear?{}:{format:'binary'}),config:strict});
    const verified=await Promise.allSettled(result.signatures.map(r=>r.verified));
    if(result.signatures.length!==1||result.signatures[0].keyID.toHex()!==SIGN_FPR.slice(-16))
      throw new Note('签名与风信子☨ 公布的签名密钥不匹配，或含有多份签名。');
    if(verified[0].status!=='fulfilled'||verified[0].value!==true)
      throw new Note(clear?'明文签名验证失败，无法确认正文。请核对签名副本是否被修改。':
        mode==='detachedPair'?'分离签名验证失败，请确认原件与签名配套且内容未被改动。':'未能验证这份 OpenPGP 签名。');
    const packet=(await result.signatures[0].signature).packets[0];
    if(packet.signatureType!==(clear?1:0))throw new Note('签名类型和文件格式不符。');
    if(id!==run)return;
    let comparison;
    if(mode==='clearPair'){
      if(typeof result.data!=='string')throw new Note('未能提取已签正文，无法核对原文件。');
      const raw=readUtf8(new Uint8Array(await p.other.file.arrayBuffer()),true);
      if(id!==run)return;
      comparison=compareText(raw,result.data);
      if(!comparison.match)return showMismatch(comparison.normal,result.data);
    }
    showOpenPGP(result,mode,comparison);
  }catch(e){
    if(id!==run)return;
    if(e instanceof Note)return fail(e.message);
    if(mode==='clearPair'||mode==='clear')return fail('未能验证明文签名，请核对签名文件是否完整、格式是否正确。');
    if(mode==='detachedPair')return fail('无法读取分离签名或原文件，请核对所选文件。');
    fail('文件读取或签名验证失败。请核对所选文件和系统时间。');
  }
}

$('#go').onclick = () => verify(false);
$('#demo').onclick = () => { $('#reset').click(); verify(true); };
for(const [name,file,fp,exp] of window.certs){
 const row=document.createElement('div');row.className='record';
 const title=document.createElement('span');title.textContent=name;
 const link=document.createElement('a');link.download=file;link.href=file;link.textContent='证书 ↓';
 const more=document.createElement('details'),caption=document.createElement('summary'),code=document.createElement('code');
 caption.textContent='有效至 '+exp+' UTC  ·  SHA-256';
 code.textContent=fp.match(/.{4}/g).join(' ');
 more.append(caption,code);row.append(title,link,more);$('#certs').append(row);
}
if(location.protocol==='file:'){
 const link=$('.download');link.download='EndsOculus-PublicKey.asc';
 link.href='data:application/octet-stream;base64,'+btoa(identity[0]);
}
document.addEventListener('dragover',e=>e.preventDefault());
document.addEventListener('drop',async e=>{
  e.preventDefault();
  const files=[...e.dataTransfer.files];
  if(!files.length)return;
  if(location.hash==='#about' && files.length===1 && /[.]txt$/i.test(files[0].name)){example(files);return}
  location.hash='check';
  // Sequential drops of a text file and signature can complete a pair.
  // A new signed file otherwise starts its own verification.
  if(files.length===1&&filesNow.length===1&&picking){
    const prev=selection;
    const p=await picking;
    if(prev!==selection)return;
    if(p&&!p.error&&(p.mode==='clear'||p.mode.startsWith('detached')||(p.mode==='raw'&&p.first.ext==='txt'))){
      try{
        const next=await fileInfo(files[0]);
        if(prev!==selection)return;
        if(p.mode==='clear'?(next.type==='raw'&&next.ext==='txt'):
           p.mode.startsWith('detached')?next.type==='raw':next.type==='clear'||next.type.startsWith('detached'))
          files.unshift(filesNow[0]);
      }catch{if(prev!==selection)return}
    }
  }
  choose(files);
  if(picking)verify(false);
});

async function checkExcerpt(key,text){
 const {message,signature}=await twoFiles(null,null,true,text);
 const result=await openpgp.verify({message,signature,verificationKeys:key,format:'binary',config:strict});
 const checks=await Promise.allSettled(result.signatures.map(s=>s.verified));
 if(checks.length!==1||result.signatures[0].keyID.toHex()!==SIGN_FPR.slice(-16))throw Error();
 return checks[0].status==='fulfilled' && checks[0].value===true;
}

const utf8=new TextEncoder(),sampleBytes=utf8.encode(identity[3]);
$('#example').href=URL.createObjectURL(new Blob([sampleBytes],{type:'text/plain;charset=utf-8'}));
let attempt=0;
function showDifference(before,after){
 const box=$('#difference');
 const a=Array.from(before),b=Array.from(after);
 let i=0;
 while(i<a.length&&a[i]===b[i])i++;
 for(const [caption,line] of [['原文',a],['修改后',b]]){
  const row=document.createElement('div'),label=document.createElement('b'),mark=document.createElement('mark');
  label.textContent=caption;
  mark.textContent=({'\n':'换行',' ':'空格','\t':'制表符'})[line[i]]??line[i]??'文末';
  row.append(label,line.slice(Math.max(0,i-5),i).join('').split('\n').pop(),mark,line.slice(i+1,i+6).join('').split('\n')[0].replace(/，.*$/,''));
  box.append(row);
 }
 box.hidden=false;
}
async function example(files,changed=false){
 const runId=++attempt,note=$('#outcome'),box=$('#difference');
 box.hidden=true;box.replaceChildren();note.dataset.state='';
 if(files && (files.length!==1||!/[.]txt$/i.test(files[0].name)||files[0].size>1024*1024)){
  note.textContent='请只选择一份示例 TXT，大小不超过 1 MiB。';return;
 }
 note.textContent='正在核对声明全文…';
 try{
  const key=await publicKey(),source=identity[3];
  if(!await checkExcerpt(key,sampleBytes))throw Error();
  const bytes=files?new Uint8Array(await files[0].arrayBuffer()):changed?
   utf8.encode(source.replace('我以「风信子☨」署名','我以「风信籽☨」署名')):sampleBytes;
  const same=bytes.length===sampleBytes.length && bytes.every((v,i)=>v===sampleBytes[i]);
  const valid=await checkExcerpt(key,bytes);
  if(runId!==attempt)return;
  if(valid!==same)throw Error();
  const prefix=files?files[0].name+' · ':'';
  note.dataset.state=valid?'pass':'fail';
  note.textContent=prefix+(valid?'验签通过。全文与签名时一致。':'验签未通过。文件与签过的原文不同。');
  if(!valid){
   let text;
   try{text=new TextDecoder('utf-8',{fatal:true}).decode(bytes).replace(/\r\n?/g,'\n')}
   catch{note.textContent+='请用 UTF-8 保存后再试。';return}
   const original=source.replace(/\r\n?/g,'\n');
   if(text===original)note.textContent+='可见文字相同，换行或编码标记发生了变化。';
   else showDifference(original,text);
  }
 }catch{
  if(runId===attempt){note.dataset.state='';note.textContent='未能完成演示，请刷新页面后重试。'}
 }
}
$('#local').onchange=e=>{
 const files=Array.from(e.target.files);
 e.target.value='';
 if(files.length)example(files);
};

let flipped=false;
async function flip(next){
 const btn=$('#flip'),paper=$('#paper');
 if(btn.disabled)return;
 btn.disabled=true;
 const state=(kind,icon,label,caption)=>{
  paper.dataset.state=kind;
  $('#tick').setAttribute('d',icon);
  $('#verdictText').textContent=label;
  $('#caption').textContent=caption;
 };
 state('wait','M11 16h10','验签中','正在核对声明全文…');
 try{
  const key=await publicKey(),quote='我以「风信子☨」署名';
  if(!identity[3].includes(quote)||!await checkExcerpt(key,sampleBytes))throw Error();
  if(next && await checkExcerpt(key,utf8.encode(identity[3].replace(quote,'我以「风信籽☨」署名'))))throw Error();
  flipped=next;
  $('#glyph').textContent=next?'籽':'子';
  $('#version').textContent=next?'改后全文':'原文';
  btn.textContent=next?'还原原文':'改一个字';
  if(next)state('fail','M11 11l10 10M21 11 11 21','不匹配','「子」换成了「籽」，原签名就对不上了。');
  else state('pass','M9 16l5 5 9-10','匹配','验签通过。声明全文和我签名时一致。');
 }catch{state('wait','M11 16h10','未完成','暂时无法验证示例，请刷新后重试。')}
 finally{btn.disabled=false}
}
$('#flip').onclick=()=>flip(!flipped);
function initDemo(){if(!$('#about').hidden&&!$('#paper').dataset.state)flip(false)}
window.addEventListener('hashchange',initDemo);
initDemo();

;
;(()=>{
'use strict';
// Each record must validate under the document key independently of the ID.
// The bundle includes only the public SPKI of document certificate 2bd5…e37e.
const spki='MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE/t5POWiD/GU3tvFJErRZ03p+MLD0Uo85C2oA5VX4AHuT/bUf747byowd7kL1sBQ+NKPrs+1j4hxTtFahXnZYwnWKiongqq5/J+IgaWHdAd4dylYdl3YkZi5BWhd20+Ol';
const validCode=x=>typeof x==='string'&&/^[A-F0-9]{14}$/.test(x);
const validHash=x=>typeof x==='string'&&/^[A-F0-9]{64}$/.test(x);
const hex=b=>Array.from(b,v=>v.toString(16).padStart(2,'0')).join('').toUpperCase();
const un64=s=>Uint8Array.from(atob(s),ch=>ch.charCodeAt(0));
function need(ok,msg='公开名录格式异常，无法核对作品。'){if(!ok)throw new Error(msg)}
function shape(r){
  need(r&&Object.keys(r).sort().join(',')==='code,phash,sha256,signature'&&validCode(r.code)&&
       validHash(r.phash)&&validHash(r.sha256)&&typeof r.signature==='string'&&/^[A-Za-z0-9+/]{128}$/.test(r.signature));
}
async function verify(r){
  shape(r);
  const data=new TextEncoder().encode(['EndsOculus PhotoRecord/1',r.code,r.sha256,r.phash,''].join('\n'));
  need(globalThis.crypto?.subtle,'浏览器无法验证作品签名，请在 HTTPS 页面或新版浏览器中重试。');
  const signature=un64(r.signature);
  const pub=await crypto.subtle.importKey('spki',un64(spki),{name:'ECDSA',namedCurve:'P-384'},false,['verify']);
  need(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-384'},pub,signature,data),
       '公开记录的 9C 签名无效，请勿依赖这份记录。');
}
function dimensions(w,h){
  need(Number.isInteger(w)&&Number.isInteger(h)&&w>=64&&h>=64&&w<=16384&&h<=16384&&w*h<=48000000,
       '图片尺寸超出网页对照范围。');
}
// Box average over 64x64 cells, rounding each horizontal pass first, just as
// Pillow does. Each strip is read separately for mobile canvas memory limits.
function box(w,h,readStrip,alpha){
  dimensions(w,h);
  const rgb=new Uint8Array(64*64*3);
  const xs=Array.from({length:65},(_,i)=>Math.round(i*w/64));
  for(let j=0;j<64;j++){
    const lo=Math.round(j*h/64),hi=Math.round((j+1)*h/64);
    const totals=new Float64Array(64*3);
    for(let start=lo;start<hi;start+=96){
      const depth=Math.min(hi-start,96),data=readStrip(start,depth);
      for(let row=0;row<depth;row++){
        for(let i=0;i<64;i++){
          const n=xs[i+1]-xs[i];let r=0,g=0,b=0;
          const end=(row*w+xs[i+1])*4;
          for(let p=(row*w+xs[i])*4;p<end;p+=4){
            if(alpha&&data[p+3]!==255){
              const a=data[p+3]/255;r+=Math.round((data[p]-255)*a+255);g+=Math.round((data[p+1]-255)*a+255);b+=Math.round((data[p+2]-255)*a+255);
            }else {r+=data[p];g+=data[p+1];b+=data[p+2]}
          }
          totals[3*i]+=Math.round(r/n);totals[3*i+1]+=Math.round(g/n);totals[3*i+2]+=Math.round(b/n);
        }
      }
    }
    for(let col=0;col<192;col++)rgb[j*192+col]=Math.round(totals[col]/(hi-lo));
  }
  return rgb;
}
function describe(w,h,rgb){
  const y=new Float64Array(4096);
  let r=0,g=0,b=0,sum=0,sq=0;
  for(let j=0;j<4096;j++){
    const off=j*3;
    r+=rgb[off];g+=rgb[off+1];b+=rgb[off+2];
    const v=.299*rgb[off]+.587*rgb[off+1]+.114*rgb[off+2];
    y[j]=v;sum+=v;sq+=v*v;
  }
  const d=Array.from({length:15},(_,i)=>Float64Array.from({length:64},(_,j)=>Math.cos((j+.5)*i*Math.PI/64)));
  const temp=new Float64Array(15*64),bits=new Uint8Array(32);
  for(let i=0;i<15;i++)for(let j=0;j<64;j++)for(let k=0;k<64;k++)temp[64*i+j]+=d[i][k]*y[64*k+j];
  let texture=0;
  for(let pos=1;pos<225;pos++){
    const i=Math.floor(pos/15),j=pos%15;
    let s=0;for(let k=0;k<64;k++)s+=temp[64*i+k]*d[j][k];
    const v=s/2048;
    if(Math.abs(v)>1)texture++;
    if(v>1e-6)bits[(pos-1)>>3]|=128>>((pos-1)&7);
  }
  const strong=texture>=20 && sq/4096-(sum/4096)**2>=49;
  bits[28]=(Math.round(r/4096)&254)|Number(strong);
  bits[29]=Math.round(g/4096);bits[30]=Math.round(b/4096);
  bits[31]=Math.max(0,Math.min(255,Math.round(128+24*Math.log2(w/h))));
  return hex(bits);
}
async function fingerprint(bytes,provided){
  if(provided){
    const {width:w,height:h,data}=provided;
    dimensions(w,h);
    need(data instanceof Uint8ClampedArray&&data.length===4*w*h);
    return describe(w,h,box(w,h,(y,n)=>data.subarray(4*w*y,4*w*(y+n)),true));
  }
  const jpg=bytes[0]===255&&bytes[1]===216&&bytes[2]===255;
  need(jpg||[137,80,78,71,13,10,26,10].every((v,i)=>v===bytes[i]),'仅支持 JPG 和 PNG 图片。');
  const blob=new Blob([bytes],{type:jpg?'image/jpeg':'image/png'});
  let image,canvas;
  try{
    image=await createImageBitmap(blob,{imageOrientation:'from-image',colorSpaceConversion:'none'});
    const w=image.width,h=image.height;dimensions(w,h);
    canvas=document.createElement('canvas');
    canvas.width=w;canvas.height=Math.min(h,96);
    const ctx=canvas.getContext('2d',{willReadFrequently:true,alpha:false});
    need(ctx,'无法取得用于作品对照的画布。');
    ctx.fillStyle='#fff';
    const rgb=box(w,h,(y,n)=>{
      ctx.fillRect(0,0,w,n);
      ctx.drawImage(image,0,y,w,n,0,0,w,n);
      return ctx.getImageData(0,0,w,n).data;
    },false);
    return describe(w,h,rgb);
  }finally{
    image?.close?.();
    if(canvas)canvas.width=canvas.height=0;
  }
}
function similarity(a,b){
  const bytes=s=>s.match(/../g).map(v=>parseInt(v,16)),x=bytes(a),y=bytes(b);
  let distance=0;
  for(let i=0;i<28;i++)for(let n=x[i]^y[i];n;n&=n-1)distance++;
  const aspect=Math.abs(x[31]-y[31]);
  const shades=Math.max(...[28,29,30].map(i=>Math.abs((x[i]&254)-(y[i]&254))));
  if(aspect>5||shades>48)return 'different';
  if(!(x[28]&y[28]&1))return 'uncertain';
  if(distance>56)return 'different';
  return distance<=32&&shades<=24&&aspect<=2?'similar':'uncertain';
}
async function lookup(code,bytes,index,imageData){
  need(validCode(code),'未读到完整的作品编号。');
  need(index&&Object.keys(index).sort().join(',')==='records,version'&&index.version===1&&
       Array.isArray(index.records)&&index.records.length<=10000);
  const seen=new Set();
  let item;
  for(const rec of index.records){
    shape(rec);need(!seen.has(rec.code));seen.add(rec.code);
    if(rec.code===code)item={...rec};
  }
  if(!item)return {code,status:'unknown'};
  await verify(item);
  need(bytes instanceof Uint8Array&&bytes.length&&bytes.length<=64*1024*1024,'图片超过网页核对范围。');
  const sha=hex(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)));
  if(item.sha256===sha)return {status:'exact',code};
  return {status:similarity(item.phash,await fingerprint(bytes,imageData)),code};
}
window.EORecords=Object.freeze({lookup});
})();

