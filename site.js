const $=s=>document.querySelector(s), F='98A1FD328BFFCD3B8F4E33A9F5D1E1C5B60F842B';
function route(){
 const id=['check','keys'].includes(location.hash.slice(1))?location.hash.slice(1):'me';
 document.querySelectorAll('section').forEach(el=>el.hidden=el.id!==id);
 document.querySelectorAll('nav a').forEach(el=>el.toggleAttribute('aria-current',el.hash==='#'+id));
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
let run = 0, downloadUrl;
function clearResult() {
  ++run;
  if (downloadUrl) URL.revokeObjectURL(downloadUrl);
  downloadUrl = null;
  res.textContent = '';
}
function reset() {
  clearResult();
  for (const el of document.querySelectorAll('#check input')) {
    el.nextElementSibling.textContent = el.files[0]?.name || el.dataset.empty;
  }
}
for (const el of document.querySelectorAll('#check input')) {
  el.dataset.empty = el.nextElementSibling.textContent;
  el.onchange = reset;
}
$('#reset').onclick = () => {
  $('#data').value = $('#sig').value = '';
  reset();
};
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
function readUtf8(bytes) {
  return new TextDecoder('utf-8', {fatal:true}).decode(bytes);
}
async function oneFile(file) {
  if (!/\.(asc|pgp|gpg)$/i.test(file.name)) throw new Note('请再选对应的分离签名。');
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (!/\.asc$/i.test(file.name))
    return {message: await openpgp.readMessage({binaryMessage: bytes, config:strict}), clear:false};
  const armored = readUtf8(bytes);
  if (armored.startsWith('-----BEGIN PGP SIGNATURE-----'))
    throw new Note('这是分离签名，请将它和原件一起拖入，或分别选择原件和签名。');
  if (!armored.startsWith('-----BEGIN PGP SIGNED MESSAGE-----') ||
      !/\n-----END PGP SIGNATURE-----(?:\r?\n)?$/.test(armored) ||
      armored.split('\n-----END PGP SIGNATURE-----').length !== 2)
    throw new Note('请选择完整的 OpenPGP 明文签名文件。');
  const message = await openpgp.readCleartextMessage({cleartextMessage:armored, config:strict});
  return {message, clear:true};
}
async function twoFiles(file, sig, demo) {
  const data = demo ? new TextEncoder().encode(identity[3]) : new Uint8Array(await file.arrayBuffer());
  if (!demo && sig.size > 1024 * 1024) throw new Note('请选择单份分离签名（上限 1 MiB）。');
  const buf = demo ? null : new Uint8Array(await sig.arrayBuffer());
  const params = demo ? {armoredSignature:identity[1]} :
                 buf[0] === 45 ? {armoredSignature:readUtf8(buf)} : {binarySignature:buf};
  const signature = await openpgp.readSignature({...params,config:strict});
  if (signature.packets.length !== 1 || signature.packets[0].signatureType !== 0)
    throw new Note('请选择单份二进制文档的签名。');
  return {message:await openpgp.createMessage({binary:data}), signature, clear:false};
}
async function verify(demo) {
  clearResult();
  const id = run;
  const file = $('#data').files[0], sig = $('#sig').files[0];
  if (!demo && !file) return fail('请选择原文件或签名包。');
  if (!demo && file.size > MAX_FILE) return fail('文件超过 64 MiB，请使用桌面版验签。');
  res.style.color = 'var(--ok,#355740)';
  res.textContent = '正在验签…';
  try {
    const key = await publicKey();
    const single = !demo && !sig;
    const {message,signature,clear} = single ? await oneFile(file) : await twoFiles(file,sig,demo);
    if (run !== id) return;
    const result = await openpgp.verify({message, ...(signature ? {signature} : {}),
      verificationKeys:key, ...(clear ? {} : {format:'binary'}), config:strict});
    await Promise.all(result.signatures.map(row => row.verified));
    if (result.signatures.length !== 1 || result.signatures[0].keyID.toHex() !== SIGN_FPR.slice(-16))
      throw new Note('需要风信子☨ 的单份签名。');
    const packet = (await result.signatures[0].signature).packets[0];
    if (packet.signatureType !== (clear ? 1 : 0)) throw new Note('签名类型和文件格式不符。');
    if (id !== run) return;
    res.textContent = (demo ? '身份声明' : clear ? '签署正文' : single ? '签名包内文件' : '原文件') +
        '验签通过 · 风信子☨';
    if (single) {
      const link = document.createElement('a');
      link.textContent = clear ? '保存已签正文 ↓' : '提取已签文件 ↓';
      // The outer name and literal data filename are not authenticated.
      link.download = clear ? 'verified.txt' : 'content.verified';
      downloadUrl = URL.createObjectURL(new Blob([result.data], {type:'application/octet-stream'}));
      link.href = downloadUrl;
      res.append(document.createElement('br'), link);
    }
  } catch (e) {
    if (id === run) fail(e instanceof Note ? e.message : '未通过 · 请核对签名、文件内容和系统时间。');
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
document.addEventListener('dragover', e => e.preventDefault());
document.addEventListener('drop', e => {
  e.preventDefault();
  const files = [...e.dataTransfer.files];
  if (!files.length) return;
  location.hash = 'check';
  $('#reset').click();
  if (files.length > 2) return fail('请一次拖入一个签名包，或同一组原件和分离签名。');
  if (files.length === 2 &&
      (files[0].name.startsWith(files[1].name + '.') ||
       (/\.(sig|asc)$/i.test(files[0].name) && !/\.(sig|asc)$/i.test(files[1].name))))
    files.reverse();
  try {
    files.forEach((file, i) => {
      const dt = new DataTransfer();
      dt.items.add(file);
      $(i ? '#sig' : '#data').files = dt.files;
    });
  } catch {
    $('#reset').click();
    return fail('请点击选择文件。');
  }
  reset();
  verify(false);
});
