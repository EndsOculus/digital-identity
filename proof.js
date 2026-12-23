/* EndsOculus · the signed bytes are checked before any path in the list is used. */
(()=>{
'use strict';
const t=wording, enc=new TextEncoder(), bytes=s=>enc.encode(s);
const utf=b=>new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b);
const hex=b=>Array.from(new Uint8Array(b),n=>n.toString(16).padStart(2,'0')).join('');
const hash=async(b,a='SHA-256')=>hex(await crypto.subtle.digest(a,b));
const repo='EndsOculus/digital-identity', hub='https://github.com/'+repo, api='https://api.github.com/repos/'+repo;
const list='SHA256SUMS.txt',sig=list+'.asc',pub='EndsOculus-PublicKey.asc';
const control=new Set(['.gitattributes','CNAME','README.md','history/first/README.md']);
const check=(ok,msg='invalid')=>{if(!ok)throw Error(msg)};
async function get(path,max=110000000){
 const ctl=new AbortController();
 let timeout;
 function active(){clearTimeout(timeout);timeout=setTimeout(()=>ctl.abort(),max>4194304?60000:20000)}
 active();
 try{
  const r=await fetch(path,{cache:'no-store',credentials:'omit',redirect:'error',signal:ctl.signal,referrerPolicy:'no-referrer'});
  check(r.ok,'network');
  const reader=r.body.getReader(),parts=[];let size=0;
  for(;;){
   const {done,value}=await reader.read();if(done)break;
   active();size+=value.length;if(size>max){ctl.abort();throw Error('limit')}parts.push(value)
  }
  if(parts.length===1)return parts[0];
  const data=new Uint8Array(size);let off=0;for(const p of parts){data.set(p,off);off+=p.length}return data
 }catch(e){throw Error(e.message==='limit'?'limit':'network')}finally{clearTimeout(timeout)}
}
async function verifyPGP(b,arm,key){
 const signature=await openpgp.readSignature({armoredSignature:arm,config:strict});
 const p=signature.packets[0];
 check(signature.packets.length===1&&p.signatureType===0);
 check(p.issuerKeyID?.toHex()===SIGN_FPR.slice(-16),'key');
 if(p.issuerFingerprint)check(hex(p.issuerFingerprint)===SIGN_FPR,'key');
 const sub=key.getSubkeys(p.issuerKeyID);
 check(sub.length===1&&sub[0].getFingerprint()===SIGN_FPR,'key');
 const r=await openpgp.verify({message:await openpgp.createMessage({binary:b}),signature,verificationKeys:key,format:'binary',config:strict});
 const checks=await Promise.allSettled(r.signatures.map(s=>s.verified));
 check(checks.length===1&&checks[0].value===true);
 const h=openpgp.enums.read(openpgp.enums.hash,p.hashAlgorithm).toUpperCase().replace(/^SHA(\d)/,'SHA-$1');
 return {time:p.created.toISOString(),algorithm:(sub[0].getAlgorithmInfo().curve||sub[0].getAlgorithmInfo().algorithm).replace('ed25519Legacy','Ed25519'),hash:h}
}
function files(b){
 const text=utf(b);check(text.endsWith('\n'),'format');
 const rows=new Map(),names=new Set();let prev='';
 for(const line of text.slice(0,-1).split('\n')){
  const m=/^([0-9a-f]{64})  (.{1,169})$/.exec(line);check(m,'format');
  const n=m[2];
  check(n>prev&&n!==list&&n!==sig&&!names.has(n.toLowerCase())&&rows.size<512,'format');
  check(n==='.gitattributes'||n.split('/').every(s=>/^[A-Za-z0-9_][A-Za-z0-9._-]*$/.test(s)&&!s.endsWith('.')),'format');
  rows.set(n,m[1]);prev=n;names.add(n.toLowerCase())
 }
 for(const n of ['index.html','site.js','gallery-tsa.js','style.css','proof.js','proof.css','identity.json','Identity.txt','Identity.txt.asc',pub,'records.js','openpgp.min.js','piv.js','EndsOculus-Mail.cer'])check(rows.has(n),'format');
 return rows
}
const concat=arr=>{const r=new Uint8Array(arr.reduce((a,b)=>a+b.length,0));let k=0;for(const a of arr){r.set(a,k);k+=a.length}return r};
const oid=(type,b,size)=>hash(concat([bytes(type+' '+b.length+'\0'),b]),size===40?'SHA-1':'SHA-256');
const idOK=x=>typeof x==='string'&&/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(x);
// Verify the signed Git tree, including the two unlisted envelope files.
async function treeID(nodes,sz,prefix='',depth=0){
 check(depth<8);
 const direct=nodes.filter(n=>n.path.startsWith(prefix)&&!n.path.slice(prefix.length).includes('/'));
 check(direct.length);
 const sortKey=n=>n.path+(n.type==='tree'?'/':'');
 direct.sort((a,b)=>sortKey(a)<sortKey(b)?-1:1);
 const parts=[];
 for(const n of direct){
  if(n.type==='tree')check(await treeID(nodes,sz,n.path+'/',depth+1)===n.sha);
  parts.push(bytes(n.mode.replace(/^0/,'')+' '+n.path.slice(prefix.length)+'\0'),Uint8Array.from(n.sha.match(/../g),x=>parseInt(x,16)))
 }
 return oid('tree',concat(parts),sz)
}
async function bind(tree,raw,asc,rows){
 const data=JSON.parse(utf(await get(api+'/git/trees/'+tree+'?recursive=1',1048576)));
 check(data.sha===tree&&data.truncated===false&&Array.isArray(data.tree)&&data.tree.length<640,'incomplete');
 const paths=new Map();
 for(const n of data.tree){
  check(idOK(n.sha)&&n.sha.length===tree.length&&!paths.has(n.path)&&/^[\w.\/-]+$/.test(n.path));
  check(n.type==='blob'?['100644','100755'].includes(n.mode):n.type==='tree'&&n.mode==='040000');
  paths.set(n.path,n)
 }
 for(const n of data.tree)if(n.path.includes('/'))check(paths.get(n.path.slice(0,n.path.lastIndexOf('/')))?.type==='tree');
 check(await treeID(data.tree,tree.length)===tree);
 for(const [name,v] of [[list,raw],[sig,asc]])check(paths.get(name)?.sha===await oid('blob',v,tree.length),'version');
 check(data.tree.filter(n=>n.type==='blob').length===rows.size+2&&[...rows.keys()].every(n=>paths.get(n)?.type==='blob'),'version');
 return paths
}
async function commitID(sha,v,key){
 const {payload,signature}=v;
 check(payload&&signature,'missing');
 const cut=payload.indexOf('\n\n'),tree=payload.split('\n')[0].slice(5);
 check(cut>0&&idOK(tree)&&tree.length===sha.length&&payload.startsWith('tree ')&&!/^gpgsig/m.test(payload.slice(0,cut)));
 const meta=await verifyPGP(bytes(payload),signature,key);
 const armor=signature.replace(/\r\n/g,'\n').replace(/\n$/,'');
 const body=payload.slice(0,cut)+(sha.length===64?'\ngpgsig-sha256 ':'\ngpgsig ')+armor.replaceAll('\n','\n ')+payload.slice(cut);
 check(await oid('commit',bytes(body),sha.length)===sha,'oid');
 const timestamp=payload.slice(0,cut).match(/^committer .* (\d{1,11}) [+-]\d{4}$/m);
 check(timestamp);
 return {tree,meta,at:new Date(Number(timestamp[1])*1000).toISOString()}
}
const add=(p,tag,s='',cl='')=>{const n=document.createElement(tag);n.className=cl;n.textContent=s;p.append(n);return n};
const link=(p,s,h,d=false)=>{const a=add(p,'a',s);a.href=h;if(d)a.download='';return a};
function fold(p,s){const d=add(p,'details','','rFold');add(d,'summary',s);return d}
function copy(p,s){
 const b=add(p,'button',t('复制','Copy','コピー'),'rCopy');
 b.onclick=async()=>{try{await navigator.clipboard.writeText(s);b.textContent=t('已复制','Copied','コピー済み')}catch{const r=document.createRange();r.selectNodeContents(b.previousSibling);getSelection().removeAllRanges();getSelection().addRange(r);b.textContent=t('已选中','Selected','選択済み')}};
}
function token(p,s){add(p,'code',s);copy(p,s)}
const name=t('发布凭证','Release proof','公開の記録');
const pending=t('核对中…','Checking…','確認中…'),pass=t('已验证','Verified','検証済み'),unknown=t('未核对','Not checked','未確認');
const words={
 network:t('未能连接','Unavailable','接続できません'),key:t('密钥不匹配','Key mismatch','鍵が一致しません'),
 invalid:t('验证失败','Verification failed','検証失敗'),missing:t('未取得签名','No signature data','署名情報なし'),
 format:t('清单格式异常','Invalid manifest','一覧の形式エラー'),version:t('站点与 main 版本不同','Site and main differ','サイトと main は別の版です'),
 oid:t('提交标识不符','Commit ID mismatch','コミット ID 不一致'),limit:t('超过读取上限','Size limit','サイズ上限超過'),
 incomplete:t('数据不全','Incomplete data','情報不足')
};
const tip=e=>words[e]||words.invalid;
const foot=link($('footer'),name,'#release');foot.id='rFoot';$('footer').insertBefore(foot,$('footer').children[1]);
foot.insertAdjacentHTML('afterbegin','<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2 4 5v6q0 7 8 11 8-4 8-11V5zM8.5 11.5l2.5 2.6 4.8-5.3"/></svg>');
const page=$('#release');
link(page,t('← 回到署名页','← Back to profile','← プロフィールへ'),'#me').className='back';
add(page,'div','EndsOculus','pen');add(page,'h2',name);
const status=add(page,'div','','rStatus');status.setAttribute('role','status');
const table=add(page,'dl');const nodes={};
function row(id,k){add(table,'dt',k);nodes[id]=add(table,'dd',unknown);nodes[id].id='r-'+id}
row('manifest',t('清单签名','Manifest signature','一覧の署名'));
row('key',t('身份密钥','Identity key','本人の鍵'));
row('date',t('清单签署时间','Manifest signed','一覧の署名日時'));
row('files',t('网站文件','Site files','公開ファイル'));
row('commit',t('Git 提交签名','Git signature','コミット署名'));
row('match',t('与 main 对照','Match to main','main との照合'));
row('released',t('发布提交时间','Release committed','コミット日時'));
row('version',t('对应版本','Release commit','対応する版'));
row('github','GitHub · main');
const issues=add(page,'div','','rIssues');
const actions=add(page,'div','','rLinks');
const run=add(actions,'button',t('重新验证','Recheck','再検証'));
const details=fold(page,t('签名详情与下载','Signature details & downloads','署名の詳細とダウンロード'));
const meta=add(details,'div'),links=add(details,'div','','rLinks');
const guide=fold(page,t('在本机独立验证','Verify independently','手元で検証する'));
add(guide,'p',t('从其他可信渠道核对主密钥与签名子密钥的完整指纹。用 Git 克隆仓库，在本机用 GnuPG 核对指定提交和清单。','Confirm both fingerprints independently. Clone the repository and check the selected revision with Git and GnuPG.','別の信頼できる経路で主鍵と署名副鍵の指紋を照合し、Git と GnuPG で対象の版を検証します。'));
const instructions=add(guide,'pre');
link(guide,t('完整步骤与离线工具 ↗','Instructions and offline tool ↗','手順とオフラインツール ↗'),hub+'#verification');
function set(k,s,cls=''){nodes[k].textContent=s;nodes[k].className=cls}
const downloads=new Map(),tempURLs=[];
function showMeta(s,c,id,rows){
 for(const u of tempURLs)URL.revokeObjectURL(u);
 tempURLs.length=0;
 meta.replaceChildren();links.replaceChildren();
 if(s)add(meta,'p','OpenPGP · '+s.algorithm+' · '+s.hash+' / '+t('文件摘要','File digest','ファイルのハッシュ')+' SHA-256');
 if(c)add(meta,'p','Git · OpenPGP · '+c.algorithm+' · '+c.hash);
 add(meta,'p',t('主密钥','Primary key','主鍵'));token(meta,F);
 add(meta,'p',t('签名子密钥','Signing subkey','署名副鍵'));token(meta,SIGN_FPR.toUpperCase());
 if(id){add(meta,'p',t('完整提交标识','Full commit ID','コミット ID'));token(meta,id)}
 if(rows&&![...rows.keys()].some(n=>/^SHA256SUMS.*[.](tsr|tst)$/.test(n)))add(meta,'p',t('发布清单未附独立时间戳。','No timestamp token accompanies the manifest.','公開一覧にタイムスタンプは付属しません。'));
 add(meta,'p',t('网站文件计数只含公开静态文件。仓库配置与说明可在本机核对。','The count covers published assets. Check repository settings and README files locally.','件数は公開ファイルのみです。設定と README は手元で照合できます。'));
 instructions.textContent='git clone --no-checkout https://github.com/'+repo+'.git\ncd digital-identity\ngit checkout --detach '+(id||'<commit>')+'\ngpg --show-keys --with-subkey-fingerprint '+pub+'\ngpg --import '+pub+'\ngit verify-commit HEAD\ngpg --verify '+sig+' '+list+'\nsha256sum -c '+list;
 for(const [n,txt] of [[list,t('清单','Manifest','一覧')],[sig,t('分离签名','Signature','署名')],[pub,t('公钥','Public key','公開鍵')],['identity.json','JSON']]){
  const a=link(links,txt+' ↓',n,true);if(downloads.has(n)){a.href=URL.createObjectURL(new Blob([downloads.get(n)]));tempURLs.push(a.href);a.download=n}else if(id)a.href=hub+'/raw/'+id+'/'+n
 }
}
let busy=false;
async function verifyRelease(){
 if(busy)return;busy=true;run.disabled=true;
 issues.replaceChildren();downloads.clear();showMeta();status.textContent=pending;status.className='rStatus';
 for(const k in nodes)set(k,pending);
 let raw,asc,key,rows,paths,sha,sign,commit,main,errors=[],miss=[],good=0,total=0;
 const problem=(k,e)=>set(k,tip(e.message),['network','missing','incomplete'].includes(e.message)?'':'rBad');
 const hubTask=(async()=>{
  try{
   const data=JSON.parse(utf(await get(api+'/commits/main?per_page=1',4194304)));
   check(idOK(data.sha),'incomplete');main=data.sha;
   const v=data.commit?.verification;
   check(typeof v?.verified==='boolean','incomplete');
   set('github','');link(nodes.github,(v.verified?'Verified':t('未验证','Unverified','未検証'))+' · '+main.slice(0,9)+' ↗',hub+'/commit/'+main);
   if(['gpgverify_error','gpgverify_unavailable'].includes(v.reason))set('github',words.network);else if(!v.verified&&typeof v.reason==='string')add(nodes.github,'small',' · '+v.reason.slice(0,48));
   return v
  }catch(e){problem('github',e instanceof SyntaxError?Error('incomplete'):e);return null}
 })();
 try{
  try{key=await publicKey();set('key',t('指纹一致','Fingerprints match','指紋一致'),'rGood')}
  catch{set('key',tip('key'),'rBad');throw Error('key')}
  const gitTask=(async()=>{
   const v=await hubTask;
   if(!v){set('commit',unknown);return}
   try{
    commit=await commitID(main,v,key);
    set('commit',pass+' · main','rGood')
   }catch(e){problem('commit',e)}
  })();
  try{
   [raw,asc]=await Promise.all([get(list,131072),get(sig,16384)]);
   sign=await verifyPGP(raw,utf(asc),key);
   set('manifest',pass+' · 风信子☨','rGood');set('date',displayTime(sign.time));
   rows=files(raw);downloads.set(list,raw);downloads.set(sig,asc);
  }catch(e){
   problem('manifest',e);if(e.message==='key')set('key',tip('key'),'rBad');
   if(!sign)set('date','—');set('files',unknown);await gitTask;throw e
  }
  showMeta(sign);
  const checks=[...rows].filter(([n])=>!control.has(n));
  total=checks.length;
  const objects=new Map();
  const count=()=>set('files',good+' / '+total+' · '+pending);
  count();
  const scan=async()=>{
   while(checks.length){
    const [n,h]=checks.shift();
    try{
     const b=await get(n==='index.html'?'./':n);
     if(await hash(b)!==h){errors.push(n);if(n===pub)set('key',words.key,'rBad')}
     else{if(n===pub||n==='identity.json')downloads.set(n,b);good++;await gitTask;if(commit)objects.set(n,await oid('blob',b,commit.tree.length))}
    }catch(e){miss.push(n+' · '+tip(e.message))}
    count()
   }
  };
  await Promise.all([scan(),scan(),scan(),(async()=>{
   await gitTask;
   if(!commit)return;
   try{
    paths=await bind(commit.tree,raw,asc,rows);
    sha=main;set('released',displayTime(commit.at));set('match',t('同一清单','Same manifest','同じ一覧'),'rGood');
    set('version','');link(nodes.version,sha.slice(0,12)+' ↗',hub+'/commit/'+sha);
   }catch(e){problem('match',e instanceof SyntaxError?Error('incomplete'):e)}
  })()]);
  try{
   const [last,seal]=await Promise.all([get(list,131072),get(sig,16384)]);
   if(await hash(raw)!==await hash(last)||await hash(asc)!==await hash(seal)){
    sha=undefined;paths=undefined;set('version',unknown);set('released',unknown);set('match',unknown);set('files',unknown);
    set('manifest',t('版本已变化','Release changed','版が変わりました'));
    status.textContent=t('网站刚刚更新，请重新验证','The site changed during verification. Check again.','確認中に更新されました。再検証してください。');
    downloads.clear();return
   }
  }catch(e){miss.push(list+' · '+tip(e.message))}
  if(paths){
   const different=[...objects].filter(([n,h])=>h!==paths.get(n)?.sha).map(x=>x[0]);
   if(different.length){set('match',words.version,'rBad');errors.push(...different.map(n=>'Git · '+n))}
  }
  set('files',good+' / '+total,errors.length?'rBad':miss.length?'':'rGood');
  for(const [label,names] of [[t('内容不一致','Differences','内容が一致しません'),errors],[t('未能核对','Unchecked','未確認'),miss]]){
   if(names.length)add(fold(issues,label+' · '+names.length),'pre',names.join('\n'))
  }
  if(errors.length)status.textContent=t('发现不一致的文件','File mismatch found','一致しないファイルがあります');
  else if(miss.length)status.textContent=t('清单签名通过，部分文件未能读取','Manifest verified. Some files are unavailable.','一覧の署名は有効です。一部のファイルは未確認です。');
  else{
   status.textContent=sha?t('签名、网站文件与提交一致','Signatures, site and commit match','署名・サイト・コミットが一致しました'):t('网站文件与签名清单一致','Site files match the signed manifest','公開ファイルは署名済み一覧と一致しました');
   status.classList.add('rGood')
  }
 }catch(e){status.textContent=t('发布核对','Release check','公開の確認')+' · '+tip(e.message)}
 finally{
  await hubTask;
  for(const k in nodes)if(nodes[k].textContent===pending)set(k,unknown);
  showMeta(sign,commit?.meta,sha,rows);
  busy=false;run.disabled=false
 }
}
status.textContent=t('完整核对需下载约 60 MB。','A full check downloads about 60 MB.','すべての確認には約 60 MB のダウンロードが必要です。');
run.textContent=t('核对全部网站文件','Check all site files','サイト全体を確認');
table.hidden=true;
page.insertBefore(actions,table);
showMeta();
run.onclick=()=>{table.hidden=false;verifyRelease()};
const keys=$('#keys'),more=add(keys,'div','','rMore');keys.insertBefore(more,$('#archive'));
const ident=fold(more,t('署名与密钥','How I sign','署名と鍵'));
for(const [label,role] of [
 ['OpenPGP',t('网站发布、身份声明与普通文件','Website, declarations and files','サイト・声明・ファイル')],
 ['9C · P-384',t('文档与媒体共用一把密钥','Documents and media share one key','文書とメディアで共通の鍵')],
 ['82 · RSA 4096',t('程序签名','Code signing','コード署名')],
 ['83 · P-384',t('摄影作品与登记记录','Photos and their records','写真と登録記録')],
 ['84 · RSA 2048',t('邮件签名 · SSL.com','Email signing · SSL.com','メール署名 · SSL.com')]
]){
 const r=add(ident,'div','','rPair');add(r,'span',label);add(r,'span',role)
}
const docs=add(ident,'div','','rLinks');
link(docs,t('身份声明','Identity','身元情報')+' JSON ↓','identity.json',true);
link(docs,t('第二版','Edition 2','第2版'),'history/second/Identity.txt');
link(docs,t('第二版签名','Edition 2 signature','第2版の署名')+' ↓','history/second/Identity.txt.asc',true);
link(docs,name+' →','#release');
const hw=fold(more,t('硬件证明','Hardware attestation','ハードウェア証明'));
add(hw,'p',t('展开后在本机核对 Yubico 证明链和每把密钥的公开证书。','Your browser checks the Yubico chain and each published certificate.','Yubico の証明書チェーンと公開証明書を端末で照合します。'));
const group=add(hw,'div'),again=add(hw,'button',t('重新核对','Recheck','再確認'),'rCopy');
let started=false;
async function attest(){
 if(again.disabled)return;
 started=true;again.disabled=true;group.replaceChildren();
 for(const [slot,label] of [['9C',t('文档','Documents','文書')],['82',t('程序','Code','コード')],['83',t('摄影','Photography','写真')],['84',t('邮件','Email','メール')]]){
  const n='proof-'+slot+'.json',d=fold(group,label+' · '+slot),s=d.firstChild;
  const state=add(s,'span','　'+pending);
  try{
   const f=new File([await get(n,65536)],n);
   const r=await inspectProof(f);
   if(!r.ok||r.slot!==slot)throw Error(r.code==='network'?'network':'invalid');
   state.className='rGood';state.textContent='　'+t('硬件生成已验证','Hardware origin verified','デバイス内生成を確認');
   const pol={ALWAYS:t('每次','Always','毎回'),CACHED:t('短时缓存','Cached','一時保持'),ONCE:t('会话首次','Once','初回'),NEVER:t('无需','Never','不要')};
   add(d,'p','Yubico · YubiKey '+r.firmware+' · '+r.algorithm);
   add(d,'p','PIN · '+pol[r.pin]+'　'+t('触摸','Touch','タッチ')+' · '+pol[r.touch]);
   add(d,'p',t('签名证书','Signing certificate','署名証明書')+' · SHA-256');token(d,r.certSHA256);
   const a=link(add(d,'div','','rLinks'),t('下载证明 ↓','Download proof ↓','証明を保存 ↓'),URL.createObjectURL(f),true);a.download=n
  }catch(e){state.textContent='　'+tip(e.message)}
 }
 again.disabled=false
}
hw.addEventListener('toggle',()=>{if(hw.open&&!started)attest()});again.onclick=attest;
const hwLinks=add(hw,'div','','rLinks');
const pick=add(hwLinks,'button',t('选择证明文件','Choose proof','証明ファイルを選ぶ'));
const input=add(hwLinks,'input');input.type='file';input.accept='.json';input.hidden=true;input.id='attestFile';
link(hwLinks,t('离线验证工具 ↓','Offline verifier ↓','オフライン検証ツール ↓'),'verify-piv.py',true);
const outcome=add(hw,'div','','rIssues');outcome.setAttribute('role','status');
pick.onclick=()=>input.click();
input.onchange=async()=>{
 const f=input.files[0];if(!f)return;input.value='';pick.disabled=true;
 outcome.textContent=pending;outcome.className='rIssues';
 const result=await inspectProof(f);
 pick.disabled=false;
 const reason={chain:t('证明链','Attestation chain','証明チェーン'),slot:t('槽位','Slot','スロット'),format:t('文件格式','Format','形式'),time:t('有效期','Validity period','有効期間'),key:t('公钥与证书','Public key and certificate','公開鍵と証明書'),policy:t('密钥策略','Policy','ポリシー')};
 if(result?.ok!==true){outcome.textContent=result?.code==='network'?words.network:words.invalid+' · '+(reason[result?.code]||reason.format);return}
 const pol={ALWAYS:t('每次','Always','毎回'),NEVER:t('无需','Never','不要'),ONCE:t('会话首次','Once per session','セッションごと'),CACHED:t('短时缓存','Cached','一時保持')};
 outcome.replaceChildren();add(outcome,'b',t('硬件生成已验证','Hardware generation verified','デバイス内での生成を確認')+' · '+result.slot,'rGood');
 add(outcome,'p','Yubico · '+result.firmware+' · '+result.algorithm);
 add(outcome,'p','PIN · '+pol[result.pin]+'　'+t('触摸','Touch','タッチ')+' · '+pol[result.touch]);
 add(outcome,'code',result.certSHA256);
 if(result.serialPresent)add(outcome,'p',t('文件含设备序列号，请妥善保存。','This proof contains a device serial number. Keep it private.','シリアル番号を含むため、大切に保管してください。'))
};
function inspectProof(f){
 return new Promise(resolve=>{
  let worker,timer;const end=v=>{clearTimeout(timer);worker?.terminate();resolve(v)};
  try{
   if(f.size>65536)return end({code:'format'});
   worker=new Worker('piv.js');timer=setTimeout(()=>end({code:'network'}),15000);
   worker.onmessage=e=>end(e.data);worker.onerror=worker.onmessageerror=()=>end({code:'network'});worker.postMessage(f);
  }catch{end({code:'network'})}
 });
}
})();
