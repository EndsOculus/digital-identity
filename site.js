const $=s=>document.querySelector(s), F='98A1FD328BFFCD3B8F4E33A9F5D1E1C5B60F842B';
function route(){
 const id=['check','keys'].includes(location.hash.slice(1))?location.hash.slice(1):'me';
 document.querySelectorAll('section').forEach(el=>el.hidden=el.id!==id);
 document.querySelectorAll('nav a').forEach(el=>el.toggleAttribute('aria-current',el.hash==='#'+id));
 window.scrollTo(0,0);
}
window.addEventListener('hashchange',route);
route();
F.match(/..../g).forEach((group,n)=>{
 const pair=document.createElement('div');pair.className='pair';
 group.match(/../g).forEach((hex,j)=>{
  const k=n*2+j,v=parseInt(hex,16), b=document.createElement('button');
  const label=String(k+1).padStart(2,'0')+'　·　0x'+hex+' = '+v;
  b.setAttribute('aria-label',label);
  b.style.setProperty('--height',v/255*58+'px');b.style.setProperty('--delay',k*38+'ms');
  b.innerHTML='<i></i>'+hex;
  const show=()=>{document.querySelector('.pair .on')?.classList.remove('on');b.classList.add('on');$('#hint').textContent=label};
  b.onmouseenter=b.onfocus=b.onclick=show;
  pair.append(b);
 });
 $('#bars').append(pair);
});
$('#copy').onclick=async()=>{try{await navigator.clipboard.writeText(F);$('#copy').textContent='已复制'}catch{prompt('复制指纹',F)}};
const res=$('#result');let run=0;
function reset(){run++;res.textContent='';for(const el of document.querySelectorAll('input'))el.nextElementSibling.textContent=el.files[0]?.name||el.dataset.empty}
for(const el of document.querySelectorAll('input')){el.dataset.empty=el.nextElementSibling.textContent;el.onchange=reset}
$('#reset').onclick=()=>{for(const el of document.querySelectorAll('input'))el.value='';reset()};
async function verify(demo){
 const id=++run;res.style.color='var(--ok,#355740)';res.textContent='正在核对公钥和签名…';
 try{
 let data,sig;
 if(demo){data=new TextEncoder().encode(identity[3]);sig=identity[1]}
 else{let a=$('#data').files[0],b=$('#sig').files[0];if(!a||!b)throw Error('请选择两个文件。');if(Math.max(a.size,b.size)>67108864)throw Error('单个文件超过 64 MiB，请用 GnuPG 验签。');data=new Uint8Array(await a.arrayBuffer());sig=new Uint8Array(await b.arrayBuffer());if(sig[0]===45)sig=new TextDecoder().decode(sig)}
 const key=await openpgp.readKey({armoredKey:identity[0]});if(key.getFingerprint().toUpperCase()!==F||key.isPrivate())throw Error('公钥不匹配。');
 const signature=await openpgp.readSignature(typeof sig==='string'?{armoredSignature:sig}:{binarySignature:sig});
 if(signature.packets.length!==1||signature.packets[0].signatureType!==0)throw Error('仅支持一份二进制文档分离签名。');
 const {signatures}=await openpgp.verify({message:await openpgp.createMessage({binary:data}),signature,verificationKeys:key});
 await signatures[0].verified;if(signatures[0].keyID.toHex()!=='54b69557fcc7fa4d')throw Error('签名子密钥不匹配。');
 if(id===run)res.textContent=(demo?'示例 Identity.txt':'所选文件')+' 验签通过 · 风信子☨ · 54B69557FCC7FA4D';
 }catch(e){if(id===run){res.style.color='var(--wine)';res.textContent='未通过 · '+(/[\u4e00-\u9fa5]/.test(e.message)?e.message:'请核对文件、签名和系统时间。')}}}
$('#go').onclick=()=>verify(false);$('#demo').onclick=()=>{$('#reset').click();verify(true)};
['Document','CodeSigning','CA'].forEach((a,i)=>{let item=document.createElement('div');item.className='record';item.innerHTML='<div>'+['文档签名 · P-384','程序签名 · RSA 4096','私人代码签名 CA'][i]+'<br><code>'+identity[3].match(/[A-F0-9]{64}/g)[i]+'</code></div><a download href="EndsOculus-'+a+(i===2?'.pem':'.cer')+'">证书 ↓</a>';$('#certs').append(item)})
$('#bars').addEventListener('touchmove',e=>{
 const t=e.touches[0], b=document.elementFromPoint(t.clientX,t.clientY)?.closest('.pair button');
 if(b)b.click();
},{passive:true});
if(location.protocol==='file:'){
 const link=$('.download');link.download='EndsOculus-PublicKey.asc';
 link.href='data:application/octet-stream;base64,'+'LS0tLS1CRUdJTiBQR1AgUFVCTElDIEtFWSBCTE9DSy0tLS0tDQoNCm1ETUVheVZQdGhZSkt3WUJCQUhhUnc4QkFRZEE1bnJqMkM0cHdOK1VXZEJpMHgvR3J0SVpRekZxTlNhcit2UW8NCjBLbkZvMCswSk9tamp1Uy9vZVd0a09LWXFDQThSVzVrYzA5amRXeDFjMEJwWTJ4dmRXUXVZMjl0UG9pMUJCTVcNCkNnQmRGaUVFbUtIOU1vdi96VHVQVGpPcDlkSGh4YllQaENzRkFtc2xUN1liRklBQUFBQUFCQUFPYldGdWRUSXMNCk1pNDFLekV1TVRJc01pd3hBaHNCQlFrSlpnR0FCUXNKQ0FjQ0FpSUNCaFVLQ1FnTEFnUVdBZ01CQWg0SEFoZUENCkFBb0pFUFhSNGNXMkQ0UXJTbm9CQUlaYi9CbzFtS2U2TEdtU2lFR2lQRHR5OC95dUx6MWh6RjJ5NnZPYmpvcG8NCkFQNHVZS0FDRWJvejlrcWpnZldlVXVVeGYrNDFYWEcwdkhUOVJTL3dSbUZXRExnekJHc2xVUTRXQ1NzR0FRUUINCjJrY1BBUUVIUU5kRTQzMlFqZkQxMDlUdlFzYmxwTDVIYXZsWHJRcVl2cG5Yem1zVjNKNWJpUUVSQkJnV0NnQkMNCkZpRUVtS0g5TW92L3pUdVBUak9wOWRIaHhiWVBoQ3NGQW1zbFVRNGJGSUFBQUFBQUJBQU9iV0Z1ZFRJc01pNDENCkt6RXVNVElzTWl3eEFoc0NCUWtEd21jQUFJRUpFUFhSNGNXMkQ0UXJkaUFFR1JZS0FCMFdJUVJ5aEh5Z3Y3d0wNCnhjaWd3OXRVdHBWWC9NZjZUUVVDYXlWUkRnQUtDUkJVdHBWWC9NZjZUYXRTQVA0NUYxcCtTVHJxakN3akovTm0NCnBYcnhDYW54amV3SHpiZk5xeTV1QVQ2V3d3RDlHY1k2enprZzRrS1B5VFVwckVXa0pEWDVvYXZ4TUp2L3RNSUUNClFuazVKZ1YyalFEL1JQSFVrZ1lTN2hLYnVpeW52Vm1pbjZETlZBdEZheFBvSW5US3JHUnQ3QUFBLzNFQ1dDZXUNCisvY1FqMXFXbVZtMm9GMEhCdFE5U1c4THlqSXZxYTlsMzFrQnVEZ0VheVZSSHhJS0t3WUJCQUdYVlFFRkFRRUgNClFGckJtUEdKNFRjRUh6VHlPek0yZXU4TWhWTlpRRndVNGFZdGs5dGY4YnNMQXdFSUI0aWFCQmdXQ2dCQ0ZpRUUNCm1LSDlNb3YvelR1UFRqT3A5ZEhoeGJZUGhDc0ZBbXNsVVI4YkZJQUFBQUFBQkFBT2JXRnVkVElzTWk0MUt6RXUNCk1USXNNaXd4QWhzTUJRa0R3bWNBQUFvSkVQWFI0Y1cyRDRRcnRJVUJBT3hYOGVmeEZHbDdScHFUZHcrUzg5bGENCkJpTEQ4ajk2MXNHTGFTTmVncU42QVA5R0pTY24vSnN0alQySHFxemVOL21uYXNuM3pSSU5zRGFDSkwxVVBLU1YNCkFyZ3pCR3NsVVRzV0NTc0dBUVFCMmtjUEFRRUhRRE5JSzRpL2RNaUtvVXN3dUNYU0trWUdCa2hUWEdGNXhUU0cNCkNVMFluZ0VoaUpvRUdCWUtBRUlXSVFTWW9mMHlpLy9OTzQ5T002bjEwZUhGdGcrRUt3VUNheVZST3hzVWdBQUENCkFBQUVBQTV0WVc1MU1pd3lMalVyTVM0eE1pd3lMREVDR3lBRkNRUENad0FBQ2drUTlkSGh4YllQaEN1MHF3RUENCnJhNExYQ200N3BsSjJVWmdqV25LVG92djkxVi9tT2poL2k1Z3JRRE5ycGtBK3dYM0VTalc1Tyttb05BTDJxMG4NCmxWOXdHNGZTZloxWVk5dUpONlJSR3NRTA0KPTJmRlcNCi0tLS0tRU5EIFBHUCBQVUJMSUMgS0VZIEJMT0NLLS0tLS0NCg==';
}
