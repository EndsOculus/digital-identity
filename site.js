function wording(zh,en,ja){return eoLang==='zh'?zh:eoLang==='ja'?ja:en}
const photoDigest=async data=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',data)),b=>b.toString(16).padStart(2,'0')).join('');
async function photoResource(name,limit,signal){
  const res=await fetch(name,{signal,credentials:'omit',cache:'no-store',mode:'same-origin',redirect:'error',referrerPolicy:'no-referrer'});
  if(!res.ok||!res.body||Number(res.headers.get('content-length'))>limit)throw Error('fetch');
  const r=res.body.getReader(),blocks=[];
  let size=0;
  try{
    while(true){
      const {done,value}=await r.read();
      if(done)break;
      size+=value.length;
      if(size>limit){await r.cancel();throw Error('size')}
      blocks.push(value);
    }
    const raw=new Uint8Array(size);
    let at=0;
    for(const b of blocks){raw.set(b,at);at+=b.length}
    return raw;
  }finally{r.releaseLock()}
}
let stampLoader;
function stampEngine(){
  if(!stampLoader)stampLoader=new Promise((resolve,reject)=>{
    const el=document.createElement('script');
    let done=false;
    const finish=ok=>{
      if(done)return;
      done=true;clearTimeout(timer);el.remove();
      if(ok&&typeof window.EOStamp?.verify==='function')resolve(window.EOStamp);
      else{stampLoader=null;reject(Error('unavailable'))}
    };
    const timer=setTimeout(()=>finish(false),12000);
    el.src='gallery-tsa.js?v=26';el.integrity='sha384-DZ1Fomv9jMaHLv0RRlKK8bJmx5L9uMSIM9SwZelrIuZ3E4gR6NF5LJ6qbpuZZXTc';el.referrerPolicy='no-referrer';
    el.onload=()=>finish(true);el.onerror=()=>finish(false);
    document.head.append(el);
  });
  return stampLoader;
}
async function checkCatalog(manifest,sig,proof,index){
  const key=await publicKey(),{message,signature}=await twoFiles(new Blob([manifest]),new Blob([sig]),false);
  const v=await openpgp.verify({message,signature,verificationKeys:key,format:'binary',config:strict});
  if(v.signatures.length!==1||v.signatures[0].keyID.toHex()!==SIGN_FPR.slice(-16)||!await v.signatures[0].verified)throw Error('manifest');
  const lines=readUtf8(manifest).split('\n');
  for(const [name,bytes] of [['gallery-time.json',proof],['gallery-v10.json',index]]){
    const hits=lines.filter(x=>x.endsWith('  '+name));
    if(hits.length!==1||hits[0]!==await photoDigest(bytes)+'  '+name)throw Error('digest');
  }
}
async function signedClock(index,item,parent){
  const c=new AbortController(),cancel=()=>c.abort(),timer=setTimeout(cancel,24000);
  if(parent.aborted)cancel();
  parent.addEventListener('abort',cancel,{once:true});
  const get=(name,limit=262144)=>photoResource(name,limit,c.signal);
  let state='unavailable';
  try{
    const [manifest,sig,proof]=await Promise.all([get('SHA256SUMS.txt'),get('SHA256SUMS.txt.asc'),get('gallery-time.json',94000000)]);
    state='invalid';
    await checkCatalog(manifest,sig,proof,index);
    const db=JSON.parse(readUtf8(proof));
    if(db.version!==1||!db.records||typeof db.records!=='object'||Array.isArray(db.records)||db.gallery!==await photoDigest(index))throw Error('database');
    const raw=Uint8Array.from(atob(item.signature),x=>x.charCodeAt(0)),key=await photoDigest(raw);
    if(!Object.hasOwn(db.records,key))return {state:'missing'};
    const row=db.records[key];
    if(row?.sha256!==key||typeof row.tsr!=='string'||row.tsr.length>131072)throw Error('record');
    const der=Uint8Array.from(atob(row.tsr),x=>x.charCodeAt(0));
    if(!der.length)throw Error('empty');
    state='unavailable';
    const tsa=await stampEngine();
    state='invalid';
    const stamp=await tsa.verify(der,raw);
    const epoch=Date.parse(stamp.time),m=stamp.accuracy;
    // The catalog stores whole UTC seconds. Only the authenticated TSTInfo supplies display time.
    if(!Number.isFinite(epoch)||row.utc!==new Date(epoch).toISOString().slice(0,19)+'Z'||
       (m!==null&&(!Number.isFinite(m)||m<0||!Number.isFinite(new Date(epoch+m).valueOf()))))throw Error('time');
    return {state:'valid',epoch,der,key,manifest,accuracy:m,issuer:stamp.issuer};
  }catch(e){return {state:c.signal.aborted||e?.code==='unavailable'||e?.name==='NotSupportedError'?'unavailable':state}}
  finally{clearTimeout(timer);c.abort();parent.removeEventListener('abort',cancel)}
}
function photoDate(t){
  return eoLocalTime(t,23);
}
function drawClock(block,extra,stamp,exact){
  block.dataset.clock=stamp.state;
  if(stamp.state!=='valid'){
    block.textContent={
      missing:wording('登记签名未附时间戳','No timestamp attached to the record','登録署名にタイムスタンプなし'),
      invalid:wording('时间戳或清单核验失败','Timestamp or manifest verification failed','タイムスタンプまたは一覧の検証に失敗しました'),
      unavailable:wording('暂时无法验证时间戳','Timestamp check unavailable','現在タイムスタンプを検証できません')
    }[stamp.state];
    return;
  }
  block.textContent='';
  const t=photoDate(stamp.epoch);
  line(block,'span','eoWhen',wording('可信时间戳','Verified timestamp','検証済みタイムスタンプ')+' · FreeTSA');
  line(block,'time','eoMoment',t).dateTime=new Date(stamp.epoch).toISOString();
  const ms=stamp.accuracy;
  if(ms!==null){
    const upper=photoDate(stamp.epoch+Math.ceil(ms));
    const subject=exact?wording('这份文件及登记签名','This file and its record signature','このファイルと登録署名'):wording('这份作品的登记签名','The work’s record signature','この作品の登録署名');
    line(block,'span','coverage',wording(subject+'最迟于 '+upper+' 已存在。',subject+' existed by '+upper+'.',subject+'は遅くとも '+upper+' には存在していました。'));
  }else{
    line(block,'span','coverage',wording('时间戳对应作品登记签名。','The timestamp covers the work’s record signature.','作品の登録署名に対するタイムスタンプです。'));
  }
  line(extra,'span','coverage','RFC 3161 · FreeTSA · SHA-256');
  line(extra,'span','coverage',wording('签发精度','Accuracy','時刻精度')+' · '+(ms===null?wording('未注明','Unspecified','記載なし'):'±'+ms+' ms'));
  line(extra,'span','coverage',wording('公开目录与时间戳索引 · OpenPGP 验签通过','Catalog & timestamp index · OpenPGP verified','公開目録と時刻一覧 · OpenPGP 検証済み'));
}
const eoDict={"加密通信":["Secure mail","暗号化メール"],"核验身份":["Verify identity","本人確認"],"找到签署作品":["Signed work found","署名作品あり"],"水印编号对应风信子☨ 在公开影像目录中签署的作品。时间戳对应这份作品签名。":["The watermark refers to a work signed by 风信子☨. The timestamp covers this signed record.","透かしは风信子☨ が署名した作品に対応します。時刻はこの作品の署名に対するものです。"],"未找到公开作品":["No public record","公開作品なし"],"署名":["Profile","署名"],"验签":["Verify","検証"],"公开资料":["Resources","公開資料"],"显示模式":["Appearance","表示設定"],"跟随系统":["System","自動"],"深色":["Dark","ダーク"],"浅色":["Light","ライト"],"这是什么？":["What is this?","これは何？"],"OpenPGP 主密钥指纹":["OpenPGP fingerprint","OpenPGP 鍵の指紋"],"暂停摆动":["Pause motion","一時停止"],"复制":["Copy","コピー"],"主密钥指纹":["Primary key fingerprint","主鍵の指紋"],"下载公钥":["Get public key","公開鍵を入手"],"验证文件签名":["Verify a file","ファイルを検証"],"← 回到署名页":["← Back to profile","← 署名に戻る"],"这是我的数字名片":["My digital ID","私のデジタル名刺"],"你好，我是风信子☨。收到我签过的文件，怎么知道它在路上有没有被改过？点一下「改一个字」试试。":["Hi, I’m 风信子☨. How can you tell if a file I signed changed on its way to you? Try changing one character below.","こんにちは、风信子☨です。私が署名したファイルが届くまでに変わっていないか、どう確かめるのでしょう。下の一文字を変えてみてください。"],"身份声明 · 节选":["Identity statement · Excerpt","本人声明の抜粋"],"改一个字":["Change a letter","一文字変える"],"原文":["Original","原文"],"原签名":["Original signature","元の署名"],"待验证":["Pending","検証待ち"],"正在核对声明全文…":["Checking the full statement…","声明の全文を検証中…"],"选择文件验签":["Choose a file","ファイルを選択"],"转发照片后，签名还在吗？":["Can a forwarded photo still be verified?","転送した写真も検証できますか？"],"聊天软件常会压缩图片，原签名可能随之消失。对我加过隐形水印、又公开登记的照片，可以再从画面中读取编号，与我签过名的记录作对照。":["Messaging apps often compress photos, removing the signature. If I added a watermark and published a record, this page can read the ID from the image and check it against my signed record.","メッセージアプリの圧縮で署名が消えることがあります。私が透かしを入れて公開登録した写真なら、画像から番号を読み取り、署名済みの記録と照合できます。"],"选一张照片试试 →":["Try a photo →","写真で試す →"],"签名是怎么对上的？":["How does verification work?","署名はどうやって確かめるの？"],"我用自己保管的私钥给整份文件签名。你用我公开的公钥，就能核对这份签名和文件是否匹配。即使只改了一个标点，原签名也会对不上。":["I sign the file with my private key. My public key lets you check the signature. Change even one character and the original signature no longer matches.","秘密鍵でファイルに署名し、公開鍵でその署名を確かめます。一文字でも変わると元の署名と一致しません。"],"怎样确认公钥是你的？":["How do I know the key is yours?","本人の公開鍵かどうかは？"],"首页十枚单摆下方的字符连起来，就是公钥的指纹。每组字符也决定了对应单摆的长度和起始位置。第一次使用时，可以在另一个你熟悉的渠道联系我，核对完整的 40 位指纹。":["The ten groups beneath the pendulums form my key fingerprint. Each group sets a pendulum’s length and starting position. Compare the full fingerprint with one I shared elsewhere.","振り子の下の10組の文字が公開鍵の指紋です。各組が振り子の長さと初期位置を決めています。別の場所で公開した指紋と全体を照合してください。"],"回首页看指纹 →":["View fingerprint →","指紋を見る →"],"验证手里的签名文件":["Verify your own file","手元のファイルを検証"],"验证签名":["Verify a signature","署名を検証"],"选择文件":["Choose file","ファイルを選択"],"或拖到这里":["or drop here","ここにドロップ"],"移除第二个文件":["Remove second file","2つ目を削除"],"上限 64 MiB · HEIC / DNG / NEF 单文件 128 MiB":["64 MiB each · Single HEIC / DNG / NEF 128 MiB","各64 MiB · HEIC / DNG / NEF 単体 128 MiB"],"再添加一个文件":["Add another file","もう一つ追加"],"开始验签":["Verify","検証する"],"清空":["Clear","クリア"],"我可能看到什么结果？":["What results might I see?","どんな結果が表示されますか？"],"照片签名通过":["Photo signature verified","写真の署名が有効"],"照片里的签名有效，签名覆盖的内容保持完整。":["The signature is valid and the content it covers is intact.","署名が有効で、署名対象の内容も保たれています。"],"文件一致":["File match","ファイル一致"],"这份文件和风信子☨ 登记的版本逐字节一致。":["The file matches the version registered by 风信子☨ byte for byte.","风信子☨ の登録ファイルと全バイトが一致します。"],"来源匹配":["Source match","出所一致"],"水印指向风信子☨ 签过名的记录，画面也相似。聊天软件压缩过的照片常见这一结果。":["The watermark links to a record signed by 风信子☨ and the images look alike. You may see this after a chat app compresses a photo.","透かしが风信子☨ の署名済み記録に対応し、画面も似ています。転送時に圧縮された写真などで見られます。"],"画面待确认":["Visual match uncertain","画像の確認が必要"],"水印对应的登记有效，画面对比结果介于相似和不符之间。":["The record is valid, but the visual comparison is inconclusive.","登録は有効ですが、画像の類似度が判定の境界にあります。"],"画面不符":["Image mismatch","画像不一致"],"读到了已登记的编号，但这张图与登记时的画面差异较大。":["The ID is registered, but the picture differs significantly from the registered image.","番号は登録済みですが、画像が登録時と大きく異なります。"],"水印未公开登记":["No public record","公開記録なし"],"读到了编号，当前公开名录中没有对应记录。":["The ID was detected but is absent from the public list.","番号を読み取れましたが、公開一覧にはありません。"],"未识别到水印":["No watermark detected","透かし未検出"],"图片可能没有加过水印，也可能经过裁剪或多次压缩。":["The photo may have no watermark, or cropping or compression may have affected it.","透かしがない場合や、切り抜きや圧縮の影響が考えられます。"],"核对未完成":["Check incomplete","検証未完了"],"如果名录、签名或图片读取出错，页面会显示具体原因。":["If a record, signature or image cannot be read, the page explains why.","記録や署名、画像を読み取れない場合は理由を表示します。"],"用身份声明试试":["Try my statement","声明で試す"],"转发过的照片也能核对吗？":["Can I check a forwarded photo?","転送された写真も照合できますか？"],"可以验证哪些文件？":["Supported files","対応ファイル"],"文档":["Documents","文書"],"媒体":["Media","メディア"],"程序":["Software","プログラム"],"签名包、明文签名、分离签名":["Signed packages, cleartext and detached signatures","署名パッケージ、クリア署名、分離署名"],"明文签名自带正文，可单独验证。想对照手里的 TXT，就把它一起选上。分离签名只保存签名，需要同时提供原件。网页会自动识别这两种 .asc 文件。":["A cleartext signature includes the text. Add your TXT to compare it. A detached signature needs the original. Both .asc formats are detected automatically.","クリア署名には本文が含まれます。TXT を追加すると比較できます。分離署名には原本が必要です。どちらの .asc も自動判別します。"],"身份声明":["Identity statement","本人声明"],"原文 ↓":["Text ↓","原文 ↓"],"签名 ↓":["Signature ↓","署名 ↓"],"SHA-256 清单":["SHA-256 manifest","SHA-256 一覧"],"清单 ↓":["List ↓","一覧 ↓"],"OpenPGP 公钥":["OpenPGP public key","OpenPGP 公開鍵"],"下载 .asc ↓":["Get .asc ↓","取得 .asc ↓"],"查看初版声明":["First edition","初版の声明"],"继续摆动":["Resume motion","再生"],"已复制":["Copied","コピー済み"],"复制指纹":["Copy fingerprint","指紋をコピー"],"单个文件超过 64 MiB，请使用桌面版验签。":["Over 64 MiB. Use the desktop app.","64 MiBを超えています。デスクトップ版をお使いください。"],"请选择签名对应的原文件。本站已内置用于核对的公钥。":["Choose the original file. The public key is built in.","原本を選んでください。公開鍵は内蔵されています。"],"这两个文件无法自动配对。请选一份原件和一份签名，或单独验证一个已签文件。":["Cannot pair these files. Choose the original and its signature.","組み合わせを確認し、原本と署名を選んでください。"],"文件":["File","ファイル"],"原文件":["Original file","原本"],"明文签名":["Cleartext signature","クリア署名"],"分离签名":["Detached signature","分離署名"],"签名包":["Signed package","署名パッケージ"],"已选择":["Selected","選択済み"],"明文签名已包含正文，单独这一份就能验签。":["This signature includes the text. You can verify it on its own.","本文を含むため、このファイルだけで検証できます。"],"验证正文签名":["Verify text","本文を検証"],"对照原始 TXT（可选）":["Compare TXT (optional)","TXT と比較（任意）"],"已识别明文签名，将同时对照所选原文件。":["The signed text will be compared with your file.","署名済み本文と原本を比較します。"],"验签并对照":["Verify and compare","検証して比較"],"已识别分离签名，将核对原文件的完整内容。":["Detached signature found. The entire file will be checked.","分離署名を検出。原本全体を検証します。"],"验证分离签名":["Verify signature","署名を検証"],"请添加与分离签名对应的原文件。":["Add the original file for this detached signature.","分離署名に対応する原本を追加してください。"],"添加原文件":["Add original","原本を追加"],"这份 TXT 没有内嵌签名。请再选择对应的签名文件。":["This TXT has no embedded signature. Add its signature file.","この TXT に署名がありません。署名を追加してください。"],"添加签名文件":["Add signature","署名を追加"],"核对照片":["Check photo","写真を照合"],"另有 OpenPGP 签名？":["Have an OpenPGP signature?","OpenPGP 署名を追加"],"验证内嵌签名":["Verify embedded signature","埋め込み署名を検証"],"已选择 OpenPGP 签名包，验证后可提取文件。":["You can extract the signed file after verification.","検証後に署名済みファイルを取り出せます。"],"另有分离签名？":["Add a detached signature?","分離署名を追加"],"这里需要已签文件。公钥已内置，请勿选择私钥。":["Choose a signed file. Never select a private key.","署名済みファイルを選択してください。秘密鍵は不要です。"],"未识别到完整的 OpenPGP 文件头，请核对所选文件。":["Incomplete OpenPGP header.","OpenPGP ヘッダーが不完全です。"],"添加对应的签名文件":["Add matching signature","対応する署名を追加"],"请一次选择一个已签文件，或一组原文件和签名。":["Choose one signed file or an original and its signature.","署名済みファイル一つ、または原本と署名を選択してください。"],"文件读取失败，请重新选择文件。":["Could not read the file. Select it again.","読み込めません。選び直してください。"],"暂不支持旧版 Office 文件。请索取签署时的 DOCX、XLSX 或 PPTX 原件。":["Legacy Office files are unsupported. Use DOCX, XLSX or PPTX.","旧形式には未対応です。DOCX、XLSX、PPTX をお使いください。"],"此 Office 格式尚未支持。网页可验证 DOCX、XLSX 和 PPTX 的内嵌签名。":["Unsupported Office format. Use DOCX, XLSX or PPTX.","この形式には未対応です。DOCX、XLSX、PPTX をお使いください。"],"无法直接读取加密或旧版 Office 文件，请使用签署时未加密的原件。":["Encrypted or legacy Office file. Use the desktop app.","暗号化または旧形式のファイルです。デスクトップ版をご利用ください。"],"文件内容与扩展名不符，请确认拿到的是完整原件。":["File contents do not match the extension.","内容と拡張子が一致しません。"],"验签组件未能加载，请刷新页面或使用离线版。":["Verifier failed to load. Reload the page.","検証機能を読み込めません。再読み込みしてください。"],"无法启动本地验签。请用新版 Safari、Chrome 或 Edge 打开。":["Local verification requires a modern browser.","端末内の検証には新しいブラウザーが必要です。"],"文件解析超时，已停止验签。":["File processing timed out.","解析がタイムアウトしました。"],"82 程序证书":["82 code certificate","82 コード署名証明書"],"9C 文档证书":["9C document certificate","9C 文書証明書"]," 验签通过 · 风信子☨":[" verified · 风信子☨"," 検証済み · 风信子☨"]," 时间戳已验证":[" timestamp verified"," タイムスタンプ検証済み"],"未附第三方时间戳。":["No third-party timestamp.","第三者のタイムスタンプなし。"]," · 核对详情":[" · Details"," · 詳細"],"签名证书 SHA-256":["Signing certificate SHA-256","署名証明書 SHA-256"],"文件声明的签署时间 ":["Declared signing time: ","記載された署名日時 "],"，未经时间戳机构确认。":[" (unconfirmed by a time authority).","（時刻認証局による確認なし）。"],"仅按本站公布的证书核对，未联网查询吊销状态。":["Checked against the published certificate. Revocation status was not queried.","公開証明書と照合。失効状態は未照会です。"],"请用新版浏览器通过 HTTPS 或离线 HTML 打开验签页。":["Use HTTPS or offline HTML in a modern browser.","新しいブラウザーで HTTPS またはオフライン HTML を開いてください。"],"正在加载本地验签组件…":["Loading verifier…","検証機能を読み込み中…"],"正在核对 ":["Checking ","検証中 "]," 内容、签名和时间戳…":[" contents, signature and timestamp…"," の内容、署名、タイムスタンプ…"],"未能完成内嵌验签。":["Embedded signature check incomplete.","埋め込み署名の検証未完了。"],"媒体验签组件加载失败。请刷新网页后重试，或用离线版验签。":["Media verifier unavailable. Reload to retry.","メディア検証機能の読み込みに失敗しました。"],"此格式暂不支持。请直接选择签名后的 JPG、PNG 或 MP4，转存会改变文件。":["Choose a signed JPG, PNG or MP4.","署名済み JPG、PNG、HEIC、DNG、NEF、MP4 を選択してください。"],"未找到 C2PA 签名":["No C2PA signature found","C2PA 署名なし"],"正在识别隐形水印…":["Detecting watermark…","透かしを検出中…"],"这张照片中没有读到作品编号。":["No ID was read from this image.","作品番号を読み取れませんでした。"],"已识别水印":["Watermark detected","透かしを検出"],"公开名录中暂无对应记录。":["No matching public record.","対応する公開記録はありません。"],"文件一致 · 风信子☨":["File match · 风信子☨","ファイル一致 · 风信子☨"],"已核对登记签名，文件摘要完全一致。":["Record signature verified. File hashes match.","登録署名を確認。ファイルのハッシュが一致しました。"],"来源匹配 · 风信子☨":["Source match · 风信子☨","出所一致 · 风信子☨"],"水印编号已核实，画面与登记照片相似。":["Watermark ID verified. The image resembles the registered photo.","透かしの番号を確認。登録写真と似ています。"],"水印对应风信子☨ 的签名记录，画面匹配度较低。":["The ID matches a record signed by 风信子☨. Visual similarity is inconclusive.","风信子☨ の署名済み記録に対応します。画像の判定は保留です。"],"水印编号已登记，画面与登记照片差异较大。":["The ID is registered, but the image differs significantly.","番号は登録済みですが、画像が大きく異なります。"],"水印组件加载失败":["Watermark module unavailable","透かし機能の読み込み失敗"],"请联网刷新后重试。":["Reconnect and reload.","接続を確認して再読み込みしてください。"],"图片超过水印识别上限":["Image too large","画像が大きすぎます"],"仅支持不超过 4,800 万像素、长边不超过 16,384 像素的照片。":["Up to 48 MP and 16,384 pixels per side.","4,800万画素、長辺16,384ピクセルまで。"],"无法读取这张照片":["Cannot read photo","写真を読み取れません"],"水印识别支持完整的 JPG 或 PNG 文件。":["Use a complete JPG or PNG file.","完全な JPG または PNG を選んでください。"],"浏览器无法识别水印":["Watermark detection unavailable","透かし検出に未対応"],"可换用新版浏览器。":["Try a newer browser.","新しいブラウザーをお試しください。"],"水印识别未完成":["Watermark scan incomplete","透かし検出未完了"],"请检查图片是否可正常打开，或换用新版桌面浏览器。":["Check that the photo opens correctly.","写真が正常に開けるか確認してください。"],"未能读取公开名录":["Public list unavailable","公開一覧を取得できません"],"请联网后重试。":["Reconnect and retry.","接続を確認して再試行してください。"],"公开记录的签名无效":["Invalid record signature","登録署名が無効です"],"记录签名校验未通过。":["The record failed verification.","記録の検証に失敗しました。"],"无法核实登记记录":["Record not verified","記録を確認できません"],"记录签名或画面对比未完成。":["Signature or image check incomplete.","署名または画像の照合が未完了です。"],"水印核对超时":["Watermark scan timed out","透かし検出がタイムアウトしました"],"稍后可以重新核对。":["Try again later.","後でもう一度お試しください。"],"正在本机查找转发后可能保留的水印。":["Scanning this image locally.","端末内で画像を調べています。"],"正在核对公开名录…":["Checking public records…","公開記録と照合中…"],"浏览器下载公开名录，在本机比对照片编号。":["Downloading the list without sending the photo ID.","写真の番号を送信せずに一覧を取得します。"],"公开记录的 9C 签名无效，请勿依赖这份记录。":["Invalid 9C record signature.","9C 登録署名が無効です。"],"公开记录 · ":["Public record · ","公開記録 · "],"这是空文件，请重新选择。":["Empty file. Choose another.","空のファイルです。"],"文件内容与媒体格式不符。请检查下载是否完整。":["Invalid or incomplete media file.","メディアの形式または内容が不完全です。"],"你选了单独的签名文件。请先选原件，再展开下方选项添加签名。":["Select the original first, then add the signature.","まず原本を選び、署名を追加してください。"],"正在检查内嵌签名…":["Checking embedded signature…","埋め込み署名を検証中…"],"正在载入媒体验签组件，文件留在本机…":["Loading media verifier locally…","端末内でメディア検証を準備中…"],"正在核对 C2PA 签名和文件内容…":["Checking C2PA signature and content…","C2PA 署名と内容を検証中…"],"内容与签名相符，但签名证书与风信子☨ 公布的媒体证书不匹配。":["Valid content signature from a different certificate.","署名は有効ですが、风信子☨ の証明書とは異なります。"],"未找到内嵌的 C2PA 签名。请选签名后的原文件，截图、压缩和转码可能移除签名。":["No embedded C2PA signature found.","C2PA 署名が見つかりません。"],"文件引用了外部凭证。请选择带内嵌签名的原件。":["Only external credentials found. This page checks embedded signatures.","外部の証明情報のみです。埋め込み署名のみ検証できます。"],"验签未通过 · 文件内容与签名记录不一致。请核对收到的原文件。":["Content differs from the signed record.","署名済みの内容と異なります。"],"验签未通过 · 签名或内容凭证未通过完整性检查。":["Signature or content integrity check failed.","署名または内容の整合性検証に失敗しました。"],"无法读取媒体文件或内嵌凭证。请检查文件是否完整。":["Unreadable media or credentials.","メディアまたは証明情報を読み取れません。"],"媒体组件无法启动。请用新版 Safari、Edge 或 Chrome 打开，或用桌面版验签。":["Media verifier unavailable. Try a modern browser.","新しいブラウザーでお試しください。"],"验签超时。请用桌面版检查这个文件。":["Timed out. Try the desktop app.","タイムアウトしました。デスクトップ版をお試しください。"],"未能完成媒体验签。":["Media check incomplete.","メディアの検証未完了。"],"C2PA 验签通过 · 内容完整，已核对风信子☨ 的媒体证书。":["C2PA verified · Content intact. Certificate matches 风信子☨.","C2PA 検証済み · 内容は完全で、风信子☨ の証明書と一致します。"],"公钥与登记的指纹不符。":["Public key fingerprint mismatch.","公開鍵の指紋が一致しません。"],"对照文件无法按 UTF-8 读取，请选择签名时的文本原件。":["Select the original UTF-8 text.","UTF-8 の原文を選んでください。"],"签名文本编码无效，请使用未经转存的签名副本。":["Invalid signed text encoding.","署名済みテキストの文字コードが無効です。"],"检测到二进制内容，请选择 UTF-8 文本原件和对应的签名。":["Binary data detected. Select UTF-8 text.","バイナリを検出。UTF-8 を選択してください。"],"签名文件不完整，或含有签名以外的附加内容。请重新选择签名原件。":["Incomplete signature or unexpected extra data.","署名の欠落または余分なデータがあります。"],"无法确认唯一的明文签名，请核对文件是否完整。":["Expected one cleartext signature.","クリア署名を一つ選んでください。"],"无法读取明文签名的标头。请选择完整的签名副本。":["Unreadable signature header.","署名ヘッダーを読み取れません。"],"明文签名的正文边界异常，请使用原始签名副本。":["Invalid signed text boundaries.","署名本文の区切りが不正です。"],"请提供单份分离签名。":["Select one detached signature.","分離署名を一つ選んでください。"],"请选择签名后的文件，不需要提供密钥。":["Select a signed file, not a key.","鍵ではなく署名済みファイルを選んでください。"],"签名格式无法识别。请确认文件已下载完整。":["Unknown signature format.","不明な署名形式です。"],"这份分离签名还需要原文件。点击「添加原文件」即可继续。":["Add the original file to continue.","原本を追加してください。"],"普通 TXT 未包含签名。请添加签名文件，或直接选择 .signed.asc。":["Add a signature or choose the .signed.asc file.","署名を追加するか .signed.asc を選んでください。"],"未识别到支持的内嵌签名。如果另有签名文件，请将它和原件一起选择。":["No supported embedded signature. Add the detached signature if available.","対応する埋め込み署名がありません。分離署名があれば追加してください。"],"请提供只有一份签名的明文文件。":["Choose text with exactly one signature.","署名が一つだけのテキストを選んでください。"],"请选择单份分离签名（上限 1 MiB）。":["One detached signature, up to 1 MiB.","分離署名一つ、1 MiBまで。"],"请选择单份二进制文档的分离签名。":["Expected one binary document signature.","バイナリ文書の署名を一つ選んでください。"],"对照文本包含单独的回车符，无法可靠比较。请使用原始 UTF-8 文件。":["Isolated carriage return detected. Use the original UTF-8 text.","単独の復帰文字があります。UTF-8 の原文を使用してください。"],"原文件与已签正文不一致":["Original and signed text differ","原本と署名本文が異なります"],"明文签名本身有效，但无法用它确认你选的这份原文件。":["The signature is valid for the signed text only.","署名は有効ですが、選択した原本とは一致しません。"],"查看首处差异 · 第 ":["First difference · Line ","最初の相違 · "]," 行":[" "," 行目"],"已签正文":["Signed text","署名本文"],"所选原件":["Selected original","選択した原本"],"换行":["Line break","改行"],"空格":["Space","空白"],"制表符":["Tab","タブ"],"文末":["End","末尾"],"签署正文":["Signed text","署名本文"],"签名包内文件":["Packaged file","内包ファイル"],"验签通过 · 风信子☨":[" verified · 风信子☨"," 検証済み · 风信子☨"],"已对照原文件，正文一致。":["Text matches the original.","原文と一致しました。"],"明文签名只核对正文。换行格式和行尾空格等可能不同。":["Cleartext signatures cover the text. Line endings and trailing spaces may differ.","本文を検証しました。改行形式や行末の空白は異なる場合があります。"],"保存已签正文 ↓":["Save signed text ↓","署名本文を保存 ↓"],"提取已签文件 ↓":["Extract signed file ↓","ファイルを取り出す ↓"],"请选择签名后的文件，或把原件和签名一起拖入。":["Choose a signed file or an original and its signature.","署名済みファイル、または原本と署名を選択してください。"],"正在验签…":["Verifying…","検証中…"],"请重新选择文件。":["Select the file again.","再度選択してください。"],"请点击上方的「":["Click “","「"],"」继续。":["” to continue.","」を押してください。"],"签名与风信子☨ 公布的签名密钥不匹配，或含有多份签名。":["Wrong signing key or multiple signatures.","署名鍵が異なるか署名が複数あります。"],"明文签名验证失败，无法确认正文。请核对签名副本是否被修改。":["Cleartext signature failed. Check the signed copy.","クリア署名の検証失敗。署名済みファイルを確認してください。"],"分离签名验证失败，请确认原件与签名配套且内容未被改动。":["Detached signature failed. Check the original and signature.","分離署名の検証失敗。原本と署名を確認してください。"],"未能验证这份 OpenPGP 签名。":["OpenPGP verification failed.","OpenPGP 検証失敗。"],"签名类型和文件格式不符。":["Signature type and format differ.","署名の種類が形式と異なります。"],"未能提取已签正文，无法核对原文件。":["Could not extract signed text.","本文を抽出できません。"],"未能验证明文签名，请核对签名文件是否完整、格式是否正确。":["Cannot verify cleartext signature. Check the file format.","クリア署名の形式を確認してください。"],"无法读取分离签名或原文件，请核对所选文件。":["Cannot read detached signature or original.","分離署名または原本を読み取れません。"],"文件读取或签名验证失败。请核对所选文件和系统时间。":["Verification failed. Check the files and system clock.","検証失敗。ファイルと端末の日時をご確認ください。"],"证书 ↓":["Certificate ↓","証明書 ↓"],"有效至 ":["Valid until ","有効期限 "],"修改后":["Edited","変更後"],"验签通过。全文与签名时一致。":["Verified. The full text matches.","検証成功。全文が一致しました。"],"验签未通过。文件与签过的原文不同。":["Verification failed. The text differs.","検証失敗。原文と異なります。"],"请用 UTF-8 保存后再试。":[" Save as UTF-8 and retry.","UTF-8 で保存してください。"],"可见文字相同，换行或编码标记发生了变化。":[" The visible text matches but line endings or encoding markers changed.","見た目は同じですが、改行または文字コードの印が変わりました。"],"未能完成演示，请刷新页面后重试。":["Demo unavailable. Reload to try again.","再読み込みしてお試しください。"],"验签中":["Checking","検証中"],"改后全文":["Edited text","変更した全文"],"还原原文":["Restore","元に戻す"],"不匹配":["Mismatch","不一致"],"「子」换成了「籽」，原签名就对不上了。":["Changing 子 to 籽 breaks the signature match.","「子」を「籽」に変えると署名が一致しません。"],"匹配":["Match","一致"],"验签通过。声明全文和我签名时一致。":["Verified. The full statement matches the signed text.","検証成功。声明全文が署名時と一致します。"],"未完成":["Incomplete","未完了"],"暂时无法验证示例，请刷新后重试。":["Cannot verify the example. Try reloading.","例を検証できません。再読み込みしてください。"],"公开名录格式异常，无法核对作品。":["Invalid public list.","公開一覧の形式が不正です。"],"浏览器无法验证作品签名，请在 HTTPS 页面或新版浏览器中重试。":["Record verification needs HTTPS and a modern browser.","新しいブラウザーと HTTPS が必要です。"],"图片尺寸超出网页对照范围。":["Image dimensions out of range.","画像サイズが範囲外です。"],"仅支持 JPG 和 PNG 图片。":["JPG and PNG only.","JPG と PNG のみ対応。"],"无法取得用于作品对照的画布。":["Image canvas unavailable.","画像の描画機能を利用できません。"],"未读到完整的作品编号。":["Incomplete photo ID.","作品番号が不完全です。"],"图片超过网页核对范围。":["Image exceeds the web limit.","画像が上限を超えています。"],"选一张转发后的 JPG 或 PNG 试试。如果水印编号能匹配到公开记录，你就能看到我签署的作品记录和对应的可信时间戳。":["Try a forwarded JPG or PNG. If the watermark ID matches a public entry, you can see the record I signed and its trusted timestamp.","転送された JPG または PNG を選んでみてください。透かしの番号が公開記録と一致すると、私が署名した作品の記録と、その署名の信頼できるタイムスタンプを確認できます。"],"如果照片被大幅裁剪或反复压缩，水印也可能读不出来。":["Heavy cropping or repeated compression can make the watermark unreadable.","大幅なトリミングや繰り返しの圧縮で、透かしが読み取れなくなることもあります。"],"网页如何核对照片？":["How does the website check a photo?","写真はどのように照合されますか？"],"邮件数字签名":["Signed email","メールの電子署名"],"邮件签名证书":["Email signing certificate","メール署名証明書"],"邮件签名 · S/MIME":["Email · S/MIME","メール署名 · S/MIME"],"邮件":["Email","メール"],"我用硬件密钥为邮件签名。下载原始邮件，就能在这里核对签名和内容。":["I sign email with a hardware key. Download the original message to check its signature and contents here.","ハードウェアキーでメールに署名しています。元のメールをダウンロードすると、ここで署名と内容を確認できます。"],"有效至 2028-12-21 14:51 UTC":["Valid until 2028-12-21 14:51 UTC","有効期限 2028-12-21 14:51 UTC"],"验证邮件 →":["Verify email →","メールを検証 →"],"下载证书 ↓":["Download certificate ↓","証明書をダウンロード ↓"],"可选照片、原始邮件（.eml）或已签文件。分离签名请和原件一起选。":["Choose a photo, an original email (.eml) or a signed file. For a detached signature, include the original file.","写真、メール原本（.eml）、署名済みファイルを選択してください。分離署名には原本も必要です。"],"画面高度匹配":["Strong visual match","画像がよく一致"],"水印编号一致，画面特征高度吻合。":["The watermark and visual features closely match the signed record.","透かし番号が一致し、画像の特徴もよく一致しています。"],"编号一致，画面特征接近判断边界或纹理较少。":["The ID matches. Visual features are borderline or texture is sparse.","番号は一致しました。特徴が判定の境界付近か、模様の少ない画像です。"],"画面不匹配":["Visual mismatch","画像が不一致"],"水印编号一致，画面特征明显不同。":["The watermark ID matches, but the visual features differ substantially.","透かし番号は一致しましたが、画像の特徴が大きく異なります。"],"未公开登记":["No public record","公開登録なし"],"读到了编号，当前公开目录中没有对应记录。":["The public catalog has no entry for this watermark ID.","読み取った番号は公開目録にありません。"],"选一张 JPG 或 PNG，看看画面和登记作品有多接近。转发图下的时间戳属于作品登记签名。":["Choose a JPG or PNG to compare it with the registered work. For a forwarded image, the timestamp covers the original record signature.","JPG または PNG を選ぶと、登録作品と画像を比べられます。転送画像に表示される時刻は作品の登録署名に付いたものです。"],"可以。转发时签名可能丢失，保留下来的水印能帮助查找公开登记的作品。":["Yes. Forwarding may strip a signature. A surviving watermark can help locate the public record.","転送で署名が消えても、残った透かしから公開記録を探せます。"],"在本机核验签名":["Signatures are checked locally. The original stays on your device.","署名は端末で確認し、元ファイルは送信しません。"],"先在本机验签。未识别到签名时，可以选择本地或云端识别水印。":["Signatures are checked on your device first. If none is detected, check for a watermark on your device or in the cloud.","まず端末で署名を検証します。署名が見つからない場合は、端末またはクラウドで透かしを確認できます。"],"本地核验在设备上完成。选择云端核验并同意后，Cloudflare 会先验证请求。点击上传后，256 × 256 的缩略图经 Cloudflare 发往香港，核验后即删除。":["On-device checks send no image. With your consent, Cloudflare verifies your request. When you tap upload, only a 256 × 256 thumbnail is forwarded through Cloudflare to Hong Kong. It is not retained.","端末での確認では画像を送信しません。クラウドでは同意後に Cloudflare が認証します。送信ボタンを押すと、256 × 256 のサムネイルだけが Cloudflare 経由で香港に送られ、確認後は保存されません。"],"水印用于查找作品，登记签名和画面比对在本机完成。":["A watermark helps find a work. Your device verifies the record signature and compares the image.","透かしから作品を探し、登録署名の確認と画像の照合は端末で行います。"]};
let eoPref='auto';
const eoURL=new URL(location.href);
try{eoPref=localStorage.getItem('eo.language')||'auto'}catch{}
eoPref=eoURL.searchParams.get('lang')||eoPref;
if(!['auto','zh','ja','en'].includes(eoPref))eoPref='auto';
const eoBrowser=(navigator.languages?.[0]||navigator.language||'en').toLowerCase().split(/[-_]/)[0];
const eoLang=eoPref==='auto'?(['zh','ja'].includes(eoBrowser)?eoBrowser:'en'):eoPref;
function eoT(s){return eoLang==='zh'?s:eoDict[s]?.[eoLang==='ja'?1:0]??s}
function eoTechnical(s,ok){
 if(!s||eoLang==='zh'||!/[一-鿿]/.test(s))return s;
 return ok?(eoLang==='en'?'Signature checked against the published certificate.':'公開証明書と署名を照合しました。'):eoT('未能完成内嵌验签。')+' '+s;
}
document.documentElement.lang=eoLang==='zh'?'zh-CN':eoLang;
const eoSelect=document.getElementById('locale');
eoSelect.value=eoPref;
document.getElementById('localeCode').textContent={zh:'中',ja:'日',en:'EN'}[eoLang];
eoSelect.onchange=()=>{
 const url=new URL(location.href);
 try{localStorage.setItem('eo.language',eoSelect.value);url.searchParams.delete('lang')}
 catch{url.searchParams.set('lang',eoSelect.value)}
 if(url.href===location.href)location.reload();else location.replace(url.href);
};
if(eoLang!=='zh'){
 for(const el of document.querySelectorAll('[title]'))el.title=eoT(el.title);
 const walker=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);
 let t;
 while(t=walker.nextNode()){
  const s=t.data.trim();
  if(Object.hasOwn(eoDict,s))t.data=t.data.replace(s,eoT(s));
 }
 for(const el of document.querySelectorAll('[aria-label]'))el.setAttribute('aria-label',eoT(el.getAttribute('aria-label')));
}
const $=s=>document.querySelector(s), F='98A1FD328BFFCD3B8F4E33A9F5D1E1C5B60F842B';
function route(){
 const id=['check','keys','about','release'].includes(location.hash.slice(1))?location.hash.slice(1):'me';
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
 const b=$('#motion');b.title=paused?eoT('继续摆动'):eoT('暂停摆动');b.setAttribute('aria-label',b.title);
 b.innerHTML=paused?'<svg viewBox="0 0 24 24"><path d="M6 3L20 12L6 21Z"/></svg>':'<svg viewBox="0 0 24 24"><path d="M8 5v14M16 5v14"/></svg>';
}
$('#motion').onclick=()=>{paused=!paused;sync()};
reduced.addEventListener('change',()=>{paused=reduced.matches;sync()});
window.addEventListener('hashchange',sync);document.addEventListener('visibilitychange',sync);sync();
$('#copy').onclick=async()=>{try{await navigator.clipboard.writeText(F);$('#copy span').textContent=eoT('已复制');setTimeout(()=>$('#copy span').textContent=eoT('复制'),1800)}catch{prompt(eoT('复制指纹'),F)}};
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
  const head=new Uint8Array(await file.slice(0,96).arrayBuffer());
  if(file.size>MAX_FILE){
    if(!['dng','nef','heic','heif'].includes(extOf(file.name))||!rawMime(head,file.name))
      throw new Note(eoT('单个文件超过 64 MiB，请使用桌面版验签。'));
    if(file.size>2*MAX_FILE)throw new Note(wording('照片超过 128 MiB，请用桌面版验签。','Over 128 MiB. Use the desktop app.','128 MiB を超えています。デスクトップ版をご利用ください。'));
  }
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
  if(list.length>1&&list.some(i=>i.file.size>MAX_FILE))throw new Note(eoT('单个文件超过 64 MiB，请使用桌面版验签。'));
  if(list.length===1)return {mode:list[0].type,first:list[0]};
  const detached=list.filter(i=>i.type.startsWith('detached'));
  const clear=list.filter(i=>i.type==='clear');
  if(detached.length===1){
    const first=detached[0],other=list.find(i=>i!==first);
    if(other.type==='key')throw new Note(eoT('请选择签名对应的原文件。本站已内置用于核对的公钥。'));
    return {mode:'detachedPair',first,other};
  }
  if(clear.length===1&&list.some(i=>i.type==='raw'))
    return {mode:'clearPair',first:clear[0],other:list.find(i=>i!==clear[0])};
  throw new Note(eoT('这两个文件无法自动配对。请选一份原件和一份签名，或单独验证一个已签文件。'));
}
function fileLabel(i,plan){
  if(!plan)return eoT('文件');
  if(plan.other===i)return eoT('原文件');
  if(i.type==='clear')return eoT('明文签名');
  if(i.type.startsWith('detached'))return eoT('分离签名');
  if(i.type==='armored'||i.type==='packet')return eoT('签名包');
  return plan.other?eoT('原文件'):eoT('已选择');
}
function drawSelection(plan,list=[]){
  const help=$('#outcomes');
  help.hidden=!(plan?.mode==='raw'&&['jpg','jpeg','png'].includes(plan.first.ext));
  if(help.hidden)help.open=false;
  const [first,second]=filesNow;
  $('#dataName').textContent=first?fileLabel(list[0],plan):eoT('选择文件');
  $('#data+em').textContent=first?.name||eoT('或拖到这里');
  $('#second').hidden=!second;
  $('#role2').textContent=second?fileLabel(list[1],plan):'';
  $('#name2').textContent=second?.name||'';
  $('#pair').hidden=!first||!!second;
  let go=eoT('开始验签'),add=eoT('再添加一个文件'),hint='';
  if(plan){
    const {mode,first:{ext}}=plan;
    if(mode==='raw'&&ext==='eml'){
      $('#pair').hidden=true;go=wording('验证邮件签名','Verify email','メール署名を検証');hint='S/MIME  ·  EndsOculus@icloud.com';
    }else if(mode==='clear'){
      hint=eoT('明文签名已包含正文，单独这一份就能验签。');
      go=eoT('验证正文签名');add=eoT('对照原始 TXT（可选）');
    }else if(mode==='clearPair'){
      hint=eoT('已识别明文签名，将同时对照所选原文件。');go=eoT('验签并对照');
    }else if(mode==='detachedPair'){
      hint=eoT('已识别分离签名，将核对原文件的完整内容。');go=eoT('验证分离签名');
    }else if(mode.startsWith('detached')){
      hint=eoT('请添加与分离签名对应的原文件。');add=eoT('添加原文件');
    }else if(mode==='raw'&&ext==='txt'){
      hint=eoT('这份 TXT 没有内嵌签名。请再选择对应的签名文件。');add=eoT('添加签名文件');
    }else if(mode==='raw'&&['jpg','jpeg','png','heic','heif','dng','nef'].includes(ext)){
      hint='';go=eoT('核对照片');add=eoT('另有 OpenPGP 签名？');
    }else if(mode==='raw'&&(docTypes.has(ext)||ext==='mp4')){
      go=eoT('验证内嵌签名');add=eoT('另有 OpenPGP 签名？');
    }else if(mode==='packet'||mode==='armored'){
      hint=eoT('已选择 OpenPGP 签名包，验证后可提取文件。');add=eoT('另有分离签名？');
    }else if(mode==='key'){
      hint=eoT('这里需要已签文件。公钥已内置，请勿选择私钥。');
    }else if(mode==='unrecognized'){
      hint=eoT('未识别到完整的 OpenPGP 文件头，请核对所选文件。');
    }else add=eoT('添加对应的签名文件');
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
  if(files.length>2){fail(eoT('请一次选择一个已签文件，或一组原文件和签名。'));return}
  if(!files.length)return;
  picking=Promise.all(filesNow.map(fileInfo)).then(list=>{
    if(selection!==current)return;
    const p=pairedPlan(list);
    drawSelection(p,list);
    return p;
  }).catch(e=>{
    if(selection===current){
      const text=e instanceof Note?e.message:eoT('文件读取失败，请重新选择文件。');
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
  if(['doc','ppt','xls'].includes(ext))throw new Note(eoT('暂不支持旧版 Office 文件。请索取签署时的 DOCX、XLSX 或 PPTX 原件。'));
  if(['docm','xlsm','pptm','dotx','xltx','ppsx'].includes(ext))throw new Note(eoT('此 Office 格式尚未支持。网页可验证 DOCX、XLSX 和 PPTX 的内嵌签名。'));
  if(['docx','xlsx','pptx'].includes(ext)&&compound)throw new Note(eoT('无法直接读取加密或旧版 Office 文件，请使用签署时未加密的原件。'));
  if(docTypes.has(ext)){
    if(!(ext==='pdf'?pdf:ext==='msi'?compound:ext==='exe'||ext==='dll'?pe:zip))
      throw new Note(eoT('文件内容与扩展名不符，请确认拿到的是完整原件。'));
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
      reject(new Note(eoT('验签组件未能加载，请刷新页面或使用离线版。')));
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
    function crashed(){finish({message:eoT('无法启动本地验签。请用新版 Safari、Chrome 或 Edge 打开。')})}
    try{
      worker=new Worker(url);
      cancelDoc=()=>finish(null);
      timer=setTimeout(()=>finish({message:eoT('文件解析超时，已停止验签。')}),60000);
      worker.onmessage=e=>finish(e.data);
      worker.onmessageerror=worker.onerror=crashed;
      worker.postMessage({ext,buffer},[buffer]);
    }catch{crashed()}
  });
}
function displayTime(iso){
  const t=Date.parse(iso);
  if(!Number.isFinite(t))return '';
  return eoLocalTime(t);
}
function line(parent,tag,cls,text){
  const item=document.createElement(tag);item.className=cls;item.textContent=text;
  parent.append(item);return item;
}
function signingDetails(parent,piv=true){
  const link=line(parent,'a','signDetails',piv?wording('密钥与硬件证明 →','Keys & hardware attestation →','鍵とハードウェア証明 →'):wording('查看公钥 →','View public key →','公開鍵を見る →'));
  link.href='#keys';
  link.onclick=()=>{
    if(piv)window.addEventListener('hashchange',()=>{
      const blocks=document.querySelectorAll('.rMore details');
      blocks.forEach(d=>d.open=true);
      blocks[0]?.scrollIntoView({block:'center'})
    },{once:true});
  };
}
function showVerified(ext,out){
  const program=['exe','dll','msi'].includes(ext);
  const trust=program?eoT('82 程序证书'):eoT('9C 文档证书');
  res.style.color='var(--ok)';res.replaceChildren();
  line(res,'strong','verified',docTypes.get(ext)+eoT(' 验签通过 · 风信子☨'));
  line(res,'span','coverage',eoTechnical(out.info,true));
  if(out.stamp){
    line(res,'span','stamp',out.stamp.authority+eoT(' 时间戳已验证'));
    line(res,'span','when',displayTime(out.stamp.time));
  }else{
    line(res,'span','coverage',eoT('未附第三方时间戳。'));
  }
  const more=line(res,'details','proof','');
  line(more,'summary','',trust+eoT(' · 核对详情'));
  if(eoLang!=='zh'&&/[一-鿿]/.test(out.info))line(more,'span','coverage',out.info);line(more,'span','coverage',eoT('签名证书 SHA-256'));
  line(more,'code','',out.fp.match(/.{4}/g).join(' '));
  signingDetails(more);
  if(!out.stamp&&out.time&&displayTime(out.time))line(more,'span','coverage',eoT('文件声明的签署时间 ')+displayTime(out.time)+eoT('，未经时间戳机构确认。'));
  line(more,'span','coverage',eoT('仅按本站公布的证书核对，未联网查询吊销状态。'));
  if(program)line(more,'span','coverage',wording('已核对 Authenticode 签名覆盖的内容。','Checked the content covered by Authenticode.','Authenticode の署名対象を確認しました。'));
}
async function checkEmbedded(file,ext,id){
  if(!window.crypto?.subtle||typeof Worker==='undefined')
    throw new Note(eoT('请用新版浏览器通过 HTTPS 或离线 HTML 打开验签页。'));
  res.textContent=eoT('正在加载本地验签组件…');
  const engine=await docEngine();
  if(run!==id)return;
  res.textContent=eoT('正在核对 ')+docTypes.get(ext)+eoT(' 内容、签名和时间戳…');
  const buffer=await file.arrayBuffer();
  if(run!==id)return;
  const out=await localCheck(engine,buffer,ext);
  if(run!==id)return;
  if(out?.ok!==true)throw new Note(eoTechnical(out?.message,false)||eoT('未能完成内嵌验签。'));
  showVerified(ext,out);
}
$('#demoPDF').onclick=async()=>{
  $('#reset').click();const id=run;
  try{const r=await fetch('Identity.pdf?v=24');if(!r.ok)throw Error();const f=new File([await r.blob()],'Identity.pdf');if(run===id){choose([f]);verify(false)}}
  catch{if(run===id)fail(wording('暂时无法读取 PDF。','PDF unavailable.','PDF を読み込めません。'))}
};
function mediaEngine(){
  if(window.EOMedia)return Promise.resolve(window.EOMedia);
  if(!engineLoad)engineLoad=new Promise((resolve,reject)=>{
    const script=document.createElement('script');
    const timeout=setTimeout(bad,45000);
    function bad(){
      clearTimeout(timeout); script.remove(); engineLoad=null;
      reject(new Note(eoT('媒体验签组件加载失败。请刷新网页后重试，或用离线版验签。')));
    }
    script.src='media-v7.js?v=34';
    script.integrity='sha384-mnjEgFXy3dAYVh6xEArFQUgIjwUwsucHx2Ljv7g3s4h79dtlkzb/oiAWvmi9t01v';
    script.onload=()=>{clearTimeout(timeout);if(window.EOMedia)resolve(window.EOMedia);else bad()};
    script.onerror=bad;
    document.head.append(script);
  });
  return engineLoad;
}
function rawMime(head,name){
  const ext=extOf(name);
  if(['dng','nef'].includes(ext)&&head.length>=8&&
    ((head[0]===73&&head[1]===73&&head[2]===42&&head[3]===0)||
     (head[0]===77&&head[1]===77&&head[2]===0&&head[3]===42)))
    return ext==='dng'?'image/x-adobe-dng':'image/x-nikon-nef';
  if(String.fromCharCode(...head.slice(4,8))!=='ftyp'||head.length<16)return '';
  const brand=i=>String.fromCharCode(...head.slice(i,i+4));
  if(/^(heic|heix|hevc|hevx|heim|heis)$/.test(brand(8)))return 'image/heic';
  if(!/^(mif1|msf1)$/.test(brand(8)))return '';
  const end=Math.min(head.length,new DataView(head.buffer,head.byteOffset,head.byteLength).getUint32(0));
  for(let i=16;i+4<=end;i+=4)if(/^(heic|heix|hevc|hevx|heim|heis)$/.test(brand(i)))return 'image/heic';
  return '';
}
function mediaMime(head,name){
  const raw=rawMime(head,name);
  if(raw)return raw;
  if(head[0]===255 && head[1]===216 && head[2]===255)return 'image/jpeg';
  if([137,80,78,71,13,10,26,10].every((n,i)=>head[i]===n))return 'image/png';
  if(String.fromCharCode(...head.slice(4,8))==='ftyp'){
    if(/^(heic|mif1|heix|avif|avis|hevc|msf1|qt  )$/i.test(String.fromCharCode(...head.slice(8,12))))
      throw new Note(eoT('此格式暂不支持。请直接选择签名后的 JPG、PNG 或 MP4，转存会改变文件。'));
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
    const timer=setTimeout(()=>finish(false),40000);
    script.src='trace-v10.js?v=32';
    script.integrity='sha384-rMNBCgLjCkRq9FBPlYCH3C4f3SKmtJBfBA3UqGprPJ3LHeN+eviUs+2GEKiS7h/8';
    script.referrerPolicy='no-referrer';
    script.onload=()=>finish(true);
    script.onerror=()=>finish(false);
    document.head.append(script);
  });
  return traceLoad;
}
const traceOrigin='https://trace.ends0culus.com';
function traceToken(value){
  return typeof value==='string'&&/^[!-~]{1,2048}$/.test(value);
}
function traceChallenge(mount,passed,fail,ready){
  const compact=mount.clientWidth<306;
  const frame=document.createElement('iframe');
  frame.title=wording('Cloudflare 验证','Cloudflare verification','Cloudflare 認証');
  frame.width=compact?152:302;
  frame.height=compact?142:67;
  frame.referrerPolicy='no-referrer';
  frame.setAttribute('sandbox','allow-scripts allow-same-origin');
  const theme=document.documentElement.dataset.mode==='dark'?'dark':'light';
  frame.src=traceOrigin+'/check#'+eoLang+'/'+theme+'/'+(compact?'compact':'normal');
  function receive(event){
    if(event.origin!==traceOrigin||!frame.contentWindow||event.source!==frame.contentWindow)return;
    const data=event.data;
    if(data?.type!=='trace-check')return;
    if(data.state==='ready')ready();
    else if(data.state==='passed')passed(data.token);
    else if(data.state==='failed')fail();
  }
  frame.onerror=fail;
  window.addEventListener('message',receive);
  mount.append(frame);
  return ()=>{
    window.removeEventListener('message',receive);
    frame.onerror=null;
    frame.remove();
  };
}

async function traceRequest(signal,body,proof){
  const init={signal,mode:'cors',credentials:'omit',cache:'no-store',redirect:'error',referrerPolicy:'no-referrer'};
  if(body){
    if(!(body instanceof Uint8Array)||body.byteLength!==196608)throw Error('thumbnail');
    if(signal.aborted||!traceToken(proof?.token)||!Number.isFinite(proof.until)||Date.now()>=proof.until)throw Error('check');
    Object.assign(init,{method:'POST',headers:{'Content-Type':'application/octet-stream','X-Trace-Check':proof.token},body});
    proof.token='';
  }
  const response=await fetch(traceOrigin+(body?'/v1/trace':'/healthz'),init);
  if(response.status!==200||!/^application\/json\b/i.test(response.headers.get('content-type')||'')){
    await response.body?.cancel();
    throw Error('unavailable');
  }
  const reader=response.body.getReader(),data=new Uint8Array(128);
  let length=0;
  try{
    while(true){
      const {done,value}=await reader.read();
      if(done)break;
      data.set(value,length);length+=value.length;
    }
  }finally{await reader.cancel()}
  const json=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(data.subarray(0,length)));
  if(!json||Object.keys(json).length!==1)throw Error('response');
  if(!body)return json.ready===true;
  if(json.code===null)return null;
  if(typeof json.code!=='string'||!/^[A-F0-9]{14}$/.test(json.code))throw Error('code');
  return json;
}
async function photoTrace(file,id,code,reason){
  const matched=code==='match',empty=code==='empty',w=wording;
  const labels={
    match:w('C2PA 验签通过 · 风信子☨','C2PA signature verified · 风信子☨','C2PA 署名を検証済み · 风信子☨'),
    empty:w('未识别到签名','No signature detected','署名が見つかりません'),
    other:w('签名有效 · 签名人不匹配','Valid signature · Different signer','署名は有効ですが署名者が異なります'),
    changed:w('验签未通过 · 内容已改变','Signature failed · Content changed','署名検証に失敗 · 内容が変更されています'),
    invalid:w('验签未通过','Signature verification failed','署名を検証できませんでした'),
    engine:w('验签组件未能加载，请重试。','Could not load the verifier. Try again.','検証機能を読み込めません。再試行してください。'),
    timeout:w('验签超时，请重试。','Verification timed out. Try again.','タイムアウトしました。再試行してください。')
  };
  res.replaceChildren();res.style.color='var(--ink)';
  $('#outcomes').hidden=!matched;
  line(res,'strong',matched?'photo-good':empty?'photo-empty':'photo-error',labels[code]||reason);
  if(!matched&&!empty)return;
  if(matched)signingDetails(res);
  const panel=line(res,'div','photo-trace','');
  function offer(note=''){
    if(run!==id)return;
    panel.replaceChildren();
    delete panel.dataset.outcome;
    if(note)line(panel,'span','trace-note',note);
    const modes=line(panel,'div','trace-modes','');
    modes.setAttribute('role','radiogroup');
    modes.setAttribute('aria-label',w('水印核验方式','Watermark check','透かしの確認方法'));
    function option(key,caption,hint){
      const label=line(modes,'label','trace-choice','');
      const radio=line(label,'input','','');
      radio.id=key;radio.name='traceMode';radio.type='radio';radio.autocomplete='off';
      const text=line(label,'span','','');
      line(text,'span','trace-caption',caption);
      line(text,'span','trace-size',hint);
      return radio;
    }
    const local=option('traceLocal',w('本地核验','On device','端末で確認'),
      window.EOTrace?.ready?w('组件已就绪','Ready','準備完了'):w('首次约 44 MB','First use · 44 MB','初回のみ約 44 MB'));
    const cloud=option('traceCloud',w('云端核验','In the cloud','クラウドで確認'),
      w('上传 192 KiB','Upload 192 KiB','送信 192 KiB'));
    local.checked=true;
    const notice=line(panel,'div','trace-notice','');
    const status=line(notice,'span','trace-note','');
    status.setAttribute('role','status');
    const retry=line(notice,'button','trace-retry',w('重试','Retry','再試行'));
    retry.type='button';
    const consent=line(panel,'label','trace-consent','');
    const agree=line(consent,'input','','');
    agree.id='traceConsent';agree.type='checkbox';agree.autocomplete='off';
    line(consent,'span','',w('同意由 Cloudflare 验证请求并转发缩略图至香港，核验后即删除。',
      'I agree to verification by Cloudflare and to its forwarding this thumbnail to Hong Kong. The image won’t be saved.',
      'Cloudflare の認証と、同社経由で香港にサムネイルを送ることに同意します。確認後は画像を保存しません。'));
    const gate=line(panel,'div','trace-gate','');
    const hint=line(gate,'span','trace-note','');
    hint.setAttribute('role','status');
    const mount=line(gate,'div','trace-challenge','');
    const bar=line(panel,'div','trace-actions','');
    const start=line(bar,'button','trace-button','');
    start.type='button';start.id='traceStart';
    let probe,active,ready=false;
    function update(){
      consent.hidden=!cloud.checked||!ready;
      gate.hidden=consent.hidden||!agree.checked;
      notice.hidden=!cloud.checked||ready;
      start.disabled=cloud.checked?!(ready&&agree.checked&&active?.proof):!local.checked;
      start.textContent=cloud.checked?w('上传缩略图并识别','Upload thumbnail and check','サムネイルを送信して確認'):w('继续识别水印','Check watermark','透かしを確認');
    }
    function drop(){
      const old=active;
      active=null;
      if(!old)return;
      clearTimeout(old.timer);
      old.dispose?.();
      mount.replaceChildren();
    }
    function reset(){
      probe?.abort();probe=null;
      drop();
      ready=agree.checked=false;
    }
    async function select(){
      reset();update();
      if(!cloud.checked)return;
      retry.hidden=true;
      status.textContent=w('正在连接云端…','Connecting…','接続中…');
      const request=probe=new AbortController();
      const timer=setTimeout(()=>request.abort(),15000);
      let ok=false;
      try{ok=await traceRequest(request.signal)}catch{}finally{clearTimeout(timer)}
      if(run!==id||request!==probe||!start.isConnected)return;
      ready=ok&&!request.signal.aborted;
      if(!ready){
        status.textContent=w('云端暂不可用，可选本地核验。','Cloud unavailable. You can check on this device.','クラウドは利用できません。端末で確認できます。');
        retry.hidden=false;
      }
      update();
    }
    function authorize(){
      drop();update();
      if(run!==id||!start.isConnected||gate.hidden)return;
      const current=active={};
      const live=()=>current===active&&run===id&&start.isConnected&&cloud.checked&&agree.checked;
      const fail=()=>{
        if(!live())return;
        reset();
        offer(w('验证未完成，照片未上传。可选本地核验。','Verification incomplete. No upload. Try an on-device check.','認証未完了のため未送信です。端末で確認できます。'));
      };
      function passed(token){
        if(!live()||current.proof)return;
        if(!traceToken(token))return fail();
        clearTimeout(current.timer);
        current.proof={token,until:Date.now()+240000};
        current.timer=setTimeout(fail,240000);
        hint.textContent=w('验证通过，点击下方按钮上传。','Verified. Use the button below to upload.','認証済みです。下のボタンで送信してください。');
        update();
      }
      function rendered(){
        if(!live()||current.loaded||current.proof)return;
        current.loaded=true;
        clearTimeout(current.timer);
        current.timer=setTimeout(fail,90000);
      }
      hint.textContent=w('正在验证…','Verifying…','認証中…');
      current.timer=setTimeout(fail,25000);
      try{
        const dispose=traceChallenge(mount,passed,fail,rendered);
        if(live())current.dispose=dispose;
        else dispose();
      }catch{fail()}
    }
    local.onchange=cloud.onchange=retry.onclick=select;
    agree.onchange=authorize;
    cancelTrace=reset;
    start.onclick=()=>{
      if(run!==id||!start.isConnected||start.disabled)return;
      const remote=cloud.checked,proof=active?.proof;
      if(remote?!(ready&&agree.checked&&proof):!local.checked)return;
      start.disabled=true;
      reset();checkPhoto(remote,proof);
    };
    update();
  }
  async function checkPhoto(remote=false,proof){
    panel.replaceChildren();
    const title=line(panel,'strong','',eoT('正在核对公开名录…'));
    const copy=line(panel,'span','coverage','');
    const control=new AbortController(),signal=control.signal;
    let cancelled=false;
    const cancel=()=>{
      cancelled=true;control.abort();
    };
    cancelTrace=cancel;
    let stopButton,task,meter;
    const cancelLabel=w('取消','Cancel','キャンセル');
    if(!matched){
      task=line(panel,'div','trace-task','');
      meter=line(task,'progress','','');
      meter.max=100;meter.hidden=true;
      meter.setAttribute('aria-label',w('下载进度','Download progress','ダウンロードの進捗'));
      stopButton=line(task,'button','trace-stop',cancelLabel);
      stopButton.type='button';stopButton.id='traceCancel';
      stopButton.onclick=cancel;
    }
    const messages={
      none:[eoT('未识别到水印'),eoT('这张照片中没有读到作品编号。')],
      unknown:[w('未公开登记','No public record','公開登録なし'),w('读到了水印编号，公开目录中暂无此作品。','The watermark ID is absent from the public catalog.','透かし番号に該当する作品は公開目録にありません。')],
      exact:[eoT('文件一致'),w('文件摘要与登记记录完全一致。','The file digest matches the signed record.','ファイルのダイジェストが登録記録と一致します。')],
      similar:[w('画面高度匹配','Strong visual match','画像がよく一致'),w('水印编号一致，画面特征高度吻合。','The watermark ID matches and the visual features closely agree.','透かし番号が一致し、画像の特徴もよく一致しています。')],
      uncertain:[w('画面待确认','Visual match uncertain','画像の確認が必要'),w('水印编号一致，画面特征还需确认。','The watermark ID matches. The visual comparison is inconclusive.','透かし番号は一致しました。画像の特徴は確認が必要です。')],
      different:[w('画面不匹配','Visual mismatch','画像が不一致'),w('水印编号一致，画面特征明显不同。','The watermark ID matches, but the visual features differ substantially.','透かし番号は一致しましたが、画像の特徴が大きく異なります。')],
      unreadable:[w('画面对比未完成','Visual check incomplete','画像の照合が未完了'),w('水印编号一致，无法读取画面特征。','The watermark ID matches. Visual features could not be read.','透かし番号は一致しました。画像の特徴を読み取れません。')],
      load:[eoT('水印组件加载失败'),eoT('请联网刷新后重试。')],
      limit:[eoT('图片超过水印识别上限'),eoT('仅支持不超过 4,800 万像素、长边不超过 16,384 像素的照片。')],
      format:[eoT('无法读取这张照片'),eoT('水印识别支持完整的 JPG 或 PNG 文件。')],
      device:[eoT('浏览器无法识别水印'),eoT('可换用新版浏览器。')],
      detect:[eoT('水印识别未完成'),eoT('请检查图片是否可正常打开，或换用新版桌面浏览器。')],
      cloud:[w('云端核验未完成，可选本地核验。','Cloud check incomplete. Try an on-device check.','クラウドで確認できませんでした。端末で確認できます。'),''],
      registry:[eoT('未能读取公开名录'),eoT('请联网后重试。')],
      invalid:[w('登记签名验证失败','Invalid record signature','登録署名が無効です'),w('登记信息与签名不符。','The record does not match the signature.','記録と署名が一致しません。')],
      proof:[eoT('无法核实登记记录'),eoT('记录签名或画面对比未完成。')],
      timeout:[w('照片核对超时','Photo check timed out','写真の照合がタイムアウトしました'),eoT('稍后可以重新核对。')]
    };
    let stage='registry',found='';
    function show(status){
      panel.dataset.outcome=status;
      [title.textContent,copy.textContent]=messages[status];
    }
    function showID(value){
      line(panel,'code','photo-id',w('作品编号 · ','Work ID · ','作品番号 · ')+value);
    }
    let timer;
    function timeout(ms=45000){
      clearTimeout(timer);
      timer=setTimeout(()=>control.abort(),ms);
    }
    async function lookup(){
      const index=await photoResource('gallery-v10.json',4*1024*1024,signal);
      if(signal.aborted)return;
      stage='proof';
      const bytes=new Uint8Array(await file.arrayBuffer());
      const query=await EORecords.forFile(bytes,JSON.parse(readUtf8(index)));
      if(signal.aborted)return;
      if(query.exact.status==='exact')return {...query.exact,index};
      if(matched)return {status:'unlisted'};
      stage='load';
      const loading=w('正在下载水印组件','Downloading watermark reader','透かし検出機能をダウンロード中');
      const working=eoT('正在识别隐形水印…');
      title.textContent=remote?w('正在生成缩略图…','Preparing thumbnail…','サムネイルを作成中…'):window.EOTrace?.ready?working:loading+'…';
      const engine=await traceEngine();
      if(signal.aborted)return;
      stage='detect';
      let last=-1,mark;
      function progress(received,total){
        if(signal.aborted||run!==id)return;
        timeout(90000);
        const percent=Math.min(100,Math.floor(received*100/total));
        if(percent===last)return;
        last=percent;
        meter.hidden=percent===100;meter.value=percent;
        stopButton.textContent=percent===100?cancelLabel:w('取消下载','Cancel download','ダウンロードを中止');
        title.textContent=percent===100?working:loading+' · '+percent+'%';
      }
      try{
        if(remote){
          const pixels=await engine.thumbnail(file,signal);
          if(signal.aborted||run!==id){pixels.fill(0);return}
          stage='cloud';
          title.textContent=w('正在云端识别水印…','Checking watermark in the cloud…','クラウドで透かしを確認中…');
          timeout(30000);
          try{mark=await traceRequest(signal,pixels,proof)}
          finally{pixels.fill(0)}
        }else{
          timeout(90000);
          mark=await engine.detect(file,signal,progress);
        }
      }catch(error){
        if(['LIMIT','FORMAT','DEVICE','LOAD'].includes(error?.code))stage=error.code.toLowerCase();
        throw error;
      }
      if(signal.aborted)return;
      if(!mark)return {status:'none'};
      if(!/^[A-F0-9]{14}$/.test(mark.code))throw new Error('invalid code');
      found=mark.code;
      stage='proof';
      title.textContent=w('正在比对画面…','Comparing visual features…','画像を照合中…');
      return {...await query.byCode(found),index};
    }
    timeout();
    try{
      const stop=new Promise(resolve=>signal.addEventListener('abort',()=>resolve({status:'timeout'}),{once:true}));
      const result=await Promise.race([stop,lookup().catch(e=>({status:e.message==='EO_RECORD_SIGNATURE_INVALID'?'invalid':stage}))]);
      if(run!==id)return;
      if(cancelled)return offer(remote?w('已取消，可选本地核验。','Cancelled. You can check on this device.','中止しました。端末で確認できます。'):'');
      task?.remove();
      const {status,item}=result||{status:'timeout'};
      if(status==='unlisted'){panel.remove();return}
      if(!matched&&['registry','load','timeout','detect','cloud'].includes(status))return offer(messages[remote&&['timeout','load','detect'].includes(status)?'cloud':status][0]);
      $('#outcomes').hidden=false;
      show(status);
      if(!item){if(found)showID(found);return}
      const exact=status==='exact';
      const state=w('登记签名通过','Record signature verified','登録署名を検証済み');
      line(panel,'span','eoBy',state+' · 风信子☨ · '+result.slot);
      showID(item.code);
      const block=line(panel,'div','eoClock',w('正在核对登记时间戳…','Checking record timestamp…','登録時刻を検証中…'));
      const extra=line(panel,'details','proof eoCompare','');
      line(extra,'summary','',w('核对详情','Verification details','照合の詳細'));
      const field=(k,v)=>line(extra,'span','coverage',k+' · '+v);
      field('SHA-256',exact?w('完全一致','Exact match','完全一致'):w('与登记文件不同','Different from the registered file','登録ファイルと不一致'));
      field(w('画面','Image','画像'),exact?w('与登记文件一致','Identical file','登録ファイルと一致'):messages[status][0]);
      if(Number.isInteger(result.distance)){
        field(w('感知哈希汉明距离','pHash Hamming distance','知覚ハッシュのハミング距離'),result.fullDistance+' / 256');
        field(w('图像结构汉明距离','DCT Hamming distance','DCT のハミング距離'),result.distance+' / 224');
        if(!result.strong)line(extra,'span','coverage',w('画面纹理较少。','Limited image texture.','画像の模様が少なめです。'));
      }
      if(!matched)signingDetails(extra);
      const stamp=await signedClock(result.index,item,signal);
      if(run===id){
        drawClock(block,extra,stamp,exact);
        if(stamp.state==='valid'){
          const chain=line(panel,'div','eoChain','');
          try{await eoChain(chain,stamp.der,signal,stamp.key,stamp.manifest)}
          catch{chain.textContent=w('暂时无法验证区块链存证','Blockchain check unavailable','現在ブロックチェーンを検証できません')}
        }
      }
    }finally{
      if(proof)proof.token='';
      clearTimeout(timer);control.abort();
      if(cancelTrace===cancel)cancelTrace=null;
    }
  }
  if(empty)offer();
  else await checkPhoto();
}
function leavePhoto(){
  $('#traceCancel')?.click();
  if($('#traceCloud')?.checked)$('#traceLocal').click();
}
window.addEventListener('hashchange',()=>{if(location.hash!=='#check')leavePhoto()});
window.addEventListener('pagehide',leavePhoto);

// Only skip the C2PA reader for plain JPEG/PNG containers. Metadata or ambiguous structure falls back to the reader.
async function plainPhoto(file,mime){
  const b=new Uint8Array(await file.arrayBuffer()),n=b.length,v=new DataView(b.buffer);
  let width=0,height=0,finished=false;
  if(mime==='image/png'){
    let pixels=false;
    for(let i=8;i+12<=n;){
      const size=v.getUint32(i),type=String.fromCharCode(...b.subarray(i+4,i+8));
      if(size>n-i-12)return false;
      if(type==='IHDR'&&i===8&&size===13){
        width=v.getUint32(i+8);height=v.getUint32(i+12);
      }else if(type==='IDAT')pixels=true;
      else if(type==='IEND'){finished=pixels&&size===0&&i+12===n;break}
      else if(!['PLTE','tRNS','gAMA','sRGB','cHRM','pHYs','bKGD','sBIT','iCCP','tIME'].includes(type))return false;
      i+=size+12;
    }
  }else{
    let scan=false;
    for(let i=2;i<n-1;){
      if(scan)i=b.indexOf(255,i);
      if(i<0||b[i++]!==255)return false;
      while(i<n&&b[i]===255)i++;
      const marker=b[i++];
      if(scan&&(marker===0||marker>=208&&marker<=215))continue;
      if(marker===217){finished=scan&&i===n;break}
      if(i+2>n)return false;
      const size=v.getUint16(i);
      if(size<2||size>n-i)return false;
      if(marker===192||marker===194){
        if(size<8||width)return false;
        height=v.getUint16(i+3);width=v.getUint16(i+5);
      }else if(marker===218)scan=true;
      else if(![196,219,221,224,226,238].includes(marker))return false;
      i+=size;
    }
  }
  if(!finished||!width||!height||width*height>16000000||Math.max(width,height)>16384)return false;
  const image=new Image(),url=URL.createObjectURL(file);
  try{image.src=url;await image.decode();return true}
  catch{return false}
  finally{URL.revokeObjectURL(url)}
}

async function checkSingle(file,id){
  const head=new Uint8Array(await file.slice(0,96).arrayBuffer());
  if(id!==run)return true;
  if(!file.size)throw new Note(eoT('这是空文件，请重新选择。'));
  const format=embeddedType(head,file);
  if(format){await checkEmbedded(file,format,id);return true}
  const mime=mediaMime(head,file.name);
  if(!mime){
    if(!file.size)throw new Note(eoT('这是空文件，请重新选择。'));
    if(/\.(jpg|jpeg|png|heic|heif|dng|nef|mp4)$/i.test(file.name))throw new Note(eoT('文件内容与媒体格式不符。请检查下载是否完整。'));
    if(/\.sig$/i.test(file.name))throw new Note(eoT('你选了单独的签名文件。请先选原件，再展开下方选项添加签名。'));
    return false;
  }
  let code='engine';
  if((mime==='image/jpeg'||mime==='image/png')&&await plainPhoto(file,mime))code='empty';
  else if(run===id&&typeof Worker!=='undefined'&&typeof WebAssembly!=='undefined'&&typeof DecompressionStream!=='undefined'){
    res.textContent=window.EOMedia?eoT('正在检查内嵌签名…'):eoT('正在载入媒体验签组件，文件留在本机…');
    try{
      const engine=await mediaEngine();
      if(run!==id)return true;
      res.textContent=eoT('正在核对 C2PA 签名和文件内容…');
      code=await checkMedia(file,mime,engine);
    }catch(error){
      if(mime!=='image/jpeg'&&mime!=='image/png')throw error;
    }
  }
  if(run!==id)return true;
  const problems={
    other:eoT('内容与签名相符，但签名证书与风信子☨ 公布的媒体证书不匹配。'),
    empty:eoT('未找到内嵌的 C2PA 签名。请选签名后的原文件，截图、压缩和转码可能移除签名。'),
    remote:eoT('文件引用了外部凭证。请选择带内嵌签名的原件。'),
    changed:eoT('验签未通过 · 文件内容与签名记录不一致。请核对收到的原文件。'),
    invalid:eoT('验签未通过 · 签名或内容凭证未通过完整性检查。'),
    broken:eoT('无法读取媒体文件或内嵌凭证。请检查文件是否完整。'),
    engine:eoT('媒体组件无法启动。请用新版 Safari、Edge 或 Chrome 打开，或用桌面版验签。'),
    timeout:eoT('验签超时。请用桌面版检查这个文件。')
  };
  if(code!=='match'||mime==='image/jpeg'||mime==='image/png'){
    const reason=problems[code]||eoT('未能完成媒体验签。');
    if(mime!=='image/jpeg'&&mime!=='image/png')throw new Note(reason);
    await photoTrace(file,id,code,reason);
    return true;
  }
  res.style.color='var(--ok)';
  res.textContent=eoT('C2PA 验签通过 · 内容完整，已核对风信子☨ 的媒体证书。');
  signingDetails(res);
  return true;
}

let run = 0, downloadUrl;
function clearResult() {
  ++run;
  cancelTrace?.();cancelTrace=null;
  cancelMedia?.();
  cancelDoc?.();cancelMail?.();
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
  await loadPGP();
  const key = await openpgp.readKey({armoredKey: identity[0]});
  if (key.isPrivate() || key.getFingerprint().toUpperCase() !== F ||
      !key.getSubkeys().some(k => k.getFingerprint() === SIGN_FPR))
    throw new Note(eoT('公钥与登记的指纹不符。'));
  return key;
}
function readUtf8(bytes,original=false){
  let s;
  try{
    // A BOM inside the signed text is part of the original.
    s=new TextDecoder('utf-8',{fatal:true,ignoreBOM:original}).decode(bytes);
  }catch{throw new Note(original?eoT('对照文件无法按 UTF-8 读取，请选择签名时的文本原件。'):eoT('签名文本编码无效，请使用未经转存的签名副本。'))}
  if(s.includes('\0'))throw new Note(eoT('检测到二进制内容，请选择 UTF-8 文本原件和对应的签名。'));
  return s;
}
function checkArmored(raw,clear){
  const text=raw.replace(/\r\n/g,'\n');
  const header=clear?START_CLEAR:START_SIG;
  const tail='\n-----END PGP SIGNATURE-----';
  const end=text.indexOf(tail);
  if(!text.startsWith(header+'\n')||text.includes('\r')||end<0||
     !['','\n'].includes(text.slice(end+tail.length)))
    throw new Note(eoT('签名文件不完整，或含有签名以外的附加内容。请重新选择签名原件。'));
  if(clear){
    const marker='\n'+START_SIG+'\n';
    const begin=text.indexOf(marker);
    if(begin<0||begin>end||text.indexOf(marker,begin+1)!==-1||
       text.indexOf('\n'+START_CLEAR)!==-1)
      throw new Note(eoT('无法确认唯一的明文签名，请核对文件是否完整。'));
    const split=text.indexOf('\n\n');
    if(split===-1||split>=begin||split>8192||
       text.slice(0,split).split('\n').slice(1).some(s=>!/^Hash: [A-Za-z0-9 ,_-]+$/.test(s)))
      throw new Note(eoT('无法读取明文签名的标头。请选择完整的签名副本。'));
    // Do not let a second unescaped armor delimiter truncate a signed body.
    if(/\n-(?! )/.test(text.slice(split+1,begin)))
      throw new Note(eoT('明文签名的正文边界异常，请使用原始签名副本。'));
  }else if(text.indexOf('\n'+START_SIG)>=0)
    throw new Note(eoT('请提供单份分离签名。'));
  return text;
}
async function pgpSingle(first){
  const {type,file}=first;
  if(type==='key')throw new Note(eoT('请选择签名后的文件，不需要提供密钥。'));
  if(type==='unrecognized')throw new Note(eoT('签名格式无法识别。请确认文件已下载完整。'));
  if(type.startsWith('detached'))throw new Note(eoT('这份分离签名还需要原文件。点击「添加原文件」即可继续。'));
  if(!['packet','clear','armored'].includes(type))
    throw new Note(first.ext==='txt'?eoT('普通 TXT 未包含签名。请添加签名文件，或直接选择 .signed.asc。'):eoT('未识别到支持的内嵌签名。如果另有签名文件，请将它和原件一起选择。'));
  const bytes=new Uint8Array(await file.arrayBuffer());
  if(type==='clear'){
    const armored=checkArmored(readUtf8(bytes),true);
    const message=await openpgp.readCleartextMessage({cleartextMessage:armored,config:strict});
    if(message.signature.packets.length!==1)throw new Note(eoT('请提供只有一份签名的明文文件。'));
    return {message,clear:true};
  }
  const params=type==='armored'?{armoredMessage:readUtf8(bytes)}:{binaryMessage:bytes};
  return {message:await openpgp.readMessage({...params,config:strict}),clear:false};
}
async function twoFiles(file,sig,demo,text){
  if(!demo&&sig.size>MAX_SIG)throw new Note(eoT('请选择单份分离签名（上限 1 MiB）。'));
  const buf=demo?null:new Uint8Array(await sig.arrayBuffer());
  const params=demo?{armoredSignature:identity[1]}:
    (buf[0]===45||buf[0]===239)?{armoredSignature:checkArmored(readUtf8(buf),false)}:{binarySignature:buf};
  const signature=await openpgp.readSignature({...params,config:strict});
  if(signature.packets.length!==1||signature.packets[0].signatureType!==0)
    throw new Note(eoT('请选择单份二进制文档的分离签名。'));
  const data=demo?(text??new TextEncoder().encode(identity[3])):new Uint8Array(await file.arrayBuffer());
  return {message:await openpgp.createMessage({binary:data}),signature,clear:false};
}
function compareText(raw,verified){
  // GnuPG --clearsign uses one terminal line break as a separator. It may be
  // supplied by GPG or already present in the source. Preserve extra blank lines.
  const source=raw.replace(/\r\n/g,'\n');
  if(source.includes('\r'))throw new Note(eoT('对照文本包含单独的回车符，无法可靠比较。请使用原始 UTF-8 文件。'));
  const normal=source.replace(/\n$/,'').replace(/[ \t]+/g,(run,at,s)=>{
    const next=at+run.length;
    return next===s.length||s[next]==='\n'?'':run;
  });
  return {match:normal===verified,normal};
}
function showMismatch(original,signed){
  res.style.color='var(--wine)';res.replaceChildren();
  line(res,'strong','mismatch',eoT('原文件与已签正文不一致'));
  line(res,'span','kind',eoT('明文签名本身有效，但无法用它确认你选的这份原文件。'));
  let pos=0,row=1;
  while(pos<signed.length && pos<original.length && signed[pos]===original[pos]){
    if(signed[pos]==='\n')row++;
    pos++;
  }
  if(pos&&signed.charCodeAt(pos-1)>=0xd800&&signed.charCodeAt(pos-1)<=0xdbff)pos--;
  const proof=line(res,'details','proof','');
  line(proof,'summary','',eoT('查看首处差异 · 第 ')+row+eoT(' 行'));
  const items=line(proof,'div','delta','');
  for(const [title,text] of [[eoT('已签正文'),signed],[eoT('所选原件'),original]]){
    line(items,'b','',title);
    const at=pos===text.length?'':String.fromCodePoint(text.codePointAt(pos));
    const ctx=line(items,'bdi','',text.slice(Math.max(0,pos-8),pos).split('\n').pop());
    const label=({'\n':eoT('换行'),' ':eoT('空格'),'\t':eoT('制表符'),'\ufeff':'BOM','':eoT('文末')})[at]||
      (/[\p{C}\p{Z}]/u.test(at)?'U+'+at.codePointAt(0).toString(16).toUpperCase():at);
    line(ctx,'mark','',label);
    if(at!=='\n')ctx.append(text.slice(pos+at.length,pos+at.length+8).split('\n')[0]);
  }
}
function showOpenPGP(result,mode,comparison){
  const clear=mode==='clear'||mode==='clearPair';
  res.style.color='var(--ok)';res.replaceChildren();
  const what=mode==='demo'?eoT('身份声明'):clear?eoT('签署正文'):mode==='detachedPair'?eoT('原文件'):eoT('签名包内文件');
  line(res,'strong','verified',what+eoT('验签通过 · 风信子☨'));
  const detail=line(res,'details','proof','');
  line(detail,'summary','','OpenPGP · '+wording('签名子密钥','Signing subkey','署名副鍵'));
  line(detail,'code','',SIGN_FPR.toUpperCase().match(/.{4}/g).join(' '));
  signingDetails(detail,false);
  if(clear){
    if(comparison)line(res,'span','coverage',eoT('已对照原文件，正文一致。'));
    line(res,'span','kind',eoT('明文签名只核对正文。换行格式和行尾空格等可能不同。'));
  }
  if(clear||['packet','armored'].includes(mode)){
    const link=line(res,'a','',clear?eoT('保存已签正文 ↓'):eoT('提取已签文件 ↓'));
    link.download=clear?'verified.txt':'content.verified';
    downloadUrl=URL.createObjectURL(new Blob([result.data],{type:'application/octet-stream'}));
    link.href=downloadUrl;
  }
}
async function verify(demo){
  clearResult();
  const id=run;
  if(!demo&&!picking)return fail(eoT('请选择签名后的文件，或把原件和签名一起拖入。'));
  res.style.color='var(--muted)';
  res.textContent=eoT('正在验签…');
  let mode;
  try{
    const p=demo?{mode:'demo'}:await picking;
    if(id!==run)return;
    if(!p||p.error)throw new Note(p?.error||eoT('请重新选择文件。'));
    mode=p.mode;
    if(mode==='raw'&&p.first.ext==='eml')return await checkMail(p.first.file,id);
    if(mode.startsWith('detached')&&mode!=='detachedPair'||(mode==='raw'&&p.first.ext==='txt')){
      res.textContent=eoT('请点击上方的「')+$('#pairTitle').textContent+eoT('」继续。');return;
    }
    if(mode==='raw'&&await checkSingle(p.first.file,id))return;
    if(id!==run)return;
    try{await loadPGP()}catch{throw new Note(wording('验签组件未能加载，请重试。','Could not load the verifier. Try again.','検証機能を読み込めません。再試行してください。'))}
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
      throw new Note(eoT('签名与风信子☨ 公布的签名密钥不匹配，或含有多份签名。'));
    if(verified[0].status!=='fulfilled'||verified[0].value!==true)
      throw new Note(clear?eoT('明文签名验证失败，无法确认正文。请核对签名副本是否被修改。'):
        mode==='detachedPair'?eoT('分离签名验证失败，请确认原件与签名配套且内容未被改动。'):eoT('未能验证这份 OpenPGP 签名。'));
    const packet=(await result.signatures[0].signature).packets[0];
    if(packet.signatureType!==(clear?1:0))throw new Note(eoT('签名类型和文件格式不符。'));
    if(id!==run)return;
    let comparison;
    if(mode==='clearPair'){
      if(typeof result.data!=='string')throw new Note(eoT('未能提取已签正文，无法核对原文件。'));
      const raw=readUtf8(new Uint8Array(await p.other.file.arrayBuffer()),true);
      if(id!==run)return;
      comparison=compareText(raw,result.data);
      if(!comparison.match)return showMismatch(comparison.normal,result.data);
    }
    showOpenPGP(result,mode,comparison);
  }catch(e){
    if(id!==run)return;
    if(e instanceof Note)return fail(e.message);
    if(mode==='clearPair'||mode==='clear')return fail(eoT('未能验证明文签名，请核对签名文件是否完整、格式是否正确。'));
    if(mode==='detachedPair')return fail(eoT('无法读取分离签名或原文件，请核对所选文件。'));
    fail(eoT('文件读取或签名验证失败。请核对所选文件和系统时间。'));
  }
}

$('#go').onclick = () => verify(false);
$('#demo').onclick = () => { $('#reset').click(); verify(true); };
for(const el of document.querySelectorAll('.mailRecord time'))el.textContent=eoLocalTime(Date.parse(el.dateTime),16);
$('#mailDate').textContent=$('#mailDate').textContent.slice(0,10);
$('#mailExpiry').textContent=eoT('有效至 ')+$('#mailTo').textContent;
const photo83Title=eoLang==='zh'?'摄影专用 · 83':eoLang==='ja'?'写真専用 · 83':'Photography · 83';
for(const [name,file,fp,exp] of [...window.certs,[photo83Title,'Photo83-public.pem','9972A9408206831046436DF71BB3CD9AA7D158237D7357A51C6B7CC60C06DCB8','2199-12-30 23:59:59']]){

 const row=document.createElement('div');row.className='record';
 const title=document.createElement('span');title.textContent=file==='Photo83-public.pem'?name:eoLang==='zh'||!/[一-鿿]/.test(name)?name:(/media/i.test(file)?eoT('媒体'):/code.?sign/i.test(file)?eoT('程序'):/CA[.]/i.test(file)?'CA':eoT('文档'));
 const link=document.createElement('a');link.download=file;link.href=file;link.textContent=eoT('证书 ↓');
 const more=document.createElement('details'),caption=document.createElement('summary'),code=document.createElement('code');
 caption.textContent=eoT('有效至 ')+eoLocalTime(Date.parse(exp.replace(' ','T')+'Z'),exp.length)+'  ·  SHA-256';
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
 state('wait','M11 16h10',eoT('验签中'),eoT('正在核对声明全文…'));
 try{
  const key=await publicKey(),quote='我以「风信子☨」署名';
  if(!identity[3].includes(quote)||!await checkExcerpt(key,sampleBytes))throw Error();
  if(next && await checkExcerpt(key,utf8.encode(identity[3].replace(quote,'我以「风信籽☨」署名'))))throw Error();
  flipped=next;
  $('#glyph').textContent=next?'籽':'子';
  $('#version').textContent=next?eoT('改后全文'):eoT('原文');
  btn.textContent=next?eoT('还原原文'):eoT('改一个字');
  if(next)state('fail','M11 11l10 10M21 11 11 21',eoT('不匹配'),eoT('「子」换成了「籽」，原签名就对不上了。'));
  else state('pass','M9 16l5 5 9-10',eoT('匹配'),eoT('验签通过。声明全文和我签名时一致。'));
 }catch{state('wait','M11 16h10',eoT('未完成'),eoT('暂时无法验证示例，请刷新后重试。'))}
 finally{btn.disabled=false}
}
$('#flip').onclick=()=>flip(!flipped);
function initDemo(){if(!$('#about').hidden&&!$('#paper').dataset.state)flip(false)}
window.addEventListener('hashchange',initDemo);
initDemo();

;
;(()=>{
'use strict';
// Pinned 9C and 83 public keys. IDs alone do not authorize a record.
const spki='MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE/t5POWiD/GU3tvFJErRZ03p+MLD0Uo85C2oA5VX4AHuT/bUf747byowd7kL1sBQ+NKPrs+1j4hxTtFahXnZYwnWKiongqq5/J+IgaWHdAd4dylYdl3YkZi5BWhd20+Ol';
const validCode=x=>typeof x==='string'&&/^[A-F0-9]{14}$/.test(x);
const validHash=x=>typeof x==='string'&&/^[A-F0-9]{64}$/.test(x);
const hex=b=>Array.from(b,v=>v.toString(16).padStart(2,'0')).join('').toUpperCase();
const un64=s=>Uint8Array.from(atob(s),ch=>ch.charCodeAt(0));
function need(ok,msg=eoT('公开名录格式异常，无法核对作品。')){if(!ok)throw new Error(msg)}
function shape(r){
  need(r&&Object.keys(r).sort().join(',')==='code,phash,sha256,signature'&&validCode(r.code)&&
       validHash(r.phash)&&validHash(r.sha256)&&typeof r.signature==='string'&&/^[A-Za-z0-9+/]{128}$/.test(r.signature));
}
async function verify(r){
  shape(r);
  const data=new TextEncoder().encode(['EndsOculus PhotoRecord/1',r.code,r.sha256,r.phash,''].join('\n'));
  need(globalThis.crypto?.subtle,eoT('浏览器无法验证作品签名，请在 HTTPS 页面或新版浏览器中重试。'));
  const signature=un64(r.signature);
  for(const encoded of [spki,'MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEejszQRlFckPP53ZX7kD1KIwxRZY2fy2X3B3GJtcrC/EbRKYCUkIS6PKyjKYMSsFIKFgxC3uXVmgLMJ1NzajJiFPTu5BCnPsEF/f0zhtrFo9ZJZ+xDcVF9DbRM61sJc4I']){
    const pub=await crypto.subtle.importKey('spki',un64(encoded),{name:'ECDSA',namedCurve:'P-384'},false,['verify']);
    if(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-384'},pub,signature,data))return encoded===spki?'9C':'83';
  }
  throw new Error('EO_RECORD_SIGNATURE_INVALID');
}
function dimensions(w,h){
  need(Number.isInteger(w)&&Number.isInteger(h)&&w>=64&&h>=64&&w<=16384&&h<=16384&&w*h<=48000000,
       eoT('图片尺寸超出网页对照范围。'));
}
// Box average over 64x64 cells, rounding each horizontal pass first, just as
// Pillow does. Each strip is read separately for mobile canvas memory limits.
function box(w,h,readStrip,alpha){
  dimensions(w,h);
  // Pillow's 8-bit BOX filter rounds its coefficients to 22 fixed-point bits.
  const factors=Array.from({length:257},(_,n)=>n?Math.round(4194304/n):0);
  const average=(total,n)=>(total*factors[n]+2097152)>>>22;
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
          totals[3*i]+=average(r,n);totals[3*i+1]+=average(g,n);totals[3*i+2]+=average(b,n);
        }
      }
    }
    for(let col=0;col<192;col++)rgb[j*192+col]=average(totals[col],hi-lo);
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
  need(jpg||[137,80,78,71,13,10,26,10].every((v,i)=>v===bytes[i]),eoT('仅支持 JPG 和 PNG 图片。'));
  const blob=new Blob([bytes],{type:jpg?'image/jpeg':'image/png'});
  let image,canvas;
  try{
    image=await createImageBitmap(blob,{imageOrientation:'from-image',colorSpaceConversion:'none'});
    const w=image.width,h=image.height;dimensions(w,h);
    canvas=document.createElement('canvas');
    canvas.width=w;canvas.height=Math.min(h,96);
    const ctx=canvas.getContext('2d',{willReadFrequently:true,alpha:false});
    need(ctx,eoT('无法取得用于作品对照的画布。'));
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
// EO-DCT1. The first 224 bits are the DCT signs. The last 32 encode
// mean RGB, one texture bit and the aspect ratio, so only report fullDistance
// as a diagnostic. Keep thresholds aligned with photo_records.compare_phash.
function eoCompare(a,b){
  if(![a,b].every(v=>typeof v==='string'&&/^[0-9A-Fa-f]{64}$/.test(v)))throw new Error('EO_PHASH_INVALID');
  const bytes=s=>Uint8Array.from(s.match(/../g),v=>parseInt(v,16)),x=bytes(a),y=bytes(b);
  let distance=0,fullDistance=0;
  for(let i=0;i<32;i++){
    for(let n=x[i]^y[i];n;n&=n-1)fullDistance++;
    if(i===27)distance=fullDistance;
  }
  const aspect=Math.abs(x[31]-y[31]);
  const shades=Math.max(...[28,29,30].map(i=>Math.abs((x[i]&254)-(y[i]&254))));
  const strong=Boolean(x[28]&y[28]&1);
  let status='uncertain';
  if(aspect>5||shades>48||(strong&&distance>56))status='different';
  else if(strong&&distance<=32&&shades<=24&&aspect<=2)status='similar';
  return {status,distance,fullDistance,aspect,shades,strong};
}
async function lookup(code,bytes,index,imageData,sha){
  need(code===null||validCode(code),eoT('未读到完整的作品编号。'));
  need(bytes instanceof Uint8Array&&bytes.length&&bytes.length<=64*1024*1024,eoT('图片超过网页核对范围。'));
  need(index&&Object.keys(index).sort().join(',')==='records,version'&&index.version===1&&
       Array.isArray(index.records)&&index.records.length<=10000);
  const seen=new Set();
  let item;
  for(const rec of index.records){
    shape(rec);need(!seen.has(rec.code));seen.add(rec.code);
    if(code===null?rec.sha256===sha:rec.code===code){
      need(!item);item={...rec};
    }
  }
  if(!item)return {code,status:'unknown'};
  const slot=await verify(item);
  const common={item,code:item.code,slot};
  if(item.sha256===sha)return {...common,status:'exact'};
  try{
    const fp=await fingerprint(bytes,imageData);
    return {...common,...eoCompare(fp,item.phash)};
  }catch{return {...common,status:'unreadable'}}
}
// Direct callers always compute the actual file digest.
window.EORecords=Object.freeze({lookup:async(code,bytes,index,imageData)=>
  lookup(code,bytes,index,imageData,(await photoDigest(bytes)).toUpperCase()),
  forFile:async(bytes,index)=>{
    const sha=(await photoDigest(bytes)).toUpperCase();
    return {exact:await lookup(null,bytes,index,null,sha),byCode:code=>lookup(code,bytes,index,null,sha)};
  }});

})();


const mailFingerprint="9C0FA28F287479A346C38A68B6B9FC887936559368C9EE2D32655D7661CFBE79";
const badge=$('#mailBadge'),card=$('#mailCard');
badge.onclick=()=>{card.hidden=!card.hidden;badge.setAttribute('aria-expanded',String(!card.hidden))};
badge.parentNode.addEventListener('keydown',e=>{if(e.key==='Escape'){card.hidden=true;badge.setAttribute('aria-expanded','false');badge.focus()}});
let cancelMail;
async function checkMail(file,id){
 const sayMail=(zh,en,ja)=>wording(zh,en,ja);
 const result=await new Promise(resolve=>{
  let w,t,closed=false;
  const stop=r=>{if(closed)return;closed=true;clearTimeout(t);w?.terminate();cancelMail=null;resolve(r)};
  cancelMail=()=>stop('cancel');
  try{
   w=new Worker('mail-v23.js');
   w.onmessage=e=>stop(e.data);
   w.onerror=w.onmessageerror=()=>stop('error');
   t=setTimeout(()=>stop('error'),30000);
   file.arrayBuffer().then(b=>{if(!closed)w.postMessage(b,[b])}).catch(()=>stop('error'));
  }catch{stop('error')}
 });
 if(id!==run)return;
 if(result!=='ok'){
   const labels={
    date:['请检查证书有效期和设备时间。','Check the certificate dates and device clock.','証明書の有効期間と端末の日時をご確認ください。'],
    unsigned:['未找到 S/MIME 签名。','No S/MIME signature found.','S/MIME 署名が見つかりません。'],
    format:['请选择从邮箱下载的原始 .eml 文件。','Choose the original .eml downloaded from your mailbox.','メールボックスからダウンロードした元の .eml を選択してください。'],
    error:['邮件读取失败，请刷新重试。','Could not read the email. Reload and try again.','メールを読み込めません。再読み込みしてください。'],
    chain:['证书链验证失败。','Certificate chain verification failed.','証明書チェーンを確認できません。']};
   return fail(sayMail(...(labels[result]||['邮件内容或签名与公开证书不匹配。','The content or signature does not match the published certificate.','メールの内容または署名が公開証明書と一致しません。'])));
 }
 res.style.color='var(--ok)';res.replaceChildren();
 line(res,'strong','verified',sayMail('邮件签名通过','Email signature verified','メール署名を確認しました'));
 line(res,'span','coverage','风信子☨ · EndsOculus@icloud.com');
 line(res,'span','coverage',sayMail('签名覆盖的内容完整 · 证书链验证通过','Signed content intact · Certificate chain verified','署名対象の内容と証明書チェーンを確認しました'));
 const more=line(res,'details','mailChain','');
 line(more,'summary','',sayMail('查看证书链','View certificate chain','証明書チェーンを見る'));
 for(const x of ['EndsOculus@icloud.com','SSL.com Client Certificate Intermediate CA RSA R2','SSL.com Root Certification Authority RSA'])line(more,'div','',x);
 line(more,'code','',mailFingerprint.match(/.{4}/g).join(' '));
 signingDetails(more);
}

;
// Portable OTS v1 subset used by this catalog. Process local bytes only.
// A pending URI is a label, never a request target.
async function eoReadOTS(der,proof,signal){
  function require(ok){if(!ok)throw Error('OTS')}
  const hex=bytes=>Array.from(bytes,v=>v.toString(16).padStart(2,'0')).join('');
  require(proof instanceof Uint8Array&&proof.length<=65536&&der instanceof Uint8Array&&der.length>0&&der.length<=65536);
  function reader(bytes){
    let pos=0;
    function take(n){
      require(pos+n<=bytes.length);
      const data=bytes.subarray(pos,pos+n);pos+=n;return data;
    }
    function one(){return take(1)[0]}
    function number(max){
      let v=0;
      for(let m=1;m<=0x10000000;m*=128){
        const x=one();v+=(x&127)*m;
        require(v<=max);
        if(x<128){require(x||m===1);return v}
      }
      throw Error('OTS length');
    }
    function block(max){return take(number(max))}
    function done(){require(pos===bytes.length)}
    return {take,one,number,block,done};
  }
  const r=reader(proof);
  require(hex(r.take(33))==='004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e892940108');
  const digest=r.take(32);
  require(hex(digest)===await photoDigest(der));
  const pending=['https://alice.btc.calendar.opentimestamps.org','https://bob.btc.calendar.opentimestamps.org',
    'https://finney.calendar.eternitywall.com','https://ots.btc.catallaxy.com','https://btc.calendar.catallaxy.com'];
  const anchors=new Map();
  let leaves=0,ops=0;
  async function visit(input,depth){
    let more;
    const seen=new Set(),attestations=new Set();
    do{
      require(!signal?.aborted&&depth<=128);
      let tag=r.one();more=tag===255;
      if(more)tag=r.one();
      if(tag===0){
        require(++leaves<=8);
        const type=hex(r.take(8)),body=r.block(8192),att=reader(body);
        const label=hex(input)+'/'+type+'/'+hex(body);
        require(!attestations.has(label));attestations.add(label);
        if(type==='0588960d73d71901'){
          const height=att.number(4294967295);
          require(height>0&&input.length===32);
          const root=hex(input.slice().reverse());
          require(!anchors.has(height)||anchors.get(height)===root);
          anchors.set(height,root);
        }else{
          require(type==='83dfe30d2ef90c8e'&&input.length>=16&&input.length<=128);
          const url=att.block(1000);
          require(pending.includes(String.fromCharCode(...url)));
        }
        att.done();
      }else{
        require(++ops<=1024&&(tag===8||tag===240||tag===241));
        const arg=tag===8?null:r.block(4096);
        if(arg)require(arg.length>0&&arg.length+input.length<=4096);
        const key=tag+'/'+(arg?hex(arg):'');
        require(!seen.has(key));seen.add(key);
        let output;
        if(!arg)output=new Uint8Array(await crypto.subtle.digest('SHA-256',input));
        else{
          output=new Uint8Array(input.length+arg.length);
          const [first,second]=tag===240?[input,arg]:[arg,input];
          output.set(first);output.set(second,first.length);
        }
        await visit(output,depth+1);
      }
    }while(more);
  }
  await visit(digest,0);r.done();require(leaves>0);
  if(!anchors.size)return {state:'pending'};
  const height=Math.min(...anchors.keys());
  return {state:'anchored',height,root:anchors.get(height)};
}

// Query public mainnet heights and block IDs only. Check both raw headers,
// double-SHA256, proof of work and the merkle commitment independently.
async function eoBlockHeader(height,expected,signal){
  const hex=bytes=>Array.from(bytes,v=>v.toString(16).padStart(2,'0')).join('');
  const hash=async b=>new Uint8Array(await crypto.subtle.digest('SHA-256',b));
  if(!Number.isInteger(height)||height<1||height>4294967295)throw Error('height');
  async function provider(base){
    async function read(path,length){
      const res=await fetch(base+path,{signal,credentials:'omit',cache:'no-store',mode:'cors',redirect:'error',referrerPolicy:'no-referrer'});
      if(!res.ok||!res.body||Number(res.headers.get('content-length'))>length+4)throw Error('service');
      const reader=res.body.getReader();
      let text='';
      try{
        while(true){
          const {done,value}=await reader.read();
          if(done)break;
          if(text.length+value.length>length+4){await reader.cancel();throw Error('size')}
          text+=String.fromCharCode(...value);
        }
      }finally{reader.releaseLock()}
      text=text.trim();
      if(text.length!==length||!/^[a-f0-9]+$/i.test(text))throw Error('header');
      return text.toLowerCase();
    }
    const id=await read('/block-height/'+height,64);
    const raw=await read('/block/'+id+'/header',160);
    const data=Uint8Array.from(raw.match(/../g),v=>parseInt(v,16));
    const view=new DataView(data.buffer),bits=view.getUint32(72,true);
    const scale=bits>>>24,mantissa=bits&0x7fffff;
    if((bits&0x800000)||!mantissa||scale<1||scale>29)throw Error('target');
    const target=BigInt(mantissa)<<BigInt((scale-3)*8);
    if(!target||target>(65535n<<208n))throw Error('target');
    let size=Math.ceil(target.toString(2).length/8);
    let compact=Number(target>>BigInt((size-3)*8));
    if(compact&0x800000){compact>>>=8;size++}
    if(bits!==((size<<24)|compact)||BigInt('0x'+id)>target||hex((await hash(await hash(data))).reverse())!==id)throw Error('header');
    return {id,raw,time:view.getUint32(68,true),root:hex(data.slice(36,68).reverse())};
  }
  const [a,b]=await Promise.all(['https://blockstream.info/api','https://mempool.space/api'].map(provider));
  if(a.raw!==b.raw||a.id!==b.id)return {state:'conflict'};
  if(a.root!==expected)return {state:'invalid'};
  return {state:'confirmed',hash:a.id,time:a.time};
}

async function eoChain(parentElement,der,signal,key,manifest){
  if(signal?.aborted)return;
  const w=wording,wrap=parentElement.classList.contains('eoChain')?parentElement:line(parentElement,'div','eoChain','');
  const status=line(wrap,'span','coverage','OpenTimestamps · '+w('核对中…','Checking…','検証中…'));
  const detail=line(wrap,'details','proof eoCompare','');
  line(detail,'summary','',w('下载与独立核验','Download and verify','ダウンロードと個別検証'));
  const downloads=line(detail,'div','coverage','');
  const name='timestamp-'+key.slice(0,12)+'.tsr';
  function download(filename,bytes){
    const button=line(downloads,'button','signDetails',filename.endsWith('.ots')?'↓ .ots':'↓ .tsr');
    button.type='button';button.title=filename;
    button.addEventListener('click',()=>{
      const a=document.createElement('a');
      a.href=URL.createObjectURL(new Blob([bytes],{type:'application/octet-stream'}));
      a.download=filename;document.body.appendChild(a);a.click();a.remove();
      setTimeout(()=>URL.revokeObjectURL(a.href),30000);
    });
  }
  download(name,der);
  const info=t=>line(detail,'span','coverage',t);
  const captions={
    missing:w('尚未公开链上凭证','No blockchain proof published yet','ブロックチェーン証明は未公開です'),
    anchored:w('已取得区块凭证','Block proof available','ブロック証明を取得済み'),
    checking:w('正在核对区块…','Checking the block…','ブロックを照合中…'),
    pending:w('网站目前仅有日历回执，待更新区块凭证','Calendar receipt published · Block proof not yet on this site','公開済みのカレンダー受領証のみ。ブロック証明は未掲載です'),
    unavailable:w('暂时无法核对区块','Block check unavailable','現在ブロックを確認できません'),
    offline:w('暂时无法读取凭证','Proof unavailable','現在証明を取得できません'),
    conflict:w('区块来源返回的结果不同','Block sources disagree','ブロック情報が一致しません'),
    invalid:w('凭证核验失败','Proof verification failed','証明の検証に失敗しました'),
    confirmed:w('区块链存证已确认','Blockchain proof confirmed','ブロックチェーン証明を確認済み')
  };
  function show(state,suffix=''){
    if(!wrap.isConnected)return;
    wrap.dataset.chain=state;
    status.textContent='OpenTimestamps · '+captions[state]+suffix;
  }
  const controller=new AbortController(),cancel=()=>controller.abort(),timer=setTimeout(cancel,12000);
  signal?.addEventListener('abort',cancel,{once:true});
  let error='invalid';
  try{
    const path='gallery-ots.json';
    const hits=readUtf8(manifest).split(/\r?\n/).filter(s=>s.endsWith('  '+path));
    if(!hits.length)return show('missing');
    if(hits.length!==1||!/^[0-9a-f]{64}$/.test(key))return show('invalid');
    error='offline';
    const bytes=await photoResource(path,94000000,controller.signal);
    error='invalid';
    if(hits[0]!==await photoDigest(bytes)+'  '+path)return show('invalid');
    const db=JSON.parse(readUtf8(bytes));
    if(db?.version!==1||!db.records||typeof db.records!=='object'||Array.isArray(db.records))return show('invalid');
    if(!Object.hasOwn(db.records,key))return show('missing');
    const encoded=db.records[key];
    if(typeof encoded!=='string'||!encoded.length||encoded.length>87384)return show('invalid');
    const binary=atob(encoded);
    if(btoa(binary)!==encoded)return show('invalid');
    const proof=Uint8Array.from(binary,c=>c.charCodeAt(0));
    const anchor=await eoReadOTS(der,proof,controller.signal);
    if(signal?.aborted)return;
    download(name+'.ots',proof);
    if(anchor.state==='anchored')eoBlockUI(wrap,detail,anchor,show);
    info(w('将两份文件放在同一目录，用已同步的 Bitcoin Core 和 OpenTimestamps 客户端运行下方命令。',
      'Save both files together. Run this command with the OpenTimestamps client and a synced Bitcoin Core node.',
      '両方を同じフォルダに保存し、同期済みの Bitcoin Core と OpenTimestamps クライアントで次のコマンドを実行します。'));
    line(detail,'code','photo-id','ots verify '+name+'.ots');
    show(anchor.state,anchor.state==='anchored'?' #'+anchor.height:'');
  }catch{if(!signal?.aborted)show(controller.signal.aborted?'offline':error)}
  finally{clearTimeout(timer);cancel();signal?.removeEventListener('abort',cancel)}
}

// Local verification ends before this opt-in network step. The initial operation's
// abort controller expires when its caller finishes rendering the local result.
function eoBlockUI(wrap,detail,{height,root},show){
  const w=wording,area=line(wrap,'div','eoBlock','');
  wrap.insertBefore(area,detail);
  line(area,'span','coverage',w('仅在点击核对时向 Blockstream 和 mempool.space 查询区块高度与哈希，可能关联同一区块内的记录。',
    'Checking sends the block height and hash to Blockstream and mempool.space. They can link records in that block.',
    '照合するとブロック高とハッシュが Blockstream と mempool.space に送られ、同じブロックの記録を関連付けられます。'));
  const check=line(area,'button','signDetails',w('核对区块','Check block','ブロックを照合'));
  check.type='button';
  check.addEventListener('click',async()=>{
    if(!wrap.isConnected||check.disabled)return;
    const controller=new AbortController(),cancel=()=>controller.abort(),timer=setTimeout(cancel,12000);
    const observer=new MutationObserver(()=>{if(!wrap.isConnected)cancel()});
    observer.observe(document.documentElement,{childList:true,subtree:true});
    const suffix=' #'+height;
    check.disabled=true;show('checking',suffix);
    try{
      const data=await eoBlockHeader(height,root,controller.signal);
      if(!wrap.isConnected)return;
      if(data.state!=='confirmed'){show(data.state,suffix);return}
      show('confirmed',suffix);
      check.remove();
      line(area,'span','coverage',w('区块头时间','Block header time','ブロックヘッダー時刻')+' · '+photoDate(data.time*1000));
      const hash=line(area,'code','photo-id',data.hash);
      const copy=line(area,'button','signDetails',w('复制区块哈希','Copy block hash','ブロックハッシュをコピー'));
      copy.type='button';
      copy.addEventListener('click',async()=>{
        try{
          await navigator.clipboard.writeText(data.hash);
          copy.textContent=w('已复制','Copied','コピーしました');
        }catch{
          const selection=window.getSelection(),range=document.createRange();
          range.selectNodeContents(hash);selection.removeAllRanges();selection.addRange(range);
          copy.textContent=w('已选中，请复制','Selected · Copy manually','選択済み。コピーしてください');
        }
      });
    }catch{show('unavailable',suffix)}
    finally{
      observer.disconnect();clearTimeout(timer);cancel();
      if(check.isConnected){
        check.disabled=false;
        check.textContent=w('重新核对区块','Check again','再照合');
      }
    }
  });
}
