const EOmail = (() => {
  'use strict'
  const PRIMARY = '98A1FD328BFFCD3B8F4E33A9F5D1E1C5B60F842B'
  const SIGNING = '72847CA0BFBC0BC5C8A0C3DB54B69557FCC7FA4D'
  const ENCRYPTION = '5D4AF6358E70F2E11BC8C85D3C8C86CC51D8A731'
  const MAX = 16*1024*1024, COPY = 128*1024, LIMIT = MAX+2*COPY
  const magic = 'EndsOculus-Message/1\n'
  const utf8 = new TextEncoder()
  const keyLabel = 'EndsOculus-Reply-Key/1'
  const keyHeader = utf8.encode(keyLabel+'\nPRIVATE - DO NOT SHARE\n')
  const lifetime = 30*86400
  const digest = async bytes => new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))
  const now = () => Math.floor(Date.now()/1000)
  const config = {ignoreMalformedPackets:false,ignoreUnsupportedPackets:false,allowUnauthenticatedMessages:false,
                  allowUnauthenticatedStream:false,maxDecompressedMessageSize:LIMIT}
  const check = (ok, reason='invalid') => { if (!ok) throw Error(reason) }
  const hex = data => Array.from(data,b=>b.toString(16).padStart(2,'0')).join('').toUpperCase()
  async function ready() {
    await loadPGP()
    check(window.isSecureContext && window.crypto?.subtle && window.openpgp,'crypto')
  }
  function encode(bytes) {
    let s = ''
    for (let i=0; i<bytes.length; i+=8192) s += String.fromCharCode(...bytes.subarray(i,i+8192))
    return btoa(s).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
  }
  function copyText(bytes) {
    return bytes.length<=COPY ? 'EOM1.'+encode(bytes) : ''
  }
  function decode(text) {
    text=text.trim()
    check(text.length<=180000 && /^EOM1\.[A-Za-z0-9_-]+$/.test(text))
    const bin=atob(text.slice(5).replaceAll('-','+').replaceAll('_','/'))
    const bytes=Uint8Array.from(bin,c=>c.charCodeAt(0))
    check(copyText(bytes)===text)
    return bytes
  }
  function validate(text,name) {
    check(typeof text==='string' && (text.trim() || name!==null),'empty')
    check(utf8.encode(text).length<=16384,'size')
    check(!/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069\p{Cs}]/u.test(text))
    if (name!==null) {
      check(typeof name==='string' && name && name.trim()===name && !name.endsWith('.') && utf8.encode(name).length<=200 &&
            !/[<>:"/\\|?*\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(name) &&
            !/^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]) *(?:\.|$)/i.test(name),'file')
    }
  }
  async function read(file,limit) {
    check(file instanceof File,'file')
    check(file.size<=limit,'size')
    try {
      const bytes=new Uint8Array(await file.arrayBuffer())
      check(bytes.length===file.size,'file')
      return bytes
    } catch { throw Error('file') }
  }
  let pinned
  async function owner() {
    if (!pinned) {
      const key=await openpgp.readKey({armoredKey:window.identity?.[0],config})
      check(!key.isPrivate() && key.getFingerprint().toUpperCase()===PRIMARY,'key')
      for (const fpr of [SIGNING,ENCRYPTION]) {
        const matches=key.getSubkeys().filter(k=>k.getKeyID().toHex().toUpperCase()===fpr.slice(-16))
        check(matches.length===1 && matches[0].getFingerprint().toUpperCase()===fpr,'key')
      }
      pinned=key
    }
    return pinned
  }
  async function encrypt(text,file) {
    await ready()
    const name=file?.name ?? null
    check(!/\.eoreply$/i.test(name) && !text.includes(keyLabel),'privateFile')
    validate(text,name)
    const content=file ? await read(file,MAX) : new Uint8Array()
    check(!keyHeader.every((b,i)=>content[i]===b),'privateFile')
    const key=await owner()
    const sub=await key.getEncryptionKey()
    check(sub.getFingerprint().toUpperCase()===ENCRYPTION,'key')
    const {privateKey}=await openpgp.generateKey({type:'ecc',curve:'curve25519Legacy',format:'object',
      userIDs:[{name:'EndsOculus Guest'}],keyExpirationTime:lifetime})
    const {token,expires,fingerprint}=await replyInfo(privateKey)
    const meta={file:name,reply:token,sender:'guest',size:content.length,text,time:now(),to:ENCRYPTION}
    const header=utf8.encode(magic+JSON.stringify(meta)+'\n')
    const binary=new Uint8Array(header.length+content.length)
    binary.set(header)
    binary.set(content,header.length)
    const message=await openpgp.createMessage({binary})
    const encrypted=await openpgp.encrypt({message,encryptionKeys:key,encryptionKeyIDs:sub.getKeyID(),format:'binary',
      config:{...config,aeadProtect:false,preferredCompressionAlgorithm:openpgp.enums.compression.uncompressed}})
    check(encrypted.length<=LIMIT && hex(encrypted.slice(3,11))===ENCRYPTION.slice(-16),'key')
    const secret=privateKey.write()
    const keyFile=new Uint8Array(keyHeader.length+secret.length+32)
    keyFile.set(keyHeader)
    keyFile.set(secret,keyHeader.length)
    keyFile.set(await digest(secret),keyHeader.length+secret.length)
    secret.fill(0)
    return {bytes:encrypted,keyFile,fingerprint,expires}
  }
  async function replyInfo(privateKey) {
    const pub=privateKey.toPublic()
    const expires=pub.getCreationTime().getTime()/1000+lifetime
    check(pub.getSubkeys().length===1 && pub.getUserIDs().join()==='EndsOculus Guest' &&
          (await pub.getExpirationTime()).getTime()/1000===expires,'replyKey')
    const token='EOK2.'+expires+'.'+encode(pub.write())
    return {token,expires,fingerprint:hex(await digest(utf8.encode(token)))}
  }
  async function loadKey(file) {
    try {
      const bytes=await read(file,8192)
      check(bytes.length>300 && keyHeader.every((b,i)=>bytes[i]===b))
      const binaryKey=bytes.slice(keyHeader.length,-32)
      check((await digest(binaryKey)).every((b,i)=>b===bytes[bytes.length-32+i]))
      const privateKey=await openpgp.readPrivateKey({binaryKey,config})
      check(privateKey.isDecrypted())
      await privateKey.validate(config)
      return {...await replyInfo(privateKey),privateKey}
    } catch { throw Error('replyKey') }
  }
  function unpack(bytes,key) {
    const end=bytes.indexOf(10,magic.length)
    check(end>magic.length && end<COPY && bytes.length<=end+1+MAX)
    const line=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes.subarray(0,end))
    check(line.startsWith(magic))
    const {file,sender,size,text,time,to}=JSON.parse(line.slice(magic.length))
    check(line===magic+JSON.stringify({file,sender,size,text,time,to}))
    check(sender==='owner' && to===key.fingerprint && Number.isSafeInteger(time) &&
          time>=key.expires-lifetime-120 && time<key.expires && time<=now()+300)
    const data=bytes.slice(end+1)
    check(size===data.length && (file!==null || size===0))
    validate(text,file)
    const name=file && !/\.(pdf|txt|md|png|jpg|jpeg|gif|webp|mp4|mp3|wav|zip|docx|xlsx|pptx|bin)$/i.test(file) ? file+'.bin' : file
    return {text,name,data,time}
  }
  async function decrypt(file,input) {
    await ready()
    const key=await loadKey(file)
    const raw=typeof input==='string' ? decode(input) : await read(input,LIMIT)
    const message=await openpgp.readMessage({binaryMessage:raw,config})
    const ids=message.getEncryptionKeyIDs()
    check(ids.length===1 && message.packets.length===2)
    check(ids[0].toHex()===key.privateKey.getSubkeys()[0].getKeyID().toHex(),'mismatch')
    const identity=await owner()
    const result=await openpgp.decrypt({message,decryptionKeys:key.privateKey,verificationKeys:identity,
      format:'binary',expectSigned:true,config})
    try {
      check(result.signatures.length===1)
      const sig=result.signatures[0]
      check(await sig.verified)
      const signer=await identity.getSigningKey(sig.keyID)
      check(signer.getFingerprint().toUpperCase()===SIGNING)
      const {packets}=await sig.signature
      check(packets.length===1 && packets[0].signatureType===0 && [8,9,10].includes(packets[0].hashAlgorithm))
      if (packets[0].issuerFingerprint) check(hex(packets[0].issuerFingerprint)===SIGNING)
    } catch { throw Error('signature') }
    return unpack(result.data,key)
  }
  return Object.freeze({encrypt,copyText,decrypt})
})()

;(() => {
'use strict'
const $ = id => document.getElementById(id)
const words = {
  title:['加密通信','Secure mail','暗号化メール'],
  auto:['自动','Auto','自動'],system:['跟随系统','System','システム'],
  dark:['深色','Dark','ダーク'],light:['浅色','Light','ライト'],
  back:['回到署名页','Back to profile','プロフィールへ'],
  send:['给风信子写信','Write to 风信子','风信子に送る'],
  receive:['接收加密回复','Receive a reply','返信を受け取る'],
  intro:['每封信各有一把回信钥匙。自己留好钥匙，通过邮件或 QQ 只发送密文。','Each message gets its own reply key. Keep the key private. Send only the encrypted message to 风信子 by email or QQ.','メールごとに専用の返信用の鍵を作成します。鍵は自分で保管し、暗号文だけをメールや QQ で风信子に送ってください。'],
  message:['正文','Message','本文'],
  messageHint:['写下想说的话，或只添加一个附件','Write a message or just attach a file','本文を入力するか、ファイルを 1 つ添付してください'],
  attach:['添加附件','Attach a file','ファイルを添付'],
  limit:['一个文件，最大 16 MiB','One file, up to 16 MiB','1 ファイル、最大 16 MiB'],
  remove:['移除','Remove','取り消す'],
  encrypt:['生成密文','Encrypt','暗号化'],
  clear:['清空','Clear','クリア'],
  encrypting:['正在本机加密…','Encrypting on this device…','この端末で暗号化しています…'],
  ready:['加密完成。先下载钥匙，再发送密文。每次重新加密都会生成新钥匙。','Encrypted. Save the key before sending. Encrypting again creates a different key.','暗号化しました。送信前に鍵を保存してください。暗号化するたびに新しい鍵が作成されます。'],
  keep:['保存回信钥匙，仅限自己使用','Keep the reply key private','返信用の鍵は自分だけで保管'],
  risk:['谁有钥匙和对应的回信，谁就能读。请勿把 .eoreply 发给任何人。钥匙丢失后无法找回。','Anyone with the key and the matching reply can read it. Never send the .eoreply file to anyone. Lost keys cannot be recovered.','鍵と対応する返信があれば誰でも読めます。.eoreply は誰にも送らないでください。紛失した鍵は復元できません。'],
  saveKey:['下载回信钥匙','Download reply key','返信用の鍵を保存'],
  again:['重新下载同一把钥匙','Download the same key again','同じ鍵をもう一度保存'],
  checkSave:['请检查下载记录，确认 .eoreply 已保存再发送密文。发完即可关闭网页。','Check your downloads for the .eoreply file before sending the ciphertext. You can close this page once you have sent it.','ダウンロード履歴で .eoreply の保存を確認してから暗号文を送ってください。送信後はページを閉じても大丈夫です。'],
  deliver:['只发送密文','Send only the encrypted message','暗号文だけを送る'],
  large:['密文较长，只发送下载的 .pgp 文件。绝不要发送 .eoreply 钥匙。','This message is too long to copy. Send only the .pgp file. Never share the .eoreply key.','暗号文が長いため、.pgp ファイルだけを送ってください。.eoreply の鍵は絶対に送らないでください。'],
  cipher:['待发送的密文','Ciphertext to send','送信用の暗号文'],
  copyCipher:['复制密文','Copy ciphertext','暗号文をコピー'],
  saveCipher:['下载 .pgp','Download .pgp','.pgp を保存'],
  onlyCipher:['把下面的密文或 .pgp 文件发给风信子，勿发送钥匙、原文或原始附件。','Send the ciphertext below or the .pgp file to 风信子. Leave out your key, original message and file.','下の暗号文か .pgp ファイルを风信子に送り、鍵、元の本文、元のファイルは送らないでください。'],
  window:['风信子可在 30 天内加密新回复。过期后，已收到的回复仍可用这把钥匙解密。','风信子 has 30 days to encrypt a new reply. You can still use this key to read earlier replies after that.','风信子は 30 日以内に新しい返信を暗号化できます。期限が過ぎても、受け取った返信はこの鍵で読めます。'],
  validUntil:['新回信截止时间','New replies until','新しい返信の期限'],
  goReceive:['收到回复后在这里打开 →','Open an encrypted reply →','返信を開く →'],
  fullCode:['核对回信公钥 · SHA-256','Check the reply public key · SHA-256','返信用公開鍵の照合 · SHA-256'],
  tip:['只想请对方回信？写一句「请给我加密回复」就好。','Just need a reply? Write “Please send me an encrypted reply.”','返信だけが必要なら「暗号化して返信してください」と一言送れば十分です。'],
  prepare:['选择发信时保存的钥匙','Choose the key saved when sending','送信時に保存した鍵を選択'],
  keyIntro:['关闭过原网页也能收信。每封信的钥匙都不同，请选择对应的 .eoreply 文件。','You can reopen this page to read replies. Choose the .eoreply file for the message you sent. Each message has a different key.','元のページを閉じた後でも返信を読めます。メールごとに鍵が異なるので、送信時の .eoreply ファイルを選んでください。'],
  trust:['只在已核实的官网或可信的离线副本中打开钥匙。本页在本机读取文件，不会上传。','Only open your key on the verified official site or a trusted offline copy. This page reads files locally and never uploads them.','信頼できる公式サイトかオフライン版でのみ鍵を開いてください。ファイルは端末で処理され、アップロードされません。'],
  chooseKey:['选择 .eoreply','Choose .eoreply','.eoreply を選択'],
  copyCode:['复制核对码','Copy fingerprint','指紋をコピー'],
  compare:['请通过独立、可信的渠道与风信子逐位核对完整指纹，防止公钥被替换。','Compare every character with 风信子 over a separate trusted channel to detect a substituted public key.','公開鍵のすり替えを防ぐため、別の信頼できる経路で风信子と指紋の全文を照合してください。'],
  challenge:['用此指纹发起身份挑战 ↗','Start an identity challenge with this fingerprint ↗','この指紋でチャレンジを開始 ↗'],
  open:['解密并核对回复','Open the signed reply','返信を復号して確認'],
  mustSign:['只有风信子的签名通过核验，才会显示正文和附件。','The reply appears only after verification of 风信子’s signature.','风信子の署名を検証できた場合にのみ、本文と添付ファイルを表示します。'],
  reply:['加密回复','Encrypted reply','暗号化された返信'],
  replyHint:['粘贴 EOM1. 开头的完整密文，或载入 .pgp 文件','Paste the full EOM1. message or load a .pgp file','EOM1. で始まる暗号文を貼り付けるか、.pgp を選択してください'],
  load:['载入 .pgp','Load .pgp','.pgp を開く'],
  decrypt:['解密并验签','Decrypt and verify','復号と署名検証'],
  clearReply:['清空本页选择和回复','Clear selection and reply','選択と返信をクリア'],
  decrypting:['正在本机解密并核对签名…','Decrypting and verifying locally…','復号と署名検証を行っています…'],
  verified:['回复已解密，风信子的签名核验通过。','Reply decrypted. Verified the signature of 风信子.','返信を復号し、风信子の署名を確認しました。'],
  sent:['信中标注的时间','Time in message','メッセージの記載時刻'],
  plain:['回复正文','Reply text','返信の本文'],
  saveAttachment:['保存附件','Save attachment','添付ファイルを保存'],
  attachmentWarning:['签名不保证附件安全。请在打开前检查文件类型和内容。','A valid signature does not guarantee a safe attachment. Check the file type and contents before opening it.','署名は添付ファイルの安全性を保証しません。開く前にファイルの種類と内容を確認してください。'],
  privacy:['公钥与隐私','Public key and privacy','公開鍵とプライバシー'],
  local:['加密不会向收信人证明你的身份。本页在本机处理正文、附件、密文和钥匙，清空页面不会删除已经下载或复制的内容。','Encryption alone does not identify you to the recipient. Text, files and keys stay on your device. Clearing this page does not remove downloads or clipboard copies.','暗号化だけでは本人確認はできません。本文、添付ファイル、暗号文、鍵は端末内で処理します。このページをクリアしても保存済みのファイルやコピーは残ります。'],
  verifyKey:['首次使用前，请通过独立可信渠道核对风信子的 OpenPGP 主密钥指纹。','Before first use, compare the OpenPGP primary key fingerprint with 风信子 over an independent trusted channel.','初めて使う前に、別の信頼できる経路で风信子の OpenPGP 主鍵の指紋を照合してください。'],
  copied:['已复制','Copied','コピーしました'],
  select:['已选中，请手动复制','Selected. Copy manually.','選択しました。手動でコピーしてください。'],
  saveFail:['无法保存，请检查浏览器下载设置。','Could not save. Check browser download settings.','保存できません。ブラウザーのダウンロード設定を確認してください。'],
  size:['内容超限。正文上限 16 KiB（UTF-8），附件上限 16 MiB。','Too large. The limits are 16 KiB for UTF-8 text and 16 MiB for the file.','上限を超えています。本文は UTF-8 で 16 KiB、添付は 16 MiB までです。'],
  empty:['请填写正文或添加一个附件。','Enter text or attach a file.','本文を入力するかファイルを添付してください。'],
  needReply:['请粘贴密文或载入 .pgp 文件。','Paste the ciphertext or load a .pgp file.','暗号文を貼り付けるか .pgp を選択してください。'],
  needKey:['请选择发信时保存的 .eoreply 钥匙。','Choose the .eoreply key saved when sending.','送信時に保存した .eoreply の鍵を選択してください。'],
  replyKey:['回信钥匙无效。请选择发信时保存的完整 .eoreply 文件。','Invalid reply key. Choose the complete .eoreply file you saved when sending.','返信用の鍵が無効です。送信時に保存した完全な .eoreply ファイルを選んでください。'],
  mismatch:['这把钥匙和回信不匹配。请换用发送这封信时保存的钥匙。','This key does not match the reply. Choose the key for the original message.','鍵と返信が一致しません。元のメールを送ったときの鍵を選んでください。'],
  privateFile:['已拦截私人钥匙。请移除钥匙，切勿将它作为消息或附件发送。','Private key blocked. Remove it. Never send it as a message or attachment.','秘密鍵を検出しました。鍵を取り除き、本文や添付ファイルとして送らないでください。'],
  file:['无法读取文件或文件名不符合要求，请重新选择。','Could not read the file or its name is unsupported. Choose again.','ファイルを読み取れないか、ファイル名に問題があります。選び直してください。'],
  invalidText:['正文含不支持的控制字符，请检查粘贴的内容。','Unsupported control characters in the message. Check the pasted text.','本文に対応していない制御文字があります。貼り付けた内容を確認してください。'],
  key:['密钥不可用或指纹不符，请核对密钥与页面来源。','Unavailable key or fingerprint mismatch. Check the key and source of this page.','鍵が利用できないか指紋が一致しません。鍵とページの出所を確認してください。'],
  invalid:['解密或签名核验失败，已阻止显示内容。请检查密文是否完整。','Decryption or signature check failed. Contents withheld. Check that you have the entire ciphertext.','復号または署名検証に失敗したため、内容を表示しません。暗号文が揃っているか確認してください。'],
  pgpLoad:['组件未能加载，请重试。','Could not load the component. Try again.','読み込めませんでした。再試行してください。'],
  crypto:['所需的加密组件不可用，请使用支持 Web Crypto 的浏览器。','Required encryption features are unavailable. Use a browser with Web Crypto.','必要な暗号化機能を利用できません。Web Crypto 対応ブラウザーをお使いください。'],
  signature:['未能核实风信子的签名，已阻止显示内容。','Could not verify the signature of 风信子. Contents withheld.','风信子の署名を検証できないため、内容を表示しません。'],
  error:['本次操作未完成，请检查输入和浏览器环境后重试。','Operation failed. Check the input and browser, then try again.','処理に失敗しました。入力とブラウザーの環境を確認して再試行してください。']
}
const locale = $('locale')
let lang, envelope, opened
let sendID = 0, replyID = 0
const t = word => words[word][lang]
const formatTime = time => new Date(time*1000).toLocaleString(document.documentElement.lang)
function label(id,word,state='') {
  const node = $(id)
  if (word) node.dataset.i = word
  else delete node.dataset.i
  node.textContent = word ? t(word) : ''
  node.dataset.state = state
}
function fail(id,e) {
  if (id === 'sendStatus' && e?.message === 'invalid') return label(id,'invalidText','error')
  const known = ['size','empty','file','key','invalid','crypto','pgpLoad','signature','replyKey','mismatch','privateFile']
  const word = known.includes(e?.message) ? e.message : typeof EOmail === 'undefined' ? 'crypto' : id === 'receiveStatus' ? 'invalid' : 'error'
  label(id,word,'error')
}
function translate() {
  const code = locale.value === 'auto' ? navigator.language.split(/[-_]/)[0] : locale.value
  lang = code === 'zh' ? 0 : code === 'ja' ? 2 : 1
  document.documentElement.lang = ['zh-CN','en','ja'][lang]
  document.title = t('title') + ' · EndsOculus'
  for (const el of document.querySelectorAll('[data-i]')) el.textContent = t(el.dataset.i)
  for (const el of document.querySelectorAll('[data-ph]')) el.placeholder = t(el.dataset.ph)
  if (opened) $('messageTime').textContent = t('sent') + ' · ' + formatTime(opened.time)
  if (envelope) $('expires').textContent = t('validUntil') + ' · ' + formatTime(envelope.expires)
}
function panel(receive) {
  $('sendTab').setAttribute('aria-pressed',String(!receive))
  $('receiveTab').setAttribute('aria-pressed',String(receive))
  $('sendPanel').hidden = receive
  $('receivePanel').hidden = !receive
}
$('sendTab').onclick = () => panel(false)
$('receiveTab').onclick = () => panel(true)
$('goReceive').onclick = () => {
  panel(true)
  $('receiveTab').focus()
}
function fileLabel(name,size) {
  const unit = size < 1024 ? size+' B' : size < 1048576 ? (size/1024).toFixed(1)+' KiB' : (size/1048576).toFixed(2)+' MiB'
  return name.replace(/[\p{Cc}\p{Cf}]/gu,'�') + ' · ' + unit
}
function describeFile(file,id,remove,fallback) {
  label(id,file ? '' : fallback)
  if (file) $(id).textContent = fileLabel(file.name,file.size)
  $(remove).hidden = !file
}
function save(bytes,name,notice) {
  if (!bytes) return
  label(notice)
  try {
    const url = URL.createObjectURL(new Blob([bytes],{type:'application/octet-stream'}))
    const link = document.createElement('a')
    link.href = url
    link.download = name
    document.body.append(link)
    try { link.click() } finally {
      link.remove()
      setTimeout(() => URL.revokeObjectURL(url),1000)
    }
    return true
  } catch { label(notice,'saveFail','error') }
}
async function copy(id,notice) {
  const node = $(id)
  const value = () => node.value ?? node.textContent
  const text = value()
  if (!text) return
  try {
    await navigator.clipboard.writeText(text)
    if (value() === text) label(notice,'copied','ok')
  } catch {
    if (value() !== text) return
    if (node.select) node.select()
    else window.getSelection().selectAllChildren(node)
    label(notice,'select')
  }
}
function resetCipher() {
  sendID++
  envelope?.keyFile.fill(0)
  envelope = null
  $('cipher').value = $('fingerprint').textContent = $('expires').textContent = $('keyFilename').textContent = ''
  $('challengeLink').removeAttribute('href')
  $('proof').open = false
  $('encrypted').hidden = $('delivery').hidden = true
  $('copyCipher').disabled = $('saveCipher').disabled = true
  $('encrypt').disabled = $('tip').hidden = false
  $('saveKey').className = 'primary'
  label('sendStatus')
  label('sendNotice')
  label('keyNotice')
  label('codeNotice')
  label('saveKey','saveKey')
  const text = $('message').value
  const size = text.length > 16384 ? 16385 : new TextEncoder().encode(text).length
  $('count').textContent = size > 16384 ? '> 16 KiB' : size+' / 16 384 B'
  $('count').dataset.state = size > 16384 ? 'error' : ''
}
function changeAttachment() {
  resetCipher()
  const file = $('attachment').files[0]
  describeFile(file,'attachmentName','removeFile','limit')
  if (file && /\.eoreply$/i.test(file.name)) label('sendStatus','privateFile','error')
}
function clearSend() {
  $('message').value = $('attachment').value = ''
  changeAttachment()
}
$('message').oninput = resetCipher
$('chooseFile').onclick = () => $('attachment').click()
$('attachment').onchange = changeAttachment
$('removeFile').onclick = () => {
  $('attachment').value = ''
  changeAttachment()
}
$('clearSend').onclick = clearSend
$('encrypt').onclick = async () => {
  resetCipher()
  const id = sendID, message = $('message').value, file = $('attachment').files[0] || null
  if (file && /\.eoreply$/i.test(file.name)) return label('sendStatus','privateFile','error')
  if (!message && !file) return label('sendStatus','empty','error')
  if ($('count').dataset.state === 'error' || file?.size > 16777216) return label('sendStatus','size','error')
  $('encrypt').disabled = true
  label('sendStatus','encrypting','pending')
  try {
    const result = await EOmail.encrypt(message,file)
    if (id !== sendID) {
      result.keyFile.fill(0)
      return
    }
    envelope = result
    const {fingerprint,expires} = result
    if (!/^[0-9A-F]{64}$/.test(fingerprint) || !result.keyFile.length || !result.bytes.length) throw Error('key')
    $('keyFilename').textContent = 'PRIVATE-DO-NOT-SEND-' + fingerprint.slice(0,12) + '.eoreply'
    for (const group of fingerprint.match(/.{8}/g)) {
      const el = document.createElement('span')
      el.textContent = group
      $('fingerprint').append(el)
    }
    $('challengeLink').href = 'identity-check.html#key-' + fingerprint
    $('expires').textContent = t('validUntil') + ' · ' + formatTime(expires)
    $('tip').hidden = true
    $('encrypted').hidden = false
    label('sendStatus','ready','ok')
  } catch(e) {
    if (id === sendID) {
      resetCipher()
      fail('sendStatus',e)
    }
  } finally {
    if (id === sendID) $('encrypt').disabled = false
  }
}
$('saveKey').onclick = () => {
  if (!envelope || !save(envelope.keyFile,$('keyFilename').textContent,'keyNotice')) return
  label('keyNotice','checkSave')
  label('saveKey','again')
  $('saveKey').className = 'outline'
  if (!$('delivery').hidden) return
  const text = EOmail.copyText(envelope.bytes)
  $('cipher').value = text
  $('copyCipher').hidden = $('smallCipher').hidden = $('copyCipher').disabled = !text
  $('saveCipher').disabled = false
  label('onlyCipher',text ? 'onlyCipher' : 'large')
  $('delivery').hidden = false
}
$('copyCode').onclick = () => copy('fingerprint','codeNotice')
$('copyCipher').onclick = () => copy('cipher','sendNotice')
$('saveCipher').onclick = () => {
  if (envelope && !$('delivery').hidden) save(envelope.bytes,'message.pgp','sendNotice')
}

function resetPlain() {
  replyID++
  if (opened) opened.data?.fill(0)
  opened = null
  $('decrypted').hidden = true
  $('plain').value = $('messageTime').textContent = $('receivedName').textContent = ''
  $('decrypt').disabled = false
  label('receiveStatus')
  label('receiveNotice')
}
function changeReply() {
  resetPlain()
  const file = $('replyFile').files[0]
  if (file) $('reply').value = ''
  describeFile(file,'replyName','removeReply')
}
function changeKey() {
  resetPlain()
  describeFile($('keyFile').files[0],'keyName','removeKey')
}
function clearReply() {
  $('reply').value = $('replyFile').value = $('keyFile').value = ''
  describeFile(null,'keyName','removeKey')
  changeReply()
}
$('chooseKey').onclick = () => $('keyFile').click()
$('keyFile').onchange = changeKey
$('removeKey').onclick = () => {
  $('keyFile').value = ''
  changeKey()
}
$('chooseReply').onclick = () => $('replyFile').click()
$('replyFile').onchange = changeReply
$('reply').oninput = () => {
  $('replyFile').value = ''
  changeReply()
}
$('removeReply').onclick = () => {
  $('replyFile').value = ''
  changeReply()
}
$('clearReply').onclick = clearReply
$('decrypt').onclick = async () => {
  resetPlain()
  const id = replyID, input = $('replyFile').files[0] || $('reply').value.trim()
  const key = $('keyFile').files[0]
  if (!key) return label('receiveStatus','needKey','error')
  if (!input) return label('receiveStatus','needReply','error')
  $('decrypt').disabled = true
  label('receiveStatus','decrypting','pending')
  try {
    const verified = await EOmail.decrypt(key,input)
    if (replyID !== id) {
      verified.data?.fill(0)
      return
    }
    opened = verified
    $('plain').value = opened.text
    $('plainBox').hidden = !opened.text
    $('attachmentBox').hidden = !opened.name
    if (opened.name) $('receivedName').textContent = fileLabel(opened.name,opened.data.length)
    $('messageTime').textContent = t('sent') + ' · ' + formatTime(opened.time)
    $('decrypted').hidden = false
    label('receiveStatus','verified','ok')
  } catch(e) {
    if (id === replyID) {
      resetPlain()
      fail('receiveStatus',e)
    }
  } finally {
    if (id === replyID) $('decrypt').disabled = false
  }
}
$('saveAttachment').onclick = () => {
  if (opened?.name) save(opened.data,opened.name,'receiveNotice')
}
window.addEventListener('pagehide',() => {
  clearReply()
  clearSend()
})
let preference = new URLSearchParams(location.search).get('lang')
try { preference ||= localStorage.getItem('eo.language') } catch {}
locale.value = ['zh','en','ja'].includes(preference) ? preference : 'auto'
locale.onchange = translate
translate()
clearSend()
clearReply()
})()
