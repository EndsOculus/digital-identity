(() => {
'use strict'
const PRIMARY = '98A1FD328BFFCD3B8F4E33A9F5D1E1C5B60F842B'
const SIGNING = '72847CA0BFBC0BC5C8A0C3DB54B69557FCC7FA4D'
const $ = id => document.getElementById(id)
const hosts = {
  x:['x.com','www.x.com','twitter.com'],
  xiaohongshu:['www.xiaohongshu.com','xiaohongshu.com','xhslink.com'],
  bilibili:['t.bilibili.com','space.bilibili.com','www.bilibili.com','b23.tv','opus.bilibili.com'],
  qq:['user.qzone.qq.com','qzone.qq.com'],
  github:['github.com','gist.github.com']
}
const words = {
  keyContext:['请对照通信页的完整核对码。发起后保留本页，直到验签完成。','Compare the complete code with the secure mail page. Keep this tab open until verification finishes.','暗号化メールの照合コード全体と比較し、検証が完了するまでこのタブを開いたままにしてください。'],
  title:['身份核对','Identity check','署名の照合'],
  auto:['自动','Auto','自動'],system:['跟随系统','System','システム'],
  dark:['深色','Dark','ダーク'],light:['浅色','Light','ライト'],
  back:['回到署名页','Back to profile','プロフィールへ'],
  instant:['即时挑战','Live challenge','チャレンジ'],
  directory:['账号声明','Account statements','アカウント声明'],
  intro:['把挑战发给正在与你交谈的账号。收到签名答复后，回到这个页面核对。','Send a challenge to the account you’re talking to. Return to this page to check the signed reply.','会話中の相手にチャレンジを送り、署名付きの返信をこのページで照合します。'],
  platform:['平台','Platform','サービス'],xhs:['小红书','RedNote','小紅書'],bili:['哔哩哔哩','Bilibili','ビリビリ'],
  account:['对方账号','Their account','相手のアカウント'],
  accountHint:['对方的 ID','Their ID','相手の ID'],
  peer:['你的账号','Your account','自分のアカウント'],
  peerHint:['你的 ID','Your ID','自分の ID'],
  purpose:['核对事项','What are you checking?','確認したい内容'],
  purposeHint:['例如，确认这份文件是你刚才发来的','Did you just send me this file?','例：このファイルを送ったのはあなたですか？'],
  create:['生成挑战','Create challenge','チャレンジを作成'],
  repeat:['重新生成','New challenge','新しく作成'],
  duration:['仅本页有效 · 5 分钟 · 一次使用','This tab only · 5 minutes · One use','このタブで 5 分間、1 回のみ有効'],
  send:['发给对方的挑战','Send this challenge','相手に送るチャレンジ'],
  keep:['挑战包含双方账号和事项。请保留此页，刷新或修改信息会使挑战失效。','The challenge contains both IDs and your question. Keep this tab open. Reloading or editing the details cancels it.','両者の ID と確認内容が含まれます。このタブを開いたままにしてください。再読み込みや編集で無効になります。'],
  copy:['复制挑战','Copy challenge','コピー'],
  copied:['已复制','Copied','コピーしました'],
  select:['已选中，请手动复制','Selected. Copy it manually.','選択した内容をコピーしてください。'],
  reply:['签名答复','Signed reply','署名付きの返信'],
  replyHint:['粘贴以 EOR1. 开头的完整答复','Paste the full reply starting with EOR1.','EOR1. で始まる返信を全文貼り付けてください'],
  verify:['核对答复','Check reply','返信を照合'],
  clear:['清空','Clear','クリア'],
  relay:['请在原对话中核对发送账号和事项，防止他人实时转发。签名只确认这次答复，不授予登录或操作权限。','Check the sender and purpose in the original chat. Someone could relay the exchange in real time. A signed reply does not authorize sign-in or other actions.','転送を防ぐため、元の会話で送信元と確認内容を照合してください。署名付きの返信はログインや操作の許可にはなりません。'],
  claimsIntro:['声明记录签署人使用的账号。请打开原帖，核对发布账号和完整的 EO- 编号。看不到原帖时，账号归属仍待核实。','Each statement names an account used by the signer. Open the original post and compare its author and full EO- code. If the post is unavailable, the account remains unconfirmed.','署名者が使用するアカウントの声明です。元の投稿で投稿者と EO- 番号の全文を確認してください。投稿を見られない場合、アカウントの確認は保留になります。'],
  statement:['单独核对声明','Check a single statement','個別の声明を照合'],
  statementHint:['粘贴以 EOA1. 开头的完整声明','Paste the full statement starting with EOA1.','EOA1. で始まる声明を全文貼り付けてください'],
  checkStatement:['核对声明','Check statement','声明を照合'],
  keys:['验签公钥与隐私','Public key and privacy','公開鍵とプライバシー'],
  privacy:['账号、事项和粘贴内容只在当前页面处理。官网会读取公开名录和签名清单。首次使用时，可通过熟悉的渠道核对完整的 OpenPGP 指纹。','Your entries stay in this tab. The official site loads the public directory and signed manifest. Check the full OpenPGP fingerprints through a channel you trust.','入力内容はこのタブの中だけで処理します。公式サイトでは公開名簿と署名付き一覧を取得します。信頼できる経路で OpenPGP 指紋をすべて確認してください。'],
  primary:['主密钥','Primary key','主鍵'],subkey:['签名子密钥','Signing subkey','署名副鍵'],
  badAccount:['请填写双方账号。每个账号限 1–64 个半角字符，可用英文字母、数字、点、下划线、连字符和 @，至少含一个字母或数字。','Enter both IDs using 1–64 characters each. Use ASCII letters, digits, dots, underscores, hyphens or @. Include at least one letter or digit.','両者の ID を半角 1〜64 文字で入力してください。英数字を 1 文字以上含め、記号は . _ - @ を使えます。'],
  badPurpose:['请输入 1–100 字的单行事项，去掉首尾空格和隐藏字符。','Enter 1–100 characters on one line, without hidden characters or spaces at the ends.','1〜100 文字の 1 行で、前後の空白や不可視の文字を除いてください。'],
  pgpLoad:['组件未能加载，请重试。','Could not load the component. Try again.','読み込めませんでした。再試行してください。'],
  crypto:['浏览器无法使用所需的安全组件，请换用支持 Web Crypto 的浏览器。','Required security features are unavailable. Use a browser with Web Crypto.','必要な機能を利用できません。Web Crypto 対応ブラウザーをお使いください。'],
  keyError:['验签公钥与登记指纹不符，请核对网站版本。','The public key does not match the registered fingerprints. Check your site copy.','公開鍵と登録された指紋が一致しません。サイトのバージョンを確認してください。'],
  checking:['正在核对签名…','Checking signature…','署名を照合中…'],
  used:['已使用','Used','使用済み'],expired:['已过期','Expired','期限切れ'],
  usedError:['本次挑战已使用。请生成新的挑战。','This challenge was already used. Create a new one.','このチャレンジは使用済みです。新しく作成してください。'],
  expiredError:['挑战已过期或系统时间发生变化，请重新生成。','The challenge expired or your clock changed. Create another one.','有効期限が切れたか、時計が変更されました。再作成してください。'],
  noSession:['请先在本页生成挑战。只能在原标签页核对答复。','Start a challenge in this tab first. Only the original tab can check its reply.','このタブでチャレンジを作成してください。作成したタブでのみ照合できます。'],
  mismatch:['答复与本页的挑战不一致。请核对账号和对话。','The reply does not match this challenge. Check the accounts and conversation.','このチャレンジと返信が一致しません。アカウントと会話を確認してください。'],
  badReply:['答复格式或签名未通过核验，请检查完整的 EOR1. 答复。','The reply format or signature failed verification. Check the entire EOR1. reply.','返信の形式または署名を確認できません。EOR1. の全文を確認してください。'],
  goodReply:['签名通过，答复与本次挑战一致。仍需在原对话核对发送账号。','Valid signature for this challenge. Check the sending account in the original chat.','このチャレンジへの署名は有効です。元の会話で送信元も確認してください。'],
  offline:['本地模式 · 未连接官网，可在下方核对单条声明。','Local mode. No directory request. Check a statement below.','ローカルモードです。公式名簿には接続しません。下で個別に確認できます。'],
  loading:['正在核对官网名录…','Checking the official directory…','公式名簿を確認中…'],
  noList:['无法核实官网名录。仍可单独验签，当前状态未知。','The directory could not be verified. Individual signatures can still be checked. Current status is unknown.','公式名簿を確認できません。署名のみ照合できます。現在の状態は不明です。'],
  listOK:['公开名录签名通过','Signed directory verified','公開名簿の署名を確認しました'],
  empty:['已核验的名录中暂无声明。','The verified directory has no statements yet.','確認済みの名簿に声明はまだありません。'],
  absent:['本次核验的名录中没有该编号。','This ID is absent from the verified directory.','確認済みの名簿にこの番号はありません。'],
  badStatement:['声明格式或签名未通过核验，请检查完整的 EOA1. 声明。','The format or signature could not be verified. Check the entire EOA1. statement.','形式または署名を確認できません。EOA1. の全文を確認してください。'],
  signed:['声明签名通过','Statement signature verified','声明の署名を確認しました'],
  history:['签署时为启用状态，尚未核实是否撤回。','Active when signed. Current revocation status is unknown.','署名時は有効でした。現在の撤回状況は未確認です。'],
  active:['名录中已启用','Active in directory','名簿に掲載中'],
  revoked:['已撤回','Revoked','撤回済み'],
  revokedOnline:['官网已撤回此编号。','This ID was revoked in the official directory.','公式名簿ではこの番号は撤回済みです。'],
  public:['公开','Public','公開'],login:['需要登录','Sign-in required','ログインが必要'],friends:['仅好友','Friends only','友達限定'],
  post:['查看原帖 ↗','Original post ↗','元の投稿 ↗'],
  postCheck:['请自行核对原帖。仅在本页记录你的选择，不上传，不代表平台认证。','Compare the original post yourself. Your choice stays in this tab and does not imply platform verification.','元の投稿を自分で確認してください。選択はこのタブにのみ記録され、サービス側の認証を意味しません。'],
  confirmPost:['已核对发帖账号和完整编号','I checked the author and full code','投稿者と番号の全文を照合した'],
  cannotView:['无法查看','Can’t view post','閲覧できない'],
  compared:['你已手动核对','You checked this manually','手動で照合済み'],
  unconfirmed:['无法查看，账号归属仍待核实','Post unavailable. Account still unconfirmed','閲覧できず、アカウントは未確認'],
  declared:['声明时间','Statement time','声明日時']
}
const language = $('locale')
const lang = () => {
  const code = language.value === 'auto' ? navigator.language.split(/[-_]/)[0] : language.value
  return code === 'zh' ? 0 : code === 'ja' ? 2 : 1
}
const t = key => words[key][lang()]
const platformName = p => ({x:'X',xiaohongshu:t('xhs'),bilibili:t('bili'),qq:'QQ',github:'GitHub'})[p]
const utf8 = new TextEncoder()
const decode = bytes => new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes)
const now = () => Math.floor(Date.now()/1000)
function check(ok, reason = 'invalid') {
  if (!ok) throw Error(reason)
}
function base64(bytes) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')
}
function unbase64(s) {
  check(/^[A-Za-z0-9_-]+$/.test(s))
  const bytes = Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0))
  check(base64(bytes) === s)
  return bytes
}
function fields(text, prefix) {
  check(typeof text === 'string' && text.length <= 16384)
  const parts = text.split('.')
  check(parts.length === 3 && parts[0] === prefix)
  const sig = unbase64(parts[2])
  check(sig.length <= 8192 && (sig[0] & 128))
  return [parts[1],sig]
}
const accountOK = id => typeof id === 'string' && /^[a-zA-Z0-9@._-]{1,64}$/.test(id) && /[a-zA-Z0-9]/.test(id)
function allowedURL(platform,url) {
  if (typeof url !== 'string' || url.length > 500 || !Object.hasOwn(hosts,platform)) return false
  const m = /^https:\/\/([a-z0-9.]+)(\/[a-zA-Z0-9._~/-]+)$/.exec(url)
  return m && hosts[platform].includes(m[1]) && /[a-zA-Z0-9]/.test(m[2]) &&
    !m[2].split('/').some(p => p === '.' || p === '..')
}
const strict = {ignoreUnsupportedPackets:false,ignoreMalformedPackets:false,maxDecompressedMessageSize:262144}
let pinned
async function publicKey() {
  check(window.openpgp && window.crypto?.subtle,'crypto')
  const key = await openpgp.readKey({armoredKey:window.identity?.[0],config:strict})
  check(!key.isPrivate() && key.getFingerprint().toUpperCase() === PRIMARY,'keyError')
  const matches = key.getSubkeys().filter(k => k.getKeyID().toHex().toUpperCase() === SIGNING.slice(-16))
  check(matches.length === 1 && matches[0].getFingerprint().toUpperCase() === SIGNING,'keyError')
  return key
}
async function verifyBytes(bytes, data) {
  await loadPGP()
  const key = await (pinned ||= publicKey())
  const params = typeof data === 'string' ? {armoredSignature:data} : {binarySignature:data}
  const signature = await openpgp.readSignature({...params,config:strict})
  check(signature.packets.length === 1 && signature.packets[0].signatureType === 0)
  const packet = signature.packets[0]
  check([8,9,10].includes(packet.hashAlgorithm))
  check(packet.issuerKeyID.toHex().toUpperCase() === SIGNING.slice(-16))
  if (packet.issuerFingerprint) check(hex(packet.issuerFingerprint).toUpperCase() === SIGNING)
  const signing = await key.getSigningKey(packet.issuerKeyID)
  check(signing.getFingerprint().toUpperCase() === SIGNING)
  const message = await openpgp.createMessage({binary:bytes})
  const out = await openpgp.verify({message,signature,verificationKeys:key,format:'binary',config:strict})
  const verified = await Promise.all(out.signatures.map(s => s.verified))
  check(verified.length === 1 && verified[0] === true && out.signatures[0].keyID.toHex().toUpperCase() === SIGNING.slice(-16))
}
function hex(bytes) {
  return Array.from(bytes,b => b.toString(16).padStart(2,'0')).join('')
}
async function parseStatement(token) {
  const [part,sig] = fields(token,'EOA1')
  const raw = decode(unbase64(part))
  const value = JSON.parse(raw)
  const {account,id,issued,platform,state,url,v,visibility} = value
  check(raw === JSON.stringify({account,id,issued,platform,state,url,v,visibility}))
  check(accountOK(account) && typeof id === 'string' && /^[0-9a-f]{32}$/.test(id))
  check(Number.isSafeInteger(issued) && issued > 0 && issued <= now()+120 && v === 1)
  check(typeof platform === 'string' && allowedURL(platform,url))
  check(['active','revoked'].includes(state) && ['public','login','friends'].includes(visibility))
  await verifyBytes(utf8.encode('EOA1.' + part),sig)
  return {token,...value}
}

function label(id,key,state='') {
  const el = $(id)
  el.textContent = key ? t(key) : ''
  if (key) el.dataset.i = key
  else delete el.dataset.i
  el.dataset.state = state
}
function errorKey(e,fallback) {
  return ['keyError','crypto','pgpLoad'].includes(e.message) ? e.message : fallback
}
let session, replyAttempt=0
function tick() {
  if (!session) return
  const time = now(), remaining = session.expires-time
  if (remaining <= 0 || time < session.issued) session.expired = true
  $('clock').textContent = session.used ? t('used') : session.expired ? t('expired') :
    Math.floor(remaining/60) + ':' + String(remaining%60).padStart(2,'0')
}
function cancelReply() {
  replyAttempt++
  $('verify').disabled = false
  label('result')
}
function invalidate() {
  session = null
  $('issued').hidden = true
  $('challenge').value = $('reply').value = ''
  label('generate','create')
  label('copied')
  label('requestError')
  cancelReply()
}
function setBinding() {
  const code = /^#key-([0-9A-F]{64})$/.exec(location.hash)?.[1] || ''
  const purpose = $('purpose')
  if (!code && !purpose.readOnly) return
  invalidate()
  purpose.readOnly = Boolean(code)
  purpose.value = code ? 'EOmail SHA-256 ' + code : ''
  $('keyContext').hidden = !code
  $('keyCode').textContent = code ? code.match(/.{8}/g).join(' ') : ''
}
$('request').oninput = invalidate
$('reply').oninput = cancelReply
$('reset').onclick = () => {
  $('request').reset()
  if ($('purpose').readOnly) history.replaceState(null,'',location.pathname+location.search)
  setBinding()
  invalidate()
  $('account').focus()
}
$('request').onsubmit = event => {
  event.preventDefault()
  invalidate()
  const account = $('account').value, peer = $('peer').value
  const platform = $('platform').value, purpose = $('purpose').value
  if (!Object.hasOwn(hosts,platform) || !accountOK(account) || !accountOK(peer))
    return label('requestError','badAccount','error')
  if (!purpose || [...purpose].length > 100 || purpose !== purpose.trim() || /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(purpose))
    return label('requestError','badPurpose','error')
  if (!window.crypto?.subtle) return label('requestError','crypto','error')
  const issued = now(), expires = issued + 300
  const nonce = base64(crypto.getRandomValues(new Uint8Array(24)))
  const part = base64(utf8.encode(JSON.stringify({account,expires,issued,nonce,peer,platform,purpose,v:1})))
  session = {part,issued,expires,used:false,expired:false}
  $('issued').hidden = false
  $('challenge').value = 'EOQ1.' + part
  label('generate','repeat')
  tick()
}
$('copyChallenge').onclick = async () => {
  const current = session
  try {
    await navigator.clipboard.writeText($('challenge').value)
    if (current === session) label('copied','copied')
  } catch {
    if (current !== session) return
    $('challenge').select()
    label('copied','select')
  }
}
setInterval(tick,1000)
$('verify').onclick = async () => {
  const current = session, attempt = ++replyAttempt, input = $('reply').value
  const fail = key => label('result',key,'error')
  if (!current) return fail('noSession')
  tick()
  if (current.used) return fail('usedError')
  if (current.expired) return fail('expiredError')
  $('verify').disabled = true
  label('result','checking','pending')
  try {
    const [part,sig] = fields(input.trim(),'EOR1')
    if (part !== current.part) return fail('mismatch')
    await verifyBytes(utf8.encode('EOR1.' + part),sig)
    if (current !== session || attempt !== replyAttempt || input !== $('reply').value) return
    tick()
    if (current.used) return fail('usedError')
    if (current.expired) return fail('expiredError')
    current.used = true
    tick()
    label('result','goodReply','ok')
  } catch (e) {
    if (attempt === replyAttempt) fail(errorKey(e,'badReply'))
  } finally {
    if (attempt === replyAttempt) $('verify').disabled = false
  }
}

let directory, statement, statementAttempt=0
const hashID = () => /^#[0-9a-f]{32}$/.test(location.hash) ? location.hash.slice(1) : ''
const reviews = new Map(), refreshReviews = []
function element(tag,text,cls='') {
  const el = document.createElement(tag)
  el.textContent = text
  el.className = cls
  return el
}
function manualReview(token) {
  const area = element('div','','review')
  const buttons = element('div','','row')
  const status = element('p','')
  status.setAttribute('role','status')
  const yes = element('button',t('confirmPost'),'confirmPost')
  const no = element('button',t('cannotView'),'cannotView')
  function refresh() {
    const note = reviews.get(token)
    yes.setAttribute('aria-pressed',String(note?.choice === 'compared'))
    no.setAttribute('aria-pressed',String(note?.choice === 'unconfirmed'))
    status.textContent = note ? t(note.choice) + ' · ' + note.time.toLocaleString(document.documentElement.lang) : ''
  }
  function choose(choice) {
    if (reviews.get(token)?.choice === choice) reviews.delete(token)
    else reviews.set(token,{choice,time:new Date()})
    refreshReviews.forEach(render => render())
  }
  yes.onclick = () => choose('compared')
  no.onclick = () => choose('unconfirmed')
  buttons.append(yes,no)
  area.append(element('p',t('postCheck')),buttons,status)
  refreshReviews.push(refresh)
  refresh()
  return area
}
function record(row,inList) {
  const card = element('article','','claim')
  if (inList && row.id === hashID()) card.classList.add('selected')
  const entry = directory?.get(row.id)
  const revoked = row.state === 'revoked' || entry?.state === 'revoked'
  const state = row.state === 'revoked' ? 'revoked' : revoked ? 'revokedOnline' :
    entry?.token === row.token ? 'active' : 'history'
  card.append(element('h2',platformName(row.platform) + ' · ' + row.account),
    element('code','EO-' + row.id),element('strong',t(state),revoked ? 'revoked' : ''),
    element('p',t('declared') + ' · ' + new Date(row.issued*1000).toISOString().replace('T',' ').replace('.000Z',' UTC')))
  const link = element('a',t('post'),'post')
  link.href = row.url
  link.rel = 'noopener noreferrer nofollow'
  link.target = '_blank'
  const links = element('div','','row')
  links.append(element('span',t(row.visibility),'sub'),link)
  card.append(links)
  if (!revoked) card.append(manualReview(row.token))
  return card
}
function showRecords() {
  refreshReviews.length = 0
  if (directory) {
    label('accounts',directory.size ? 'listOK' : 'empty','ok')
    const selected = hashID(), target = $('accounts')
    if (selected && !directory.has(selected)) target.append(element('p',t('absent'),'revoked'))
    if (directory.has(selected)) target.append(record(directory.get(selected),true))
    for (const row of directory.values()) if (row.id !== selected) target.append(record(row,true))
  }
  if (statement) {
    label('statementResult','signed','ok')
    $('statementResult').append(record(statement,false))
  }
}
function cancelStatement() {
  statementAttempt++
  statement = null
  $('verifyStatement').disabled = false
  label('statementResult')
}
$('clearStatement').onclick = () => {
  $('statement').value = ''
  cancelStatement()
  $('statement').focus()
}
$('statement').oninput = cancelStatement
$('verifyStatement').onclick = async () => {
  const attempt = ++statementAttempt, input = $('statement').value
  statement = null
  $('verifyStatement').disabled = true
  label('statementResult','checking','pending')
  try {
    const row = await parseStatement(input.trim())
    if (attempt !== statementAttempt || input !== $('statement').value) return
    statement = row
    showRecords()
  } catch(e) {
    if (attempt === statementAttempt) label('statementResult',errorKey(e,'badStatement'),'error')
  } finally {
    if (attempt === statementAttempt) $('verifyStatement').disabled = false
  }
}
async function get(path,limit) {
  const res = await fetch(path,{mode:'same-origin',redirect:'error',cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer'})
  check(res.ok && Number(res.headers.get('Content-Length')) <= limit)
  const reader = res.body.getReader(), result = new Uint8Array(limit)
  let size=0
  try {
    while (true) {
      const {value,done} = await reader.read()
      if (done) return result.subarray(0,size)
      check(size + value.length <= limit)
      result.set(value,size)
      size += value.length
    }
  } finally { await reader.cancel() }
}
async function loadDirectory() {
  if (location.origin !== 'https://id.ends0culus.com') return label('accounts','offline','offline')
  label('accounts','loading','pending')
  try {
    const [manifest,signature] = await Promise.all([get('SHA256SUMS.txt',1048576),get('SHA256SUMS.txt.asc',16384)])
    await verifyBytes(manifest,decode(signature))
    const matches = decode(manifest).split('\n').filter(line => line.endsWith('  accounts-v1.json'))
    check(matches.length === 1)
    const bytes = await get('accounts-v1.json',4194304)
    const digest = hex(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)))
    check(matches[0] === digest + '  accounts-v1.json')
    const json = decode(bytes), obj = JSON.parse(json)
    check(obj.v === 1 && Array.isArray(obj.claims) && obj.claims.length <= 128)
    check(json.replace(/[ \r\t\n]/g,'') === JSON.stringify(obj) && Object.keys(obj).length === 2)
    const list = new Map()
    for (const token of obj.claims) {
      const row = await parseStatement(token)
      check(!list.has(row.id))
      list.set(row.id,row)
    }
    directory = list
    showRecords()
  } catch(e) {
    label('accounts',errorKey(e,'noList'),'error')
  }
}
let fetchingDirectory
function panel(claims) {
  if(claims && !directory && !fetchingDirectory)
    fetchingDirectory = loadDirectory().finally(()=>{fetchingDirectory=null})
  $('challengeTab').setAttribute('aria-pressed',String(!claims))
  $('claimsTab').setAttribute('aria-pressed',String(claims))
  $('challengePanel').hidden = claims
  $('claimsPanel').hidden = !claims
}
function translate() {
  document.documentElement.lang = ['zh-CN','en','ja'][lang()]
  document.title = t('title') + ' · EndsOculus'
  for (const el of document.querySelectorAll('[data-i]')) el.textContent = t(el.dataset.i)
  for (const el of document.querySelectorAll('[data-ph]')) el.placeholder = t(el.dataset.ph)
  tick()
  showRecords()
}
let choice = new URLSearchParams(location.search).get('lang')
try { choice ||= localStorage.getItem('eo.language') } catch {}
language.value = ['zh','en','ja'].includes(choice) ? choice : 'auto'
language.onchange = () => {
  try { localStorage.setItem('eo.language',language.value) } catch {}
  translate()
}
$('challengeTab').onclick = () => panel(false)
$('claimsTab').onclick = () => panel(true)
window.onhashchange = () => {
  setBinding()
  panel(Boolean(hashID()))
  showRecords()
}
$('primaryKey').textContent = PRIMARY
$('signingKey').textContent = SIGNING
translate()
setBinding()
panel(Boolean(hashID()))
})()
