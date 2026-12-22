# 风信子☨ · EndsOculus

[身份声明](Identity.txt) · [OpenPGP 公钥](EndsOculus-PublicKey.asc) · [签名](Identity.txt.asc) · [校验清单](SHA256SUMS.txt)

**OpenPGP 主密钥 / Primary fingerprint**

```text
98A1 FD32 8BFF CD3B 8F4E 33A9 F5D1 E1C5 B60F 842B
```

请在另一可信渠道核对完整指纹。Verify the full fingerprint through an independent channel before importing.

```sh
gpg --show-keys --with-subkey-fingerprint EndsOculus-PublicKey.asc
gpg --import EndsOculus-PublicKey.asc
gpg --verify Identity.txt.asc Identity.txt
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
```

在 Windows PowerShell 中核对清单内的每个文件。Check each file against the signed manifest.

```powershell
Get-Content SHA256SUMS.txt | ForEach-Object {
  $hash,$file = $_ -split '  ',2
  if ((Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash -ne $hash) { throw $file }
  "OK  $file"
}
```

[数字身份网站](https://id.ends0culus.com/) · [初版资料](history/first/)

## 证书 / Certificates

- [邮件签名 · S/MIME · SSL.com](EndsOculus-Mail.cer) · [验证原始邮件](https://id.ends0culus.com/#check)
- [照片与视频 · C2PA](Media-chain.pem)

- [文档签名 · Document · ECDSA P-384](EndsOculus-Document.cer)
- [程序签名 · Code signing · RSA 4096](EndsOculus-CodeSigning.cer)
- [私人代码签名 CA · EndsOculus Local Code CA](EndsOculus-CA.pem)

[身份声明](Identity.txt)列出证书 DER 编码的 SHA-256。PEM 文件本身的校验值与其证书指纹不同。


## Verification

[发布凭证](https://id.ends0culus.com/#release) · [身份索引](identity.json) · [第二版](history/second/Identity.txt) · [S/MIME](EndsOculus-Mail.cer) · [摄影](Photo83-public.pem)

从独立渠道核对主密钥指纹和签名子密钥 `72847CA0BFBC0BC5C8A0C3DB54B69557FCC7FA4D`。在可信目录保留一份已审阅的 [verify-release.py](verify-release.py)。安装 Python 3.9+、Git 和 GnuPG 后运行以下命令，把 FULL_COMMIT_ID 换成要核对的完整提交标识。

```sh
git clone --no-checkout https://github.com/EndsOculus/digital-identity.git eo-site
python verify-release.py eo-site FULL_COMMIT_ID
```

工具直接读取 Git 对象，在临时密钥环中验证提交、清单和声明签名，再逐项检查文件集合和 SHA-256。可断网执行。手动验证可先在克隆目录中执行 `git checkout --detach FULL_COMMIT_ID`，按上文导入已核对的公钥，运行 `git verify-commit HEAD` 并核对签名者与清单。网页只统计 Pages 上可直接获取的文件，仓库配置和 README 由离线工具核对。

The signed manifest covers every file except itself and its detached signature. The signed commit covers the entire tree. Check both fingerprints independently, then use a reviewed copy of the offline script against a full commit ID. The browser checks live assets separately.

主鍵と署名副鍵の指紋を別の経路で照合してください。確認済みのスクリプトと完全なコミット ID を使うと、オフラインでコミットと一覧、声明の署名、各ファイルのハッシュを検証できます。

[硬件证明离线工具](verify-piv.py) · [Yubico PKI](https://developers.yubico.com/PKI/) · Python 3.9+ / cryptography 42+ · `python verify-piv.py proof-84.json`
