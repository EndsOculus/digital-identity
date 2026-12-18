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

- [照片与视频 · C2PA](Media-chain.pem)

- [文档签名 · Document · ECDSA P-384](EndsOculus-Document.cer)
- [程序签名 · Code signing · RSA 4096](EndsOculus-CodeSigning.cer)
- [私人代码签名 CA · EndsOculus Local Code CA](EndsOculus-CA.pem)

[身份声明](Identity.txt)列出证书 DER 编码的 SHA-256。PEM 文件本身的校验值与其证书指纹不同。
The CA is private. Do not install it as a trusted root just to verify these files.
