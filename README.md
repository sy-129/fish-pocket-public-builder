# fish-pocket-public-builder

公开构建仓：只产出**未签名** IPA，不接触任何证书、密钥或描述文件。

- 触发：Actions → **Fish Pocket · purge 满血（未签名 IPA）** → Run workflow
- 产物：`FishPocket-purged-unsigned-ipa`（含 `FishPocket-purged-unsigned.ipa`）
- 安装：用 全能签 / AltStore / Sideloadly 自行签名后安装
- 主 App only：已移除 `PlugIns/`、`Watch/`、`Extensions/`，Bundle ID 改为 `com.Lj6Cpx.ORZgvWV`，BGTask 标识同步改写
- 不使用 secrets；仓库内无任何凭据
