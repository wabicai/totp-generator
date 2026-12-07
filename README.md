# TOTP 2FA 密钥与二维码生成器

纯前端 TOTP（基于时间的一次性密码）2FA 密钥、二维码生成与批量导出工具，兼容 Google Authenticator（Google OTP）单条扫码及原生批量导入协议。

## 核心特性

- **RFC 4648 Base32 密钥生成**：基于浏览器 `crypto.getRandomValues` 生成 16 位（10 字节）或 32 位（20 字节）密钥，严格限制字符集为 `A-Z`、`2-7`，无小写字母、无空格、无 `=` 填充符。
- **标准 `otpauth://` URI**：自动对 `Issuer` 和 `Account` 执行 URL 编码，拦截非法冒号 `:`，确保路径 `{Issuer}` 与查询参数 `issuer={Issuer}` 完全一致。
- **ISO/IEC 18004 二维码渲染**：基于 `qrcode` 库渲染，纯黑 `#000000` 前景 + 纯白 `#FFFFFF` 背景、至少 4 模块宽度白色静区，支持 `M` / `H` 纠错级别切换与高清 PNG 导出。
- **实时 6 位 TOTP 预览与核对**：内置 RFC 6238 / RFC 4226（HMAC-SHA1、30 秒周期、6 位数字）计算引擎，支持实时 30 秒倒计时与手机端验证码比对（可提示 ±1 周期时钟偏差）。
- **批量生成与 Google Authenticator 原生批量导入**：
  - 支持按规则批量生成、批量粘贴或上传 CSV / TXT（自动解析账号、`issuer,account[,secret]`、`otpauth://`、`otpauth-migration://`）。
  - 基于 `otpauth-migration://offline`（Protocol Buffers）协议自动分页生成批量导入二维码（每码 5 条或 10 条），手机端在 Google Authenticator 中使用「转移账号 → 导入账号」即可一次性导入。
  - 支持一键导出 CSV（UTF-8 BOM）、JSON、TXT URI 列表及批量二维码 PNG。

## 本地开发与测试

```bash
pnpm install
pnpm dev      # 启动本地开发服务
pnpm test     # 运行 RFC 4648 / 4226 / 6238 及 Migration 协议单元测试
pnpm build    # TypeScript 检查并构建生产包
```
