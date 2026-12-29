# 指纹浏览器（AdsPower）保姆级教程截图目录

将截图直接放入本目录即可，**无需修改任何代码**，重新运行 `pnpm tauri dev` 或 `pnpm tauri build` 后教程弹窗会自动加载并支持点击放大查看。

## 命名规则

- 支持格式：`.png`、`.jpg`、`.jpeg`、`.webp`、`.gif`
- **按步骤编号前缀自动匹配**（如 `01-xxx.png` 自动归入第 1 步）
- **同一步骤支持放多张截图**，按文件名顺序依次展示（例如 `03-1-proxy-fields.png`、`03-2-proxy-check.png`）

## 建议截图清单

| 步骤 | 推荐文件名 | 截图内容建议 |
| --- | --- | --- |
| 第 1 步 | `01-open-socks5.png` | Isola「IP 节点池」中点击「开放 SOCKS5」后显示绿色 `SOCKS5 127.0.0.1:10801` 及「实测」按钮 |
| 第 2 步 | `02-adspower-new-profile.png` | AdsPower 主界面点击左上角「新建浏览器」并填写环境名称 |
| 第 3 步 | `03-adspower-proxy-config.png` | AdsPower 代理配置选择「自定义 → SOCKS5」，主机 `127.0.0.1`、端口填入本地端口、账密留空，并点击「检查代理」显示绿色通过 |
| 第 4 步 | `04-adspower-fingerprint-launch.png` | AdsPower 指纹配置（时区/语言基于 IP、WebRTC 替换或禁用）及点击「打开」启动浏览器窗口 |
| 第 5 步 | `05-browser-oauth-authorize.png` | 在 AdsPower 浏览器地址栏粘贴 OAuth 登录链接，登录 Claude 后点击「Authorize / 授权」 |
| 第 6 步 | `06-copy-callback-finish.png` | 授权后跳转到 `http://localhost:xxxxx/callback?code=...`（页面打不开也没关系），复制地址栏完整网址回到 Isola 粘贴并点「完成登录」 |
