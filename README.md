# 🕳️ AI 安全审计流水线

自动安全审计工具，支持多 Agent 协作扫描 Go 项目漏洞。

## 功能

- 侦察 Agent：扫描项目结构，识别攻击面
- 审计 Agent：深度代码审计，发现 SQL注入/JWT硬编码等漏洞
- 验证 Agent：Playwright 浏览器自动 PoC 验证
- 报告 Agent：生成结构化安全报告 + 微信推送
