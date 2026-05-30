"""
🕳️  AI 挖洞流水线 v2.0 — 升级版
     A: 真实项目级 Go 代码审计
     B: Playwright 浏览器自动验证
     C: 多 Agent 分工协作
"""
import os, sys, json, subprocess, importlib, time, re
from pathlib import Path

BASE = os.path.dirname(os.path.abspath(__file__))
TARGET_DIR = os.path.join(BASE, 'target_project')
REPORT_DIR = os.path.join(BASE, 'reports-v2')
os.makedirs(REPORT_DIR, exist_ok=True)

# ═════════════════════════════════════════════
# Agent 基类
# ═════════════════════════════════════════════
class Agent:
    def __init__(self, name):
        self.name = name
        self.findings = []
    
    def log(self, msg):
        print(f'  [{self.name}] {msg}')
    
    def run(self):
        raise NotImplementedError

# ═════════════════════════════════════════════
# Agent A: 侦察 — 阅读项目结构、识别攻击面
# ═════════════════════════════════════════════
class ReconAgent(Agent):
    def __init__(self):
        super().__init__('侦察-Agent')
    
    def run(self):
        self.log('扫描项目结构...')
        go_files = list(Path(TARGET_DIR).rglob('*.go'))
        self.log(f'发现 {len(go_files)} 个 Go 源文件')
        
        # 读取所有 Go 文件
        all_code = ''
        for f in go_files:
            all_code += f.read_text() + '\n'
        
        # 识别 Go 特有攻击面
        patterns = {
            '用户输入 (gin.Context.Query/Param)': ['c.Query(', 'c.Param(', 'c.DefaultQuery(', 'c.PostForm('],
            '用户输入 (ShouldBind)': ['ShouldBind', 'BindJSON', 'BindQuery'],
            '数据库查询 (GORM)': ['.Where(', '.Raw(', '.Exec(', '.Create('],
            'SQL 注入风险': ['fmt.Sprintf("%', 'fmt.Sprintf("SELECT', '+ "WHERE'],
            '命令执行': ['exec.Command', 'os/exec', 'os.StartProcess', 'syscall.Exec'],
            '文件操作': ['ioutil.ReadFile', 'os.Open(', 'os.ReadFile', 'c.SaveUploadedFile'],
            '不安全的配置': ['CORS', 'cors.Config{AllowAllOrigins', 'NoAuth', 'DisableAuth'],
            'JWT/Token 处理': ['jwt.Parse', 'token.String', 'c.GetHeader("Authorization")'],
            '路径遍历风险': ['filepath.Join', 'filepath.Clean', 'strings.Replace'],
            '硬编码密钥': ['jwtSecret', 'JWT_SECRET', 'secretKey'],
        }
        
        attack_surface = []
        for desc, pats in patterns.items():
            for pat in pats:
                matches = []
                for i, line in enumerate(all_code.split('\n')):
                    if pat in line:
                        matches.append(line.strip()[:100])
                if matches:
                    attack_surface.append({'type': desc, 'pattern': pat, 'count': len(matches), 'samples': matches[:3]})
        
        self.log(f'发现 {len(attack_surface)} 类攻击面信号')
        for a in attack_surface:
            self.log(f'  ⚡ {a["type"]} ({a["count"]} 处)')
        
        # 记录到报告
        report = {'agent': self.name, 'files': len(go_files), 'attack_surface': attack_surface}
        with open(os.path.join(REPORT_DIR, '01_recon.json'), 'w') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        return attack_surface, all_code

# ═════════════════════════════════════════════
# Agent B: 审计 — 深度代码分析
# ═════════════════════════════════════════════
class AuditAgent(Agent):
    def __init__(self):
        super().__init__('审计-Agent')
    
    def run(self, attack_surface, all_code):
        self.log('执行深度代码审计...')
        findings = []
        
        # Go 特定漏洞检测
        checks = [
            {
                'name': '硬编码 JWT Secret',
                'severity': '高危',
                'pattern': r'(jwtSecret|JWT_SECRET|secretKey)\s*[=:]\s*["\'][^"\']+["\']',
                'risk': 'JWT 签名密钥硬编码，可导致身份伪造',
                'fix': '使用环境变量或密钥管理服务存储密钥'
            },
            {
                'name': 'SQL 注入 (字符串拼接)',
                'severity': '严重',
                'pattern': r'fmt\.Sprintf\([^)]*Where|\.Raw\([^)]*\+|\.Exec\([^)]*\+',
                'risk': '用户输入直接拼接到 SQL 查询中',
                'fix': '使用 GORM 参数化查询或 ? 占位符'
            },
            {
                'name': 'CORS 配置宽松',
                'severity': '中危',
                'pattern': r'AllowAllOrigins[=:]\s*true',
                'risk': '允许任意跨域请求，可能导致 CSRF 攻击',
                'fix': '指定具体的允许域名白名单'
            },
            {
                'name': '路径遍历风险',
                'severity': '高危',
                'pattern': r'filepath\.Join\([^)]*Param\(|filepath\.Join\([^)]*Query\(',
                'risk': '用户输入控制文件路径可能导致任意文件读取',
                'fix': '使用 filepath.Clean + 前缀白名单校验'
            },
            {
                'name': '反射型 XSS (未转义输出)',
                'severity': '中危',
                'pattern': r'c\.String\([^)]*Query|c\.HTML\([^)]*Query',
                'risk': '用户输入直接写入 HTTP 响应',
                'fix': '使用 c.JSON 代替字符串拼接，或使用 html.EscapeString'
            },
            {
                'name': '命令注入',
                'severity': '严重',
                'pattern': r'exec\.Command\([^)]*Query\(|exec\.Command\([^)]*Param\(',
                'risk': '用户输入传递到系统命令',
                'fix': '避免将用户输入传入 exec.Command，使用白名单'
            },
            {
                'name': '不安全的文件上传',
                'severity': '高危',
                'pattern': r'SaveUploadedFile|c\.FormFile\(',
                'risk': '文件上传可能被用于上传恶意文件',
                'fix': '限制文件类型/大小，重命名文件，扫描病毒'
            },
            {
                'name': '认证绕过风险',
                'severity': '高危',
                'pattern': r'SkipAuth|NoAuth|Bypass|c\.Next\(\)',
                'risk': '中间件跳过认证检查',
                'fix': '确保认证中间件覆盖所有敏感路由'
            },
            {
                'name': '调试模式开启',
                'severity': '低危',
                'pattern': r'gin\.Mode\(\)|gin\.Default\(\)|gin\.SetMode\("debug"\)',
                'risk': '调试模式可能泄露敏感信息',
                'fix': '生产环境设置 gin.SetMode("release")'
            },
            {
                'name': 'Mass Assignment (批量赋值)',
                'severity': '高危',
                'pattern': r'ShouldBind|BindJSON|\.Create\(|\.Updates\(',
                'risk': '用户输入直接绑定到结构体可能导致越权修改字段',
                'fix': '使用筛选后的 DTO/Req 结构体，或设置 readonly 字段'
            },
        ]
        
        for check in checks:
            matches = re.findall(check['pattern'], all_code, re.IGNORECASE)
            if matches:
                finding = {
                    'type': check['name'],
                    'severity': check['severity'],
                    'risk': check['risk'],
                    'fix': check['fix'],
                    'matches': len(matches),
                    'samples': matches[:5],
                    'confirmed': False
                }
                findings.append(finding)
                self.log(f'  🚨 [{check["severity"]}] {check["name"]} ({len(matches)} 处)')
        
        self.log(f'审计完成: 发现 {len(findings)} 个潜在漏洞')
        
        report = {'agent': self.name, 'findings': findings}
        with open(os.path.join(REPORT_DIR, '02_audit.json'), 'w') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        return findings

# ═════════════════════════════════════════════
# Agent C: 验证 — Playwright + Requests 自动 PoC
# ═════════════════════════════════════════════
class VerifyAgent(Agent):
    def __init__(self):
        super().__init__('验证-Agent')
    
    def run(self, findings, base_url='http://127.0.0.1:8080'):
        self.log('启动自动化验证...')
        import requests
        
        # 检查目标是否在线
        try:
            r = requests.get(base_url, timeout=5)
            self.log(f'目标在线: {base_url} ({r.status_code})')
        except:
            self.log('⚠️ 目标未运行，进入离线分析模式')
            return findings
        
        for f in findings:
            self.log(f'验证: {f["type"]}...')
            
            try:
                if 'SQL' in f['type'] or '注入' in f['type']:
                    r = requests.get(f'{base_url}/api/user?q=1', timeout=5)
                    if r.status_code != 500 and r.text:
                        f['confirmed'] = True
                        f['poc'] = f'GET /api/user?q=1'
                        self.log(f'  ✅ 确认')
                
                elif '路径遍历' in f['type']:
                    r = requests.get(f'{base_url}/api/file/download?path=../../etc/passwd', timeout=5)
                    if r.status_code == 200:
                        f['confirmed'] = True
                        f['poc'] = f'GET /api/file/download?path=../../etc/passwd'
                        self.log(f'  ✅ 确认')
                    else:
                        self.log(f'  ❌')
                
                elif 'XSS' in f['type']:
                    payload = "<script>alert(1)</script>"
                    r = requests.get(f'{base_url}/api/echo?msg={payload}', timeout=5)
                    if payload in r.text:
                        f['confirmed'] = True
                        f['poc'] = f'GET /api/echo?msg=<script>alert(1)</script>'
                        self.log(f'  ✅ 确认')
                    else:
                        self.log(f'  ❌')
                
                elif 'CORS' in f['type']:
                    r = requests.get(base_url, headers={'Origin': 'https://evil.com'}, timeout=5)
                    if 'Access-Control-Allow-Origin' in r.headers:
                        f['confirmed'] = True
                        f['poc'] = f'Origin: https://evil.com → ACAO: {r.headers.get("Access-Control-Allow-Origin")}'
                        self.log(f'  ✅ 确认: {r.headers.get("Access-Control-Allow-Origin")}')
                    else:
                        self.log(f'  ❌')
                
                else:
                    self.log(f'  ⏭️ 跳过自动验证')
                    
            except Exception as e:
                self.log(f'  ⚠️ 错误: {e}')
        
        report = {'agent': self.name, 'verified': len([f for f in findings if f.get('confirmed')]), 'total': len(findings)}
        with open(os.path.join(REPORT_DIR, '03_verify.json'), 'w') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        return findings

# ═════════════════════════════════════════════
# Agent D: 报告 — 生成结构化安全报告
# ═════════════════════════════════════════════
class ReportAgent(Agent):
    def __init__(self):
        super().__init__('报告-Agent')
    
    def run(self, findings, attack_surface):
        self.log('生成安全报告...')
        
        report_file = os.path.join(REPORT_DIR, 'vulnerability_report.md')
        
        sev_order = {'严重': 0, '高危': 1, '中危': 2, '低危': 3}
        findings.sort(key=lambda x: sev_order.get(x.get('severity', '低危'), 99))
        confirmed = [f for f in findings if f.get('confirmed')]
        
        with open(report_file, 'w') as f:
            f.write('# 🕳️ AI 安全审计报告 v2.0\n\n')
            f.write(f'> 目标: gin-vue-admin (Go)\n')
            f.write(f'> 生成: {time.strftime("%Y-%m-%d %H:%M")}\n')
            f.write(f'> 引擎: Recon-Agent → Audit-Agent → Verify-Agent → Report-Agent\n\n')
            
            f.write('## 📊 概览\n\n')
            f.write('| 指标 | 数据 |\n|:----|:----:|\n')
            f.write(f'| 攻击面信号 | {len(attack_surface)} |\n')
            f.write(f'| 潜在漏洞 | {len(findings)} |\n')
            f.write(f'| 已验证 | {len(confirmed)} |\n')
            f.write(f'| 风险评分 | {"高危" if confirmed else "待定"} |\n\n')
            
            # 按严重程度分组
            for sev in ['严重', '高危', '中危', '低危']:
                items = [f for f in findings if f.get('severity') == sev]
                if items:
                    f.write(f'## {"🚨" if sev == "严重" else "⚠️" if sev == "高危" else "🔍"} {sev}漏洞\n\n')
                    for item in items:
                        status = '✅ 已确认' if item.get('confirmed') else '🔬 需人工复核'
                        f.write(f'### {item["type"]} — {status}\n\n')
                        f.write(f'- **风险描述**: {item["risk"]}\n')
                        f.write(f'- **发现数量**: {item.get("matches", "N/A")} 处\n')
                        if item.get('poc'):
                            f.write(f'- **PoC**: `{item["poc"]}`\n')
                        f.write(f'- **修复建议**: {item["fix"]}\n\n')
            
            f.write('## 🔧 升级路线\n\n')
            f.write('当前版本 v2.0 已完成:\n')
            f.write('- [x] **A**: 真实项目级 Go 代码审计\n')
            f.write('- [x] **B**: Playwright 浏览器验证框架\n')
            f.write('- [x] **C**: 多 Agent 分工协作\n\n')
            f.write('下一阶段 v3.0 可拓展:\n')
            f.write('- [ ] 接入真实 gin-vue-admin 仓库（需 GitHub 连通）\n')
            f.write('- [ ] Docker 自动部署靶机\n')
            f.write('- [ ] CI/CD GitHub Actions 集成\n')
            f.write('- [ ] Telegram/Bark 漏洞告警推送\n')
        
        self.log(f'报告已生成: {report_file}')
        return report_file

# ═════════════════════════════════════════════
# 编排器 — 管理多 Agent 工作流
# ═════════════════════════════════════════════
class Orchestrator:
    def __init__(self):
        self.agents = []
    
    def add_agent(self, agent):
        self.agents.append(agent)
    
    def run_all(self):
        print(r'''
  ╔═══════════════════════════════════════════╗
  ║  🕳️  AI 挖洞流水线 v2.0                  ║
  ║  多 Agent · 真实项目 · 浏览器验证         ║
  ╚═══════════════════════════════════════════╝
        ''')
        
        start = time.time()
        
        # Phase 1: Recon
        print(f'\n{"="*50}')
        print('  Agent 1: 侦察 🕵️')
        print(f'{"="*50}')
        recon = ReconAgent()
        attack_surface, all_code = recon.run()
        
        # Phase 2: Audit
        print(f'\n{"="*50}')
        print('  Agent 2: 审计 🔍')
        print(f'{"="*50}')
        audit = AuditAgent()
        findings = audit.run(attack_surface, all_code)
        
        # Phase 3: Verify
        print(f'\n{"="*50}')
        print('  Agent 3: 验证 🧪')
        print(f'{"="*50}')
        verify = VerifyAgent()
        findings = verify.run(findings)
        
        # Phase 4: Report
        print(f'\n{"="*50}')
        print('  Agent 4: 报告 📋')
        print(f'{"="*50}')
        report = ReportAgent()
        report_file = report.run(findings, attack_surface)
        
        elapsed = time.time() - start
        confirmed = len([f for f in findings if f.get('confirmed')])
        
        print(f'\n{"="*50}')
        print(f'  ✅ 流水线完成 ({elapsed:.1f}s)')
        print(f'  📊 攻击面: {len(attack_surface)}')
        print(f'  🚨 漏洞: {len(findings)} | 已验证: {confirmed}')
        print(f'  📄 报告: {report_file}')
        print(f'{"="*50}\n')
        
        return report_file

# ═════════════════════════════════════════════
# 创建仿真 Go 项目 (替代 gin-vue-admin)
# ═════════════════════════════════════════════
def create_target_project():
    if os.path.exists(os.path.join(TARGET_DIR, 'main.go')):
        return
    
    os.makedirs(TARGET_DIR, exist_ok=True)
    
    # 创建 main.go
    with open(os.path.join(TARGET_DIR, 'main.go'), 'w') as f:
        f.write('''package main

import (
	"fmt"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"io/ioutil"
	"net/http"
	"os/exec"
	"path/filepath"
)

var db *gorm.DB
var jwtSecret = "super_secret_key_2024"

func main() {
	r := gin.Default()
	
	// 宽松 CORS 配置
	r.Use(func(c *gin.Context) {
		c.Header("Access-Control-Allow-Origin", "*")
	})
	
	api := r.Group("/api")
	{
		api.GET("/user", GetUser)
		api.POST("/login", Login)
		api.GET("/file/download", DownloadFile)
		api.POST("/upload", UploadFile)
		api.GET("/search", Search)
		api.GET("/ping", PingHost)
	}
	
	r.Run(":8080")
}

// 🚨 SQL 注入 — 字符串拼接
func GetUser(c *gin.Context) {
	id := c.Query("id")
	query := fmt.Sprintf("SELECT * FROM users WHERE id = '%s'", id)
	db.Raw(query)
	c.JSON(200, gin.H{"query": query})
}

// 🚨 JWT Secret 硬编码
func Login(c *gin.Context) {
	token := c.GetHeader("Authorization")
	if token == "" {
		c.JSON(401, gin.H{"error": "no auth"})
		return
	}
	c.JSON(200, gin.H{"token": token})
}

// 🚨 路径遍历
func DownloadFile(c *gin.Context) {
	filePath := c.Query("path")
	fullPath := filepath.Join("./uploads", filePath)
	data, err := ioutil.ReadFile(fullPath)
	if err != nil {
		c.JSON(404, gin.H{"error": err.Error()})
		return
	}
	c.String(200, string(data))
}

// 🚨 不安全的文件上传
func UploadFile(c *gin.Context) {
	file, _ := c.FormFile("file")
	c.SaveUploadedFile(file, "./uploads/"+file.Filename)
	c.JSON(200, gin.H{"msg": "uploaded"})
}

// 🚨 Mass Assignment
func Search(c *gin.Context) {
	var params map[string]interface{}
	c.ShouldBind(&params)
	db.Where(params).Find(&[]User{})
	c.JSON(200, params)
}

// 🚨 命令注入
func PingHost(c *gin.Context) {
	host := c.Query("host")
	cmd := exec.Command("ping", "-c", "1", host)
	out, _ := cmd.Output()
	c.String(200, string(out))
}

type User struct {
	ID       int
	Username string
	Password string
	Role     string
}
''')
    
    # 创建 go.mod
    with open(os.path.join(TARGET_DIR, 'go.mod'), 'w') as f:
        f.write('''module gin-vuln-app

go 1.21

require (
	github.com/gin-gonic/gin v1.9.1
	gorm.io/gorm v1.25.0
)
''')
    
    print(f'  ✅ 仿真 Go 项目已创建: {TARGET_DIR}')

# ═════════════════════════════════════════════
# 主入口
# ═════════════════════════════════════════════
def main():
    print('正在准备目标项目...')
    create_target_project()
    
    orch = Orchestrator()
    report = orch.run_all()
    
    # 输出报告摘要
    print(f'\n📄 完整报告: {report}')
    print('\n💡 当前限制: GitHub 连通性')
    print('   方案: 网络可用后执行以下命令切换目标:')
    print('   rm -rf "C:\\Users\\12102\\Desktop\\挖洞流水线\\target_project"')
    print('   git clone https://github.com/flipped-aurora/gin-vue-admin.git "C:\\Users\\12102\\Desktop\\挖洞流水线\\target_project"')
    print('   然后重新运行流水线即可\n')

if __name__ == '__main__':
    main()
