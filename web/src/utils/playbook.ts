export interface PlaybookCmd { label: string; cmd: string }
export interface Playbook {
  title: string
  risk: string
  triage: string[]
  contain: string[]
  investigate: PlaybookCmd[]
  eradicate: string[]
  falsePositive: string[]
  refs?: string[]
}

export interface PlaybookVars {
  pid?: string; ppid?: string; exe?: string; proc?: string; parent?: string; user?: string
  file?: string; rip?: string; rport?: string; cmdline?: string; container?: string; host?: string
}

const C = {
  proc: (): PlaybookCmd[] => [
    { label: '进程详情', cmd: 'ps -o pid,ppid,user,lstart,etime,cmd -p {pid}' },
    { label: '进程树（含父子）', cmd: 'pstree -aps {pid}' },
    { label: '真实可执行文件', cmd: 'ls -l /proc/{pid}/exe; readlink -f /proc/{pid}/exe' },
    { label: '工作目录与环境变量', cmd: 'ls -l /proc/{pid}/cwd; tr "\\0" "\\n" < /proc/{pid}/environ' },
    { label: '打开的文件与网络连接', cmd: 'ls -l /proc/{pid}/fd; ss -tunap | grep "pid={pid},"' },
    { label: '可执行文件哈希（提交情报平台）', cmd: 'sha256sum {exe}; file {exe}' },
    { label: '父进程详情', cmd: 'ps -o pid,ppid,user,lstart,cmd -p {ppid}' },
  ],
  net: (): PlaybookCmd[] => [
    { label: '与远端的连接', cmd: 'ss -tunap | grep {rip}' },
    { label: '全部外连连接', cmd: 'ss -tunap state established' },
    { label: '监听端口', cmd: 'ss -tulnp' },
    { label: '临时封禁远端 IP', cmd: 'iptables -I OUTPUT -d {rip} -j DROP; iptables -I INPUT -s {rip} -j DROP' },
  ],
  file: (): PlaybookCmd[] => [
    { label: '文件属性', cmd: 'stat {file}; ls -la {file}' },
    { label: '文件类型与哈希', cmd: 'file {file}; sha256sum {file}' },
    { label: '文件内容预览', cmd: 'head -c 4096 {file} | strings | head -100' },
    { label: '所属软件包校验', cmd: 'rpm -qf {file} && rpm -Vf {file} || dpkg -S {file} && dpkg -V $(dpkg -S {file} | cut -d: -f1)' },
    { label: '取证备份（保留属性）', cmd: 'mkdir -p /root/hg-evidence && cp -a {file} /root/hg-evidence/' },
  ],
  persist: (): PlaybookCmd[] => [
    { label: '计划任务', cmd: 'ls -la /etc/cron* /var/spool/cron* 2>/dev/null; for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u $u 2>/dev/null | sed "s/^/$u: /"; done' },
    { label: 'systemd 服务与定时器', cmd: 'systemctl list-unit-files --state=enabled; systemctl list-timers --all; ls -lt /etc/systemd/system /usr/lib/systemd/system | head -30' },
    { label: '最近修改的启动项', cmd: 'find /etc/cron* /etc/systemd /etc/init.d /etc/rc.local /etc/profile* /etc/ld.so.preload /root/.bashrc /home/*/.bashrc -mtime -7 -ls 2>/dev/null' },
    { label: 'SSH 公钥', cmd: 'ls -la /root/.ssh /home/*/.ssh 2>/dev/null; cat /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys 2>/dev/null' },
    { label: 'ld.so.preload', cmd: 'cat /etc/ld.so.preload 2>/dev/null' },
  ],
  login: (): PlaybookCmd[] => [
    { label: '登录记录', cmd: 'last -a | head -30; lastb -a | head -30' },
    { label: '当前登录会话', cmd: 'w; who -a' },
    { label: 'SSH 认证日志', cmd: 'grep -Ei "accepted|failed" /var/log/secure /var/log/auth.log 2>/dev/null | tail -50' },
    { label: '用户命令历史', cmd: 'cat /root/.bash_history; ls -la /home/*/.bash_history' },
  ],
  web: (): PlaybookCmd[] => [
    { label: 'Web 访问日志（可疑请求）', cmd: 'grep -Ei "\\.(php|jsp|jspx|aspx)|cmd=|exec|eval|base64" /var/log/nginx/access.log /var/log/httpd/access_log 2>/dev/null | tail -100' },
    { label: '最近 3 天变更的 Web 文件', cmd: 'find /var/www /usr/share/nginx /opt -type f \\( -name "*.php" -o -name "*.jsp*" -o -name "*.sh" \\) -mtime -3 -ls 2>/dev/null' },
    { label: 'WebShell 特征扫描', cmd: 'grep -rlE "eval\\(|assert\\(|base64_decode|Runtime.getRuntime|ProcessBuilder" /var/www 2>/dev/null | head' },
  ],
  kill: '确认恶意后先冻结再结束进程：kill -STOP {pid}（保留现场，可做内存取证），取证完毕后 kill -9 {pid}；若父进程 {ppid} 同样可疑一并处理。',
  isolate: '高危场景下通过安全组/防火墙将主机 {host} 隔离，仅保留运维跳板访问，防止横向移动与数据外传。',
  dump: '如需内存取证：gcore -o /root/hg-evidence/core {pid}，或复制 /proc/{pid}/exe 与 /proc/{pid}/maps。',
  creds: '若怀疑已失陷：轮换该主机上的账户密码、SSH 密钥、数据库/云 API 凭据，并检查同凭据在其他主机上的使用。',
  allow: '确认为业务正常行为后，在「白名单」中按 进程路径 + 规则 精确添加，避免使用过宽的通配。',
  ticket: '在告警处置面板中记录研判结论与处置动作，便于审计复核。',
}

const reverseShell = (extra: Partial<Playbook> = {}): Playbook => ({
  title: '反弹 Shell',
  risk: '攻击者已获得命令执行能力，并将交互式 Shell 回连到外部控制端，属于入侵成功的强信号。',
  triage: [
    '核对远端地址 {rip}:{rport} 是否为公司内部运维/堡垒机地址；公网未知 IP 基本可判定为恶意。',
    '查看父进程 {parent}：若为 Web 服务（nginx/php-fpm/java/tomcat）则大概率为 WebShell 或 RCE 漏洞利用；若为 sshd/bash 则排查账户是否被盗。',
    '检查命令行中是否有 /dev/tcp、nc -e、bash -i、python -c socket 等特征。',
    '查看同主机相近时间是否有下载、提权、持久化等关联告警。',
  ],
  contain: [C.isolate, '立即封禁远端 IP {rip}（主机防火墙 + 边界防火墙）。', C.kill],
  investigate: [...C.proc(), ...C.net(), ...C.web(), ...C.login(), ...C.persist()],
  eradicate: [
    '定位并修复入口：Web 漏洞/WebShell、弱口令、被盗密钥等。',
    '清除攻击者植入的持久化（cron、systemd、authorized_keys、ld.so.preload、.bashrc）。',
    C.creds,
    '高危失陷主机建议从可信镜像重建，而不是原地清理。',
  ],
  falsePositive: ['运维人员调试网络连通性（如 nc 测试端口）可能触发，需与当事人确认。', C.allow],
  ...extra,
})

const maliciousProc = (extra: Partial<Playbook> = {}): Playbook => ({
  title: '恶意进程',
  risk: '主机上出现可疑或恶意程序执行，可能为木马、挖矿、后门或攻击工具。',
  triage: [
    '确认 {exe} 的来源：是否属于系统软件包、是否为业务部署产物。',
    '计算哈希并在威胁情报平台查询。',
    '检查进程的网络连接、CPU 占用及父进程 {parent}。',
  ],
  contain: [C.kill, C.dump],
  investigate: [...C.proc(), ...C.net(), ...C.persist()],
  eradicate: ['删除恶意文件前先备份取证（cp -a 至 /root/hg-evidence）。', '清除相关持久化项，排查入侵入口。', C.creds],
  falsePositive: [C.allow],
  ...extra,
})

const persistence = (extra: Partial<Playbook> = {}): Playbook => ({
  title: '持久化',
  risk: '启动项、计划任务、SSH 密钥等持久化位置被改动，攻击者可借此长期驻留。',
  triage: [
    '查看变更文件 {file} 的内容与差异，确认是否为变更窗口内的运维操作。',
    '核对操作进程 {proc}（{exe}）与用户 {user}：包管理器/配置管理工具（yum、apt、ansible、puppet）通常为正常。',
    '检查新增内容是否包含下载执行、反弹、Base64 等可疑命令。',
  ],
  contain: ['备份当前文件后，回滚或删除恶意条目。', '若有可疑进程正在运行，结束之。'],
  investigate: [...C.file(), ...C.persist(), ...C.proc(), ...C.login()],
  eradicate: ['全面检查其他持久化位置，攻击者常同时布置多处。', '必要时对关键配置文件执行 chattr +i 防篡改（注意先确认无 -i 被攻击者滥用）。', C.creds],
  falsePositive: ['软件安装/升级、配置管理下发会修改这些文件。', C.allow],
  ...extra,
})

const script = (extra: Partial<Playbook> = {}): Playbook => ({
  title: '恶意脚本',
  risk: '解释器执行了可疑脚本或动态代码，常见于下载执行、混淆载荷、无文件攻击。',
  triage: [
    '查看完整命令行：{cmdline}，关注 curl|wget 管道、base64 -d、eval/exec 等特征。',
    '确认脚本所在路径与来源（临时目录、隐藏目录多为恶意）。',
    '检查父进程 {parent} 与执行用户 {user}。',
  ],
  contain: [C.kill, '若脚本来自下载地址，在边界封禁该域名/IP。'],
  investigate: [...C.proc(), ...C.file(), ...C.net(), ...C.persist()],
  eradicate: ['备份并删除恶意脚本，清理其落地的二进制与持久化。', '溯源下载来源与触发入口。'],
  falsePositive: ['安装脚本（curl | bash 形式的官方安装器）、业务定时脚本可能触发。', C.allow],
  ...extra,
})

const webshell = (extra: Partial<Playbook> = {}): Playbook => ({
  title: 'WebShell / Web 入侵',
  risk: 'Web 服务进程出现异常行为，通常意味着存在 WebShell 或远程代码执行漏洞被利用。',
  triage: [
    'Web 服务（{parent}）正常情况下不应派生 shell、下载工具或写入启动项。',
    '结合访问日志定位触发请求的 URL、源 IP 与时间点（告警时间前后 1 分钟）。',
    '检查 Web 目录近期新增/修改的脚本文件。',
  ],
  contain: [C.isolate, C.kill, '在 WAF/网关上封禁攻击源 IP，临时下线受影响接口。'],
  investigate: [...C.web(), ...C.proc(), ...C.net(), ...C.persist()],
  eradicate: ['删除 WebShell（先备份取证），修复对应漏洞或升级组件。', '检查 Web 进程用户可写目录与数据库是否被篡改。', C.creds],
  falsePositive: ['部分应用会合法调用外部命令（如 ImageMagick、导出脚本），需确认业务逻辑。', C.allow],
  ...extra,
})

const intrusion = (extra: Partial<Playbook> = {}): Playbook => ({
  title: '入侵行为',
  risk: '检测到典型的入侵后行为（凭据窃取、提权、反取证、内核/进程篡改）。',
  triage: ['确认操作进程 {proc}（{exe}）与用户 {user} 是否为合法运维。', '结合登录记录判断是否存在未授权会话。'],
  contain: [C.kill, C.isolate],
  investigate: [...C.proc(), ...C.login(), ...C.persist()],
  eradicate: [C.creds, '排查入侵入口与横向移动痕迹。'],
  falsePositive: [C.allow],
  ...extra,
})

const R: Record<string, () => Playbook> = {
  'Shell Dev TCP Redirection': () => reverseShell({ title: '反弹 Shell：/dev/tcp 重定向' }),
  'Shell Stdio Redirected To Network': () => reverseShell({ title: '反弹 Shell：标准输入输出重定向到网络' }),
  'Shell Outbound Connection': () => reverseShell({ title: 'Shell 发起外连', risk: 'Shell 进程直接建立外部网络连接，常见于反弹 Shell 或下载载荷。' }),
  'Netcat Spawned With Exec Option': () => reverseShell({ title: 'Netcat 带 -e/-c 执行' }),
  'Interpreter Reverse Shell Pattern': () => reverseShell({ title: '解释器反弹 Shell（python/perl/php/ruby）' }),
  'Network Tool Executed': () => maliciousProc({
    title: '网络/扫描工具执行',
    risk: '执行了 nc/nmap/socat 等网络工具，可能用于内网探测、端口转发或反弹。',
    triage: ['确认执行人 {user} 与用途，生产主机通常不应运行此类工具。', '检查命令行 {cmdline} 中的目标地址与端口。', '查看是否伴随隧道/转发（socat、ssh -R/-L）。'],
    investigate: [...C.proc(), ...C.net(), ...C.login()],
  }),
  'Interpreter Listening Socket': () => maliciousProc({
    title: '解释器开启监听端口',
    risk: '脚本解释器监听端口，可能是正向后门（bind shell）或临时文件服务（如 python -m http.server 外传数据）。',
    triage: ['ss -tulnp 确认监听端口与绑定地址（0.0.0.0 风险更高）。', '确认是否为业务服务（Flask/Node 等）。'],
    investigate: [...C.proc(), ...C.net()],
  }),
  'ELF Executed From Temp Directory': () => maliciousProc({
    title: '临时目录执行 ELF',
    triage: ['/tmp、/dev/shm、/var/tmp 中执行二进制是木马/挖矿的典型特征。', '计算 {exe} 哈希并查询情报。', '检查文件创建时间与下载来源（结合 shell 历史和 Web 日志）。'],
  }),
  'Process Name Masquerading': () => maliciousProc({
    title: '进程名伪装',
    risk: '进程名与实际可执行路径不符（如伪装成 kworker、sshd），用于规避人工排查。',
    triage: ['对比进程名 {proc} 与实际路径 {exe}；内核线程不应存在 /proc/{pid}/exe。', '检查该文件是否属于软件包。'],
  }),
  'Crypto Miner Indicators': () => maliciousProc({
    title: '挖矿程序',
    risk: '检测到挖矿特征（xmrig、stratum 协议、矿池参数），会耗尽 CPU，通常伴随多处持久化与竞品清理。',
    triage: ['top/htop 查看 CPU 占用。', '检查命令行中的矿池地址与钱包地址。', '挖矿木马常修改 cron、systemd、ld.so.preload、authorized_keys，并篡改 ps/top。'],
    eradicate: ['先清除全部持久化，再结束进程，否则会被拉起。', '检查 /etc/ld.so.preload 与系统命令是否被替换（rpm -Va / debsums）。', '封禁矿池域名/IP，修复入口（常见为 Redis/Docker API/弱口令）。', C.creds],
  }),
  'Connection To Mining Pool Port': () => maliciousProc({
    title: '连接矿池端口',
    triage: ['确认远端 {rip}:{rport} 是否为已知矿池（3333/4444/5555/7777/14444 等）。', '定位发起连接的进程 {proc}（{exe}）。'],
    investigate: [...C.net(), ...C.proc(), ...C.persist()],
  }),
  'System Daemon Spawned Interactive Shell': () => reverseShell({
    title: '系统守护进程派生交互式 Shell',
    risk: '数据库、中间件等守护进程派生 shell，通常意味着服务被漏洞利用（如 Redis/MySQL UDF/未授权访问）。',
  }),
  'LD Preload Hijack': () => persistence({
    title: 'LD_PRELOAD 劫持',
    risk: '通过 /etc/ld.so.preload 或 LD_PRELOAD 注入共享库，可隐藏进程/文件（用户态 rootkit）。',
    triage: ['cat /etc/ld.so.preload 查看被注入的 .so。', '检查该 .so 是否属于软件包，以及创建时间。', '因 rootkit 可能篡改 ps/ls，建议使用静态编译工具或 busybox 复核。'],
    eradicate: ['清空 /etc/ld.so.preload 并删除恶意 .so（先备份）。', '重启受影响服务或主机，确保注入失效。', '全面复核系统命令完整性：rpm -Va 或 debsums -c。'],
  }),
  'Persistence File Modified': () => persistence(),
  'Persistence File Renamed Or Deleted': () => persistence({ title: '持久化文件被重命名/删除', risk: '启动项被替换或删除，可能为攻击者替换配置或清理痕迹。' }),
  'Persistence File Permission Or Owner Changed': () => persistence({ title: '持久化文件权限/属主变更', risk: '启动项权限被放宽或属主变更，可能为后续篡改做准备。' }),
  'Interpreter Executed Script From Temp Directory': () => script({ title: '执行临时目录中的脚本' }),
  'Download Piped To Interpreter': () => script({
    title: '下载内容直接管道执行',
    triage: ['从命令行 {cmdline} 中提取下载 URL，确认是否为官方安装源。', '在隔离环境下载该 URL 内容进行分析（不要直接执行）。', '检查后续是否落地二进制或写入持久化。'],
  }),
  'Interpreter Encoded Dynamic Execution': () => script({
    title: '解释器执行编码/动态代码',
    triage: ['对命令行中的 Base64/hex 内容解码分析：echo "<payload>" | base64 -d。', '关注 eval/exec/system/__import__ 等动态执行。'],
  }),
  'Script From Hidden Directory Executed': () => script({ title: '执行隐藏目录中的脚本', triage: ['隐藏目录（以 . 开头）常被用于藏匿恶意脚本。', '检查目录 {file} 下全部文件及创建时间。'] }),
  'Web Root Script Written By Web Service': () => webshell({
    title: 'Web 服务写入脚本文件（疑似 WebShell 落地）',
    triage: ['查看新写入文件 {file} 的内容，检查 eval/assert/Runtime.exec 等特征。', '与上传功能、发布流程比对，确认是否合法发布。', '在访问日志中查询对该文件的访问记录。'],
    investigate: [...C.file(), ...C.web(), ...C.proc()],
  }),
  'Web Service Spawned Abnormal Process': () => webshell(),
  'Web Service Shell With Outbound Connection': () => webshell({ title: 'Web 服务派生 Shell 并外连', investigate: [...C.net(), ...C.web(), ...C.proc(), ...C.persist()] }),
  'Web Service Wrote Persistence Location': () => webshell({ title: 'Web 服务写入持久化位置', investigate: [...C.file(), ...C.persist(), ...C.web()] }),
  'Executable Permission Set In Temp Directory': () => maliciousProc({
    title: '临时目录文件被赋予执行权限',
    risk: '在 /tmp 等目录 chmod +x，常见于下载木马后准备执行。',
    triage: ['查看文件 {file} 类型、哈希与来源。', '确认操作进程 {proc} 与父进程 {parent}。'],
    investigate: [...C.file(), ...C.proc()],
  }),
  'Sensitive Credential File Read': () => intrusion({
    title: '敏感凭据文件读取',
    risk: '非预期进程读取 /etc/shadow 等凭据文件，可能用于离线破解密码。',
    triage: ['确认读取进程 {proc}（{exe}）是否为认证相关组件（sshd、login、sudo、passwd）。', '检查是否有将文件复制、打包、外传的后续动作。'],
    eradicate: ['如确认泄露：强制重置所有本地账户密码，禁用不必要的密码登录。', C.creds],
  }),
  'SSH Private Key Read By Unexpected Process': () => intrusion({
    title: 'SSH 私钥被非预期进程读取',
    risk: '私钥被窃取后攻击者可横向登录其他主机。',
    triage: ['确认读取的私钥 {file} 及读取进程 {proc}。', '检查该私钥对应公钥在哪些主机上被授权。'],
    eradicate: ['吊销并轮换该密钥对，从所有 authorized_keys 中移除旧公钥。', '审计使用该密钥的登录记录。'],
    investigate: [...C.file(), ...C.proc(), ...C.login()],
  }),
  'Account Database Modified': () => intrusion({
    title: '账户数据库被修改',
    risk: '/etc/passwd、/etc/shadow、/etc/sudoers 等被修改，可能新增后门账户或提权。',
    triage: ['对比文件变更：awk -F: \'$3==0\' /etc/passwd 查找 UID 0 账户。', '检查 sudoers 与 /etc/sudoers.d 新增条目。', '确认修改进程是否为 useradd/passwd/配置管理工具。'],
    investigate: [{ label: 'UID 为 0 的账户', cmd: 'awk -F: \'$3==0\' /etc/passwd' }, { label: '可登录账户', cmd: 'grep -vE "nologin|false" /etc/passwd' }, { label: 'sudo 配置', cmd: 'cat /etc/sudoers; ls -la /etc/sudoers.d; cat /etc/sudoers.d/*' }, ...C.file(), ...C.login()],
    eradicate: ['删除未授权账户与 sudo 条目，锁定可疑账户：usermod -L <user>。', C.creds],
  }),
  'User Account Created Or Elevated': () => intrusion({
    title: '创建账户或提升权限',
    triage: ['确认命令行 {cmdline} 中的账户名与组（wheel/sudo/root）。', '与变更工单比对。'],
    investigate: [{ label: '最近新增账户', cmd: 'tail -5 /etc/passwd; grep -E "wheel|sudo" /etc/group' }, ...C.login(), ...C.proc()],
    eradicate: ['删除/锁定未授权账户：userdel -r <user> 或 usermod -L <user>。', C.creds],
  }),
  'System Binary Modified': () => intrusion({
    title: '系统二进制被修改',
    risk: '系统命令被替换，可能植入后门或 rootkit（如篡改 ps/netstat 隐藏进程）。',
    triage: ['使用包管理器校验完整性：rpm -Vf {file} / dpkg -V。', '确认是否处于软件升级过程中（操作进程为 yum/dnf/apt/dpkg 通常正常）。'],
    investigate: [...C.file(), { label: '全量完整性校验', cmd: 'rpm -Va 2>/dev/null | grep -E "^..5" || debsums -c' }, ...C.proc()],
    eradicate: ['从官方软件包重装被篡改命令：yum reinstall / apt install --reinstall。', '被 rootkit 感染的主机建议重建。'],
  }),
  'System Binary Renamed Or Deleted': () => intrusion({ title: '系统二进制被重命名/删除', risk: '攻击者可能用恶意程序替换原命令，或删除安全工具。', investigate: [...C.file(), ...C.proc()] }),
  'Log File Cleared Or Deleted': () => intrusion({
    title: '日志被清空/删除（反取证）',
    risk: '攻击者清除日志以掩盖痕迹，说明可能已完成入侵。',
    triage: ['确认被处理的日志 {file} 与操作进程 {proc}；logrotate 正常轮转可忽略。', '立即从集中日志平台（ES/SIEM）查看清除前的记录。'],
    contain: ['保留现场，立即导出剩余日志与 journal：journalctl --since "-2h" > /root/hg-evidence/journal.txt。', C.isolate],
    investigate: [...C.proc(), ...C.login(), { label: '日志文件状态', cmd: 'ls -la /var/log; journalctl --verify' }],
  }),
  'Shell History Tampering': () => intrusion({
    title: 'Shell 历史篡改',
    triage: ['检查是否执行了 history -c、unset HISTFILE、ln -s /dev/null ~/.bash_history。', '确认执行用户 {user} 的登录来源。'],
    investigate: [...C.login(), ...C.proc()],
  }),
  'Kernel Module Loaded': () => intrusion({
    title: '加载内核模块',
    risk: '加载未知内核模块可能为内核态 rootkit，危害极高。',
    triage: ['lsmod 与 modinfo 确认模块名、路径、签名。', '确认是否为驱动安装/系统升级。'],
    investigate: [{ label: '已加载模块', cmd: 'lsmod; dmesg | tail -50' }, { label: '模块信息', cmd: 'modinfo <module>' }, { label: '内核污染标志', cmd: 'cat /proc/sys/kernel/tainted' }, ...C.proc()],
    eradicate: ['rmmod 可能被 rootkit 拦截；确认恶意后建议直接从可信镜像重建主机。'],
  }),
  'Ptrace Process Injection': () => intrusion({
    title: 'Ptrace 进程注入',
    risk: '通过 ptrace 附加其他进程，可能注入代码或窃取内存中的凭据（如 sshd 密码）。',
    triage: ['确认调试进程 {proc} 是否为 gdb/strace 等合法调试且有人工操作。', '检查被附加的目标进程。'],
    contain: [C.kill, '临时限制 ptrace：sysctl -w kernel.yama.ptrace_scope=2。'],
  }),
  'Security Service Disabled': () => intrusion({
    title: '安全服务被停用',
    risk: '防火墙、审计、SELinux 或安全 Agent 被关闭，常为后续攻击铺路。',
    triage: ['确认命令行 {cmdline} 停用的服务。', '与运维变更比对。'],
    contain: ['立即恢复服务：systemctl start <service>；setenforce 1（如适用）。'],
    investigate: [{ label: '安全服务状态', cmd: 'systemctl status auditd firewalld falco 2>/dev/null; getenforce' }, ...C.proc(), ...C.login()],
  }),
  'Setuid Bit Set On File': () => intrusion({
    title: '文件被设置 SUID',
    risk: '为文件设置 SUID 可作为提权后门。',
    triage: ['检查文件 {file} 是否为 shell/解释器的副本。'],
    investigate: [...C.file(), { label: '全盘 SUID 文件', cmd: 'find / -xdev -perm -4000 -type f -ls 2>/dev/null' }],
    eradicate: ['移除 SUID：chmod u-s {file}，删除可疑副本。'],
  }),
  'Non Root Process Gained Root Via Setuid': () => intrusion({ title: '非 root 进程经 SUID 获得 root', risk: '可能为本地提权漏洞利用（如 pkexec、sudo 漏洞）。', triage: ['确认 SUID 程序 {exe} 是否为 sudo/su/passwd 等合法程序。', '检查系统补丁情况。'], eradicate: ['安装对应提权漏洞补丁。', C.creds] }),
  'Timestomp File Timestamps': () => intrusion({ title: '篡改文件时间戳', risk: 'touch -r/-d 修改时间戳以伪装恶意文件。', triage: ['检查被修改时间戳的文件 {file} 内容与 ctime（ctime 无法伪造）。'], investigate: [...C.file(), ...C.proc()] }),
  'Fileless Execution From Memfd': () => intrusion({ title: 'memfd 无文件执行', risk: '程序从内存匿名文件执行，规避落地检测，高度可疑。', contain: [C.dump, C.kill], investigate: [...C.proc(), ...C.net()] }),
}

const CAT: Record<string, () => Playbook> = {
  reverse_shell: () => reverseShell(),
  malicious_process: () => maliciousProc(),
  malicious_script: () => script(),
  webshell: () => webshell(),
  persistence: () => persistence(),
  intrusion: () => intrusion(),
  agent_health: () => ({
    title: '探针健康', risk: 'Agent 或 Falco 运行异常，主机处于检测盲区。',
    triage: ['确认是否为正常重启/升级。', '若无变更，排查是否被攻击者主动停用。'],
    contain: ['尽快恢复探针运行。'],
    investigate: [{ label: '服务状态', cmd: 'systemctl status falco hostguard-agent; journalctl -u falco -u hostguard-agent --since "-1h" | tail -100' }],
    eradicate: ['修复导致中断的原因（资源、驱动、配置）。'], falsePositive: ['计划内维护可忽略。'],
  }),
}

const generic = (): Playbook => intrusion({ title: '通用处置' })

export function getPlaybook(ruleName: string, category?: string): Playbook {
  const key = (ruleName || '').replace(/^HostGuard\s*-\s*/, '').trim()
  return (R[key] || CAT[category || ''] || generic)()
}

export function fill(s: string, v: PlaybookVars): string {
  return s.replace(/\{(\w+)\}/g, (m, k) => {
    const x = (v as any)[k]
    return x === undefined || x === null || x === '' ? `<${k}>` : String(x)
  })
}
