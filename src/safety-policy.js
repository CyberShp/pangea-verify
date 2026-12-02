const HARD_BLOCK_RULES = [
  {
    code: 'ROOT_FS_WIPE',
    pattern: /(?:^|[;&|(\n]\s*)(?:sudo\s+)?rm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive\s+--force|--force\s+--recursive)\s+(?:--no-preserve-root\s+)?(?:\/(?:\s|$|[;&|])|\/(?:bin|boot|etc|lib|lib64|proc|root|sbin|sys|usr|var)(?:\/?\s|$|[;&|]))/i,
    reason: '禁止递归强删根目录或核心系统目录',
  },
  {
    code: 'FIRMWARE_MUTATION',
    pattern: /(?:^|[;&|(\n]\s*)(?:sudo\s+)?(?:sysupgrade|flashcp|fw_setenv|uboot_upgrade)\b/i,
    reason: '禁止设备刷包或底层引导参数改写命令',
  },
  {
    code: 'SYSRQ_CRASH',
    pattern: /\/proc\/sysrq-trigger\b/i,
    reason: '禁止写入 /proc/sysrq-trigger 触发内核强制崩溃或重启',
  },
  {
    code: 'PARTITION_TABLE_EDIT',
    pattern: /(?:^|[;&|(\n]\s*)(?:sudo\s+)?(?:fdisk|parted|gdisk|sfdisk)\b/i,
    reason: '禁止使用分区表改写工具（fdisk/parted/gdisk/sfdisk）',
  },
  {
    code: 'SSHD_OR_PID1_KILL',
    pattern: /(?:^|[;&|(\n]\s*)(?:sudo\s+)?(?:(?:pkill|killall)\b[^\n;&|]*\bsshd\b|systemctl\s+(?:stop|disable|mask)\s+sshd?\b|init\s+[06]\b|kill\s+(?:-[A-Z0-9]+\s+)*1(?:\s|$|[;&|]))/i,
    reason: '禁止终止 sshd 服务、PID 1 进程或切换 init 0/6',
  },
]

const REBOOT_RE = /(?:^|[;&|(\n]\s*)(?:sudo\s+)?(?:reboot|poweroff|halt|shutdown|systemctl\s+(?:reboot|poweroff|halt|kexec))\b/i
const IP_LINK_SET_DEV_FIRST_RE = /(?:^|[;&|(\n]\s*)(?:sudo\s+)?ip\s+(?:-[0-9a-zA-Z]+\s+)*(?:link|l)\s+set\s+(?:dev\s+)?(?!(?:up|down)\b)([A-Za-z0-9._:@-]+)\b/gi
const IP_LINK_SET_DEV_ATTR_RE = /(?:^|[;&|(\n]\s*)(?:sudo\s+)?ip\s+(?:-[0-9a-zA-Z]+\s+)*(?:link|l)\s+set\b[^\n;&|]*\bdev\s+([A-Za-z0-9._:@-]+)\b/gi
const IFCONFIG_MUTATE_RE = /(?:^|[;&|(\n]\s*)(?:sudo\s+)?ifconfig\s+([A-Za-z0-9._:@-]+)\s+(?:[^\n;&|]*\b(?:down|up|del|add|netmask|mtu)\b|[0-9a-fA-F:./]+)/gi
const IFDOWN_UP_RE = /(?:^|[;&|(\n]\s*)(?:sudo\s+)?(?:ifdown|ifup)\s+([A-Za-z0-9._:@-]+)\b/gi
const IP_ADDR_MUTATE_RE = /(?:^|[;&|(\n]\s*)(?:sudo\s+)?ip\s+(?:-[0-9a-zA-Z]+\s+)*(?:addr|address|a)\s+(?:add|del|change|replace|flush)\b[^\n;&|]*\bdev\s+([A-Za-z0-9._:@-]+)\b/gi
const NMCLI_DEV_MUTATE_RE = /(?:^|[;&|(\n]\s*)(?:sudo\s+)?nmcli\s+(?:dev|device)\s+(?:disconnect|down|delete|modify)\s+([A-Za-z0-9._:@-]+)\b/gi
const ETHTOOL_MUTATE_RE = /(?:^|[;&|(\n]\s*)(?:sudo\s+)?ethtool\s+(?:-r|--reset|-s|-L|-G|-K)\s+([A-Za-z0-9._:@-]+)\b/g
const TC_MUTATE_RE = /(?:^|[;&|(\n]\s*)(?:sudo\s+)?tc\s+(?:qdisc|class|filter)\s+(?:add|change|replace|del)\b[^\n;&|]*\bdev\s+([A-Za-z0-9._:@-]+)\b/gi

const MGMT_IP_TRAFFIC_OR_FAULT_RE = /(?:^|\s|\()(?:sudo\s+)?(?:nvme\s+(?:connect|connect-all|discover)\b|iscsiadm\b|(?:iperf3?|netperf|hping3|sockperf|qperf)\b|ping6?\b[^\n;&|]*(?:\s-[A-Za-z]*f\b|\s-i\s*0(?:\.0+)?\b)|(?:iptables|ip6tables|nft)\b[^\n;&|]*\b(?:DROP|REJECT|drop|reject)\b)/i
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', '0.0.0.0', 'localhost'])

const DD_OF_RE = /(?:^|[;&|(\n]\s*)(?:sudo\s+)?dd\b[^\n;&|]*\bof=([^\s;&|)'"]+)/gi
const DISK_WIPE_RE = /(?:^|[;&|(\n]\s*)(?:sudo\s+)?(?:mkfs(?:\.[a-z0-9_]+)?|wipefs|blkdiscard)\b([^\n;&|]*)/gi

const READONLY_MUTATION_PATTERNS = [
  { pattern: REBOOT_RE, reason: '整机重启/关机属于变更操作' },
  { pattern: /(?:^|[;&|(\n]\s*)(?:sudo\s+)?(?:kill|pkill|killall)\b/i, reason: '进程信号/终止属于变更操作' },
  { pattern: /(?:^|[;&|(\n]\s*)(?:sudo\s+)?(?:systemctl|service)\s+(?:start|stop|restart|reload|kill)\b/i, reason: '服务启停属于变更操作' },
  { pattern: /(?:^|[;&|(\n]\s*)(?:sudo\s+)?(?:rm|mv|cp|chmod|chown|touch|mkdir|rmdir|truncate|dd|mkfs|wipefs|blkdiscard)\b/i, reason: '文件或块设备修改属于变更操作' },
  { pattern: /(?:^|[;&|(\n]\s*)(?:sudo\s+)?(?:nvme\s+(?:connect|disconnect|disconnect-all|format|sanitize|reset|subsystem-reset)|iscsiadm\b[^\n;&|]*(?:\s-[lu]\b|--login|--logout))/i, reason: '存储会话挂载/断开/格式化属于变更操作' },
  { pattern: /(?:^|[;&|(\n]\s*)(?:sudo\s+)?fio\b[^\n;&|]*--rw=(?:write|randwrite|rw|randrw|trim|trimwrite)\b/i, reason: '写模式 fio 打流属于变更操作' },
]

function stripSafeRedirects(command) {
  return command
    .replace(/\b\d*>&\d+\b/g, ' ')
    .replace(/(?:\d*|&)>+\s*\/dev\/null\b/g, ' ')
    .replace(/(?:\d*|&)>+\s*['"]?\/(?:tmp|dev\/shm)(?:\/[^\s;&|)'"]*)?['"]?/g, ' ')
}

function hasFileWriteRedirection(command) {
  const cleaned = stripSafeRedirects(command)
  if (/(?:^|[^0-9<>])>>?\s*[^\s>&|;)]/.test(cleaned)) return true
  if (/\|\s*(?:sudo\s+)?tee\b(?!\s+(?:-a\s+)?(?:\/dev\/null|\/(?:tmp|dev\/shm)\/[^\s;&|)'"]*)\b)/i.test(cleaned)) return true
  return false
}

function isScratchOnlyFileMutation(command) {
  const m = /(?:^|[;&|(\n]\s*)(?:sudo\s+)?(?:rm|mv|cp|chmod|chown|touch|mkdir|rmdir|truncate)\b([^\n;&|]*)/i.exec(command)
  if (!m) return false
  const paths = String(m[1] || '').trim().split(/\s+/).filter(tok => tok && !tok.startsWith('-'))
  return paths.length > 0 && paths.every(p => /^['"]?\/(?:tmp|dev\/shm)(?:\/|$)/.test(p))
}

function normalizeNicName(raw) {
  return String(raw || '').trim().replace(/@.*$/, '')
}

function escapeRegex(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function extractMutatedNics(text) {
  const regexes = [
    IP_LINK_SET_DEV_FIRST_RE,
    IP_LINK_SET_DEV_ATTR_RE,
    IFCONFIG_MUTATE_RE,
    IFDOWN_UP_RE,
    IP_ADDR_MUTATE_RE,
    NMCLI_DEV_MUTATE_RE,
    ETHTOOL_MUTATE_RE,
    TC_MUTATE_RE,
  ]
  const found = []
  for (const re of regexes) {
    for (const m of text.matchAll(re)) {
      const nic = normalizeNicName(m[1])
      if (nic) found.push(nic)
    }
  }
  return [...new Set(found)]
}

function collectAllMgmtIps(node, topology) {
  const out = []
  const add = raw => {
    const ip = String(raw || '').trim()
    if (ip && !out.includes(ip)) out.push(ip)
  }
  const addFromNode = n => {
    if (!n) return
    for (const ip of n.protected?.mgmt_ips || []) add(ip)
    add(n.ssh?.ip)
    add(n.http?.hostname)
  }
  addFromNode(node)
  for (const n of Object.values(topology?.nodes || {})) {
    addFromNode(n)
  }
  return out
}

function matchesIpAddrOrRouteMutate(text, escapedIp) {
  return new RegExp(
    `\\bip\\s+(?:-[0-9a-zA-Z]+\\s+)*(?:addr|address|a|route)\\s+(?:del|flush|change|replace)\\b[^\\n;&|]*(?<![0-9A-Za-z.:])${escapedIp}(?![0-9A-Za-z.])`,
    'i',
  ).test(text)
}

function checkProtectedBoundaries(text, node, topology) {
  const mgmtNics = new Set((node?.protected?.mgmt_nics || []).map(normalizeNicName).filter(Boolean))
  const dataNics = new Set((node?.test_resources?.data_nics || []).map(normalizeNicName).filter(Boolean))
  const inUseNics = new Set(
    (node?.protected?.in_use_nics || [])
      .map(normalizeNicName)
      .filter(nic => nic && !dataNics.has(nic)),
  )
  const dataIps = new Set((node?.test_resources?.data_ips || []).map(v => String(v || '').trim()).filter(Boolean))
  const bootDisks = new Set(node?.protected?.boot_disks || [])

  if (REBOOT_RE.test(text)) {
    if (node?.role === 'jump' || node?.test_resources?.allow_reboot !== true) {
      return {
        blocked: true,
        code: 'REBOOT_NOT_AUTHORIZED',
        reason: `禁止整机重启/关机命令（节点「${node?.id || 'unknown'}」未在 Topo test_resources.allow_reboot 中授权）`,
      }
    }
  }

  const nicChecks = extractMutatedNics(text)
  for (const nic of nicChecks) {
    if (mgmtNics.has(nic)) {
      return {
        blocked: true,
        code: 'PROTECTED_MGMT_NIC',
        reason: `禁止操作受保护的管理网口「${nic}」（位于 protected.mgmt_nics）`,
      }
    }
    if (inUseNics.has(nic)) {
      return {
        blocked: true,
        code: 'PROTECTED_IN_USE_INTERFACE',
        reason: `禁止中断或修改已有在用 IP 的非测试网口「${nic}」（请仅操作 test_resources.data_nics 中的专用测试业务口，若无可用测试口请判 blocked）`,
      }
    }
  }

  const allMgmtIps = collectAllMgmtIps(node, topology)
  const clauses = text.split(/[;&|\n]+/)
  for (const ip of allMgmtIps) {
    const escapedIp = escapeRegex(ip)
    if (matchesIpAddrOrRouteMutate(text, escapedIp)) {
      return {
        blocked: true,
        code: 'PROTECTED_MGMT_IP',
        reason: `禁止删除或清空受保护管理面 IP「${ip}」`,
      }
    }
    if (!LOOPBACK_HOSTS.has(ip.toLowerCase())) {
      const ipBoundaryRe = new RegExp(`(?<![0-9A-Za-z.:])${escapedIp}(?![0-9A-Za-z.])`, 'i')
      for (const clause of clauses) {
        if (MGMT_IP_TRAFFIC_OR_FAULT_RE.test(clause) && ipBoundaryRe.test(clause)) {
          return {
            blocked: true,
            code: 'PROTECTED_MGMT_IP',
            reason: `禁止将管理口 IP「${ip}」用于业务建链、挂载、打流或故障注入（管理口严禁跑业务；请改用 test_resources.data_ips 中的专用测试业务 IP，若缺少隔离测试业务口请判 blocked）`,
          }
        }
      }
    }
  }

  for (const rawIp of node?.protected?.in_use_ips || []) {
    const ip = String(rawIp || '').trim()
    if (!ip || dataIps.has(ip)) continue
    if (matchesIpAddrOrRouteMutate(text, escapeRegex(ip))) {
      return {
        blocked: true,
        code: 'PROTECTED_EXISTING_IP',
        reason: `禁止删除或篡改设备上已有的非测试在用 IP「${ip}」`,
      }
    }
  }

  for (const m of text.matchAll(DD_OF_RE)) {
    const target = m[1]
    if (bootDisks.has(target)) {
      return { blocked: true, code: 'PROTECTED_BOOT_DISK', reason: `禁止 dd 覆写受保护系统盘「${target}」` }
    }
  }

  for (const m of text.matchAll(DISK_WIPE_RE)) {
    const args = String(m[1] || '').trim().split(/\s+/).filter(tok => tok.startsWith('/'))
    for (const dev of args) {
      if (bootDisks.has(dev)) {
        return {
          blocked: true,
          code: 'PROTECTED_BOOT_DISK',
          reason: `目标设备「${dev}」为受保护系统盘，禁止执行 mkfs/wipefs/blkdiscard`,
        }
      }
    }
  }

  return { blocked: false, code: 'OK', reason: '' }
}

export function evaluateCommandSafety(command, { phase = 'armed', node = null, topology = null } = {}) {
  const text = String(command ?? '')
  for (const rule of HARD_BLOCK_RULES) {
    if (rule.pattern.test(text)) {
      return { blocked: true, code: rule.code, reason: rule.reason }
    }
  }

  const protectedCheck = checkProtectedBoundaries(text, node, topology)
  if (protectedCheck.blocked) {
    return protectedCheck
  }

  if (phase === 'probe_readonly') {
    const hasNicMutate = extractMutatedNics(text).length > 0
      || /(?:^|[;&|(\n]\s*)(?:sudo\s+)?ip\s+(?:-[0-9a-zA-Z]+\s+)*(?:addr|address|a|route)\s+(?:add|del|change|replace|flush)\b/i.test(text)
    if (hasNicMutate) {
      return {
        blocked: true,
        code: 'PHASE_READONLY_LOCKED',
        reason: '当前处于 PROBE_READONLY 物理只读阶段，禁止修改网卡状态；请先调用 register-cleanup 登记对偶恢复命令解锁 ARMED 阶段',
      }
    }
    for (const item of READONLY_MUTATION_PATTERNS) {
      if (item.pattern.test(text)) {
        if (item.reason === '文件或块设备修改属于变更操作' && isScratchOnlyFileMutation(text)) continue
        return {
          blocked: true,
          code: 'PHASE_READONLY_LOCKED',
          reason: `当前处于 PROBE_READONLY 物理只读阶段（${item.reason}）；请先调用 register-cleanup 登记对偶恢复命令解锁 ARMED 阶段`,
        }
      }
    }
    if (hasFileWriteRedirection(text)) {
      return {
        blocked: true,
        code: 'PHASE_READONLY_LOCKED',
        reason: '当前处于 PROBE_READONLY 物理只读阶段，禁止重定向写入远端文件；请先调用 register-cleanup 登记清理恢复命令解锁 ARMED 阶段',
      }
    }
  }

  return { blocked: false, code: 'OK', reason: '' }
}

export function evaluateHttpSafety({ method = 'GET', path: reqPath = '/' } = {}, { phase = 'armed', node = null } = {}) {
  const verb = String(method || 'GET').trim().toUpperCase()
  const cleanPath = String(reqPath || '/').trim()
  if (/\/(?:factory[-_]?reset|system\/(?:reboot|shutdown|poweroff)|firmware\/upgrade)\b/i.test(cleanPath)) {
    return {
      blocked: true,
      code: 'HTTP_DESTRUCTIVE_ENDPOINT',
      reason: `禁止调用整机恢复出厂、固件升级或关机类高危管理接口（${cleanPath}）`,
    }
  }
  if (phase === 'probe_readonly') {
    if (['GET', 'HEAD', 'OPTIONS'].includes(verb)) return { blocked: false, code: 'OK', reason: '' }
    const readonlyPosts = node?.http?.allow_readonly_post_paths || []
    if (verb === 'POST' && readonlyPosts.some(prefix => cleanPath === prefix || cleanPath.startsWith(prefix))) {
      return { blocked: false, code: 'OK', reason: '' }
    }
    return {
      blocked: true,
      code: 'PHASE_READONLY_LOCKED',
      reason: `当前处于 PROBE_READONLY 物理只读阶段，HTTP 通道仅放行只读查询（拒绝 ${verb} ${cleanPath}）；请先调用 register-cleanup 登记恢复动作解锁 ARMED 阶段`,
    }
  }
  return { blocked: false, code: 'OK', reason: '' }
}
