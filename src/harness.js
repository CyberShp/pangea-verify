import { OutputArchive } from './output-archive.js'
import { precisionAccess } from './precision-permit.js'
import { runHostedOperation } from './precise-runtime.js'
import { createServer } from 'node:http'
import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import { appendFile, chmod, mkdir, readFile, readdir, rename, unlink, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { redactTopology } from './topology.js'
import { evaluateCommandSafety, evaluateHttpSafety } from './safety-policy.js'
import { SshTransport } from './transport-ssh.js'
import { HttpTransport } from './transport-http.js'
import { openJournal, readJournal, topologyRoute, exclusiveSet, recoveryKey as localRecoveryKey } from './precision-journal.js'
import { checkAck, validateAck, validateSkipOnExit, confirmedRefusal } from './precision-ack.js'

const CLI_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'cli.mjs')
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/
const ACTIVE_STATUSES = new Set(['preflight', 'running'])
const MAX_TRANSCRIPT_FIELD = 16_000

export const LIVE_VERDICT_VALUES = Object.freeze(['confirmed', 'excluded', 'not_triggered', 'blocked'])

const serviceError = (message, statusCode = 400) => Object.assign(new Error(message), { statusCode })
const shellSingleQuote = text => `'${String(text ?? '').replace(/'/g, "'\\''")}'`
const posixPath = value => String(value ?? '').replaceAll('\\', '/')

const DEFAULT_STAGE0_TOOLS = ['ip', 'ethtool', 'tc', 'nvme', 'iscsiadm', 'multipath', 'fio', 'dd']

const OS_DAEMON_NOISE = new Set([
  'systemd', 'init', 'kthreadd', 'sshd', 'sh', 'bash', 'dash', 'zsh', 'ksh', 'csh',
  'ps', 'awk', 'gawk', 'mawk', 'head', 'sed', 'grep', 'sleep', 'cat', 'tr', 'cut',
  'dbus-daemon', 'dbus-broker', 'rsyslogd', 'syslogd', 'klogd', 'cron', 'crond', 'atd',
  'agetty', 'mingetty', 'getty', 'login', 'sudo', 'su', 'udevd', 'auditd', 'kauditd',
  'polkitd', 'chronyd', 'ntpd', 'irqbalance', 'networkmanager', 'wpa_supplicant', 'dhclient',
  'lvmetad', 'dmeventd', 'gssproxy', 'rpcbind', 'tuned', 'multipathd', 'containerd',
  'containerd-shim', 'dockerd', 'sshd-session',
])

export function buildPidLookupCommand(processName) {
  const quoted = shellSingleQuote(String(processName ?? '').trim())
  return `pidof ${quoted} 2>/dev/null || pgrep -x ${quoted} 2>/dev/null`
}

export function buildStage0ProbeCommand({ extraTools = [], extraSearchDirs = [], customProbeCmd = '' } = {}) {
  const tools = [...new Set([
    ...DEFAULT_STAGE0_TOOLS,
    ...(Array.isArray(extraTools) ? extraTools : [])
      .map(t => String(t || '').trim())
      .filter(t => /^[A-Za-z0-9._-]+$/.test(t)),
  ])]
  const dirs = [...new Set(
    (Array.isArray(extraSearchDirs) ? extraSearchDirs : [])
      .map(d => String(d || '').trim().replace(/\/+$/, ''))
      .filter(d => /^\/[A-Za-z0-9._/-]+$/.test(d)),
  )]
  const dirLoop = dirs.length > 0
    ? `; if [ -z "$_tp" ]; then for _d in ${dirs.map(shellSingleQuote).join(' ')}; do if [ -x "$_d/$t" ]; then _tp="$_d/$t"; break; fi; done; fi`
    : ''
  const toolProbe = [
    '_tlist=""; _tpaths=""',
    `for t in ${tools.join(' ')}; do _tp=$(command -v "$t" 2>/dev/null || true)${dirLoop}; if [ -n "$_tp" ]; then _tlist="$_tlist$t "; _tpaths="$_tpaths$t=$_tp\\n"; fi; done 2>/dev/null || true`,
    'printf \'TOOLS:%s\\n\' "$_tlist"',
    '[ -n "$_tpaths" ] && printf \'%b\' "$_tpaths" | while IFS= read -r _tpl; do [ -n "$_tpl" ] && printf \'TOOL_PATH:%s\\n\' "$_tpl"; done 2>/dev/null || true',
  ].join('; ')

  const nicHwProbe = [
    'for _np in /sys/class/net/*; do [ -e "$_np" ] || continue; _nif=${_np##*/}; [ "$_nif" = lo ] && continue',
    '_dp=$(readlink -f "$_np/device" 2>/dev/null || true); _bdf=""',
    'case "$_dp" in */[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]:*) _bdf=${_dp##*/} ;; esac',
    '_dvp=""; [ -r "$_np/dev_port" ] && read -r _dvp < "$_np/dev_port" 2>/dev/null || true',
    '_slot=""; if [ -n "$_bdf" ]; then _bp=${_bdf%.*}; for _sf in /sys/bus/pci/slots/*/address; do [ -r "$_sf" ] || continue; read -r _sa < "$_sf" 2>/dev/null || continue; case "$_bp" in "$_sa"*) _sd=${_sf%/address}; _slot=${_sd##*/}; break ;; esac; done; fi',
    '[ -n "$_bdf$_slot$_dvp" ] && printf \'NIC_HW:%s bdf=%s slot=%s dev_port=%s\\n\' "$_nif" "$_bdf" "$_slot" "$_dvp"',
    'done 2>/dev/null || true',
  ].join('; ')

  const procProbe = 'ps -eo pid=,comm=,args= 2>/dev/null | awk \'$3 !~ /^\\[/ { print "PROC:" $1 " " $2 }\' 2>/dev/null | head -n 80 2>/dev/null || true'
  const extraCmd = String(customProbeCmd || '').trim()

  return [
    'echo PANGEA_PREFLIGHT_OK',
    "printf '%s\\n' '---PANGEA_SNAP_BEGIN---'",
    'printf \'SSH_CONN:%s\\n\' "${SSH_CONNECTION:-}"',
    'ip -o route show default 2>/dev/null | (set -f; while read -r _r; do set -- $_r; while [ $# -gt 0 ]; do if [ "$1" = dev ] && [ $# -gt 1 ]; then printf \'DEF_DEV:%s\\n\' "$2"; break; fi; shift; done; done) 2>/dev/null || true',
    'ip -o addr show 2>/dev/null | while read -r _idx _if _fam _cidr _rest; do [ -n "$_if" ] && [ -n "$_fam" ] && [ -n "$_cidr" ] && printf \'ADDR:%s %s %s\\n\' "$_if" "$_fam" "$_cidr"; done 2>/dev/null || true',
    'ip -br link show 2>/dev/null | while read -r _lif _lst _lrest; do [ -n "$_lif" ] && [ -n "$_lst" ] && printf \'LINK:%s %s\\n\' "$_lif" "$_lst"; done 2>/dev/null || true',
    nicHwProbe,
    procProbe,
    ...(extraCmd ? [`( ${extraCmd} ) 2>/dev/null || true`] : []),
    toolProbe,
    "printf '%s\\n' '---PANGEA_SNAP_END---'",
    ':',
  ].join('; ')
}

function normalizeSnapNic(raw) {
  return String(raw || '').trim().replace(/@.*$/, '')
}

function normalizeSnapIp(raw) {
  return String(raw || '')
    .trim()
    .replace(/\/.*$/, '')
    .replace(/%.*$/, '')
    .replace(/^::ffff:/i, '')
}

function isLoopbackOrLinkLocalIp(ip) {
  const lower = String(ip || '').toLowerCase()
  return !lower || lower === '::1' || lower.startsWith('127.') || lower.startsWith('fe80:')
}

function normalizeControllerId(raw) {
  const s = String(raw ?? '').trim().toUpperCase()
  if (!s) return ''
  if (/^\d+$/.test(s)) return String(Number(s))
  const code = s.charCodeAt(0)
  if (s.length === 1 && code >= 65 && code <= 72) return String(code - 65)
  return s.toLowerCase()
}

function inferNicSlotPort(nic, { bdf = '', slot = '', devPort = '' } = {}) {
  let outSlot = String(slot || '').trim().replace(/^0+(\d)/, '$1')
  let outPort = ''
  const devPortTrim = String(devPort ?? '').trim()
  if (/^\d+$/.test(devPortTrim) && Number(devPortTrim) > 0) {
    outPort = String(Number(devPortTrim))
  }
  const ensMatch = /^ens(\d+)(?:f(\d+))?(?:np(\d+))?(?:d(\d+))?$/i.exec(nic)
  if (ensMatch) {
    if (!outSlot) outSlot = String(Number(ensMatch[1]))
    if (!outPort) {
      const pCandidate = ensMatch[3] ?? ensMatch[4] ?? ensMatch[2]
      if (pCandidate !== undefined) outPort = String(Number(pCandidate))
    }
  } else {
    const enpMatch = /^enp\d+s\d+(?:f(\d+))?(?:np(\d+))?(?:d(\d+))?$/i.exec(nic)
    if (enpMatch && !outPort) {
      const pCandidate = enpMatch[2] ?? enpMatch[3] ?? enpMatch[1]
      if (pCandidate !== undefined) outPort = String(Number(pCandidate))
    }
  }
  if (!outPort && bdf) {
    const fnMatch = /\.(\d+)$/.exec(bdf)
    if (fnMatch) outPort = String(Number(fnMatch[1]))
  }
  if (!outPort && devPortTrim === '0') {
    outPort = '0'
  }
  return { slot: outSlot, port: outPort }
}

function parseArrayPortLine(rawBody) {
  const text = String(rawBody || '').trim()
  if (!text) return null
  const kv = {}
  for (const m of text.matchAll(/\b(id|port_id|logical_port|nic|dev|ip|ips|state|link|ctrl|slot|port)=([^\s,;]+)/gi)) {
    kv[m[1].toLowerCase()] = m[2]
  }
  let logicalId = kv.id || kv.port_id || kv.logical_port || ''
  let ctrl = kv.ctrl ? normalizeControllerId(kv.ctrl) : ''
  let slot = kv.slot !== undefined ? String(Number(kv.slot)) : ''
  let port = kv.port !== undefined ? String(Number(kv.port)) : ''

  const dotMatch = /\b(?:(CTE|CT|ENG|SP|CTRL_?)([0-9A-Da-d])\.)?(?:(IOM|HBA|ETH|SLOT|MOD)(\d+)\.)?P(\d+)\b/i.exec(text)
  if (dotMatch) {
    if (!logicalId) logicalId = dotMatch[0].toUpperCase()
    if (!ctrl && dotMatch[2] !== undefined) ctrl = normalizeControllerId(dotMatch[2])
    if (!slot && dotMatch[4] !== undefined) slot = String(Number(dotMatch[4]))
    if (!port && dotMatch[5] !== undefined) port = String(Number(dotMatch[5]))
  }
  if (!logicalId && slot !== '' && port !== '') {
    logicalId = ctrl !== '' ? `CTE${ctrl}.IOM${slot}.P${port}` : `IOM${slot}.P${port}`
  }
  if (!logicalId) return null

  const nicMatch = kv.nic || kv.dev || (/\b((?:eth|ens|enp|eno|bond)\w+)\b/i.exec(text)?.[1] ?? '')
  const stateMatch = kv.state || kv.link || (/\b(LINK_UP|LINK_DOWN|UP|DOWN|ONLINE|OFFLINE)\b/i.exec(text)?.[1] ?? '')
  const ips = []
  if (kv.ip || kv.ips) {
    for (const part of String(kv.ip || kv.ips).split(',')) {
      const clean = normalizeSnapIp(part)
      if (clean && !isLoopbackOrLinkLocalIp(clean)) ips.push(clean)
    }
  }
  for (const ipMatch of text.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\b/g)) {
    const clean = normalizeSnapIp(ipMatch[0])
    if (clean && !isLoopbackOrLinkLocalIp(clean) && !ips.includes(clean)) ips.push(clean)
  }

  return {
    id: logicalId,
    kind: 'array_port',
    logical_port: logicalId,
    nic: normalizeSnapNic(nicMatch) || logicalId,
    controller: ctrl,
    slot,
    port,
    bdf: '',
    state: stateMatch ? stateMatch.toUpperCase() : '',
    ips,
  }
}

function parseSlotExpressions(specsOrText) {
  const rawItems = Array.isArray(specsOrText) ? specsOrText : [specsOrText]
  const parsed = []
  const seenKey = new Set()
  const pushSpec = spec => {
    const key = `${spec.controller}|${spec.slot}|${spec.port}|${spec.bdf || ''}|${spec.direct || ''}`
    if (seenKey.has(key)) return
    seenKey.add(key)
    parsed.push(spec)
  }

  for (const rawItem of rawItems) {
    const text = String(rawItem ?? '').trim()
    if (!text) continue

    // 1. Structured CTE0.IOM1.P0 / SPA.IOM0.P1 / 0/1/0
    for (const m of text.matchAll(/\b(?:(?:CTE|CT|ENG|CTRL_?|CONTROLLER_?|SP)([0-9A-Da-d])\s*[./_-]\s*)?(?:IOM|SLOT|MOD|HBA)(\d+)\s*[./_-]\s*(?:P|PORT)(\d+)\b/gi)) {
      const ctrl = m[1] !== undefined ? normalizeControllerId(m[1]) : ''
      const slot = String(Number(m[2]))
      const port = String(Number(m[3]))
      pushSpec({
        raw: m[0],
        controller: ctrl,
        slot,
        port,
        canonical: ctrl !== '' ? `CTE${ctrl}.IOM${slot}.P${port}` : `IOM${slot}.P${port}`,
      })
    }

    // 2. Chinese expressions: 0控1槽0口 / A控2槽1口 / 1槽0口和1口 / 槽位2端口1
    const cnRe = /(?:([0-9A-Da-d])\s*控|控制器\s*([0-9A-Da-d]))?\s*(?:第?\s*(\d+)\s*(?:号)?(?:卡?槽位?|接口卡|板卡|IOM)|(?:卡?槽位?|接口卡|IOM)\s*(\d+))\s*[,，\s]*(?:第?\s*(\d+)\s*(?:号)?(?:端?口|网口|口|P)|(?:端?口|网口|P)\s*(\d+))((?:\s*(?:和|、|\/|,|，|及|与)\s*(?:第?\s*\d+\s*(?:号)?(?:端?口|网口|口|P)?|(?:端?口|网口|P)\s*\d+))*)/gi
    for (const m of text.matchAll(cnRe)) {
      const ctrl = normalizeControllerId(m[1] ?? m[2] ?? '')
      const slot = String(Number(m[3] ?? m[4]))
      const firstPort = String(Number(m[5] ?? m[6]))
      const ports = [firstPort]
      const tail = m[7] || ''
      for (const pm of tail.matchAll(/(\d+)/g)) {
        const p = String(Number(pm[1]))
        if (!ports.includes(p)) ports.push(p)
      }
      for (const port of ports) {
        pushSpec({
          raw: m[0].trim(),
          controller: ctrl,
          slot,
          port,
          canonical: ctrl !== '' ? `CTE${ctrl}.IOM${slot}.P${port}` : `IOM${slot}.P${port}`,
        })
      }
    }

    // 3. English / compact slot-port: Controller A Slot 1 Port 0 / slot 2 port 1 / s1p0 / c0s1p0
    for (const m of text.matchAll(/\b(?:(?:ctrl|controller|c)\s*([0-9a-d])\s*[,/_-]?\s*)?(?:slot|card|s)\s*(\d+)\s*[,/_-]?\s*(?:port|p)\s*(\d+)\b/gi)) {
      const ctrl = m[1] !== undefined ? normalizeControllerId(m[1]) : ''
      const slot = String(Number(m[2]))
      const port = String(Number(m[3]))
      pushSpec({
        raw: m[0],
        controller: ctrl,
        slot,
        port,
        canonical: ctrl !== '' ? `CTE${ctrl}.IOM${slot}.P${port}` : `IOM${slot}.P${port}`,
      })
    }

    // 4. PCI BDF: 0000:3b:00.1 or 3b:00.1
    for (const m of text.matchAll(/\b(?:[0-9a-f]{4}:)?([0-9a-f]{2}:[0-9a-f]{2}\.[0-7])\b/gi)) {
      pushSpec({ raw: m[0], controller: '', slot: '', port: '', bdf: m[1].toLowerCase(), canonical: m[0].toLowerCase() })
    }

    // 5. Explicit short token in port_slots array (e.g. direct NIC or port alias)
    if (Array.isArray(specsOrText) && /^[A-Za-z0-9._:-]{2,32}$/.test(text)) {
      pushSpec({ raw: text, controller: '', slot: '', port: '', direct: text.toLowerCase(), canonical: text })
    }
  }
  return parsed
}

export function resolvePortSlotSpecs(specsOrText, portMap = []) {
  const specs = parseSlotExpressions(specsOrText)
  const entries = Array.isArray(portMap) ? portMap : []
  const matchedEntries = []
  const matchedNics = new Set()
  const matchedIps = new Set()
  const hasExplicitCtrlEntries = entries.some(e => e.controller !== undefined && e.controller !== '')

  for (const spec of specs) {
    for (const entry of entries) {
      let hit = false
      if (spec.direct) {
        const d = spec.direct
        if (
          String(entry.id || '').toLowerCase() === d
          || String(entry.nic || '').toLowerCase() === d
          || String(entry.logical_port || '').toLowerCase() === d
        ) {
          hit = true
        }
      } else if (spec.bdf && entry.bdf) {
        if (String(entry.bdf).toLowerCase().endsWith(spec.bdf)) hit = true
      } else if (spec.slot !== '' && spec.port !== '') {
        const slotMatches = String(entry.slot ?? '') === spec.slot
        const portMatches = String(entry.port ?? '') === spec.port
        const entryCtrl = String(entry.controller ?? '')
        const ctrlMatches = !spec.controller
          || entryCtrl === spec.controller
          || (!hasExplicitCtrlEntries && entryCtrl === '')
        if (slotMatches && portMatches && ctrlMatches) hit = true
      }
      if (hit) {
        if (!matchedEntries.includes(entry)) matchedEntries.push(entry)
        if (entry.nic) matchedNics.add(entry.nic)
        if (entry.logical_port) matchedNics.add(entry.logical_port)
        for (const ip of entry.ips || []) matchedIps.add(ip)
      }
    }
  }

  return {
    specs,
    matched_ports: matchedEntries,
    nics: [...matchedNics],
    ips: [...matchedIps],
  }
}

export function parseStage0Snapshot(
  stdout,
  {
    sshIp = '',
    configuredMgmtIps = [],
    configuredMgmtNics = [],
    dataIps = [],
    dataNics = [],
    portSlots = [],
    slotHintText = '',
    strictIsolation = false,
  } = {},
) {
  const text = String(stdout ?? '')
  const beginMarker = '---PANGEA_SNAP_BEGIN---'
  const endMarker = '---PANGEA_SNAP_END---'
  const beginIdx = text.indexOf(beginMarker)
  if (beginIdx === -1) return null
  const contentStart = beginIdx + beginMarker.length
  const endIdx = text.indexOf(endMarker, contentStart)
  const block = endIdx === -1 ? text.slice(contentStart) : text.slice(contentStart, endIdx)

  let sshLocalIp = ''
  const defDevs = []
  const ipsByNic = new Map()
  const allSeenNics = new Set()
  const linkStates = {}
  const toolList = []
  const toolPaths = {}
  const nicHwByNic = new Map()
  const arrayPorts = []
  const daemonPidsByName = new Map()

  const addNicIp = (nic, ip) => {
    if (!ipsByNic.has(nic)) ipsByNic.set(nic, [])
    const arr = ipsByNic.get(nic)
    if (!arr.includes(ip)) arr.push(ip)
  }

  for (const rawLine of block.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line) continue
    if (line.startsWith('SSH_CONN:')) {
      const tokens = line.slice('SSH_CONN:'.length).trim().split(/\s+/).filter(Boolean)
      if (tokens.length >= 3) sshLocalIp = normalizeSnapIp(tokens[2])
    } else if (line.startsWith('DEF_DEV:')) {
      const dev = normalizeSnapNic(line.slice('DEF_DEV:'.length).trim().split(/\s+/)[0])
      if (dev && dev !== 'lo' && !defDevs.includes(dev)) {
        defDevs.push(dev)
        allSeenNics.add(dev)
      }
    } else if (line.startsWith('ADDR:')) {
      const parts = line.slice('ADDR:'.length).trim().split(/\s+/)
      const offset = /^\d+:$/.test(parts[0] || '') ? 1 : 0
      const nic = normalizeSnapNic(parts[offset])
      const ip = normalizeSnapIp(parts[offset + 2] || '')
      if (!nic || nic === 'lo') continue
      allSeenNics.add(nic)
      if (ip && !isLoopbackOrLinkLocalIp(ip)) {
        addNicIp(nic, ip)
      }
    } else if (line.startsWith('LINK:')) {
      const [rawNic, rawState] = line.slice('LINK:'.length).trim().split(/\s+/)
      const nic = normalizeSnapNic(rawNic)
      if (!nic || nic === 'lo') continue
      allSeenNics.add(nic)
      if (rawState) linkStates[nic] = rawState
    } else if (line.startsWith('NIC_HW:')) {
      const body = line.slice('NIC_HW:'.length).trim()
      const firstSpace = body.indexOf(' ')
      const nic = normalizeSnapNic(firstSpace === -1 ? body : body.slice(0, firstSpace))
      if (!nic || nic === 'lo') continue
      allSeenNics.add(nic)
      const rest = firstSpace === -1 ? '' : body.slice(firstSpace + 1)
      const bdf = /\bbdf=([^\s]*)/.exec(rest)?.[1] || ''
      const slot = /\bslot=([^\s]*)/.exec(rest)?.[1] || ''
      const devPort = /\bdev_port=([^\s]*)/.exec(rest)?.[1] || ''
      nicHwByNic.set(nic, { bdf, slot, devPort })
    } else if (line.startsWith('ARRAY_PORT:')) {
      const parsedPort = parseArrayPortLine(line.slice('ARRAY_PORT:'.length))
      if (parsedPort) arrayPorts.push(parsedPort)
    } else if (line.startsWith('PROC:')) {
      const m = /^(\d+)\s+(\S+)/.exec(line.slice('PROC:'.length).trim())
      if (m) {
        const [, pid, rawComm] = m
        const comm = rawComm.replace(/^.*\//, '').trim()
        const lower = comm.toLowerCase()
        if (comm && !OS_DAEMON_NOISE.has(lower) && !lower.startsWith('systemd-') && !lower.startsWith('kworker')) {
          if (!daemonPidsByName.has(comm)) daemonPidsByName.set(comm, [])
          const list = daemonPidsByName.get(comm)
          if (!list.includes(pid)) list.push(pid)
        }
      }
    } else if (line.startsWith('TOOL_PATH:')) {
      const eq = line.indexOf('=', 'TOOL_PATH:'.length)
      if (eq > 'TOOL_PATH:'.length) {
        const tName = line.slice('TOOL_PATH:'.length, eq).trim()
        const tPath = line.slice(eq + 1).trim()
        if (tName && tPath) {
          toolPaths[tName] = tPath
          if (!toolList.includes(tName)) toolList.push(tName)
        }
      }
    } else if (line.startsWith('TOOLS:')) {
      for (const tok of line.slice('TOOLS:'.length).trim().split(/\s+/).filter(Boolean)) {
        if (!toolList.includes(tok)) toolList.push(tok)
      }
    }
  }

  const portMap = [...arrayPorts]
  for (const nic of allSeenNics) {
    const hw = nicHwByNic.get(nic) || {}
    const { slot, port } = inferNicSlotPort(nic, hw)
    portMap.push({
      id: nic,
      kind: 'host_nic',
      nic,
      controller: '',
      slot,
      port,
      bdf: hw.bdf || '',
      state: linkStates[nic] || '',
      ips: [...(ipsByNic.get(nic) || [])],
    })
  }

  const cleanPortSlots = (Array.isArray(portSlots) ? portSlots : [])
    .map(s => String(s || '').trim())
    .filter(Boolean)
  const slotSources = [
    ...cleanPortSlots,
    ...(slotHintText ? [String(slotHintText)] : []),
  ]
  const slotResolution = slotSources.length > 0
    ? resolvePortSlotSpecs(slotSources, portMap)
    : { specs: [], matched_ports: [], nics: [], ips: [] }

  const cfgMgmtNics = (Array.isArray(configuredMgmtNics) ? configuredMgmtNics : [])
    .map(normalizeSnapNic)
    .filter(n => n && n !== 'lo')
  const cfgMgmtIps = (Array.isArray(configuredMgmtIps) ? configuredMgmtIps : [])
    .map(normalizeSnapIp)
    .filter(Boolean)
  const explicitMgmtIpSet = new Set(cfgMgmtIps)
  const explicitDataNicList = (Array.isArray(dataNics) ? dataNics : [])
    .map(normalizeSnapNic)
    .filter(n => n && n !== 'lo')
  const cfgDataNicList = [...new Set([
    ...explicitDataNicList,
    ...slotResolution.nics.map(normalizeSnapNic).filter(n => n && n !== 'lo'),
  ])]
  const cfgDataNicSet = new Set(cfgDataNicList)
  const explicitDataIpList = (Array.isArray(dataIps) ? dataIps : [])
    .map(normalizeSnapIp)
    .filter(Boolean)
  const cfgDataIpList = [...new Set([
    ...explicitDataIpList,
    ...slotResolution.ips.map(normalizeSnapIp).filter(Boolean),
  ])]
  const cfgDataIpSet = new Set(cfgDataIpList)
  const cleanSshIp = normalizeSnapIp(sshIp)

  const mgmtSeedIps = new Set(cfgMgmtIps)
  if (cleanSshIp && (!isLoopbackOrLinkLocalIp(cleanSshIp) || explicitMgmtIpSet.has(cleanSshIp))) {
    mgmtSeedIps.add(cleanSshIp)
  }
  if (sshLocalIp && (!isLoopbackOrLinkLocalIp(sshLocalIp) || explicitMgmtIpSet.has(sshLocalIp))) {
    mgmtSeedIps.add(sshLocalIp)
  }

  const mgmtNicSet = new Set(cfgMgmtNics)
  for (const [nic, nicIps] of ipsByNic.entries()) {
    if (nicIps.some(ip => mgmtSeedIps.has(ip))) {
      mgmtNicSet.add(nic)
    }
  }
  for (const dev of defDevs) {
    if (!cfgDataNicSet.has(dev)) {
      mgmtNicSet.add(dev)
    }
  }

  const mgmtIpSet = new Set(mgmtSeedIps)
  for (const nic of mgmtNicSet) {
    for (const ip of ipsByNic.get(nic) || []) {
      mgmtIpSet.add(ip)
    }
  }

  const whitelistedDataNicSet = new Set(cfgDataNicList.filter(nic => !mgmtNicSet.has(nic)))
  const whitelistedDataIpSet = new Set(cfgDataIpList.filter(ip => !mgmtIpSet.has(ip)))
  const unlistedInUseNicSet = new Set()
  const unlistedInUseIpSet = new Set()

  for (const [nic, nicIps] of ipsByNic.entries()) {
    if (mgmtNicSet.has(nic)) continue
    if (cfgDataNicSet.has(nic)) {
      whitelistedDataNicSet.add(nic)
      for (const ip of nicIps) {
        if (!mgmtIpSet.has(ip)) whitelistedDataIpSet.add(ip)
      }
      continue
    }
    const nonMgmtIps = nicIps.filter(ip => !mgmtIpSet.has(ip))
    if (nonMgmtIps.length === 0) continue
    let hasUnlisted = false
    for (const ip of nonMgmtIps) {
      if (cfgDataIpSet.has(ip)) {
        whitelistedDataIpSet.add(ip)
      } else {
        hasUnlisted = true
        unlistedInUseIpSet.add(ip)
      }
    }
    if (hasUnlisted) {
      unlistedInUseNicSet.add(nic)
    } else {
      whitelistedDataNicSet.add(nic)
    }
  }

  const unconfiguredNics = []
  for (const nic of allSeenNics) {
    if (mgmtNicSet.has(nic)) continue
    if ((ipsByNic.get(nic) || []).length === 0) {
      unconfiguredNics.push(nic)
    }
  }

  const hasExplicitWhitelist = explicitDataNicList.length > 0 || explicitDataIpList.length > 0 || cleanPortSlots.length > 0
  const enforceInUseLock = strictIsolation === true || hasExplicitWhitelist
  const nonMgmtPortMap = portMap.filter(entry => !mgmtNicSet.has(entry.nic))
  const availableDataNics = enforceInUseLock
    ? [...new Set([...whitelistedDataNicSet, ...unconfiguredNics])]
    : [...new Set([
      ...whitelistedDataNicSet,
      ...unlistedInUseNicSet,
      ...unconfiguredNics,
      ...nonMgmtPortMap.filter(e => e.kind === 'array_port').map(e => e.logical_port || e.nic),
    ])]
  const availableDataIps = enforceInUseLock
    ? [...whitelistedDataIpSet]
    : [...new Set([
      ...whitelistedDataIpSet,
      ...unlistedInUseIpSet,
      ...nonMgmtPortMap.flatMap(e => (e.ips || []).filter(ip => !mgmtIpSet.has(ip))),
    ])]

  const discoveredDaemons = [...daemonPidsByName.entries()].map(([name, pids]) => ({ name, pids }))

  return {
    mgmt_nics: [...mgmtNicSet],
    mgmt_ips: [...mgmtIpSet],
    whitelisted_data_nics: [...whitelistedDataNicSet],
    whitelisted_data_ips: [...whitelistedDataIpSet],
    unlisted_in_use_nics: [...unlistedInUseNicSet],
    unlisted_in_use_ips: [...unlistedInUseIpSet],
    unconfigured_nics: unconfiguredNics,
    enforce_in_use_lock: enforceInUseLock,
    available_data_nics: availableDataNics,
    available_data_ips: availableDataIps,
    link_states: linkStates,
    available_tools: toolList,
    ...(Object.keys(toolPaths).length > 0 ? { tool_paths: toolPaths } : {}),
    port_map: nonMgmtPortMap,
    ...(slotResolution.specs.length > 0 ? {
      resolved_slot_specs: slotResolution.specs,
      resolved_ports: slotResolution.matched_ports.filter(entry => !mgmtNicSet.has(entry.nic)),
    } : {}),
    ...(discoveredDaemons.length > 0 ? { discovered_daemons: discoveredDaemons } : {}),
  }
}

function parsePidList(stdout) {
  return [...new Set(String(stdout || '').trim().split(/\s+/).filter(tok => /^\d+$/.test(tok)))]
}

function truncateOutput(text) {
  const value = String(text ?? '')
  if (value.length <= MAX_TRANSCRIPT_FIELD) return value
  return `${value.slice(0, 7500)}\n…（输出过长，中间已省略 ${value.length - 15000} 字符）…\n${value.slice(-7500)}`
}

function safeTokenEqual(provided, expected) {
  const a = Buffer.from(String(provided ?? ''), 'utf8')
  const b = Buffer.from(String(expected ?? ''), 'utf8')
  if (a.length !== b.length) return false
  return timingSafeEqual(a, b)
}

async function writeAtomicJson(filePath, value) {
  const dir = path.dirname(filePath)
  await mkdir(dir, { recursive: true })
  const tmp = `${filePath}.${process.pid}.${randomUUID().slice(0, 8)}.tmp`
  await writeFile(tmp, `${JSON.stringify(value, null, 2)}\n`, 'utf8')
  await rename(tmp, filePath)
}

function readBodyJson(req, limit = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let total = 0
    const chunks = []
    req.on('data', chunk => {
      total += chunk.length
      if (total > limit) {
        reject(serviceError('请求体过大', 413))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8').trim()
        resolve(raw ? JSON.parse(raw) : {})
      } catch {
        reject(serviceError('无效的 JSON 请求体', 400))
      }
    })
    req.on('error', reject)
  })
}

export function hasPositiveHitCount(hits) {
  const text = String(hits ?? '').trim()
  if (!text) return false
  const matches = text.match(/(?:=|:\s*|hit[s]?\s*[:=]?\s*)(\d+)/gi)
  if (matches && matches.length) {
    return matches.some(m => {
      const num = m.match(/(\d+)/)
      return num && Number(num[1]) > 0
    })
  }
  return /^\d+$/.test(text) && Number(text) > 0
}

export function validateVerificationResult(result, { targetKeys = [], validCommandIds = new Set(), requireNonZeroHits = false } = {}) {
  if (!result || typeof result !== 'object' || Array.isArray(result)) {
    return { ok: false, error: '结果 JSON 必须是对象' }
  }
  if (!Array.isArray(result.items) || result.items.length === 0) {
    return { ok: false, error: '结果 JSON 必须包含非空 items 数组' }
  }
  const expectedSet = new Set(targetKeys)
  const seen = new Set()
  const normalizedItems = []
  for (const item of result.items) {
    if (!item || typeof item !== 'object') return { ok: false, error: 'items 元素必须是对象' }
    const targetKey = typeof item.target_key === 'string' ? item.target_key.trim() : ''
    if (!targetKey) return { ok: false, error: 'items[].target_key 不能为空' }
    if (expectedSet.size > 0 && !expectedSet.has(targetKey)) {
      return { ok: false, error: `items[].target_key「${targetKey}」不在本次核验目标列表中` }
    }
    if (seen.has(targetKey)) return { ok: false, error: `items[].target_key「${targetKey}」重复` }
    seen.add(targetKey)
    const verdict = typeof item.verdict === 'string' ? item.verdict.trim() : ''
    if (!LIVE_VERDICT_VALUES.includes(verdict)) {
      return { ok: false, error: `items[${targetKey}].verdict 无效（须为 ${LIVE_VERDICT_VALUES.join(' / ')}）` }
    }
    const hits = typeof item.hits === 'string' ? item.hits.trim() : ''
    const evidenceIds = Array.isArray(item.evidence_command_ids)
      ? [...new Set(item.evidence_command_ids.map(v => typeof v === 'string' ? v.trim() : '').filter(Boolean))]
      : []
    if (verdict !== 'blocked' && evidenceIds.length === 0) {
      return { ok: false, error: `items[${targetKey}] 给出 ${verdict} 结论时必须提供至少一条真实 evidence_command_ids` }
    }
    for (const cmdId of evidenceIds) {
      if (!validCommandIds.has(cmdId)) {
        return { ok: false, error: `items[${targetKey}] 引用了不存在的 command_id「${cmdId}」（必须引用宿主网关实际返回的 command_id）` }
      }
    }
    normalizedItems.push({
      target_key: targetKey,
      verdict,
      hits,
      evidence_command_ids: evidenceIds,
      observed_behavior: typeof item.observed_behavior === 'string' ? item.observed_behavior.trim() : '',
      cleanup_verified: item.cleanup_verified === true,
      notes: typeof item.notes === 'string' ? item.notes.trim() : '',
    })
  }
  for (const key of expectedSet) {
    if (!seen.has(key)) return { ok: false, error: `缺少目标「${key}」的核验结论` }
  }
  return {
    ok: true,
    value: {
      summary: typeof result.summary === 'string' ? result.summary.trim() : '',
      items: normalizedItems,
    },
  }
}

export async function startGatewaySession({
  sessionId = `gw-${randomUUID().slice(0, 8)}`,
  resolvedTopology,
  transcriptPath,
  gatewayConfigPath = '',
  maxCalls = null,
  initialPhase = 'probe_readonly',
  actorPhaseLabel = 'worker',
  signal = null,
  onStateChange = null,
  isRequestIntakeClosed = null,
  isDuplicateObservation = null,
  beforeWorkerRequest = null,
  onWorkerOperation = null,
  idleTimeoutMs = 0,
  onShutdown = null,
  exclusiveTargets = [],
  recoveryKey,
  requireObservedEffect = false,
  journalLockDir,
  authorizePrecision,
  precisionReplay,
  recoveryPoll,
  takeover = null,
} = {}) {
  const exclusive = exclusiveSet(exclusiveTargets)
  const key = localRecoveryKey(recoveryKey)
  if (!resolvedTopology?.nodes) throw new Error('resolvedTopology 不能为空')
  if (!transcriptPath) throw new Error('transcriptPath 不能为空')
  await mkdir(path.dirname(transcriptPath), { recursive: true })

  const runtimeTopology = {
    ...resolvedTopology,
    nodes: Object.fromEntries(
      Object.entries(resolvedTopology.nodes || {}).map(([id, n]) => [
        id,
        {
          ...n,
          ...((authorizePrecision||precisionReplay)&&n.ssh?{ssh:{...n.ssh}}:{}),
          protected: {
            mgmt_ips: [...(n.protected?.mgmt_ips || [])],
            mgmt_nics: [...(n.protected?.mgmt_nics || [])],
            boot_disks: [...(n.protected?.boot_disks || [])],
            ...(n.protected?.strict_isolation === true ? { strict_isolation: true } : {}),
            ...(Array.isArray(n.protected?.in_use_nics) ? { in_use_nics: [...n.protected.in_use_nics] } : {}),
            ...(Array.isArray(n.protected?.in_use_ips) ? { in_use_ips: [...n.protected.in_use_ips] } : {}),
          },
          test_resources: {
            ...(n.test_resources || {}),
            data_nics: [...(n.test_resources?.data_nics || [])],
            data_ips: [...(n.test_resources?.data_ips || [])],
            ...(Array.isArray(n.test_resources?.port_slots) ? { port_slots: [...n.test_resources.port_slots] } : {}),
          },
        },
      ]),
    ),
  }

  const effectiveMaxCalls = Number.isInteger(maxCalls) && maxCalls > 0 ? maxCalls : null
  const access=precisionAccess({sessionId,topology:runtimeTopology,exclusive,authorizePrecision,precisionReplay,takeover})
  await access.renew()
  const ssh = new SshTransport(runtimeTopology)
  const httpTransport = new HttpTransport(runtimeTopology)
  const validCommandIds = new Set()
  const registeredCleanups = []
  let seq = 0
  let callsUsed = 0
  let phase = initialPhase === 'armed' ? 'armed' : 'probe_readonly'
  const token = randomBytes(32).toString('hex')
  let idleTimer = null
  let closeHandle = null
  let transcriptChain = Promise.resolve()
  const bumpIdleTimer = () => {
    if (!Number.isFinite(idleTimeoutMs) || idleTimeoutMs <= 0) return
    clearTimeout(idleTimer)
    idleTimer = setTimeout(() => {
      void Promise.resolve(closeHandle?.({ runCleanups: true })).finally(() => onShutdown?.('idle_timeout'))
    }, idleTimeoutMs)
    idleTimer.unref?.()
  }

  const requireNode = target => {
    const id = String(target || '').trim()
    const node = runtimeTopology.nodes?.[id]
    if (!node) throw serviceError(`未知拓扑节点「${id}」（可用节点：${Object.keys(runtimeTopology.nodes).join(', ')}）`, 400)
    return node
  }

  const applyRuntimeNodeProtection = (
    nodeId,
    {
      mgmt_nics: mgmtNics = [],
      mgmt_ips: mgmtIps = [],
      in_use_nics: inUseNics = [],
      in_use_ips: inUseIps = [],
      whitelisted_nics: whitelistedNics = [],
      whitelisted_ips: whitelistedIps = [],
    } = {},
  ) => {
    const node = requireNode(nodeId)
    const cleanStrs = list => (Array.isArray(list) ? list : []).map(s => String(s || '').trim()).filter(Boolean)
    const cleanNics = list => cleanStrs(list).map(normalizeSnapNic).filter(Boolean)
    const mergedMgmtNics = [...new Set([...(node.protected?.mgmt_nics || []), ...cleanNics(mgmtNics)])]
    const mergedMgmtIps = [...new Set([...(node.protected?.mgmt_ips || []), ...cleanStrs(mgmtIps)])]
    const mgmtNicLookup = new Set(mergedMgmtNics)
    const mgmtIpLookup = new Set(mergedMgmtIps)

    const mergedDataNics = [...new Set([
      ...(node.test_resources?.data_nics || []).map(normalizeSnapNic).filter(Boolean),
      ...cleanNics(whitelistedNics).filter(nic => !mgmtNicLookup.has(nic)),
    ])]
    const mergedDataIps = [...new Set([
      ...(node.test_resources?.data_ips || []).map(s => String(s || '').trim()).filter(Boolean),
      ...cleanStrs(whitelistedIps).filter(ip => !mgmtIpLookup.has(ip)),
    ])]
    node.test_resources = {
      ...node.test_resources,
      data_nics: mergedDataNics,
      data_ips: mergedDataIps,
    }
    const dataNics = new Set(mergedDataNics)
    const dataIps = new Set(mergedDataIps)

    node.protected = {
      ...node.protected,
      mgmt_nics: mergedMgmtNics,
      mgmt_ips: mergedMgmtIps,
      in_use_nics: [...new Set([...(node.protected?.in_use_nics || []), ...cleanNics(inUseNics)])].filter(nic => !dataNics.has(nic)),
      in_use_ips: [...new Set([...(node.protected?.in_use_ips || []), ...cleanStrs(inUseIps)])].filter(ip => !dataIps.has(ip)),
    }
    return structuredClone(node.protected)
  }

  const output = new OutputArchive(transcriptPath, onWorkerOperation)
  let postFailureRows
  const writeTranscript = async (rows, stored) => {
    const writeOp = transcriptChain.then(async () => {
      await stored
      const lines = rows.map(row => JSON.stringify(row) + '\n').join('')
      await appendFile(transcriptPath, lines, 'utf8')
    })
    transcriptChain = writeOp.catch(() => {})
    await writeOp
  }

  const appendTranscript = async (entry, result, capture) => {
    seq += 1
    const commandId = `cmd-${String(seq).padStart(4, '0')}`
    validCommandIds.add(commandId)
    const signed = {
      command_id: commandId,
      session_id: sessionId,
      seq,
      at: new Date().toISOString(),
      ...entry,
    }
    const stored = output.save(signed, result, capture)
    if (postFailureRows && entry.phase === 'observe') {
      await stored
      postFailureRows.push(signed)
    } else {
      await writeTranscript([signed], stored)
    }
    return signed
  }

  const execSshInternal = async (target, command, { timeoutMs = 60_000, enforceSafety = true, safetyPhase = phase, phaseLabel = actorPhaseLabel, execSignal = signal, recoveryAck, refusal, sourceCleanup = false, operation } = {}) => {
    const node = requireNode(target)
    if (enforceSafety) {
      const check = evaluateCommandSafety(command, { phase: safetyPhase, node, topology: runtimeTopology })
      if (check.blocked) {
        const signed = await appendTranscript({
          ...operation?.metadata, phase: phaseLabel,
          ...(sourceCleanup ? { source_phase:'cleanup' } : {}),
          gate_phase: safetyPhase,
          target: node.id,
          kind: 'exec',
          command,
          blocked: true,
          code: check.code,
          success: false,
          exit_code: null,
          duration_ms: 0,
          stdout: '',
          stderr: '',
          error: check.reason,
        })
        return signed
      }
    }
    if(safetyPhase==='armed'&&!exclusive.has(node.id))await journal.legacy(node.id)
    if(access.mode==='host'&&safetyPhase!=='preflight'){
      const kind=['cleanup','observe'].includes(phaseLabel)?phaseLabel:safetyPhase==='armed'?'change':'query'
      try {
        await access.check(kind,node.id,command)
      } catch {
        // A refusal before transport is terminal evidence of non-dispatch.
        // In particular, a refused cleanup is safe to re-evaluate on takeover.
        return appendTranscript({
          ...operation?.metadata, phase:phaseLabel,gate_phase:safetyPhase,target:node.id,kind:'exec',command,
          blocked:true,code:'PERMIT_REFUSED',success:false,exit_code:null,duration_ms:0,
          stdout:'',stderr:'',error:'执行许可已过期、已撤回或未覆盖当前指令',
        })
      }
    }
    const { capture, result: res } = await output.execute(operation,
      { phase: phaseLabel, gate_phase: safetyPhase, target: node.id, kind: 'exec', command },
      capture => ssh.exec(node.id, command, { timeoutMs, signal: execSignal, capture }), appendTranscript)
    // Withdraw only this in-flight registration, while pendingWrite still
    // excludes concurrent sends and recovery. Even a later transcript failure
    // must not cause teardown of an already existing resource.
    const skipped = refusal && confirmedRefusal(res, refusal.codes)
    if (skipped) await refusal.withdraw()
    // Match the wire response before transcript formatting. A clipped
    // transcript cannot serve as proof, even if its retained suffix matches.
    const verifyAck = recoveryAck && recoveryAck.mode !== 'ignore'
    const truncated = typeof res.stdout === 'string' && res.stdout.length > MAX_TRANSCRIPT_FIELD
    return await appendTranscript({
      ...operation?.metadata, phase: phaseLabel,
      ...(sourceCleanup ? { source_phase:'cleanup' } : {}),
      gate_phase: safetyPhase,
      target: node.id,
      kind: 'exec',
      command,
      blocked: false,
      success: Boolean(res.success),
      exit_code: res.exit_code,
      timed_out: Boolean(res.timed_out),
      duration_ms: res.duration_ms ?? 0,
      stdout: truncateOutput(res.stdout),
      stderr: truncateOutput(res.stderr),
      ...(skipped ? { cleanup_skipped: true } : {}),
      ...(truncated ? { stdout_truncated: true } : {}),
      ...(res.stderr?.length > MAX_TRANSCRIPT_FIELD ? { stderr_truncated: true } : {}),
      ...(verifyAck ? { ack_matches: !truncated && checkAck(recoveryAck, res.stdout), stdout_truncated: truncated } : {}),
      ...(res.error ? { error: res.error } : {}),
    }, res, capture)
  }

  const execHttpInternal = async (target, reqSpec, { enforceSafety = true, safetyPhase = phase, phaseLabel = actorPhaseLabel, execSignal = signal, operation } = {}) => {
    const node = requireNode(target)
    const method = String(reqSpec.method || 'GET').trim().toUpperCase()
    const reqPath = String(reqSpec.path || '/').trim()
    if (enforceSafety) {
      const check = evaluateHttpSafety({ method, path: reqPath }, { phase: safetyPhase, node })
      if (check.blocked) {
        return await appendTranscript({
          ...operation?.metadata, phase: phaseLabel,
          gate_phase: safetyPhase,
          target: node.id,
          kind: 'http',
          method,
          path: reqPath,
          blocked: true,
          code: check.code,
          success: false,
          status_code: null,
          duration_ms: 0,
          body: '',
          error: check.reason,
        })
      }
    }
    if(safetyPhase==='armed'&&!exclusive.has(node.id))await journal.legacy(node.id)
    const { capture, result: res } = await output.execute(operation,
      { phase: phaseLabel, gate_phase: safetyPhase, target: node.id, kind: 'http', method, path: reqPath },
      capture => httpTransport.request(node.id, { ...reqSpec, method, path: reqPath, signal: execSignal, capture }), appendTranscript)
    return await appendTranscript({
      ...operation?.metadata, phase: phaseLabel,
      gate_phase: safetyPhase,
      target: node.id,
      kind: 'http',
      method,
      path: reqPath,
      blocked: false,
      success: Boolean(res.success),
      status_code: res.status_code,
      timed_out: Boolean(res.timed_out),
      duration_ms: res.duration_ms ?? 0,
      body: truncateOutput(res.body),
      ...(res.json !== undefined && res.body.length <= MAX_TRANSCRIPT_FIELD ? { json: res.json } : {}),
      ...(res.error ? { error: res.error } : {}),
    }, res, capture)
  }

  // A paired write may still be in flight if the worker loses its HTTP
  // connection. Never run recovery against that write until it has settled.
  const journal=openJournal({
    dir:path.dirname(transcriptPath),
    lockDir:journalLockDir||path.join(path.dirname(transcriptPath),'resource-locks'),
    sessionId,key,topology:runtimeTopology,exclusive,exec:execSshInternal,loaded:takeover,
    requireObservedEffect:requireObservedEffect||access.mode==='host',getPermit:access.current,
    recoveryPoll:access.mode==='host'?(recoveryPoll??{attempts:3,intervalMs:200}):undefined,
  })
  let pendingWrite = null
  let pendingRecovery = null
  const executeRegisteredCleanups = async options => {
    // A disconnected worker and session teardown can request recovery
    // concurrently. Serialize them so onlyPending sees the first receipt.
    while (pendingRecovery) await pendingRecovery
    pendingRecovery = recover(options)
    try {
      return await pendingRecovery
    } finally {
      pendingRecovery = null
    }
  }
  const recover = async ({ onlyPending = true, retryFailed = false } = {}) => {
    if (pendingWrite) await pendingWrite
    const steps = []
    let allOk = true
    const items = [...registeredCleanups].reverse()
    for (const item of items) {
      const alreadySucceeded = item.succeeded === true
      const alreadyFailed = item.attempted === true && !alreadySucceeded
      if (onlyPending && alreadySucceeded) {
        if (item.last_step) steps.push({ ...item.last_step })
        continue
      }
      if (onlyPending && alreadyFailed && !retryFailed) {
        allOk = false
        if (item.last_step) steps.push({ ...item.last_step })
        else {
          steps.push({
            kind: item.kind,
            target: item.target,
            description: item.description,
            ok: false,
            error: '清理步骤先前执行失败且尚未恢复',
          })
        }
        continue
      }
      if (item.kind === 'noop') {
        item.attempted = true
        item.succeeded = true
        item.executed = true
        const step = {
          kind: 'noop',
          target: item.target,
          description: item.description,
          ok: true,
        }
        item.last_step = step
        steps.push(step)
        continue
      }
      try {
        let res
        if (item.journal_id) {
          const step=await journal.restore(item)
          item.last_step=step
          item.attempted=true
          item.succeeded=step.ok
          item.executed=!step.skipped
          if (!step.ok) allOk=false
          steps.push(step)
          continue
        }
        if (item.kind === 'http') {
          res = await execHttpInternal(item.target, item.http_request, {
            enforceSafety: true,
            safetyPhase: 'armed',
            phaseLabel: 'cleanup',
            execSignal: null,
          })
        } else {
          res = await execSshInternal(item.target, item.command, {
            timeoutMs: 30_000,
            enforceSafety: true,
            safetyPhase: 'armed',
            phaseLabel: 'cleanup',
            execSignal: null,
            recoveryAck: item.ack,
          })
        }
        // Keep transport success and exit code as observed. The recovery
        // step separately reports whether the device confirmed this change.
        const verifyAck = item.ack && item.ack.mode !== 'ignore'
        const ok = Boolean(res.success) && (!verifyAck ||
          (res.exit_code === 0 && !res.timed_out && res.ack_matches === true))
        item.attempted = true
        item.succeeded = ok
        item.executed = ok
        const step = {
          kind: item.kind,
          target: item.target,
          description: item.description,
          command_id: res.command_id,
          ok,
          ...(verifyAck ? { ack_matches: res.ack_matches === true } : {}),
          ...(verifyAck && res.success && !ok ? { error: res.stdout_truncated ? '恢复回显已截断' : '恢复回显未通过核对' } : {}),
          ...(res.exit_code !== undefined ? { exit_code: res.exit_code } : {}),
          ...(res.status_code !== undefined ? { status_code: res.status_code } : {}),
          ...(res.error ? { error: res.error } : {}),
        }
        item.last_step = step
        steps.push(step)
        if (!ok) allOk = false
      } catch (error) {
        allOk = false
        item.attempted = true
        item.succeeded = false
        item.executed = false
        const step = {
          kind: item.kind,
          target: item.target,
          description: item.description,
          ok: false,
          error: error.message,
        }
        item.last_step = step
        steps.push(step)
      }
    }
    return { status: allOk ? 'ok' : 'failed', steps }
  }

  let closed = false
  let stopping = false
  const server = createServer(async (req, res) => {
    const respond = (code, payload) => {
      res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' })
      res.end(`${JSON.stringify(payload)}\n`)
    }
    try {
      if (req.method !== 'POST') return respond(405, { error: 'method-not-allowed' })
      const auth = String(req.headers.authorization || '')
      if (!auth.startsWith('Bearer ') || !safeTokenEqual(auth.slice(7), token)) {
        return respond(401, { error: 'unauthorized' })
      }
      const body = await readBodyJson(req)
      // A worker can outlive its final reply. Check after reading the whole
      // request, before changing state, registering recovery, or dispatching.
      // Host-owned cleanup uses the session API and must remain available.
      if (isRequestIntakeClosed?.()) {
        return respond(409, { error: '核验执行会话正在释放，已停止接收新业务请求' })
      }
      const route = new URL(req.url || '/', 'http://127.0.0.1').pathname
      bumpIdleTimer()
      const pending = route !== '/status' && beforeWorkerRequest?.()
      if (pending) {
        await pending
        if (isRequestIntakeClosed?.()) return respond(409, { error: '核验执行会话正在释放' })
      }
      // Finish asynchronous worker checks before the journal admits a call.
      // Hosted plans must use their own observations and recovery receipts.
      if (!access.mode && route === '/exec' && isDuplicateObservation && await isDuplicateObservation(body)) {
        return respond(409, { error: '已有首读回执，请复用。新时点须指定对应的用例和步骤' })
      }
      if (isRequestIntakeClosed?.()) return respond(409, { error: '核验执行会话正在释放' })
      if (!onWorkerOperation || !['/exec', '/interactive', '/bg-start', '/bg-read', '/bg-stop', '/http'].includes(route)) {
        return await dispatch(route, body, respond)
      }
      // The host picks the display context from its pinned cases. Never spread
      // worker-supplied properties into signed rows or use them for admission.
      const operation = onWorkerOperation(route, body)
      let response
      try {
        return await dispatch(route, body, (code, payload) => {
          response = payload
          return respond(code, payload)
        }, false, operation)
      } finally {
        operation?.finish(response)
      }
    } catch (error) {
      return respond(error.statusCode ?? 400, {
        error: error instanceof Error ? error.message : String(error),
        outcome:error.outcome,
      })
    }
  })

  // Internal execution never exposes the raw command gateway to a worker.
  async function dispatch(route,body,respond,internal=false,operation=null) {
      if (route === '/status') {
        return respond(200, {
          ok: true,
          session_id: sessionId,
          phase,
          calls_used: callsUsed,
          max_calls: effectiveMaxCalls,
          registered_cleanups_count: registeredCleanups.length,
          ...(access.mode?{precision_access:access.mode==='loopback'?'loopback-hosted':'host'}:{}),
          semantic_receipts: 1,
          state_receipts: 1,
          observation_receipts: 1,
          failure_probe_receipts: 1,
          require_observed_effect:journal.strict,
          exclusive_targets: [...exclusive],
          nodes: Object.fromEntries(Object.entries(runtimeTopology.nodes).map(([id, n]) => [id, {
            role: n.role,
            has_ssh: Boolean(n.ssh),
            has_http: Boolean(n.http),
          }])),
        })
      }

      if (takeover || closed || stopping || (pendingRecovery && route !== '/run-cleanups' && route !== '/shutdown')) {
        return respond(409,{error:'恢复期间禁止下发业务操作'})
      }
      if (pendingWrite && route !== '/run-cleanups' && route !== '/shutdown') {
        return respond(409, { error: '正在发送已绑定恢复动作的命令' })
      }
      const issue=journal.writeIssue()
      if(issue && route!=='/run-cleanups' && route!=='/shutdown'){
        return respond(409,{error:issue+'，只允许恢复和关闭会话'})
      }
      if(access.mode&&!internal){
        if(route==='/precision/run'){
          const precisionReplay=access.mode==='loopback'
          if(!precisionReplay)access.claim()
          const invoke=(key,input)=>dispatch(key,input,(status,payload)=>{
            if(status>=400)throw serviceError(payload?.error||'操作执行失败',status)
            return payload
          },true)
          const result=await runHostedOperation(body,{gateway:invoke,signal,precisionReplay,
            admit:precisionReplay?access.admitReplay:access.admit})
          return respond(200,result)
        }
        // A successful simulation must never enable a raw command channel.
        return respond(403,{error:'专用会话只接受获准的迁移操作'})
      }
      if (route === '/register-cleanup' || route === '/exec-with-cleanup') {
        const validateCleanupItem = rawItem => {
          if (!rawItem || typeof rawItem !== 'object' || Array.isArray(rawItem)) {
            return { status: 400, errorPayload: { error: 'cleanup item 必须是对象' } }
          }
          let node
          try {
            node = requireNode(rawItem.target)
          } catch (err) {
            return { status: err.statusCode ?? 400, errorPayload: { error: err.message } }
          }
          if (route === '/register-cleanup' && (exclusive.has(node.id) || Object.hasOwn(rawItem,'guard') ||
              registeredCleanups.some(entry=>entry.journal_id))) {
            return { status:403, errorPayload:{error:'受控资源必须经原子变更及观察登记'} }
          }
          const kind = rawItem.kind === 'http' ? 'http' : rawItem.kind === 'noop' ? 'noop' : 'ssh'
          if (kind === 'noop') {
            const desc = String(rawItem.description ?? rawItem.desc ?? '').trim()
            if (!desc) return { status: 400, errorPayload: { error: 'noop cleanup 必须通过 description/desc 说明无需回滚的原因' } }
            return {
              entry: {
                kind: 'noop',
                target: node.id,
                description: desc,
                registered_at: new Date().toISOString(),
                executed: false,
              },
            }
          }
          if (kind === 'http') {
            if (!node.http) return { status: 400, errorPayload: { error: `节点「${node.id}」未配置 HTTP 通道` } }
            const method = String(rawItem.method || 'DELETE').trim().toUpperCase()
            const reqPath = String(rawItem.path || '').trim()
            if (!reqPath) return { status: 400, errorPayload: { error: 'HTTP cleanup 必须指定 path' } }
            const check = evaluateHttpSafety({ method, path: reqPath }, { phase: 'armed', node })
            if (check.blocked) {
              return { status: 403, errorPayload: { blocked: true, code: check.code, error: check.reason } }
            }
            return {
              entry: {
                kind: 'http',
                target: node.id,
                http_request: {
                  method,
                  path: reqPath,
                  ...(rawItem.json !== undefined ? { json: rawItem.json } : {}),
                  ...(rawItem.body !== undefined ? { body: rawItem.body } : {}),
                },
                description: String(rawItem.description ?? rawItem.desc ?? '').trim(),
                registered_at: new Date().toISOString(),
                executed: false,
              },
            }
          }
          if (!node.ssh) return { status: 400, errorPayload: { error: `节点「${node.id}」未配置 SSH 通道` } }
          const cmd = String(rawItem.command ?? rawItem.cmd ?? '').trim()
          if (!cmd) return { status: 400, errorPayload: { error: 'cleanup command 不能为空' } }
          const check = evaluateCommandSafety(cmd, { phase: 'armed', node, topology: runtimeTopology })
          if (check.blocked) {
            return { status: 403, errorPayload: { blocked: true, code: check.code, error: check.reason } }
          }
          return {
            entry: {
              kind: 'ssh',
              target: node.id,
              command: cmd,
              description: String(rawItem.description ?? rawItem.desc ?? '').trim(),
              registered_at: new Date().toISOString(),
              executed: false,
            },
          }
        }

        if (route === '/exec-with-cleanup') {
          // Admission, recovery registration and dispatch are one gateway
          // request. A failure before admission must never arm this step.
          if (pendingRecovery || body.expected_count !== registeredCleanups.length || registeredCleanups.some(item => item.attempted)) {
            return respond(409, { error: '网关恢复记录已变化，请使用独占会话' })
          }
          if (effectiveMaxCalls !== null && callsUsed >= effectiveMaxCalls) {
            return respond(429, { error: '已达到单次会话网关调用上限' })
          }
          const undo = validateCleanupItem(body.undo)
          if (undo.errorPayload) return respond(undo.status, undo.errorPayload)
          validateSkipOnExit(body.undo.skipOnExit)
          if (Object.hasOwn(body.undo, 'ack')) {
            validateAck(body.undo.ack)
            undo.entry.ack = body.undo.ack
          }
          const node = requireNode(body.target)
          if (undo.entry.kind !== 'ssh' || undo.entry.target !== node.id ||
              typeof body.command !== 'string' || !body.command.trim()) {
            return respond(400, { error: '写入与 SSH 恢复动作必须配对且目标一致' })
          }
          const guarded = Object.hasOwn(body.undo, 'guard')
          if (exclusive.has(node.id) !== guarded || (registeredCleanups.length && Boolean(registeredCleanups[0].journal_id)!==guarded)) {
            return respond(403,{error:'独占授权与观测恢复协议不匹配'})
          }
          if(guarded) undo.entry.guard=body.undo.guard
          const check = evaluateCommandSafety(body.command, { phase: 'armed', node, topology: runtimeTopology })
          if (check.blocked) {
            const denied = await appendTranscript({
              phase: actorPhaseLabel, gate_phase: phase, target: node.id, kind: 'exec', command: body.command,
              blocked: true, code: check.code, success: false, exit_code: null, duration_ms: 0,
              stdout: '', stderr: '', error: check.reason,
            })
            return respond(403, denied)
          }
          const previous = phase
          let releaseWrite
          pendingWrite = new Promise(resolve => { releaseWrite = resolve })
          try {
            if (guarded) undo.entry.journal_id=await journal.begin(undo.entry,body.command)
            else await journal.legacy(node.id)
            registeredCleanups.push(undo.entry)
            phase = 'armed'
            callsUsed += 1
            const rollback = async () => {
              registeredCleanups.pop()
              phase = previous
              await onStateChange?.({ phase, callsUsed, registeredCleanups: [...registeredCleanups] })
            }
            try {
              await onStateChange?.({ phase, callsUsed, registeredCleanups: [...registeredCleanups] })
              signal?.throwIfAborted()
            } catch (error) {
              if(guarded)await journal.after(undo.entry.journal_id,{blocked:true})
              else await rollback()
              throw error
            }
            // The second safety check includes freshly acquired protections.
            // Once dispatch starts, a missing reply cannot disarm recovery.
            const signed = await execSshInternal(node.id, body.command, {
              refusal: guarded ? null : { codes: body.undo.skipOnExit, withdraw: rollback },
            })
            if (guarded) {
              // Only the selected receipt is visible to the exception handler.
              // Keep the multi-read batch in order and append once the journal
              // has accepted a receipt, before returning it to the caller.
              const deliver=body.failure_probe===true&&signed.exit_code>0&&!signed.blocked
              if(deliver)postFailureRows=[]
              let state,extra={}
              try {
                state=await journal.after(undo.entry.journal_id,signed)
                const probe=journal.postReceipt(undo.entry.journal_id)
                if(deliver&&probe){
                  const row=postFailureRows.find(r=>r.command_id===probe.command_id)
                  if(!row)throw serviceError('缺少关联的故障查询回执',409)
                  row.delivered_after_failure=signed.command_id
                  extra={failure_probe:probe}
                }
              } finally {
                const rows=postFailureRows
                postFailureRows=undefined
                if(rows?.length)await writeTranscript(rows)
              }
              return respond(signed.blocked?403:200,{...signed,...extra,state,cleanup_count:registeredCleanups.length})
            }
            if (signed.blocked) {
              await rollback()
              return respond(403, signed)
            }
            return respond(200, { ...signed, cleanup_count: registeredCleanups.length })
          } finally {
            pendingWrite = null
            releaseWrite()
          }
        }

        const reserveCleanups=async entries=>{
          let done
          pendingWrite=new Promise(resolve=>{done=resolve})
          try {
            for(const item of entries)if(item.kind!=='noop')await journal.legacy(item.target)
            if(closed||stopping)throw serviceError('会话已关闭',409)
            registeredCleanups.push(...entries)
            phase='armed'
          }finally{
            pendingWrite=null
            done()
          }
        }
        if (Array.isArray(body.items)) {
          if (body.items.length === 0) {
            return respond(400, { error: 'items 数组不能为空' })
          }
          const validated = []
          for (const rawItem of body.items) {
            const checkRes = validateCleanupItem(rawItem)
            if (checkRes.errorPayload) return respond(checkRes.status, checkRes.errorPayload)
            validated.push(checkRes.entry)
          }
          await reserveCleanups(validated)
          await onStateChange?.({ phase, callsUsed, registeredCleanups: [...registeredCleanups] })
          return respond(200, { ok: true, phase, added: validated.length, count: registeredCleanups.length })
        }

        const singleRes = validateCleanupItem(body)
        if (singleRes.errorPayload) return respond(singleRes.status, singleRes.errorPayload)
        await reserveCleanups([singleRes.entry])
        await onStateChange?.({ phase, callsUsed, registeredCleanups: [...registeredCleanups] })
        return respond(200, { ok: true, phase, count: registeredCleanups.length })
      }

      if (route === '/run-cleanups') {
        const report = await executeRegisteredCleanups({ onlyPending: body.only_pending !== false })
        await onStateChange?.({ phase, callsUsed, registeredCleanups: [...registeredCleanups] })
        return respond(200, { ok: report.status === 'ok', ...report })
      }

      const protectedTarget=exclusive.has(String(body.target||'').trim())
      if (protectedTarget && (['/bg-start','/interactive','/http'].includes(route) ||
          (route==='/exec' && !['query','task'].includes(body.effect)))) {
        return respond(403,{error:'独占目标拒绝未登记的操作'})
      }
      if (['/exec', '/bg-start', '/interactive', '/http'].includes(route)) {
        if (effectiveMaxCalls !== null && callsUsed >= effectiveMaxCalls) {
          return respond(429, { error: `已达到单次会话网关调用上限（${effectiveMaxCalls} 次），请立即基于已有真实证据收口` })
        }
        callsUsed += 1
        await onStateChange?.({ phase, callsUsed, registeredCleanups: [...registeredCleanups] })
      }

      if (route === '/exec') {
        const clampedTimeout = Math.min(Math.max(Number(body.timeout_ms) || 60_000, 1000), 180_000)
        const signed = await execSshInternal(body.target, String(body.command || ''), {
          operation, sourceCleanup: internal && access.mode==='loopback' && body.source_phase==='cleanup',
          timeoutMs: clampedTimeout, safetyPhase: protectedTarget || body.effect==='query' ? 'probe_readonly' :
            access.mode==='loopback' ? 'armed' : phase,
        })
        return respond(signed.blocked ? 403 : 200, signed)
      }

      if (route === '/bg-start') {
        const node = requireNode(body.target)
        const cmd = String(body.command || '')
        const check = evaluateCommandSafety(cmd, { phase, node, topology: runtimeTopology })
        if (check.blocked) {
          const signed = await appendTranscript({
            ...operation?.metadata, phase: actorPhaseLabel,
            gate_phase: phase,
            target: node.id,
            kind: 'bg-start',
            command: cmd,
            blocked: true,
            code: check.code,
            success: false,
            exit_code: null,
            duration_ms: 0,
            stdout: '',
            stderr: '',
            error: check.reason,
          })
          return respond(403, signed)
        }
        if(phase==='armed')await journal.legacy(node.id)
        const { capture, result: job } = await output.execute(operation,
          { phase: actorPhaseLabel, gate_phase: phase, target: node.id, kind: 'bg-start', command: cmd },
          capture => ssh.startBackground(node.id, cmd, { ownerId: sessionId, capture }), appendTranscript)
        const signed = await appendTranscript({
          ...operation?.metadata, phase: actorPhaseLabel,
          gate_phase: phase,
          target: node.id,
          kind: 'bg-start',
          command: cmd,
          job_id: job.job_id,
          blocked: false,
          success: !job.error,
          ...(job.error ? { error: job.error } : {}),
          exit_code: job.exit_code,
          duration_ms: 0,
          stdout: truncateOutput(job.stdout),
          stderr: truncateOutput(job.stderr),
        }, job, capture)
        return respond(200, { ...job, command_id: signed.command_id })
      }

      if (route === '/bg-read') {
        const job = await ssh.readBackground(String(body.job_id || ''), Number(body.wait_ms) || 0)
        const signed = await appendTranscript({
          ...operation?.metadata, phase: actorPhaseLabel,
          gate_phase: phase,
          target: job.target,
          kind: 'bg-read',
          job_id: job.job_id,
          blocked: false,
          success: !job.error,
          ...(job.error ? { error: job.error } : {}),
          exit_code: job.exit_code,
          duration_ms: 0,
          stdout: truncateOutput(job.stdout),
          stderr: truncateOutput(job.stderr),
        }, job)
        return respond(200, { ...job, command_id: signed.command_id })
      }

      if (route === '/bg-stop') {
        const job = await ssh.stopBackground(String(body.job_id || ''))
        const signed = await appendTranscript({
          ...operation?.metadata, phase: actorPhaseLabel,
          gate_phase: phase,
          target: job.target,
          kind: 'bg-stop',
          job_id: job.job_id,
          blocked: false,
          success: !job.error,
          ...(job.error ? { error: job.error } : {}),
          exit_code: job.exit_code,
          duration_ms: 0,
          stdout: truncateOutput(job.stdout),
          stderr: truncateOutput(job.stderr),
        }, job)
        return respond(200, { ...job, command_id: signed.command_id })
      }

      if (route === '/interactive') {
        const node = requireNode(body.target)
        const exchanges = Array.isArray(body.exchanges) ? body.exchanges : []
        for (const ex of exchanges) {
          if (ex?.send === undefined || ex?.send === null) continue
          const check = evaluateCommandSafety(ex.send, { phase, node, topology: runtimeTopology })
          if (check.blocked) {
            const signed = await appendTranscript({
              ...operation?.metadata, phase: actorPhaseLabel,
              gate_phase: phase,
              target: node.id,
              kind: 'interactive',
              command: String(ex.send || ''),
              blocked: true,
              code: check.code,
              success: false,
              exit_code: null,
              duration_ms: 0,
              stdout: '',
              stderr: '',
              error: check.reason,
            })
            return respond(403, signed)
          }
        }
        if(phase==='armed')await journal.legacy(node.id)
        const { capture, result: resInteractive } = await output.execute(operation,
          { phase: actorPhaseLabel, gate_phase: phase, target: node.id, kind: 'interactive' },
          capture => ssh.interactive(node.id, exchanges, { signal, capture }), appendTranscript)
        const signed = await appendTranscript({
          ...operation?.metadata, phase: actorPhaseLabel,
          gate_phase: phase,
          target: node.id,
          kind: 'interactive',
          command: exchanges.map(e => e.send ?? '<wait>').join(' -> '),
          blocked: false,
          success: Boolean(resInteractive.success),
          exit_code: resInteractive.exit_code,
          duration_ms: resInteractive.duration_ms ?? 0,
          stdout: truncateOutput(resInteractive.stdout),
          stderr: truncateOutput(resInteractive.stderr),
          ...(resInteractive.error ? { error: resInteractive.error } : {}),
        }, resInteractive, capture)
        return respond(200, { ...resInteractive, command_id: signed.command_id })
      }

      if (route === '/http') {
        const clampedTimeout = Math.min(Math.max(Number(body.timeout_ms) || 30_000, 1000), 120_000)
        const signed = await execHttpInternal(body.target, {
          method: body.method || 'GET',
          path: body.path || '/',
          query: body.query,
          headers: body.headers,
          json: body.json,
          body: body.body,
          expected_statuses: body.expected_statuses,
          timeoutMs: clampedTimeout,
        }, { operation })
        return respond(signed.blocked ? 403 : 200, signed)
      }

      if (route === '/shutdown') {
        clearTimeout(idleTimer)
        stopping = true
        const cleanup = body.run_cleanups === false && !exclusive.size
          ? { status: 'skipped', steps: [] }
          : await executeRegisteredCleanups({ onlyPending: true })
        respond(200, {
          ok: true,
          session_id: sessionId,
          transcript_path: transcriptPath,
          cleanup,
        })
        setImmediate(() => {
          void Promise.resolve(closeHandle?.({ runCleanups: false })).finally(() => onShutdown?.('shutdown'))
        })
        return
      }

      return respond(404, { error: 'not-found' })
  }

  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  const gatewayUrl = `http://127.0.0.1:${server.address().port}`

  if (gatewayConfigPath) {
    await mkdir(path.dirname(gatewayConfigPath), { recursive: true })
    await writeFile(gatewayConfigPath, `${JSON.stringify({ url: gatewayUrl, token, session_id: sessionId, transcript_path: transcriptPath })}\n`, { encoding: 'utf8', mode: 0o600 })
    try { await chmod(gatewayConfigPath, 0o600) } catch {}
  }

  closeHandle = async ({ runCleanups = true } = {}) => {
    if (closed) return null
    closed = true
    clearTimeout(idleTimer)
    if (gatewayConfigPath) {
      try { await unlink(gatewayConfigPath) } catch {}
    }
    try { server.closeAllConnections?.() } catch {}
    await new Promise(resolve => server.close(() => resolve()))
    if (pendingWrite) await pendingWrite
    if (pendingRecovery) await pendingRecovery
    try { await ssh.disposeOwner(sessionId) } catch {}
    for (const id of output.unreadJobs()) {
      const job = await ssh.readBackground(id).catch(() => null)
      if (job) await appendTranscript({
        phase: 'cleanup', gate_phase: phase, target: job.target, kind: 'bg-read', job_id: id,
        blocked: false, success: !job.error, exit_code: job.exit_code, duration_ms: 0,
        stdout: truncateOutput(job.stdout), stderr: truncateOutput(job.stderr),
      }, job).catch(() => {})
    }
    let cleanupReport = null
    if (runCleanups && registeredCleanups.length > 0) {
      cleanupReport = await executeRegisteredCleanups({ onlyPending: true })
    }
    try {
      await journal.close()
    } finally {
      try { await ssh.closeAll() } finally {
        await transcriptChain
        await output.close()
      }
    }
    return cleanupReport
  }
  bumpIdleTimer()

  return {
    sessionId,
    gatewayUrl,
    token,
    transcriptPath,
    gatewayConfigPath,
    validCommandIds,
    supportsObservationGuard: true,
    supportsWorkerActivity: true,
    getPhase: () => phase,
    getCallsUsed: () => callsUsed,
    getRegisteredCleanups: () => [...registeredCleanups],
    getWriteIssue: journal.writeIssue,
    applyRuntimeNodeProtection,
    execInternalSsh: execSshInternal,
    execInternalHttp: execHttpInternal,
    runCleanups: executeRegisteredCleanups,
    async resume(digest) {
      if (!takeover || registeredCleanups.length) throw serviceError('不能重复接管恢复',409)
      registeredCleanups.push(...await journal.resume(digest))
      return executeRegisteredCleanups()
    },
    close: closeHandle,
  }
}

function formatStage0QuickBrief(preflight, knowledgeCatalog) {
  const snapshots = preflight?.snapshots && typeof preflight.snapshots === 'object' ? preflight.snapshots : null
  const baseline = preflight?.baseline && typeof preflight.baseline === 'object' ? preflight.baseline : null
  const snapshotEntries = snapshots ? Object.entries(snapshots) : []
  const baselineParts = baseline ? [
    baseline.target_node ? `target_node=${baseline.target_node}` : '',
    baseline.process ? `process=${baseline.process}` : '',
    baseline.pid ? `pid=${baseline.pid}` : '',
    baseline.binary_path ? `binary_path=${baseline.binary_path}` : '',
  ].filter(Boolean) : []

  if (snapshotEntries.length === 0 && baselineParts.length === 0) return ''

  const lines = ['【Stage-0 实测快照速查（已在位，严禁重复敲命令摸底）】']
  if (baselineParts.length > 0) {
    lines.push(`- baseline: ${baselineParts.join(' | ')}`)
  }
  for (const [nodeId, snap] of snapshotEntries) {
    if (!snap || typeof snap !== 'object') continue
    const nics = Array.isArray(snap.available_data_nics) && snap.available_data_nics.length
      ? snap.available_data_nics.join(', ')
      : '无'
    const ips = Array.isArray(snap.available_data_ips) && snap.available_data_ips.length
      ? snap.available_data_ips.join(', ')
      : '无'
    const resolved = Array.isArray(snap.resolved_ports) && snap.resolved_ports.length
      ? snap.resolved_ports.slice(0, 6).map(p => {
          const pIps = Array.isArray(p.ips) && p.ips.length ? `/${p.ips.join(',')}` : ''
          return `${p.id || p.logical_port || p.nic || '?'}(${p.nic || '-'}${pIps})`
        }).join(', ')
      : ''
    const toolPaths = snap.tool_paths && typeof snap.tool_paths === 'object'
      ? Object.entries(snap.tool_paths).slice(0, 8).map(([k, v]) => `${k}=${v}`).join(', ')
      : ''
    const parts = [
      `data_nics=[${nics}]`,
      `data_ips=[${ips}]`,
      ...(resolved ? [`resolved_ports=[${resolved}]`] : []),
      ...(toolPaths ? [`tool_paths={${toolPaths}}`] : []),
    ]
    lines.push(`- ${nodeId}: ${parts.join(' | ')}`)
  }
  if (knowledgeCatalog && typeof knowledgeCatalog === 'object') {
    const topCardIds = Array.isArray(knowledgeCatalog.cards)
      ? knowledgeCatalog.cards.slice(0, 6).map(c => c?.id).filter(Boolean)
      : []
    const matchedCount = Array.isArray(knowledgeCatalog.command_references?.matched_entries)
      ? knowledgeCatalog.command_references.matched_entries.length
      : 0
    if (topCardIds.length > 0 || matchedCount > 0) {
      lines.push(`- knowledge_catalog: Top卡片=[${topCardIds.join(', ') || '无'}] | command_references命中=${matchedCount}条`)
    }
  }
  return lines.join('\n')
}

export function buildVerificationPrompt({ inputPath, outputPath, cliPath = CLI_PATH, configPath, maxGatewayCalls = null, preflight = null, knowledgeCatalog = null }) {
  const cli = `node "${posixPath(cliPath)}"`
  const cfgFlag = `--config "${posixPath(configPath)}"`
  const callCapSuffix = Number.isInteger(maxGatewayCalls) && maxGatewayCalls > 0 ? `（总调用上限 ${maxGatewayCalls} 次）` : ''
  const quickBrief = formatStage0QuickBrief(preflight, knowledgeCatalog)
  return [
    '你正在执行 pangea-verify 多节点真机核验任务。所有远端 SSH 与管理面 REST 操作必须通过受控网关 CLI 执行，严禁尝试直连或读取凭据。',
    `任务输入 JSON：${posixPath(inputPath)}（含多节点拓扑角色与保护边界、Stage-0 基线及 preflight.snapshots 实时网卡/卡槽位映射/守护进程/工具路径快照、待核验目标及已匹配的 Knowledge Pack 原子能力与命令参考）。`,
    `最终结果 JSON 写入路径：${posixPath(outputPath)}。`,
    ...(quickBrief ? ['', quickBrief] : []),
    '',
    `网关物理阀门与提速安全纪律${callCapSuffix}：`,
    '1. 先读取任务输入 JSON 中的 preflight.snapshots（已采集各节点网卡状态、IP 分布、port_map 卡槽位映射、resolved_ports 已解析卡槽端口、discovered_daemons 业务进程与 tool_paths 工具路径），禁止重复执行 ip a / ip link / which 等冗余探活；确需补充多项只读检查时，优先合并为单次脚本通过 --cmd-file 执行。',
    '2. 乐观直达执行纪律（读到命令直接干，遇错再修）：若 knowledge_catalog（cards 或 command_references）或任务输入已给出交互命令且所需工具已在 tool_paths 就位，跳过单独的只读试探回合——首轮直接调用 register-cleanup（清理命令可带 `|| true` 幂等兜底）解锁 ARMED，并用单个 --cmd-file 脚本合并完成「前置检查/建业务 + 控桩/激励 + 观测读取」，仅在实际报错或未命中时再针对性排障。',
    '3. 严禁操作或向任何节点的管理面网口/IP（protected.mgmt_nics / mgmt_ips）与系统盘（boot_disks）发起业务建链、打流或故障注入。业务端口优先使用 preflight.snapshots[node].resolved_ports（卡槽位自动映射）及 available_data_nics / available_data_ips：当 enforce_in_use_lock=false（默认非管理口开放模式）时，所有非管理网口与非管理 IP 均允许直接用于测试，严禁因 test_resources.data_nics 留空而误判 blocked；仅当 enforce_in_use_lock=true 且 available_data_nics / available_data_ips 为空时，才因缺少隔离测试口输出 blocked。',
    '4. 会话初始处于 PROBE_READONLY（物理只读锁）阶段；在执行任何状态变更、发包激励、挂桩或业务网卡/块设备操作前，必须先调用 register-cleanup 登记对偶恢复命令（多项恢复动作优先使用 --items-file 一次性批量登记；若操作本身完全自恢复无需额外回滚，可传 --kind noop --desc 说明原因），网关才会解锁进入 ARMED 阶段：',
    `   ${cli} register-cleanup ${cfgFlag} --items-file "<cleanup_items.json路径>"`,
    `   ${cli} register-cleanup ${cfgFlag} --target <node_id> --cmd "<恢复命令>" --desc "<说明>"`,
    `   ${cli} register-cleanup ${cfgFlag} --target <node_id> --kind http --method DELETE --path "/api/..." --desc "<说明>"`,
    `   ${cli} register-cleanup ${cfgFlag} --target <node_id> --kind noop --desc "<无需回滚原因>"`,
    '5. 可用执行命令：',
    `   ${cli} status ${cfgFlag}`,
    `   ${cli} exec ${cfgFlag} --target <node_id> --cmd "<命令>" [--cmd-file "<脚本路径>"] [--timeout-ms 60000]`,
    `   ${cli} bg-start ${cfgFlag} --target <node_id> --cmd "<后台命令>" [--cmd-file "<脚本路径>"]`,
    `   ${cli} bg-read ${cfgFlag} --job-id "<job_id>" [--wait-ms 2000]`,
    `   ${cli} bg-stop ${cfgFlag} --job-id "<job_id>"`,
    `   ${cli} interactive ${cfgFlag} --target <node_id> --exchanges-file "<json路径>"`,
    `   ${cli} http ${cfgFlag} --target <node_id> --method GET|POST|PUT|DELETE --path "/api/..." [--json-file "<json路径>"]`,
    `   ${cli} run-cleanups ${cfgFlag}`,
    '',
    '输出要求：每个非 blocked 结论必须引用真实 command_id；打桩模式下未观测到 hits > 0 严禁判为 confirmed 或 excluded（须判 not_triggered）。',
  ].join('\n')
}

function buildMarkerBinaryProbeCommand(marker) {
  const qMarker = shellSingleQuote(marker)
  return [
    `_m=${qMarker}; _found=""`,
    'for _p in /proc/[0-9]*; do [ -L "$_p/exe" ] || continue; _exe=$(readlink -f "$_p/exe" 2>/dev/null || true); [ -n "$_exe" ] || continue',
    'case "$_exe" in /bin/*|/sbin/*|/usr/bin/bash|/usr/bin/dash|/usr/bin/sh|/usr/sbin/sshd*|/lib/systemd/*|/usr/lib/systemd/*) continue ;; esac',
    'if grep -aFq -- "$_m" "$_exe" 2>/dev/null; then _pid=${_p#/proc/}; _cm=""; [ -r "$_p/comm" ] && read -r _cm < "$_p/comm" 2>/dev/null || true; printf \'FOUND:%s\\t%s\\t%s\\n\' "$_pid" "$_cm" "$_exe"; _found=1; break; fi; done',
    'if [ -z "$_found" ]; then for _so in $(awk \'$6 ~ /\\.so(\\.|$)/ && $6 !~ /^\\/(usr\\/)?lib(64)?\\/(x86_64|aarch64|gnu|systemd|security|locale)/ {print $6}\' /proc/[0-9]*/maps 2>/dev/null | sort -u); do [ -r "$_so" ] || continue; if grep -aFq -- "$_m" "$_so" 2>/dev/null; then _mp=$(grep -lF -- "$_so" /proc/[0-9]*/maps 2>/dev/null | head -n 1); _pid=${_mp#/proc/}; _pid=${_pid%/maps}; _cm=""; [ -n "$_pid" ] && [ -r "/proc/$_pid/comm" ] && read -r _cm < "/proc/$_pid/comm" 2>/dev/null || true; printf \'FOUND:%s\\t%s\\t%s\\n\' "$_pid" "$_cm" "$_so"; break; fi; done; fi',
  ].join('; ')
}

export class VerificationHarness {
  #exclusive
  #recoveryKey
  #requireObservedEffect
  #precision

  constructor({ topologies, runWorker = null, maxGatewayCalls = null, exclusiveTargets = [], recoveryKey, requireObservedEffect = false, authorizePrecision, precisionReplay, recoveryPoll } = {}) {
    this.#precision={authorizePrecision,precisionReplay:structuredClone(precisionReplay),recoveryPoll:structuredClone(recoveryPoll)}
    this.#exclusive = exclusiveSet(exclusiveTargets)
    this.#recoveryKey = localRecoveryKey(recoveryKey)
    // Only the host knows whether a successful write can still be pending.
    if(typeof requireObservedEffect!=='boolean')throw new TypeError('requireObservedEffect must be boolean')
    this.#requireObservedEffect = requireObservedEffect
    this.topologies = topologies
    this.runWorker = runWorker
    this.maxGatewayCalls = Number.isInteger(maxGatewayCalls) && maxGatewayCalls > 0 ? maxGatewayCalls : null
    this.active = new Map()
    this.lockedEndpoints = new Map()
  }

  getLocks() {
    return Object.fromEntries([...this.lockedEndpoints.entries()].map(([k, v]) => [k, { ...v }]))
  }

  acquireLocks(topology, verifyId) {
    const keys = new Set([`topo:${topology.id}`])
    for (const node of Object.values(topology.nodes || {})) {
      if (node.role === 'jump') continue
      if (node.ssh?.ip) keys.add(`ssh:${node.ssh.ip}:${node.ssh.port ?? 22}`)
      if (node.http?.base_url) keys.add(`http:${node.http.base_url}`)
    }
    for (const key of keys) {
      const holder = this.lockedEndpoints.get(key)
      if (holder && holder.verify_id !== verifyId) {
        throw serviceError(`拓扑资源「${key}」正被核验任务「${holder.verify_id}」占用`, 409)
      }
    }
    const info = { verify_id: verifyId, topology_id: topology.id, topology_name: topology.name, started_at: new Date().toISOString() }
    for (const key of keys) this.lockedEndpoints.set(key, info)
    return [...keys]
  }

  releaseLocks(keys, verifyId) {
    for (const key of keys || []) {
      if (this.lockedEndpoints.get(key)?.verify_id === verifyId) {
        this.lockedEndpoints.delete(key)
      }
    }
  }

  taskRoot(dataRoot) {
    return path.join(path.resolve(dataRoot), '.pangea-verify', 'runs')
  }

  taskDir(dataRoot, verifyId) {
    if (!ID_RE.test(verifyId || '') || verifyId === '.' || verifyId === '..') {
      throw serviceError('无效的核验任务 ID')
    }
    return path.join(this.taskRoot(dataRoot), verifyId)
  }

  recordFile(dataRoot, verifyId) {
    return path.join(this.taskDir(dataRoot, verifyId), 'record.json')
  }

  transcriptFile(dataRoot, verifyId) {
    return path.join(this.taskDir(dataRoot, verifyId), 'transcript.jsonl')
  }

  async saveRecord(dataRoot, record) {
    record.updated_at = new Date().toISOString()
    await writeAtomicJson(this.recordFile(dataRoot, record.id), record)
    return record
  }

  async readRecord(dataRoot, verifyId) {
    const file = this.recordFile(dataRoot, verifyId)
    const activeKey = `${path.resolve(dataRoot)}\0${verifyId}`
    let record
    try {
      record = JSON.parse(await readFile(file, 'utf8'))
    } catch (error) {
      if (error?.code === 'ENOENT') throw serviceError(`未找到核验任务：${verifyId}`, 404)
      return { id: verifyId, status: 'unreadable', error: error.message }
    }
    if (ACTIVE_STATUSES.has(record.status) && !this.active.has(activeKey)) {
      record = { ...record, status: 'interrupted', error: record.error || '宿主进程重启，原核验任务已中断' }
      try { await writeAtomicJson(file, record) } catch {}
    }
    return record
  }

  async readTranscript(dataRoot, verifyId) {
    try {
      const raw = await readFile(this.transcriptFile(dataRoot, verifyId), 'utf8')
      return raw.split(/\r?\n/).filter(Boolean).map(line => {
        try { return JSON.parse(line) } catch { return null }
      }).filter(Boolean)
    } catch (error) {
      if (error?.code === 'ENOENT') return []
      throw error
    }
  }

  async list(dataRoot) {
    let entries
    try {
      entries = await readdir(this.taskRoot(dataRoot), { withFileTypes: true })
    } catch (error) {
      if (error?.code === 'ENOENT') return []
      throw error
    }
    const items = []
    for (const entry of entries) {
      if (!entry.isDirectory() || !ID_RE.test(entry.name)) continue
      items.push(await this.readRecord(dataRoot, entry.name))
    }
    return items.sort((a, b) => String(b.created_at || '').localeCompare(String(a.created_at || '')))
  }

  // Discovery is read-only. Merely displaying a task never contacts a device.
  async pendingRecoveries(dataRoot) {
    const root=this.taskRoot(dataRoot)
    const dirs=await readdir(root,{withFileTypes:true}).catch(e=>{if(e.code==='ENOENT')return []; throw e})
    const pending=[]
    for(const dir of dirs){
      if(!dir.isDirectory()||!ID_RE.test(dir.name))continue
      try {
        const data=await readJournal(this.taskDir(dataRoot,dir.name),dir.name,this.#recoveryKey)
        if(!data.complete) pending.push({
          verifyId:dir.name,digest:data.digest,updated:data.updated,
          resources:data.entries.filter(x=>!x.step?.ok).map(x=>({target:x.target,resource:x.guard.resource,
            state:x.step?.state||x.state||'unknown',stage:x.stage,...(x.step?.error?{reason:x.step.error}:{})})),
        })
      } catch(e) {
        if(e.code!=='ENOENT')pending.push({verifyId:dir.name,unverified:true,error:e.message})
      }
    }
    return pending
  }

  // Explicit trusted-host API only. No worker-accessible URL can start a takeover.
  async recoverTask({dataRoot,verifyId,resolved_topology:resolvedTopology,digest}) {
    const dir=this.taskDir(dataRoot,verifyId)
    const takeover=await readJournal(dir,verifyId,this.#recoveryKey)
    if(takeover.complete || digest!==takeover.digest || this.active.has(path.resolve(dataRoot)+'\0'+verifyId))
      throw serviceError('不能接管已完成、未授权或在途的操作',409)
    if(!resolvedTopology?.nodes||topologyRoute(resolvedTopology)!==takeover.route ||
      !takeover.entries.every(e=>this.#exclusive.has(e.target)))throw serviceError('目标身份或独占授权已变化',403)
    const lockOwner=verifyId+'-resume-'+randomUUID()
    const record=await this.readRecord(dataRoot,verifyId)
    if(record.id!==verifyId || record.status==='unreadable')throw serviceError('任务记录异常',409)
    const locked=this.acquireLocks(resolvedTopology,lockOwner)
    let session
    try {
      const transcriptPath=path.join(dir,'recovery-'+randomUUID()+'.jsonl')
      session=await startGatewaySession({
        sessionId:verifyId,resolvedTopology,transcriptPath,
        exclusiveTargets:[...this.#exclusive],recoveryKey:this.#recoveryKey,takeover,
        requireObservedEffect:this.#requireObservedEffect,
        authorizePrecision:this.#precision.authorizePrecision,
        recoveryPoll:this.#precision.recoveryPoll,
        journalLockDir:path.join(this.taskRoot(dataRoot),'..','resource-locks'),
      })
      const preflight=await this.runPreflight({record:{},resolvedTopology,session,signal:null})
      if(!preflight.ok)throw serviceError('接管恢复预检失败',409)
      const report=await session.resume(digest)
      record.cleanup=report
      record.recovery_audit={at:new Date().toISOString(),transcript:path.basename(transcriptPath),digest}
      record.draft_verdicts=[]
      if(record.status!=='cancelled')record.status='failed'
      record.error=report.status==='ok'?'原执行已中止，资源已复核恢复':'原执行已中止，资源状态仍待核实'
      await this.saveRecord(dataRoot,record)
      return {...report,transcriptPath}
    } finally {
      try {await session?.close({runCleanups:false})}
      finally {this.releaseLocks(locked,lockOwner)}
    }
  }

  get #dedicated() {
    return this.#precision.authorizePrecision !== undefined || this.#precision.precisionReplay !== undefined
  }

  #checkPreflightOptions(options) {
    if (!this.#dedicated) return
    const hasValue = key => {
      const value = options[key]
      return value != null && (Array.isArray(value) ? value.length > 0 : String(value).trim() !== '')
    }
    if ((options.mode && options.mode !== 'direct_case') ||
        ['custom_probe_cmd', 'target_process', 'target_pid', 'target_binary', 'marker_strings', 'points', 'profiles'].some(hasValue)) {
      throw serviceError('专用会话仅支持固定网络安全预检，禁止自定义探针、进程检查和故障注入', 403)
    }
  }

  // Runs before a business permit exists, including during recovery. Keep the
  // protected-interface snapshot, with no caller-supplied shell fragments,
  // process or tool discovery, or task-derived resource overrides.
  #networkPreflightCommand() {
    return [
      'echo PANGEA_PREFLIGHT_OK',
      "printf '%s\\n' '---PANGEA_SNAP_BEGIN---'",
      'printf \'SSH_CONN:%s\\n\' "${SSH_CONNECTION:-}"',
      'ip -o route show default 2>/dev/null | (set -f; while read -r _r; do set -- $_r; while [ $# -gt 0 ]; do if [ "$1" = dev ] && [ $# -gt 1 ]; then printf \'DEF_DEV:%s\\n\' "$2"; break; fi; shift; done; done) 2>/dev/null || true',
      'ip -o addr show 2>/dev/null | while read -r _idx _if _fam _cidr _rest; do [ -n "$_if" ] && [ -n "$_fam" ] && [ -n "$_cidr" ] && printf \'ADDR:%s %s %s\\n\' "$_if" "$_fam" "$_cidr"; done 2>/dev/null || true',
      'ip -br link show 2>/dev/null | while read -r _lif _lst _lrest; do [ -n "$_lif" ] && [ -n "$_lst" ] && printf \'LINK:%s %s\\n\' "$_lif" "$_lst"; done 2>/dev/null || true',
      "printf '%s\\n' '---PANGEA_SNAP_END---'",
      ':',
    ].join('; ')
  }

  #networkReceiptComplete(result) {
    if (!result.success || result.stdout_truncated || result.stderr_truncated ||
        result.timed_out || result.aborted || result.error || typeof result.stdout !== 'string') return false
    const lines = result.stdout.split(/\r?\n/).map(line => line.trim())
    const start = lines.indexOf('---PANGEA_SNAP_BEGIN---')
    const end = lines.indexOf('---PANGEA_SNAP_END---')
    // A loopback fixture may acknowledge only the handshake. Never accept a
    // partial network snapshot as evidence for relaxing interface protection.
    return lines.includes('PANGEA_PREFLIGHT_OK') && (start < 0 ? end < 0 : end > start)
  }

  async runPreflight({ record, resolvedTopology, session, signal }) {
    this.#checkPreflightOptions(record)

    const checks = []
    const warnings = []
    const commandIds = []
    const snapshots = {}
    const sshEntries = Object.entries(resolvedTopology.nodes).filter(([, node]) => Boolean(node.ssh))
    const sshResults = await Promise.all(
      sshEntries.map(([nodeId, node]) => {
        const stage0Cmd = this.#dedicated ? this.#networkPreflightCommand() : buildStage0ProbeCommand({
          extraTools: node.ssh?.probe_tools || [],
          extraSearchDirs: node.ssh?.probe_dirs || [],
          customProbeCmd: record.custom_probe_cmd || '',
        })
        return session.execInternalSsh(nodeId, stage0Cmd, {
          timeoutMs: 15_000,
          enforceSafety: false,
          safetyPhase: 'preflight',
          phaseLabel: 'preflight',
          execSignal: signal,
        }).then(res => ({ nodeId, res }))
      }),
    )

    for (const { nodeId, res } of sshResults) {
      const node = resolvedTopology.nodes[nodeId]
      commandIds.push(res.command_id)
      const ok = this.#dedicated ? this.#networkReceiptComplete(res) :
        Boolean(res.success && /PANGEA_PREFLIGHT_OK/.test(res.stdout || ''))
      const detail = ok ? 'SSH 连通正常' : (res.error || res.stderr || `exit ${res.exit_code}`)
      checks.push({ kind: 'ssh', target: nodeId, ok, command_id: res.command_id, detail })
      if (ok) {
        const snap = parseStage0Snapshot(res.stdout, {
          sshIp: node.ssh?.ip || '',
          configuredMgmtIps: node.protected?.mgmt_ips || [],
          configuredMgmtNics: node.protected?.mgmt_nics || [],
          dataIps: node.test_resources?.data_ips || [],
          dataNics: node.test_resources?.data_nics || [],
          portSlots: node.test_resources?.port_slots || [],
          slotHintText: this.#dedicated ? '' : record.instructions || '',
          strictIsolation: node.protected?.strict_isolation === true,
        })
        if (snap) {
          snapshots[nodeId] = snap
          session.applyRuntimeNodeProtection?.(nodeId, {
            mgmt_nics: snap.mgmt_nics,
            mgmt_ips: snap.mgmt_ips,
            in_use_nics: snap.enforce_in_use_lock ? snap.unlisted_in_use_nics : [],
            in_use_ips: snap.enforce_in_use_lock ? snap.unlisted_in_use_ips : [],
            whitelisted_nics: snap.whitelisted_data_nics,
            whitelisted_ips: snap.whitelisted_data_ips,
          })
        }
      }
    }

    const failedSsh = checks.find(c => c.kind === 'ssh' && !c.ok)
    if (failedSsh) {
      return {
        ok: false,
        error: `节点「${failedSsh.target}」SSH 预检失败：${failedSsh.detail}`,
        checks,
        command_ids: commandIds,
        snapshots,
        baseline: null,
      }
    }

    if (this.#dedicated) return { ok: true, checks, command_ids: commandIds, snapshots, baseline: null }

    const defaultController = Object.values(resolvedTopology.nodes).find(n => n.role === 'controller' && n.ssh)
    const fallbackSshNode = Object.values(resolvedTopology.nodes).find(n => n.role !== 'jump' && n.ssh)
    const targetNodeId = record.target_node || defaultController?.id || fallbackSshNode?.id || ''
    const targetNode = targetNodeId ? resolvedTopology.nodes[targetNodeId] : null
    const targetProcess = record.target_process
      || targetNode?.ssh?.default_process
      || (targetNode?.test_resources?.processes?.length === 1 ? targetNode.test_resources.processes[0] : '')
    const explicitBinary = Boolean(record.target_binary)
    const baseline = {
      target_node: targetNodeId,
      process: targetProcess,
      pid: record.target_pid || '',
      binary_path: record.target_binary || '',
    }

    if (targetNodeId && targetNode?.ssh && !baseline.pid && baseline.process) {
      const pidRes = await session.execInternalSsh(targetNodeId, buildPidLookupCommand(baseline.process), {
        timeoutMs: 15_000,
        enforceSafety: false,
        safetyPhase: 'preflight',
        phaseLabel: 'preflight',
        execSignal: signal,
      })
      commandIds.push(pidRes.command_id)
      const pids = parsePidList(pidRes.stdout)
      if (pids.length === 1) {
        baseline.pid = pids[0]
      } else if (pids.length > 1) {
        baseline.candidate_pids = pids
        baseline.pid = pids[0]
      }
    } else if (targetNodeId && !baseline.process && !baseline.pid) {
      const daemons = snapshots[targetNodeId]?.discovered_daemons || []
      if (daemons.length === 1) {
        baseline.process = daemons[0].name
        baseline.pid = daemons[0].pids?.[0] || ''
        baseline.auto_discovered = true
      } else if (daemons.length > 1) {
        baseline.candidate_daemons = daemons
      }
    }

    if (record.mode === 'fault_injection' && record.marker_strings.length > 0) {
      if (!targetNodeId || !targetNode?.ssh) {
        return { ok: false, error: '打桩核验模式缺少可执行二进制验包的目标 SSH 节点（target_node）', checks, command_ids: commandIds, snapshots, baseline }
      }
      let verifyTarget = baseline.binary_path
      if (!verifyTarget && baseline.pid) verifyTarget = `/proc/${baseline.pid}/exe`
      if (!verifyTarget && !explicitBinary) {
        const discoverRes = await session.execInternalSsh(
          targetNodeId,
          buildMarkerBinaryProbeCommand(record.marker_strings[0]),
          {
            timeoutMs: 20_000,
            enforceSafety: false,
            safetyPhase: 'preflight',
            phaseLabel: 'preflight',
            execSignal: signal,
          },
        )
        commandIds.push(discoverRes.command_id)
        const foundLine = String(discoverRes.stdout || '').split(/\r?\n/).find(l => l.startsWith('FOUND:'))
        if (foundLine) {
          const [foundPid = '', foundComm = '', foundPath = ''] = foundLine.slice('FOUND:'.length).split('\t')
          if (foundPid && !baseline.pid) baseline.pid = foundPid.trim()
          if (foundComm && !baseline.process) baseline.process = foundComm.trim()
          if (foundPath) verifyTarget = foundPath.trim()
          baseline.auto_discovered = true
        }
      }

      const checkMarkersAgainst = async targetPath => {
        const missingList = []
        if (record.marker_strings.length === 1) {
          const marker = record.marker_strings[0]
          const cmd = `grep -aFq -- ${shellSingleQuote(marker)} ${shellSingleQuote(targetPath)}`
          const res = await session.execInternalSsh(targetNodeId, cmd, {
            timeoutMs: 20_000,
            enforceSafety: false,
            safetyPhase: 'preflight',
            phaseLabel: 'preflight',
            execSignal: signal,
          })
          commandIds.push(res.command_id)
          if (res.exit_code !== 0 && res.exit_code !== 1) {
            return { unreadable: true, detail: res.stderr || res.error || `exit ${res.exit_code}`, cmdId: res.command_id, missing: [marker] }
          }
          if (res.exit_code !== 0) missingList.push(marker)
          return { unreadable: false, cmdId: res.command_id, missing: missingList }
        }
        const quotedMarkers = record.marker_strings.map(m => shellSingleQuote(m)).join(' ')
        const quotedTarget = shellSingleQuote(targetPath)
        const cmd = `for m in ${quotedMarkers}; do if grep -aFq -- "$m" ${quotedTarget}; then printf 'OK:%s\\n' "$m"; else r=$?; if [ "$r" -gt 1 ]; then exit "$r"; fi; printf 'MISS:%s\\n' "$m"; fi; done`
        const res = await session.execInternalSsh(targetNodeId, cmd, {
          timeoutMs: 20_000,
          enforceSafety: false,
          safetyPhase: 'preflight',
          phaseLabel: 'preflight',
          execSignal: signal,
        })
        commandIds.push(res.command_id)
        if (!res.success || res.exit_code !== 0) {
          return { unreadable: true, detail: res.stderr || res.error || `exit ${res.exit_code}`, cmdId: res.command_id, missing: [...record.marker_strings] }
        }
        const okMarkers = new Set()
        for (const line of String(res.stdout || '').split(/\r?\n/)) {
          if (line.startsWith('OK:')) okMarkers.add(line.slice(3))
        }
        for (const marker of record.marker_strings) {
          if (!okMarkers.has(marker)) missingList.push(marker)
        }
        return { unreadable: false, cmdId: res.command_id, missing: missingList }
      }

      if (verifyTarget) {
        baseline.binary_path = verifyTarget
        let markerRes = await checkMarkersAgainst(verifyTarget)
        // If auto-resolved /proc/<pid>/exe missed markers, check shared libraries (.so) mapped into that PID
        if (!explicitBinary && baseline.pid && (markerRes.unreadable || markerRes.missing.length > 0)) {
          const soProbeCmd = `_m=${shellSingleQuote(record.marker_strings[0])}; for _so in $(awk '$6 ~ /\\.so(\\.|$)/ {print $6}' /proc/${baseline.pid}/maps 2>/dev/null | sort -u); do [ -r "$_so" ] && grep -aFq -- "$_m" "$_so" 2>/dev/null && { printf 'SO:%s\\n' "$_so"; break; }; done`
          const soRes = await session.execInternalSsh(targetNodeId, soProbeCmd, {
            timeoutMs: 15_000,
            enforceSafety: false,
            safetyPhase: 'preflight',
            phaseLabel: 'preflight',
            execSignal: signal,
          })
          commandIds.push(soRes.command_id)
          const soLine = String(soRes.stdout || '').split(/\r?\n/).find(l => l.startsWith('SO:'))
          if (soLine) {
            verifyTarget = soLine.slice(3).trim()
            baseline.binary_path = verifyTarget
            markerRes = await checkMarkersAgainst(verifyTarget)
          }
        }

        if (markerRes.unreadable) {
          if (explicitBinary) {
            return { ok: false, error: `Stage-0 无法读取目标二进制 ${verifyTarget}：${markerRes.detail}`, checks, command_ids: commandIds, snapshots, baseline }
          }
          warnings.push(`Stage-0 未能直接读取 ${verifyTarget}（${markerRes.detail}），交由 Worker 在运行期核实`)
        } else {
          const missSet = new Set(markerRes.missing)
          for (const marker of record.marker_strings) {
            checks.push({ kind: 'marker', target: targetNodeId, marker, binary: verifyTarget, ok: !missSet.has(marker), command_id: markerRes.cmdId })
          }
          if (markerRes.missing.length > 0) {
            if (explicitBinary) {
              return { ok: false, error: `Stage-0 验包失败：${verifyTarget} 缺少打桩标记（${markerRes.missing.join('、')}）`, missing_markers: markerRes.missing, checks, command_ids: commandIds, snapshots, baseline }
            }
            warnings.push(`Stage-0 在 ${verifyTarget} 中未检出打桩标记（${markerRes.missing.join('、')}），可能位于按需加载模块，交由 Worker 继续核实`)
          }
        }
      } else {
        warnings.push('Stage-0 未预指定 target_process / target_binary 且未从当前运行进程检出静态标记，交由 Worker 在运行期核实')
      }
    }

    return {
      ok: true,
      checks,
      ...(warnings.length > 0 ? { warnings } : {}),
      command_ids: commandIds,
      snapshots,
      baseline,
    }
  }

  async runTask(input = {}) {
    this.#checkPreflightOptions(input)
    const {
      dataRoot,
      cwd = process.cwd(),
      name = '',
      mode = 'direct_case',
      topology_id: topologyId,
      resolved_topology: directResolvedTopology = null,
      targets = [],
      points = [],
      profiles = [],
      marker_strings: markerStrings = [],
      target_node: targetNode = '',
      target_process: targetProcess = '',
      target_pid: targetPid = '',
      target_binary: targetBinary = '',
      custom_probe_cmd: customProbeCmd = '',
      knowledge_catalog: knowledgeCatalog = null,
      instructions = '',
      max_gateway_calls: maxCallsInput = null,
      runWorker: customWorker = null,
    } = input

    if (!dataRoot) throw serviceError('data_root 不能为空')
    const workerFn = customWorker || this.runWorker
    if (typeof workerFn !== 'function') throw serviceError('未配置核验 Worker 执行器', 503)

    const resolvedTopology = directResolvedTopology || (topologyId ? await this.topologies?.getResolved(topologyId) : null)
    if (!resolvedTopology) throw serviceError(`未找到目标拓扑：${topologyId || '未指定'}`, 404)

    const normalizedTargets = (Array.isArray(targets) ? targets : []).map(item => {
      const targetKey = String(item?.target_key || item?.case_key || item?.risk_id || '').trim()
      if (!targetKey) return null
      const entry = {
        target_key: targetKey,
        title: String(item.title || targetKey).trim(),
        kind: item.kind === 'risk' ? 'risk' : 'case',
        ...(item.steps ? { steps: item.steps } : {}),
        ...(item.expected_results ? { expected_results: item.expected_results } : {}),
        ...(item.external_observation ? { external_observation: item.external_observation } : {}),
        ...(item.exclusion_condition ? { exclusion_condition: item.exclusion_condition } : {}),
        ...(Array.isArray(item.source_evidence) ? { source_evidence: item.source_evidence } : {}),
      }
      entry.content_hash = createHash('sha256').update(JSON.stringify(entry)).digest('hex').slice(0, 16)
      return entry
    }).filter(Boolean)
    if (normalizedTargets.length === 0) throw serviceError('请至少提供一个有效核验目标（targets）')

    const verifyId = `pv-${new Date().toISOString().replace(/[-:TZ.]/g, '').slice(0, 14)}-${randomUUID().slice(0, 6)}`
    const lockedKeys = this.acquireLocks(resolvedTopology, verifyId)
    const dir = this.taskDir(dataRoot, verifyId)
    const scratchDirectory = path.join(dir, 'scratch')
    await mkdir(scratchDirectory, { recursive: true })

    const effectiveMaxCalls = Number.isInteger(maxCallsInput) && maxCallsInput > 0
      ? maxCallsInput
      : this.maxGatewayCalls

    const record = {
      schema_version: 1,
      id: verifyId,
      name: String(name || '').trim() || `真机核验 · ${resolvedTopology.name}`,
      mode: mode === 'fault_injection' ? 'fault_injection' : 'direct_case',
      status: 'preflight',
      gate_phase: 'preflight',
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      topology: redactTopology(resolvedTopology),
      target_node: String(targetNode || '').trim(),
      target_process: String(targetProcess || '').trim(),
      target_pid: String(targetPid || '').trim(),
      target_binary: String(targetBinary || '').trim(),
      ...(String(customProbeCmd || '').trim() ? { custom_probe_cmd: String(customProbeCmd).trim() } : {}),
      marker_strings: [...new Set((Array.isArray(markerStrings) ? markerStrings : []).map(v => String(v || '').trim()).filter(Boolean))],
      targets: normalizedTargets,
      instructions: String(instructions || '').trim(),
      max_gateway_calls: effectiveMaxCalls,
      gateway_calls_used: 0,
      preflight: null,
      registered_cleanups: [],
      draft_verdicts: [],
      summary: '',
      cleanup: null,
      error: '',
    }
    await this.saveRecord(dataRoot, record)

    const controller = new AbortController()
    const activeKey = `${path.resolve(dataRoot)}\0${verifyId}`
    let session = null
    const gatewayConfigPath = path.join(scratchDirectory, '.gateway.json')

    const runPromise = (async () => {
      try {
        session = await startGatewaySession({
          sessionId: verifyId,
          resolvedTopology,
          exclusiveTargets: [...this.#exclusive],
          recoveryKey: this.#recoveryKey,
          requireObservedEffect: this.#requireObservedEffect,
          ...this.#precision,
          journalLockDir:path.join(this.taskRoot(dataRoot),'..','resource-locks'),
          transcriptPath: this.transcriptFile(dataRoot, verifyId),
          gatewayConfigPath,
          maxCalls: effectiveMaxCalls,
          initialPhase: 'probe_readonly',
          actorPhaseLabel: 'worker',
          signal: controller.signal,
          onStateChange: async ({ phase, callsUsed, registeredCleanups }) => {
            record.gate_phase = phase
            record.gateway_calls_used = callsUsed
            record.registered_cleanups = registeredCleanups
          },
        })

        const preflight = await this.runPreflight({ record, resolvedTopology, session, signal: controller.signal })
        record.preflight = preflight
        if (!preflight.ok) {
          record.status = 'blocked'
          record.gate_phase = 'blocked'
          record.error = preflight.error
          record.draft_verdicts = record.targets.map(t => ({
            target_key: t.target_key,
            verdict: 'blocked',
            hits: '',
            evidence_command_ids: preflight.command_ids || [],
            observed_behavior: preflight.error,
            cleanup_verified: true,
            notes: '',
          }))
          await this.saveRecord(dataRoot, record)
          return record
        }

        record.status = 'running'
        record.gate_phase = session.getPhase()
        await this.saveRecord(dataRoot, record)

        const inputPath = path.join(scratchDirectory, 'input.json')
        const outputPath = path.join(scratchDirectory, 'result.json')
        await writeFile(inputPath, `${JSON.stringify({
          verify_id: record.id,
          mode: record.mode,
          topology: record.topology,
          preflight: record.preflight,
          targets: record.targets,
          points,
          profiles,
          ...(knowledgeCatalog ? { knowledge_catalog: knowledgeCatalog } : {}),
          instructions: record.instructions,
        }, null, 2)}\n`, 'utf8')

        const prompt = buildVerificationPrompt({
          inputPath,
          outputPath,
          cliPath: CLI_PATH,
          configPath: gatewayConfigPath,
          maxGatewayCalls: effectiveMaxCalls,
          preflight: record.preflight,
          knowledgeCatalog,
        })
        const targetKeys = record.targets.map(t => t.target_key)
        const requireNonZeroHits = record.mode === 'fault_injection' && Array.isArray(points) && points.length > 0

        const workerOutput = await workerFn({
          record,
          cwd,
          scratchDirectory,
          inputPath,
          outputPath,
          prompt,
          gatewayUrl: session.gatewayUrl,
          gatewayToken: session.token,
          gatewayConfigPath,
          cliPath: CLI_PATH,
          signal: controller.signal,
          validateOutput: candidate => validateVerificationResult(candidate, {
            targetKeys,
            validCommandIds: session.validCommandIds,
            requireNonZeroHits,
          }),
        })

        const checked = validateVerificationResult(workerOutput, {
          targetKeys,
          validCommandIds: session.validCommandIds,
          requireNonZeroHits,
        })
        if (!checked.ok) throw new Error(`核验结果校验失败：${checked.error}`)

        record.summary = checked.value.summary
        record.draft_verdicts = checked.value.items
        record._terminal_status = 'completed'
      } catch (error) {
        if (controller.signal.aborted) {
          record._terminal_status = 'cancelled'
          record.error = '用户已停止本次真机核验'
        } else {
          record._terminal_status = 'failed'
          record.error = error instanceof Error ? error.message : String(error)
        }
      } finally {
        if (session) {
          record.gate_phase = 'teardown_audit'
          let postCheck = null
          const cleanupReport = await session.runCleanups({ onlyPending: true })
          const bNode = record.preflight?.baseline?.target_node
          const bProc = record.preflight?.baseline?.process
          if (!this.#dedicated && record.preflight?.ok && bNode && bProc && resolvedTopology.nodes[bNode]?.ssh) {
            try {
              const pidRes = await session.execInternalSsh(bNode, buildPidLookupCommand(bProc), {
                timeoutMs: 15_000,
                enforceSafety: false,
                safetyPhase: 'post_check',
                phaseLabel: 'post_check',
                execSignal: null,
              })
              const afterPids = parsePidList(pidRes.stdout)
              const baselinePid = record.preflight.baseline.pid || ''
              postCheck = {
                target_node: bNode,
                baseline_pid: baselinePid,
                after_pids: afterPids,
                pid_changed: Boolean(baselinePid && afterPids.length > 0 && !afterPids.includes(baselinePid)),
                process_alive: afterPids.length > 0,
                command_id: pidRes.command_id,
              }
            } catch {}
          }
          await session.close({ runCleanups: false })
          if (record.preflight?.ok) {
            record.cleanup = { ...cleanupReport, post_check: postCheck }
            const issue=session.getWriteIssue()
            if(issue || cleanupReport.status!=='ok' && record.registered_cleanups.some(item=>item.journal_id)){
              record._terminal_status='failed'
              record.error=record.error||issue||'资源状态待核实，恢复未完成'
              record.draft_verdicts=[]
              record.summary=''
            }
          }
        }
        if (record._terminal_status) {
          record.status = record._terminal_status
          delete record._terminal_status
        }
        record.gate_phase = 'archived'
        await this.saveRecord(dataRoot, record)
        this.releaseLocks(lockedKeys, verifyId)
        this.active.delete(activeKey)
      }
      return record
    })()

    this.active.set(activeKey, { controller, done: runPromise, verifyId })
    return await runPromise
  }
}
