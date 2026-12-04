import { execFile } from 'node:child_process'
import { appendFile, mkdir, readFile, readdir, rename, unlink, writeFile } from 'node:fs/promises'
import { createHash, randomUUID } from 'node:crypto'
import path from 'node:path'
import { extractEnvironmentLiterals, NODE_ROLES } from './topology.js'
import { looksLikeCliCell } from './spreadsheet.js'

const CARD_ID_RE = /^[a-z0-9][a-z0-9._-]*$/
const ADAPTER_ID_RE = /^[a-z0-9][a-z0-9._-]*$/
const SHA256_HEX_RE = /^[a-f0-9]{64}$/i
const ALLOWED_CARD_TIERS = new Set(['drafts', 'attested', 'verified'])

export function validateFormalCardStamp(card) {
  if (!card || typeof card !== 'object') return { ok: false, error: '能力卡不是合法对象' }
  if (card.status === 'verified') {
    const sha = typeof card.proof?.transcript_sha256 === 'string' ? card.proof.transcript_sha256.trim() : ''
    const ids = Array.isArray(card.proof?.command_ids) ? card.proof.command_ids.filter(v => typeof v === 'string' && v.trim()) : []
    if (!SHA256_HEX_RE.test(sha)) {
      return { ok: false, error: `verified 卡片「${card.id || 'unknown'}」缺少合法 64 位 proof.transcript_sha256 实测指纹（疑似绕过闸门伪造）` }
    }
    if (ids.length === 0) {
      return { ok: false, error: `verified 卡片「${card.id || 'unknown'}」缺少非空 proof.command_ids` }
    }
    return { ok: true }
  }
  if (card.status === 'human_attested') {
    const by = typeof card.attestation?.attested_by === 'string' ? card.attestation.attested_by.trim() : ''
    const reason = typeof card.attestation?.reason === 'string' ? card.attestation.reason.trim() : ''
    if (!by || !reason) {
      return { ok: false, error: `human_attested 卡片「${card.id || 'unknown'}」缺少 attestation.attested_by 或 reason` }
    }
    return { ok: true }
  }
  return { ok: false, error: `卡片「${card.id || 'unknown'}」状态「${card.status || '空'}」不属于正式卡片` }
}

function cleanText(value) {
  return typeof value === 'string' ? value.trim() : ''
}

function cleanStringList(value) {
  if (!Array.isArray(value)) return []
  return [...new Set(value.map(cleanText).filter(Boolean))]
}

async function writeAtomicJson(filePath, value) {
  await mkdir(path.dirname(filePath), { recursive: true })
  const tmp = `${filePath}.${process.pid}.${randomUUID().slice(0, 8)}.tmp`
  await writeFile(tmp, `${JSON.stringify(value, null, 2)}\n`, 'utf8')
  await rename(tmp, filePath)
}

function normalizeStepSlot(slot) {
  if (typeof slot === 'string') {
    const trimmed = slot.trim()
    return trimmed ? [trimmed] : []
  }
  if (Array.isArray(slot)) {
    return slot.map(item => {
      if (typeof item === 'string') return item.trim()
      if (item && typeof item === 'object') {
        const cmd = cleanText(item.command || item.path || '')
        const target = cleanText(item.target_role || item.target || '')
        if (!cmd) return null
        return {
          ...(target ? { target } : {}),
          ...(item.kind === 'http' ? { kind: 'http', method: cleanText(item.method || 'GET').toUpperCase(), path: cmd } : { kind: 'ssh', command: cmd }),
          ...(cleanText(item.expect) ? { expect: cleanText(item.expect) } : {}),
        }
      }
      return null
    }).filter(Boolean)
  }
  return []
}

function flattenStepText(steps) {
  return (steps || []).map(item => {
    if (typeof item === 'string') return item
    return [item.target, item.command, item.path, item.expect].filter(Boolean).join(' ')
  }).join('\n')
}

const BOOT_DISK_RE = /\/dev\/(?:sda\d*|vda\d*|hda\d*|xvda\d*)\b/i

export function checkCardDeBinding(card, { topology = null } = {}) {
  const slots = ['precheck', 'execute', 'verify_effect', 'cleanup']
  const combined = slots.map(k => flattenStepText(normalizeStepSlot(card?.[k]))).join('\n')
  const envLiterals = extractEnvironmentLiterals(topology)

  for (const [literal, source] of envLiterals.entries()) {
    if (combined.includes(literal)) {
      return {
        ok: false,
        code: 'HARDCODED_TOPOLOGY_LITERAL',
        error: `能力卡步骤模板残留当前环境硬编码字面量「${literal}」（源自 ${source}），请参数化为 \${node.<role>.*} 或 \${resource.*} 变量`,
      }
    }
  }

  const bootMatch = BOOT_DISK_RE.exec(combined)
  if (bootMatch) {
    return {
      ok: false,
      code: 'PROTECTED_BOOT_DISK_LITERAL',
      error: `能力卡步骤模板包含系统首盘「${bootMatch[0]}」，容易误伤系统盘，请改用变量插槽`,
    }
  }

  return { ok: true }
}

export function validateCapabilityCard(rawCard, { topology = null } = {}) {
  if (!rawCard || typeof rawCard !== 'object' || Array.isArray(rawCard)) {
    return { ok: false, error: '能力卡必须是 JSON 对象' }
  }
  const id = cleanText(rawCard.id)
  if (!CARD_ID_RE.test(id)) {
    return { ok: false, error: `无效的能力卡 id「${id}」（须使用小写字母、数字、点、连字符或下划线，如 san.iscsi.host_login）` }
  }
  const title = cleanText(rawCard.title)
  const domain = cleanText(rawCard.domain)
  const intent = cleanText(rawCard.intent)
  if (!title || !domain || !intent) {
    return { ok: false, error: '能力卡必填 title、domain 与 intent' }
  }
  const sideEffect = rawCard.side_effect === 'readonly' ? 'readonly' : rawCard.side_effect === 'mutating' ? 'mutating' : ''
  if (!sideEffect) {
    return { ok: false, error: '能力卡 side_effect 必须显式声明为 "readonly" 或 "mutating"' }
  }
  const requiredRoles = cleanStringList(rawCard.required_roles)
  if (requiredRoles.length === 0 || requiredRoles.some(r => !NODE_ROLES.includes(r))) {
    return { ok: false, error: `required_roles 必须至少包含一个合法节点角色（${NODE_ROLES.join(' / ')}）` }
  }

  const precheck = normalizeStepSlot(rawCard.precheck)
  const execute = normalizeStepSlot(rawCard.execute)
  const verifyEffect = normalizeStepSlot(rawCard.verify_effect)
  const cleanup = normalizeStepSlot(rawCard.cleanup)

  if (execute.length === 0 || verifyEffect.length === 0) {
    return { ok: false, error: '能力卡必须提供非空 execute 与 verify_effect 步骤' }
  }
  if (sideEffect === 'mutating') {
    if (precheck.length === 0) {
      return { ok: false, error: 'mutating 变更类能力卡必须提供非空 precheck 前置探活步骤' }
    }
    if (cleanup.length === 0) {
      return { ok: false, error: 'mutating 变更类能力卡必须绑定非空 cleanup 对偶恢复步骤（严禁只管注入不管清理）' }
    }
  }

  const debind = checkCardDeBinding(
    { precheck, execute, verify_effect: verifyEffect, cleanup },
    { topology },
  )
  if (!debind.ok) return debind

  return {
    ok: true,
    value: {
      schema_version: 1,
      id,
      title,
      domain,
      intent,
      source_modules: cleanStringList(rawCard.source_modules),
      required_roles: requiredRoles,
      side_effect: sideEffect,
      ...(cleanText(rawCard.version_match) ? { version_match: cleanText(rawCard.version_match) } : {}),
      ...(cleanStringList(rawCard.topology_tags).length ? { topology_tags: cleanStringList(rawCard.topology_tags) } : {}),
      ...(cleanText(rawCard.environment_scope) ? { environment_scope: cleanText(rawCard.environment_scope) } : {}),
      parameters: cleanStringList(rawCard.parameters),
      precheck,
      execute,
      verify_effect: verifyEffect,
      cleanup,
      ...(cleanText(rawCard.notes) ? { notes: cleanText(rawCard.notes) } : {}),
    },
  }
}

const REF_ID_RE = /^[a-z0-9][a-z0-9._-]*$/
const DESTRUCTIVE_BOOT_DISK_RE = /\b(?:dd|mkfs(?:\.[a-z0-9]+)?|wipefs|fdisk|parted)\b[^\n;&|]*\/dev\/(?:sda\d*|vda\d*|hda\d*|xvda\d*)\b/i
const IPV4_LITERAL_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g
const MAX_REFERENCE_ENTRIES = 5000

function isNonLocalIpv4(ip) {
  return !ip.startsWith('127.') && ip !== '0.0.0.0' && ip !== '255.255.255.255'
}

function redactIpv4InText(text, warnings, rowLabel) {
  const value = String(text ?? '')
  let changed = false
  const redacted = value.replace(IPV4_LITERAL_RE, match => {
    if (!isNonLocalIpv4(match)) return match
    changed = true
    return '<IP_PLACEHOLDER>'
  })
  if (changed && warnings) {
    warnings.push(`${rowLabel} 中的字面 IPv4 已自动脱敏为 <IP_PLACEHOLDER>`)
  }
  return redacted
}

const EXTRA_CMD_KEY_RE = /(?:命令字|命令|指令|子命令|语法|用法|调用|脚本|动作|cli|cmd|command|syntax|usage|exec|action)/i
const EXTRA_EXAMPLE_KEY_RE = /(?:示例|样例|例子|sample|example)/i
const EXTRA_PARAM_KEY_RE = /(?:参数|选项|param|arg|option|flag)/i
const EXTRA_SCENARIO_KEY_RE = /(?:场景|功能|操作项|操作|名称|标题|模块|分类|用途|目的|scenario|title|name|feature|module|category)/i
const EXTRA_TARGET_KEY_RE = /(?:节点|位置|角色|执行端|目标端|target|role|node)/i
const EXTRA_EXPECTED_KEY_RE = /(?:预期|回显|输出|结果|判据|验证|expect|output|verify)/i
const EXTRA_CLEANUP_KEY_RE = /(?:清理|恢复|回退|还原|cleanup|restore|rollback)/i

function inferReferenceFieldsFromRow(item, extraRaw) {
  let scenario = cleanText(item.scenario)
  let command = cleanText(item.command)
  let targetHint = cleanText(item.target_hint)
  const precondition = cleanText(item.precondition)
  let expected = cleanText(item.expected)
  let cleanup = cleanText(item.cleanup)
  const notes = cleanText(item.notes)

  const extraEntries = Object.entries(extraRaw || {})
    .map(([k, v]) => [cleanText(k), cleanText(v)])
    .filter(([k, v]) => k && v)

  const consumedKeys = new Set()
  const cmdParts = []
  const exampleParts = []
  const paramParts = []
  const scenarioParts = []

  for (const [key, val] of extraEntries) {
    const cleanKey = key.replace(/[\s*`（）()【】[\]:：]+/g, '')
    if (EXTRA_EXAMPLE_KEY_RE.test(cleanKey)) {
      exampleParts.push({ key, val })
    } else if (EXTRA_CMD_KEY_RE.test(cleanKey)) {
      cmdParts.push({ key, val })
    } else if (EXTRA_PARAM_KEY_RE.test(cleanKey)) {
      paramParts.push({ key, val })
    } else if (!scenario && EXTRA_SCENARIO_KEY_RE.test(cleanKey)) {
      scenarioParts.push({ key, val })
    } else if (!targetHint && EXTRA_TARGET_KEY_RE.test(cleanKey) && val.length <= 40) {
      targetHint = val
      consumedKeys.add(key)
    } else if (!expected && EXTRA_EXPECTED_KEY_RE.test(cleanKey)) {
      expected = val
      consumedKeys.add(key)
    } else if (!cleanup && EXTRA_CLEANUP_KEY_RE.test(cleanKey)) {
      cleanup = val
      consumedKeys.add(key)
    }
  }

  if (!scenario && scenarioParts.length > 0) {
    scenario = scenarioParts.map(p => p.val).join(' · ')
    for (const p of scenarioParts) consumedKeys.add(p.key)
  }

  if (!command) {
    if (cmdParts.length > 0) {
      const baseCmd = cmdParts.map(p => p.val).join(' ')
      for (const p of cmdParts) consumedKeys.add(p.key)
      const isBareToken = !/\s/.test(baseCmd)
      if (isBareToken && exampleParts.length > 0 && looksLikeCliCell(exampleParts[0].val)) {
        command = exampleParts[0].val.includes(baseCmd)
          ? exampleParts[0].val
          : `${baseCmd}（示例: ${exampleParts[0].val}）`
        consumedKeys.add(exampleParts[0].key)
      } else if (isBareToken && paramParts.length > 0) {
        command = `${baseCmd} ${paramParts[0].val}`.trim()
        consumedKeys.add(paramParts[0].key)
      } else {
        command = baseCmd
      }
    } else if (exampleParts.length > 0 && exampleParts.some(p => looksLikeCliCell(p.val) || /\s/.test(p.val))) {
      const chosen = exampleParts.find(p => looksLikeCliCell(p.val)) || exampleParts[0]
      command = chosen.val
      consumedKeys.add(chosen.key)
    } else {
      // Unlabeled / headerless columns (e.g. 列1, 列2): pick CLI-like cell automatically
      const cliCandidate = extraEntries.find(([, val]) => looksLikeCliCell(val))
      if (cliCandidate) {
        command = cliCandidate[1]
        consumedKeys.add(cliCandidate[0])
        if (!scenario) {
          const descCandidate = extraEntries.find(([k, val]) => !consumedKeys.has(k) && !looksLikeCliCell(val) && val.length <= 80)
          if (descCandidate) {
            scenario = descCandidate[1]
            consumedKeys.add(descCandidate[0])
          }
        }
      }
    }
  } else if (!/\s/.test(command) && exampleParts.length > 0 && looksLikeCliCell(exampleParts[0].val)) {
    // Bare command word in `command` + full CLI invocation in `示例`
    if (exampleParts[0].val.includes(command)) {
      command = exampleParts[0].val
    } else {
      command = `${command}（示例: ${exampleParts[0].val}）`
    }
    consumedKeys.add(exampleParts[0].key)
  } else if (!/\s/.test(command) && paramParts.length > 0) {
    command = `${command} ${paramParts[0].val}`.trim()
    consumedKeys.add(paramParts[0].key)
  }

  const remainingExtra = {}
  for (const [k, v] of extraEntries) {
    if (!consumedKeys.has(k)) remainingExtra[k] = v
  }

  return {
    scenario,
    command,
    target_hint: targetHint,
    precondition,
    expected,
    cleanup,
    notes,
    extra: remainingExtra,
  }
}

const ASCII_STOP_WORDS = new Set([
  'the', 'and', 'for', 'with', 'from', 'that', 'this', 'into', 'when', 'after', 'before',
  'risk', 'case', 'unit', 'test', 'src', 'file', 'line', 'item', 'http', 'https', 'true', 'false', 'null',
])

const CJK_STOP_WORDS = new Set([
  '风险', '问题', '异常', '故障', '错误', '测试', '用例', '验证', '核验', '检查', '确认', '观察',
  '情况', '场景', '导致', '出现', '发生', '进行', '执行', '处理', '操作', '结果', '状态', '是否',
  '可能', '存在', '缺少', '未在', '没有', '通过', '使用', '当前', '目标', '系统', '模块', '功能',
])

export function extractReferenceSearchTerms(keywords) {
  const rawList = Array.isArray(keywords) ? keywords : [keywords]
  const weights = new Map()
  const addTerm = (term, weight) => {
    const t = String(term || '').trim().toLowerCase()
    if (t.length < 2) return
    const prev = weights.get(t) || 0
    if (weight > prev) weights.set(t, weight)
  }

  for (const raw of rawList) {
    const text = String(raw ?? '').toLowerCase()
    if (!text) continue

    // 1. ASCII / CLI / identifier tokens + snake/kebab sub-tokens
    for (const m of text.matchAll(/[a-z0-9][a-z0-9._-]{1,}/g)) {
      const full = m[0].replace(/^[._-]+|[._-]+$/g, '')
      if (full.length >= 2 && !/^\d+$/.test(full) && !ASCII_STOP_WORDS.has(full)) {
        addTerm(full, 4)
      }
      for (const part of full.split(/[._-]+/)) {
        if (part.length >= 2 && !/^\d+$/.test(part) && !ASCII_STOP_WORDS.has(part)) {
          addTerm(part, 2.5)
        }
      }
    }

    // 2. CJK phrases + 2/3-gram sliding windows so unspaced Chinese titles match Chinese command sheets
    for (const m of text.matchAll(/[\u4e00-\u9fff]{2,}/g)) {
      const run = m[0]
      const segments = run.split(/[的了在与和或及当时后前中下上对将把被向从为是有无不未已会可能若则因而且之于]+/).filter(Boolean)
      for (const seg of segments) {
        if (seg.length >= 2 && seg.length <= 5 && !CJK_STOP_WORDS.has(seg)) {
          addTerm(seg, 3.5)
        }
        for (let i = 0; i <= seg.length - 3; i += 1) {
          const tri = seg.slice(i, i + 3)
          if (!CJK_STOP_WORDS.has(tri)) addTerm(tri, 2.5)
        }
        for (let i = 0; i <= seg.length - 2; i += 1) {
          const bi = seg.slice(i, i + 2)
          if (!CJK_STOP_WORDS.has(bi)) addTerm(bi, 1.5)
        }
      }
    }
  }

  return [...weights.entries()].map(([term, weight]) => ({ term, weight }))
}

export function validateCommandReference(rawRef, { sanitizeIps = false } = {}) {
  if (!rawRef || typeof rawRef !== 'object' || Array.isArray(rawRef)) {
    return { ok: false, error: '操作命令参考表必须是 JSON 对象' }
  }
  const id = cleanText(rawRef.id)
  if (!REF_ID_RE.test(id)) {
    return { ok: false, error: `无效的参考表 id「${id}」（须使用小写字母、数字、点、连字符或下划线）` }
  }
  const title = cleanText(rawRef.title)
  if (!title) {
    return { ok: false, error: '操作命令参考表必填 title' }
  }
  const rawEntries = Array.isArray(rawRef.entries) ? rawRef.entries : []
  if (rawEntries.length === 0) {
    return { ok: false, error: '操作命令参考表必须包含至少一条非空记录' }
  }
  if (rawEntries.length > MAX_REFERENCE_ENTRIES) {
    return { ok: false, error: `单张操作命令参考表最多支持 ${MAX_REFERENCE_ENTRIES} 条记录（当前 ${rawEntries.length} 条）` }
  }

  const warnings = []
  const entries = []
  for (let i = 0; i < rawEntries.length; i += 1) {
    const item = rawEntries[i]
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue
    const rowLabel = `${cleanText(item.sheet) || 'Sheet1'} 第 ${item.row_index ?? (i + 1)} 行`
    const extraRaw = item.extra && typeof item.extra === 'object' && !Array.isArray(item.extra) ? item.extra : {}
    const inferred = inferReferenceFieldsFromRow(item, extraRaw)
    const fieldsToInspect = [
      inferred.scenario,
      inferred.command,
      inferred.target_hint,
      inferred.precondition,
      inferred.expected,
      inferred.cleanup,
      inferred.notes,
      ...Object.values(inferred.extra).map(cleanText),
    ].filter(Boolean)
    if (fieldsToInspect.length === 0) continue

    const combined = fieldsToInspect.join('\n')
    if (DESTRUCTIVE_BOOT_DISK_RE.test(combined)) {
      warnings.push(`${rowLabel} 提及系统首盘（/dev/sda 等）操作，真机执行时仍受运行时安全门禁拦截`)
    }

    const maybeRedact = text => {
      const cleaned = cleanText(text)
      if (!cleaned) return ''
      if (sanitizeIps) return redactIpv4InText(cleaned, warnings, rowLabel)
      return cleaned
    }

    const extra = {}
    for (const [k, v] of Object.entries(inferred.extra)) {
      const ck = cleanText(k)
      const cv = maybeRedact(v)
      if (ck && cv) extra[ck] = cv
    }

    entries.push({
      row_index: Number.isInteger(item.row_index) ? item.row_index : (i + 1),
      sheet: cleanText(item.sheet) || 'Sheet1',
      scenario: maybeRedact(inferred.scenario),
      command: maybeRedact(inferred.command),
      target_hint: cleanText(inferred.target_hint),
      precondition: maybeRedact(inferred.precondition),
      expected: maybeRedact(inferred.expected),
      cleanup: maybeRedact(inferred.cleanup),
      topology_tags: cleanStringList(item.topology_tags),
      notes: maybeRedact(inferred.notes),
      ...(Object.keys(extra).length ? { extra } : {}),
    })
  }

  if (entries.length === 0) {
    return { ok: false, error: '操作命令参考表未包含有效非空行' }
  }

  const sheets = cleanStringList(rawRef.sheets).length
    ? cleanStringList(rawRef.sheets)
    : [...new Set(entries.map(e => e.sheet).filter(Boolean))]
  const topologyTags = cleanStringList(rawRef.topology_tags)
  const environmentScope = cleanText(rawRef.environment_scope)

  return {
    ok: true,
    value: {
      schema_version: 1,
      id,
      kind: 'command_reference',
      status: 'reference',
      title,
      source_filename: cleanText(rawRef.source_filename),
      ...(topologyTags.length ? { topology_tags: topologyTags } : {}),
      ...(environmentScope ? { environment_scope: environmentScope } : {}),
      sheets,
      entry_count: entries.length,
      entries,
      ...(cleanText(rawRef.notes) ? { notes: cleanText(rawRef.notes) } : {}),
      ...(warnings.length ? { warnings: [...new Set(warnings)].slice(0, 30) } : {}),
    },
  }
}

export function validateDomainManual(rawManual) {
  if (!rawManual || typeof rawManual !== 'object') {
    return { ok: false, error: '先验手册必须是 JSON 对象' }
  }
  const id = cleanText(rawManual.id)
  if (!REF_ID_RE.test(id)) {
    return { ok: false, error: `无效的先验手册 id「${id || ''}」（仅允许小写字母、数字、点、连字符或下划线）` }
  }
  const title = cleanText(rawManual.title)
  const summary = cleanText(rawManual.summary)
  const conventions = cleanStringList(rawManual.conventions)
  const examples = cleanStringList(rawManual.examples)
  if (!title) return { ok: false, error: '先验手册缺少 title' }
  if (!summary && conventions.length === 0 && examples.length === 0) {
    return { ok: false, error: '先验手册必须至少包含 summary、conventions 或 examples 之一' }
  }
  const triggerTools = cleanStringList(rawManual.trigger_tools)
  const topologyTags = cleanStringList(rawManual.topology_tags)
  const environmentScope = cleanText(rawManual.environment_scope)
  const notes = cleanText(rawManual.notes)
  return {
    ok: true,
    value: {
      schema_version: 1,
      id,
      title,
      ...(summary ? { summary } : {}),
      ...(triggerTools.length ? { trigger_tools: triggerTools } : {}),
      ...(rawManual.always_on === true ? { always_on: true } : {}),
      ...(conventions.length ? { conventions } : {}),
      ...(examples.length ? { examples } : {}),
      ...(topologyTags.length ? { topology_tags: topologyTags } : {}),
      ...(environmentScope ? { environment_scope: environmentScope } : {}),
      ...(notes ? { notes } : {}),
    },
  }
}

export class KnowledgePack {
  constructor(packDir) {
    if (!packDir) throw new Error('KnowledgePack 目录路径不能为空')
    this.root = path.resolve(packDir)
  }

  catalogPath() {
    return path.join(this.root, 'catalog.json')
  }

  cardPath(tier, cardId) {
    if (!CARD_ID_RE.test(cardId || '')) throw new Error(`无效的 cardId：${cardId}`)
    const folder = tier === 'verified' ? 'verified' : tier === 'attested' ? 'attested' : 'drafts'
    return path.join(this.root, 'cards', folder, `${cardId}.json`)
  }

  feedbackPath(cardId) {
    if (!CARD_ID_RE.test(cardId || '')) throw new Error(`无效的 cardId：${cardId}`)
    return path.join(this.root, 'feedback', `${cardId}.jsonl`)
  }

  referencePath(refId) {
    if (!REF_ID_RE.test(refId || '')) throw new Error(`无效的参考表 id：${refId}`)
    return path.join(this.root, 'references', `${refId}.json`)
  }

  manualPath(manualId) {
    if (!REF_ID_RE.test(manualId || '')) throw new Error(`无效的先验手册 id：${manualId}`)
    return path.join(this.root, 'manuals', `${manualId}.json`)
  }

  async ensureLayout() {
    await Promise.all([
      mkdir(path.join(this.root, 'cards', 'drafts'), { recursive: true }),
      mkdir(path.join(this.root, 'cards', 'verified'), { recursive: true }),
      mkdir(path.join(this.root, 'cards', 'attested'), { recursive: true }),
      mkdir(path.join(this.root, 'references'), { recursive: true }),
      mkdir(path.join(this.root, 'manuals'), { recursive: true }),
      mkdir(path.join(this.root, 'topo-adapters'), { recursive: true }),
      mkdir(path.join(this.root, 'code-maps'), { recursive: true }),
      mkdir(path.join(this.root, 'feedback'), { recursive: true }),
    ])
  }

  async countFeedback(cardId) {
    try {
      const raw = await readFile(this.feedbackPath(cardId), 'utf8')
      return raw.split(/\r?\n/).filter(Boolean).length
    } catch (error) {
      if (error?.code === 'ENOENT') return 0
      throw error
    }
  }

  async readTierCards(tier) {
    const dir = path.dirname(this.cardPath(tier, 'placeholder'))
    let entries
    try {
      entries = await readdir(dir, { withFileTypes: true })
    } catch (error) {
      if (error?.code === 'ENOENT') return []
      throw error
    }
    const out = []
    for (const entry of entries) {
      if (!entry.isFile() || !entry.name.endsWith('.json')) continue
      try {
        out.push(JSON.parse(await readFile(path.join(dir, entry.name), 'utf8')))
      } catch {}
    }
    return out
  }

  async readCommandReferences() {
    const dir = path.join(this.root, 'references')
    let entries
    try {
      entries = await readdir(dir, { withFileTypes: true })
    } catch (error) {
      if (error?.code === 'ENOENT') return []
      throw error
    }
    const out = []
    for (const entry of entries) {
      if (!entry.isFile() || !entry.name.endsWith('.json')) continue
      try {
        out.push(JSON.parse(await readFile(path.join(dir, entry.name), 'utf8')))
      } catch {}
    }
    return out.sort((a, b) => String(a.id || '').localeCompare(String(b.id || '')))
  }

  async readManuals() {
    const dir = path.join(this.root, 'manuals')
    let entries
    try {
      entries = await readdir(dir, { withFileTypes: true })
    } catch (error) {
      if (error?.code === 'ENOENT') return []
      throw error
    }
    const out = []
    for (const entry of entries) {
      if (!entry.isFile() || !entry.name.endsWith('.json')) continue
      try {
        const parsed = JSON.parse(await readFile(path.join(dir, entry.name), 'utf8'))
        const checked = validateDomainManual(parsed)
        if (checked.ok) out.push(checked.value)
      } catch {}
    }
    return out.sort((a, b) => a.id.localeCompare(b.id))
  }

  async saveManual(rawManual) {
    await this.ensureLayout()
    const checked = validateDomainManual(rawManual)
    if (!checked.ok) {
      const err = new Error(checked.error)
      err.code = 'INVALID_DOMAIN_MANUAL'
      throw err
    }
    const record = {
      ...checked.value,
      updated_at: new Date().toISOString(),
    }
    await writeAtomicJson(this.manualPath(record.id), record)
    return record
  }

  async deleteManual(manualId) {
    const file = this.manualPath(manualId)
    let removed = false
    try {
      await unlink(file)
      removed = true
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error
    }
    return { deleted: removed, id: manualId }
  }

  async rebuildCatalog() {
    await this.ensureLayout()
    const [verified, attested, drafts, refs] = await Promise.all([
      this.readTierCards('verified'),
      this.readTierCards('attested'),
      this.readTierCards('drafts'),
      this.readCommandReferences(),
    ])
    const summaryMap = new Map()
    // Precedence: verified > attested > draft
    for (const card of [...drafts, ...attested, ...verified]) {
      if (!card?.id) continue
      const mismatchCount = await this.countFeedback(card.id)
      summaryMap.set(card.id, {
        id: card.id,
        title: card.title,
        domain: card.domain,
        intent: card.intent,
        source_modules: card.source_modules || [],
        required_roles: card.required_roles || [],
        side_effect: card.side_effect,
        status: card.status,
        ...(card.version_match ? { version_match: card.version_match } : {}),
        ...(Array.isArray(card.topology_tags) && card.topology_tags.length ? { topology_tags: card.topology_tags } : {}),
        ...(card.environment_scope ? { environment_scope: card.environment_scope } : {}),
        mismatch_count: mismatchCount,
      })
    }
    const references = refs
      .filter(ref => ref?.id)
      .map(ref => ({
        id: ref.id,
        title: ref.title || ref.id,
        status: 'reference',
        source_filename: ref.source_filename || '',
        ...(Array.isArray(ref.topology_tags) && ref.topology_tags.length ? { topology_tags: ref.topology_tags } : {}),
        ...(ref.environment_scope ? { environment_scope: ref.environment_scope } : {}),
        sheets: Array.isArray(ref.sheets) ? ref.sheets : [],
        entry_count: Number.isInteger(ref.entry_count) ? ref.entry_count : (Array.isArray(ref.entries) ? ref.entries.length : 0),
        ...(Array.isArray(ref.warnings) && ref.warnings.length ? { warning_count: ref.warnings.length } : {}),
        ...(ref.updated_at ? { updated_at: ref.updated_at } : {}),
      }))
      .sort((a, b) => a.id.localeCompare(b.id))
    const catalog = {
      version: 1,
      updated_at: new Date().toISOString(),
      cards: [...summaryMap.values()].sort((a, b) => a.id.localeCompare(b.id)),
      references,
    }
    await writeAtomicJson(this.catalogPath(), catalog)
    return catalog
  }

  async readCatalog({ includeDrafts = false } = {}) {
    let catalog
    try {
      catalog = JSON.parse(await readFile(this.catalogPath(), 'utf8'))
    } catch (error) {
      if (error?.code === 'ENOENT') catalog = await this.rebuildCatalog()
      else throw error
    }
    const cards = Array.isArray(catalog.cards) ? catalog.cards : []
    const references = Array.isArray(catalog.references) ? catalog.references : []
    return {
      ...catalog,
      cards: includeDrafts ? cards : cards.filter(c => c.status === 'verified' || c.status === 'human_attested'),
      references,
    }
  }

  async queryCatalog({ domain = '', sourceModule = '', role = '', topologyTag = '', keyword = '', includeDrafts = false } = {}) {
    const catalog = await this.readCatalog({ includeDrafts })
    const kw = cleanText(keyword).toLowerCase()
    const dom = cleanText(domain).toLowerCase()
    const mod = cleanText(sourceModule).toLowerCase()
    const r = cleanText(role)
    const tag = cleanText(topologyTag).toLowerCase()
    return catalog.cards.filter(card => {
      if (dom && String(card.domain || '').toLowerCase() !== dom) return false
      if (r && !(card.required_roles || []).includes(r)) return false
      if (tag && !(card.topology_tags || []).some(t => t.toLowerCase() === tag)) return false
      if (mod && !(card.source_modules || []).some(m => m.toLowerCase().includes(mod) || mod.includes(m.toLowerCase()))) return false
      if (kw) {
        const hay = `${card.id} ${card.title} ${card.domain} ${card.intent} ${(card.source_modules || []).join(' ')} ${(card.topology_tags || []).join(' ')} ${card.environment_scope || ''}`.toLowerCase()
        if (!hay.includes(kw)) return false
      }
      return true
    })
  }

  async saveCommandReference(rawRef, { sanitizeIps = false } = {}) {
    await this.ensureLayout()
    const checked = validateCommandReference(rawRef, { sanitizeIps })
    if (!checked.ok) {
      const err = new Error(checked.error)
      err.code = checked.code || 'INVALID_COMMAND_REFERENCE'
      throw err
    }
    const record = {
      ...checked.value,
      updated_at: new Date().toISOString(),
    }
    await writeAtomicJson(this.referencePath(record.id), record)
    await this.rebuildCatalog()
    return record
  }

  async getCommandReference(refId) {
    try {
      return JSON.parse(await readFile(this.referencePath(refId), 'utf8'))
    } catch (error) {
      if (error?.code === 'ENOENT') return null
      throw error
    }
  }

  async deleteCommandReference(refId) {
    const file = this.referencePath(refId)
    let removed = false
    try {
      await unlink(file)
      removed = true
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error
    }
    if (removed) await this.rebuildCatalog()
    return { deleted: removed, id: refId }
  }

  async queryCommandReferences({ keywords = [], topologyTags = [], limit = 40 } = {}) {
    const refs = await this.readCommandReferences()
    if (!refs.length) return { sheets: [], matched_entries: [] }
    const searchTerms = extractReferenceSearchTerms(keywords)
    const envTags = new Set(
      (Array.isArray(topologyTags) ? topologyTags : [])
        .map(t => cleanText(t).toLowerCase())
        .filter(Boolean),
    )

    const sheets = refs.map(ref => ({
      id: ref.id,
      title: ref.title,
      source_filename: ref.source_filename || '',
      ...(Array.isArray(ref.topology_tags) && ref.topology_tags.length ? { topology_tags: ref.topology_tags } : {}),
      ...(ref.environment_scope ? { environment_scope: ref.environment_scope } : {}),
      entry_count: ref.entry_count ?? (ref.entries?.length || 0),
      path: this.referencePath(ref.id),
    }))

    const scored = []
    for (const ref of refs) {
      const sheetTags = (ref.topology_tags || []).map(t => t.toLowerCase())
      const sheetTagBoost = envTags.size > 0 && sheetTags.some(t => envTags.has(t)) ? 6 : 0
      const sheetHay = `${ref.title || ''} ${ref.environment_scope || ''} ${sheetTags.join(' ')}`.toLowerCase()
      for (const entry of ref.entries || []) {
        const entryTags = (entry.topology_tags || []).map(t => t.toLowerCase())
        const entryTagBoost = envTags.size > 0 && entryTags.some(t => envTags.has(t)) ? 6 : 0
        const extraText = entry.extra ? Object.entries(entry.extra).map(([k, v]) => `${k} ${v}`).join(' ') : ''
        const cmdLower = String(entry.command || '').toLowerCase()
        const hay = `${sheetHay} ${entry.sheet || ''} ${entry.scenario || ''} ${cmdLower} ${entry.target_hint || ''} ${entry.precondition || ''} ${entry.expected || ''} ${entry.notes || ''} ${entryTags.join(' ')} ${extraText}`.toLowerCase()
        let score = sheetTagBoost + entryTagBoost + (cmdLower ? 0.5 : 0)
        for (const { term, weight } of searchTerms) {
          if (cmdLower && cmdLower.includes(term)) score += weight * 1.4
          else if (hay.includes(term)) score += weight
        }
        scored.push({
          score,
          group_key: `${ref.id}::${entry.sheet || 'Sheet1'}`,
          ref_id: ref.id,
          ref_title: ref.title,
          ...(ref.environment_scope ? { environment_scope: ref.environment_scope } : {}),
          topology_tags: [...new Set([...(ref.topology_tags || []), ...(entry.topology_tags || [])])],
          entry,
        })
      }
    }

    scored.sort((a, b) => b.score - a.score || a.ref_id.localeCompare(b.ref_id) || (a.entry.row_index - b.entry.row_index))
    const maxItems = Math.max(1, Math.min(Number(limit) || 40, 100))

    // Balance multi-sheet coverage when zero-keyword or tied scores occur so one large sheet doesn't starve others
    const selected = []
    if (scored.length <= maxItems) {
      selected.push(...scored)
    } else {
      const positive = scored.filter(item => item.score > 1)
      if (positive.length >= maxItems) {
        selected.push(...positive.slice(0, maxItems))
      } else {
        const usedSet = new Set(positive)
        selected.push(...positive)
        const buckets = new Map()
        for (const item of scored) {
          if (usedSet.has(item)) continue
          if (!buckets.has(item.group_key)) buckets.set(item.group_key, [])
          buckets.get(item.group_key).push(item)
        }
        let progressed = true
        while (selected.length < maxItems && progressed) {
          progressed = false
          for (const queue of buckets.values()) {
            if (queue.length > 0 && selected.length < maxItems) {
              selected.push(queue.shift())
              progressed = true
            }
          }
        }
      }
    }

    const matched = selected.map(item => ({
      ref_id: item.ref_id,
      ref_title: item.ref_title,
      ...(item.topology_tags.length ? { topology_tags: item.topology_tags } : {}),
      ...(item.environment_scope ? { environment_scope: item.environment_scope } : {}),
      ...item.entry,
    }))
    return { sheets, matched_entries: matched }
  }

  async getCard(cardId, { allowDraft = false, preferDraft = false } = {}) {
    const tiers = allowDraft
      ? (preferDraft ? ['drafts', 'verified', 'attested'] : ['verified', 'attested', 'drafts'])
      : ['verified', 'attested']
    for (const tier of tiers) {
      try {
        return JSON.parse(await readFile(this.cardPath(tier, cardId), 'utf8'))
      } catch (error) {
        if (error?.code !== 'ENOENT') throw error
      }
    }
    return null
  }

  async saveDraft(rawCard, { topology = null } = {}) {
    await this.ensureLayout()
    const checked = validateCapabilityCard(rawCard, { topology })
    if (!checked.ok) {
      const err = new Error(checked.error)
      err.code = checked.code || 'INVALID_CAPABILITY_CARD'
      throw err
    }
    const existingFormal = await this.getCard(checked.value.id, { allowDraft: false })
    const existingDraft = await this.getCard(checked.value.id, { allowDraft: true, preferDraft: true })
    const prevRevision = Math.max(
      Number.isInteger(existingFormal?.revision) ? existingFormal.revision : (existingFormal ? 1 : 0),
      Number.isInteger(existingDraft?.revision) ? existingDraft.revision : 0,
    )
    const contentSha256 = createHash('sha256').update(JSON.stringify(checked.value)).digest('hex')
    const now = new Date().toISOString()
    const draftRecord = {
      ...checked.value,
      status: 'draft',
      revision: prevRevision + 1,
      content_sha256: contentSha256,
      updated_at: now,
    }
    await writeAtomicJson(this.cardPath('drafts', draftRecord.id), draftRecord)
    await this.rebuildCatalog()
    return draftRecord
  }

  async promoteCard({ cardId, transcriptPath, commandIds = [], firmwareHint = '', topology = null, expectedRevision = null, expectedContentSha256 = '' } = {}) {
    await this.ensureLayout()
    const candidate = await this.getCard(cardId, { allowDraft: true, preferDraft: true })
    if (!candidate) throw new Error(`未找到待转正能力卡：${cardId}`)
    if (expectedRevision !== null && expectedRevision !== undefined && Number(candidate.revision || 1) !== Number(expectedRevision)) {
      throw new Error(`能力卡「${cardId}」修订号不匹配：期望 ${expectedRevision}，当前 ${candidate.revision || 1}`)
    }

    const checked = validateCapabilityCard(candidate, { topology })
    if (!checked.ok) throw new Error(`能力卡校验未通过：${checked.error}`)
    const contentSha256 = candidate.content_sha256 || createHash('sha256').update(JSON.stringify(checked.value)).digest('hex')
    if (expectedContentSha256 && contentSha256 !== expectedContentSha256) {
      throw new Error(`能力卡「${cardId}」内容摘要不匹配，审批内容与当前草稿不一致`)
    }

    const ids = cleanStringList(commandIds)
    if (ids.length === 0) {
      throw new Error('晋升 verified 必须提供至少一条真实网关执行过的 commandIds')
    }
    if (!transcriptPath) {
      throw new Error('晋升 verified 必须提供本地真实 transcript.jsonl 路径')
    }
    const rawTranscript = await readFile(path.resolve(transcriptPath), 'utf8')
    const transcriptSha256 = createHash('sha256').update(rawTranscript).digest('hex')
    const entriesById = new Map()
    for (const line of rawTranscript.split(/\r?\n/).filter(Boolean)) {
      const parsed = JSON.parse(line)
      if (parsed?.command_id) entriesById.set(parsed.command_id, parsed)
    }

    let hasCleanupProof = false
    let hasExecutionProof = false
    for (const cmdId of ids) {
      const entry = entriesById.get(cmdId)
      if (!entry) {
        throw new Error(`实测晋升被拒：transcript 中不存在 command_id「${cmdId}」`)
      }
      if (entry.blocked) {
        throw new Error(`实测晋升被拒：command_id「${cmdId}」被安全策略拦截，不能作为成功证据`)
      }
      if (!entry.success) {
        throw new Error(`实测晋升被拒：command_id「${cmdId}」未执行成功（${entry.error || `exit=${entry.exit_code ?? entry.status_code}`}）`)
      }
      if (entry.phase === 'cleanup') hasCleanupProof = true
      else if (entry.phase !== 'preflight') hasExecutionProof = true
    }

    if (!hasExecutionProof) {
      throw new Error('实测晋升被拒：commandIds 中缺少实际执行/验证命令证据')
    }
    if (checked.value.side_effect === 'mutating' && !hasCleanupProof) {
      throw new Error('实测晋升被拒：mutating 变更类能力卡必须在真机上实际跑通 register-cleanup 清理动作（需包含 phase="cleanup" 的成功 command_id）才能转正')
    }

    const verifiedCard = {
      ...checked.value,
      status: 'verified',
      revision: Number.isInteger(candidate.revision) ? candidate.revision : 1,
      content_sha256: contentSha256,
      proof: {
        verified_at: new Date().toISOString(),
        transcript_sha256: transcriptSha256,
        command_ids: ids,
        ...(cleanText(firmwareHint) ? { firmware_hint: cleanText(firmwareHint) } : {}),
      },
      updated_at: new Date().toISOString(),
    }
    await writeAtomicJson(this.cardPath('verified', verifiedCard.id), verifiedCard)
    try { await unlink(this.cardPath('drafts', verifiedCard.id)) } catch {}
    try { await unlink(this.cardPath('attested', verifiedCard.id)) } catch {}
    await this.rebuildCatalog()
    return verifiedCard
  }

  async attestCard({ cardId, attestedBy, reason, firmwareHint = '', topology = null, expectedRevision = null, expectedContentSha256 = '' } = {}) {
    await this.ensureLayout()
    const by = cleanText(attestedBy)
    const why = cleanText(reason)
    if (!by || !why) throw new Error('人工签字背书（attestCard）必须提供 attestedBy 与 reason')
    const candidate = await this.getCard(cardId, { allowDraft: true, preferDraft: true })
    if (!candidate) throw new Error(`未找到待背书能力卡：${cardId}`)
    if (candidate.status === 'verified') throw new Error(`能力卡「${cardId}」已是实测转正（verified）状态，无需降级背书`)
    if (expectedRevision !== null && expectedRevision !== undefined && Number(candidate.revision || 1) !== Number(expectedRevision)) {
      throw new Error(`能力卡「${cardId}」修订号不匹配：期望 ${expectedRevision}，当前 ${candidate.revision || 1}`)
    }

    const checked = validateCapabilityCard(candidate, { topology })
    if (!checked.ok) throw new Error(`能力卡校验未通过：${checked.error}`)
    const contentSha256 = candidate.content_sha256 || createHash('sha256').update(JSON.stringify(checked.value)).digest('hex')
    if (expectedContentSha256 && contentSha256 !== expectedContentSha256) {
      throw new Error(`能力卡「${cardId}」内容摘要不匹配，审批内容与当前草稿不一致`)
    }

    const attestedCard = {
      ...checked.value,
      status: 'human_attested',
      revision: Number.isInteger(candidate.revision) ? candidate.revision : 1,
      content_sha256: contentSha256,
      attestation: {
        attested_at: new Date().toISOString(),
        attested_by: by,
        reason: why,
        ...(cleanText(firmwareHint) ? { firmware_hint: cleanText(firmwareHint) } : {}),
      },
      updated_at: new Date().toISOString(),
    }
    await writeAtomicJson(this.cardPath('attested', attestedCard.id), attestedCard)
    if (candidate.status === 'draft') {
      try { await unlink(this.cardPath('drafts', attestedCard.id)) } catch {}
      try { await unlink(this.cardPath('verified', attestedCard.id)) } catch {}
    }
    await this.rebuildCatalog()
    return attestedCard
  }

  async recordFeedback({ cardId, sessionId = '', commandId = '', errorSummary, firmwareHint = '', allowExternalCard = false } = {}) {
    await this.ensureLayout()
    const summary = cleanText(errorSummary)
    if (!summary) throw new Error('errorSummary 不能为空')
    if (!allowExternalCard) {
      const existing = await this.getCard(cardId, { allowDraft: false })
      if (!existing) throw new Error(`未找到正式能力卡「${cardId}」，无法记录跑批失配反馈`)
    }

    const entry = {
      at: new Date().toISOString(),
      card_id: cardId,
      ...(cleanText(sessionId) ? { session_id: cleanText(sessionId) } : {}),
      ...(cleanText(commandId) ? { command_id: cleanText(commandId) } : {}),
      ...(cleanText(firmwareHint) ? { firmware_hint: cleanText(firmwareHint) } : {}),
      error_summary: summary,
    }
    await appendFile(this.feedbackPath(cardId), `${JSON.stringify(entry)}\n`, 'utf8')
    await this.rebuildCatalog()
    return entry
  }

  async readFeedback(cardId) {
    try {
      const raw = await readFile(this.feedbackPath(cardId), 'utf8')
      return raw.split(/\r?\n/).filter(Boolean).map(line => JSON.parse(line))
    } catch (error) {
      if (error?.code === 'ENOENT') return []
      throw error
    }
  }

  async saveTopoAdapter({ id, code } = {}) {
    await this.ensureLayout()
    const cleanId = cleanText(id).replace(/\.mjs$/i, '')
    if (!ADAPTER_ID_RE.test(cleanId)) {
      throw new Error(`无效的 topo-adapter 名称「${id || ''}」（仅允许小写字母、数字、点、连字符或下划线）`)
    }
    const source = typeof code === 'string' ? code : ''
    if (!source.trim()) throw new Error('topo-adapter 代码内容不能为空')
    if (!/\bexport\s+(?:async\s+)?function\s+adaptTopology\b|\bexport\s+const\s+adaptTopology\b|\bexport\s+default\b|\bexport\s*\{[^}]*\badaptTopology\b/.test(source)) {
      throw new Error('topo-adapter 必须显式导出 adaptTopology(rawInput, context) 函数或 default 函数')
    }

    const adaptersDir = path.join(this.root, 'topo-adapters')
    const targetPath = path.join(adaptersDir, `${cleanId}.mjs`)
    const tmpPath = path.join(adaptersDir, `.${cleanId}.${process.pid}.${randomUUID().slice(0, 8)}.tmp.mjs`)
    await writeFile(tmpPath, `${source.replace(/\r?\n$/, '')}\n`, 'utf8')
    try {
      await new Promise((resolve, reject) => {
        execFile(process.execPath, ['--check', tmpPath], { timeout: 10_000, windowsHide: true }, (err, _stdout, stderr) => {
          if (err) reject(new Error(`topo-adapter 语法校验失败：${(stderr || err.message || '').trim()}`))
          else resolve()
        })
      })
      await rename(tmpPath, targetPath)
      return { ok: true, id: cleanId, path: targetPath }
    } catch (error) {
      try { await unlink(tmpPath) } catch {}
      throw error
    }
  }

  async lint() {
    const errors = []
    try {
      await readdir(this.root, { withFileTypes: true })
    } catch (error) {
      if (error?.code === 'ENOENT') return { ok: true, errors: [] }
      throw error
    }

    const checkDirFiles = async (relDir, ext, pattern, onFile) => {
      const absDir = path.join(this.root, relDir)
      let items
      try { items = await readdir(absDir, { withFileTypes: true }) } catch (e) { if (e?.code === 'ENOENT') return; throw e }
      for (const item of items) {
        const rel = `${relDir}/${item.name}`
        if (!item.isFile()) {
          errors.push(`目录「${relDir}」下禁止出现非文件条目「${rel}」`)
          continue
        }
        if (!item.name.endsWith(ext) || (pattern && !pattern.test(item.name.slice(0, -ext.length)))) {
          errors.push(`文件「${rel}」不符合命名规范（须为 *${ext}）`)
          continue
        }
        if (onFile) await onFile(path.join(absDir, item.name), rel)
      }
    }

    await checkDirFiles('topo-adapters', '.mjs', ADAPTER_ID_RE)
    await checkDirFiles('code-maps', '.json', /^[A-Za-z0-9._-]+$/, async (full, rel) => {
      try { JSON.parse(await readFile(full, 'utf8')) } catch { errors.push(`code-map JSON 损坏：${rel}`) }
    })
    await checkDirFiles('references', '.json', REF_ID_RE, async (full, rel) => {
      let ref
      try { ref = JSON.parse(await readFile(full, 'utf8')) } catch { errors.push(`操作命令参考表 JSON 损坏：${rel}`); return }
      const checked = validateCommandReference(ref, { sanitizeIps: false })
      if (!checked.ok) errors.push(`操作命令参考表「${rel}」校验失败：${checked.error}`)
    })
    await checkDirFiles('manuals', '.json', REF_ID_RE, async (full, rel) => {
      let manual
      try { manual = JSON.parse(await readFile(full, 'utf8')) } catch { errors.push(`先验手册 JSON 损坏：${rel}`); return }
      const checked = validateDomainManual(manual)
      if (!checked.ok) errors.push(`先验手册「${rel}」校验失败：${checked.error}`)
    })
    await checkDirFiles('feedback', '.jsonl', CARD_ID_RE, async (full, rel) => {
      const raw = await readFile(full, 'utf8')
      for (const line of raw.split(/\r?\n/).filter(Boolean)) {
        try { JSON.parse(line) } catch { errors.push(`feedback JSONL 含非法行：${rel}`); break }
      }
    })

    // Check cards directory tiers
    const cardsDir = path.join(this.root, 'cards')
    try {
      const cardEntries = await readdir(cardsDir, { withFileTypes: true })
      for (const entry of cardEntries) {
        if (!entry.isDirectory() || !ALLOWED_CARD_TIERS.has(entry.name)) {
          errors.push(`cards/ 下发现非法条目「cards/${entry.name}」（仅允许 drafts/attested/verified）`)
        }
      }
    } catch (e) {
      if (e?.code !== 'ENOENT') throw e
    }

    for (const tier of ALLOWED_CARD_TIERS) {
      await checkDirFiles(`cards/${tier}`, '.json', CARD_ID_RE, async (full, rel) => {
        let card
        try { card = JSON.parse(await readFile(full, 'utf8')) } catch { errors.push(`能力卡 JSON 损坏：${rel}`); return }
        const checked = validateCapabilityCard(card)
        if (!checked.ok) {
          errors.push(`能力卡「${rel}」结构校验失败：${checked.error}`)
          return
        }
        const expectedStatus = tier === 'verified' ? 'verified' : tier === 'attested' ? 'human_attested' : 'draft'
        if (card.status !== expectedStatus) {
          errors.push(`能力卡「${rel}」status 为「${card.status}」，与所在目录 ${tier} 不匹配`)
          return
        }
        if (tier === 'verified' || tier === 'attested') {
          const stamp = validateFormalCardStamp(card)
          if (!stamp.ok) errors.push(`${rel}：${stamp.error}`)
        }
      })
    }

    return { ok: errors.length === 0, errors }
  }
}

export function computeCardFingerprint(card) {
  const checked = validateCapabilityCard(card)
  const payload = checked.ok ? checked.value : {
    id: cleanText(card?.id),
    title: cleanText(card?.title),
    domain: cleanText(card?.domain),
    intent: cleanText(card?.intent),
    side_effect: cleanText(card?.side_effect),
    precheck: normalizeStepSlot(card?.precheck),
    execute: normalizeStepSlot(card?.execute),
    verify_effect: normalizeStepSlot(card?.verify_effect),
    cleanup: normalizeStepSlot(card?.cleanup),
  }
  return createHash('sha256').update(JSON.stringify(payload)).digest('hex')
}

async function readPackCardsReadOnly(packDir, { includeDrafts = false, warnings = null } = {}) {
  const dir = cleanText(packDir)
  if (!dir) return new Map()
  const pack = new KnowledgePack(dir)
  const tiers = includeDrafts ? ['drafts', 'attested', 'verified'] : ['attested', 'verified']
  const byId = new Map()
  for (const tier of tiers) {
    const list = await pack.readTierCards(tier)
    for (const card of list) {
      if (!card?.id) continue
      if (tier !== 'drafts') {
        const stamp = validateFormalCardStamp(card)
        if (!stamp.ok) {
          if (Array.isArray(warnings)) warnings.push(stamp.error)
          continue
        }
      }
      byId.set(card.id, { card, tier, path: pack.cardPath(tier, card.id) })
    }
  }
  return byId
}

export async function mergeKnowledgeLayers({
  officialDir = '',
  localDir = '',
  includeDrafts = false,
} = {}) {
  const normOfficial = cleanText(officialDir) ? path.resolve(officialDir) : ''
  const normLocal = cleanText(localDir) ? path.resolve(localDir) : ''
  const sameDir = Boolean(normOfficial && normLocal && normOfficial === normLocal)
  const warnings = []

  const officialCards = normOfficial ? await readPackCardsReadOnly(normOfficial, { includeDrafts: false, warnings }) : new Map()
  const localCards = (normLocal && !sameDir)
    ? await readPackCardsReadOnly(normLocal, { includeDrafts, warnings })
    : (sameDir ? await readPackCardsReadOnly(normLocal, { includeDrafts, warnings }) : new Map())

  const localPack = normLocal ? new KnowledgePack(normLocal) : null
  const officialPack = normOfficial ? new KnowledgePack(normOfficial) : null

  const mergedCards = []
  const conflicts = []
  const allIds = new Set([...officialCards.keys(), ...localCards.keys()])

  for (const id of [...allIds].sort((a, b) => a.localeCompare(b))) {
    const off = officialCards.get(id)
    const loc = sameDir ? null : localCards.get(id)
    const mismatchCount = localPack ? await localPack.countFeedback(id).catch(() => 0) : 0

    if (off && !loc) {
      mergedCards.push({
        ...off.card,
        layer: 'official',
        card_path: off.path,
        mismatch_count: mismatchCount,
      })
      continue
    }
    if (!off && loc) {
      mergedCards.push({
        ...loc.card,
        layer: 'local',
        card_path: loc.path,
        mismatch_count: mismatchCount,
      })
      continue
    }

    // Both official and local exist for the same card ID
    const offFp = computeCardFingerprint(off.card)
    const locFp = computeCardFingerprint(loc.card)
    if (offFp === locFp) {
      mergedCards.push({
        ...off.card,
        layer: 'official',
        synced_with_official: true,
        card_path: off.path,
        mismatch_count: mismatchCount,
      })
      continue
    }

    const baseSha = cleanText(loc.card.base_official_sha256)
    const ackSha = cleanText(loc.card.acknowledged_official_sha256)
    const localWinsCleanly = baseSha === offFp || (loc.card.prefer_local === true && ackSha === offFp)

    if (localWinsCleanly) {
      mergedCards.push({
        ...loc.card,
        layer: 'local_override',
        card_path: loc.path,
        mismatch_count: mismatchCount,
      })
    } else {
      // Official updated or unacknowledged divergence: prefer official by default, preserve local for user resolution
      const conflictInfo = {
        card_id: id,
        title: off.card.title || loc.card.title || id,
        official_sha256: offFp,
        local_sha256: locFp,
        official_status: off.card.status,
        local_status: loc.card.status,
        official_updated_at: off.card.updated_at || null,
        local_updated_at: loc.card.updated_at || null,
        official_path: off.path,
        local_path: loc.path,
      }
      conflicts.push(conflictInfo)
      mergedCards.push({
        ...off.card,
        layer: 'official',
        conflict: true,
        conflict_info: conflictInfo,
        card_path: off.path,
        mismatch_count: mismatchCount,
      })
    }
  }

  // Merge manuals (official base + local overlay)
  const manualMap = new Map()
  if (officialPack) {
    for (const m of await officialPack.readManuals().catch(() => [])) {
      manualMap.set(m.id, { ...m, layer: 'official' })
    }
  }
  if (localPack && !sameDir) {
    for (const m of await localPack.readManuals().catch(() => [])) {
      const existed = manualMap.has(m.id)
      manualMap.set(m.id, { ...m, layer: existed ? 'local_override' : 'local' })
    }
  }

  // Merge command references (official base + local overlay)
  const refMap = new Map()
  if (officialPack) {
    for (const r of await officialPack.readCommandReferences().catch(() => [])) {
      refMap.set(r.id, { ...r, layer: 'official', ref_path: officialPack.referencePath(r.id) })
    }
  }
  if (localPack && !sameDir) {
    for (const r of await localPack.readCommandReferences().catch(() => [])) {
      const existed = refMap.has(r.id)
      refMap.set(r.id, { ...r, layer: existed ? 'local_override' : 'local', ref_path: localPack.referencePath(r.id) })
    }
  }

  return {
    official_dir: normOfficial,
    local_dir: normLocal,
    cards: mergedCards,
    conflicts,
    manuals: [...manualMap.values()].sort((a, b) => a.id.localeCompare(b.id)),
    references: [...refMap.values()].sort((a, b) => a.id.localeCompare(b.id)),
    warnings,
  }
}

export async function resolveLayerConflict({ officialDir, localDir, cardId, choice } = {}) {
  const id = cleanText(cardId)
  if (!CARD_ID_RE.test(id)) throw new Error(`无效的 cardId：${cardId}`)
  if (choice !== 'official' && choice !== 'local') {
    throw new Error('choice 必须为 "official" 或 "local"')
  }
  const normOfficial = cleanText(officialDir) ? path.resolve(officialDir) : ''
  const normLocal = cleanText(localDir) ? path.resolve(localDir) : ''
  if (!normOfficial || !normLocal || normOfficial === normLocal) {
    throw new Error('需要同时配置独立的官方只读层与本地个人层目录')
  }

  const localPack = new KnowledgePack(normLocal)
  if (choice === 'official') {
    let removed = false
    for (const tier of ALLOWED_CARD_TIERS) {
      try {
        await unlink(localPack.cardPath(tier, id))
        removed = true
      } catch (err) {
        if (err?.code !== 'ENOENT') throw err
      }
    }
    await localPack.rebuildCatalog()
    return { ok: true, card_id: id, resolution: 'official', removed_local: removed }
  }

  // choice === 'local': stamp acknowledged official fingerprint on the local card
  const officialCards = await readPackCardsReadOnly(normOfficial, { includeDrafts: false })
  const off = officialCards.get(id)
  if (!off) throw new Error(`官方层未找到能力卡「${id}」`)
  const offFp = computeCardFingerprint(off.card)

  const localCards = await readPackCardsReadOnly(normLocal, { includeDrafts: true })
  const loc = localCards.get(id)
  if (!loc) throw new Error(`本地层未找到能力卡「${id}」`)

  const updated = {
    ...loc.card,
    base_official_sha256: offFp,
    acknowledged_official_sha256: offFp,
    prefer_local: true,
    updated_at: new Date().toISOString(),
  }
  await writeAtomicJson(loc.path, updated)
  await localPack.rebuildCatalog()
  return { ok: true, card_id: id, resolution: 'local', acknowledged_official_sha256: offFp }
}

export async function exportLocalContributionBundle({ localDir, officialDir = '' } = {}) {
  const normLocal = cleanText(localDir) ? path.resolve(localDir) : ''
  if (!normLocal) throw new Error('localDir 不能为空')
  const normOfficial = cleanText(officialDir) ? path.resolve(officialDir) : ''
  const sameDir = Boolean(normOfficial && normOfficial === normLocal)

  const localPack = new KnowledgePack(normLocal)
  const lint = await localPack.lint()
  const officialCards = (normOfficial && !sameDir)
    ? await readPackCardsReadOnly(normOfficial, { includeDrafts: false })
    : new Map()
  const localFormal = await readPackCardsReadOnly(normLocal, { includeDrafts: false })

  const cards = []
  for (const [id, loc] of localFormal.entries()) {
    const off = officialCards.get(id)
    if (off && computeCardFingerprint(off.card) === computeCardFingerprint(loc.card)) continue
    cards.push({
      change_kind: off ? 'update' : 'new',
      card: loc.card,
    })
  }

  const officialManualIds = new Set()
  const officialManualById = new Map()
  if (normOfficial && !sameDir) {
    const offPack = new KnowledgePack(normOfficial)
    for (const m of await offPack.readManuals().catch(() => [])) {
      officialManualIds.add(m.id)
      officialManualById.set(m.id, JSON.stringify({ ...m, updated_at: undefined }))
    }
  }
  const manuals = []
  for (const m of await localPack.readManuals().catch(() => [])) {
    const serialized = JSON.stringify({ ...m, updated_at: undefined })
    if (officialManualIds.has(m.id) && officialManualById.get(m.id) === serialized) continue
    manuals.push({
      change_kind: officialManualIds.has(m.id) ? 'update' : 'new',
      manual: m,
    })
  }

  const feedback = []
  const fbDir = path.join(normLocal, 'feedback')
  try {
    const entries = await readdir(fbDir, { withFileTypes: true })
    for (const entry of entries) {
      if (!entry.isFile() || !entry.name.endsWith('.jsonl')) continue
      const raw = await readFile(path.join(fbDir, entry.name), 'utf8')
      for (const line of raw.split(/\r?\n/).filter(Boolean)) {
        try { feedback.push(JSON.parse(line)) } catch {}
      }
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err
  }

  return {
    schema_version: 1,
    exported_at: new Date().toISOString(),
    lint_ok: lint.ok,
    lint_errors: lint.errors,
    counts: {
      cards: cards.length,
      manuals: manuals.length,
      feedback: feedback.length,
    },
    cards,
    manuals,
    feedback,
  }
}

function parameterizeCommandText(rawCmd, envLiterals, extraReplacements = []) {
  let out = String(rawCmd ?? '').trim()
  if (!out) return ''

  // Sort longer literals first to avoid partial substring replacement
  const pairs = []
  if (envLiterals instanceof Map) {
    for (const [literal, source] of envLiterals.entries()) {
      if (!literal || literal.length < 3) continue
      let placeholder = '${resource.value}'
      if (/ssh\.ip|mgmt_ip/i.test(source)) placeholder = '${node.array.ip}'
      else if (/host.*ip/i.test(source)) placeholder = '${node.host.ip}'
      else if (/data_ip/i.test(source)) placeholder = '${resource.data_ip}'
      else if (/nic/i.test(source)) placeholder = '${resource.data_nic}'
      else if (/block_device/i.test(source)) placeholder = '${resource.block_device}'
      pairs.push([literal, placeholder])
    }
  }
  for (const [literal, placeholder] of extraReplacements) {
    if (literal) pairs.push([literal, placeholder])
  }
  pairs.sort((a, b) => b[0].length - a[0].length)
  for (const [literal, placeholder] of pairs) {
    out = out.split(literal).join(placeholder)
  }

  // Replace any remaining non-local IPv4 literals
  out = out.replace(IPV4_LITERAL_RE, ip => (isNonLocalIpv4(ip) ? '${resource.data_ip}' : ip))
  // Replace boot disk literals if any
  out = out.replace(BOOT_DISK_RE, '${resource.block_device}')
  return out
}

export function extractCardDraftFromTranscript({
  transcriptEntries = [],
  evidenceCommandIds = [],
  registeredCleanups = [],
  topology = null,
  cardMeta = {},
} = {}) {
  const envLiterals = extractEnvironmentLiterals(topology)
  const evidenceSet = new Set((Array.isArray(evidenceCommandIds) ? evidenceCommandIds : []).map(String))
  const entries = (Array.isArray(transcriptEntries) ? transcriptEntries : []).filter(e => e && !e.blocked)

  const selected = evidenceSet.size > 0
    ? entries.filter(e => evidenceSet.has(String(e.command_id || '')) || e.phase === 'cleanup')
    : entries.filter(e => e.phase === 'worker' || e.phase === 'cleanup')

  const roles = new Set()
  const precheck = []
  const execute = []
  const verifyEffect = []
  const cleanup = []
  const usedCommandIds = []

  const roleForTarget = target => (target === 'array' ? 'controller' : (NODE_ROLES.includes(target) ? target : 'host'))

  for (const entry of selected) {
    const cmdText = cleanText(entry.command)
    if (!cmdText) continue
    const role = roleForTarget(entry.target)
    roles.add(role)
    const paramCmd = parameterizeCommandText(cmdText, envLiterals)
    const step = { target: role, kind: 'ssh', command: paramCmd }
    if (entry.command_id) usedCommandIds.push(String(entry.command_id))

    if (entry.phase === 'cleanup') {
      cleanup.push(step)
    } else if (entry.phase === 'preflight' || entry.phase === 'probe_readonly') {
      precheck.push(step)
    } else {
      execute.push(step)
    }
  }

  // Also include registeredCleanups if transcript cleanup steps were empty
  if (cleanup.length === 0 && Array.isArray(registeredCleanups)) {
    for (const item of registeredCleanups) {
      if (!item || item.kind === 'noop' || !cleanText(item.command)) continue
      const role = roleForTarget(item.target)
      roles.add(role)
      cleanup.push({
        target: role,
        kind: 'ssh',
        command: parameterizeCommandText(item.command, envLiterals),
      })
    }
  }

  // Move last read/check command into verify_effect if execute has > 1 step, otherwise mirror observation
  if (execute.length > 1) {
    verifyEffect.push(execute[execute.length - 1])
  } else if (execute.length === 1) {
    verifyEffect.push({
      target: execute[0].target,
      kind: 'ssh',
      command: execute[0].command,
      expect: cleanText(cardMeta.expected_observation) || '命令返回成功并观测到预期状态变化',
    })
  }

  const sideEffect = cardMeta.side_effect === 'readonly'
    ? 'readonly'
    : (cleanup.length > 0 || cardMeta.side_effect === 'mutating' ? 'mutating' : 'readonly')

  if (sideEffect === 'mutating' && precheck.length === 0) {
    const primaryRole = [...roles][0] || 'controller'
    precheck.push({ target: primaryRole, kind: 'ssh', command: 'echo precheck_ok' })
  }

  const parameters = []
  const allStepText = [...precheck, ...execute, ...verifyEffect, ...cleanup].map(s => s.command || '').join('\n')
  for (const m of allStepText.matchAll(/\$\{([a-z0-9._-]+)\}/gi)) {
    if (!parameters.includes(m[1])) parameters.push(m[1])
  }

  const draft = {
    id: cleanText(cardMeta.id) || `stimulus.auto.${Date.now().toString(36)}`,
    title: cleanText(cardMeta.title) || '从真机核验提炼的能力卡',
    domain: cleanText(cardMeta.domain) || 'general',
    intent: cleanText(cardMeta.intent) || '由真实真机核验成功记录自动参数化提炼的测试激励与清理套路',
    source_modules: cleanStringList(cardMeta.source_modules),
    required_roles: roles.size > 0 ? [...roles] : ['controller'],
    side_effect: sideEffect,
    ...(cleanText(cardMeta.version_match) ? { version_match: cleanText(cardMeta.version_match) } : {}),
    ...(cleanStringList(cardMeta.topology_tags).length ? { topology_tags: cleanStringList(cardMeta.topology_tags) } : {}),
    ...(cleanText(cardMeta.environment_scope) ? { environment_scope: cleanText(cardMeta.environment_scope) } : {}),
    parameters,
    precheck,
    execute,
    verify_effect: verifyEffect,
    cleanup,
    ...(cleanText(cardMeta.notes) ? { notes: cleanText(cardMeta.notes) } : {}),
  }

  return {
    card: draft,
    command_ids: [...new Set(usedCommandIds)],
  }
}
