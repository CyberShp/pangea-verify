import { readFile } from 'node:fs/promises'
import { KnowledgePack, extractReferenceSearchTerms, validateDomainManual, validateFormalCardStamp } from './knowledge.js'
import { lookupCodeCliHints } from './code-index.js'

const posixPath = value => String(value ?? '').replaceAll('\\', '/')

function collectSourcePathsFromTargets(targets = []) {
  const paths = []
  for (const target of targets) {
    if (!Array.isArray(target?.source_evidence)) continue
    for (const item of target.source_evidence) {
      if (typeof item === 'string' && item.trim()) {
        paths.push(item.trim())
      } else if (item && typeof item === 'object') {
        const p = item.path || item.file || item.location || ''
        if (typeof p === 'string' && p.trim()) paths.push(p.trim())
      }
    }
  }
  return [...new Set(paths)]
}

function collectKeywordsFromContext(targets = [], environmentHints = null) {
  const parts = []
  for (const target of targets || []) {
    if (!target || typeof target !== 'object') continue
    for (const field of ['target_key', 'title', 'trigger', 'external_observation', 'exclusion_condition']) {
      if (typeof target[field] === 'string' && target[field].trim()) parts.push(target[field].trim())
    }
  }
  if (environmentHints && typeof environmentHints === 'object') {
    for (const field of ['name', 'notes', 'service_topology', 'stimulus_playbook']) {
      if (typeof environmentHints[field] === 'string' && environmentHints[field].trim()) parts.push(environmentHints[field].trim())
    }
  }
  return parts
}

function selectDomainPresets({ presetProfiles = [], localManuals = [], detectedTools = [], keywords = [] } = {}) {
  const merged = new Map()
  for (const raw of Array.isArray(presetProfiles) ? presetProfiles : []) {
    const checked = validateDomainManual(raw)
    if (checked.ok) merged.set(checked.value.id, { ...checked.value, source: 'builtin' })
  }
  for (const raw of Array.isArray(localManuals) ? localManuals : []) {
    const checked = validateDomainManual(raw)
    if (checked.ok) merged.set(checked.value.id, { ...checked.value, source: 'knowledge_pack' })
  }
  if (merged.size === 0) return []

  const toolSet = new Set(
    (Array.isArray(detectedTools) ? detectedTools : [])
      .map(t => String(t || '').trim().toLowerCase())
      .filter(Boolean),
  )
  const searchTerms = extractReferenceSearchTerms(keywords)
  const selected = []
  for (const manual of merged.values()) {
    const triggers = (manual.trigger_tools || []).map(t => t.toLowerCase())
    const toolHit = triggers.length > 0 && triggers.some(t => toolSet.has(t))
    let kwHit = false
    if (!manual.always_on && !toolHit && searchTerms.length > 0) {
      const hay = [
        manual.id,
        manual.title,
        manual.summary || '',
        ...(manual.conventions || []),
        ...(manual.examples || []),
        ...(manual.trigger_tools || []),
      ].join(' ').toLowerCase()
      kwHit = searchTerms.some(({ term }) => hay.includes(term))
    }
    if (manual.always_on || toolHit || kwHit) {
      selected.push(manual)
    }
  }
  return selected
}

export async function buildBatchKnowledgeContext({
  packDir = '',
  targets = [],
  topology = null,
  environmentHints = null,
  presetProfiles = [],
  detectedTools = [],
} = {}) {
  const hasPackDir = Boolean(String(packDir || '').trim())
  const hasPresets = Array.isArray(presetProfiles) && presetProfiles.length > 0
  if (!hasPackDir && !hasPresets) return null

  const keywords = collectKeywordsFromContext(targets, environmentHints)
  const cards = []
  const warnings = []
  let refQuery = { sheets: [], matched_entries: [] }
  let codeCliHints = []
  let localManuals = []
  let packRoot = ''

  if (hasPackDir) {
    const pack = new KnowledgePack(packDir)
    packRoot = pack.root
    // Gate 4: Batch execution strictly consumes verified/human_attested cards only (never drafts)
    const catalog = await pack.readCatalog({ includeDrafts: false })
    const availableRoles = topology?.nodes
      ? new Set(Object.values(topology.nodes).map(n => n.role))
      : null
    const roleMatched = availableRoles
      ? catalog.cards.filter(c => (c.required_roles || []).every(r => availableRoles.has(r)))
      : catalog.cards

    for (const summary of roleMatched) {
      const full = await pack.getCard(summary.id, { allowDraft: false })
      if (!full) continue
      const stamp = validateFormalCardStamp(full)
      if (!stamp.ok) {
        warnings.push(stamp.error)
        continue
      }
      cards.push(summary)
    }

    const envTags = [
      ...(Array.isArray(topology?.vars?.topology_tags) ? topology.vars.topology_tags : []),
      ...(typeof topology?.vars?.topology_tags === 'string' ? topology.vars.topology_tags.split(/[,，、;\s]+/) : []),
      ...(Array.isArray(environmentHints?.topology_tags) ? environmentHints.topology_tags : []),
    ].map(v => String(v || '').trim()).filter(Boolean)
    refQuery = await pack.queryCommandReferences({ keywords, topologyTags: envTags, limit: 25 })
    localManuals = await pack.readManuals()

    const sourcePaths = collectSourcePathsFromTargets(targets)
    codeCliHints = await lookupCodeCliHints(packDir, sourcePaths)
  }

  const domainPresets = selectDomainPresets({
    presetProfiles,
    localManuals,
    detectedTools,
    keywords,
  })

  return {
    ...(packRoot ? { pack_root: packRoot } : {}),
    read_only_batch_policy: '只允许只读消费 verified/human_attested 正式能力卡、domain_presets 先验交互规范与 reference 操作命令参考表；严禁跑批中途改写知识包文件。',
    applicability_policy: '每张能力卡和参考表均可能仅适用于特定组网/前提（见 topology_tags 与 environment_scope）。若 precheck 或环境探活表明当前组网不适用，请直接跳过（not_applicable），不要强行执行、也不要误记为 card_feedback 失配；仅在适用前提满足但命令/参数在当前固件失效时才记入 card_feedback。reference 级参考表未经当前环境实证，执行前须先以只读命令核对路径与参数。',
    cards,
    ...(domainPresets.length ? { domain_presets: domainPresets } : {}),
    ...(refQuery.sheets.length ? { command_references: refQuery } : {}),
    code_cli_hints: codeCliHints,
    ...(warnings.length ? { warnings } : {}),
  }
}

export function createAcpWorkerAdapter({
  launchSession,
  maxRepairTurns = 1,
  hardDurationMs = null,
} = {}) {
  if (typeof launchSession !== 'function') {
    throw new Error('createAcpWorkerAdapter 需要提供 launchSession(context) 函数')
  }

  return async context => {
    const { outputPath, prompt, signal, validateOutput } = context
    let session = null
    let hardTimer = null

    try {
      session = await launchSession({ ...context, prompt })
      const hasHardLimit = Number.isFinite(hardDurationMs) && hardDurationMs > 0
      const deadline = hasHardLimit
        ? new Promise((_, reject) => {
            hardTimer = setTimeout(() => reject(new Error(`真机核验超过总时长上限（${Math.round(hardDurationMs / 1000)}s），已终止`)), hardDurationMs)
          })
        : null
      deadline?.catch(() => {})
      const awaitWithDeadline = promise => deadline
        ? Promise.race([Promise.resolve(promise), deadline])
        : Promise.resolve(promise)

      await awaitWithDeadline(session.result)
      signal?.throwIfAborted?.()

      const readOutputJson = async () => {
        try {
          const text = await readFile(outputPath, 'utf8')
          return text.trim() ? JSON.parse(text) : null
        } catch {
          return null
        }
      }

      let parsed = await readOutputJson()
      let checked = validateOutput(parsed)
      let repairs = 0

      while (!checked.ok && repairs < maxRepairTurns && typeof session.continuePrompt === 'function') {
        repairs += 1
        const repairPrompt = [
          `宿主对 ${posixPath(outputPath)} 的确定性证据校验未通过：${checked.error}`,
          '请保留已完成的真实核验事实，仅修正上述字段错误（确保 evidence_command_ids 均来自宿主网关实际返回的 command_id，打桩模式未命中不得判 confirmed/excluded），覆写结果文件后立即结束。',
        ].join('\n')
        await awaitWithDeadline(session.continuePrompt(repairPrompt))
        signal?.throwIfAborted?.()
        parsed = await readOutputJson()
        checked = validateOutput(parsed)
      }

      if (!checked.ok) {
        throw new Error(`核验结果校验失败：${checked.error}`)
      }
      return {
        ...checked.value,
        ...(Array.isArray(parsed?.card_feedback) ? { card_feedback: parsed.card_feedback } : {}),
      }
    } finally {
      clearTimeout(hardTimer)
      try { await session?.dispose?.() } catch {}
    }
  }
}

export async function runAutonomousVerification({
  harness,
  packDir = '',
  taskInput = {},
  workerAdapter,
  firmwareHint = '',
} = {}) {
  if (!harness) throw new Error('harness 实例不能为空')
  if (typeof workerAdapter !== 'function') throw new Error('workerAdapter 必须是函数')

  const resolvedTopology = taskInput.resolved_topology
    || (taskInput.topology_id ? await harness.topologies?.getResolved(taskInput.topology_id) : null)

  const knowledgeContext = packDir
    ? await buildBatchKnowledgeContext({ packDir, targets: taskInput.targets || [], topology: resolvedTopology })
    : null

  let capturedFeedback = []
  const wrappedWorker = async ctx => {
    const out = await workerAdapter(ctx)
    if (Array.isArray(out?.card_feedback)) {
      capturedFeedback = out.card_feedback
    }
    return out
  }

  const record = await harness.runTask({
    ...taskInput,
    ...(knowledgeContext ? { knowledge_catalog: knowledgeContext } : {}),
    runWorker: wrappedWorker,
  })

  // Gate 4: Record any card mismatch feedback without touching verified cards
  const recordedFeedback = []
  if (packDir && capturedFeedback.length > 0) {
    const pack = new KnowledgePack(packDir)
    for (const fb of capturedFeedback) {
      if (!fb?.card_id || !fb?.error_summary) continue
      try {
        const entry = await pack.recordFeedback({
          cardId: String(fb.card_id),
          sessionId: record.id,
          commandId: String(fb.command_id || ''),
          errorSummary: String(fb.error_summary),
          firmwareHint: String(fb.firmware_hint || firmwareHint || ''),
        })
        recordedFeedback.push(entry)
      } catch {
        // Ignore feedback for unknown/non-verified cards so batch verdict is never disrupted
      }
    }
  }

  return { record, recorded_feedback: recordedFeedback }
}
