import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import {
  KnowledgePack,
  buildBatchKnowledgeContext,
  computeCardFingerprint,
  exportLocalContributionBundle,
  extractCardDraftFromTranscript,
  mergeKnowledgeLayers,
  resolveLayerConflict,
} from '../src/index.js'

const makeCard = (overrides = {}) => ({
  id: 'setup.nas.nfs_share',
  title: '按指定槽位建 NFS 共享',
  domain: 'nas',
  intent: '按指定卡槽创建临时 NFS 共享并挂载测试',
  source_modules: ['nfs_srv'],
  required_roles: ['controller'],
  side_effect: 'mutating',
  parameters: ['resource.port_slot'],
  precheck: ['anytest show port'],
  execute: ['anytest create fs pangea_lv_fs1 ${resource.port_slot}'],
  verify_effect: ['anytest show fs pangea_lv_fs1'],
  cleanup: ['anytest delete fs pangea_lv_fs1'],
  ...overrides,
})

test('dual-layer merge: official read-only + local overlay, conflict detection & resolution, and contribution export', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'pv-layers-'))
  try {
    const officialDir = path.join(root, 'official-knowledge-pack')
    const localDir = path.join(root, 'knowledge-pack')
    const offPack = new KnowledgePack(officialDir)
    const locPack = new KnowledgePack(localDir)

    // 1. Official has 2 cards + 1 manual
    const offCard1 = await offPack.saveDraft(makeCard({ id: 'setup.nas.nfs_share', title: '官方版 NFS 建共享' }))
    await offPack.attestCard({ cardId: offCard1.id, attestedBy: 'qa-lead', reason: '官方基线' })
    const offCard2 = await offPack.saveDraft(makeCard({ id: 'fault.port.flap', domain: 'net', title: '官方端口闪断' }))
    await offPack.attestCard({ cardId: offCard2.id, attestedBy: 'qa-lead', reason: '官方基线' })
    await offPack.saveManual({
      id: 'official-diagsh',
      title: '官方 diagsh 规范',
      trigger_tools: ['diagsh'],
      conventions: ['diagsh --attach=*21'],
    })

    // 2. Local has: (a) local-only card, (b) identical copy of offCard2, (c) conflicting modified copy of offCard1
    const locOnly = await locPack.saveDraft(makeCard({ id: 'stimulus.iscsi.io', domain: 'san', title: '本地新增 iSCSI 打流' }))
    await locPack.attestCard({ cardId: locOnly.id, attestedBy: 'tester', reason: '本地补充' })

    const locDup = await locPack.saveDraft(makeCard({ id: 'fault.port.flap', domain: 'net', title: '官方端口闪断' }))
    await locPack.attestCard({ cardId: locDup.id, attestedBy: 'tester', reason: '重复本地副本' })

    const locConflict = await locPack.saveDraft(makeCard({
      id: 'setup.nas.nfs_share',
      title: '本地改版 NFS 建共享',
      execute: ['anytest create fs pangea_lv_fs1_v2 ${resource.port_slot}'],
    }))
    await locPack.attestCard({ cardId: locConflict.id, attestedBy: 'tester', reason: '本地修改' })

    // Record feedback against an official-only card into local layer
    await locPack.recordFeedback({
      cardId: 'fault.port.flap',
      sessionId: 'lv-001',
      commandId: 'cmd-0005',
      errorSummary: '新固件参数变更',
      allowExternalCard: true,
    })

    // 3. Merge layers
    const merged = await mergeKnowledgeLayers({ officialDir, localDir })
    assert.equal(merged.cards.length, 3)
    assert.equal(merged.conflicts.length, 1)
    assert.equal(merged.conflicts[0].card_id, 'setup.nas.nfs_share')

    const conflictCard = merged.cards.find(c => c.id === 'setup.nas.nfs_share')
    assert.equal(conflictCard.layer, 'official', 'conflict must default to official latest')
    assert.equal(conflictCard.title, '官方版 NFS 建共享')
    assert.equal(conflictCard.conflict, true)

    const dedupCard = merged.cards.find(c => c.id === 'fault.port.flap')
    assert.equal(dedupCard.layer, 'official')
    assert.equal(dedupCard.synced_with_official, true)
    assert.equal(dedupCard.mismatch_count, 1)

    const localCard = merged.cards.find(c => c.id === 'stimulus.iscsi.io')
    assert.equal(localCard.layer, 'local')

    // 4. Resolve conflict: choose local
    const resLocal = await resolveLayerConflict({ officialDir, localDir, cardId: 'setup.nas.nfs_share', choice: 'local' })
    assert.equal(resLocal.resolution, 'local')
    const mergedAfterLocal = await mergeKnowledgeLayers({ officialDir, localDir })
    assert.equal(mergedAfterLocal.conflicts.length, 0)
    const chosenLocal = mergedAfterLocal.cards.find(c => c.id === 'setup.nas.nfs_share')
    assert.equal(chosenLocal.layer, 'local_override')
    assert.equal(chosenLocal.title, '本地改版 NFS 建共享')

    // 5. Export contribution bundle (should include local new + local override + feedback, excluding identical dup)
    const bundle = await exportLocalContributionBundle({ localDir, officialDir })
    assert.equal(bundle.lint_ok, true)
    assert.equal(bundle.counts.cards, 2)
    assert.equal(bundle.counts.feedback, 1)
    assert.ok(bundle.cards.some(c => c.card.id === 'stimulus.iscsi.io' && c.change_kind === 'new'))
    assert.ok(bundle.cards.some(c => c.card.id === 'setup.nas.nfs_share' && c.change_kind === 'update'))

    // 6. Resolve conflict: choose official removes local copy
    const resOfficial = await resolveLayerConflict({ officialDir, localDir, cardId: 'setup.nas.nfs_share', choice: 'official' })
    assert.equal(resOfficial.removed_local, true)
    const mergedAfterOfficial = await mergeKnowledgeLayers({ officialDir, localDir })
    assert.equal(mergedAfterOfficial.cards.find(c => c.id === 'setup.nas.nfs_share').layer, 'official')
    assert.equal(mergedAfterOfficial.cards.find(c => c.id === 'setup.nas.nfs_share').title, '官方版 NFS 建共享')
    assert.ok(computeCardFingerprint(offCard1).length === 64)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})

test('buildBatchKnowledgeContext inlines full 4-slot bodies for Top-K cards and matches instructions + detectedTools', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'pv-ctx-'))
  try {
    const officialDir = path.join(root, 'official')
    const localDir = path.join(root, 'local')
    const offPack = new KnowledgePack(officialDir)
    const card = await offPack.saveDraft(makeCard({ id: 'setup.nas.nfs_share', domain: 'nas' }))
    await offPack.attestCard({ cardId: card.id, attestedBy: 'qa', reason: 'verified workflow' })
    await offPack.saveManual({
      id: 'itest-manual',
      title: 'itest 模拟业务规范',
      trigger_tools: ['itest'],
      conventions: ['使用 itest 发起 NAS IO'],
    })

    const ctx = await buildBatchKnowledgeContext({
      officialPackDir: officialDir,
      packDir: localDir,
      targets: [{ target_key: 'R1', title: 'NFS 断链泄漏', source_evidence: ['src/nfs_srv/io.c:42'] }],
      instructions: '请使用 0控1槽0口 自动建 NFS 共享后打流验证',
      detectedTools: ['itest'],
    })

    assert.equal(ctx.cards.length, 1)
    assert.ok(Array.isArray(ctx.cards[0].execute) && ctx.cards[0].execute.length > 0, 'Top-K card must inline full execute steps')
    assert.ok(Array.isArray(ctx.cards[0].cleanup) && ctx.cards[0].cleanup.length > 0, 'Top-K card must inline full cleanup steps')
    assert.equal(ctx.cards[0].layer, 'official')
    assert.ok(ctx.domain_presets.some(m => m.id === 'itest-manual'), 'detectedTools must trigger matching manual')
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})

test('extractCardDraftFromTranscript parameterizes IPs/literals and produces Gate-1/2/3 promotable card', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'pv-extract-'))
  try {
    const packDir = path.join(root, 'pack')
    const pack = new KnowledgePack(packDir)
    const transcriptPath = path.join(root, 'transcript.jsonl')
    const entries = [
      { command_id: 'cmd-0001', phase: 'preflight', target: 'array', command: 'anytest show port', exit_code: 0, success: true, blocked: false },
      { command_id: 'cmd-0002', phase: 'worker', target: 'array', command: 'anytest create fs pangea_lv_fs1 ip=10.20.30.40 nic=eth2', exit_code: 0, success: true, blocked: false },
      { command_id: 'cmd-0003', phase: 'worker', target: 'array', command: 'anytest show fs pangea_lv_fs1', exit_code: 0, success: true, blocked: false },
      { command_id: 'cmd-0004', phase: 'cleanup', target: 'array', command: 'anytest delete fs pangea_lv_fs1', exit_code: 0, success: true, blocked: false },
    ]
    await writeFile(transcriptPath, `${entries.map(e => JSON.stringify(e)).join('\n')}\n`, 'utf8')

    const topology = {
      id: 'lab-1',
      nodes: {
        array: {
          role: 'controller',
          ssh: { ip: '192.168.100.10' },
          test_resources: { data_ips: ['10.20.30.40'], data_nics: ['eth2'] },
        },
      },
    }

    const extracted = extractCardDraftFromTranscript({
      transcriptEntries: entries,
      evidenceCommandIds: ['cmd-0002', 'cmd-0003'],
      topology,
      cardMeta: {
        id: 'setup.nas.auto_fs',
        title: '自动创建并清理临时文件系统',
        domain: 'nas',
        intent: '在目标阵列自动创建临时 FS 并测后删除',
      },
    })

    assert.ok(!JSON.stringify(extracted.card).includes('10.20.30.40'), 'data IP must be parameterized')
    assert.ok(!JSON.stringify(extracted.card).includes('eth2'), 'data NIC must be parameterized')
    assert.equal(extracted.card.side_effect, 'mutating')
    assert.ok(extracted.card.cleanup.length > 0)

    const draft = await pack.saveDraft(extracted.card, { topology })
    const promoted = await pack.promoteCard({
      cardId: draft.id,
      transcriptPath,
      commandIds: extracted.command_ids,
      topology,
    })
    assert.equal(promoted.status, 'verified')
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})
