import test from 'node:test'
import assert from 'node:assert/strict'
import { deflateRawSync } from 'node:zlib'
import { mkdtemp, rm } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import {
  KnowledgePack,
  buildBatchKnowledgeContext,
  parseDelimitedTable,
  parseSpreadsheetInput,
  parseXlsxBuffer,
} from '../src/index.js'

function crc32(buf) {
  let crc = 0xffffffff
  for (let i = 0; i < buf.length; i += 1) {
    crc ^= buf[i]
    for (let j = 0; j < 8; j += 1) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0)
    }
  }
  return (crc ^ 0xffffffff) >>> 0
}

function buildMinimalZip(files, { deflate = true } = {}) {
  const locals = []
  const centrals = []
  let offset = 0
  for (const [name, content] of Object.entries(files)) {
    const nameBuf = Buffer.from(name, 'utf8')
    const rawBuf = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8')
    const payload = deflate ? deflateRawSync(rawBuf) : rawBuf
    const method = deflate ? 8 : 0
    const crc = crc32(rawBuf)

    const local = Buffer.alloc(30 + nameBuf.length)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(0, 6)
    local.writeUInt16LE(method, 8)
    local.writeUInt32LE(crc, 14)
    local.writeUInt32LE(payload.length, 18)
    local.writeUInt32LE(rawBuf.length, 22)
    local.writeUInt16LE(nameBuf.length, 26)
    local.writeUInt16LE(0, 28)
    nameBuf.copy(local, 30)
    locals.push(local, payload)

    const central = Buffer.alloc(46 + nameBuf.length)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(20, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt16LE(0, 8)
    central.writeUInt16LE(method, 10)
    central.writeUInt32LE(crc, 16)
    central.writeUInt32LE(payload.length, 20)
    central.writeUInt32LE(rawBuf.length, 24)
    central.writeUInt16LE(nameBuf.length, 28)
    central.writeUInt16LE(0, 30)
    central.writeUInt16LE(0, 32)
    central.writeUInt32LE(offset, 42)
    nameBuf.copy(central, 46)
    centrals.push(central)

    offset += local.length + payload.length
  }
  const cdBuf = Buffer.concat(centrals)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(centrals.length, 8)
  eocd.writeUInt16LE(centrals.length, 10)
  eocd.writeUInt32LE(cdBuf.length, 12)
  eocd.writeUInt32LE(offset, 16)
  eocd.writeUInt16LE(0, 20)
  return Buffer.concat([...locals, cdBuf, eocd])
}

function buildSampleXlsxBuffer() {
  const shared = [
    '场景',
    '操作命令',
    '节点',
    '适用组网',
    '备注',
    '模拟NAS建共享',
    'sim_nas_tool --create --export /share1 &amp; wait',
    'array',
    'array-to-array-file',
    '验证导出状态',
  ]
  const sharedXml = `<?xml version="1.0" encoding="UTF-8"?><sst count="${shared.length}" uniqueCount="${shared.length}">${shared.map(s => `<si><t>${s}</t></si>`).join('')}</sst>`
  const workbookXml = `<?xml version="1.0" encoding="UTF-8"?><workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="文件存储命令" sheetId="1" r:id="rId1"/><sheet name="块存储命令" sheetId="2" r:id="rId2"/></sheets></workbook>`
  const relsXml = `<?xml version="1.0" encoding="UTF-8"?><Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>`
  const sheet1Xml = `<?xml version="1.0" encoding="UTF-8"?><worksheet><sheetData>
    <row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c><c r="D1" t="s"><v>3</v></c><c r="E1" t="s"><v>4</v></c></row>
    <row r="2"><c r="A2" t="s"><v>5</v></c><c r="B2" t="s"><v>6</v></c><c r="C2" t="s"><v>7</v></c><c r="D2" t="s"><v>8</v></c><c r="E2" t="s"><v>9</v></c></row>
  </sheetData></worksheet>`
  const sheet2Xml = `<?xml version="1.0" encoding="UTF-8"?><worksheet><sheetData>
    <row r="1"><c r="A1" t="inlineStr"><is><t>场景</t></is></c><c r="B1" t="inlineStr"><is><t>操作命令</t></is></c></row>
    <row r="2"><c r="A2" t="inlineStr"><is><t>查看块设备</t></is></c><c r="B2" t="inlineStr"><is><t>lsblk -o NAME,SIZE</t></is></c></row>
  </sheetData></worksheet>`
  return buildMinimalZip({
    'xl/sharedStrings.xml': sharedXml,
    'xl/workbook.xml': workbookXml,
    'xl/_rels/workbook.xml.rels': relsXml,
    'xl/worksheets/sheet1.xml': sheet1Xml,
    'xl/worksheets/sheet2.xml': sheet2Xml,
  })
}

test('parseXlsxBuffer, parseDelimitedTable, and parseSpreadsheetInput handle multi-sheet xlsx, csv quotes, TSV, and reject legacy .xls', () => {
  const xlsx = parseXlsxBuffer(buildSampleXlsxBuffer())
  assert.equal(xlsx.format, 'xlsx')
  assert.equal(xlsx.sheets.length, 2)
  assert.equal(xlsx.sheets[0].name, '文件存储命令')
  assert.equal(xlsx.sheets[0].rows[0].values['场景'], '模拟NAS建共享')
  assert.equal(xlsx.sheets[0].rows[0].values['操作命令'], 'sim_nas_tool --create --export /share1 & wait')
  assert.equal(xlsx.sheets[1].name, '块存储命令')
  assert.equal(xlsx.sheets[1].rows[0].values['操作命令'], 'lsblk -o NAME,SIZE')

  const csv = parseDelimitedTable('\uFEFF场景,操作命令,备注\n"建共享,并挂载","cmd --arg ""v1""\necho done",ok\n')
  assert.equal(csv.format, 'csv')
  assert.equal(csv.sheets[0].rows[0].values['场景'], '建共享,并挂载')
  assert.equal(csv.sheets[0].rows[0].values['操作命令'], 'cmd --arg "v1"\necho done')

  const tsv = parseSpreadsheetInput({ text: '场景\t操作命令\t适用组网\n健康巡检\tdiag status\tarray-to-array-file\n' })
  assert.equal(tsv.format, 'tsv')
  assert.equal(tsv.sheets[0].rows[0].values['操作命令'], 'diag status')

  const ole2 = Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
  assert.throws(() => parseSpreadsheetInput({ buffer: ole2, filename: 'legacy.xls' }), /旧版二进制 \.xls/)
})

test('KnowledgePack stores scoped CapabilityCards and CommandReferences verbatim by default with opt-in IP redaction, lint, and bounded batch retrieval', async t => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'pangea-verify-ref-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const pack = new KnowledgePack(root)

  // Internal lab test commands with password arguments and literal IPs are imported verbatim by default
  const labRef = await pack.saveCommandReference({
    id: 'lab-cifs-ops',
    title: '内部测试含认证参数命令表',
    entries: [
      { scenario: 'SMB 挂载', command: 'mount -t cifs //192.168.10.20/share /mnt/test -o username=tester,password=LabPass123' },
      { scenario: '磁盘示例', command: 'dd if=/dev/zero of=/dev/sda bs=1M count=1' },
    ],
  })
  assert.equal(labRef.entry_count, 2)
  assert.equal(labRef.entries[0].command, 'mount -t cifs //192.168.10.20/share /mnt/test -o username=tester,password=LabPass123')
  assert.ok(labRef.warnings?.some(w => w.includes('系统首盘')))
  await pack.deleteCommandReference('lab-cifs-ops')

  // Valid command reference with literal IP -> auto-redacted to <IP_PLACEHOLDER> + warning recorded
  const savedRef = await pack.saveCommandReference({
    id: 'nas-sim-ops',
    title: '阵列间文件存储模拟操作表',
    source_filename: 'nas-ops.xlsx',
    topology_tags: ['array-to-array-file', 'sim-nas'],
    environment_scope: '双阵列文件存储且对端部署模拟 NAS 工具',
    entries: [
      {
        row_index: 2,
        sheet: '文件存储',
        scenario: '创建共享导出',
        command: 'sim_nas_tool --server 192.168.50.21 --export /fs1',
        target_hint: 'host',
        expected: 'export ready',
        extra: { 负责人: '测试组A' },
      },
      {
        row_index: 3,
        sheet: '文件存储',
        scenario: '检查进程健康',
        command: 'diag_cli status --module nas',
        target_hint: 'array',
        expected: 'healthy',
      },
    ],
  }, { sanitizeIps: true })

  assert.equal(savedRef.entry_count, 2)
  assert.equal(savedRef.entries[0].command, 'sim_nas_tool --server <IP_PLACEHOLDER> --export /fs1')
  assert.ok(savedRef.warnings?.some(w => w.includes('<IP_PLACEHOLDER>')))
  assert.equal(savedRef.entries[0].extra['负责人'], '测试组A')

  // Scoped CapabilityCard preserves topology_tags and environment_scope
  const draft = await pack.saveDraft({
    id: 'nas.sim.export_check',
    title: '模拟 NAS 共享导出检查',
    domain: 'storage',
    intent: '检查双阵列文件存储共享导出状态',
    required_roles: ['controller'],
    side_effect: 'readonly',
    topology_tags: ['array-to-array-file'],
    environment_scope: '仅适用于阵列间文件存储环境',
    execute: ['diag_cli status --module nas'],
    verify_effect: ['diag_cli status --module nas'],
  })
  await pack.attestCard({
    cardId: draft.id,
    attestedBy: 'qa-lead',
    reason: '特定组网已人工确认',
    expectedRevision: draft.revision,
    expectedContentSha256: draft.content_sha256,
  })

  const lint = await pack.lint()
  assert.equal(lint.ok, true, lint.errors.join('; '))

  const catalog = await pack.readCatalog({ includeDrafts: false })
  assert.equal(catalog.cards.length, 1)
  assert.deepEqual(catalog.cards[0].topology_tags, ['array-to-array-file'])
  assert.equal(catalog.cards[0].environment_scope, '仅适用于阵列间文件存储环境')
  assert.equal(catalog.references.length, 1)
  assert.equal(catalog.references[0].id, 'nas-sim-ops')

  const batchCtx = await buildBatchKnowledgeContext({
    packDir: root,
    targets: [{ target_key: 'R-NAS-1', title: '文件存储共享导出异常' }],
    topology: {
      nodes: { array: { id: 'array', role: 'controller' } },
      vars: { topology_tags: 'array-to-array-file' },
    },
    environmentHints: { service_topology: '双阵列文件存储 sim-nas' },
  })
  assert.equal(batchCtx.cards.length, 1)
  assert.match(batchCtx.applicability_policy, /not_applicable/)
  assert.match(batchCtx.applicability_policy, /card_feedback/)
  assert.match(batchCtx.applicability_policy, /register-cleanup.*--cmd-file/)
  assert.doesNotMatch(batchCtx.applicability_policy, /执行前须先以只读命令核对/)
  assert.equal(batchCtx.command_references.sheets.length, 1)
  assert.equal(batchCtx.command_references.matched_entries.length, 2)
  assert.equal(batchCtx.command_references.matched_entries[0].scenario, '创建共享导出')

  const del = await pack.deleteCommandReference('nas-sim-ops')
  assert.equal(del.deleted, true)
  assert.equal((await pack.readCatalog()).references.length, 0)
})

test('schema-free command import handles banner/merged-cell xlsx, headerless CSV, Markdown/text files, 命令字 inference, and unspaced Chinese retrieval', async t => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'pv-schemafree-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const pack = new KnowledgePack(root)

  // 1. .xlsx with Row 1 title banner + Row 2 headers ("模块", "命令字", "参数", "示例") + merged cell A3:A4
  const bannerSheetXml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<worksheet>',
    '<sheetData>',
    '<row r="1"><c r="A1" t="inlineStr"><is><t>阵列诊断命令手册 v2.4（内部整理）</t></is></c></row>',
    '<row r="2">',
    '<c r="A2" t="inlineStr"><is><t>所属模块</t></is></c>',
    '<c r="B2" t="inlineStr"><is><t>命令字</t></is></c>',
    '<c r="C2" t="inlineStr"><is><t>参数</t></is></c>',
    '<c r="D2" t="inlineStr"><is><t>示例</t></is></c>',
    '</row>',
    '<row r="3">',
    '<c r="A3" t="inlineStr"><is><t>端口链路</t></is></c>',
    '<c r="B3" t="inlineStr"><is><t>port_diag</t></is></c>',
    '<c r="C3" t="inlineStr"><is><t>show --slot &lt;id&gt;</t></is></c>',
    '<c r="D3" t="inlineStr"><is><t>port_diag show --slot 1 --port 0</t></is></c>',
    '</row>',
    '<row r="4">',
    '<c r="B4" t="inlineStr"><is><t>link_flap_ctl</t></is></c>',
    '<c r="C4" t="inlineStr"><is><t>--bounce --count 3</t></is></c>',
    '</row>',
    '</sheetData>',
    '<mergeCells count="1"><mergeCell ref="A3:A4"/></mergeCells>',
    '</worksheet>',
  ].join('')

  const bannerXlsx = buildMinimalZip({
    'xl/workbook.xml': '<workbook><sheets><sheet name="端口命令" sheetId="1" r:id="rId1"/></sheets></workbook>',
    'xl/_rels/workbook.xml.rels': '<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>',
    'xl/worksheets/sheet1.xml': bannerSheetXml,
  })

  const parsedBanner = parseXlsxBuffer(bannerXlsx)
  assert.deepEqual(parsedBanner.sheets[0].headers, ['所属模块', '命令字', '参数', '示例'])
  assert.equal(parsedBanner.sheets[0].rows.length, 2)
  assert.equal(parsedBanner.sheets[0].rows[1].values['所属模块'], '端口链路')

  // Save rows via extra (without pre-mapped command/scenario) -> inferReferenceFieldsFromRow extracts command & scenario!
  const savedBannerRef = await pack.saveCommandReference({
    id: 'port-cmd-dict',
    title: '端口诊断字典',
    entries: parsedBanner.sheets[0].rows.map(r => ({
      row_index: r.row_index,
      sheet: r.sheet,
      extra: r.values,
    })),
  })
  assert.equal(savedBannerRef.entries[0].command, 'port_diag show --slot 1 --port 0')
  assert.equal(savedBannerRef.entries[0].scenario, '端口链路')
  assert.equal(savedBannerRef.entries[1].command, 'link_flap_ctl --bounce --count 3')
  assert.equal(savedBannerRef.entries[1].scenario, '端口链路')

  // 2. Headerless CSV where Row 1 already contains CLI command
  const headerlessCsv = parseSpreadsheetInput({
    filename: 'raw-cmds.csv',
    text: '查询会话状态,iscsiadm -m session -P 3\n扫描多路径设备,multipath -ll\n',
  })
  assert.equal(headerlessCsv.sheets[0].rows.length, 2)
  const savedRawRef = await pack.saveCommandReference({
    id: 'raw-host-cmds',
    title: '主机侧无表头命令清单',
    entries: headerlessCsv.sheets[0].rows.map(r => ({
      row_index: r.row_index,
      sheet: r.sheet,
      extra: r.values,
    })),
  })
  assert.equal(savedRawRef.entries[0].command, 'iscsiadm -m session -P 3')
  assert.equal(savedRawRef.entries[0].scenario, '查询会话状态')

  // 3. Markdown pipe table & freeform .txt/.sh command notes
  const mdParsed = parseSpreadsheetInput({
    filename: 'ops.md',
    text: [
      '## 缓存诊断',
      '| 功能说明 | 命令字 | 示例 |',
      '| --- | --- | --- |',
      '| 查看写缓存水位 | `cache_adm` | `cache_adm water_level --ctrl 0` |',
    ].join('\n'),
  })
  assert.equal(mdParsed.format, 'markdown')
  assert.equal(mdParsed.sheets[0].name, '缓存诊断')
  assert.equal(mdParsed.sheets[0].rows[0].values['命令字'], 'cache_adm')

  const txtParsed = parseSpreadsheetInput({
    filename: 'notes.txt',
    text: [
      '# 常用核验命令',
      '// 查看阵列逻辑端口映射',
      '$ array_cli show logical_port',
      '命令字: fault_adm clear_all',
    ].join('\n'),
  })
  assert.equal(txtParsed.format, 'text')
  assert.equal(txtParsed.sheets[0].rows.length, 2)
  assert.equal(txtParsed.sheets[0].rows[0].values['操作命令'], 'array_cli show logical_port')
  assert.equal(txtParsed.sheets[0].rows[1].values['操作命令'], 'fault_adm clear_all')

  // 4. Unspaced Chinese phrase retrieval matches Chinese command entries
  const cjkQuery = await pack.queryCommandReferences({
    keywords: ['控制器端口链路闪断后主机会话恢复验证'],
    limit: 10,
  })
  assert.equal(cjkQuery.matched_entries.length >= 2, true)
  assert.equal(cjkQuery.matched_entries[0].ref_id, 'port-cmd-dict')
})

test('KnowledgePack manuals/ overrides builtin presetProfiles by id, activates via always_on/detectedTools/keywords, and passes lint', async t => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'pv-manuals-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const pack = new KnowledgePack(root)

  const builtinPresets = [
    {
      id: 'cli-interactive-base',
      title: '内置交互 CLI 规范',
      always_on: true,
      summary: '内置默认摘要',
      conventions: ['支持通过包装器单行发送命令'],
    },
    {
      id: 'nic-card-tool',
      title: '智能网卡诊断工具规范',
      trigger_tools: ['nic_diag_v3', 'nic_diag_v2'],
      summary: '按型号选用对应版本工具',
      conventions: ['新卡使用 nic_diag_v3，旧卡使用 nic_diag_v2'],
    },
    {
      id: 'unused-domain-tool',
      title: '未命中工具规范',
      trigger_tools: ['rare_tool_xyz'],
      summary: '仅当探测到 rare_tool_xyz 时注入',
      conventions: ['不应在未探测到时污染上下文'],
    },
  ]

  // Local manual overrides builtin cli-interactive-base by id
  await pack.saveManual({
    id: 'cli-interactive-base',
    title: '现场覆盖交互 CLI 规范',
    always_on: true,
    summary: '内网现场自定义摘要',
    conventions: ['优先使用 wrapper --attach=*21 --cmd="..."'],
    examples: ['wrapper --attach=*21 --cmd="dev show"'],
  })

  const lint = await pack.lint()
  assert.equal(lint.ok, true, lint.errors.join('; '))
  assert.equal((await pack.readManuals()).length, 1)

  const ctx = await buildBatchKnowledgeContext({
    packDir: root,
    targets: [{ target_key: 'R-1', title: '网卡链路闪断验证' }],
    presetProfiles: builtinPresets,
    detectedTools: ['nic_diag_v3'],
  })
  assert.equal(ctx.domain_presets.length, 2)
  const overridden = ctx.domain_presets.find(p => p.id === 'cli-interactive-base')
  assert.equal(overridden.source, 'knowledge_pack')
  assert.equal(overridden.summary, '内网现场自定义摘要')
  const toolTriggered = ctx.domain_presets.find(p => p.id === 'nic-card-tool')
  assert.equal(toolTriggered.source, 'builtin')
  assert.equal(ctx.domain_presets.some(p => p.id === 'unused-domain-tool'), false)

  // Works even without packDir when presetProfiles are provided
  const presetOnlyCtx = await buildBatchKnowledgeContext({
    packDir: '',
    targets: [{ target_key: 'R-2', title: '通用核验' }],
    presetProfiles: builtinPresets,
    detectedTools: [],
  })
  assert.equal(presetOnlyCtx.domain_presets.length, 1)
  assert.equal(presetOnlyCtx.domain_presets[0].id, 'cli-interactive-base')

  const del = await pack.deleteManual('cli-interactive-base')
  assert.equal(del.deleted, true)
  assert.equal((await pack.readManuals()).length, 0)
})

