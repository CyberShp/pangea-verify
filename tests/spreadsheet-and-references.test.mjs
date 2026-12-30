import test from 'node:test'
import assert from 'node:assert/strict'
import { deflateRawSync } from 'node:zlib'
import {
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

test('command imports handle banner/merged-cell xlsx, headerless CSV and Markdown/text files', () => {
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

  // 2. Headerless CSV where Row 1 already contains CLI command
  const headerlessCsv = parseSpreadsheetInput({
    filename: 'raw-cmds.csv',
    text: '查询会话状态,iscsiadm -m session -P 3\n扫描多路径设备,multipath -ll\n',
  })
  assert.equal(headerlessCsv.sheets[0].rows.length, 2)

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
})
