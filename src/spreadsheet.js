import { inflateRawSync } from 'node:zlib'

const OLE2_MAGIC = Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])
const ZIP_MAGIC = Buffer.from([0x50, 0x4b, 0x03, 0x04])
const MAX_SPREADSHEET_BYTES = 20 * 1024 * 1024
const MAX_XML_ENTRY_BYTES = 20 * 1024 * 1024

function decodeXmlEntities(text) {
  return String(text ?? '').replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g, (full, entity) => {
    if (entity === 'amp') return '&'
    if (entity === 'lt') return '<'
    if (entity === 'gt') return '>'
    if (entity === 'quot') return '"'
    if (entity === 'apos') return "'"
    if (entity.startsWith('#x') || entity.startsWith('#X')) {
      const code = Number.parseInt(entity.slice(2), 16)
      return Number.isFinite(code) ? String.fromCodePoint(code) : full
    }
    if (entity.startsWith('#')) {
      const code = Number.parseInt(entity.slice(1), 10)
      return Number.isFinite(code) ? String.fromCodePoint(code) : full
    }
    return full
  })
}

function readZipEntries(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 22) {
    throw new Error('无效的 .xlsx 文件（文件过小或损坏）')
  }
  if (buffer.length > MAX_SPREADSHEET_BYTES) {
    throw new Error(`表格文件过大（上限 ${Math.round(MAX_SPREADSHEET_BYTES / (1024 * 1024))} MB）`)
  }
  if (buffer.subarray(0, 8).equals(OLE2_MAGIC)) {
    throw new Error('暂不支持旧版二进制 .xls 格式，请先另存为 .xlsx 或 .csv，或直接复制单元格粘贴')
  }
  if (!buffer.subarray(0, 4).equals(ZIP_MAGIC)) {
    throw new Error('无效的 .xlsx 文件（不是合法的 OOXML ZIP 容器）')
  }

  // Locate End of Central Directory (EOCD) record (PK\x05\x06) scanning backwards
  const minEocd = Math.max(0, buffer.length - 65557)
  let eocdOffset = -1
  for (let i = buffer.length - 22; i >= minEocd; i -= 1) {
    if (buffer.readUInt32LE(i) === 0x06054b50) {
      const commentLen = buffer.readUInt16LE(i + 20)
      if (i + 22 + commentLen === buffer.length) {
        eocdOffset = i
        break
      }
    }
  }
  if (eocdOffset < 0) {
    throw new Error('无法解析 .xlsx 目录结构（缺少 ZIP EOCD 记录）')
  }

  const totalEntries = buffer.readUInt16LE(eocdOffset + 10)
  const cdSize = buffer.readUInt32LE(eocdOffset + 12)
  const cdOffset = buffer.readUInt32LE(eocdOffset + 16)
  if (cdOffset + cdSize > buffer.length) {
    throw new Error('无法解析 .xlsx 目录结构（Central Directory 越界）')
  }

  const entries = new Map()
  let cursor = cdOffset
  for (let idx = 0; idx < totalEntries && cursor + 46 <= cdOffset + cdSize; idx += 1) {
    if (buffer.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error('无法解析 .xlsx 目录项（Central Directory 签名异常）')
    }
    const method = buffer.readUInt16LE(cursor + 10)
    const compressedSize = buffer.readUInt32LE(cursor + 20)
    const uncompressedSize = buffer.readUInt32LE(cursor + 24)
    const nameLen = buffer.readUInt16LE(cursor + 28)
    const extraLen = buffer.readUInt16LE(cursor + 30)
    const commentLen = buffer.readUInt16LE(cursor + 32)
    const localHeaderOffset = buffer.readUInt32LE(cursor + 42)
    const name = buffer.subarray(cursor + 46, cursor + 46 + nameLen).toString('utf8').replace(/\\/g, '/').replace(/^\/+/, '')
    cursor += 46 + nameLen + extraLen + commentLen

    if (!name || name.endsWith('/')) continue
    if (uncompressedSize > MAX_XML_ENTRY_BYTES) continue
    if (localHeaderOffset + 30 > buffer.length || buffer.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
      continue
    }
    const localNameLen = buffer.readUInt16LE(localHeaderOffset + 26)
    const localExtraLen = buffer.readUInt16LE(localHeaderOffset + 28)
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen
    const dataEnd = dataStart + compressedSize
    if (dataEnd > buffer.length) continue
    entries.set(name, { method, dataStart, dataEnd })
  }

  const lowerEntries = new Map([...entries.entries()].map(([k, v]) => [k.toLowerCase(), v]))
  const readText = entryPath => {
    const key = String(entryPath || '').replace(/\\/g, '/').replace(/^\/+/, '')
    const meta = entries.get(key) || lowerEntries.get(key.toLowerCase())
    if (!meta) return null
    const slice = buffer.subarray(meta.dataStart, meta.dataEnd)
    if (meta.method === 0) return slice.toString('utf8')
    if (meta.method === 8) return inflateRawSync(slice).toString('utf8')
    throw new Error(`不支持的 .xlsx 压缩方式（method=${meta.method}）`)
  }

  return { entries, readText }
}

function parseAttributes(rawAttrs) {
  const attrs = {}
  const re = /([A-Za-z0-9:_-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g
  let m
  while ((m = re.exec(String(rawAttrs || ''))) !== null) {
    attrs[m[1]] = decodeXmlEntities(m[2] ?? m[3] ?? '')
  }
  return attrs
}

function colLettersToIndex(letters) {
  let index = 0
  const upper = String(letters || '').toUpperCase()
  for (let i = 0; i < upper.length; i += 1) {
    const code = upper.charCodeAt(i)
    if (code < 65 || code > 90) return -1
    index = index * 26 + (code - 64)
  }
  return index - 1
}

function parseSharedStrings(xml) {
  if (!xml) return []
  const strings = []
  const siRe = /<(?:[a-zA-Z0-9_-]+:)?si\b[^>]*>([\s\S]*?)<\/(?:[a-zA-Z0-9_-]+:)?si>/g
  let siMatch
  while ((siMatch = siRe.exec(xml)) !== null) {
    const body = siMatch[1]
    const parts = []
    const tRe = /<(?:[a-zA-Z0-9_-]+:)?t\b[^>]*>([\s\S]*?)<\/(?:[a-zA-Z0-9_-]+:)?t>/g
    let tMatch
    while ((tMatch = tRe.exec(body)) !== null) {
      parts.push(decodeXmlEntities(tMatch[1]))
    }
    strings.push(parts.join(''))
  }
  return strings
}

function parseWorkbookSheets(workbookXml, relsXml) {
  const relMap = new Map()
  if (relsXml) {
    const relRe = /<(?:[a-zA-Z0-9_-]+:)?Relationship\b([^>]*?)\/?>/g
    let m
    while ((m = relRe.exec(relsXml)) !== null) {
      const attrs = parseAttributes(m[1])
      if (attrs.Id && attrs.Target) {
        const cleanTarget = attrs.Target.replace(/\\/g, '/')
        const normalized = cleanTarget.startsWith('/')
          ? cleanTarget.slice(1)
          : cleanTarget.startsWith('xl/')
            ? cleanTarget
            : `xl/${cleanTarget.replace(/^\.\//, '')}`
        relMap.set(attrs.Id, normalized)
      }
    }
  }

  const sheets = []
  if (workbookXml) {
    const sheetRe = /<(?:[a-zA-Z0-9_-]+:)?sheet\b([^>]*?)\/?>/g
    let m
    let idx = 0
    while ((m = sheetRe.exec(workbookXml)) !== null) {
      idx += 1
      const attrs = parseAttributes(m[1])
      const rId = attrs['r:id'] || attrs.id || ''
      const target = relMap.get(rId) || `xl/worksheets/sheet${idx}.xml`
      sheets.push({ name: attrs.name || `Sheet${idx}`, target })
    }
  }
  return sheets
}

function parseCellRef(ref) {
  const m = /^([A-Za-z]+)(\d+)$/.exec(String(ref || '').trim())
  if (!m) return null
  const col = colLettersToIndex(m[1])
  const row = Number.parseInt(m[2], 10)
  if (col < 0 || !Number.isInteger(row) || row < 1) return null
  return { col, row }
}

function parseMergedCellRanges(sheetXml) {
  const ranges = []
  const mergeRe = /<(?:[a-zA-Z0-9_-]+:)?mergeCell\b([^>]*?)\/?>/g
  let m
  while ((m = mergeRe.exec(sheetXml)) !== null) {
    const attrs = parseAttributes(m[1])
    const parts = String(attrs.ref || '').split(':')
    if (parts.length !== 2) continue
    const start = parseCellRef(parts[0])
    const end = parseCellRef(parts[1])
    if (!start || !end) continue
    ranges.push({
      colStart: Math.min(start.col, end.col),
      colEnd: Math.max(start.col, end.col),
      rowStart: Math.min(start.row, end.row),
      rowEnd: Math.max(start.row, end.row),
    })
  }
  return ranges
}

function parseWorksheetRows(sheetXml, sharedStrings) {
  const rawRows = []
  const rowByNumber = new Map()
  const rowRe = /<(?:[a-zA-Z0-9_-]+:)?row\b([^>]*)>([\s\S]*?)<\/(?:[a-zA-Z0-9_-]+:)?row>/g
  let rowMatch
  while ((rowMatch = rowRe.exec(sheetXml)) !== null) {
    const rowAttrs = parseAttributes(rowMatch[1])
    const rowNumber = Number.parseInt(rowAttrs.r || '', 10) || (rawRows.length + 1)
    const rowBody = rowMatch[2]
    const cells = []
    const cellRe = /<(?:[a-zA-Z0-9_-]+:)?c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/(?:[a-zA-Z0-9_-]+:)?c>)/g
    let cellMatch
    let implicitCol = 0
    while ((cellMatch = cellRe.exec(rowBody)) !== null) {
      const attrs = parseAttributes(cellMatch[1])
      const cellBody = cellMatch[2] || ''
      let colIdx = implicitCol
      if (attrs.r) {
        const refMatch = /^([A-Za-z]+)/.exec(attrs.r)
        if (refMatch) {
          const parsedCol = colLettersToIndex(refMatch[1])
          if (parsedCol >= 0) colIdx = parsedCol
        }
      }
      implicitCol = colIdx + 1

      let value = ''
      const type = attrs.t || ''
      if (type === 'inlineStr') {
        const parts = []
        const tRe = /<(?:[a-zA-Z0-9_-]+:)?t\b[^>]*>([\s\S]*?)<\/(?:[a-zA-Z0-9_-]+:)?t>/g
        let tMatch
        while ((tMatch = tRe.exec(cellBody)) !== null) {
          parts.push(decodeXmlEntities(tMatch[1]))
        }
        value = parts.join('')
      } else {
        const vMatch = /<(?:[a-zA-Z0-9_-]+:)?v\b[^>]*>([\s\S]*?)<\/(?:[a-zA-Z0-9_-]+:)?v>/.exec(cellBody)
        const rawVal = vMatch ? decodeXmlEntities(vMatch[1]) : ''
        if (type === 's') {
          const strIdx = Number.parseInt(rawVal, 10)
          value = Number.isInteger(strIdx) && strIdx >= 0 && strIdx < sharedStrings.length
            ? sharedStrings[strIdx]
            : ''
        } else if (type === 'b') {
          value = rawVal === '1' ? 'TRUE' : 'FALSE'
        } else {
          value = rawVal
        }
      }
      while (cells.length <= colIdx) cells.push('')
      cells[colIdx] = String(value ?? '').trim()
    }
    if (cells.some(Boolean)) {
      const entry = { rowNumber, cells }
      rawRows.push(entry)
      rowByNumber.set(rowNumber, entry)
    }
  }

  const merges = parseMergedCellRanges(sheetXml)
  for (const range of merges) {
    const originRow = rowByNumber.get(range.rowStart)
    const originVal = originRow?.cells?.[range.colStart] || ''
    if (!originVal) continue
    if (range.colStart === range.colEnd && range.rowEnd > range.rowStart) {
      for (let r = range.rowStart + 1; r <= range.rowEnd; r += 1) {
        const targetRow = rowByNumber.get(r)
        if (!targetRow) continue
        while (targetRow.cells.length <= range.colStart) targetRow.cells.push('')
        if (!targetRow.cells[range.colStart]) targetRow.cells[range.colStart] = originVal
      }
    } else if (range.rowStart === range.rowEnd && range.colEnd > range.colStart && originRow) {
      for (let c = range.colStart + 1; c <= range.colEnd; c += 1) {
        while (originRow.cells.length <= c) originRow.cells.push('')
        if (!originRow.cells[c]) originRow.cells[c] = `${originVal}_${c - range.colStart + 1}`
      }
    }
  }

  return rawRows
}

export function looksLikeCliCell(text) {
  const s = String(text ?? '').trim()
  if (!s || s.length < 3) return false
  if (/^(?:https?:\/\/|\d+(?:\.\d+)?$)/.test(s)) return false
  if (/(?:^|\s)--?[A-Za-z0-9][\w-]*(?:\s|=|$)/.test(s)) return true
  if (/(?:^|\s)\/[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)+/.test(s)) return true
  if (/[|;&]/.test(s) && /[A-Za-z0-9_]/.test(s)) return true
  if (/^[A-Za-z_.][A-Za-z0-9._/-]*(?:\s+[A-Za-z0-9._/:=-]+){1,}/.test(s) && !/^[A-Z][a-z]+(?:\s+[A-Za-z]+){0,3}$/.test(s)) {
    return true
  }
  return false
}

const HEADER_KEYWORD_RE = /^(?:序号|编号|id|card_id|模块|子模块|所属模块|关联模块|分类|类别|领域|所属领域|domain|module|modules|category|场景|测试场景|适用场景|触发场景|功能|操作|操作项|操作名称|名称|标题|步骤|步骤说明|用途|测试意图|scenario|title|name|operation|intent|命令字|命令|指令|子命令|命令行|命令模板|命令格式|操作命令|执行命令|诊断命令|查询命令|注入命令|控制命令|语法|用法|调用方式|动作|执行动作|注入动作|cli|cmd|command|commands|syntax|usage|action|execute|示例|样例|命令示例|输入示例|调用示例|example|examples|sample|参数|参数说明|选项|params?|parameters?|options?|args?|节点|执行节点|节点角色|目标节点|位置|角色|target|role|roles|node|前置|前置条件|前置检查|前置探活|适用前提|前提|precheck|precondition|预期|预期结果|预期输出|预期观测|回显|输出|验证|验证方式|效果验证|expected|verify|verify_effect|output|清理|恢复|清理命令|恢复命令|清理恢复|对偶恢复|cleanup|restore|组网|适用组网|组网标签|组网类型|适用环境|环境标签|环境类型|环境前提|topology|topology_tags|tags?|scope|environment_scope|备注|说明|补充说明|注意事项|负责人|版本|适用版本|notes?|remark|description|desc|version|version_match)$/i

const HEADER_FRAGMENT_RE = /(?:命令字|命令|指令|语法|用法|示例|参数|场景|功能|模块|节点|角色|前置|前提|预期|回显|清理|恢复|组网|备注|说明|编号|序号|名称|标题|command|cmd|cli|syntax|usage|example|param|scenario|target|expect|cleanup|note)/i

function isHeaderLikeCell(raw) {
  const clean = String(raw ?? '').trim().replace(/[\s*`（）()【】[\]:：]+/g, '')
  if (!clean || clean.length > 28) return false
  if (looksLikeCliCell(raw)) return false
  if (/[:：].{2,}/.test(String(raw ?? '').trim())) return false
  return HEADER_KEYWORD_RE.test(clean) || (clean.length <= 14 && HEADER_FRAGMENT_RE.test(clean))
}

function detectHeaderRowIndex(rawRows) {
  if (rawRows.length === 0) return -1
  if (rawRows.length === 1) {
    const only = rawRows[0].cells.filter(Boolean)
    const headerHits = only.filter(isHeaderLikeCell).length
    if (headerHits > 0 && headerHits >= Math.ceil(only.length / 2)) return 0
    return -1
  }

  const scanLimit = Math.min(rawRows.length - 1, 15)
  const maxColsOverall = rawRows.reduce((m, r) => Math.max(m, r.cells.filter(Boolean).length), 0)
  let bestIdx = -1
  let bestScore = -Infinity

  for (let i = 0; i < scanLimit; i += 1) {
    const nonEmpty = rawRows[i].cells.filter(Boolean)
    if (nonEmpty.length === 0) continue
    const headerHits = nonEmpty.filter(isHeaderLikeCell).length
    const cliHits = nonEmpty.filter(looksLikeCliCell).length
    const kvBannerHits = nonEmpty.filter(c => /.+[:：].+/.test(c) && c.length > 6).length
    const narrowBannerPenalty = nonEmpty.length < Math.min(3, maxColsOverall) && headerHits === 0 ? 15 : 0
    const score = headerHits * 12 + Math.min(nonEmpty.length, 10) * 2 - cliHits * 10 - kvBannerHits * 8 - narrowBannerPenalty - i * 0.5
    if (score > bestScore) {
      bestScore = score
      bestIdx = i
    }
  }

  if (bestIdx >= 0) {
    const chosenCells = rawRows[bestIdx].cells.filter(Boolean)
    const chosenHeaderHits = chosenCells.filter(isHeaderLikeCell).length
    const chosenCliHits = chosenCells.filter(looksLikeCliCell).length
    if (chosenHeaderHits === 0 && chosenCliHits > 0) {
      return -1
    }
    if (chosenHeaderHits > 0) return bestIdx
  }

  const firstMulti = rawRows.findIndex((r, idx) => idx < rawRows.length - 1 && r.cells.filter(Boolean).length >= 2 && !r.cells.some(looksLikeCliCell))
  if (firstMulti >= 0) return firstMulti
  if (rawRows[0].cells.some(looksLikeCliCell)) return -1
  const fallback = rawRows.findIndex(r => r.cells.filter(Boolean).length >= 2)
  return fallback >= 0 ? fallback : 0
}

function buildSheetResult(sheetName, rawRows) {
  if (!rawRows.length) return null
  const headerIdx = detectHeaderRowIndex(rawRows)
  const headerCells = headerIdx >= 0 ? rawRows[headerIdx].cells : []
  const maxCols = rawRows.reduce((max, r) => Math.max(max, r.cells.length), headerCells.length)
  const headers = []
  const used = new Map()
  for (let col = 0; col < maxCols; col += 1) {
    const base = String(headerCells[col] || '').trim() || `列${col + 1}`
    const seenCount = used.get(base) || 0
    used.set(base, seenCount + 1)
    headers.push(seenCount === 0 ? base : `${base}_${seenCount + 1}`)
  }

  const startRow = headerIdx >= 0 ? headerIdx + 1 : 0
  const rows = []
  for (let i = startRow; i < rawRows.length; i += 1) {
    const entry = rawRows[i]
    const values = {}
    let hasValue = false
    for (let col = 0; col < headers.length; col += 1) {
      const cell = String(entry.cells[col] || '').trim()
      if (cell) hasValue = true
      values[headers[col]] = cell
    }
    if (!hasValue) continue
    rows.push({
      sheet: sheetName,
      row_index: entry.rowNumber,
      values,
      cells: headers.map(h => values[h] || ''),
    })
  }
  return { name: sheetName, headers, rows }
}

export function parseXlsxBuffer(input) {
  const buffer = Buffer.isBuffer(input) ? input : Buffer.from(input)
  const zip = readZipEntries(buffer)
  const sharedStrings = parseSharedStrings(zip.readText('xl/sharedStrings.xml'))
  const workbookXml = zip.readText('xl/workbook.xml')
  const relsXml = zip.readText('xl/_rels/workbook.xml.rels')
  let sheetDefs = parseWorkbookSheets(workbookXml, relsXml)
  if (!sheetDefs.length) {
    sheetDefs = [...zip.entries.keys()]
      .filter(name => /^xl\/worksheets\/sheet\d+\.xml$/i.test(name))
      .sort()
      .map((target, idx) => ({ name: `Sheet${idx + 1}`, target }))
  }
  const sheets = []
  for (const def of sheetDefs) {
    const sheetXml = zip.readText(def.target)
    if (!sheetXml) continue
    const rawRows = parseWorksheetRows(sheetXml, sharedStrings)
    const built = buildSheetResult(def.name, rawRows)
    if (built && built.rows.length > 0) sheets.push(built)
  }
  if (!sheets.length) {
    throw new Error('未能从 .xlsx 表格中解析出有效数据行（请确认文件中存在非空命令记录）')
  }
  return { format: 'xlsx', sheets }
}

export function parseDelimitedTable(rawText, { delimiter = ',' } = {}) {
  const text = String(rawText ?? '').replace(/^\uFEFF/, '')
  const parsedRows = []
  let row = []
  let field = ''
  let inQuotes = false
  let rowNumber = 1

  const finishRow = () => {
    row.push(field.trim())
    if (row.some(Boolean)) {
      parsedRows.push({ rowNumber, cells: row })
    }
    row = []
    field = ''
    rowNumber += 1
  }

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"'
          i += 1
        } else {
          inQuotes = false
        }
      } else {
        field += ch
      }
      continue
    }
    if (ch === '"' && field.length === 0) {
      inQuotes = true
    } else if (ch === delimiter) {
      row.push(field.trim())
      field = ''
    } else if (ch === '\r') {
      if (text[i + 1] === '\n') i += 1
      finishRow()
    } else if (ch === '\n') {
      finishRow()
    } else {
      field += ch
    }
  }
  if (field.length > 0 || row.length > 0) {
    finishRow()
  }

  const sheet = buildSheetResult('Sheet1', parsedRows)
  if (!sheet || sheet.rows.length === 0) {
    throw new Error('未能从表格文本中解析出有效数据行')
  }
  return { format: delimiter === '\t' ? 'tsv' : 'csv', sheets: [sheet] }
}

export function parseMarkdownTables(rawText) {
  const lines = String(rawText ?? '').replace(/^\uFEFF/, '').split(/\r?\n/)
  const sheets = []
  let currentHeading = ''
  let block = []
  let startLine = 1

  const flushBlock = () => {
    if (block.length >= 2) {
      const sepMatch = block[1].cells.every(c => /^:?-{2,}:?$/.test(c) || !c)
      const filtered = sepMatch ? [block[0], ...block.slice(2)] : block
      const built = buildSheetResult(currentHeading || `Sheet${sheets.length + 1}`, filtered)
      if (built && built.rows.length > 0) sheets.push(built)
    }
    block = []
  }

  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim()
    const hMatch = /^#{1,4}\s+(.+)$/.exec(trimmed)
    if (hMatch) {
      flushBlock()
      currentHeading = hMatch[1].trim().slice(0, 40)
      continue
    }
    if (trimmed.startsWith('|') && trimmed.endsWith('|') && trimmed.length > 2) {
      if (!block.length) startLine = i + 1
      const cells = trimmed.slice(1, -1).split('|').map(c => c.trim().replace(/^`+|`+$/g, ''))
      block.push({ rowNumber: startLine + block.length, cells })
    } else if (block.length) {
      flushBlock()
    }
  }
  flushBlock()
  return sheets
}

export function parseFreeformCommandText(rawText, { sheetName = 'Sheet1' } = {}) {
  const lines = String(rawText ?? '').replace(/^\uFEFF/, '').split(/\r?\n/)
  const rows = []
  let currentSection = ''
  let pendingComment = ''
  let inFence = false
  let fenceLines = []
  let fenceStart = 1

  const pushEntry = (rowNum, scenario, command, notes = '') => {
    const cleanCmd = String(command ?? '').trim().replace(/^\$\s+|^#\s+(?=[A-Za-z/])/, '')
    if (!cleanCmd) return
    const cleanScenario = String(scenario || currentSection || '').trim()
    const cleanNotes = String(notes || '').trim()
    const values = { 场景: cleanScenario, 操作命令: cleanCmd, 备注: cleanNotes }
    rows.push({
      sheet: sheetName,
      row_index: rowNum,
      values,
      cells: [cleanScenario, cleanCmd, cleanNotes],
    })
  }

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i]
    const trimmed = raw.trim()
    if (/^```/.test(trimmed)) {
      if (!inFence) {
        inFence = true
        fenceLines = []
        fenceStart = i + 1
      } else {
        inFence = false
        const nonComments = []
        let inlineDoc = pendingComment
        for (const fl of fenceLines) {
          const ft = fl.trim()
          if (!ft) continue
          if (ft.startsWith('#') && !/^#!\//.test(ft)) {
            inlineDoc = ft.replace(/^#+\s*/, '').trim()
            continue
          }
          nonComments.push({ cmd: ft, desc: inlineDoc })
          inlineDoc = ''
        }
        for (const item of nonComments) {
          pushEntry(fenceStart, item.desc || currentSection, item.cmd)
        }
        pendingComment = ''
      }
      continue
    }
    if (inFence) {
      fenceLines.push(raw)
      continue
    }
    if (!trimmed) {
      pendingComment = ''
      continue
    }
    const heading = /^#{1,4}\s+(.+)$/.exec(trimmed)
    if (heading) {
      currentSection = heading[1].trim()
      pendingComment = ''
      continue
    }
    if (/^(?:\/\/|#|--|;)\s*(.+)$/.test(trimmed)) {
      pendingComment = trimmed.replace(/^(?:\/\/|#|--|;)\s*/, '').trim()
      continue
    }
    const backtickMatch = /^[-*+\d.)\s]*([^`]{1,60}?)\s*[:：—-]\s*`([^`]+)`(?:\s*[（(](.+)[)）])?$/.exec(trimmed)
    if (backtickMatch) {
      pushEntry(i + 1, backtickMatch[1], backtickMatch[2], backtickMatch[3] || pendingComment)
      pendingComment = ''
      continue
    }
    const kvCmdMatch = /^(?:[-*+]\s*)?(?:命令字?|操作命令|执行命令|诊断命令|语法|用法|示例|cmd|cli|command)\s*[:：]\s*(.+)$/i.exec(trimmed)
    if (kvCmdMatch) {
      pushEntry(i + 1, pendingComment || currentSection, kvCmdMatch[1].replace(/^`+|`+$/g, ''))
      pendingComment = ''
      continue
    }
    const cleanedBullet = trimmed.replace(/^(?:[-*+]|\d+[.)、])\s+/, '').replace(/^`+|`+$/g, '')
    if (looksLikeCliCell(cleanedBullet) || /^\$\s+\S+/.test(cleanedBullet)) {
      pushEntry(i + 1, pendingComment || currentSection, cleanedBullet)
      pendingComment = ''
    } else {
      pendingComment = cleanedBullet
    }
  }

  if (!rows.length) return null
  return {
    format: 'text',
    sheets: [{ name: sheetName, headers: ['场景', '操作命令', '备注'], rows }],
  }
}

export function parseSpreadsheetInput({ buffer = null, filename = '', text = '' } = {}) {
  const lowerName = String(filename || '').trim().toLowerCase()
  if (lowerName.endsWith('.xls')) {
    throw new Error('暂不支持旧版二进制 .xls 格式，请先另存为 .xlsx 或 .csv，或直接复制单元格粘贴')
  }
  if (buffer) {
    const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer)
    if (buf.subarray(0, 8).equals(OLE2_MAGIC)) {
      throw new Error('暂不支持旧版二进制 .xls 格式，请先另存为 .xlsx 或 .csv，或直接复制单元格粘贴')
    }
    if (lowerName.endsWith('.xlsx') || buf.subarray(0, 4).equals(ZIP_MAGIC)) {
      return parseXlsxBuffer(buf)
    }
    return parseSpreadsheetInput({ buffer: null, filename, text: buf.toString('utf8') })
  }

  const cleanText = String(text ?? '').replace(/^\uFEFF/, '').trim()
  if (!cleanText) {
    throw new Error('请上传 .xlsx / .csv / .md / .txt 命令文件，或直接粘贴内容')
  }

  const mdSheets = parseMarkdownTables(cleanText)
  if (mdSheets.length > 0) {
    return { format: 'markdown', sheets: mdSheets }
  }

  const nonEmptyLines = cleanText.split(/\r?\n/).filter(l => l.trim())
  const hasTabs = lowerName.endsWith('.tsv') || nonEmptyLines.some(l => l.includes('\t'))
  if (hasTabs) {
    return parseDelimitedTable(cleanText, { delimiter: '\t' })
  }

  const isTextDocExt = /\.(?:md|markdown|txt|sh|bash|log)$/i.test(lowerName)
  const commaLines = nonEmptyLines.filter(l => l.includes(','))
  if (lowerName.endsWith('.csv') || (!isTextDocExt && nonEmptyLines.length >= 2 && commaLines.length >= Math.min(2, nonEmptyLines.length))) {
    return parseDelimitedTable(cleanText, { delimiter: ',' })
  }

  const sheetLabel = lowerName ? lowerName.replace(/\.[a-z0-9]+$/i, '') : 'Sheet1'
  const freeform = parseFreeformCommandText(cleanText, { sheetName: sheetLabel || 'Sheet1' })
  if (freeform) return freeform

  return parseDelimitedTable(cleanText, { delimiter: ',' })
}
