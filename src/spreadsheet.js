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

function parseWorksheetRows(sheetXml, sharedStrings) {
  const rawRows = []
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
      rawRows.push({ rowNumber, cells })
    }
  }
  return rawRows
}

function buildSheetResult(sheetName, rawRows) {
  if (!rawRows.length) return null
  // Locate the first plausible header row (prefer first row with >=2 non-empty cells)
  let headerIdx = rawRows.findIndex(r => r.cells.filter(Boolean).length >= 2)
  if (headerIdx < 0) headerIdx = 0
  const headerCells = rawRows[headerIdx].cells
  const maxCols = rawRows.reduce((max, r) => Math.max(max, r.cells.length), headerCells.length)
  const headers = []
  const used = new Map()
  for (let col = 0; col < maxCols; col += 1) {
    const base = String(headerCells[col] || '').trim() || `列${col + 1}`
    const seenCount = used.get(base) || 0
    used.set(base, seenCount + 1)
    headers.push(seenCount === 0 ? base : `${base}_${seenCount + 1}`)
  }

  const rows = []
  for (let i = headerIdx + 1; i < rawRows.length; i += 1) {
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
    throw new Error('未能从 .xlsx 表格中解析出有效数据行（请确认表头下方存在非空命令记录）')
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
    throw new Error('未能从表格文本中解析出有效数据行（至少需要表头行与一条记录行）')
  }
  return { format: delimiter === '\t' ? 'tsv' : 'csv', sheets: [sheet] }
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
    const decoded = buf.toString('utf8')
    const delimiter = lowerName.endsWith('.tsv') || (!lowerName.endsWith('.csv') && decoded.includes('\t')) ? '\t' : ','
    return parseDelimitedTable(decoded, { delimiter })
  }

  const cleanText = String(text ?? '').replace(/^\uFEFF/, '').trim()
  if (!cleanText) {
    throw new Error('请上传 .xlsx / .csv 文件，或粘贴表格内容')
  }
  const firstLine = cleanText.split(/\r?\n/)[0] || ''
  const delimiter = lowerName.endsWith('.tsv') || firstLine.includes('\t') ? '\t' : ','
  return parseDelimitedTable(cleanText, { delimiter })
}
