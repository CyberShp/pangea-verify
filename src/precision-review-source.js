// Only the independent session can supply evidence. Never return source text,
// suggestions or the author's answer in feedback about an invalid citation.
import {createHash} from 'node:crypto'

const sha=b=>createHash('sha256').update(b).digest('hex')
const observed=new WeakMap()
const ensure=(ok,message)=>{if(!ok)throw new Error(message)}
const obj=v=>v&&typeof v==='object'&&!Array.isArray(v)
const keys=(v,fields)=>obj(v)&&Object.keys(v).length===fields.length&&fields.every(k=>Object.hasOwn(v,k))

export const citationGuide='For any review evidence (safety, postStates, projections, extraObservations, prepare, watch), prefer lines:[first,last] IN PLACE OF excerpt. Use 1-based inclusive line numbers of a short complete range actually shown by read in this session. Always include file relative to source/ and reason. Maximum 16 lines, 1600 characters. Do not quote line prefixes, paraphrase code, or include both excerpt and lines.'

// OpenCode 1.x emits numbered file records. A requested offset/limit, grep or
// successful status is not proof that the model actually received those lines.
// The WeakMap never crosses a JSON, audit, release or session boundary.
export function recordRead(tool,state){
  if(tool.tool!=='read'||tool.status!=='completed'||!tool.file)return
  const rows=new Map()
  observed.set(tool,rows)
  const out=state?.output
  if(typeof out!=='string')return
  const header=/^<path>[^\r\n]+<\/path>\r?\n<type>file<\/type>\r?\n<content>\r?\n/.exec(out)
  if(!header)return
  const start=state.input?.offset??1
  const limit=state.input?.limit??Number.MAX_SAFE_INTEGER
  if(!Number.isSafeInteger(start)||start<1||!Number.isSafeInteger(limit)||limit<1)return
  for(const line of out.slice(header[0].length).split(/\r?\n/)){
    const m=/^([1-9]\d*): (.*)$/s.exec(line)
    if(!m||Number(m[1])!==start+rows.size||rows.size>=limit)break
    rows.set(Number(m[1]),m[2])
  }
  if(rows.size)tool.read={first:start,last:start+rows.size-1,sha256:sha(JSON.stringify([...rows]))}
}

function references(answer){
  const refs=new Map()
  const add=(id,row,observer=false)=>{
    ensure(obj(row),'Invalid independent evidence record')
    refs.set(id,{row,observer})
  }
  add('safety',answer.safety)
  for(const k of ['postStates','projections','extraObservations']){
    const list=answer[k]??[]
    ensure(Array.isArray(list)&&list.length<=24,'Invalid independent evidence list')
    list.forEach((row,i)=>{
      const id=k+'.'+i, extra=k==='extraObservations'
      add(id,row,extra)
      if(extra)for(const part of ['prepare','watch']){
        const group=row[part]??[]
        ensure(Array.isArray(group)&&group.length<=12,'Invalid independent evidence list')
        group.forEach((child,j)=>add(id+'.'+part+'.'+j,child,true))
      }
    })
  }
  return refs
}

function lineRange(lines){
  return Array.isArray(lines)&&lines.length===2&&lines.every(Number.isSafeInteger)&&
    lines[0]>=1&&lines[1]>=lines[0]&&lines[1]-lines[0]<16
}

// Compare bytes rather than decoding individual chunks (UTF-8 and CRLF may
// cross chunk boundaries). Keep only requested rows and the quote overlap.
async function scan(source,file,items){
  await source.confirm(file)
  const digest=createHash('sha256')
  const selected=new Map(),quotes=new Map()
  for(const {row} of items){
    if(row.lines)for(let i=row.lines[0];i<=row.lines[1];i++)selected.set(i,Buffer.alloc(0))
    else quotes.set(row,Buffer.from(row.excerpt))
  }
  let number=1,tail=Buffer.alloc(0)
  const overlap=Math.max(0,...[...quotes.values()].map(b=>b.length))
  const add=buf=>{
    const prior=selected.get(number)
    if(prior&&prior.length<=8192)selected.set(number,Buffer.concat([prior,buf.subarray(0,8193)]))
  }
  for(let offset=0;offset<source.files.get(file);){
    const {data,bytesRead}=await source.chunk({file,offset,length:16384,encoding:'base64'})
    const buf=Buffer.from(data,'base64')
    ensure(bytesRead>0&&bytesRead===buf.length,'Incomplete evidence snapshot')
    digest.update(buf)
    if(quotes.size){
      const bytes=Buffer.concat([tail,buf])
      for(const [row,q] of quotes)if(bytes.includes(q))quotes.delete(row)
      tail=bytes.subarray(-overlap)
    }
    if(selected.size){
      let from=0
      for(let end;(end=buf.indexOf(10,from))>=0;from=end+1){
        add(buf.subarray(from,end+1))
        number++
      }
      add(buf.subarray(from))
    }
    offset+=bytesRead
  }
  const fileSha=digest.digest('hex')
  ensure(fileSha===await source.digest(file),'Evidence snapshot changed')
  return {fileSha,selected,quotes}
}

function resolveLines(lines,selected,reads){
  const result=[]
  for(let n=lines[0];n<=lines[1];n++){
    const bytes=selected.get(n)
    if(!bytes.length||bytes.length>8192)return
    const text=bytes.toString('utf8')
    if(!Buffer.from(text).equals(bytes)||!reads.some(rows=>rows.get(n)===text.replace(/\r?\n$/,'')))return
    result.push(text)
  }
  return result.join('').replace(/\r?\n$/,'')
}

export async function prepareCitations(answer,source,tools){
  const resolved=structuredClone(answer),errors=[],evidence=[],files=new Map()
  for(const [id,{row,observer}] of references(resolved)){
    const {file,lines,excerpt}=row
    const numbered=Object.hasOwn(row,'lines')
    const reads=tools.filter(t=>t.tool==='read'&&t.status==='completed'&&t.file===file)
    if(!source.files.has(file)||!reads.length||numbered===Object.hasOwn(row,'excerpt')||
        (numbered?!lineRange(lines):typeof excerpt!=='string'||!excerpt.trim()||excerpt.length>2048||!excerpt.isWellFormed())){
      errors.push(id)
      continue
    }
    if(!files.has(file))files.set(file,[])
    files.get(file).push({id,row,observer,reads:reads.map(t=>observed.get(t)).filter(Boolean)})
  }
  for(const [file,items] of files){
    const {fileSha,selected,quotes}=await scan(source,file,items)
    for(const {id,row,observer,reads} of items){
      const {lines}=row
      const text=lines?resolveLines(lines,selected,reads):row.excerpt
      const readQuote=!lines&&reads.length&&
        !reads.some(rows=>[...rows.values()].join('\n').includes(text.replaceAll('\r\n','\n')))
      if(quotes.has(row)||readQuote||!text||text.includes('\0')||text.trim().length<(observer?7:6)||
          text.length>(observer?1600:2048)){
        errors.push(id)
        continue
      }
      evidence.push({id,file,fileSha,excerptSha:sha(text),...(lines?{lines}:{})})
      row.excerpt=text
      delete row.lines
    }
  }
  if(errors.length)return {errors}
  return {answer:resolved,evidence,sha256:sha(JSON.stringify(resolved))}
}

// Only change the location of specifically rejected citations. Keep the
// original request, tests, effects, conclusions, hazards and reasons intact.
export function repairCitations(answer,errors,reply){
  ensure(keys(reply,['action','citations'])&&reply.action==='cite'&&Array.isArray(reply.citations)&&
    reply.citations.length===errors.length,'Expected only the requested citation locations')
  const next=structuredClone(answer),refs=references(next),missing=new Set(errors)
  for(const fix of reply.citations){
    ensure(keys(fix,['id','file','lines'])&&missing.delete(fix.id)&&typeof fix.file==='string'&&
      lineRange(fix.lines),'Invalid citation correction')
    const {row}=refs.get(fix.id)
    delete row.excerpt
    row.file=fix.file
    row.lines=fix.lines
  }
  return next
}
