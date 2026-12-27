import { createHash } from 'node:crypto'
import {isTranscriptReader} from './precision-transcript.js'
import { dataKey, dataPart } from './precision-path.js'
import { validateAck, confirmedRefusal } from './precision-ack.js'

import { runWorker, validateModule, PY_ABI } from './precision-worker.js'
import { flowBindings, inspectFlow, runFlow, modern, moduleHash, checkResult, publicData, reads, validateQueryTemplate } from './precision-flow.js'

// Schema 3 adds fixed compute steps or a bounded host action table.
const schema = 'pangea.precise/1'
const current = 'pangea.precise/2'
const migrated = 'pangea.precise/4'
const forbidden = new Set(['prototype', '__proto__', 'constructor'])
const compare = new Set(['lt','le','gt','ge'])
const unary = new Set(['not','strip','lower','upper','str','int','json','ref','length'])
const binary = new Set(['eq','ne','mul','add','sub','div','mod','split','get','and','or','starts','ends','contains','pad', ...compare])
const ternary = new Set(['replace','slice','if'])
const token = /^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}$/
const ops = new Set(['send','arm','parse','check'])
function need(ok, why) { if (!ok) throw new Error(why) }
function scalar(x) {
  return typeof x === 'string' || typeof x === 'boolean' || (Number.isFinite(x) && Math.abs(x)<=Number.MAX_SAFE_INTEGER)
}
function field(obj, key) {
  need(obj !== null && typeof obj === 'object' && !forbidden.has(key) && Object.hasOwn(obj,key) &&
    (Array.isArray(obj) ? Number.isInteger(key) && key >= 0 : typeof key === 'string'), '缺失或无效字段 ' + key)
  return obj[key]
}
function word(v) {
  need((typeof v === 'string' || Number.isSafeInteger(v)) && token.test(String(v)), '参数必须是单个安全标识或非负整数')
  return String(v)
}
function text(v) {
  need(typeof v === 'string' && v.length <= 65536, '预期有界文本')
  return v
}
function integer(v) {
  need(Number.isSafeInteger(v), '预期安全整数')
  return v
}
// Resolve each path prefix once per invocation. A command, its arguments and
// its recovery must keep using the same selected record, even across awaits.
function bindInput(path, ctx) {
  const root = path[0]
  let obj = ctx[root]
  for (let i = 1; i < path.length; ++i) {
    const id = JSON.stringify(path.slice(0, i + 1))
    if (!ctx.cache.has(id)) {
      const part = path[i]
      let next
      if (Array.isArray(part) && part[0] === 'find') {
        const key = part[1]
        const value = bindInput(part[2], ctx)
        need(Array.isArray(obj) && scalar(value), '按字段选择需要数组和标量')
        const hits = obj.filter(row => field(row, key) === value)
        need(hits.length === 1, 'Topo 选择结果必须唯一 '+describeExpression(path))
        next = hits[0]
      } else {
        const key = Array.isArray(part) ? bindInput(part, ctx) : part
        if (Array.isArray(part)) {
          need(Array.isArray(obj) ? Number.isSafeInteger(key) && key >= 0 :
            dataKey(key), '无效的动态索引或字典键')
        }
        next = field(obj, key)
      }
      ctx.cache.set(id, next)
    }
    obj = ctx.cache.get(id)
  }
  return obj
}
function evaluate(e, ctx) {
  if (!Array.isArray(e)) return e
  const [op,a,b] = e
  const val = x => evaluate(x, ctx)
  if (op === 'ref') return field(ctx.refs,a)
  if (op === 'request' || op === 'topo') return bindInput(e, ctx)
  if (op === 'format') return text(e.slice(1).map(v => {
    const item = val(v)
    need(typeof item === 'string' || Number.isSafeInteger(item), '不支持此格式值')
    return item
  }).join(''))
  const l = val(a)
  if (op==='if') { need(typeof l==='boolean','预期布尔条件'); return l ? val(b) : val(e[3]) }
  if (op==='and'||op==='or') {
    need(typeof l==='boolean','预期布尔条件')
    const result=op==='and'?l&&val(b):l||val(b)
    need(typeof result==='boolean','预期布尔条件')
    return result
  }
  switch (op) {
    case 'unpack':
      need(Array.isArray(l) && l.length === b, '回显字段数量不符')
      return l
    case 'get': return field(l, Array.isArray(l)&&b<0?l.length+b:b)
    case 'length': return Array.isArray(l)?l.length:text(l).length
    case 'json': return JSON.parse(text(l))
    case 'strip': return text(l).trim()
    case 'upper': return text(l).toUpperCase()
    case 'lower': return text(l).toLowerCase()
    case 'str': return typeof l === 'string' ? l : String(integer(l))
    case 'int':
      if (typeof l === 'number') return integer(l)
      need(/^[+-]?\d+$/.test(text(l).trim()), '整数回显格式错误')
      return integer(Number(l.trim()))
    case 'not': need(typeof l === 'boolean','预期布尔条件'); return !l
  }
  const r = val(b)
  if (op==='starts') return text(l).startsWith(text(r))
  if (op==='ends') return text(l).endsWith(text(r))
  if (op==='contains') return text(l).includes(text(r))
  if (op==='slice') return text(l).slice(integer(r),integer(val(e[3])))
  if (op==='pad') {
    need(integer(r)>0 && r<=128,'补零位数无效')
    return String(l).padStart(r,'0')
  }
  if (op==='replace') {
    const to = text(val(e[3]))
    need(text(r).length>0 && to.length<=64,'替换串无效')
    return text(text(l).split(r).join(to))
  }
  if (op === 'split') {
    need(text(r).length > 0, '空分隔符')
    return text(l).split(r)
  }
  if (op === 'eq' || op === 'ne') {
    need(scalar(l) && scalar(r) && !(typeof l !== typeof r && [l,r].some(x=>typeof x==='boolean')), '比较类型不支持')
    return (l === r) === (op === 'eq')
  }
  if (op === 'add' && typeof l === 'string' && typeof r === 'string') return text(l+r)
  if(compare.has(op)){
    need(typeof l==='number'&&typeof r==='number'&&scalar(l)&&scalar(r),'比较需有限数字')
    return {gt:l>r,ge:l>=r,lt:l<r,le:l<=r}[op]
  }
  integer(l); integer(r)
  switch (op) {
    case 'add': return integer(l+r)
    case 'mul': return integer(l*r)
    case 'sub': return integer(l-r)
    case 'div': return integer(Math.floor(l/r))
    case 'mod': return integer(l - Math.floor(l/r)*r)
    default: throw new Error('未知解析规则')
  }
}
export function operationDigest(plan) {
  return createHash('sha256').update(JSON.stringify(plan)).digest('hex')
}
export function describeExpression(e) {
  if (!Array.isArray(e)) return JSON.stringify(e)
  if (['request','topo'].includes(e[0])) return e[0]+e.slice(1).map(k=>{
    if (!Array.isArray(k)) return dataPart(k)
    if (k[0] === 'find') return '[find('+k[1]+'='+describeExpression(k[2])+')]'
    return '['+describeExpression(k)+']'
  }).join('')
  if (e[0] === 'ref') return '#' + (e[1]+1)
  if (e[0] === 'format') return e.slice(1).map(x=>typeof x === 'string'?x:'{'+describeExpression(x)+'}').join('')
  return e[0]+'('+e.slice(1).map(describeExpression).join(', ')+')'
}
function commandParts(e) {
  if (typeof e === 'string') return [e]
  need(Array.isArray(e) && e[0]==='format', '命令必须为固定模板，不能来自任意回显')
  return e.slice(1)
}

const keyName = k => typeof k === 'string' && !forbidden.has(k) && /^[A-Za-z_][\w-]*$/.test(k)
function inputPath(e, depth, v2, inputs, selectors) {
  need(depth <= 32 && e.length>=2 && e.length<=(v2?33:10), '非法的输入字段')
  for (let i=1; i<e.length; ++i) {
    const k=e[i]
    if ((v2?dataKey(k):keyName(k)) || Number.isSafeInteger(k) && k>=0) continue
    need(v2 && e[0]==='topo' && Array.isArray(k), '非法的输入字段')
    const selection={collection:e.slice(0,i),by:k}
    if (k[0]==='find') {
      need(k.length===3 && keyName(k[1]), '选择字段无效')
      selection.field=k[1]
      selection.by=k[2]
    }
    need(Array.isArray(selection.by) && selection.by[0]==='topo','动态选择只能引用 Topo')
    inputPath(selection.by,depth+1,v2,inputs,selectors)
    selectors.set(JSON.stringify(selection),selection)
  }
  inputs.set(describeExpression(e),e)
}

// Validation uses this to select a record in a private Topo variant. Return
// the actual record so the caller can vary just that input on its own copy.
export function resolveInput(path, topo) {
  need(Array.isArray(path) && path[0]==='topo', '只能解析 Topo 输入路径')
  inputPath(path,0,true,new Map(),new Map())
  return bindInput(path,{topo,cache:new Map()})
}

export function inspectOperation(plan,{localDraft=false}={}) {
  const raw = JSON.stringify(plan)
  const migration = plan?.format === migrated
  const hybrid = plan?.format === modern || migration&&Object.hasOwn(plan,'abi')
  const v2 = plan?.format === current || hybrid || migration
  need((plan?.format === schema || v2) && raw.length < 96000 && ['集中式','分布式'].includes(plan.deployment), '未知或过大的操作包')
  // Typed metadata observations may address device paths via parameters.
  // Never exempt a literal device, a code string or an arbitrary command.
  const published = hybrid && Array.isArray(plan.steps) && plan.flow
    ? JSON.stringify({...plan,steps:plan.steps.map(s=>s?.observe&&s.effect==='query'&&
      /^\/dev\/(?:disk\/|mapper\/)?[^\s]*\{/.test(s.command)?{...s,command:s.command.slice(5)}:s)}) : raw
  if(!localDraft)need(!/(?:\d{1,3}\.){3}\d{1,3}\b|\/dev\/|\/Users\/|\/home\/|(?:passw(?:or)?d|secret|api[_-]?key|access[_-]?token|authorization|private[_ -]?key)/i.test(published), '操作包含敏感字面量')
  const only = (x,keys) => need(x && typeof x==='object' && !Array.isArray(x) &&
    Object.keys(x).every(k=>keys.includes(k)), '操作包包含非契约字段')
  if(hybrid)need(plan.abi===PY_ABI,'隔离运行环境不匹配')
  if(!hybrid||!Object.hasOwn(plan,'flow'))only(plan,hybrid?['format','deployment','steps','outputs','abi']:['format','deployment','steps','outputs'])
  const steps = plan.steps
  need(Array.isArray(steps) && steps.length > 0 && steps.length <= 180, '操作步骤数量无效')
  const selectors = new Map()
  const inputs = new Map()
  if(hybrid && Object.hasOwn(plan,'flow')){
    const info=inspectFlow(plan,p=>inputPath(p,0,true,inputs,selectors))
    return {...info,...(migration?{migration:true}:{}),digest:operationDigest(plan),inputs:[...inputs.keys()],inputPaths:[...inputs.values()],selectors:[...selectors.values()]}
  }
  const lines = []
  const readable = new Set()
  const mutating = new Set()
  const cleanTargets = new Map()
  let armed = false, checked = false, observed = false, calls = 0, lastWrite = -1
  function responseIndex(e) {
    if (!Array.isArray(e)) return -1
    if (e[0]==='ref') return provenance.get(e[1]) ?? -1
    return Math.max(-1,...e.slice(1).map(responseIndex))
  }
  const provenance = new Map()
  function expression(e, depth = 0) {
    need(depth <= 32, '表达式过深')
    if (scalar(e)) return
    need(Array.isArray(e), '未知的表达式')
    const [op,a,b] = e
    if (op === 'ref') return need(readable.has(a) && e.length===2, '非法的上游引用')
    if (op === 'topo' || op === 'request') return inputPath(e,depth,v2,inputs,selectors)
    if (v2 && op==='unpack') {
      need(e.length===3 && Number.isSafeInteger(b) && b>0, '解包字段数量必须是正整数')
      return expression(a,depth+1)
    }
    need(op==='format' && e.length>1 || unary.has(op) && e.length===2 || binary.has(op) && e.length===3 ||
      ternary.has(op) && e.length===4, '未知表达式或参数数量 '+String(op).slice(0,24))
    if (op==='get') need(typeof b==='string' || Number.isInteger(b), '只允许固定下标')
    for (const x of e.slice(1)) expression(x,depth+1)
  }
  const semantic=steps.some(s=>s?.op==='send' && Object.hasOwn(s,'effect'))
  function checkSend(s, cleanup = false) {
    if(semantic){
      only(s,['op','target','builder','effect'])
      need(v2&&!cleanup&&s.effect==='query'&&s.target?.[0]==='topo','声明式动作只允许显式查询，其他操作需完整的执行与恢复约定')
      expression(s.target)
      expression(s.builder)
      const parts=commandParts(s.builder)
      need(parts.every(x=>typeof x!=='string'||!/[{}]/.test(x)),'固定命令不得自行引入插值')
      validateQueryTemplate(parts.map((x,i)=>typeof x==='string'?x:'{p'+i+'}').join(''))
      return '查询 '+describeExpression(s.target)+' → '+describeExpression(s.builder)
    }
    only(s,v2 ? ['op','target','builder',cleanup?'ack':'undo'] : ['op','target','builder'])
    need(s?.op==='send' && s.target?.[0]==='topo', '命令必须绑定到 Topo 角色')
    expression(s.target)
    expression(s.builder)
    const parts = commandParts(s.builder)
    const match = typeof parts[0] === 'string' && /^([A-Za-z][\w.-]*) +([a-z][a-z-]*)(?: |$)/.exec(parts[0])
    need(match && !/^(?:sudo|env|sh|bash|zsh|python\d*|node|cmd|powershell|ssh|curl|eval|exec)$/i.test(match[1]), '需要固定的工具名与子命令')
    if (v2 && parts.length>1) need(match[0].endsWith(' '), '子命令不能与动态参数拼接')
    need(parts.every(x => typeof x!=='string' || /^[a-zA-Z0-9_. :=-]*$/.test(x)), '命令模板含非标识字符')
    const read = reads.test(match[2])
    const resource = parts.filter(Array.isArray).map(x=>JSON.stringify(x))
    const k = JSON.stringify([s.target,match[1]])
    let label = describeExpression(s.target)+' → '+describeExpression(s.builder)
    if (v2 && !cleanup) {
      if (read) {
        need(!Object.hasOwn(s,'undo'), '只读操作不允许恢复动作')
      } else {
        need(checked && mutating.size < 24, '写操作必须先检查基线，最多支持 24 笔写入')
        need(s.undo, '写操作缺少逐笔恢复动作')
        const pair = checkSend(s.undo,true)
        need(pair.key===k && pair.resource.every(key=>resource.includes(key)),
          '恢复动作必须与写入使用同一工具、目标和资源参数')
        const id = JSON.stringify([k,pair.resource])
        need(!mutating.has(id), '重复的写入恢复资源')
        mutating.add(id)
        armed = true
        observed = false
        label += '\n  写入前预登记恢复 '+pair.label
      }
      return label
    }
    if (cleanup) {
      need(!read && /^(delete|stop|remove|release|reset|restore|detach|drop|disable|clear|unbind|close|cancel|revert|undo|rollback|end|purge|free|unmap)$/.test(match[2]), '不支持的恢复动作')
      need(!cleanTargets.has(k) && resource.length, '清理动作需要唯一目标及资源参数')
      if (v2) {
        if (s.ack!==undefined) {
          if (Array.isArray(s.ack?.value)) {
            only(s.ack,['mode','value'])
            need(Object.hasOwn(s.ack,'value') && Object.hasOwn(s.ack,'mode') &&
              ['exact','trim'].includes(s.ack.mode), '恢复回显规则无效')
            // The writing step is not readable yet. The expectation must be
            // computable before registration even when the write reply is lost.
            expression(s.ack.value)
          } else validateAck(s.ack)
          const rule = s.ack.mode==='ignore' ? '仅检查退出状态' :
            (s.ack.mode==='trim' ? '去除首尾空白后等于 ' : '严格等于 ')+describeExpression(s.ack.value)
          label += '\n  恢复回显 '+rule
        }
        return {key:k,resource,label}
      }
      cleanTargets.set(k,resource)
    } else if (!read) {
      need(armed && cleanTargets.has(k), '写操作缺少同一工具和目标的预登记清理')
      need(!mutating.has(k) && cleanTargets.get(k).every(key=>parts.some(x=>JSON.stringify(x)===key)),
        '清理动作的资源参数必须与本次变更一一对应')
      mutating.add(k)
      observed = false
    }
    return label
  }
  for (const [idx, s] of steps.entries()) {
    if(hybrid && s?.op==='compute'){
      only(s,['op','source','args'])
      validateModule(s.source)
      need(s.args && typeof s.args==='object'&&!Array.isArray(s.args)&&Object.keys(s.args).length&&Object.keys(s.args).every(keyName),'计算步骤必须显式声明输入')
      const args=Object.values(s.args)
      for(const a of args)expression(a)
      readable.add(idx)
      provenance.set(idx,Math.max(...args.map(responseIndex)))
      lines.push('#'+(idx+1)+' Python 计算 '+moduleHash(s.source)+' · '+plan.abi+' '+Object.entries(s.args).map(([k,v])=>k+'='+describeExpression(v)).join(', '))
      continue
    }
    need(ops.has(s?.op), '未知操作步骤')
    if (s.op!=='send') only(s,['op',{arm:'cleanup',parse:'parser',check:'test'}[s.op]])
    let label
    if (s.op==='send') {
      const previous = mutating.size
      label = checkSend(s)
      if (mutating.size!==previous) lastWrite = idx
      provenance.set(idx,idx)
      readable.add(idx)
      calls++
    } else if (s.op==='parse') {
      expression(s.parser)
      provenance.set(idx,responseIndex(s.parser))
      label = '解析 '+describeExpression(s.parser)
      readable.add(idx)
    } else if (s.op==='check') {
      expression(s.test)
      need(Array.isArray(s.test), '静态常量不能充当回显核对')
      label = '核对 '+describeExpression(s.test)
      if (responseIndex(s.test)>=0) checked = true
      if (lastWrite>=0 && responseIndex(s.test)>lastWrite) observed = 'checked'
    } else {
      need(!v2, '新版操作要求逐笔配对恢复动作')
      need(!armed && checked && s.cleanup?.length>0 && s.cleanup.length<=24, '写操作必须先检查基线并登记恢复动作')
      label = '预登记恢复（按下列顺序执行）\n'+s.cleanup.map(c=>'  - '+checkSend(c,true)).join('\n')
      armed = true
    }
    lines.push('#'+(idx+1)+' '+label)
  }
  need(calls && (checked||(!armed&&Object.values(plan.outputs??{}).some(v=>responseIndex(v)>=0))) && (!armed || (v2 || mutating.size === cleanTargets.size) && observed==='checked'), '缺少检查、恢复配对或变更后观察')
  need(plan.outputs && typeof plan.outputs==='object' && !Array.isArray(plan.outputs) && Object.keys(plan.outputs).length, '缺少结果映射')
  for (const [name, v] of Object.entries(plan.outputs)) {
    need(/^[A-Za-z_]\w*$/.test(name) && !forbidden.has(name), '无效的结果字段')
    expression(v)
    lines.push('输出 '+name+' = '+describeExpression(v))
  }
  if(hybrid)need(steps.some(s=>s.op==='compute'),'缺少计算模块')
  return {...(migration?{migration:true}:{}),...(semantic?{semantic:true}:{}),...(hybrid?{python:'compute'}:{}),digest:operationDigest(plan), inputs:[...inputs.keys()], inputPaths:[...inputs.values()], selectors:[...selectors.values()], lines, calls, armed}
}

function operationContext(plan, topo, request, localDraft=false) {
  // The execution owns these immutable-by-isolation snapshots. Neither the
  // gateway callback nor the caller can redirect a recovery during a write.
  const copy=structuredClone(plan)
  const info=inspectOperation(copy,{localDraft})
  const snapshot=info.python?publicData:structuredClone
  const ctx={topo:snapshot(topo),request:snapshot(request),refs:[],cache:new Map()}
  need(ctx.topo?.deployment===copy.deployment, 'Topo 部署形态不匹配')
  if(info.python==='flow'){
    const bindings=flowBindings(copy.steps,p=>bindInput(p,ctx))
    return {plan:copy,info,ctx,steps:copy.steps,bindings}
  }
  const steps=copy.steps.flatMap(s=>[s,...(s.cleanup||[]),...(s.undo?[s.undo]:[])])
  const bindings=steps.filter(s=>s.op==='send').map(s=>({
    path:s.target, target:word(bindInput(s.target,ctx))
  }))
  return {plan:copy,info,ctx,steps,bindings}
}

export function resolveBindings(plan, topo) {
  return operationContext(plan,topo).bindings
}

async function execute({plan,info,ctx,steps,bindings},{transport,signal,onSpawn}) {
  if(info.python==='flow')return runFlow({plan,info,ctx,bindings},{transport,signal,onSpawn,resolve:p=>bindInput(p,ctx)})
  const value = e => evaluate(e, ctx)
  const bind = s => {
    const target = word(value(s.target))
    const command = commandParts(s.builder).map((v,i,parts)=>{
      if(typeof v==='string')return v
      const x=value(v)
      if(x===''&&!Object.hasOwn(s,'ack')&&typeof parts[i-1]==='string'&&parts[i-1].endsWith('='))return ''
      return word(x)
    }).join('')
    need(command.length <= 2048 && command.trim()===command, '命令过长或包含首尾空白')
    if(info.semantic)validateQueryTemplate(command)
    return {target, command}
  }
  const bindAck = rule => {
    const bound = Array.isArray(rule.value) ? {mode:rule.mode,value:value(rule.value)} : rule
    validateAck(bound)
    return bound
  }
  // Missing input should not be discovered after the first mutation.
  const checkInput = x => {
    if (!Array.isArray(x)) return
    if (x[0]==='request'||x[0]==='topo') {
      const input = value(x)
      if (plan.format!==schema) need(scalar(input), '输入必须为标量 '+describeExpression(x))
      else word(input)
    } else for (const child of x.slice(1)) checkInput(child)
  }
  for (const s of steps) {
    for(const x of Object.values(s.args||{}))checkInput(x)
    for (const x of [s.target,s.builder,s.test,s.parser,s.ack?.value]) checkInput(x)
  }
  for (const e of Object.values(plan.outputs)) checkInput(e)
  if (plan.format!==schema) {
    // Check aliases and unsafe parameter values before any send when
    // the command does not depend on a later device response.
    const hasRef = x => Array.isArray(x) && (x[0]==='ref' || x.slice(1).some(hasRef))
    const known = new Set()
    for (const s of plan.steps) {
      if (s.op!=='send') continue
      if (!hasRef(s.builder)) bind(s)
      const rule = s.undo?.ack
      if (rule && !hasRef(rule.value)) bindAck(rule)
      if (s.undo && !hasRef(s.undo.builder)) {
        const key = JSON.stringify(bind(s.undo))
        need(!known.has(key), '多个写操作绑定同一恢复对象')
        known.add(key)
      }
    }
  }
  const ids = []
  const active = new Set()
  let armed = false
  async function dispatch(s) {
    const item=bind(s)
    if (!s.undo) return transport.send(item)
    const undo=bind(s.undo)
    const key=JSON.stringify(undo)
    need(!active.has(key),'恢复对象与已登记对象重复')
    active.add(key)
    // The rule does not change resource identity. Attach it only after
    // checking for duplicate recovery commands.
    if (s.undo.ack!==undefined) undo.ack=bindAck(s.undo.ack)
    if (transport.write) {
      // Once the gateway request is in flight its reply might be lost.
      // The gateway owns the authoritative list of attempted writes.
      armed=true
      return transport.write(item,undo)
    }
    await transport.arm([undo])
    armed=true
    return transport.send(item)
  }
  let failed
  try {
    for (const [index,s] of plan.steps.entries()) {
      signal?.throwIfAborted()
      try {
        if (s.op==='arm') {
          const commands = s.cleanup.map(bind)
          await transport.arm(commands)
          armed = true
        } else if (s.op==='send') {
          const result = await dispatch(s)
          ctx.refs[index] = text(result.stdout)
          if (result.command_id) ids.push(result.command_id)
        } else if(s.op==='compute'){
          const inputs=Object.fromEntries(Object.entries(s.args).map(([k,v])=>[k,value(v)]))
          ctx.refs[index]=checkResult(await runWorker({mode:'compute',source:s.source,inputs:publicData(inputs),signal,onSpawn}))
        } else if (s.op==='check') need(value(s.test)===true,'业务条件不成立')
        else ctx.refs[index] = value(s.parser)
      } catch (error) {
        const failure = new Error('第 '+(index+1)+' 步 '+error.message,{cause:error})
        failure.step=index+1
        failure.outcome = s.op==='compute'?(error.outcome||'worker'):error.message==='业务条件不成立'?'condition':s.op==='send'||s.op==='arm'?'transport':'parse'
        throw failure
      }
    }
    try {
      const result = Object.fromEntries(Object.entries(plan.outputs).map(([k,e])=>[k,value(e)]))
      if(info.python)checkResult(result)
      else need(Object.values(result).every(scalar), '结果必须是标量')
      return {digest:info.digest,result,command_ids:ids}
    } catch (error) {
      if (plan.format!==schema) error.outcome='parse'
      throw error
    }
  } catch(e){failed=e;throw e}
  finally {
    if (armed) try{await transport.cleanup()}catch(err){
      if(failed)err.cause=failed
      throw err
    }
  }
}

export async function runOperation(plan, {topo,request,transport,signal,onSpawn}) {
  const context=operationContext(plan,topo,request,transport?.simulated===true)
  need(!context.info.recordOnly||isTranscriptReader(transport),'进程记录只能在内置模拟器中复演')
  need(!context.info.migration||transport?.simulated===true,'迁移操作必须由宿主授权或离线模拟')
  return execute(context,{transport,signal,onSpawn})
}

// One operation per fresh pangea-verify gateway session. The caller owns
// preflight, target authorization and the final teardown audit.
export async function runGatewayOperation(plan, {approve,gateway,topo,request,signal,onSpawn}) {
  need(approve===operationDigest(plan), '需明确批准此操作摘要')
  const context=operationContext(plan,topo,request)
  need(context.info.digest===approve,'操作摘要发生变化')
  need(!context.info.recordOnly,'进程记录不能发送到网关')
  if(context.info.migration){
    const status=await gateway('/status',{})
    const payload={plan:context.plan,approve,topo:context.ctx.topo,request:context.ctx.request}
    if(['host','loopback-hosted'].includes(status.precision_access)){
      const result=await gateway('/precision/run',payload)
      need(result?.digest===approve,'宿主操作摘要不匹配')
      return result
    }
    throw new Error('迁移证明不授予真机权限，请使用专用授权会话和配套宿主版本')
  }
  return executeGateway(context,{gateway,signal,onSpawn})
}

// Only called by the host's private dispatcher. It creates a fresh snapshot
// from the posted bytes and never trusts a client-supplied classification.
export async function runHostedOperation({plan,approve,topo,request},{gateway,admit,signal,precisionReplay=false}) {
  const context=operationContext(plan,topo,request)
  need(context.info.migration&&context.info.digest===approve,'专用宿主只接受摘要匹配的迁移包')
  need(!context.info.recordOnly,'进程记录不能提交给宿主')
  await admit(context)
  return executeGateway(context,{gateway,signal,precisionReplay})
}

async function executeGateway(context,{gateway,signal,onSpawn,precisionReplay=false}) {
  need(!context.info.recordOnly,'进程记录无法执行')
  if(context.info.python)need(context.plan.steps.every(s=>!s.undo||s.undo.ack),'Python 写入缺少恢复回显要求')
  if(context.info.python){
    const modules=context.plan.flow?[context.plan.flow]:context.plan.steps.filter(s=>s.op==='compute').map(s=>s.source)
    for(const source of modules)await runWorker({source,mode:context.info.python,validateOnly:true,signal})
  }
  const status = await gateway('/status',{})
  need(status.phase==='probe_readonly' && status.registered_cleanups_count===0, '请使用独占的只读初始会话')
  // Legacy gateways silently ignore unfamiliar recovery fields. Negotiate
  // before any command so a refused change cannot undo someone else's work.
  if(context.info.semantic)need(status.semantic_receipts===1,'网关不支持完整回执与未生效确认')
  if(context.info.guarded){
    need(status.state_receipts===1&&Array.isArray(status.exclusive_targets),'网关不支持独占资源核实')
    if(context.plan.steps.some(s=>s.failureOf))
      need(status.failure_probe_receipts===1,'网关不支持复用失败后的状态回执')
    if(context.plan.steps.some(s=>s.observer||s.state?.identity))
      need(status.observation_receipts===1,'网关不支持独立观测或实例校验')
    for(const b of context.bindings)if(context.plan.steps.find(a=>a.name===b.name)?.state)
      need(status.exclusive_targets.includes(b.target),'没有该节点的宿主独占授权')
  }
  for (const {target} of context.bindings) {
    need(Object.hasOwn(status.nodes,target) && status.nodes[target].has_ssh, '该目标未绑定到当前网关')
  }
  let registered=0
  const requiredAcks=[],guardedSteps=new Set()
  const receipt = (r,item,{raw=false}={})=>{
    // Incomplete output can make a pre-existing resource appear absent.
    if(raw || context.info.semantic) {
      need(Number.isInteger(r.exit_code) && r.exit_code>=0 && r.exit_code<=255 &&
        r.success===(r.exit_code===0) && r.timed_out===false && r.blocked===false &&
        !r.error && !r.aborted && !r.stdout_truncated && !r.stderr_truncated &&
        typeof r.stdout==='string' && typeof r.stderr==='string','命令或回执无效')
    }
    need((raw || (r.success && r.exit_code===0)) && !r.blocked && !r.timed_out &&
      r.command_id && r.target===item.target && r.command===item.command, '命令或回执无效')
    return r
  }
  const transport = {
    precisionReplay,
    async arm(commands) {
      const res = await gateway('/register-cleanup',{items:commands.slice().reverse()})
      need(res.ok && res.phase==='armed' && res.added===commands.length && res.count===commands.length,'登记恢复动作失败')
      registered=commands.length
    },
    async send(item,options) {
      const body=context.info.guarded||context.info.migration&&!precisionReplay?{...item,effect:'query'}:item
      // Only an isolated, host-owned playback may report a native exit step.
      // It still runs as the worker, never as a privileged journal recovery.
      const native=precisionReplay&&context.info.sourceCleanup&&options?.phase==='cleanup'
      return receipt(await gateway('/exec',native?{...body,source_phase:'cleanup'}:body),item,options)
    },
    async write(item,undo,options) {
      const extra=options?.failureProbe?{failure_probe:true}:{}
      const r=await gateway('/exec-with-cleanup',{...item,undo,expected_count:registered,...extra})
      if(undo.guard){
        need(r.cleanup_count===registered+1&&!r.cleanup_skipped,'缺少持久化变更记录')
        guardedSteps.add(registered)
        if(undo.ack?.mode!=='ignore')requiredAcks.push(registered)
        registered++
        if(options?.failureProbe&&r.exit_code>0){
          // Only a complete, matching observation may be replayed to the
          // failed worker. The journal alone decides whether to undo.
          need(['before','owned','foreign','unknown'].includes(r.state)&&r.failure_probe,'缺少完整写后核实，已停止后续操作')
          receipt(r.failure_probe,{target:item.target,command:undo.guard.probe})
          need(!r.failure_probe.stderr.trim(),'写后核实含诊断信息')
          need(r.failure_probe.command_id!==r.command_id,'写后核实与写操作回执重复')
        }else need(r.state==='owned'||r.state==='before'&&r.exit_code!==0,'写后状态不明或不符，已停止后续操作')
        return receipt(r,item,options)
      }
      const skipped=confirmedRefusal(r,undo.skipOnExit)
      need((r.cleanup_skipped===true)===skipped,'未生效退出码与恢复登记不匹配')
      if(!skipped){
        if (undo.ack && undo.ack.mode!=='ignore') requiredAcks.push(registered)
        registered++
      }
      need(r.cleanup_count===registered,'本次恢复动作登记未确认')
      return receipt(r,item,options)
    },
    async cleanup() {
      try {
      const r = await gateway('/run-cleanups',{})
      need(r.ok && r.status==='ok' && Array.isArray(r.steps) && r.steps.length>=registered &&
        r.steps.every(s=>s.ok) && (!guardedSteps.size || r.steps.length===registered&&
          [...guardedSteps].every(i=>r.steps.at(-1-i).guarded===true)) &&
        requiredAcks.every(i=>r.steps.at(-1-i).ack_matches===true||
          guardedSteps.has(i)&&r.steps.at(-1-i).state==='before'&&
            (r.steps.at(-1-i).skipped===true||r.steps.at(-1-i).reconciled===true)),
        '恢复未完成，请检查网关记录')
      } catch(e){e.outcome='recovery';throw e}
    },
  }
  return execute(context,{transport,signal,onSpawn})
}
