import { createHash } from 'node:crypto'
import {localReader} from './precision-transcript.js'
import {pythonAvailability} from './precision-worker.js'
import { inspectOperation, runOperation } from './precise-runtime.js'
import { checkAck } from './precision-ack.js'
import { receive, validReply, wire } from './precision-reply.js'
import { classifyGuard } from './precision-state.js'

const sha = value => createHash('sha256').update(JSON.stringify(value)).digest('hex')
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value)
function requireValue(value, message) {
  if (!value) throw new Error(message)
}

// Only a bounded snapshot of path labels may leave the simulator. Consumers
// cannot open them or invoke a setup action.
function recording(plan, info) {
  if (!info.recordOnly) return {}
  return {recordOnly:true,...(plan.workspace?{workspace:structuredClone(plan.workspace)}:{})}
}

// Describe only input data. The script, expert fixtures, stored outputs, host
// credentials and runnable functions do not belong in a renderer request.
export function describeRehearsal(plan) {
  const info = inspectOperation(plan)
  const fields = info.inputPaths.map((path,i) => {
    const name = info.inputs[i]
    const {type,values,min,max} = plan.steps.find(s => s.params?.[name])?.params[name] || {}
    const target = plan.steps.some(s => s.target === name || JSON.stringify(s.target) === JSON.stringify(path))
    return { name, path, target, ...(type ? {type,values,min,max} : {}) }
  })
  return { digest: info.digest, deployment: plan.deployment, fields, python: !!info.python,
    runtime: info.python ? pythonAvailability() : {available:true},
    mode: 'isolated', ...recording(plan,info), guarded: !!info.guarded, replayOnly: !!info.replayOnly }
}

// Reconstruct from the beginning on each turn, entirely in memory. A tab
// waiting on a human owns no child, remote connection, journal or device lock.
// A reply can only accompany the exact prompt and prefix which produced it.
// This consistency token grants no authority and authenticates no real effect.
export async function rehearseOperation(plan, {topo, request, answers = [], signal}) {
  const info = inspectOperation(plan)
  requireValue(object(topo) && object(request), '请填写 Topo 和业务参数对象')
  requireValue(Array.isArray(answers) && answers.length <= 256 &&
    answers.every(a => object(a) && Object.keys(a).length === 2 && typeof a.token === 'string' && validReply(a.reply)) &&
    Buffer.byteLength(JSON.stringify({topo,request,answers})) <= 768 * 1024, '模拟回显格式错误或超过容量')
  signal?.throwIfAborted()
  let chain = sha([info.digest, topo, request])
  let pending, mismatch, failure, action, rejected, unsafe
  const trace = [], undoStack = [], replies = []
  const context = {mode:'isolated',digest:info.digest,...recording(plan,info),trace}
  const stop = new Error('等待下一条模拟回显')
  const step = (item, phase, name) => {
    signal?.throwIfAborted()
    if (pending || mismatch) throw stop
    const index = trace.length
    requireValue(index < 256, '复演已达到最大 256 条命令')
    const prompt = {index,phase,target:item.target,command:item.command,...(info.recordOnly?{process:item.process}:{}),...(name ? {name} : {})}
    const token = sha([chain,prompt])
    if (index === answers.length) {
      pending = {...prompt,token}
      throw stop
    }
    const entry = answers[index]
    if (entry.token !== token) {
      mismatch = true
      throw stop
    }
    const reply = wire(entry.reply)
    chain = sha([token,reply])
    replies.push(reply)
    trace.push({...prompt,exit_code:reply.exit_code})
    return reply
  }
  const transport = {
    simulated:true,
    record: name => { action = name },
    arm: async list => { undoStack.unshift(...list) },
    send: async (item,options,undo) => {
      const phase = options?.phase==='cleanup' ? 'cleanup' : options?.failureRead ? 'observe' :
        undo || plan.steps.some(s=>s.name===action && s.effect==='change') ? 'change' : 'send'
      const reply = step(item,phase,action)
      if (options?.failureRead) {
        requireValue(rejected && rejected === undoStack[0], '失败观察没有对应的变更')
        const guard = rejected.guard
        const watches = guard.watch.map(w => Object.hasOwn(w,'expectBefore') ? wire(w.expectBefore) :
          replies[trace.slice(0,-2).findLastIndex(row => row.target === rejected.target && row.command === w.command)])
        const state = await classifyGuard(guard,reply,watches)
        trace.at(-1).observed = state
        if (state !== 'owned') undoStack.shift()
        if (!['before','owned'].includes(state)) unsafe = true
        rejected = undefined
      }
      if (options?.failureProbe && reply.exit_code !== 0) rejected = undo
      return receive(reply,options,undo,() => {
        undoStack.shift()
        trace.at(-1).skipped = true
      })
    },
    write: async (item,undo,options) => {
      undoStack.unshift(undo)
      return transport.send(item,options,undo)
    },
    cleanup: async () => {
      if (pending || mismatch) return
      if (unsafe || rejected) throw Object.assign(Error('观察结果无法确认归属，已暂停模拟恢复'), {outcome:'unresolved'})
      let failed = false
      for (const undo of undoStack) {
        const reply = step(undo,'cleanup')
        const accepted = reply.exit_code === 0 && checkAck(undo.ack,reply.stdout)
        trace.at(-1).accepted = accepted
        if (!accepted) failed = true
      }
      if (failed) throw Object.assign(Error('模拟恢复回显未通过核对'),{outcome:'recovery'})
    },
  }
  let data
  try {
    const reader=info.recordOnly?localReader({onFrame:transport.send,onAction:transport.record}):transport
    data = await runOperation(plan, {topo, request, signal, transport:reader})
  } catch (error) {
    failure = error
  }
  signal?.throwIfAborted()
  requireValue(!mismatch && trace.length === answers.length,'输入、版本或命令顺序已变化，请清空回显后重新开始')
  if (pending) return {...context, status:'waiting', pending}
  if (failure) return {...context, status:'failed', outcome:failure.outcome || 'invalid',
    message:String(failure.message).slice(0,320)}
  return {...context, status:'completed', result:data.result}
}

// One JSON request via stdin. Never resolve paths or load gateway configuration.
// The approval digest is a consistency check, not a device authorization.
export async function rehearsalCommand(stream){
  let length=0
  const parts=[]
  for await(const part of stream){
    length+=part.length
    requireValue(length<=1024*1024,'复演输入不能超过 1 MiB')
    parts.push(part)
  }
  let data
  try{data=JSON.parse(new TextDecoder('utf8',{fatal:true}).decode(Buffer.concat(parts)))}
  catch{throw Error('请通过标准输入提供一份完整的 UTF-8 JSON 复演请求')}
  requireValue(object(data)&&Object.keys(data).every(k=>['operation','approve','topo','request','answers'].includes(k))&&
    object(data.operation),'复演只接收操作、摘要、拓扑、请求和模拟回显')
  const info=inspectOperation(data.operation)
  requireValue(info.migration&&info.digest===data.approve,'只接受已核对摘要的迁移包')
  return rehearseOperation(data.operation,data)
}
