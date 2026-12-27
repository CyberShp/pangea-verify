import { execFile } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { isDeepStrictEqual } from 'node:util'
import { differentialReader, originalFrame, setupRecord } from './precision-transcript.js'
import { inspectOperation, runOperation } from './precise-runtime.js'
import { receive, wire } from './precision-reply.js'
import { classifyGuard, expectedInstance } from './precision-state.js'
import { checkAck } from './precision-ack.js'
import { precisionEnvironment } from './precision-environment.js'
import { orchestratePrecision } from './precision-agent.js'

function need(ok, message) { if (!ok) throw new Error(message) }
export function extract(options, signal, tool, args = []) {
  return new Promise((resolve,reject)=>{
    const python = process.env.PANGEA_PYTHON || (process.platform==='win32'?'python':'python3')
    const env = Object.fromEntries(Object.entries(process.env).filter(([key])=>
      /^(path|systemroot|windir|temp|tmp|tmpdir|lang|lc_all)$/i.test(key)))
    const child = execFile(python,['-I','-S','-B','-X','utf8',tool,...args],
      {env,windowsHide:true, timeout:30000, maxBuffer:2*1024*1024, signal},(error,out,err)=>{
        if (error) return reject(new Error(err.trim()||error.message))
        try { resolve(JSON.parse(out)) } catch { reject(new Error('学习器未返回有效结果')) }
      })
    child.stdin.on('error',()=>{})
    child.stdin.end(JSON.stringify(options))
  })
}

// Replay the same responses through the portable builders and parsers. The
// reference comes from a separately captured original execution, not this IR.
export async function compareOperation(plan, analysis, validation, {partial=false,unchanged,mutate}={}) {
  need(validation.entry===analysis.entry && validation.boundary===analysis.boundary,'对照入口或发送边界不同')
  need(Array.isArray(validation.samples) && validation.samples.length<=200,'原脚本对照格式错误')
  if(unchanged)need(partial&&validation.samples.length===1,'未生效实验须逐笔执行')
  const results = []
  for (const sample of validation.samples) {
    need(sample.topo.deployment===plan.deployment,'原脚本对照部署形态不同')
    // A rejected precheck may never import a lazy backend. Require both
    // endpoints every time and verify every dependency actually loaded.
    const required=analysis.agent?.required || Object.keys(analysis.files)
    const loaded=analysis.agent ? Object.keys(sample.files||{}) : []
    for (const name of new Set([...required,...loaded])) {
      need(Object.hasOwn(analysis.files,name) && sample.files?.[name]===analysis.files[name],'原工程依赖已改变，请重新采集对照 '+name)
    }
    let cleanup = [], suppressed, outcome = 'ok', result = null, diagnostic, observationExperiment
    const calls = [], phases = [], actions=[], frames=[]
    let rejected, failureRead
    const transport = {
      simulated:true,
      record:name=>actions.push(name),
      arm: async items => {cleanup = [...items,...cleanup]},
      send: async (item,options,undo) => {
        calls.push(item)
        phases.push(options?.phase==='cleanup'?'cleanup':'worker')
        if(options?.failureRead){
          // Use the actual query reply captured in the rejected source
          // call. Neither the candidate nor a caller-supplied expectation
          // can release an undo. Unknown state is never ownership evidence.
          const {at,undo:pending}=rejected
          const {guard,target,command}=pending
          const index=calls.length-1
          need(index===at+1&&cleanup[0]===pending&&item.target===target&&item.command===guard.probe,
            '异常观察与待恢复动作不匹配')
          const watch=guard.watch.map(w=>Object.hasOwn(w,'expectBefore')?wire(w.expectBefore):
            wire(sample.replies[calls.slice(0,at).findLastIndex(c=>c.target===target&&c.command===w.command)]))
          const state=await classifyGuard(guard,wire(sample.replies[index]),watch)
          failureRead={at,index,state,instance:expectedInstance(guard),actions:[...actions],undo:{target,command}}
          if(state!=='owned'){
            cleanup.shift()
            suppressed=at
          }
        }
        return receive(sample.replies[calls.length-1],options,undo,()=>cleanup.shift())
      },
      write: async (item,undo,options)=>{
        // The original can reject its very first operation before it has a
        // cleanup to execute. Model the no-effect scenario on the *simulated*
        // channel only. Never infer unchanged real state from a refusal. A
        // real gateway always observes before, after and before any undo.
        const guard=undo.guard
        if(options?.failureProbe&&wire(sample.replies[calls.length]).exit_code!==0){
          // Do not let the legacy unchanged fallback stand in for the
          // independently observed outcome of this failed write.
          rejected={at:calls.length,undo}
          cleanup.unshift(undo)
          return transport.send(item,options,undo)
        }
        if(!partial&&!unchanged&&guard?.extra&&
          ['transport','condition','parse'].includes(sample.outcome)&&
          isDeepStrictEqual(sample.calls,[...calls,item,...cleanup.map(({target,command})=>({target,command}))])){
          const watched=guard.watch.map(w=>Object.hasOwn(w,'expectBefore')?wire(w.expectBefore):
            wire(sample.replies[calls.findLastIndex(c=>c.target===item.target&&c.command===w.command)]))
          need(await classifyGuard(guard,wire(guard.expectBefore),watched)==='before','补充观察无法验证未生效分支')
          observationExperiment={at:calls.length,channel:'simulated',state:'before',probe:guard.probe}
          suppressed=calls.length
          return transport.send(item,options)
        }
        if(unchanged?.at===calls.length){
          need(item.target===unchanged.target&&item.command===unchanged.command&&
            isDeepStrictEqual(undo.guard,unchanged.guard)&&
            await classifyGuard(undo.guard,unchanged.observation,unchanged.watched)==='before',
          '未生效实验缺少绑定的观察证据')
          suppressed=calls.length
          return transport.send(item,options)
        }
        cleanup.unshift(undo)
        return transport.send(item,options,undo)
      },
      cleanup: async () => {
        let rejected=false
        for(const {ack,target,command} of cleanup){
          calls.push({target,command})
          phases.push('cleanup')
          const reply=wire(sample.replies[calls.length-1])
          if(reply.exit_code!==0 || !checkAck(ack,reply.stdout))rejected=true
        }
        if(rejected)throw Object.assign(Error('恢复回显拒绝'),{outcome:plan.steps.some(s=>s.effect)?'recovery':'condition'})
      },
    }
    const reader=differentialReader(plan,transport,frames)
    try { result = (await runOperation(plan,{topo:sample.topo,request:sample.request,transport:reader})).result }
    catch (err) { outcome = err.outcome || 'invalid'; diagnostic=String(err.message).slice(0,180) }
    if(mutate){
      const adjusted=mutate({calls,phases,result,outcome,...(plan.channel==='transcript'?{frames}:{})})
      if(adjusted&&Object.hasOwn(adjusted,'result'))result=adjusted.result
      if(adjusted&&Object.hasOwn(adjusted,'outcome'))outcome=adjusted.outcome
    }
    const differences = []
    if(!isDeepStrictEqual(plan.workspace,setupRecord(sample)))differences.push('workspace')
    if(plan.channel==='transcript'){
      const expected=sample.wire?.events?.map(event=>originalFrame(sample.wire,event))
      if(!isDeepStrictEqual(frames,expected))differences.push('process/argv/cwd/streams')
    }
    if (rejected&&!failureRead) differences.push('failure-probe')
    if (sample.phases && !isDeepStrictEqual(phases,sample.phases)) differences.push('phase')
    if (!isDeepStrictEqual(calls,sample.calls)) differences.push('target/command/order')
    if (outcome!==sample.outcome) differences.push('outcome')
    if (!isDeepStrictEqual(result,sample.result)) differences.push('result')
    const recovery=cleanup.length
    results.push({recovery,...(plan.channel==='transcript'?{frames}:{}),...(failureRead?{failureRead}:{}),...(suppressed!==undefined?{suppressed}:{}),...(observationExperiment?{observationExperiment}:{}),
      diagnostic,id:sample.id,outcome,calls,result,differences,armed:cleanup.length>0})
  }
  const failed = results.filter(r=>r.differences.length)
  if (failed.length) {
    const first=failed[0]
    const expected=validation.samples[results.indexOf(first)]
    const mismatch=expected.calls.findIndex((x,i)=>!isDeepStrictEqual(x,first.calls[i]))
    const index=mismatch!==-1 ? mismatch : expected.calls.length
    const detail={sample:first.id,diagnostic:first.diagnostic,replies:expected.replies.slice(0,Math.max(1,index+1)).slice(-2),expected:expected.outcome,actual:first.outcome,expectedOutput:expected.result,output:first.result,
      firstDifferentCall:index,original:expected.calls[index],candidate:first.calls[index] || first.calls[expected.calls.length]}
    throw Object.assign(new Error('迁移结果不一致 '+failed.map(r=>r.id+' '+r.differences.join(',')).join('、').slice(0,400)+' '+JSON.stringify(detail).slice(0,740)),{differences:first.differences})
  }
  if(!partial)need(results.some(x=>x.outcome==='ok') && results.some(x=>['condition','parse','transport','recovery'].includes(x.outcome)), '对照必须覆盖成功和拒绝或解析失败')
  return results
}

// Only OpenCode owns semantic decisions on the product path. There is no
// automatic fallback to the old static compiler when the agent fails.
export async function learnPrecision(options, {turn}={}) {
  const env=precisionEnvironment(options)
  try{
    const trusted=options.trustedComparison===true&&!options.validation
    const learned=await orchestratePrecision({...options,prepareEnvironment:trusted?env.prepare:undefined},{
      turn,
      capture:async(vectors,analysis,snapshotRoot)=>env.captured(extract(vectors,options.signal,
        fileURLToPath(new URL('../tools/precision_capture.py',import.meta.url)),
        ['--project',snapshotRoot,'--entry',analysis.entry,'--boundary',analysis.boundary,'--vectors','-',...env.args(snapshotRoot)])),
      compare:compareOperation,
    })
    await env.finish()
    if(trusted)learned.environment=env.report
    return learned
  }finally{await env.close()}
}

export async function writePrecision(folder, learned) {
  const {plan,analysis,results,skill,info} = learned
  await mkdir(folder,{mode:0o700})
  const save = (name,data) => writeFile(path.join(folder,name),data,{flag:'wx',mode:0o600})
  await mkdir(path.join(folder,'validation'),{mode:0o700})
  await save('validation/analysis.json',JSON.stringify(analysis,null,2))
  if(learned.quality) await save('validation/quality.json',JSON.stringify(learned.quality,null,2))
  if(learned.audit) await save('validation/audit.json',JSON.stringify(learned.audit,null,2))
  if (learned.journal) await save('validation/agent.json',JSON.stringify(learned.journal,null,2))
  if (learned.environment) await save('validation/environment.json',JSON.stringify(learned.environment,null,2))
  if (learned.vectors) await save('validation/vectors.json',JSON.stringify(learned.vectors,null,2))
  if (learned.validation) await save('validation/reference.json',JSON.stringify(learned.validation,null,2))
  await save('validation/comparison.json',JSON.stringify({digest:info.digest,results},null,2))
  await mkdir(path.join(folder,'skill/references'),{recursive:true,mode:0o700})
  await save('skill/SKILL.md',skill+'\n')
  await save('skill/references/commands.md',info.lines.join('\n\n')+'\n')
  const permitted=plan.format!=='pangea.precise/1' ? learned.quality?.approved===true && learned.quality.digest===info.digest : results.length>0
  await save(permitted?'skill/operation.json':'validation/uncompared.json',JSON.stringify(plan,null,2))
}

export async function precisionCommand(flags, gateway) {
  const json = async key => JSON.parse(await readFile(flags[key],'utf8'))
  if (flags.operation) {
    const {runGatewayOperation} = await import('./precise-runtime.js')
    const file = await json('operation')
    return runGatewayOperation(file.operation || file,{approve:flags.approve,topo:await json('topo'),request:await json('request'),gateway})
  }
  const learned = await learnPrecision({
    topic:flags.topic,project:path.resolve(flags.project),scripts:flags.scripts,entry:flags.entry,boundary:flags.boundary,
    agentModel:flags.model,journalPath:flags.journal,onProgress:s=>process.stderr.write(s+'\n'),
    topo:await json('topo'),validation:flags.validation?await json('validation'):null,
    trustedComparison:flags['trusted-comparison']==='true',
  })
  await writePrecision(path.resolve(flags.out),learned)
  return {digest:learned.info.digest,inputs:learned.info.inputs,entry:learned.analysis.entry,
    boundary:learned.analysis.boundary,compared:learned.results.length,quality:learned.quality,device_verified:false,warning:learned.vectorWarning}
}
