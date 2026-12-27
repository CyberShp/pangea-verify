// The author may locate an entry and construct its inputs. Only the host chooses
// what counts as an externally observable invocation. No business vocabulary here.
import {isDeepStrictEqual as same} from 'node:util'
import {createHash,randomBytes} from 'node:crypto'
import {crossEntries,differenceLocation,processException} from './precision-equivalence.js'
import {validReply} from './precision-reply.js'
import {validateHandoff,validateProcess,verifyReturnedEffects,verifyEntryFailures} from './precision-evidence.js'
const need=(ok,reason)=>{if(!ok)throw Error('External evidence: '+reason)}
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex')
const nonce=()=>randomBytes(6).toString('hex')
export const proofGuide=[
  'For original constructors that create empty project-local directories or empty files, process:true can use workspace:"private" inside boundary in both probe and review. It preserves original initialization in a fresh private clone each run. Raw data writes, modification of existing files, and writes from the business method remain unsupported. This is only proof for inert transcripts.',
  'If the original raises a project-defined exception, use boundary.errors to classify the exact native exception class, by full dotted path or simple class name. Probe non-zero status and malformed output separately. Do not give one class conflicting meanings. Never label missing dependency, setup, or capture errors as a business rejection.',
  'HOST EXTERNAL EVIDENCE PROTOCOL. Prefer process:true for any local CLI including wrapped functions. You select the public entry, not an internal transport to replace. The host automatically captures subprocess.Popen beneath all project wrappers with no real device, no external executable, an isolated PATH with discovery shims, native return types and original conditional branches.',
  'Set entry "pkg.mod.Client.operation", boundary {"process":true,"entryModule":"pkg.mod","init":{},"invoke":{"kwargs":{"name":{"$path":["$request","name"]}}},"target":["$topo","hosts",0,"id"]}. Use the actual Topo path to the execution host. For a module function omit init. For a src layout use root:"src" and normal import names without src. For a package use entryModule:"pkg". Set invoke:{} for no args. init/invoke use args, kwargs, JSON literals for constant initialization and $path, $request, $topo for variable data. No path, module, command, reply, callback or mock adapter in a process binding. Use the current environment by default. Never suppress real lookups with source patches.',
  'For an existing public singleton use entry "pkg.shared.operation" with entryModule:"pkg", omit init. Configure that same instance with optional boundary.prepare, a local Python source string e.g. "api.shared.configure(topo[\'region\'])". api is the entry module, topo and request are data. Use only original initialization, without any process calls or result handling. Invoke the actual operation with invoke, use lifecycle on the same object as needed.',
  'For a native factory use entry "pkg.Client.operation" and entryModule:"pkg", omit init and set prepare to e.g. "from common.factory import build\\nclient = build(topo[\'region\'])\\nctx = api.Context(request[\'id\'])". client must be the exact declared project type. Pass a project context object by identity through invoke:{"args":[{"$prepared":"ctx"}]}. prepare allows project imports, local variables, literals, indexing, conditionals and project calls. No builtins, special methods, property writes, stubs or external commands. Executable prechecks belong in the native entry or lifecycle, never in prepare.',
  'When a command passes explicit locale settings, keep the program and its arguments and the exact env prefix shown in calls (e.g. argv:["env","LANG=C","program","flag"]). Only LANG, LC_ALL, LC_CTYPE and LC_MESSAGES with a portable locale setting can be preserved. Do not invent environment settings or omit controls.',
  'For project context arguments use original classes already visible in the entry module: {"process":true,"entryModule":"pkg.client","target":["$topo","host"],"init":{"args":[{"$new":"Options","kwargs":{"endpoint":{"$new":"types.Endpoint","args":[{"$path":["$topo","host"]}]}}}]},"invoke":{"args":[{"$path":["$request","item"]}]}}. types here must be an already imported project module. No external classes, import strings, expression evaluation, mock objects, method calls or process-launching option constructors. Maximum 16 nested project objects per entry with JSON depth 10.',
  'Send probe with synthetic replies first to see the actual complete argv, return value and outcome, then migrate. Use final argv templates including the tool. CalledProcessError normally maps to transport, use errors:{"OriginalException":"condition"} etc for source-specific exceptions (condition, transport, parse, recovery). Include nonzero status in a rejection sample. Use default act() for raise-on-nonzero and raw:true only if matching original status handling. Keep dynamic names constrained to non-option id parameters.',
  'For an existing entry with except/finally specify cleanupFrames:["exact_cleanup_helper"] relative to its owner for the actual release helper only. Keep any failure-only observation in the worker phase. When asked for a temporary change, if no single combined API exists you can COMPOSE native operations: entry is acquisition, the ordinary invoke calls it. Add boundary.lifecycle:{"use":[{"method":"work","invoke":{...}}],"cleanup":[{"method":"release","invoke":{...}}]}. Methods on the SAME instance/module. Explicitly supply each invoke. On successful acquisition run use in order, return last result, always call cleanup in reverse registration order. Retain source transitions and use actions/undo for fixed recovery. The migration authority separately permits explicit source cleanup in strictly isolated flows. Use a separate observer entry and own process boundary WITHOUT lifecycle for missing earlier reads. The host checks each component. State that this is a composition in the guide.',
  'When acquisition returns the resource, add lifecycle:{"receiver":"result","use":[{"method":"inspect","invoke":{}}],"cleanup":[{"method":"release","invoke":{}}]}. Methods must belong to that actual returned project object. If it returns a native context manager use lifecycle:{"receiver":"context","use":[{"method":"inspect","invoke":{}}]} instead. The host calls __enter__, uses the object it returns, and invokes the original __exit__ with actual exceptions. If __enter__ itself probes and releases on failure, use boundary.cleanupFrames:["release"] for its actual release method on this context object. Never name special methods in the binding, add manual cleanup to context mode, assume exception suppression, or use a different instance. A use step {"property":"summary.count"} runs the original @property getter summary on this receiver and selects the public data field count (dictionary key or stored field, no other getter). Use {"property":"value"} to return the getter result itself. For ordinary guarded or fixed-undo operations these modes require one paired acquisition change (entry or __enter__), read-only use and exactly one paired release command. When the returned object has further writes or the release itself contains conditional or multiple calls, set boundary.lifecycle.release:"source" (only a marker for the source evidence; still run the real native release). This is for isolated replay only. Retain the original lifecycle and all failure paths.',
  'Callback proof covers only the public caller-to-transport handoff. Use the complete target string from topology and account for every argument exactly once. Never omit a separate program/tool, slice an argv, reorder tokens, split a string, or ignore extra control parameters. Given send(host, program, argv, stdin=data), use target:["args",0], command:{parts:[["args",1],["args",2]],join:"shell"}, stdin:["kwargs","stdin"]. Keep a complete command string or argv in one selector if it is already one argument. Use process:true when a real provider is available.',
  'Public transport callbacks explicitly accepted by the original entry use callback:true and $wire. This attests that callback boundary only. Other project-defined helper interceptions are for investigation, never executable proof. Do not mark intermediate wrappers as transport. No unsupported target access. When a process runs but later parsing fails, use the original capture diagnostic to improve the synthetic inputs. Provide samples for successful calls and a real failure case.'
].join('\n')

export const blindGuide=[
  'You are a separate challenge author. No candidate, internal boundary, classifications or sample outputs are provided. Read the actual entry, imports, tests, cleanup and I/O. Lock your own original call binding and construct an unseen positive sample plus at least one negative or edge challenge from the source. Never copy the example IDs from the source.',
  proofGuide,
  'Trace the public operation and every import or re-export to the actual transport. Preserve the real initialization, exception handlers and cleanup. Use the public business call with the full scenario behavior, never a partial helper just because it runs a command.',
  'Include boundary (complete invocation, independent of author), terminal (subprocess.Popen for process:true or full entry plus .callback), entry, sample:{request,replies}, challenges:[{request,replies,reason}], selectors, safety, risks, effects, effectEvidence. For effects, classify the role of each non-cleanup call in YOUR successful sample IN ORDER, even when repeated. Use query for reading, task for a one-shot call without a lasting change, change for a state transition, unknown only when even the source role is unclear. Do NOT classify all calls as unknown merely because a tool manual or real hardware is missing. Record unverified external side effects as safety.completeEffects:false with executionLimits. For each alternate successful path provide another challenge with effects:[...] for that specific input. Cover all source action variants and cite their roles. Exclude the native cleanup phase and supplementary observations. Cite control flow in effectEvidence. Original results and commands for comparison will be measured from your inputs, not supplied by you.',
  'Include a separate negative challenge exercising each source-specific exception handler, including a cleanup reachable only when a business call raises. Include effects in each challenge for every non-cleanup call, in order. Try both outcomes of a conditional cleanup. Do not omit a failed operation merely because a successful sample has no cleanup.',
  'If an exceptional branch performs queries not seen in normal calls, include both positive and negative ownership outcomes for it in challenges. Supply challenges[j].effects for all non-cleanup calls on each such challenge, in trace order. Keep request and replies identical except the observation in each pair. Use a distinct task-specific instance identifier carried by the original write for each independent pair, never a static status value or a state label. If the source cannot prove task ownership, record an executionLimit.',
  'Review the supported request domain: scalar id parameters cannot start with a dash, change option roles, contain shell syntax or be empty. The host only authorizes an externally exclusive environment. Do not assume exclusive access proves what a command does. Discover supplementary observations independently when an earlier read is missing, and supply extraObservations for the SUCCESS sample, never include them in business replies. Use complete raw strings including newlines. Do not state there is no evidence before searching the whole project. Do not generate a revised candidate.'
].join('\n')

export function validateExternal(samples,sourceRoot,recordOnly=false){
  for(const s of samples){
    need(Array.isArray(s.calls)&&Array.isArray(s.replies)&&s.calls.length===s.replies.length,
      'reply count does not match original calls')
    if(recordOnly)need(s._binding?.process===true&&!s._binding.callback,'Data-only records need an actual process boundary')
    if(s._binding?.callback===true)validateHandoff(s)
    else validateProcess(s,sourceRoot,recordOnly)
  }
}

// Also run the public entry without the proposed internal stub. Agreement
// between two humans or two agents cannot override missing external evidence.
export async function rejectInnerBoundary({vectors,analysis,root,capture}){
  let independent
  try {
    independent=await capture(vectors.map(x=>({...x,_wire:true})),analysis,root)
  }catch(e){
    throw Error('External evidence: cannot confirm a process through this internal binding. Use boundary.process:true or an actual callback. '+e.message.slice(-480))
  }
  const first=independent.samples.find(s=>s.wire?.events?.length)
  need(first,'no observed external invocation beyond the proposed wrapper')
  throw Error('External evidence: internal interception cannot prove a final command. Observed '+JSON.stringify(first.calls).slice(0,800)+'. Bind the public entry with process:true, not its helper.')
}

const signature=s=>({calls:s.calls,phases:s.phases,result:s.result,outcome:s.outcome,
  workspace:s.wire?.workspace,initialization:s.wire?.setup?.calls,receiverSource:s.wire?.receiverSource,
  constructors:s.wire?.constructors,stages:s.wire?.stages?.map(({nativeCalls,...stage})=>stage),exitException:s.wire?.exitException,
  exception:processException(s.wire),
  handoff:s.handoff?.events.map(e=>[e.args,e.kwargs,e.types,e.phase,e.sites]),
  argv:s.wire?.events.map(e=>[e.portableArgv,e.stdin,e.phase,e.stdio,e.cwdResolved,e.cwdExplicit,e.checked,e.invocation,e.invocationIndex,e.sites])})
export async function certifyExternal({analysis,reference,capture,audit,plan}){
  const b=reference.samples[0]._binding
  need(b.process===true||b.callback===true,'unverified terminal')
  if (b.lifecycle?.release==='source') need(plan?.steps?.some(s=>s.phase==='cleanup'),
    'source-managed release requires an isolated cleanup flow')
  const again=await capture(reference.samples.map(s=>({id:s.id,request:s.request,topo:s.topo,
    replies:s.replies,_binding:b,...(b.process?{_wire:{variant:nonce()}}:{})})),analysis)
  need(again.samples.length===reference.samples.length,'incomplete second capture')
  validateExternal(reference.samples,undefined,plan?.channel==='transcript')
  validateExternal(again.samples,undefined,plan?.channel==='transcript')
  const effects=[]
  for(const [i,x] of again.samples.entries()){
    const sample=reference.samples[i]
    if(['result','context'].includes(b.lifecycle?.receiver)&&x.outcome==='ok'){
      need(plan?.flow,'returned resources require a guarded flow')
      const {observedSteps}=await import('./precision-quality.js')
      effects.push(verifyReturnedEffects(x,await observedSteps(plan,x)))
    }
    need(x.id===sample.id&&same(x.files,sample.files)&&same(x.wire?.setup,sample.wire?.setup)&&
      same(signature(x),signature(sample)),'independent execution changed on '+sample.id)
    if(b.process)need(x.wire.path!==sample.wire.path,'second capture used the same search path')
  }
  const count=again.samples.reduce((n,s)=>n+s.calls.length,0)
  const failureQueries=verifyEntryFailures(again.samples,effects,plan)
  need(count>0,'no observed operations')
  audit.external={channel:b.process?'process':'callback',count,entry:analysis.entry,
    ...(effects.length?{lifecycleEffects:effects}:{}),
    ...(failureQueries.length?{failureQueries}:{}),
    assurance:b.process?'os-process-attempt':'callback-handoff',deviceVerified:false,executedExternally:false,
    witnesses:again.samples.map(s=>({id:s.id,hash:hash(signature(s)),calls:s.calls,...(b.process?{wire:s.wire}:{handoff:s.handoff})})),
    ...(b.lifecycle?{composition:{acquire:analysis.entry,receiver:b.lifecycle.receiver??'owner',
      use:b.lifecycle.use.map(s=>s.method||s.property),cleanup:b.lifecycle.receiver==='context'?['__exit__']:b.lifecycle.cleanup.map(s=>s.method)}}:{})}
  return count
}

function validateSample(sample){
  need(sample?.request&&typeof sample.request==='object'&&!Array.isArray(sample.request)&&
    Array.isArray(sample.replies)&&sample.replies.length<=120&&sample.replies.every(validReply),'invalid independent challenge')
}
// Scope this preflight strictly to the independent author's source invocation.
// No candidate, training inputs, expected role or diff is available here.
export async function preflightReview(answer, {capture, origin, topo}) {
  need(Array.isArray(answer.challenges)&&answer.challenges.length>=1&&answer.challenges.length<=8,'Supply 1-8 independent challenges')
  need(answer.terminal===origin.boundary,'Terminal differs from your own invocation')
  const rows=[answer.sample,...answer.challenges]
  const probes=rows.map((s,i)=>{
    validateSample(s)
    if (i) need(typeof s.reason==='string' && s.reason.trim().length>=6,'Missing challenge rationale')
    return {id:'review-check-'+i,topo,request:s.request,replies:s.replies,_binding:answer.boundary}
  })
  const {samples}=await capture(probes,origin)
  need(samples.length===rows.length,'Original review inputs incomplete')
  need(samples[0].outcome==='ok'&&samples[0].calls.length>0,
    'Your original success vector failed: '+JSON.stringify({outcome:samples[0].outcome,
      exception:samples[0].wire?.exception,calls:samples[0].calls}).slice(0,480))
  for (const [i,s] of samples.entries()) {
    const labels=i===0?answer.effects:rows[i].effects
    if (labels===undefined) continue
    const count=s.calls.filter((_,j)=>s.phases?.[j]!=='cleanup').length
    need(Array.isArray(labels)&&labels.length===count&&labels.every(x=>['query','task','change','unknown'].includes(x)),
      'Your own original input '+i+' needs '+count+' source roles, excluding cleanup')
  }
  return samples.map(s=>({id:s.id,count:s.calls.length,outcome:s.outcome,digest:hash(signature(s))}))
}

export async function counterexamples({answer,capture,analysis,reference,audit,trial,compare,plan}){
  need(Array.isArray(answer.challenges)&&answer.challenges.length>0&&answer.challenges.length<=8,'supply one to eight challenges')
  need(!reference.samples.some(s=>same(s.request,trial.request)&&same(s.replies,trial.replies)),'reused training input')
  const vectors=[answer.sample,...answer.challenges].map((s,i)=>{
    validateSample(s)
    if(i)need(typeof s.reason==='string'&&s.reason.trim().length>=6,'missing challenge rationale')
    return {id:'challenge-'+i,topo:trial.topo,request:s.request,replies:s.replies,_binding:answer.boundary}
  })
  const alternate=audit.blind?.alternate
  const {rechecked,original,peerTraining}=alternate?
    await crossEntries({capture,analysis,reference,alternate,answer,vectors,trial,audit,signature,validateExternal:s=>validateExternal(s,undefined,plan?.channel==='transcript')}):
    {rechecked:await capture(vectors,analysis),
      original:await capture(vectors.map(s=>({...s,_binding:reference.samples[0]._binding})),analysis)}
  const effects=audit.external?.lifecycleEffects??[]
  const failureQueries=verifyEntryFailures(original.samples,effects,plan)
  let peerEffects=effects
  if(peerTraining&&effects.length){
    // Do not splice or discard wrapper frames when proving a failed
    // __enter__. Rebuild this entry's witnesses from its own good runs.
    const {observedSteps}=await import('./precision-quality.js')
    peerEffects=[]
    for(const s of peerTraining)if(s.outcome==='ok'){
      peerEffects.push(verifyReturnedEffects(s,await observedSteps(plan,s)))
    }
  }
  failureQueries.push(...verifyEntryFailures(rechecked.samples,peerEffects,plan))
  if(failureQueries.length){
    need(audit.external,'missing failure certification')
    audit.external.failureQueries=[...new Set([...(audit.external.failureQueries??[]),...failureQueries])]
  }
  need(rechecked.samples.length===vectors.length&&original.samples.length===vectors.length,'missing challenge results')
  audit.challenges={lock:hash(answer),independent:rechecked.samples,original:original.samples}
  const seen=reference.samples.map(s=>[s.request,s.replies])
  for(const [i,s] of rechecked.samples.entries()){
    if(!alternate){
      const independent=signature(s),primary=signature(original.samples[i])
      if(!same(independent,primary))need(false,'independent source invocations disagree on '+s.id+
        differenceLocation(independent,primary))
    }
    need(Object.entries(s.files).every(([file,d])=>(alternate??analysis).files[file]===d),'unverified dependency in challenge')
    need(i||same(signature(original.samples[i]),signature(trial)),'unrepeatable review input')
    const k=[s.request,s.replies]
    need(!seen.some(other=>same(other,k)),'independent challenge duplicates another input')
    seen.push(k)
  }
  // Negative calls may end before registering cleanup. The verifier must prove
  // the simulated unchanged branch using its actual baseline.
  for(const s of original.samples.slice(1)){
    const result=await compare(plan,analysis,{...reference,samples:[trial,s]}, {partial:s.outcome==='ok'})
    need(result.every(t=>!t.differences.length),'unmatched challenge behavior')
  }
  return vectors.length-1
}

