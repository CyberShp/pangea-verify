// Local qualification only. The authority here is the separately executed
// source and its read-only observations. Never ask the author for test scores.
import {randomBytes,randomUUID} from 'node:crypto'
import {mkdtemp,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {isDeepStrictEqual as same} from 'node:util'
import {classifyGuard,validateGuard,snapshotHash} from './precision-state.js'
import {openJournal,readJournal} from './precision-journal.js'
import {wire} from './precision-reply.js'
import {observerEvidence} from './precision-observer.js'

const requireProof=(ok,why)=>{if(!ok)throw Error('State qualification: '+why)}
const text=(x,min=10)=>typeof x==='string'&&x.trim().length>=min&&x.length<=2048
const noise=()=>randomBytes(8).toString('hex')

export const reviewContract=[
  'Only if stateReview is true: independently inspect parameter roles (including strings switching action modes), all mutations, shared resources, automatic and delayed side effects. Treat the source as correct. risks lists concrete failures to migrate actual behavior (e.g. missing calls or changed parameter roles). Put unknown external tool effects, live ownership and other runtime limits in executionLimits:[string], never guess. Set completeEffects:false for uncertain effects. Set fixedEffects:false for variable roles and rolesPreserved:true only when the same source roles are preserved.',
  'Add safety:{"fixedEffects":true,"rolesPreserved":true,"completeEffects":true,"file":"path/relative/to/project.py","excerpt":"a real short verbatim source fragment","reason":"explain parameter constraints, ownership and side effects"}. Read the file with read. Flag false on unresolved risks.',
  'At and baseline below index actual original business calls, starting at zero in YOUR success sample. Include only original calls in sample.replies and effects. Never fabricate observations in that trace. Read every cited source file with read.',
  'Only if supported by the source, for each write with an earlier business query that is not repeated after the change, add postStates:[{"at":1,"baseline":0,"stdout":"exact expected output of the earlier query after this change","file":"relative source path","excerpt":"verbatim original evidence","reason":"why the transition is known"}]. A matching read after the change suffices.',
  'Only for supplementalReview:true, independently look THROUGHOUT the source and tests for a read-only observation when a write has NO suitable earlier business query. Identify the exact resource, caller, parser, complete pre/post states and paired cleanup. Inspect related functions even if this particular entry never calls them. Report extraObservations:[{"at":0,"command":"concrete observer command for YOUR successful input","before":"exact complete stdout before","after":"exact complete stdout after","file":"source path relative to project","excerpt":"verbatim source containing observer executable and fixed arguments","reason":"source basis for read-only result, identity, absence, effects, and safe release"}]. These are separate gateway reads, never additional business replies or postStates. When one native entry reads multiple times, report the final read as command and all preceding read-only calls on that record as prepare:[{command,before,after?,file,excerpt,reason}], in order. Include after for every changing precursor. Use exact concrete shell rendering including any fixed locale prefix or quoted name. For each such write include separate protected reads as watch:[{command,before,file,excerpt,reason}] on that record if applicable. Use only successful unambiguous observations. If unable to justify presence, absence or ownership even under exclusive host control, report executionLimits and omit unsupported observers. Never guess.',
  'For process:true where a tool name and its arguments are composed across files, the excerpt may instead be a literal fragment from an executed query source file. Still report the exact final command and complete RAW multiline stdout strings, using your concrete request values. The host verifies actual argv and runs the original parser independently.',
  'Only for projectionReview:true, independently report projections:[{at,volatile:["field.path"],file,excerpt,reason}] for mutable scalar telemetry that can be ignored for that write. Use paths in the parsed result including zero-based array indices, e.g. value.0.tick for a list or tuple result. Never discard identity, permissions, ownership, instance, effect, or reference fields. Cite the source showing why ignoring these values is safe.',
  'Only for structuredReview:true, include in safety.reason the source evidence for fixed parameter roles and the dataflow of variable values. Check full argv and stdin, including recovery, extra observations and any path from prior output. Deny interpretation of dynamic data as options, expressions, commands, or scripts.'
].join('\n')

// Evidence must be from a file actually examined by the independent session,
// and byte-identical to what the expert selected. Cited source stays local.
export async function checkReviewer(answer,source,audit,{process=false,migration=false}={}) {
  const read=new Set(audit.reviews.flatMap(r=>r.tools||[]).filter(t=>t.tool==='read'&&t.status==='completed').map(t=>t.file))
  const checked=new Set()
  const proof=async row=>{
    const {file,excerpt,reason}=row||{}
    requireProof(text(reason)&&text(excerpt,6)&&source?.files.has(file)&&read.has(file),
      'cite a file read in this review, a verbatim excerpt (6+ characters) and evidence')
    const key=JSON.stringify([file,excerpt])
    if(checked.has(key))return
    await source.confirm(file)
    let overlap=Buffer.alloc(0)
    const quote=Buffer.from(excerpt)
    for(let offset=0;offset<source.files.get(file);){
      const {data,bytesRead,encoding}=await source.chunk({file,encoding:'base64',offset,length:16384})
      if(!bytesRead)break
      const bytes=Buffer.concat([overlap,Buffer.from(data,encoding)])
      if(bytes.includes(quote)){
        checked.add(key)
        return
      }
      overlap=bytes.subarray(-quote.length)
      offset+=bytesRead
    }
    requireProof(false,'review evidence not found in '+file)
  }
  if(migration){
    const s=answer.safety
    requireProof(typeof s?.fixedEffects==='boolean'&&typeof s?.completeEffects==='boolean'&&
      (s.fixedEffects||s.rolesPreserved===true),'Verify parameter roles against original calls and cite the source')
    requireProof(answer.executionLimits===undefined||Array.isArray(answer.executionLimits)&&
      answer.executionLimits.length<=24&&answer.executionLimits.every(x=>typeof x==='string'&&x.length<=600),
      'Invalid execution limitations')
    audit.transfer={roles:s.fixedEffects?'fixed':'preserved',effects:s.completeEffects?'source-supported':'unknown',
      limits:answer.executionLimits??[]}
  }else requireProof(answer.safety?.fixedEffects===true&&answer.safety.completeEffects===true,
    'unverified parameter modes or indirect and delayed effects')
  await proof(answer.safety)
  const post=answer.postStates??[]
  requireProof(Array.isArray(post)&&post.length<=24&&new Set(post.map(p=>p.at)).size===post.length,'invalid independent postStates')
  for(const row of post){
    requireProof(Number.isInteger(row.at)&&Number.isInteger(row.baseline)&&row.at>row.baseline&&row.baseline>=0&&
      row.at<answer.sample.replies.length&&typeof row.stdout==='string'&&row.stdout.length<=8192,'invalid post-state observation')
    await proof(row)
  }
  const indices=new Set(post.map(row=>row.at))
  const tools=audit.reviews.flatMap(r=>r.tools||[])
  const extra=answer.extraObservations??[]
  requireProof(Array.isArray(extra)&&extra.length<=24,'invalid independent observations')
  const stdout=s=>typeof s==='string'&&s.length<=8192&&!s.includes('\0')
  const atCall=row=>Number.isInteger(row?.at)&&row.at>=0&&row.at<answer.sample.replies.length
  for(const row of extra){
    requireProof(atCall(row)&&!indices.has(row.at)&&stdout(row.before)&&stdout(row.after)&&
      row.before.trim()!==row.after.trim(),'invalid or ambiguous independent observation')
    indices.add(row.at)
    const watch=row.watch??[],prepare=row.prepare??[]
    requireProof(Array.isArray(prepare)&&prepare.length<=6&&prepare.every(q=>q&&
      (!Object.hasOwn(q,'after')||stdout(q.after))),'invalid independent precursor list')
    requireProof(Array.isArray(watch)&&watch.length+prepare.length<=12,'invalid independent watch list')
    const seen=new Set()
    for(const q of [row,...prepare,...watch]){
      requireProof(text(q?.command,1)&&!seen.has(q.command)&&stdout(q.before),'missing or duplicate observer')
      seen.add(q.command)
      await observerEvidence(source,tools,q,{process})
    }
  }
  const projections=answer.projections??[]
  requireProof(Array.isArray(projections)&&projections.length<=24,'invalid independent projection list')
  const projected=new Set()
  for(const row of projections){
    requireProof(atCall(row)&&!projected.has(row.at)&&Array.isArray(row.volatile)&&row.volatile.length&&
      row.volatile.length<=32&&row.volatile.every(v=>text(v,1)),'invalid independent projection')
    projected.add(row.at)
    await proof(row)
  }
}

function baseline(seed,sends,index,command,digest){
  const at=seed.calls.findLastIndex((c,i)=>i<index&&sends[i]?.effect==='query'&&
    c.command===command&&c.target===seed.calls[index].target)
  requireProof(at>=0,'missing same-target observer before #'+index)
  const reply=wire(seed.replies[at])
  requireProof(snapshotHash(reply)===digest,'state baseline does not match the original observation')
  return {at,reply}
}

// Only in the local simulator. An observer is never inserted into the original
// business trajectory. The gateway acquires an actual baseline before a live
// write. Here the locked proposal must additionally match the separate review.
function supplemental(guard,review,at){
  const witness=review?.extraObservations?.find(q=>q.at===at)
  const reply=wire(guard.expectBefore)
  requireProof(snapshotHash(reply)===guard.before,'mismatched baseline digest')
  if(!review)return {reply}
  requireProof(witness?.command===guard.probe,'missing or different independent observation at '+at)
  const watch=witness.watch??[],prepare=witness.prepare??[]
  const boundReads=guard.watch.filter(w=>w.prepare)
  requireProof(boundReads.length===prepare.length&&boundReads.every((w,i)=>w.command===prepare[i].command&&
    w.expectBefore===prepare[i].before&&(w.expectAfter??w.expectBefore)===(prepare[i].after??prepare[i].before)),
    'unconfirmed original query sequence at '+at)
  requireProof(watch.length===guard.watch.filter(w=>!w.prepare&&Object.hasOwn(w,'expectBefore')).length,
    'incomplete independent watch coverage at '+at)
  for(const item of watch){
    const bound=guard.watch.find(w=>!w.prepare&&w.command===item.command&&Object.hasOwn(w,'expectBefore'))
    requireProof(bound&&snapshotHash(wire(item.before))===bound.before,'unconfirmed protected observation at '+at)
  }
  return {reply,prior:wire(witness.before),observed:wire(witness.after)}
}

// Collect the concretely bound recovery supplied by runFlow, not its template.
// Every recovery must refer back to a qualified read and an original cleanup.
export function inspectChanges({seed,sends,registrations},digest,review){
  const records=[],pending=[]
  for(const [at,s] of sends.entries()){
    if(s.effect!=='change')continue
    const undo=registrations.get(at)
    requireProof(undo?.guard&&undo.guard.digest===digest,'missing bound guard on '+s.name)
    const guard=validateGuard(undo.guard)
    const call=seed.calls[at]
    const own=seed.calls.at(-1-records.length)
    requireProof(own.target===call.target&&own.target===undo.target&&own.command===undo.command,
      'unpaired cleanup on '+s.name)
    requireProof(Boolean(s.observer)===(guard.extra===true),'unbound supplemental observation on '+s.name)
    const evidence=guard.extra?supplemental(guard,review,at):baseline(seed,sends,at,guard.probe,guard.before)
    const {at:probe,reply:before}=evidence
    if(!guard.extra)requireProof(sends[probe].name===s.baseline,'baseline matched a different action')
    const watched=guard.watch.map(w=>{
      if(guard.extra&&Object.hasOwn(w,'expectBefore')){
        const reply=wire(w.expectBefore)
        requireProof(snapshotHash(reply)===w.before,'mismatched protected observation digest')
        return reply
      }
      return baseline(seed,sends,at,w.command,w.before).reply
    })
    const check=(reply,expected,why)=>{
      const evidence=watched.map((prior,i)=>expected==='owned'&&Object.hasOwn(guard.watch[i],'expectAfter')
        ?wire(guard.watch[i].expectAfter):prior)
      const classify=()=>classifyGuard(guard,reply,evidence)
      if(guard.parser)pending.push(async()=>requireProof(await classify()===expected,why))
      else requireProof(classify()===expected,why)
    }
    check(before,'before','inconsistent precondition')
    if(evidence.prior)check(evidence.prior,'before',
      'independent precondition differs on '+s.name)
    if(evidence.observed)check(evidence.observed,'owned',
      'independent postcondition differs on '+s.name)
    if(review&&s.state?.volatile?.length){
      const projection=review.projections?.find(p=>p.at===at)
      requireProof(projection&&same([...projection.volatile].sort(),[...s.state.volatile].sort()),
        'unconfirmed ignored fields on '+s.name)
    }
    const reads=seed.calls.flatMap((c,i)=>i>at&&sends[i]?.effect==='query'&&c.command===guard.probe&&c.target===call.target?[i]:[])
    const witness=review?.postStates?.find(p=>p.at===at)
    let observed=evidence.observed
    if(reads.length){
      observed=wire(seed.replies[reads.at(-1)])
      // A matching readback in the actual script outranks both agents.
      if(guard.extra)for(const i of reads)check(wire(seed.replies[i]),'owned',
        'original readback contradicts proposed observation on '+s.name)
    }
    if(witness){
      requireProof(!guard.extra&&witness.baseline===probe,'independent observer identity differs on '+s.name)
      const other=wire(witness.stdout)
      check(other,'owned','independent state disagrees on '+s.name)
      observed??=other
    }
    if(review)requireProof(observed,'no original readback or independent postStates for '+s.name+' at '+at)
    if(observed)check(observed,'owned','observed state differs from state.after on '+s.name)
    records.push({at,name:s.name,call,undo,guard,before,watched,observed,probe,reads,own})
  }
  if(review){
    requireProof((review.postStates||[]).every(w=>records.some(r=>r.at===w.at&&!r.guard.extra)),'unbound postStates evidence')
    requireProof((review.extraObservations||[]).every(w=>records.some(r=>r.at===w.at&&r.guard.extra)),
      'unbound supplemental evidence')
    requireProof((review.projections||[]).every(w=>records.some(r=>r.at===w.at&&sends[r.at].state?.volatile?.length)),
      'unbound projection evidence')
  }
  // Keep existing text and JSON checks synchronous. Execute isolated
  // parsers serially only after the whole call trace is structurally valid.
  if(pending.length)return (async()=>{
    for(const verify of pending)await verify()
    return records
  })()
  return records
}

// Inject an ordinary error, an unannounced error, a successful-looking
// refusal, an empty response and a damaged reply at EVERY write occurrence.
// No reliance on the author's raw flag, parsed response or list of exits.
export async function sourceFaults({seed,sends,records},collect,compare,history,hidden){
  const cleanup=seed.calls.slice(sends.length).map((c,i)=>({...c,reply:seed.replies[sends.length+i]}))
  const questions=[]
  for(const change of records){
    const {at,undo}=change
    const codes=new Set([1,255])
    let novel=2+randomBytes(1)[0]%253
    while(codes.has(novel)||undo.skipOnExit?.includes(novel))novel=novel%254+1
    codes.add(novel)
    const prefix=wire(seed.replies[at]).stdout
    const stimuli=[
      ...Array.from(codes,exit_code=>['exit',{exit_code,stdout:'',stderr:'error-'+noise()}]),
      ['refusal',{exit_code:0,stdout:'refused-'+noise(),stderr:'not acquired'}],
      ['empty',''],
      ['truncated',prefix.slice(0,Math.floor(prefix.length/2))],
    ]
    for(const [kind,response] of stimuli){
      const probes=change.failureQuery&&kind==='exit'?
        [change.before,change.observed??wire(change.guard.after)]:[null]
      for(const probe of probes){
        const replies=seed.replies.slice()
        replies[at]=response
        if(probe)replies[at+1]=probe
        questions.push({change,kind,question:{id:(hidden?'hidden':'local')+'-fault-'+questions.length,
          request:seed.request,topo:seed.topo,replies,_binding:seed._binding,_experiment:true,_recovery:cleanup}})
      }
    }
  }
  for(let start=0;start<questions.length;start+=8){
    const batch=questions.slice(start,start+8)
    const samples=await collect(batch.map(x=>x.question))
    for(const [i,sample] of samples.entries()){
      const {change,kind,question}=batch[i]
      const {at}=change
      requireProof(same(sample.calls.slice(0,at+1),seed.calls.slice(0,at+1))&&
        same(sample.replies[at],question.replies[at]),'fault did not reach original write '+at)
      const row={seed:seed.id,hidden,at,kind,sample}
      history.push(row)
      row.comparison=await compareFault(sample,change,compare,row)
    }
  }
  return questions.length
}


// Try the unmodified replay first. Any alternate physical experiment is
// recorded alongside the first difference. It is limited to suppressing an
// undo for an independently observed unchanged object in a rejected call.
export async function compareFault(sample,change,compare,record){
  const {at,own,guard}=change
  record.originalCleanup=sample.calls.some((c,k)=>k>at&&same(c,own)&&sample.phases?.[k]!=='worker')
  try{return await compare(sample)}catch(error){
    record.difference=String(error.message).slice(0,500)
    if(record.originalCleanup||sample.outcome==='ok'||!same(sample.calls[at],change.call)||
      change.failureQuery&&wire(sample.replies[at]).exit_code!==0)throw error
    const unchanged={at,target:change.call.target,command:change.call.command,guard,
      observation:change.before,watched:change.watched}
    const result=await compare(sample,unchanged)
    requireProof(result.suppressed===at,'unexplained recovery difference at '+at)
    return result
  }
}

// These are synthetic physical outcomes, independent of the return code and
// of the candidate's Python logic. Replay through the real journal, including
// a close/read/reopen. No user topology, credential or remote command is used.
const faults=strict=>[
  ['blocked',0,true],
  ['rejected',0,!strict],
  ['zero-no-effect',0,!strict],
  ['lost-unseen',0,false],
  ['lost-applied',1,true],
  ['delayed',1,true],
  ['reopen',1,true],
  ['takeover',0,false],
  ['partial',0,false],
  ['incomplete-probe',0,false],
  ['undo-refused',1,false],
  ['undo-no-reply',1,true]
]
const receipt=row=>({...row,success:row.exit_code===0,command_id:randomUUID()})
async function journalTrial(records,subject,[kind,expectedWrites,expectedOK],requireObservedEffect){
  const {guard,call}=subject
  const {target}=call
  const dir=await mkdtemp(join(tmpdir(),'verify-probe-'))
  const key=randomBytes(32), sessionId=randomUUID()
  let current,live,changedWatch=false,sent=0
  const probes=[]
  const after=row=>row.observed??wire(row.guard.after)
  const good=receipt(wire(''))
  const lost={success:false,timed_out:true,stdout:'',exit_code:null}
  const exec=async(device,command,options)=>{
    requireProof(target===device,'cross-device observation')
    if(options.phaseLabel==='cleanup'){
      requireProof(same({target,command},subject.own),'unexpected journal undo')
      sent++
      if(kind!=='undo-refused')live=subject.before
      if(kind==='undo-no-reply')return lost
      return kind==='undo-refused'?receipt({exit_code:1,stdout:''}):{...good,ack_matches:true}
    }
    requireProof(options.phaseLabel==='observe'&&options.safetyPhase==='probe_readonly','invalid observer channel')
    if(current===subject)probes.push(command)
    if(command===current.guard.probe)return receipt(live)
    const index=current.guard.watch.findIndex(x=>x.command===command)
    requireProof(index>=0,'unapproved watch')
    const watch=current.guard.watch[index]
    const value=Object.hasOwn(watch,'expectAfter')&&same(live,after(current))?wire(watch.expectAfter):current.watched[index]
    return receipt(changedWatch?wire(noise()):value)
  }
  const config={dir,key,sessionId,lockDir:join(dir,'locks'),exclusive:new Set([target]),exec,requireObservedEffect,
    topology:{id:sessionId,nodes:{[target]:{id:target,ssh:{ip:sessionId+'.invalid'}}}},
    delay:async()=>{}}
  let journal=openJournal(config)
  try{
    const deps=new Set(guard.dependsOn)
    const chain=[subject]
    for(const r of records.slice().reverse()){
      if(r.at>=subject.at||r.call.target!==target||!deps.has(r.guard.resource))continue
      chain.unshift(r)
      r.guard.dependsOn.forEach(d=>deps.add(d))
    }
    let journal_id
    for(const row of chain){
      current=row
      live=row.before
      if(row===subject&&kind.startsWith('pre-')){
        if(kind==='pre-existing')live=after(subject)
        if(kind==='pre-unknown')live={...live,timed_out:true}
        if(kind==='pre-shared')changedWatch=true
        let blocked=false
        try{await journal.begin(row.undo,row.call.command)}catch{blocked=true}
        requireProof(blocked&&sent===0&&probes[0]===(guard.watch.find(w=>w.prepare)?.command??guard.probe),
          'unsafe or missing write prevention on '+kind)
        return {kind,ok:false,sent,blocked,probes}
      }
      journal_id=await journal.begin(row.undo,row.call.command)
      if(row===subject)break
      live=after(row)
      requireProof(await journal.after(journal_id,good)==='owned','dependency not acquired')
    }
    let item={...subject.undo,journal_id}
    if(kind==='delayed-nonzero'){
      const state=await journal.after(journal_id,receipt({exit_code:1,stdout:''}))
      const early=await journal.restore(item)
      requireProof(state==='unknown'&&!early.ok&&sent===0&&journal.writeIssue(),'premature closure after nonzero exit')
      await journal.close()
      const loaded=await readJournal(dir,sessionId,key)
      requireProof(!loaded.complete&&loaded.requireObservedEffect,'uncertain write lost its recovery policy')
      live=after(subject)
      journal=openJournal({...config,requireObservedEffect:false,loaded})
      item=(await journal.resume(guard.digest)).at(-1)
    }else if(kind==='reopen'){
      live=after(subject)
      await journal.close()
      const loaded=await readJournal(dir,sessionId,key)
      journal=openJournal({...config,loaded})
      item=(await journal.resume(guard.digest)).at(-1)
    }else{
      if(!['blocked','rejected','zero-no-effect','lost-unseen','delayed'].includes(kind))live=after(subject)
      if(kind==='partial')live=wire(noise())
      const ack=kind==='blocked'?{...lost,blocked:true}:
        kind==='rejected'?receipt({exit_code:1,stdout:''}):
        kind.startsWith('lost-')||kind==='delayed'?lost:good
      await journal.after(journal_id,ack)
      if(kind==='delayed')live=after(subject)
      if(kind==='takeover')live=wire(noise())
      if(kind==='incomplete-probe')live={...live,stdout_truncated:true}
      if(kind==='shared')changedWatch=true
    }
    const result=await journal.restore(item)
    // A second request (late worker or teardown) cannot justify another undo.
    const repeat=await journal.restore(item)
    requireProof(result.ok===expectedOK&&repeat.ok===expectedOK&&sent===expectedWrites,
      'wrong recovery for '+kind+' at '+subject.at)
    if(expectedOK)requireProof(same(live,subject.before),'reported restored despite residual state')
    if(guard.extra)requireProof(probes[0]===(guard.watch.find(w=>w.prepare)?.command??guard.probe)&&probes.length>guard.watch.length,
      'missing independent gateway observations at '+subject.at)
    return {kind,ok:result.ok,sent,state:result.state,repeat:repeat.state,...(guard.extra?{probes}:{})}
  }finally{
    try{await journal.close()}finally{await rm(dir,{recursive:true,force:true})}
  }
}
export async function verifyOwnership(examples,history,{requireObservedEffect=false}={}){
  let count=0
  for(const {seed,records} of examples){
    for(const r of records){
      const row={seed:seed.id,at:r.at,name:r.name,probe:r.probe,readbacks:r.reads,
        mode:r.reads.length?'original readback':r.observed?'independent expectation':'synthetic transition only',cases:[]}
      history.push(row)
      const testCases=faults(requireObservedEffect)
      if(requireObservedEffect){
        row.requireObservedEffect=true
        testCases.push(['delayed-nonzero',r.guard.instance?1:0,!!r.guard.instance])
      }
      if(r.watched.length)testCases.push(['shared',0,false])
      if(r.guard.extra){
        testCases.push(['pre-existing'],['pre-unknown'])
        if(r.watched.length)testCases.push(['pre-shared'])
      }
      for(const test of testCases){
        row.cases.push(await journalTrial(records,r,test,requireObservedEffect))
        count++
      }
    }
  }
  return count
}

