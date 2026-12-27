import { isDeepStrictEqual as same } from 'node:util'
import { inspectOperation } from './precise-runtime.js'
import { argvCommand } from './precision-argv.js'

const wireDifference='target/command/order'
const frameDifference='process/argv/cwd/streams'
const rejection=s=>['parse','condition','transport','recovery'].includes(s.outcome)

// Change the executable candidate, without deriving a replacement value from
// the oracle. Preserve every host action and the original parser. A compiler,
// worker or transport failure is never evidence that the changed result failed.
function brokenReturn(plan){
  const copy=structuredClone(plan)
  if(copy.flow){
    let name='_original_run'
    while(copy.flow.includes(name))name+='_'
    copy.flow=copy.flow.replace(/^def[ \t]+run(?=[ \t]*\()/gm,'def '+name)+
      '\n\ndef run(t, r, a):\n    return {} if '+name+'(t, r, a) else {"value": 0}\n'
  }else{
    const key=Object.keys(copy.outputs)[0]
    let replacement='x'
    while(Object.hasOwn(copy.outputs,replacement))replacement+='x'
    copy.outputs[replacement]=copy.outputs[key]
    delete copy.outputs[key]
  }
  return copy
}

// The host's wire grammar has a fixed executable and individually quoted
// arguments. Leave a possible stdin prefix intact.
const program=/^[^ ]+ */
const lastArgument=/ +(?:'[^']*'|[^' ]+)$/
function editCommand(command,pattern){
  const pipe=command.lastIndexOf(' | ')
  const offset=pipe<0?0:pipe+3
  return command.slice(0,offset)+command.slice(offset).replace(pattern,'')
}

// Pin the first request-dependent command to one successful author example.
// Restrict this to unambiguous actions where replacing host input won't
// invalidate the worker argument list, typed bindings or ownership checks.
function frozenCommand(plan,control){
  if(!control||plan.steps.some(s=>s.undo))return
  const candidate=structuredClone(plan)
  const command=control.calls[0].command
  if(candidate.flow){
    const actions=candidate.steps.filter(s=>s.after.includes('start'))
    const first=actions[0]
    if(actions.length!==1||first.params||first.observe||first.stdin!==undefined||
      /\{(?!(?:topo|request)[.\[])/.test(first.command))return
    if(first.argv){
      first.argv=command.match(/'[^']*'|[^ ]+/g).map(t=>t.startsWith("'")?t.slice(1,-1):t)
      first.command=argvCommand(first.argv)
    }else first.command=command
  }else candidate.steps.find(s=>s.op==='send').builder=command
  // Some valid rendered commands exceed template limits. An invalid
  // proposal is inapplicable and earns no detection credit.
  try{inspectOperation(candidate,{localDraft:true})}catch{return}
  return candidate
}

export async function mutationGate({plan,analysis,reference,compare,audit}){
  const seed=audit.review?.trial
  const hidden=audit.suites?.find(s=>s.hidden)
  if(!seed?.calls?.length||seed.outcome!=='ok'||!hidden?.samples?.length)
    throw Error('Missing independent challenge for mutation checks')
  // Prefer an independently sealed rejection. Replay it in the same mode as
  // its original comparison: a rejected first write may lack any cleanup.
  const sealed=audit.challenges?.original?.slice(1).find(rejection)
  const negative=hidden.samples.find((s,i)=>rejection(s)&&hidden.results?.[i+1]?.suppressed===undefined)
  const failure=sealed||negative||reference.samples.find(rejection)
  if(!failure)throw Error('Missing negative control for mutation checks')
  const examples=[seed,...hidden.samples,...reference.samples].filter(s=>s.outcome==='ok'&&s.calls.length)
  const cleanup=examples.find(s=>s.phases?.includes('cleanup'))
  const replay=(candidate,sample,mutate)=>{
    if(sample===failure&&sample!==negative)return compare(candidate,analysis,{...reference,samples:[seed,failure]},
      {mutate:observed=>observed.outcome!=='ok'?mutate?.(observed):undefined})
    return compare(candidate,analysis,{...reference,samples:[sample]},{partial:true,mutate})
  }

  const records=audit.mutations=[]
  // Recheck the unmodified controls before accepting any detected difference.
  const [control]=await replay(plan,seed)
  await replay(plan,failure)
  const recovery=cleanup||(control.recovery?seed:undefined)
  if(recovery&&recovery!==seed)await replay(plan,recovery)
  if(plan.steps.some(s=>s.undo)&&!recovery)throw Error('Missing recovery control for mutation checks')
  async function challenge(kind,sample,expected,mutate,candidate=plan){
    const row={kind,sample:sample.id,source:sample===seed||audit.challenges?.original?.includes(sample)?'independent':hidden.samples.includes(sample)?'hidden':'original',
      mode:mutate?'replay':'candidate',expected,detected:false}
    records.push(row)
    if(!mutate)row.digest=inspectOperation(candidate,{localDraft:true}).digest
    try{
      await replay(candidate,sample,mutate)
    }catch(error){
      if(!same(error.differences,expected))throw error
      row.differences=error.differences
      row.detected=true
      return
    }
    throw Error('Undetected migration mutation: '+kind)
  }

  await challenge('wrong-return',seed,['result'],null,brokenReturn(plan))
  if(plan.channel==='transcript'){
    // Keep the rendered command and simulated output unchanged. A string
    // comparison alone must not pass any one of these controls.
    if(plan.workspace){
      const removed=structuredClone(plan)
      delete removed.workspace
      await challenge('missing-initialization',seed,['workspace'],null,removed)
    }
    for(const field of ['cwd','stderr']){
      const candidate=structuredClone(plan)
      for(const {record} of candidate.steps){
        if(field==='cwd')record.cwd=record.cwd==='.'?'alternative':'.'
        else record.stderr=record.stderr==='pipe'?'inherit':'pipe'
      }
      await challenge('wrong-'+field,seed,[frameDifference],null,candidate)
    }
    await challenge('wrong-argv-boundary',seed,[frameDifference],({frames})=>{
      frames[0].argv.push('')
    })
  }
  const controlInput=reference.samples.find(s=>s.outcome==='ok'&&s.calls.length&&s.calls[0].command!==seed.calls[0].command)
  const pinned=frozenCommand(plan,controlInput)
  if(pinned){
    await replay(pinned,controlInput)
    await challenge('frozen-command',seed,plan.channel==='transcript'?[frameDifference,wireDifference]:[wireDifference],null,pinned)
    records.at(-1).passedControl=controlInput.id
  }
  // Each replay changes just one observable. A detected wrong executable
  // must never conceal that the comparator ignored a target or cleanup.
  await challenge('missing-program',seed,[wireDifference],({calls})=>{
    calls[0].command=editCommand(calls[0].command,program)
  })
  const argument=seed.calls.findIndex((c,i)=>seed.phases?.[i]!=='cleanup'&&editCommand(c.command,lastArgument)!==c.command)
  if(argument>=0)await challenge('missing-argument',seed,[wireDifference],({calls})=>{
    calls[argument].command=editCommand(calls[argument].command,lastArgument)
  })
  await challenge('wrong-target',seed,[wireDifference],({calls})=>{
    calls[0].target=calls[0].target==='A'?'B':'A'
  })
  const other=seed.calls.findIndex((c,i)=>seed.phases?.[i]!=='cleanup'&&!same(c,seed.calls[0]))
  if(other>0)await challenge('wrong-order',seed,[wireDifference],({calls})=>{
    const first=calls[0]
    calls[0]=calls[other]
    calls[other]=first
  })
  await challenge('wrong-exception',failure,['outcome'],({outcome})=>({outcome:outcome==='parse'?'condition':'parse'}))
  for(const {sample,index,state,undo} of audit.exceptionPaths?.independent??[]){
    await replay(plan,sample)
    const expected=['phase',wireDifference]
    await challenge('missing-failure-query',sample,expected,({calls,phases})=>{
      calls.splice(index,1)
      phases.splice(index,1)
    })
    if(state==='owned')await challenge('missing-conditional-cleanup',sample,expected,({calls,phases})=>{
      calls.splice(index+1,1)
      phases.splice(index+1,1)
    })
    else await challenge('spurious-conditional-cleanup',sample,expected,({calls,phases})=>{
      calls.splice(index+1,0,undo)
      phases.splice(index+1,0,'cleanup')
    })
  }
  if(recovery){
    const expected=recovery.phases?['phase',wireDifference]:[wireDifference]
    await challenge('missing-cleanup',recovery,expected,({calls,phases})=>{
      const index=phases.lastIndexOf('cleanup')
      if(index<0)throw Error('No executed recovery to remove')
      calls.splice(index,1)
      phases.splice(index,1)
    })
  }
  return records.length
}
