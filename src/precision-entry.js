import {originalRecord} from './precision-transcript.js'
import {localeArguments} from './precision-locale.js'

// Resolve import layout using the actual files read in this session. This never
// chooses a business entry or changes parameters, targets or transport type.
export function resolveProcessLayout(response,source,read,reachableFiles=new Set()){
  const {entry,boundary}=response
  if(boundary?.process!==true||typeof entry!=='string'||!entry.includes('.')||
      !/^[\p{ID_Start}_][\p{ID_Continue}.]*$/u.test(entry))return
  const pieces=entry.split('.')
  // Normalize only relative spelling. Never reinterpret absolute paths,
  // parent traversal, or an explicitly different module.
  if(typeof boundary.root==='string'&&!boundary.root.startsWith('/')){
    boundary.root=boundary.root.replace(/^(?:\.\/)+/,'').replace(/\/+$/,'')||'.'
  }
  const visible=Array.from(read).filter(f=>source.files.has(f)&&
    (f.startsWith(source.prefix)||reachableFiles.has(f))&&f.endsWith('.py'))
  const matches=[]
  for(const file of visible){
    const relative=file.endsWith('/__init__.py')?file.slice(0,-12):file.slice(0,-3)
    for(let n=1;n<pieces.length;n++){
      if(boundary.init&&n===pieces.length-1)continue
      const candidate=pieces.slice(0,n).join('/')
      if(relative!==candidate&&!relative.endsWith('/'+candidate))continue
      const root=relative===candidate?'.':relative.slice(0,-candidate.length-1)
      // Never manufacture a package boundary for an arbitrary nested helper.
      if(!root||root.split('/').includes('..')||n<pieces.length-2)continue
      const module=pieces.slice(0,n).join('.')
      matches.push({file,root,module})
    }
  }
  if(boundary.entryModule?.endsWith?.('.__init__')){
    const pkg=boundary.entryModule.slice(0,-9)
    if(entry.startsWith(pkg+'.')&&!entry.startsWith(boundary.entryModule+'.')&&
      matches.some(m=>m.module===pkg&&m.file.endsWith('/__init__.py')))boundary.entryModule=pkg
  }
  const explicit=matches.filter(m=>(boundary.root===undefined||boundary.root===m.root)&&
    (boundary.entryModule===undefined||boundary.entryModule===m.module))
  const choices=explicit.length?explicit:matches
  if(choices.length>1)throw Error('Ambiguous import layout. Choose root and entryModule from the real invocation. '+JSON.stringify(choices.slice(0,5)))
  if(!choices.length)return
  const match=choices[0]
  if(!explicit.length)throw Error('Declared entryModule or root disagrees with the selected source. Verify the import layout '+JSON.stringify(match))
  boundary.entryModule??=match.module
  if(match.root!=='.')boundary.root??=match.root
}

function localeDelta(event) {
  const {PATH,...env}=event.env||{}
  // No host paths or arbitrary environment values in model-visible traces.
  try{return localeArguments(env).length?{env}:{}}
  catch{return {}}
}
export function probeEvidence(samples) {
  return samples.map(({id,outcome,calls,phases,result,wire,handoff})=>({
    id,outcome,calls,phases,result,
    ...(wire?{complete:!wire.incomplete,...(wire.workspace?{workspace:wire.workspace}:{}),...(wire.incomplete?{diagnostic:wire.reason||'Incomplete stimulus. Supply one actual reply per observed process.'}:{}),
      process:wire.events.map(e=>{
        const record=originalRecord(wire,e)
        return {argv:e.portableArgv,...localeDelta(e),...(record?{record}:{}),stdin:e.stdin,phase:e.phase,method:e.invocation}
      }),
      failure:wire.exception}:{}),
    ...(handoff?{handoff}:{}),
  }))
}
