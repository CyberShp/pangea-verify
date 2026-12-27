// The selected folder anchors the investigation. Import relationships establish
// provenance only. They never determine business meaning or authorize execution.
import {execFile} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import {posix as path} from 'node:path'

const parsed=new WeakMap()
const script=fileURLToPath(new URL('../tools/precision_imports.py',import.meta.url))

async function imports(source,files,signal){
  let cache=parsed.get(source)
  if(!cache){cache=new Map();parsed.set(source,cache)}
  const pending=files.filter(f=>!cache.has(f))
  if(!pending.length)return cache
  if(files.length>512||pending.reduce((n,k)=>n+source.files.get(k),0)>32*1024*1024)
    throw Error('Too many dependencies for one invocation. Use a smaller scenario anchor.')
  const python=process.env.PANGEA_PYTHON||(process.platform==='win32'?'python':'python3')
  const env=Object.fromEntries(Object.entries(process.env).filter(([key])=>/^(path|systemroot|windir|temp|tmp|tmpdir)$/i.test(key)))
  const report=await new Promise((accept,reject)=>{
    const child=execFile(python,['-I','-S','-B','-X','utf8',script],{env,signal,timeout:12000,windowsHide:true,maxBuffer:4*1024*1024},
      (err,out)=>{if(err)reject(err);else accept(out)})
    child.stdin.on('error',()=>{})
    child.stdin.end(JSON.stringify({root:source.base,files:pending}))
  })
  for(const [file,links] of Object.entries(JSON.parse(report)))cache.set(file,links)
  return cache
}
function modules(source){
  const names=new Map()
  for(const file of source.files.keys()){
    if(!file.endsWith('.py'))continue
    const parts=file.replace(/(?:\/__init__)?\.py$/,'').split('/')
    // Keep ambiguous paths ambiguous even when just one has been opened.
    for(let i=0;i<parts.length;i++){
      const name=parts.slice(i).join('.')
      if(name.split('/').length!==1||parts.slice(i).some(p=>p.includes('.')))continue
      names.set(name,names.has(name)?null:file)
    }
  }
  return names
}
const moduleCache=new WeakMap()
export async function importTrails(source,read,signal){
  const trails=new Map()
  if(!source.prefix||!source.base)return trails
  const files=[...read].filter(f=>source.files.has(f)&&f.endsWith('.py'))
  const queue=files.filter(f=>f.startsWith(source.prefix))
  if(!queue.length||files.length===queue.length)return trails
  const links=await imports(source,files,signal)
  if(!moduleCache.has(source))moduleCache.set(source,modules(source))
  const lookup=moduleCache.get(source)
  for(const k of queue)trails.set(k,[{file:k}])
  for(const parent of queue){
    const trail=trails.get(parent)
    if(trail.length>24)continue
    for(const [line,level,base,items] of links.get(parent)||[]){
      const prefix=level?path.dirname(parent).split('/').filter(p=>p!=='.'):[]
      if(level>prefix.length)continue
      if(level)prefix.splice(prefix.length-level+1)
      const name=[...prefix,base].filter(Boolean).join('.')
      for(const candidate of [name,...items.map(item=>name?name+'.'+item:item)]){
        const dest=lookup.get(candidate)
        if(!dest||!read.has(dest))continue
        // Importing a submodule executes its actual package initializers.
        // Re-exports there are eligible only if the reviewer has read them.
        const parts=dest.replace(/(?:\/__init__)?\.py$/,'').split('/')
        const ancestors=[]
        for(let n=candidate.split('.').length-1;n>0;n--){
          const pkg=parts.slice(0,-n).join('/')+'/__init__.py'
          if(source.files.has(pkg)&&read.has(pkg))ancestors.push(pkg)
        }
        for(const file of [...ancestors,dest]){
          if(trails.has(file))continue
          trails.set(file,[...trail,{file,line}])
          queue.push(file)
        }
      }
    }
  }
  return trails
}
export async function attestTrail(source,trail){
  return Promise.all(trail.map(async node=>{
    await source.confirm(node.file)
    return {...node,digest:await source.digest(node.file)}
  }))
}

