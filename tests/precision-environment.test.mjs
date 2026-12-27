import {test} from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync,spawnSync} from 'node:child_process'
import {mkdir,mkdtemp,readFile,rm,writeFile,realpath,stat} from 'node:fs/promises'
import path from 'node:path'
import {tmpdir} from 'node:os'
import {fileURLToPath} from 'node:url'
import {precisionEnvironment} from '../src/precision-environment.js'
import {snapshot} from '../src/precision-source.js'
import {extract,learnPrecision} from '../src/precision.js'

const python=process.env.PANGEA_PYTHON||'python3'
const capture=fileURLToPath(new URL('../tools/precision_capture.py',import.meta.url))
const py=(source,...args)=>execFileSync(python,['-I','-S','-B','-c',source,...args],{encoding:'utf8'})
const version=py('import sys;print("%s.%s"%sys.version_info[:2])').trim()
const uv=process.env.PANGEA_PRECISION_UV||'uv'
const cwd=process.cwd()
const binding={process:true,target:['$topo','node']}
const vectors=[{id:'a',request:{},topo:{node:'lab'},_binding:binding,replies:['white\n']}]
const app=`import subprocess
from simple_plugin import kind
def run(topo,request):
    return {"value":subprocess.check_output(["instrument",kind],text=True).strip()}
`
const local=`import socket
try:
    with socket.socket(socket.AF_INET) as test:
        test.bind(("127.0.0.1",0))
except OSError:
    kind = 'rejected'
else:
    raise RuntimeError('real bind was permitted')
`

async function setup(t,files={},scripts='.'){
  const folder=await realpath(await mkdtemp(path.join(tmpdir(),'pv-lab-')))
  const project=path.join(folder,'project')
  const journalPath=path.join(folder,'trace.json')
  for(const [file,content] of Object.entries({'app.py':app,...files})){
    const into=path.join(project,file)
    await mkdir(path.dirname(into),{recursive:true})
    await writeFile(into,content)
  }
  const snapshotRoot=path.join(folder,'compare')
  const source=await snapshot(project,scripts,snapshotRoot)
  const progress=[]
  const options={project,journalPath,scripts,onProgress:s=>progress.push(s)}
  const env=precisionEnvironment(options)
  t.after(async()=>{
    try{await env.close()}finally{await rm(folder,{recursive:true,force:true})}
  })
  const run=async()=>env.captured(extract(vectors,undefined,capture,['--project',source.base,
    '--entry','app.run','--boundary','subprocess.Popen','--vectors','-',...env.args(source.base)]))
  return {folder,project,journalPath,source,env,progress,run,options}
}

function set(t,key,value){
  const before=process.env[key]
  if(value===undefined)delete process.env[key]
  else process.env[key]=value
  t.after(()=>{ if(before===undefined)delete process.env[key];else process.env[key]=before })
}

function prepared(pkg){
  return {'.venv/pyvenv.cfg':'version = '+version,
    [`.venv/lib/python`+version+'/site-packages/simple_plugin.py']:pkg,
    [`.venv/lib/python`+version+'/site-packages/danger.pth']:"import sys;sys.exit('pth executed')"}
}

test('source venv is copied as data, verified after capture, and never inherited by member Python',async t=>{
  const {env,source,run,folder,journalPath}=await setup(t,prepared("kind='spectrum'"))
  await env.prepare(source)
  assert.equal(env.report.mode,'snapshot')
  assert.equal(env.report.inventory.files,2)
  const dep=env.args(source.base).at(-1)
  assert(!dep.startsWith(folder))
  const out=await run()
  assert.deepEqual(out.samples[0].calls,[{target:'lab',command:'instrument spectrum'}])
  assert.deepEqual(out.samples[0].result,{value:'white'})
  assert.deepEqual(Object.keys(out.samples[0].files),['app.py'])
  await env.finish()
  assert.equal(JSON.parse(await readFile(journalPath+'.environment.json')).phase,'complete')
  await env.close()
  await assert.rejects(stat(dep),/ENOENT/)
  assert.equal(py('import importlib.util;print(importlib.util.find_spec("simple_plugin"))').trim(),'None')
  assert.equal(process.cwd(),cwd)
})

test('a denied local bind at dependency import is recorded without allowing an actual bind', {skip:process.platform!=='darwin'},async t=>{
  const {env,source,run}=await setup(t,prepared(local))
  await env.prepare(source)
  const sample=(await run()).samples[0]
  assert.equal(sample.calls[0].command,'instrument rejected')
  assert.deepEqual(env.report.imports[0].events[0],{module:'simple_plugin.py',phase:'import',
    event:'socket.bind',scope:'loopback',outcome:'denied'})
  await env.finish()
})

test('unclassified sockets, active ports, external access and business probes remain denied even when swallowed',async t=>{
  const hidden=command=>'import socket\ntry:\n    '+command.replaceAll('\n','\n    ')+'\nexcept OSError:\n    pass\nkind="safe"'
  for(const code of ['socket.socket().connect(("127.0.0.1",1))','socket.socket().bind(("127.0.0.1",1))',
    'socket.socket().bind(("0.0.0.0",0))','socket.socket().close()','socket.getaddrinfo("localhost",0)']){
    const {env,source,run}=await setup(t,prepared(hidden(code)))
    await env.prepare(source)
    await assert.rejects(run(),/unexpected external I\/O/)
  }
  for(const module of [app+'\n'+local,app.replace('    return',local.trim().split('\n').map(v=>'    '+v).join('\n')+'\n    return')]){
    const {env,source,run}=await setup(t,{...prepared("kind='stable'"),'app.py':module})
    await env.prepare(source)
    await assert.rejects(run(),/unexpected external I\/O/)
  }
})

test('offline by default, ignores source index URLs, requirements directives and installers',async t=>{
  set(t,'PANGEA_PRECISION_WHEELHOUSE',undefined)
  set(t,'PANGEA_PRECISION_WHEELS',undefined)
  set(t,'PANGEA_PRECISION_UV','/must/not/run')
  const {env,source,project,run}=await setup(t,{
    'tasks/requirements.txt':'# input\ntoolkit>=2.0\nkit --no-binary kit\n--index-url https://example.invalid\nthing @ https://example.invalid/d.whl\n-r elsewhere.txt\n../local\n',
    'tasks/setup.py':'raise SystemExit(45)',
  },'tasks')
  await env.prepare(source)
  assert.equal(env.report.mode,'stdlib')
  assert.equal(env.report.declarations,1)
  assert.equal(env.report.unsupported,5)
  assert.match(env.report.unresolved,/离线/)
  assert(!JSON.stringify(env.report).includes('example.invalid'))
  assert.deepEqual(env.args(source.base),[])
  await assert.rejects(run(),/ModuleNotFoundError/)
  assert.equal(env.report.rejections.import,1)
  await writeFile(path.join(project,'tasks/requirements.txt'),'changed')
  await assert.rejects(env.finish(),/Source changed/)
})

test('trusted offline wheelhouse supplies actual imports without calling an installer from the project',{skip:!!spawnSync(uv,['--version']).error},async t=>{
  const {env,source,run,folder}=await setup(t,{'pyproject.toml':'[project]\nname="example"\ndependencies=["simple-plugin==1.0"]',
    'requirements.txt':'simple-plugin==1.0','setup.py':'raise SystemExit(123)'})
  const wheels=path.join(folder,'wheels')
  await mkdir(wheels)
  py(`import sys,zipfile,pathlib
with zipfile.ZipFile(pathlib.Path(sys.argv[1])/'simple_plugin-1.0-py3-none-any.whl','w') as f:
    prefix='simple_plugin-1.0.dist-info/'
    f.writestr('simple_plugin.py',"kind='offline'")
    f.writestr(prefix+'WHEEL','Wheel-Version: 1.0\\nGenerator: conformance\\nRoot-Is-Purelib: true\\nTag: py3-none-any\\n')
    f.writestr(prefix+'METADATA','Metadata-Version: 2.1\\nName: simple-plugin\\nVersion: 1.0\\n')
    f.writestr(prefix+'RECORD',''.join(p+',,\\n' for p in f.namelist()+[prefix+'RECORD']))
`,wheels)
  set(t,'PANGEA_PRECISION_WHEELHOUSE',wheels)
  await env.prepare(source)
  assert.equal(env.report.mode,'wheelhouse',env.report.unresolved)
  assert.deepEqual(env.report.inventory.packages,['simple_plugin-1.0'])
  assert.equal((await run()).samples[0].calls[0].command,'instrument offline')
  await writeFile(path.join(env.args(source.base).at(-1),'simple_plugin.py'),"kind='changed'")
  await assert.rejects(env.finish(),/依赖环境已发生变化/)
})

test('without comparison consent no environment is prepared, cancellation never runs a tool',async t=>{
  const {options,journalPath,source}=await setup(t,prepared(local))
  const turn=async()=>{throw Error('untrusted original excluded')}
  await assert.rejects(learnPrecision({...options,topo:{deployment:'集中式'}},{turn}),/untrusted original excluded/)
  await assert.rejects(stat(journalPath+'.environment.json'),/ENOENT/)
  const canceled=new AbortController()
  canceled.abort()
  await assert.rejects(precisionEnvironment({signal:canceled.signal}).prepare(source),/abort/i)
})


test('trusted run prepares the snapshot before the first agent turn and preserves interrupted diagnostics',async t=>{
  const {options,journalPath}=await setup(t,prepared("kind='stable'"))
  const report=async()=>JSON.parse(await readFile(journalPath+'.environment.json','utf8'))
  let observed
  await assert.rejects(learnPrecision({...options,topo:{deployment:'集中式'},trustedComparison:true},{
    turn:async()=>{observed=await report();throw Error('stop after prep')},
  }),/stop after prep/)
  assert.equal(observed.mode,'snapshot')
  assert.equal(observed.phase,'ready')
  assert.equal((await report()).phase,'incomplete')
})

test('static distribution metadata is a last resort, bound to the root, offline, and checked for drift',async t=>{
  set(t,'PANGEA_PRECISION_WHEELS')
  set(t,'PANGEA_PRECISION_WHEELHOUSE')
  const headers='Metadata-Version: 2.2\nName: indoor\nVersion: 0.1\nRequires-Python: >=3.10\n'
  const data=headers+'Requires-Dist: fog>=1.0\nRequires-Dist: lake ; python_version < "3.13"\n'
  const {source,env,project}=await setup(t,{'PKG-INFO':data,'scripts/PKG-INFO':headers+'Requires-Dist: ignored\n',
    'scripts/sub.py':'','setup.py':'raise RuntimeError("not a manifest")'},'scripts')
  await env.prepare(source)
  assert.equal(env.report.declarations,2)
  assert.deepEqual(Object.keys(env.report.documents),['PKG-INFO'])
  assert.equal(env.report.requiresPython,'>=3.10')
  assert.equal(env.report.mode,'stdlib')
  await writeFile(path.join(project,'PKG-INFO'),data+'Requires-Dist: extra\n')
  await assert.rejects(env.finish(),/Source changed/)
  for(const invalid of ['Dynamic: Requires-Dist','Name: duplicate','Requires-Dist: --index-url private',
    'Requires-Dist: other @ https://example.invalid/pkg','Requires-Dist: file:///tmp/local']){
    const {source,env}=await setup(t,{'PKG-INFO':data+invalid+'\n'})
    await env.prepare(source)
    assert.equal(env.report.declarations,0)
    assert.equal(env.report.unsupported,1)
  }
  const first=await setup(t,{'PKG-INFO':data,'requirements.txt':'primary==2.0'})
  await first.env.prepare(first.source)
  assert.equal(first.env.report.declarations,1)
  assert.deepEqual(Object.keys(first.env.report.documents),['requirements.txt'])
})
