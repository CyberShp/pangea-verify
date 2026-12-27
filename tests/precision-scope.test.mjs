import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,writeFile,realpath,rm,mkdir,readFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import path from 'node:path'
import {attestTrail,importTrails} from '../src/precision-scope.js'
import {stripLocale,typedValue,processTokens,shellJoin} from '../src/precision-argv.js'

test('only read dependencies with a complete path to a selected scenario are eligible',async t=>{
  const base=await realpath(await mkdtemp(path.join(tmpdir(),'dep-')))
  t.after(()=>rm(base,{recursive:true,force:true}))
  const scripts={
    'suite/cases/one.py':'raise SystemExit(1)\nfrom .. import lib',
    'suite/lib/__init__.py':'from . import engine',
    'suite/lib/engine.py':'from . import io',
    'suite/lib/io.py':'import suite.lib.engine',
    'unrelated.py':'from suite.lib import engine',
    'suite/cases/missing.py':'import unrelated'
  }
  const files=new Map()
  for(const [file,text] of Object.entries(scripts)){
    files.set(file,text.length)
    await mkdir(path.dirname(path.join(base,file)),{recursive:true})
    await writeFile(path.join(base,file),text)
  }
  const source={base,files,prefix:'suite/cases/',digest:async f=>scripts[f],confirm:async f=>assert.equal(await readFile(path.join(base,f),'utf8'),scripts[f])}
  const read=new Set([...files.keys()].slice(0,-1))
  read.delete('suite/lib/__init__.py')
  assert.equal((await importTrails(source,read)).has('suite/lib/io.py'),false)
  read.add('suite/lib/__init__.py')
  const trails=await importTrails(source,read)
  assert.equal(trails.has('unrelated.py'),false)
  const pathToIO=trails.get('suite/lib/io.py')
  assert.deepEqual(pathToIO.map(k=>k.line),[undefined,2,1,1])
  assert.equal((await attestTrail(source,pathToIO)).length,4)
  await writeFile(path.join(base,'suite/lib/engine.py'),'')
  await assert.rejects(attestTrail(source,pathToIO))
})
test('fixed locale and whole labels retain token boundaries without a second launcher',()=>{
  const argv=processTokens({portableArgv:['reporter','read',"测试 O'Brien"],env:{PATH:'host',LC_ALL:'C',LANG:'C'}})
  assert.deepEqual(argv.slice(0,3),['env','LANG=C','LC_ALL=C'])
  assert.equal(stripLocale(argv)[0],'reporter')
  const t={type:'label'}
  assert.equal(typedValue(t,argv.at(-1)),argv.at(-1))
  assert.match(shellJoin(argv),/O'\\''Brien|O'"'"'Brien/)
  for(const value of ['--help','$(exit)','red\nx','ab;cd',' '])assert.throws(()=>typedValue(t,value))
  for(const bad of [['PATH=C','reporter'],['LANG=C','bash'],['LANG=C','LANG=C','reporter'],['LC_ALL=bogus!','reporter'],['LANG=C','env']])assert.throws(()=>stripLocale(['env',...bad]))
})
