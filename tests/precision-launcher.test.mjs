import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { preparePrecisionOpenCode } from '../src/index.js'

test('learning checks CLI configuration before a turn and applies read-only permissions to that child only', async t => {
  const folder = await mkdtemp(join(tmpdir(),'pv-precision-launch-'))
  t.after(() => rm(folder, {force:true,recursive:true}))
  const hostHome = process.env.HOME
  const env = { HOME:folder, PANGEA_TEAM_CONNECTION:'private', OPENCODE_CONFIG:join(folder,'missing') }
  const launch = args => ({program:process.execPath,args:['-e',[
    'const config = JSON.parse(process.env.OPENCODE_CONFIG_CONTENT)',
    'const result = {home:process.env.HOME,share:config.share,permission:config.permission,connection:process.env.PANGEA_TEAM_CONNECTION}',
    'process.stdin.resume()',
    'console.log(JSON.stringify({sessionID:"ses_fixture",type:"text",part:{text:JSON.stringify(result)}}))'
  ].join('\n'),...args]})
  await assert.rejects(preparePrecisionOpenCode({env,launch}), /OpenCode.*配置/)
  delete env.OPENCODE_CONFIG
  const turn = await preparePrecisionOpenCode({env,launch})
  const result = await turn({folder,prompt:'read'})
  assert.deepEqual(JSON.parse(result.answer), {home:folder,share:'disabled',
    permission:{'*':'deny', read:'allow',glob:'allow',grep:'allow',external_directory:'deny',bash:'deny',edit:'deny'}})
  assert.equal(process.env.HOME,hostHome)
})
