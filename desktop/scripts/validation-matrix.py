#!/usr/bin/env python3
"""Parity check: the same configs through Node and the embedded validator."""
import copy,json,pathlib,subprocess
root=pathlib.Path(__file__).resolve().parents[2]
exe=root/'desktop/target/release/agent-safeguard-desktop'
base=json.loads((root/'config/tool-results.json').read_text())
cases=[('valid-template',base)]
def add(name,change):
 cfg=copy.deepcopy(base);change(cfg);cases.append((name,cfg))
add('bad-cidr',lambda c:c['rules'][0]['detector'].update(excludeCidrs=['invalid']))
add('duplicate-id',lambda c:c['rules'].append(copy.deepcopy(c['rules'][0])))
add('bad-source',lambda c:c['rules'][0].update(sources=['unknown']))
add('tool-scope-on-prompt',lambda c:c['rules'][0].update(tools=['Bash']))
add('observe-preserved',lambda c:c['rules'][0].update(action='observe'))
add('unicode-values',lambda c:c['rules'][4]['detector'].update(values=['虚构标记😀','\ud800']))
add('rule-budget',lambda c:c['limits'].update(maxRules=1))
add('invalid-domain',lambda c:c['rules'][5]['detector'].update(suffixes=['invalid']))
add('extra-field',lambda c:c.update(unknown=True))
v2=json.loads((root/'config/redact-results.json').read_text())
cases.append(('valid-recovery-redaction',v2))
for name,change in [
 ('legacy-redact',lambda c:c.update(schemaVersion=1)),
 ('redact-input',lambda c:next(r for r in c['rules'] if r['action']=='redact').update(sources=['user.prompt'])),
 ('redact-credential',lambda c:next(r for r in c['rules'] if r['action']=='redact').update(detector={'kind':'builtin','name':'credentials'})),
 ('missing-recovery',lambda c:c['policy'].pop('recovery')),
 ('v2-disallow-inherit',lambda c:c['rules'][0].update(action='inherit')),
]:
 cfg=copy.deepcopy(v2);change(cfg);cases.append((name,cfg))
v3=json.loads((root/'config/dual-mode.json').read_text())
cases.append(('valid-dual-mode-redact',v3))
for name,change in [
 ('valid-dual-mode-block',lambda c:c['policy'].update(mode='block',onMatch='withhold-and-stop-turn')),
 ('valid-v3-exclude-values',lambda c:c['rules'][3]['detector'].update(excludeValues=['SYNTHETIC_SAFE_FIXTURE'])),
 ('valid-v3-exclude-suffixes',lambda c:c['rules'][5]['detector'].update(excludeSuffixes=['public.private.example.invalid'])),
 ('invalid-v3-exclude-domain',lambda c:c['rules'][5]['detector'].update(excludeSuffixes=['bad_domain'])),
 ('invalid-v3-missing-mode',lambda c:c['policy'].pop('mode')),
 ('invalid-v3-unknown-mode',lambda c:c['policy'].update(mode='invalid')),
]:
 cfg=copy.deepcopy(v3);change(cfg);cases.append((name,cfg))
node="import {compile} from './dist/core.js';import {readFileSync} from 'node:fs';try{compile(JSON.parse(readFileSync(0,'utf8')))}catch{process.exitCode=2}"
for name,cfg in cases:
 text=json.dumps(cfg)
 reference=subprocess.run(['node','--input-type=module','-e',node],cwd=root,input=text,text=True,capture_output=True)
 native=subprocess.run([str(exe),'--backend','validate'],cwd=root,input=text,text=True,capture_output=True)
 assert (reference.returncode==0)==json.loads(native.stdout)['ok'],(name,reference.returncode,native.stdout)
print(f'PASS: {len(cases)} validation cases agree with the original Node engine')
