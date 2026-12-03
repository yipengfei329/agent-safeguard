import test from 'node:test';import assert from 'node:assert/strict';
import {compile,defaults,migrateRules,createSessionState} from '../dist/core.js';
import {createIPLabels,transformIPs} from '../src/redaction.js';
import ipaddr from 'ipaddr.js';
function config(){const c=migrateRules(defaults,{redactIds:['network.address']});for(const r of c.rules){r.sources=r.sources.filter(s=>s!=='prompt.context');if(r.detector.kind==='ip'){r.detector.mode='any';delete r.detector.country;delete r.detector.onUnknown;delete r.detector.cidrs;}}return c;}
const wrap=s=>({result:{stdout:s,stderr:'',interrupted:false},text:s,ref:17});
const ips=['203.0.113.17','198.51.100.21','2001:db8::7','::ffff:203.0.113.17','2001:db8::7%synthetic0'];
for(const ip of ips)for(const format of [x=>`peer=${x}`,x=>`连接成功 remote=[${x}]:3210`,x=>`network address [${x}]`,x=>`endpoint=http://[${x}]:8080/health`,x=>`peer=${x}.`,x=>JSON.stringify({peer:x})])test(`redact supported address ${ip} ${format(ip)}`,()=>{const d=compile(config()).inspectAndTransform(wrap(format(ip)),'tool.result','Bash');assert.equal(d.kind,'redacted');assert(!JSON.stringify(d.value).includes(ip));assert(JSON.stringify(d.value).includes('[IP_'));});
for(const shape of [s=>wrap(s),s=>({result:{stdout:'clean',stderr:s,interrupted:false},isError:true}),s=>JSON.stringify({peer:s}),s=>({peers:[s,s]})])test('repeat references replaced completely in structured data',()=>{const d=compile(config()).inspectAndTransform(shape('peer=203.0.113.17 remote=203.0.113.17'));assert.equal(d.kind,'redacted');assert(!JSON.stringify(d.value).includes('203.0.113.17'));});
for(const text of ['😀 peer=203.0.\\u0031\\u00313.17','peer=203.0.\x1b[31m113.17','peer=203.0.113.17 remote=198.51.100.9','{"peer":"203.0.113.17","nested":"{\\"peer\\":\\"203.0.113.17\\"}"}'])test('normalization and multiple locations '+JSON.stringify(text),()=>{const d=compile(config()).inspectAndTransform(wrap(text));assert.equal(d.kind,'redacted');assert(!JSON.stringify(d.value).includes('203.0.113.17'));assert(!compile(config()).scan(d.value).blocked);});
for(const text of ['const peer="203.0.113.17";','curl http://203.0.113.17','203.0.113.17','{"peer":"203.0.113.17","peer":"clean"}','{"203.0.113.17":"value"}','{"peer":"203.0.113.17"','["203.0.113.17"'])test('ambiguous/code/key outputs withheld '+text,()=>{assert.equal(compile(config()).inspectAndTransform(wrap(text)).kind,'withhold');});
test('bracketed host hints and bracketed log prefixes do not break IP redaction',()=>{
 const engine=compile(config());
 const withHint={
  ref:22,
  result:{
   stdout:'    time=2026-01-15T12:00:00.123+08:00 level=INFO msg="direct QUIC IPv6 endpoint listening" addr=[2001:db8::7]:51649\n[exited with code 0]\n',
   stderr:'',
   interrupted:false,
   staleReadFileStateHint:"[This command modified 1 file you've previously read: e2e/fixture_test.go. Read it again before editing.]"
  },
  text:'    time=2026-01-15T12:00:00.123+08:00 level=INFO msg="direct QUIC IPv6 endpoint listening" addr=[2001:db8::7]:51649\n[exited with code 0]\n'
 };
 const d1=engine.inspectAndTransform(withHint,'tool.result','Bash');
 assert.equal(d1.kind,'redacted');
 assert(d1.value.result.stdout.includes('addr=[[IP_1]]:51649'));
 const d2=engine.inspectAndTransform(wrap('[INFO] connection established peer=203.0.113.17'),'tool.result','Bash');
 assert.equal(d2.kind,'redacted');
 assert.equal(d2.value.result.stdout,'[INFO] connection established peer=[IP_2]');
});

const testAddressLog = '    time=2026-01-15T12:00:00.123+00:00 level=INFO msg="IPv6 endpoint listening" addr=[2001:db8::7]:8080';
const testNetworkLine = `20-${testAddressLog}`;
const testFailure = '21:--- FAIL: TestSynthetic (0.10s)\n22-    fixture_test.go:12: failed {detail:\n23-    end}\n24-    testing.tRunner(0x1, {0x2})';
const mixedTestLog = `=== TestSynthetic\n${testNetworkLine}\n${testFailure}\n--\n${testNetworkLine}`;

test('a Playwright title or adjacent source does not make a structured address record ambiguous', () => {
 const engine = compile(config());
 const excerpt = `${testAddressLog}\n  1) test.spec.ts:8:3 › a test failed; includes a diagnostic title\n`;
 const source = 'const setup = () => { return {active: true}; };\n';
 for (const text of [excerpt, excerpt+source, source+excerpt]) {
  const decision=engine.inspectAndTransform(wrap(text),'tool.result','Bash');
  assert.equal(decision.kind,'redacted');
  assert.equal(decision.value.result.stdout,text.replace('2001:db8::7','[IP_1]'));
 }
});

test('complete log records support quoted messages, additional fields and ANSI framing', () => {
 const engine=compile(config());
 const text='\x1b[32m'+testAddressLog.replace('IPv6 endpoint listening','setup {step}; connected').replace(' addr=', ' request_id=fixture addr=')+' scope=local\x1b[0m\nconst phase = () => {};';
 const decision=engine.inspectAndTransform(wrap(text),'tool.result','Bash');
 assert.equal(decision.kind,'redacted');
 assert.equal(decision.value.result.stdout,text.replace('2001:db8::7','[IP_1]'));
});

test('redact complete network records in numbered test failures with stack frames', () => {
 const decision = compile(config()).inspectAndTransform(wrap(mixedTestLog), 'tool.result', 'Bash');
 assert.equal(decision.kind, 'redacted');
 assert.equal(decision.value.result.stdout, mixedTestLog.replaceAll('2001:db8::7', '[IP_1]'));
 const error = {isError:true, result:`Error: Exit code 7\n${mixedTestLog}`, text:`Exit code 7\n${mixedTestLog}`};
 const errorDecision = compile(config()).inspectAndTransform(error, 'tool.result', 'Bash');
 assert.equal(errorDecision.kind, 'redacted');
 assert.equal(errorDecision.value.result, error.result.replaceAll('2001:db8::7', '[IP_1]'));
 assert.equal(errorDecision.value.text, error.text.replaceAll('2001:db8::7', '[IP_1]'));
});

test('numbered test failures still require every hit to be in an eligible record', () => {
 const engine = compile(config());
 for (const text of [
  `${testNetworkLine.replace(']:8080', ':8080')}\n${testFailure}`,
  `${testNetworkLine.replace('    time=', '    var time=')}\n${testFailure}`,
  `${mixedTestLog}\n25-    peer=203.0.113.17`,
  `${mixedTestLog}\n25-    curl http://198.51.100.9`,
  `${testNetworkLine.replace(' addr=', ' payload=')}\n${testFailure}`,
  `${testNetworkLine.replace('IPv6 endpoint listening','diagnostic 203.0.113.17')}\n${testFailure}`,
 ]) assert.equal(engine.inspectAndTransform(wrap(text), 'tool.result', 'Bash').kind, 'withhold', text);
 assert.equal(engine.inspectAndTransform(wrap(`${mixedTestLog}\n25-    password=sY9!nT4_hE7#tI2-cK8`)).rule, 'security.credentials');
});

const grepSource = 'e2e/fixture.go:18:    fields := []string{"message", "send"}';
const testTail = `${testAddressLog}\nFAIL\texample.invalid/test/e2e\t0.118s\nFAIL\n`;

test('preserve grep source and redact complete network records with or without a test footer', () => {
 const engine = compile(config());
 for(const log of [testTail,testAddressLog]){
  const decision = engine.inspectAndTransform(wrap(`${grepSource}\n${log}`), 'tool.result', 'Bash');
  assert.equal(decision.kind, 'redacted');
  assert.equal(decision.value.result.stdout, `${grepSource}\n${log.replace('2001:db8::7', '[IP_1]')}`);
 }
});

test('mixed grep and test output still withholds source addresses and ambiguous output', () => {
 const engine = compile(config());
 for (const text of [
  `${grepSource} + "203.0.113.17"\n${testTail}`,
  `e2e/fixture.go:21:var peer = "203.0.113.17"\n${testTail}`,
  `${grepSource}\nfunc synthetic() { send("203.0.113.17") }\n${testTail}`,
  `${grepSource}\npeer=203.0.113.17\n${testTail}`,
 ]) assert.equal(engine.inspectAndTransform(wrap(text), 'tool.result', 'Bash').kind, 'withhold', text);
 assert.equal(engine.inspectAndTransform(wrap(`${grepSource}\npassword=sY9!nT4_hE7#tI2-cK8\n${testTail}`)).rule, 'security.credentials');
});

test('block rule wins even if redact rule came first',()=>{const c=config();c.rules.push({id:'custom.overlap',enabled:true,sources:['tool.result'],action:'block',detector:{kind:'exact',values:['203.0.113.17'],caseSensitive:true}});for(const rules of [c.rules,[...c.rules].reverse()]){const d=compile({...c,rules}).inspectAndTransform(wrap('peer=203.0.113.17'));assert.equal(d.kind,'withhold');assert.equal(d.rule,'custom.overlap');}});
for(const adjacent of ['password=sY9!nT4_hE7#tI2-cK8','hostname: SyntheticHost','device_id=SYNTHETIC123456'])test('other sensitive rule cannot be hidden '+adjacent,()=>{assert.equal(compile(config()).inspectAndTransform(wrap('peer=203.0.113.17\n'+adjacent)).kind,'withhold');});
test('no mutation, stable labels, mapped IP shares label',()=>{const e=compile(config()),value=wrap('peer=203.0.113.17 remote=::ffff:203.0.113.17'),before=structuredClone(value);const a=e.inspectAndTransform(value),b=e.inspectAndTransform(wrap('peer=203.0.113.17'));assert.deepEqual(value,before);assert.equal(a.value.result.stdout,'peer=[IP_1] remote=[IP_1]');assert.equal(b.value.result.stdout,'peer=[IP_1]');});
test('safe outputs unchanged and scope respected',()=>{const c=config();c.rules.find(r=>r.action==='redact').tools=['Bash'];const e=compile(c);assert.equal(e.inspectAndTransform(wrap('build ok'),'tool.result','Bash').kind,'pass');assert.equal(e.inspectAndTransform(wrap('peer=203.0.113.17'),'tool.result','Read').kind,'pass');assert(e.scan('peer=203.0.113.17','user.prompt').blocked);});
test('all exclusions remain local to each address',()=>{const d=compile(config()).inspectAndTransform(wrap('peer=127.0.0.1 remote=203.0.113.17'));assert.equal(d.kind,'redacted');assert(d.value.result.stdout.includes('127.0.0.1'));});
test('final notice is rechecked against custom rules',()=>{const c=config();c.rules.push({id:'custom.notice',enabled:true,sources:['tool.result'],action:'block',detector:{kind:'exact',values:['instance-local labels'],caseSensitive:true}});assert.equal(compile(c).inspectAndTransform(wrap('peer=203.0.113.17')).kind,'withhold');});
test('label capacity never returns original',()=>{const labels=createIPLabels(1);assert.equal(labels.get(ipaddr.parse('203.0.113.17')),'[IP_1]');assert.throws(()=>labels.get(ipaddr.parse('203.0.113.18')),/capacity/);});
test('expired shared deadline and text budget stop transformation',()=>{const args={matches:()=>true,labels:createIPLabels(),limits:defaults.limits,deadline:Date.now()-1};assert.throws(()=>transformIPs('peer=203.0.113.17',args),/timeout/);assert.throws(()=>transformIPs('peer=203.0.113.17',{...args,deadline:Date.now()+100,limits:{...defaults.limits,maxTextBytes:8}}),/text-limit/);});
test('cycles and unsupported mixed content withheld',()=>{const cycle={peer:'203.0.113.17'};cycle.self=cycle;for(const v of [cycle,{peer:'203.0.113.17',type:'image',data:'opaque'}])assert.equal(compile(config()).inspectAndTransform(v).kind,'withhold');});
for(const change of [c=>c.schemaVersion=1,c=>c.rules.find(r=>r.action==='redact').sources.push('user.prompt'),c=>c.rules.find(r=>r.action==='redact').detector={kind:'builtin',name:'credentials'},c=>delete c.policy.recovery])test('reject unsafe schema/actions '+String(change),()=>{const c=config();change(c);assert.throws(()=>compile(c));});
test('migration preserves input rule id, policy, tools and does not mutate',()=>{const c=structuredClone(defaults),original=structuredClone(c),m=migrateRules(c,{redactIds:['network.address']});assert.deepEqual(c,original);assert.equal(m.rules.find(r=>r.id==='network.address').action,'block');assert.deepEqual(m.rules.find(r=>r.action==='redact').detector,c.rules[0].detector);compile(m);assert.throws(()=>migrateRules(c,{redactIds:['absent']}));});
const human={text:'continue',origin:{kind:'composer'}};
function active(){const s=createSessionState();assert.equal(s.preparePrompt(human),null);const ticket=s.commitPrompt(human);assert(ticket);s.start({turnId:'one'});s.finishPrompt(ticket);return s;}
test('pause needs turn complete and drained tools, old tokens stay invalid',()=>{const s=active(),old=s.begin({});s.pause(old,'network.address');assert.equal(s.preparePrompt(human),'recovery.wait');s.complete({turnId:'one'});assert.equal(s.preparePrompt(human),'recovery.wait');s.finish(old);assert.equal(s.preparePrompt(human),null);assert(s.commitPrompt(human));s.start({turnId:'two'});assert(s.step({turnId:'two'}));assert(!s.step({turnId:'one'}));assert(!s.valid(old));assert.equal(s.stats.resumes,1);});
for(const kind of ['plugin','peer','peer-send-message','task-notification','scheduled-trigger','coordinator','channel','unclassified',undefined])test('untrusted origin cannot recover '+kind,()=>{const s=active(),o=s.begin({});s.pause(o,'network.address');s.finish(o);s.complete({turnId:'one'});assert.equal(s.preparePrompt({text:'continue',origin:kind?{kind}:undefined}),'recovery.user-required');assert(s.blocked);});
for(const kind of ['composer','bridge','sdk'])test('trusted host ingress recovers '+kind,()=>{const s=active();s.pauseCurrent('network.address');s.complete({turnId:'one'});const e={text:'continue',origin:{kind}};assert.equal(s.preparePrompt(e),null);assert(s.commitPrompt(e));assert(!s.blocked);});
test('meta and command messages cannot recover',()=>{for(const extra of [{isMeta:true},{command:{name:'x',args:''}}]){const s=active();s.pauseCurrent('rule');s.complete({turnId:'one'});assert.equal(s.preparePrompt({...human,...extra}),'recovery.user-required');}});
test('agents prevent early recovery and retain old ownership',()=>{const s=active();s.actorStart('a');s.pauseCurrent('rule');s.complete({turnId:'one'});assert.equal(s.preparePrompt(human),'recovery.wait');s.actorStop('a');assert.equal(s.preparePrompt(human),null);s.commitPrompt(human);s.start({turnId:'two'});assert.equal(s.begin({agentId:'a'}),null);s.start({turnId:'late',agentId:'a'});assert(!s.step({turnId:'late'}));});
test('fault and context barriers cannot be cleared by new prompt',()=>{for(const reason of ['inspection.failed','context.blocked']){const s=active();s.pauseCurrent(reason,true);s.complete({turnId:'one'});assert.equal(s.preparePrompt(human),'recovery.health-required');assert.equal(s.healthRestored(),reason!=='context.blocked');}});
test('end is permanent and concurrent prompt preparation is rejected',()=>{const s=createSessionState();assert.equal(s.preparePrompt(human),null);assert.equal(s.preparePrompt(human),'recovery.busy');s.cancelPrompt();assert.equal(s.preparePrompt(human),null);s.end();assert.equal(s.preparePrompt(human),'session.ended');});
// Seeded scheduling corpus: vary finish order and ensure no old owner becomes valid.
for(let seed=0;seed<32;seed++)test('parallel recovery permutation '+seed,()=>{const s=active(),owners=Array.from({length:4},()=>s.begin({}));s.pause(owners[seed%4],'rule');if(seed&1)s.complete({turnId:'one'});const order=[0,1,2,3].sort((a,b)=>((a*7+seed)%5)-((b*7+seed)%5));for(const i of order){assert(!s.valid(owners[i]));s.finish(owners[i]);}s.complete({turnId:'one'});assert.equal(s.preparePrompt(human),null);s.commitPrompt(human);s.start({turnId:'two'});for(const o of owners)assert(!s.valid(o));assert(s.step({turnId:'two'}));});

test('completed turns do not consume lifetime tracking capacity or authorize late steps',()=>{const s=createSessionState();for(let i=0;i<4200;i++){s.start({turnId:String(i)});s.complete({turnId:String(i)});}assert(!s.blocked);assert(!s.step({turnId:'4199'}));});
test('large replacement capacity is a fault rather than ordinary recoverable denial',()=>{const c=config();c.limits.maxTextBytes=4194304;const text=Array.from({length:4097},(_,i)=>`peer=203.${Math.floor(i/256)}.${i%256}.17`).join('\n');const d=compile(c).inspectAndTransform(wrap(text));assert.equal(d.kind,'withhold');assert.equal(d.rule,'inspection.failed');assert(['redaction.capacity','inspection.timeout'].includes(d.reason));});
test('context barrier survives later faults and cannot be cleared by health check',()=>{for(const reason of ['context.blocked','context.hook.failed']){const s=active();s.pauseCurrent(reason,true);s.complete({turnId:'one'});s.pauseCurrent('tool.hook.failed',true);assert(!s.healthRestored());assert.equal(s.preparePrompt(human),'recovery.health-required');}});
test('automatic root continuation after recovery cannot inherit new epoch authorization',()=>{const s=active();s.pauseCurrent('rule');s.complete({turnId:'one'});s.preparePrompt(human);s.commitPrompt(human);s.start({turnId:'two'});s.complete({turnId:'two'});s.start({turnId:'automatic-late'});assert(!s.step({turnId:'automatic-late'}));});
for(const kind of ['composer','bridge','sdk','plugin','task-notification',undefined])test('timeout self-check trusts only a drained user boundary: '+kind,()=>{const s=active(),owner=s.begin({}),e={text:'safe',origin:kind?{kind}:undefined};s.pause(owner,'inspection.timeout',true);assert(!s.canRecheckTimeout(e));s.finish(owner);assert(!s.canRecheckTimeout(e));s.complete({turnId:'one'});assert.equal(s.canRecheckTimeout(e),['composer','bridge','sdk'].includes(kind));assert(s.blocked);});
for(const reason of ['inspection.exception','inspection.text-limit','inspection.node-limit','inspection.depth-limit','recovery.capacity','context.blocked','tool.hook.failed'])test('other faults cannot become timeout self-checks: '+reason,()=>{const s=active();s.pauseCurrent(reason,true);s.complete({turnId:'one'});assert(!s.canRecheckTimeout(human));});
test('timeout self-check does not waive context barriers or surviving agents',()=>{const s=active();s.actorStart('a');s.pauseCurrent('inspection.timeout',true);s.complete({turnId:'one'});assert(!s.canRecheckTimeout(human));s.actorStop('a');assert(s.canRecheckTimeout(human));s.pauseCurrent('context.blocked',true);s.pauseCurrent('inspection.timeout',true);assert(!s.canRecheckTimeout(human));});
test('timeout self-check still requires new prompt grant and leaves old tokens invalid',()=>{const s=active(),old=s.begin({});s.pause(old,'inspection.timeout',true);s.finish(old);s.complete({turnId:'one'});assert(s.canRecheckTimeout(human));assert(s.healthRestored());assert(s.blocked);s.preparePrompt(human);s.commitPrompt(human);s.start({turnId:'new'});assert(s.step({turnId:'new'}));assert(!s.valid(old));});

test('accepted submissions without a model turn never leave a busy grant',()=>{
 const s=createSessionState();
 for(let i=0;i<20;i++){assert.equal(s.preparePrompt(human),null);const ticket=s.commitPrompt(human);assert.equal(s.preparePrompt(human),'recovery.busy');assert(!s.admission().awaitingTurn);s.finishPrompt(ticket);assert(!s.admission().submitting);}
});
test('initial in-turn submissions do not require another turn.start',()=>{
 const s=active();
 for(let i=0;i<4;i++){const e={...human,turnId:'one'};assert.equal(s.preparePrompt(e),null);const ticket=s.commitPrompt(e);s.finishPrompt(ticket);assert(s.step({turnId:'one'}));}
 s.complete({turnId:'one'});assert.equal(s.preparePrompt(human),null);
});
test('late completion of an old submission cannot clear the new submission',()=>{
 const s=createSessionState();s.preparePrompt(human);const old=s.commitPrompt(human);s.finishPrompt(old);
 s.preparePrompt(human);const current=s.commitPrompt(human);s.finishPrompt(old);
 assert.equal(s.preparePrompt(human),'recovery.busy');s.finishPrompt(current);assert.equal(s.preparePrompt(human),null);
});
function recovering(){const s=active();s.pauseCurrent('rule');s.complete({turnId:'one'});assert.equal(s.preparePrompt(human),null);return {s,ticket:s.commitPrompt(human)};}
test('recovery grant expires when submission finishes without starting a turn',()=>{
 const {s,ticket}=recovering();assert(s.admission().awaitingTurn);s.finishPrompt(ticket);assert(!s.admission().awaitingTurn);
 s.start({turnId:'automatic'});assert(!s.step({turnId:'automatic'}));s.complete({turnId:'automatic'});
 assert.equal(s.preparePrompt(human),null);const next=s.commitPrompt(human);s.start({turnId:'safe'});s.finishPrompt(next);assert(s.step({turnId:'safe'}));
});
test('recovery grant starts exactly one root turn, never a late continuation',()=>{
 const {s,ticket}=recovering();s.start({turnId:'safe'});s.finishPrompt(ticket);assert(s.step({turnId:'safe'}));s.complete({turnId:'safe'});
 s.start({turnId:'late'});assert(!s.step({turnId:'late'}));assert(!s.step({turnId:'one'}));
});
for(const extra of [{turnId:'safe'},{wait:true},{}])test('post-recovery in-turn submissions wait without creating grants '+JSON.stringify(extra),()=>{
 const {s,ticket}=recovering();s.start({turnId:'safe'});s.finishPrompt(ticket);
 assert.equal(s.preparePrompt({...human,...extra}),'recovery.wait');assert(!s.admission().awaitingTurn);
 s.complete({turnId:'safe'});assert.equal(s.preparePrompt(human),null);
});
for(const origin of ['plugin','peer','task-notification',undefined])test('expired grant cannot be renewed by untrusted origin '+origin,()=>{
 const {s,ticket}=recovering();s.finishPrompt(ticket);assert.equal(s.preparePrompt({text:'synthetic',origin:origin?{kind:origin}:undefined}),'recovery.user-required');assert(!s.admission().awaitingTurn);
});
test('health check cannot clear an unresolved submission or context barrier',()=>{
 const s=createSessionState();s.preparePrompt(human);const ticket=s.commitPrompt(human);s.pauseCurrent('inspection.timeout',true);assert(!s.healthRestored());s.finishPrompt(ticket);assert(s.healthRestored());
 s.pauseCurrent('context.blocked',true);assert(!s.healthRestored());
});
test('clean inspectAndTransform scans original result once when redact rules are active',()=>{
 let reads=0;
 const payload={result:{filePath:'/synthetic/engine.go',get originalFile(){reads++;return 'package kernel\nfunc Run() error { return nil }\n';}}};
 const d=compile(config()).inspectAndTransform(payload,'tool.result','Edit');
 assert.equal(d.kind,'pass');
 assert.equal(reads,1);
});
test('deferred redact hit yields to later blocking rule, preserves observe rules, and fails closed on later faults',()=>{
 const c=config();
 c.rules.push({id:'custom.observe',enabled:true,sources:['tool.result'],action:'observe',detector:{kind:'exact',values:['OBSERVE_TAG'],caseSensitive:true}});
 const engine=compile(c);
 const blockedLater=engine.inspectAndTransform({first:'peer=203.0.113.17',second:'password=sY9!nT4_hE7#tI2-cK8'},'tool.result','Bash');
 assert.equal(blockedLater.kind,'withhold');
 assert.equal(blockedLater.rule,'security.credentials');
 const redacted=engine.inspectAndTransform(wrap('peer=203.0.113.17\nOBSERVE_TAG'),'tool.result','Bash');
 assert.equal(redacted.kind,'redacted');
 assert.deepEqual(redacted.observed,['custom.observe']);
 const cycle={peer:'203.0.113.17'};cycle.later=cycle;
 const faultAfterRedact=engine.inspectAndTransform(cycle,'tool.result','Bash');
 assert.equal(faultAfterRedact.kind,'withhold');
 assert.equal(faultAfterRedact.rule,'inspection.failed');
 assert.equal(faultAfterRedact.reason,'inspection.invalid-structure');
});
