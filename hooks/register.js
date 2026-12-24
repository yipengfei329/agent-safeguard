import {compile,defaults,createSessionState,safeRule,safeReason,diagnosticCause,nextAction,actionText,refusal} from '../dist/core.js';
// Desktop bridge config is installed locally with the plugin. Detection never waits
// for reports; the desktop is not part of the decision path.
async function desktopConfig($) {
  const path=$.plugin.root+'/local/desktop.json';
  if(!(await $.fs.exists(path)))return null;
  const raw=await $.fs.read(path,{length:8193});
  if(raw.length>8192)throw Error('BRIDGE_CONFIG');
  const c=JSON.parse(raw);
  if(c.schema!==1||typeof c.rulesPath!=='string'||typeof c.statusDir!=='string')throw Error('BRIDGE_CONFIG');
  return c;
}
function label(value, limit=160) {
  return typeof value==='string'?value.slice(0,limit).replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g,' ').replace(/[\ud800-\udbff]$/,'').trim():null;
}
function promptTitle(text) {
  if(typeof text!=='string')return null;
  const cleaned=text.replace(/<([a-zA-Z0-9_-]+)(?:\s[^>]*)?>[\s\S]*?<\/\1>/g,' ');
  const line=cleaned.split(/\r?\n/).map(s=>s.trim()).find(s=>s&&!s.startsWith('/'));
  return line?label(line.replace(/\s+/g,' '),60):null;
}
const BASH_ALLOWED=new Set(['stdout','stderr','interrupted','isImage','dangerouslyDisableSandbox','returnCodeInterpretation','noOutputExpected','memoryLimitNote','triggeredNote','staleReadFileStateHint','ghRateLimitHint']);
const READ_FILE_ALLOWED=new Set(['filePath','content','numLines','startLine','totalLines','truncated','encoding']);
const GREP_ALLOWED=new Set(['mode','numFiles','filenames','content','numLines','totalLines','totalFiles','count','appliedLimit','appliedOffset','truncated']);
const GLOB_ALLOWED=new Set(['filenames','durationMs','numFiles','truncated','totalMatches','countIsComplete']);
const EDIT_ALLOWED=new Set(['filePath','oldString','newString','originalFile','structuredPatch','userModified','replaceAll','gitDiff']);
const WRITE_ALLOWED=new Set(['type','filePath','content','structuredPatch','originalFile','userModified','gitDiff']);
function onlyAllowedKeys(obj,allowed){
  return Object.keys(obj).every(k=>obj[k]==null||allowed.has(k));
}
// Format a verified redacted tool output without retaining host `ref` or raw `text`.
function formatRedactedToolResult(tool,result,decision,allowExtendedTools){
  const r=result.result;
  const externalBash=r&&typeof r==='object'&&!onlyAllowedKeys(r,BASH_ALLOWED);
  if(tool==='Bash'&&!externalBash&&!r?.isImage&&(result.isError&&typeof r==='string'||r&&typeof r==='object'&&typeof r.stdout==='string'&&typeof r.stderr==='string')){
    if(result.isError)return {deny:decision.notice+'\n'+String(decision.value.text??decision.value.result)};
    return {result:decision.value.result,context:[...(decision.value.context||[]),decision.notice]};
  }
  if(!allowExtendedTools)return null;
  if(result.isError&&(typeof r==='string'||typeof result.text==='string')){
    return {deny:decision.notice+'\n'+String(decision.value.text??decision.value.result)};
  }
  if(typeof r==='string'&&!result.isError){
    return {result:decision.value.result,context:[...(decision.value.context||[]),decision.notice]};
  }
  if(!r||typeof r!=='object')return null;
  if(tool==='Read'&&r.type==='text'&&onlyAllowedKeys(r,new Set(['type','file']))&&r.file&&typeof r.file==='object'&&typeof r.file.content==='string'&&onlyAllowedKeys(r.file,READ_FILE_ALLOWED)){
    return {result:decision.value.result,context:[...(decision.value.context||[]),decision.notice]};
  }
  if(tool==='Grep'&&['content','files_with_matches','count'].includes(r.mode)&&Array.isArray(r.filenames)&&onlyAllowedKeys(r,GREP_ALLOWED)){
    return {result:decision.value.result,context:[...(decision.value.context||[]),decision.notice]};
  }
  if(tool==='Glob'&&Array.isArray(r.filenames)&&typeof r.numFiles==='number'&&onlyAllowedKeys(r,GLOB_ALLOWED)){
    return {result:decision.value.result,context:[...(decision.value.context||[]),decision.notice]};
  }
  if(tool==='Edit'&&typeof r.filePath==='string'&&Array.isArray(r.structuredPatch)&&onlyAllowedKeys(r,EDIT_ALLOWED)){
    return {result:decision.value.result,context:[...(decision.value.context||[]),decision.notice]};
  }
  if(tool==='Write'&&typeof r.filePath==='string'&&typeof r.content==='string'&&onlyAllowedKeys(r,WRITE_ALLOWED)){
    return {result:decision.value.result,context:[...(decision.value.context||[]),decision.notice]};
  }
  if(Array.isArray(r.content)&&r.content.length>0&&onlyAllowedKeys(r,new Set(['content','isError']))&&r.content.every(b=>b&&typeof b==='object'&&b.type==='text'&&typeof b.text==='string'&&onlyAllowedKeys(b,new Set(['type','text','annotations'])))){
    if(result.isError||r.isError){
      return {deny:decision.notice+'\n'+decision.value.result.content.map(b=>b.text).join('\n')};
    }
    return {result:decision.value.result,context:[...(decision.value.context||[]),decision.notice]};
  }
  return null;
}
async function startReports($, snapshot, lifecycle) {
  try {
    const c=await desktopConfig($);if(!c)return;
    const id=crypto.randomUUID();let sequence=0,inFlight=false,lastWrite=0,dirty=true,eventWritten=false,urgentQueued=false;
    const publish=async()=>{
      if(inFlight||(!dirty&&Date.now()-lastWrite<15000))return;
      inFlight=true;dirty=false;
      const state=snapshot(),now=Date.now();let succeeded=false;
      const row={schema:2,session:id,sequence:++sequence,updatedAt:now,...state};
      try {
        if(state.schema>=3){
          while(lifecycle.events.length){const event=lifecycle.events[0];const archived={...row,session:event.recordId,interception:event,lastRule:event.ruleId,lastEvent:event.event,diagnostic:null};await $.fs.write(c.statusDir+'/interceptions/'+event.recordId+'.json',JSON.stringify(archived));lifecycle.events.shift();}
        }else if(state.interception&&!eventWritten){await $.fs.write(c.statusDir+'/interceptions/'+id+'.json',JSON.stringify(row));eventWritten=true;}
        await $.fs.write(c.statusDir+'/'+id+'.json',JSON.stringify(row));lastWrite=now;succeeded=true;
      }catch{dirty=true;}finally{inFlight=false;}
      // A block or final state queued behind a successful write gets a prompt flush.
      if(dirty&&succeeded&&(lifecycle.ended||snapshot().interception))void publish();
    };
    lifecycle.publish=(urgent=false)=>{
      dirty=true;
      if(urgent&&!eventWritten&&!urgentQueued){
        urgentQueued=true;
        try{$.clock.after(0,()=>{urgentQueued=false;void publish();});}catch{urgentQueued=false;}
      }
    };
    lifecycle.timer=$.clock.every(1000,()=>{void publish();});
    lifecycle.finish=()=>{dirty=true;lifecycle.timer.cancel();void publish();};
    // Metadata lookup is background work, never awaited by detection hooks.
    void Promise.allSettled([$.session.id(),$.session.root(),$.session.model()]).then(values=>{
      for(const [i,key] of ['hostSessionId','project','model'].entries()){
        if(values[i].status==='fulfilled'&&!lifecycle.identity[key])lifecycle.identity[key]=label(values[i].value,key==='project'?512:80);
      }
      dirty=true;
    });
    void publish();
    if(lifecycle.ended)lifecycle.finish();
  } catch { /* Observability failure never changes a detection decision. */ }
}
async function loadEngine($) {
  const bridge=await desktopConfig($);
  const path = bridge?.rulesPath || $.plugin.root + '/local/rules.json';
  if (!(await $.fs.exists(path))) {
    if (bridge) throw Error('BRIDGE_RULES_MISSING');
    return compile(defaults,{diagnostics:true});
  }
  const raw = await $.fs.read(path, {length:1048577});
  if (new TextEncoder().encode(raw).length > 1048576) throw Error('CONFIG_LIMIT');
  return compile(JSON.parse(raw),{diagnostics:true});
}
export function register(on){
  let engine={version:defaults.ruleSetVersion,schemaVersion:1,mode:'block',geoip:null},ready=false,blocked=false,lastRule=null,lastReason=null,lastLocation=null,initializing=null,lastEvent=null;const observed=new Set();
  const recovery=createSessionState();const modern=()=>engine.recovery==='next-safe-user-prompt';const locked=()=>modern()?recovery.blocked:blocked;
  const lifecycle={events:[],ended:false,timer:null,finish:null,identity:{agent:'Claude Code',hostSessionId:null,title:null,project:null,model:null,agentType:null}};let reporting=false,finalDecision=null,interception=null;const actors=new Map();
  let barrierCause=null,lastDetection=null,relatedRefusals=0;
  const PLUGIN_VERSION='0.4.0';
  const diagnostic=()=>({cause:barrierCause||lastDetection,relatedRefusals,nextAction:nextAction({ready,blocked:locked(),modern:modern(),ended:lifecycle.ended,barrier:recovery.barrier(),recovery:recovery.snapshot(),admission:recovery.admission()}),admission:recovery.admission()});
  const report=()=>({...(modern()?{schema:5,recovery:recovery.snapshot(),diagnostic:diagnostic()}:{}),identity:lifecycle.identity,interception,pluginVersion:PLUGIN_VERSION,ready,blocked:locked(),ended:lifecycle.ended,lastEvent:finalDecision?.event||barrierCause?.event||lastEvent,ruleVersion:engine.version,lastRule:safeRule(finalDecision?.rule||barrierCause?.rule||lastRule)});
  function capture(rule,event,tool,agentId){
    lastDetection=diagnosticCause(rule,lastReason,event,tool,lastLocation);
    if(interception&&!modern())return;
    const record={...(modern()?{recordId:crypto.randomUUID(),reason:lastDetection.reason,...(lastDetection.location?{location:lastDetection.location}:{})}:{}),at:Date.now(),ruleId:safeRule(rule),event,tool:lastDetection.tool,agentId:label(agentId,80),agentType:actors.get(agentId)||null,identity:{...lifecycle.identity}};
    // A rejected follow-up prompt must not relabel the original pause.
    if(!modern()||!barrierCause)interception=record;
    if(modern()&&lifecycle.events.length<32)lifecycle.events.push(record);
  }
  function pause(owner,reason,hard){const paused=recovery.pause(owner,reason,hard);if(paused)barrierCause??=lastDetection;return paused;}
  function pauseCurrent(reason,hard){recovery.pauseCurrent(reason,hard);barrierCause??=lastDetection;}
  function inspect(value,source,tool,agentId,event=source){const r=engine.scan(value,source,tool);if(r.blocked){lastRule=r.rule;lastReason=r.reason||null;lastLocation=r.location||null;lastEvent=event;capture(r.rule,event,tool,agentId);}for(const id of r.observed||[])observed.add(id);return r;}
  function fail(rule,event){blocked=true;lastRule=rule;lastReason=null;lastLocation=null;lastEvent=event;capture(rule,event);pauseCurrent(rule,true);notify();}
  // Existing host events supply identity; if host leaves session_title unset, use the first verified-clean user prompt line.
  let explicitTitle=false;
  on('classic.SessionStart',($,e,next)=>{const t=label(e.session_title);if(t){explicitTitle=true;lifecycle.identity.title=t;}const sid=label(e.session_id,80);if(sid)lifecycle.identity.hostSessionId=sid;const cwd=label(e.cwd,512);if(cwd)lifecycle.identity.project=cwd;const at=label(e.agent_type,80);if(at)lifecycle.identity.agentType=at;const m=label(e.model,80);if(m)lifecycle.identity.model=m;notify();return next(e);});
  on('classic.UserPromptSubmit',($,e,next)=>{const t=label(e.session_title);if(t){explicitTitle=true;lifecycle.identity.title=t;}notify();return next(e);});
  on('classic.CwdChanged',($,e,next)=>{lifecycle.identity.project=label(e.new_cwd,512);notify();return next(e);});
  on('classic.SubagentStart',($,e,next)=>{recovery.actorStart(e.agent_id);if(actors.size<64)actors.set(e.agent_id,label(e.agent_type,80));return next(e);});
  const notify=()=>lifecycle.publish?.(interception!==null);
  const deny=(effect='unknown',related=false,stale=false)=>{
    if(!modern())return {deny:'SAFEGUARD_BLOCKED'};
    if(related){relatedRefusals++;notify();}
    return {deny:refusal({effect,cause:stale?null:related?barrierCause:diagnostic().cause,action:diagnostic().nextAction,afterAction:nextAction({ready,blocked:locked(),modern:modern(),ended:lifecycle.ended,barrier:recovery.barrier(),recovery:{canResume:true},admission:{}}),related,stale})};
  };
  on('classic.SubagentStop',($,e,next)=>{recovery.actorStop(e.agent_id);return next(e);});
  on('session.start',async ($,e,next)=>{
    if(!reporting){reporting=true;lifecycle.identity.project=label(e.cwd,512);void startReports($,report,lifecycle);}
    await $.command.register({name:'agent-safeguard-status',description:'Show local safeguard status'});
    await $.command.register({name:'agent-safeguard-check',description:'Check safeguard health locally; never release held results'});
    engine = await (initializing ??= loadEngine($));
    ready = true;notify();
    return next(e);
  }).catch(()=>{ready=false;fail('initialization.failed','session.start');return {};});
  // Fixed diagnostic vocabulary is safe to display; never expose custom IDs.
  on('command.run',{command:'agent-safeguard-status'},()=>({text:JSON.stringify({pluginVersion:PLUGIN_VERSION,mode:engine.mode||'block',ready,blocked:locked(),recovery:modern()?recovery.snapshot():{state:blocked?'session-locked':'active'},diagnostic:diagnostic(),...(modern()?{promptAdmission:recovery.admission()}:{}),lastEvent:barrierCause?.event||lastEvent,ruleVersion:engine.version,geoip:engine.geoip,lastRule:safeRule(barrierCause?.rule||lastRule),lastReason:barrierCause?.reason||(lastReason?safeReason(lastReason):null),observedRules:[...new Set([...observed].map(safeRule))],coverage:'experimental-tool-and-context-guard'})}));
  on('command.run',{command:'agent-safeguard-check'},async($,e)=>{
    if(!['composer','bridge','sdk'].includes(e.origin?.kind))return {text:'SAFEGUARD_CHECK_USER_REQUIRED'};
    try{const candidate=await loadEngine($);const clean=candidate.scan('SAFEGUARD_HEALTH_PROBE','tool.result','Bash');if(clean.blocked)return {text:'SAFEGUARD_CHECK_FAILED'};
      if(!recovery.healthRestored())return {text:'SAFEGUARD_RECOVERY_WAIT: '+actionText(diagnostic().nextAction)};
      engine=candidate;ready=true;initializing=Promise.resolve(candidate);notify();return {text:'SAFEGUARD_HEALTH_OK: '+actionText(diagnostic().nextAction)+' Held results remain withheld.'};
    }catch{return {text:'SAFEGUARD_CHECK_FAILED'};}
  });
  on('turn.start',async ($,e,next)=>{recovery.start(e);return next(e);});
  on('turn.complete',($,e,next)=>{recovery.complete(e);notify();return next(e);});
  on('tool.call',async ($,e,next)=>{
    if(!ready||locked())return deny('input',locked());
    const owner=modern()?recovery.begin(e):null;if(modern()&&!owner)return deny('input',false,true);
    try{
      const inputCheck=inspect(e,'tool.input',e.tool,e.agentId);
      if(inputCheck.blocked){
        // In v3 Redact mode, non-fault input refusals (e.g. placeholder write-back)
        // refuse only this tool execution so Claude can self-correct without pausing.
        if(engine.schemaVersion>=3&&engine.mode==='redact'&&engine.onMatch==='redact-or-withhold'&&inputCheck.rule!=='inspection.failed'&&!inputCheck.explicitBlock){
          notify();return deny('input');
        }
        blocked=true;pause(owner,lastReason||lastRule,lastRule==='inspection.failed');notify();return deny('input');
      }
      const result=await next(e);
      if(locked()||(modern()&&!recovery.valid(owner)))return deny('result',locked(),!locked());
      const decision=engine.inspectAndTransform(result,'tool.result',e.tool);
      for(const id of decision.observed||[])observed.add(id);
      if(decision.kind==='pass')return result;
      if(decision.kind==='redacted'){
        // Do not retain ref: it points at the host's original, unsanitized messages.
        const formatted=formatRedactedToolResult(e.tool,result,decision,engine.schemaVersion>=3);
        if(formatted){
          if(modern()&&!recovery.valid(owner))return deny('result',locked(),!locked());
          recovery.stats.redactedResults++;recovery.stats.replacements+=decision.count;notify();
          return formatted;
        }
        decision.rule=decision.rule||'network.address';decision.reason='redaction.unsupported-result';
      }
      lastRule=decision.rule;lastReason=decision.reason||null;lastLocation=decision.location||null;lastEvent='tool.result';capture(lastRule,lastEvent,e.tool,e.agentId);
      // In v3 Redact mode, structural fallbacks withhold only this single tool result
      // and allow Claude to adjust and continue, while faults and explicit blocks pause.
      if(engine.schemaVersion>=3&&engine.mode==='redact'&&engine.onMatch==='redact-or-withhold'&&lastRule!=='inspection.failed'&&!decision.explicitBlock){
        notify();return deny('result');
      }
      // Return the refusal before stopping future model steps; do not abort
      // this dispatch and lose the reason to the host's cancellation placeholder.
      blocked=true;pause(owner,lastReason||lastRule,lastRule==='inspection.failed');notify();return deny('result');
    }catch{fail('tool.hook.failed','tool.call');return deny();}
    finally{recovery.finish(owner);notify();}
  }).catch(()=>{fail('tool.hook.failed','tool.call');return deny();});
  on('turn.step',async function* ($,e,next){
    if(!ready||locked()||(modern()&&!recovery.step(e))){yield {kind:'stop',stopReason:'end_turn',usage:null};return {turnId:e.turnId,index:e.index,answer:'',toolUses:[],stopReason:'end_turn',usage:null};}
    return yield* next(e);
  });
  on('prompt.submit',async ($,e,next)=>{
    let admission;
    engine = await (initializing ??= loadEngine($));
    ready = true;notify();
    if(!modern()&&blocked||inspect([e.text,...(e.context||[])],'user.prompt').blocked){
      if(!modern())blocked=true;else if(lastRule==='inspection.failed')pauseCurrent(lastRule,true);notify();
      return {drop:'SAFEGUARD_BLOCKED ['+safeRule(lastRule||'session.locked')+']; message not submitted. Edit the message. '+(modern()&&lastDetection?'Reason: '+lastDetection.reason+'. ':'')+actionText(diagnostic().nextAction)};
    }
    if(modern()){
      // Only a drained timeout can retry. This uses the existing rule snapshot,
      // never releases the held call, and follows a successful scan of this prompt.
      if(recovery.canRecheckTimeout(e)){
        const health=engine.scan('SAFEGUARD_HEALTH_PROBE','tool.result','Bash');
        if(!health.blocked)recovery.healthRestored();
      }
      const reason=recovery.preparePrompt(e);if(reason)return {drop:(['recovery.busy','recovery.wait'].includes(reason)?'SAFEGUARD_WAIT':'SAFEGUARD_PAUSED')+' ['+reason+']; '+(reason==='recovery.user-required'?'Use a new safe message from the trusted user input.':reason==='recovery.wait'?'This message was not queued. Wait for the current turn, tools and agents to end, then resend a safe message.':actionText(diagnostic().nextAction))};
      admission=recovery.commitPrompt(e);if(!admission)return {drop:'SAFEGUARD_RECOVERY_WAIT'};
      blocked=false;lastRule=null;lastReason=null;lastLocation=null;lastEvent=null;barrierCause=null;lastDetection=null;relatedRefusals=0;
      if(!explicitTitle&&!lifecycle.identity.title&&!e.isMeta&&!e.command&&['composer','bridge','sdk'].includes(e.origin?.kind)){const t=promptTitle(e.text);if(t)lifecycle.identity.title=t;}
      notify();
    } else if(!explicitTitle&&!lifecycle.identity.title&&!e.isMeta&&!e.command&&['composer','bridge','sdk'].includes(e.origin?.kind)){
      const t=promptTitle(e.text);if(t){lifecycle.identity.title=t;notify();}
    }
    try{return await next(e);}
    finally{if(admission){recovery.finishPrompt(admission);notify();}}
  }).catch(()=>{fail(ready?'prompt.hook.failed':'initialization.failed','prompt.submit');return {drop:'SAFEGUARD_BLOCKED ['+lastRule+']; run /agent-safeguard-status'};});
  on('prompt.section',async ($,e,next)=>{engine=await(initializing??=loadEngine($));ready=true;notify();const r=await next(e);if(engine.hasSource('prompt.context')&&inspect(r,'prompt.context').blocked){blocked=true;pauseCurrent('context.blocked',true);notify();return {text:null};}return r;}).catch(()=>{fail(ready?'context.hook.failed':'initialization.failed','prompt.section');return {text:null};});
  on('prompt.context',async ($,e,next)=>{engine=await(initializing??=loadEngine($));ready=true;notify();const r=await next(e);if(engine.hasSource('prompt.context')&&inspect(r,'prompt.context').blocked){blocked=true;pauseCurrent('context.blocked',true);notify();return {blocks:[]};}return r;}).catch(()=>{fail(ready?'context.hook.failed':'initialization.failed','prompt.context');return {blocks:[]};});
  on('prompt.attachment',async ($,e,next)=>{
    engine=await(initializing??=loadEngine($));ready=true;notify();
    const r=await next(e);
    if(engine.hasSource('prompt.context')&&inspect(r,'prompt.context',undefined,undefined,'prompt.attachment').blocked){blocked=true;pauseCurrent('context.blocked',true);notify();return {text:null};}
    // After compaction the host can reread a file without dispatching tool.call.
    if(e.type==='file'&&e.origin.kind==='engine'){
      if(engine.schemaVersion>=3){
        const decision=engine.inspectAndTransform(r,'tool.result','Read');
        for(const id of decision.observed||[])observed.add(id);
        if(decision.kind==='pass')return r;
        if(decision.kind==='redacted'&&decision.value&&typeof decision.value.text==='string'){
          recovery.stats.redactedResults++;recovery.stats.replacements+=decision.count;notify();
          return {...decision.value,text:decision.value.text+'\n'+decision.notice};
        }
        lastRule=decision.rule;lastReason=decision.reason||null;lastLocation=decision.location||null;lastEvent='prompt.attachment';
        capture(lastRule,lastEvent,'Read');
        if(decision.rule==='inspection.failed'){blocked=true;pauseCurrent(decision.reason||decision.rule,true);}
        notify();return {text:null};
      }
      const checked=inspect(r,'tool.result','Read',undefined,'prompt.attachment');
      if(checked.blocked){
        if(checked.rule==='inspection.failed'){blocked=true;pauseCurrent(checked.reason||checked.rule,true);}
        notify();return {text:null};
      }
    }
    return r;
  }).catch(()=>{fail(ready?'context.hook.failed':'initialization.failed','prompt.attachment');return {text:null};});
  on('agent.spawn',async ($,e,next)=>{
    if(locked()||!ready)return deny('spawn',locked());
    const owner=modern()?recovery.begin({agentId:e.parentAgentId}):null;if(modern()&&!owner)return deny('spawn',false,true);
    try{const result=await next(e);return locked()||modern()&&!recovery.valid(owner)?deny('spawn-result',locked(),!locked()):result;}
    finally{recovery.finish(owner);notify();}
  }).catch(()=>{fail('tool.hook.failed','agent.spawn');return deny();});
  on('session.compact',async ($,e,next)=>{
    const unavailable={skip:'SAFEGUARD_BLOCKED'};
    if(locked()||!ready)return unavailable;
    const owner=modern()?recovery.begin({}):null;
    if(modern()&&!owner)return unavailable;
    let result;
    try{result=await next(e);}
    // A host compaction failure leaves the transcript in place. It does not
    // establish a new protection fault or carry downstream exception text out.
    catch{result={skip:'SAFEGUARD_COMPACT_FAILED'};}
    finally{if(owner)recovery.finish(owner);notify();}
    return !ready||locked()||owner&&!recovery.valid(owner)?unavailable:result;
  }).catch(()=>{fail('context.hook.failed','session.compact');return {skip:'SAFEGUARD_BLOCKED'};});
  on('session.end',async ($,e,next)=>{if(locked())finalDecision={rule:barrierCause?.rule||lastRule,event:barrierCause?.event||lastEvent};blocked=true;recovery.end();notify();ready=false;lastRule='session.ended';lastReason=null;lastEvent='session.end';lifecycle.ended=true;lifecycle.finish?.();return next(e);});
}
