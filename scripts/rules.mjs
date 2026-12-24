import {readFileSync,writeFileSync,renameSync,mkdirSync,existsSync,copyFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {homedir} from 'node:os';
import {fileURLToPath} from 'node:url';import {resolve,dirname} from 'node:path';
import {compile,migrateRules,migrateToDualMode,setProtectionMode} from '../dist/core.js';
import {collectLocalIdentity,syncLocalIdentityConfig} from '../src/local-identity.js';
const root=fileURLToPath(new URL('..',import.meta.url)),user=process.argv.includes('--user'),plugin=resolve(homedir(),'.local/share/agent-safeguard/marketplace/plugins/agent-safeguard'),dir=user?resolve(plugin,'local'):resolve(root,'local'),target=resolve(dir,'rules.json'),backup=resolve(dir,'rules.previous.json');
const read=path=>{const bytes=readFileSync(path);if(bytes.length>1048576)throw Error();const c=JSON.parse(bytes);compile(c);return c;};
function syncRuleNamesDigest(directory,serialized){
  const namesPath=resolve(directory,'rule-names.json');
  if(!existsSync(namesPath))return;
  try{
    const parsed=JSON.parse(readFileSync(namesPath,'utf8'));
    if(parsed&&typeof parsed==='object'&&parsed.names&&typeof parsed.names==='object'){
      const digest=createHash('sha256').update(serialized).digest('hex');
      writeFileSync(namesPath,JSON.stringify({digest,names:parsed.names}),{mode:0o600});
    }
  }catch{}
}
function requirePluginMinor(minMinor){
  const manifest=JSON.parse(readFileSync(resolve(plugin,'.claude-plugin/plugin.json'),'utf8'));
  const [major,minor]=manifest.version.split('.').map(Number);
  if(!(major>0||minor>=minMinor))throw Error();
}
try {
 const args=process.argv.slice(2).filter(a=>a!=='--user');const [action,path,destination]=args;
 if(action==='migrate'){
  if(!path||!destination||destination.startsWith('--'))throw Error();
  const modeIdx=args.indexOf('--mode');
  if(modeIdx>=0){
   const mode=args[modeIdx+1];
   const original=read(resolve(path)),config=migrateToDualMode(original,{mode});compile(config);
   const output=resolve(destination);mkdirSync(dirname(output),{recursive:true,mode:0o700});writeFileSync(output,JSON.stringify(config,null,2)+'\n',{mode:0o600,flag:'wx'});
   console.log(JSON.stringify({ok:true,activation:'draft-only',schemaVersion:3,mode:config.policy.mode,recovery:config.policy.recovery,rulesBefore:original.rules.length,rulesAfter:config.rules.length}));
  }else{
   const selected=args.indexOf('--redact');const redactIds=selected<0?[]:(args[selected+1]||'').split(',').filter(Boolean);
   const original=read(resolve(path)),config=migrateRules(original,{redactIds});compile(config);
   // Generate a private reviewable draft, never overwrite/apply it implicitly.
   const output=resolve(destination);mkdirSync(dirname(output),{recursive:true,mode:0o700});writeFileSync(output,JSON.stringify(config,null,2)+'\n',{mode:0o600,flag:'wx'});
   console.log(JSON.stringify({ok:true,activation:'draft-only',schemaVersion:2,recovery:config.policy.recovery,redactRules:redactIds.length,rulesBefore:original.rules.length,rulesAfter:config.rules.length}));
  }
 }else if(action==='set-mode'){
  const mode=path;if(!['redact','block'].includes(mode)||!existsSync(target))throw Error();
  if(user)requirePluginMinor(4);
  const original=read(target),config=setProtectionMode(original,mode),engine=compile(config);
  mkdirSync(dir,{recursive:true,mode:0o700});
  const temp=resolve(dir,'rules.pending.json');
  const serialized=JSON.stringify(config,null,2)+'\n';
  writeFileSync(temp,serialized,{mode:0o600});
  copyFileSync(target,backup);renameSync(temp,target);
  syncRuleNamesDigest(dir,serialized);
  console.log(JSON.stringify({ok:true,schemaVersion:3,mode:config.policy.mode,version:engine.version,activation:'new-session-required'}));
 }else if(action==='sync-local'){
  if(!path||!destination||destination.startsWith('--'))throw Error();
  const original=read(resolve(path)),values=collectLocalIdentity();
  const config=syncLocalIdentityConfig(original,values);compile(config);
  const output=resolve(destination);mkdirSync(dirname(output),{recursive:true,mode:0o700});writeFileSync(output,JSON.stringify(config,null,2)+'\n',{mode:0o600,flag:'wx'});
  console.log(JSON.stringify({ok:true,activation:'draft-only',syncedCount:config.rules.find(r=>r.id==='personal.local-identity').detector.values.length,rulesBefore:original.rules.length,rulesAfter:config.rules.length}));
 }else{
  if(!['validate','apply','rollback'].includes(action))throw Error();
  const source=action==='rollback'?backup:resolve(path),config=read(source),engine=compile(config);
  if(action!=='validate'){
   if(user&&config.schemaVersion===2)requirePluginMinor(2);
   if(user&&config.schemaVersion===3)requirePluginMinor(4);
   mkdirSync(dir,{recursive:true,mode:0o700});
   const temp=resolve(dir,'rules.pending.json');
   const serialized=JSON.stringify(config,null,2)+'\n';
   writeFileSync(temp,serialized,{mode:0o600});
   if(existsSync(target))copyFileSync(target,backup);renameSync(temp,target);
   syncRuleNamesDigest(dir,serialized);
  }
  console.log(JSON.stringify({ok:true,version:engine.version,activation:action==='validate'?'validation-only':'new-session-required'}));
 }
}catch{console.error('RULE_CONFIG_REJECTED: validate <file> | migrate <file> <new-draft> [--redact id,id | --mode redact|block] | set-mode <redact|block> [--user] | sync-local <file> <new-draft> | apply <file> | rollback; v2/v3 user apply requires an updated installation');process.exitCode=1;}
