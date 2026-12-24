import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {
  compile,
  defaults,
  dualModeDefaults,
  migrateRules,
  migrateToDualMode,
  setProtectionMode,
} from '../dist/core.js';
import {syncLocalIdentityConfig} from '../src/local-identity.js';

function makeDualConfig(mode = 'redact') {
  const base = JSON.parse(JSON.stringify(dualModeDefaults));
  base.policy.mode = mode;
  base.policy.onMatch = mode === 'redact' ? 'redact-or-withhold' : 'withhold-and-stop-turn';
  // Use deterministic 'any' public IP mode so tests don't depend on country DB IP selection.
  const ipRule = base.rules.find(r => r.id === 'network.address');
  ipRule.detector = {
    kind: 'ip',
    mode: 'any',
    excludeCidrs: ['127.0.0.0/8', '10.0.0.0/8', '192.168.0.0/16', '::1/128'],
  };
  base.rules.find(r => r.id === 'identity.environment').enabled = true;
  return base;
}

test('dual-mode redact transforms all detector categories in one payload and preserves clean code', () => {
  const cfg = makeDualConfig('redact');
  const synced = syncLocalIdentityConfig(cfg, ['Synthetic-Workstation.local', 'Synthetic-Workstation', 'SYNTH_SN_7788'], {
    disableGenericEnvironment: false,
  });
  const engine = compile(synced);

  const rawSecret = 'rQ7!mL2_zA9#vC4-pF8@tN6';
  const rawUrlPass = 'uP9!kX4_mB2%23zW7';
  const rawProvider = 'ghp_A9b8C7d6E5f4G3h2I1j0K9l8M7n6O5p4Q3r2';
  const rawPem = '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0123456789abcdef\n-----END RSA PRIVATE KEY-----';
  const payload = {
    file: {
      filePath: '/work/.env.local',
      content: [
        'interface SafeType { token: string; hostname: string; }',
        'const safeRef = process.env.API_TOKEN;',
        `PUBLIC_PEER="203.0.113.42"`,
        'LOCAL_LOOP="127.0.0.1"',
        `GITHUB_TOKEN=${rawProvider}`,
        `DATABASE_URL="postgres://app_user:${rawUrlPass}@db.internal.private.example.invalid:5432/core"`,
        `APP_SECRET="${rawSecret}"`,
        `REPEATED_SECRET='${rawSecret}'`,
        `HOST_INFO="Darwin Synthetic-Workstation.local"`,
        'MAC_ADDR="a2:b3:c4:d5:e6:f7"',
        'MAC_DASH="A2-B3-C4-D5-E6-F7"',
        'DEVICE_ID="REAL_DEVICE_998877"',
        'hostname: PersonalRig',
        'CUSTOM_TAG="SYNTHETIC_DEVICE_ID_0001"',
        rawPem,
      ].join('\n'),
    },
  };

  const decision = engine.inspectAndTransform(payload, 'tool.result', 'Read');
  assert.equal(decision.kind, 'redacted');
  const out = decision.value.file.content;

  // Zero raw sensitive values remain.
  for (const secret of [
    '203.0.113.42',
    rawSecret,
    rawUrlPass,
    rawProvider,
    'MIIEpAIBAAKCAQEA0123456789abcdef',
    'BEGIN RSA PRIVATE KEY',
    'private.example.invalid',
    'db.internal',
    'Synthetic-Workstation',
    'a2:b3:c4:d5:e6:f7',
    'A2-B3-C4-D5-E6-F7',
    'REAL_DEVICE_998877',
    'PersonalRig',
    'SYNTHETIC_DEVICE_ID_0001',
  ]) {
    assert(!out.includes(secret), `leaked: ${secret}\nin:\n${out}`);
  }

  // Clean code, exempted local IP, structure, and instance label reuse are preserved.
  assert(out.includes('interface SafeType { token: string; hostname: string; }'));
  assert(out.includes('const safeRef = process.env.API_TOKEN;'));
  assert(out.includes('LOCAL_LOOP="127.0.0.1"'));
  assert(out.includes('PUBLIC_PEER="[IP_1]"'));
  assert(out.includes('postgres://app_user:[SECRET_2]@[DOMAIN_1]:5432/core'));
  assert(out.includes('APP_SECRET="[SECRET_3]"'));
  assert(out.includes("REPEATED_SECRET='[SECRET_3]'"));
  // Longest-match overlap: "Synthetic-Workstation.local" becomes "[IDENTITY_1]", not "[IDENTITY_1].local"
  assert(out.includes('HOST_INFO="Darwin [IDENTITY_1]"'));
  assert(!out.includes('[IDENTITY_1].local'));
  // Canonical MAC sharing across ':' and '-'
  assert(out.includes('MAC_ADDR="[DEVICE_1]"'));
  assert(out.includes('MAC_DASH="[DEVICE_1]"'));
  assert(out.includes('DEVICE_ID="[DEVICE_2]"'));
  assert(out.includes('hostname: [HOST_1]'));
  assert(out.includes('CUSTOM_TAG="[CUSTOM_1]"'));
  assert(out.includes('[PRIVATE_KEY_1]'));

  // Placeholder write-back protection catches EVERY allocated category in tool.input.
  for (const [label, expectedRule] of [
    ['[IP_1]', 'network.address'],
    ['[SECRET_1]', 'security.credentials'],
    ['[PRIVATE_KEY_1]', 'security.credentials'],
    ['[DEVICE_1]', 'identity.device'],
    ['[HOST_1]', 'identity.environment'],
    ['[DOMAIN_1]', 'custom.rule'],
    ['[IDENTITY_1]', 'custom.rule'],
    ['[CUSTOM_1]', 'custom.rule'],
  ]) {
    const inputScan = engine.scan({content: `write ${label}`}, 'tool.input', 'Write');
    assert.equal(inputScan.blocked, true, label);
    assert.equal(inputScan.reason, 'redaction.placeholder-input', label);
    assert.equal(inputScan.rule, expectedRule, label);
  }
  // Unallocated index is not falsely treated as an allocated placeholder.
  assert.equal(engine.scan({content: 'note [SECRET_99]'}, 'tool.input', 'Write').blocked, false);
});

test('cross-language credential expressions, multiline YAML, and >1024-char secrets redact cleanly', () => {
  const engine = compile(makeDualConfig('redact'));
  const longJwtSig = 'A9b8C7d6E5f4G3h2I1j0K9l8M7n6O5p4Q3r2S1t0'.repeat(35);
  const longToken = `eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.${longJwtSig}`;
  const snippet = [
    'let rust_token = Secret::new("rQ7!mL2_zA9#vC4-pF8@tN6");',
    'let raw_rust_secret = r#"mT8!rV3_zQ7#bK5-pN2@xD9"#;',
    'let swift_secret = Data(base64Encoded: "U1lOVEhFVElDX1NFQ1JFVA==");',
    'const joined_token = "ORCHARD_PUBLISH_TOKEN" + "Q7LM2ZP9VN4RX8TC3KB6DS5F";',
    'const auth_token = "Bearer vD8!qZ3_nB7#sJ5-pR2@wK9";',
    'Authorization: Bearer pM8!sQ3_vL7#rD5-tN2@xK9',
    'password: |',
    '  kL9!wX2_cN7#qB4-zR5@tJ8',
    'next_key: 42',
    `HUGE_TOKEN="${longToken}"`,
  ].join('\n');

  const d = engine.inspectAndTransform(snippet, 'tool.result', 'Read');
  assert.equal(d.kind, 'redacted');
  assert(d.value.includes('let rust_token = Secret::new("[SECRET_'));
  assert(d.value.includes('let raw_rust_secret = r#"[SECRET_'));
  assert(d.value.includes('let swift_secret = Data(base64Encoded: "[SECRET_'));
  assert(d.value.includes('const joined_token = "[SECRET_'));
  assert(d.value.includes('const auth_token = "Bearer [SECRET_'));
  assert(d.value.includes('Authorization: Bearer [SECRET_'));
  assert(d.value.includes('password: |\n  [SECRET_'));
  assert(d.value.includes('\nnext_key: 42\n'));
  assert(d.value.includes('HUGE_TOKEN="[SECRET_'));
  assert(!d.value.includes(longJwtSig.slice(0, 20)));
});

test('simulator UUID exemption stays intact while adjacent real device IDs redact', () => {
  const engine = compile(makeDualConfig('redact'));
  const simUuid = '11111111-2222-4333-8444-555555555555';
  const realUuid = '99999999-8888-4777-8666-555555555555';
  const input = {
    devices: [
      {platform: 'iOS Simulator', deviceId: simUuid, name: 'Test iPhone'},
      {platform: 'iOS', deviceId: realUuid, name: 'Physical iPhone'},
    ],
  };
  const d = engine.inspectAndTransform(input, 'tool.result', 'Bash');
  assert.equal(d.kind, 'redacted');
  assert.equal(d.value.devices[0].deviceId, simUuid);
  assert.equal(d.value.devices[1].deviceId, '[DEVICE_1]');
});

test('switching protection mode between redact and block changes disposition immediately on compile', () => {
  const redactCfg = makeDualConfig('redact');
  const blockCfg = setProtectionMode(redactCfg, 'block');
  assert.equal(blockCfg.policy.mode, 'block');
  assert.equal(blockCfg.policy.onMatch, 'withhold-and-stop-turn');

  const sample = 'API_KEY="rQ7!mL2_zA9#vC4-pF8@tN6" peer=203.0.113.9';
  const r1 = compile(redactCfg).inspectAndTransform(sample, 'tool.result', 'Read');
  assert.equal(r1.kind, 'redacted');
  assert.equal(r1.value, 'API_KEY="[SECRET_1]" peer=[IP_1]');

  const r2 = compile(blockCfg).inspectAndTransform(sample, 'tool.result', 'Read');
  assert.equal(r2.kind, 'withhold');
  assert.equal(r2.blocked, true);
});

test('per-rule explicit block overrides global redact mode, and local excludeValues/excludeSuffixes apply cleanly', () => {
  const cfg = makeDualConfig('redact');
  const cred = cfg.rules.find(r => r.id === 'security.credentials');
  cred.detector.excludeValues = ['rQ7!mL2_zA9#vC4-pF8@tN6'];
  const dom = cfg.rules.find(r => r.id === 'personal.synthetic-domain');
  dom.detector.excludeSuffixes = ['public.private.example.invalid'];
  cfg.rules.push({
    id: 'custom.strict-canary',
    enabled: true,
    sources: ['tool.result'],
    action: 'block',
    detector: {kind: 'exact', values: ['STRICT_HARD_BLOCK_CANARY'], caseSensitive: true},
  });

  const engine = compile(cfg);
  // Excluded test credential and excluded public subdomain pass untouched.
  assert.equal(
    engine.inspectAndTransform(
      'API_KEY="rQ7!mL2_zA9#vC4-pF8@tN6" url=https://docs.public.private.example.invalid',
      'tool.result',
      'Read'
    ).kind,
    'pass'
  );
  // Non-excluded adjacent credential and non-excluded internal subdomain still redact.
  const red = engine.inspectAndTransform(
    'API_KEY="mT8!rV3_zQ7#bK5-pN2@xD9" url=https://git.private.example.invalid',
    'tool.result',
    'Read'
  );
  assert.equal(red.kind, 'redacted');
  assert.equal(red.value, 'API_KEY="[SECRET_1]" url=https://[DOMAIN_1]');

  // Explicit block rule overrides global redact mode and marks explicitBlock: true.
  const blocked = engine.inspectAndTransform(
    'API_KEY="mT8!rV3_zQ7#bK5-pN2@xD9" STRICT_HARD_BLOCK_CANARY',
    'tool.result',
    'Read'
  );
  assert.equal(blocked.kind, 'withhold');
  assert.equal(blocked.rule, 'custom.strict-canary');
  assert.equal(blocked.explicitBlock, true);
});

test('precompiled Aho-Corasick scans 1,000 case-insensitive exact rules over 1 MiB well within budget', () => {
  const cfg = makeDualConfig('block');
  cfg.rules = Array.from({length: 1000}, (_, i) => ({
    id: `custom.bulk-${i}`,
    enabled: true,
    sources: ['tool.result'],
    action: 'inherit',
    detector: {
      kind: 'exact',
      values: [`SYNTHETIC_NEEDLE_${String(i).padStart(4, '0')}_MARKER`],
      caseSensitive: false,
    },
  }));
  const engine = compile(cfg);
  const clean1MiB = 'ordinary build log line without needles\n'.repeat(26000);
  const t0 = performance.now();
  const cleanRes = engine.scan(clean1MiB, 'tool.result', 'Bash');
  const elapsed = performance.now() - t0;
  assert.equal(cleanRes.blocked, false);
  assert(elapsed < 150, `1000 CI rules on 1 MiB took ${elapsed.toFixed(1)}ms`);

  const tailHit = engine.scan(clean1MiB + '\nsynthetic_needle_0999_marker', 'tool.result', 'Bash');
  assert.equal(tailHit.blocked, true);
  assert.equal(tailHit.rule, 'custom.bulk-999');
});

test('migrateToDualMode unifies v2 split IP rules and CLI set-mode toggles redact/block cleanly', () => {
  const v2 = migrateRules(defaults, {redactIds: ['network.address']});
  assert(v2.rules.some(r => r.id === 'network.address.output'));
  const v3 = migrateToDualMode(v2, {mode: 'redact'});
  assert.equal(v3.schemaVersion, 3);
  assert.equal(v3.policy.mode, 'redact');
  assert(!v3.rules.some(r => r.id === 'network.address.output'));
  const unifiedIp = v3.rules.find(r => r.id === 'network.address');
  assert(unifiedIp.sources.includes('tool.result'));
  assert(unifiedIp.sources.includes('user.prompt'));
  assert.equal(unifiedIp.action, 'inherit');
  compile(v3);

  const dir = mkdtempSync(join(tmpdir(), 'safeguard-dual-cli-'));
  try {
    const src = join(dir, 'v2.json');
    const draft = join(dir, 'v3-draft.json');
    writeFileSync(src, JSON.stringify(v2));
    const root = join(dir, '.local/share/agent-safeguard/marketplace/plugins/agent-safeguard');
    mkdirSync(join(root, '.claude-plugin'), {recursive: true});
    writeFileSync(join(root, '.claude-plugin/plugin.json'), '{"version":"0.4.0"}');

    const cli = (...args) =>
      spawnSync(process.execPath, [resolve('scripts/rules.mjs'), ...args], {
        encoding: 'utf8',
        env: {...process.env, HOME: dir, USERPROFILE: dir},
      });

    assert.equal(cli('migrate', src, draft, '--mode', 'redact').status, 0);
    assert.equal(cli('apply', draft, '--user').status, 0);
    assert.equal(JSON.parse(readFileSync(join(root, 'local/rules.json'), 'utf8')).policy.mode, 'redact');

    assert.equal(cli('set-mode', 'block', '--user').status, 0);
    assert.equal(JSON.parse(readFileSync(join(root, 'local/rules.json'), 'utf8')).policy.mode, 'block');

    assert.equal(cli('set-mode', 'redact', '--user').status, 0);
    assert.equal(JSON.parse(readFileSync(join(root, 'local/rules.json'), 'utf8')).policy.mode, 'redact');
  } finally {
    rmSync(dir, {recursive: true, force: true});
  }
});
