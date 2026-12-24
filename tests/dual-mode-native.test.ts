import {test,expect} from 'claude-code/testing';
import {dualModeDefaults,setProtectionMode} from '../dist/core.js';

function makeConfig(mode: 'redact' | 'block') {
  const base = JSON.parse(JSON.stringify(dualModeDefaults));
  const ip = base.rules.find((r: any) => r.id === 'network.address');
  ip.detector = {kind: 'ip', mode: 'any', excludeCidrs: ['127.0.0.0/8']};
  base.rules.find((r: any) => r.id === 'identity.environment').enabled = true;
  return setProtectionMode(base, mode);
}

function setup(on: any, cfg: any) {
  on('fs.exists', (_$: any, e: any) => ({value: !e.path.endsWith('desktop.json')}));
  on('fs.read', () => ({value: JSON.stringify(cfg)}));
  on('command.register', () => ({value: undefined}));
  on('session.start', () => ({cwd: '/synthetic'}));
  on('turn.start', (_$: any, e: any) => ({turnId: e.turnId}));
  on('turn.complete', () => ({text: ''}));
  on('turn.abort', () => ({value: undefined}));
  on('prompt.submit', (_$: any, e: any) => ({text: e.text}));
}

async function status($: any) {
  return JSON.parse((await $.command.run({command: 'agent-safeguard-status', args: ''})).text);
}

test('Redact mode redacts Read, Grep, Edit, MCP, and attachment outputs without pausing Claude', async ($, on) => {
  setup(on, makeConfig('redact'));
  let dispatches = 0;
  on('turn.step', async function* () {
    dispatches++;
    return {turnId: 't1', index: 1, answer: 'continuing', toolUses: [], stopReason: 'end_turn', usage: null};
  });
  on('tool.call', (_$: any, e: any) => {
    if (e.tool === 'Read') {
      return {
        ref: 10,
        result: {
          type: 'text',
          file: {
            filePath: '/synthetic/.env',
            content: 'API_KEY="rQ7!mL2_zA9#vC4-pF8@tN6"\nPEER=203.0.113.19\n',
            numLines: 2,
            startLine: 1,
            totalLines: 2,
          },
        },
        text: '1\tAPI_KEY="rQ7!mL2_zA9#vC4-pF8@tN6"\n2\tPEER=203.0.113.19\n',
      };
    }
    if (e.tool === 'Grep') {
      return {
        ref: 11,
        result: {
          mode: 'content',
          numFiles: 1,
          filenames: ['.env'],
          content: '1:API_KEY="rQ7!mL2_zA9#vC4-pF8@tN6"',
          numLines: 1,
          totalLines: 1,
        },
        text: '1:API_KEY="rQ7!mL2_zA9#vC4-pF8@tN6"',
      };
    }
    if (e.tool === 'Edit') {
      return {
        ref: 12,
        result: {
          filePath: '/synthetic/.env',
          oldString: 'PORT=8080',
          newString: 'PORT=9090',
          originalFile: 'API_KEY="rQ7!mL2_zA9#vC4-pF8@tN6"\nPORT=8080\n',
          structuredPatch: [{oldStart: 1, oldLines: 2, newStart: 1, newLines: 2, lines: [' API_KEY="rQ7!mL2_zA9#vC4-pF8@tN6"', '-PORT=8080', '+PORT=9090']}],
          userModified: false,
          replaceAll: false,
        },
        text: 'Updated /synthetic/.env',
      };
    }
    if (e.tool === 'mcp__synthetic__fetch') {
      return {
        ref: 13,
        result: {
          content: [{type: 'text', text: 'hostname: PersonalMacBook\nether a2:b3:c4:d5:e6:f7'}],
        },
      };
    }
    return {result: {stdout: 'ok', stderr: '', interrupted: false}};
  });
  on('prompt.attachment', (_$: any, e: any) => ({text: e.text}));

  await $.session.start({cwd: '/synthetic', surface: null, isInteractive: false});
  await $.turn.start({turnId: 't1', text: 'inspect and update config'});

  const rRead = await $.tool.call({tool: 'Read', file_path: '/synthetic/.env'});
  expect(rRead.ref).toBeUndefined();
  expect(rRead.result.file.content).toContain('[SECRET_1]');
  expect(rRead.result.file.content).toContain('[IP_1]');
  expect(JSON.stringify(rRead)).not.toContain('rQ7!mL2_zA9#vC4-pF8@tN6');

  const rGrep = await $.tool.call({tool: 'Grep', pattern: 'API_KEY'});
  expect(rGrep.result.content).toBe('1:API_KEY="[SECRET_1]"');

  const rEdit = await $.tool.call({tool: 'Edit', file_path: '/synthetic/.env', old_string: 'PORT=8080', new_string: 'PORT=9090'});
  expect(JSON.stringify(rEdit)).not.toContain('rQ7!mL2_zA9#vC4-pF8@tN6');
  expect(rEdit.result.originalFile).toContain('[SECRET_1]');

  const rMcp = await $.tool.call({tool: 'mcp__synthetic__fetch'});
  expect(rMcp.result.content[0].text).toContain('[HOST_1]');
  expect(rMcp.result.content[0].text).toContain('[DEVICE_1]');

  // If Claude attempts to write [SECRET_1] back to disk, Write is refused WITHOUT pausing the turn!
  const rWriteBack = await $.tool.call({tool: 'Write', file_path: '/synthetic/.env', content: 'API_KEY="[SECRET_1]"\nPORT=9090'});
  expect(rWriteBack.deny).toContain('redaction.placeholder-input');
  expect((await status($)).blocked).toBe(false);

  // Subsequent model step continues seamlessly in the same turn!
  const it = $.turn.step({turnId: 't1', index: 1, model: 'test', messageCount: 4});
  while (!(await it.next()).done) {}
  expect(dispatches).toBe(1);

  // Engine file attachment after compaction also redacts instead of dropping the whole file.
  const att = await $.prompt.attachment({type: 'file', origin: {kind: 'engine'}, text: 'API_KEY="rQ7!mL2_zA9#vC4-pF8@tN6"'});
  expect(att.text).toContain('[SECRET_1]');
  expect(att.text).not.toContain('rQ7!mL2_zA9#vC4-pF8@tN6');

  const st = await status($);
  expect(st.mode).toBe('redact');
  expect(st.blocked).toBe(false);
  expect(st.recovery.redactedResults).toBe(5);
});

test('Block mode withholds sensitive Read output and immediately stops the current turn', async ($, on) => {
  setup(on, makeConfig('block'));
  let dispatches = 0;
  on('turn.step', async function* () {
    dispatches++;
    return {turnId: 't1', index: 1, answer: 'should not run', toolUses: [], stopReason: 'end_turn', usage: null};
  });
  on('tool.call', () => ({
    ref: 10,
    result: {
      type: 'text',
      file: {
        filePath: '/synthetic/.env',
        content: 'API_KEY="rQ7!mL2_zA9#vC4-pF8@tN6"\n',
        numLines: 1,
        startLine: 1,
        totalLines: 1,
      },
    },
  }));

  await $.session.start({cwd: '/synthetic', surface: null, isInteractive: false});
  await $.turn.start({turnId: 't1', text: 'read env'});

  const res = await $.tool.call({tool: 'Read', file_path: '/synthetic/.env'});
  expect(res.deny).toContain('SAFEGUARD_BLOCKED');
  const st = await status($);
  expect(st.mode).toBe('block');
  expect(st.blocked).toBe(true);

  const it = $.turn.step({turnId: 't1', index: 1, model: 'test', messageCount: 2});
  while (!(await it.next()).done) {}
  expect(dispatches).toBe(0);
});
