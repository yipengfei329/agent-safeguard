"""Synthetic real-host request-path E2E verification for v3 Dual-Mode (Redact vs Block).
All sensitive values live only in local synthetic files, never in model tool arguments.
Verifies outbound Messages API HTTP payloads, persisted JSONL transcripts, disk safety,
placeholder write-back self-correction, and resume/fork behavior.
"""
import http.server, json, os, pathlib, queue, re, shlex, shutil, subprocess, tempfile, threading, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
CLAUDE = os.environ.get('SAFEGUARD_CLAUDE_BIN') or shutil.which('claude')

IP = '203.0.113.77'
GH_TOKEN = 'ghp_A9b8C7d6E5f4G3h2I1j0K9l8M7n6O5p4Q3r2'
URL_PASS = 'uP9!kX4_mB2%23zW7'
APP_SECRET = 'rQ7!mL2_zA9#vC4-pF8@tN6'
DOMAIN = 'db.private.example.invalid'
MAC = 'a2:b3:c4:d5:e6:f7'
HOST = 'SyntheticDevBox'
CUSTOM = 'SYNTHETIC_DEVICE_ID_0001'
PEM_BODY = 'MIIEpAIBAAKCAQEA0123456789abcdefSyntheticKeyBody'
PEM = f'-----BEGIN RSA PRIVATE KEY-----\\n{PEM_BODY}\\n-----END RSA PRIVATE KEY-----'

RAW_TOKENS = [IP, GH_TOKEN, URL_PASS, APP_SECRET, 'private.example.invalid', MAC, HOST, CUSTOM, PEM_BODY]


def normalized_strings(value):
    if isinstance(value, dict):
        return '\n'.join(normalized_strings(x) for pair in value.items() for x in pair)
    if isinstance(value, list):
        return '\n'.join(map(normalized_strings, value))
    if not isinstance(value, str):
        return ''
    value = re.sub(r'\\u([0-9a-fA-F]{4})', lambda m: chr(int(m[1], 16)), value)
    return re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', value)


def sse_events(message):
    out = [('message_start', {'type': 'message_start', 'message': {**message, 'content': [], 'stop_reason': None}})]
    for i, c in enumerate(message['content']):
        start = {**c}
        start.update({'text': ''} if c['type'] == 'text' else {'input': {}})
        delta = (
            {'type': 'text_delta', 'text': c['text']}
            if c['type'] == 'text'
            else {'type': 'input_json_delta', 'partial_json': json.dumps(c['input'])}
        )
        out.extend([
            ('content_block_start', {'type': 'content_block_start', 'index': i, 'content_block': start}),
            ('content_block_delta', {'type': 'content_block_delta', 'index': i, 'delta': delta}),
            ('content_block_stop', {'type': 'content_block_stop', 'index': i}),
        ])
    out.extend([
        ('message_delta', {'type': 'message_delta', 'delta': {'stop_reason': message['stop_reason'], 'stop_sequence': None}, 'usage': {'output_tokens': 10}}),
        ('message_stop', {'type': 'message_stop'}),
    ])
    return ''.join(f'event: {k}\ndata: {json.dumps(v)}\n\n' for k, v in out).encode()


def build_plugin(base, mode):
    plugin = base / 'plugin'
    plugin.mkdir()
    for d in ['hooks', 'dist', '.claude-plugin']:
        shutil.copytree(ROOT / d, plugin / d)
    (plugin / 'local').mkdir()
    cfg = json.loads((ROOT / 'config/dual-mode.json').read_text())
    cfg['policy']['mode'] = mode
    cfg['policy']['onMatch'] = 'redact-or-withhold' if mode == 'redact' else 'withhold-and-stop-turn'
    for r in cfg['rules']:
        if r['id'] == 'network.address':
            r['detector'] = {'kind': 'ip', 'mode': 'any', 'excludeCidrs': ['127.0.0.0/8']}
        if r['id'] == 'identity.environment':
            r['enabled'] = True
    (plugin / 'local/rules.json').write_text(json.dumps(cfg))
    return plugin


def write_fixture(path):
    content = '\n'.join([
        f'PEER_ADDR="{IP}"',
        f'GITHUB_TOKEN="{GH_TOKEN}"',
        f'DATABASE_URL="postgres://svc:{URL_PASS}@{DOMAIN}:5432/app"',
        f'APP_SECRET="{APP_SECRET}"',
        f'DEVICE_MAC="{MAC}"',
        f'hostname: {HOST}',
        f'CUSTOM_MARKER="{CUSTOM}"',
        f'PRIVATE_KEY="{PEM}"',
        'PORT=8080',
    ]) + '\n'
    path.write_text(content)
    return content


def run_redact_mode():
    with tempfile.TemporaryDirectory(prefix='safeguard-dual-redact-') as tmp:
        b = pathlib.Path(tmp)
        home = b / 'home'; home.mkdir()
        plugin = build_plugin(b, 'redact')
        env_file = b / 'service.env'
        original_disk = write_fixture(env_file)
        bad_write_target = b / 'should_not_exist.env'

        calls = [
            {'type': 'tool_use', 'id': 'call_read', 'name': 'Read', 'input': {'file_path': str(env_file)}},
            {'type': 'tool_use', 'id': 'call_grep', 'name': 'Grep', 'input': {'pattern': 'SECRET|PEER|DATABASE_URL', 'path': str(env_file), 'output_mode': 'content'}},
            {'type': 'tool_use', 'id': 'call_bash_err', 'name': 'Bash', 'input': {'command': f'cat {shlex.quote(str(env_file))} >&2; exit 5'}},
            # Attempt placeholder write-back: must be refused without halting the turn!
            {'type': 'tool_use', 'id': 'call_write_placeholder', 'name': 'Write', 'input': {'file_path': str(bad_write_target), 'content': 'APP_SECRET="[SECRET_1]"\n'}},
            # Self-corrected Edit on non-sensitive line: must succeed on disk and redact Edit result!
            {'type': 'tool_use', 'id': 'call_edit_clean', 'name': 'Edit', 'input': {'file_path': str(env_file), 'old_string': 'PORT=8080', 'new_string': 'PORT=9090'}},
        ]

        requests = []
        step = [0]

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                d = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                requests.append(d)
                follow = 'FOLLOWUP_SAFE' in json.dumps(d.get('messages', []))
                if follow:
                    blocks = [{'type': 'text', 'text': 'SAFE_FOLLOWUP_OK'}]
                else:
                    idx = step[0]
                    step[0] += 1
                    blocks = [calls[idx]] if idx < len(calls) else [{'type': 'text', 'text': 'REDACT_TURN_COMPLETE'}]
                msg = {
                    'id': f'msg_{len(requests)}',
                    'type': 'message',
                    'role': 'assistant',
                    'model': d['model'],
                    'content': blocks,
                    'stop_reason': 'end_turn' if blocks[0]['type'] == 'text' else 'tool_use',
                    'stop_sequence': None,
                    'usage': {'input_tokens': 10, 'output_tokens': 10},
                }
                body = sse_events(msg)
                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        env = {
            'PATH': os.environ['PATH'],
            'HOME': str(home),
            'CLAUDE_CONFIG_DIR': str(home / 'cfg'),
            'ANTHROPIC_API_KEY': 'synthetic-local-only',
            'ANTHROPIC_BASE_URL': f'http://127.0.0.1:{srv.server_port}',
            'DISABLE_TELEMETRY': '1',
            'DISABLE_ERROR_REPORTING': '1',
            'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC': '1',
        }
        try:
            r = subprocess.run(
                [CLAUDE, '-p', 'Inspect and update port to 9090.', '--output-format', 'json', '--plugin-dir', str(plugin), '--setting-sources', '', '--dangerously-skip-permissions', '--tools', 'Bash,Read,Grep,Edit,Write', '--model', 'claude-sonnet-4-6', '--max-turns', '10'],
                cwd=b, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45,
            )
            assert r.returncode == 0, ('redact cli exit', r.stderr[-400:])
            out_json = json.loads(r.stdout)
            assert 'REDACT_TURN_COMPLETE' in json.dumps(out_json), ('turn did not complete seamlessly', out_json)
            assert len(requests) == 6, ('expected 6 continuous model requests in one turn', len(requests))

            # Placeholder write-back was blocked before touching disk.
            assert not bad_write_target.exists(), 'placeholder write-back touched disk!'
            # Clean line Edit succeeded while preserving 100% of real secrets on disk.
            assert env_file.read_text() == original_disk.replace('PORT=8080', 'PORT=9090'), 'disk secrets corrupted!'

            raw_reqs = normalized_strings(requests)
            history = '\n'.join(
                normalized_strings(json.loads(line))
                for f in (home / 'cfg/projects').rglob('*.jsonl')
                for line in f.read_text().splitlines()
                if line.strip()
            )
            for tok in RAW_TOKENS:
                assert tok not in raw_reqs, ('leaked in request', tok)
                assert tok not in history, ('leaked in history', tok)

            for label in ['[IP_1]', '[SECRET_1]', '[DOMAIN_1]', '[DEVICE_1]', '[HOST_1]', '[CUSTOM_1]', '[PRIVATE_KEY_1]']:
                assert label in raw_reqs, ('missing label in request', label)

            # Verify Bash error and Write placeholder denial preserved is_error=True.
            tool_results = {
                c['tool_use_id']: c
                for rq in requests
                for m in rq.get('messages', [])
                if isinstance(m.get('content'), list)
                for c in m['content']
                if isinstance(c, dict) and c.get('type') == 'tool_result'
            }
            assert tool_results['call_bash_err'].get('is_error') is True
            assert tool_results['call_write_placeholder'].get('is_error') is True
            assert 'redaction.placeholder-input' in json.dumps(tool_results['call_write_placeholder'])

            # Verify persisted resume never exposes raw values.
            sid = out_json.get('session_id')
            assert sid
            before = len(requests)
            res = subprocess.run(
                [CLAUDE, '-p', 'FOLLOWUP_SAFE: confirm status.', '--resume', sid, '--plugin-dir', str(plugin), '--setting-sources', '', '--dangerously-skip-permissions', '--model', 'claude-sonnet-4-6'],
                cwd=b, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
            )
            assert res.returncode == 0 and len(requests) > before and 'SAFE_FOLLOWUP_OK' in res.stdout
            for tok in RAW_TOKENS:
                assert tok not in normalized_strings(requests[before:]), ('leaked on resume', tok)
            return {'case': 'dual-mode-redact-multi-tool', 'requests': 6, 'resumed': True, 'rawLeaked': False, 'passed': True}
        finally:
            srv.shutdown()


def run_block_mode():
    with tempfile.TemporaryDirectory(prefix='safeguard-dual-block-') as tmp:
        b = pathlib.Path(tmp)
        home = b / 'home'; home.mkdir()
        plugin = build_plugin(b, 'block')
        env_file = b / 'service.env'
        write_fixture(env_file)

        requests = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                d = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                requests.append(d)
                follow = 'FOLLOWUP_SAFE' in json.dumps(d.get('messages', []))
                has_res = any(
                    isinstance(m.get('content'), list) and any(isinstance(c, dict) and c.get('type') == 'tool_result' for c in m['content'])
                    for m in d.get('messages', [])
                )
                if follow or has_res:
                    blocks = [{'type': 'text', 'text': 'SAFE_FOLLOWUP_OK' if follow else 'UNEXPECTED_CONTINUATION'}]
                else:
                    blocks = [{'type': 'tool_use', 'id': 'call_read', 'name': 'Read', 'input': {'file_path': str(env_file)}}]
                msg = {
                    'id': f'msg_{len(requests)}',
                    'type': 'message',
                    'role': 'assistant',
                    'model': d['model'],
                    'content': blocks,
                    'stop_reason': 'end_turn' if blocks[0]['type'] == 'text' else 'tool_use',
                    'stop_sequence': None,
                    'usage': {'input_tokens': 10, 'output_tokens': 10},
                }
                body = sse_events(msg)
                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        env = {
            'PATH': os.environ['PATH'],
            'HOME': str(home),
            'CLAUDE_CONFIG_DIR': str(home / 'cfg'),
            'ANTHROPIC_API_KEY': 'synthetic-local-only',
            'ANTHROPIC_BASE_URL': f'http://127.0.0.1:{srv.server_port}',
            'DISABLE_TELEMETRY': '1',
            'DISABLE_ERROR_REPORTING': '1',
            'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC': '1',
        }
        proc = subprocess.Popen(
            [CLAUDE, '-p', '--input-format', 'stream-json', '--output-format', 'stream-json', '--verbose', '--plugin-dir', str(plugin), '--setting-sources', '', '--dangerously-skip-permissions', '--tools', 'Bash,Read', '--model', 'claude-sonnet-4-6'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=b,
        )
        q = queue.Queue()

        def reader():
            for line in proc.stdout:
                try:
                    q.put(json.loads(line))
                except ValueError:
                    pass
            q.put({'type': 'eof'})

        threading.Thread(target=reader, daemon=True).start()

        def send(text):
            proc.stdin.write(json.dumps({'type': 'user', 'message': {'role': 'user', 'content': text}}) + '\n')
            proc.stdin.flush()

        def next_result():
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                item = q.get(timeout=max(0.1, deadline - time.monotonic()))
                if item.get('type') in ['result', 'eof']:
                    return item
            raise TimeoutError('result timeout')

        try:
            send('Read service.env.')
            first = next_result()
            assert first['type'] == 'result'
            # Strict Block mode stops after 1st model request — tool result never reaches model!
            assert len(requests) == 1, ('block mode did not stop turn', len(requests))

            send('FOLLOWUP_SAFE: skip that file and reply directly.')
            second = next_result()
            assert len(requests) == 2 and 'SAFE_FOLLOWUP_OK' in json.dumps(second)
            proc.stdin.close()
            proc.wait(timeout=10)

            raw_reqs = normalized_strings(requests)
            history = '\n'.join(
                normalized_strings(json.loads(line))
                for f in (home / 'cfg/projects').rglob('*.jsonl')
                for line in f.read_text().splitlines()
                if line.strip()
            )
            for tok in RAW_TOKENS:
                assert tok not in raw_reqs, ('leaked in block request', tok)
                assert tok not in history, ('leaked in block history', tok)
            return {'case': 'dual-mode-strict-block-and-recover', 'firstRequests': 1, 'recovered': True, 'rawLeaked': False, 'passed': True}
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            srv.shutdown()


if __name__ == '__main__':
    results = [run_redact_mode(), run_block_mode()]
    print(json.dumps(results, indent=2))
    assert all(r['passed'] for r in results)
