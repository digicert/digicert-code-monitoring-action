'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const test = require('node:test');

const entry = path.join(__dirname, `../${process.env.NODE_ACTION_ENTRY === 'dist' ? 'dist' : 'src'}/index.js`);

test('rejects pull_request_target', () => {
  const result = spawnSync(process.execPath, [entry, 'guard-trigger'], {
    env: { ...process.env, GITHUB_EVENT_NAME: 'pull_request_target' },
    encoding: 'utf8',
  });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /secret exposure risk/);
});

test('allows pull_request and push', () => {
  for (const event of ['pull_request', 'push']) {
    const result = spawnSync(process.execPath, [entry, 'guard-trigger'], {
      env: { ...process.env, GITHUB_EVENT_NAME: event },
      encoding: 'utf8',
    });
    assert.equal(result.status, 0, result.stderr);
  }
});
test('skips unsupported release actions and allows publish actions', () => {
  const fs = require('node:fs');
  const os = require('node:os');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'dc-guard-'));
  try {
    const envFile = path.join(directory, 'env');
    const eventFile = path.join(directory, 'event.json');
    const run = (action) => {
      fs.writeFileSync(envFile, '');
      fs.writeFileSync(eventFile, JSON.stringify({ action, release: { tag_name: 'v1' } }));
      const result = spawnSync(process.execPath, [entry, 'guard-trigger'], {
        env: { ...process.env, GITHUB_EVENT_NAME: 'release', GITHUB_EVENT_PATH: eventFile, GITHUB_ENV: envFile },
        encoding: 'utf8',
      });
      return { ...result, exported: fs.readFileSync(envFile, 'utf8') };
    };
    for (const action of ['edited', 'deleted', 'created', 'unpublished']) {
      const result = run(action);
      assert.equal(result.status, 0, result.stderr);
      assert.match(result.stdout, /::notice title=DigiCert Code Monitoring skipped::/);
      assert.match(result.exported, /DC_RUN_ACTION<<[^\n]+\nfalse\n/);
    }
    for (const action of ['published', 'released', 'prereleased']) {
      const result = run(action);
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.exported, '', action);
    }
    const skipped = spawnSync(process.execPath, [entry, 'normalize-inputs'], {
      env: { ...process.env, DC_RUN_ACTION: 'false', RAW_HOST: '', GITHUB_ENV: envFile },
      encoding: 'utf8',
    });
    assert.equal(skipped.status, 0, skipped.stderr);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});
