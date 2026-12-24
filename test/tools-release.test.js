'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

function fixture() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'dc-tools-'));
  const envFile = path.join(directory, 'env');
  const log = path.join(directory, 'calls');
  fs.writeFileSync(envFile, '');
  for (const command of ['gh', 'smctl', 'curl']) {
    fs.writeFileSync(path.join(directory, command), `#!${process.execPath}\nconst fs = require('node:fs');\nconst args = process.argv.slice(2);\nfs.appendFileSync(process.env.CALL_LOG, JSON.stringify([${JSON.stringify(command)}, ...args]) + '\\n');\nif (${JSON.stringify(command)} === 'gh') console.log(process.env.GH_RESPONSE || '{}');\nif (${JSON.stringify(command)} === 'smctl' && args[0] === 'release' && args[1] === 'resolve' && args[2] === '--help') {\n  if (process.env.SMCTL_RESOLVE_SUPPORTED === 'true') console.log('Usage: smctl release resolve');\n  else { console.error('Error: unknown command \"resolve\" for \"release\"'); process.exitCode = 1; }\n} else if (${JSON.stringify(command)} === 'smctl') console.log(process.env.SMCTL_RESPONSE || 'Release ID: rel-123');\nif (${JSON.stringify(command)} === 'curl') { const source = args.at(-1).endsWith('_checksums.txt') ? process.env.DOWNLOAD_CHECKSUM || process.env.DOWNLOAD_SOURCE : process.env.DOWNLOAD_SOURCE; fs.copyFileSync(source, args[args.indexOf('-o') + 1]); }\n`, { mode: 0o755 });
  }
  const env = { ...process.env, PATH: `${directory}:${process.env.PATH}`, GITHUB_ENV: envFile, CALL_LOG: log };
  return {
    directory,
    execute(step, overrides = {}) {
      const entry = path.join(__dirname, `../${process.env.NODE_ACTION_ENTRY === 'dist' ? 'dist' : 'src'}/index.js`);
      const result = spawnSync(process.execPath, [entry, step], { env: { ...env, ...overrides }, encoding: 'utf8' });
      return { ...result, exported: fs.readFileSync(envFile, 'utf8'), calls: fs.existsSync(log) ? fs.readFileSync(log, 'utf8').trim().split('\n').map(JSON.parse) : [] };
    },
    cleanup() { fs.rmSync(directory, { recursive: true, force: true }); },
  };
}

test('computes cache paths when checksum is disabled', () => {
  const data = fixture();
  try {
    const result = data.execute('cache-keys', { RUNNER_TOOL_CACHE: '/tool-cache', DC_INPUT_USE_CHECKSUM: 'false', DC_INPUT_CACHE_VERSION: '4', DC_GITLEAKS_VERSION: '8.18.4' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.exported, /DC_SMCTL_BIN_DIR<<[^\n]+\n\/tool-cache\/smctl\/0.0.0-4\/x64\n/);
    assert.match(result.exported, /SMCTL_CACHE_KEY<<[^\n]+\nsmctl-0.0.0-4-linux-x64\n/);
  } finally { data.cleanup(); }
});

test('verifies smctl checksum and rejects a mismatch', () => {
  const data = fixture();
  try {
    const source = path.join(data.directory, 'binary');
    fs.writeFileSync(source, 'binary content');
    const bin = path.join(data.directory, 'smctl-bin');
    const result = data.execute('download-smctl', { DC_SMCTL_BIN_DIR: bin, DC_INPUT_CDN: 'https://cdn.example', DC_SMCTL_SHA256: '0'.repeat(64), DOWNLOAD_SOURCE: source });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /checksum mismatch/);
    assert.equal(fs.existsSync(path.join(bin, 'smctl')), false);
  } finally { data.cleanup(); }
});

test('downloads and enables smctl after a matching checksum', () => {
  const data = fixture();
  try {
    const source = path.join(data.directory, 'binary');
    fs.writeFileSync(source, 'binary content');
    const digest = crypto.createHash('sha256').update('binary content').digest('hex');
    const bin = path.join(data.directory, 'smctl-bin');
    const result = data.execute('download-smctl', { DC_SMCTL_BIN_DIR: bin, DC_INPUT_CDN: 'https://cdn.example', DC_SMCTL_SHA256: digest, DOWNLOAD_SOURCE: source });
    assert.equal(result.status, 0, result.stderr);
    assert.notEqual(fs.statSync(path.join(bin, 'smctl')).mode & 0o111, 0);
    assert.match(result.stdout, /checksum verified/);
  } finally { data.cleanup(); }
});

test('includes the fetched checksum in the inner cache directory', () => {
  const data = fixture();
  try {
    const source = path.join(data.directory, 'checksum');
    const digest = 'a'.repeat(64);
    fs.writeFileSync(source, `${digest}  smctl\n`);
    const result = data.execute('cache-keys', { RUNNER_TOOL_CACHE: '/tool-cache', DC_INPUT_CDN: 'https://cdn.example', DC_INPUT_USE_CHECKSUM: 'true', DC_INPUT_CACHE_VERSION: '0.0.0-0', DC_GITLEAKS_VERSION: '8.18.4', DOWNLOAD_SOURCE: source });
    assert.equal(result.status, 0, result.stderr);
    assert.ok(result.exported.includes(`/tool-cache/smctl/0.0.0-${digest}/x64`));
    assert.match(result.exported, new RegExp(`SMCTL_CACHE_KEY<<[^\\n]+\\nsmctl-0.0.0-${digest}-linux-x64\\n`));
  } finally { data.cleanup(); }
});

test('fails closed when the CDN checksum is missing or malformed', () => {
  const data = fixture();
  try {
    const malformed = path.join(data.directory, 'checksum');
    fs.writeFileSync(malformed, 'not-a-digest\n');
    const base = { RUNNER_TOOL_CACHE: '/tool-cache', DC_INPUT_CDN: 'https://cdn.example', DC_INPUT_USE_CHECKSUM: 'true', DC_INPUT_CACHE_VERSION: '0.0.0-0', DC_GITLEAKS_VERSION: '8.18.4' };
    const invalid = data.execute('cache-keys', { ...base, DOWNLOAD_SOURCE: malformed });
    assert.equal(invalid.status, 1);
    assert.match(invalid.stderr, /unexpected smctl.sha256 content; refusing to run unverified smctl/);
    assert.equal(invalid.exported, '');
    const missing = data.execute('cache-keys', { ...base, DOWNLOAD_SOURCE: path.join(data.directory, 'does-not-exist') });
    assert.equal(missing.status, 1);
    assert.match(missing.stderr, /could not fetch .*smctl.sha256; refusing to run unverified smctl/);
    assert.equal(missing.exported, '');
  } finally { data.cleanup(); }
});

test('re-hashes a cached smctl and discards a mismatching one', () => {
  const data = fixture();
  try {
    const source = path.join(data.directory, 'binary');
    fs.writeFileSync(source, 'fresh binary');
    const digest = crypto.createHash('sha256').update('fresh binary').digest('hex');
    const bin = path.join(data.directory, 'smctl-bin');
    fs.mkdirSync(bin);
    fs.writeFileSync(path.join(bin, 'smctl'), 'poisoned', { mode: 0o755 });
    const result = data.execute('download-smctl', { DC_SMCTL_BIN_DIR: bin, DC_INPUT_CDN: 'https://cdn.example', DC_SMCTL_SHA256: digest, DOWNLOAD_SOURCE: source });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stderr, /does not match the expected checksum/);
    assert.equal(fs.readFileSync(path.join(bin, 'smctl'), 'utf8'), 'fresh binary');
    const cached = data.execute('download-smctl', { DC_SMCTL_BIN_DIR: bin, DC_SMCTL_SHA256: digest });
    assert.equal(cached.status, 0, cached.stderr);
    assert.match(cached.stdout, /checksum verified/);
  } finally { data.cleanup(); }
});

test('uses cached smctl without downloading', () => {
  const data = fixture();
  try {
    const bin = path.join(data.directory, 'smctl-bin');
    fs.mkdirSync(bin);
    fs.writeFileSync(path.join(bin, 'smctl'), 'cached', { mode: 0o755 });
    const result = data.execute('download-smctl', { DC_SMCTL_BIN_DIR: bin });
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(result.calls, []);
  } finally { data.cleanup(); }
});

test('does not add or run Gitleaks when external SARIF is supplied', () => {
  const data = fixture();
  try {
    const pathFile = path.join(data.directory, 'github-path');
    fs.writeFileSync(pathFile, '');
    const result = data.execute('add-tools', { GITHUB_PATH: pathFile, DC_SMCTL_BIN_DIR: data.directory, DC_GITLEAKS_BIN_DIR: path.join(data.directory, 'missing-gitleaks'), DC_RUN_GITLEAKS: 'false' });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(fs.readFileSync(pathFile, 'utf8'), `${data.directory}\n`);
    assert.deepEqual(result.calls.map((call) => call[0]), ['smctl']);
  } finally { data.cleanup(); }
});

test('downloads and verifies the Gitleaks archive', () => {
  const data = fixture();
  try {
    const source = path.join(data.directory, 'source');
    fs.mkdirSync(source);
    fs.writeFileSync(path.join(source, 'gitleaks'), 'test binary');
    const archive = path.join(data.directory, 'archive.tar.gz');
    const tar = spawnSync('tar', ['-czf', archive, '-C', source, 'gitleaks'], { encoding: 'utf8' });
    assert.equal(tar.status, 0, tar.stderr);
    const digest = crypto.createHash('sha256').update(fs.readFileSync(archive)).digest('hex');
    const checksumFile = path.join(data.directory, 'checksums.txt');
    fs.writeFileSync(checksumFile, `${digest}  gitleaks_8.18.4_linux_x64.tar.gz\n`);
    const bin = path.join(data.directory, 'gitleaks-bin');
    const result = data.execute('download-gitleaks', { DC_RUN_GITLEAKS: 'true', DC_GITLEAKS_BIN_DIR: bin, DC_GITLEAKS_VERSION: '8.18.4', DOWNLOAD_SOURCE: archive, DOWNLOAD_CHECKSUM: checksumFile });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(fs.readFileSync(path.join(bin, 'gitleaks'), 'utf8'), 'test binary');
    assert.notEqual(fs.statSync(path.join(bin, 'gitleaks')).mode & 0o111, 0);
  } finally { data.cleanup(); }
});

test('always installs a fresh Gitleaks, replacing any binary that is already there', () => {
  const data = fixture();
  try {
    const source = path.join(data.directory, 'source');
    fs.mkdirSync(source);
    fs.writeFileSync(path.join(source, 'gitleaks'), 'fresh binary');
    const archive = path.join(data.directory, 'archive.tar.gz');
    assert.equal(spawnSync('tar', ['-czf', archive, '-C', source, 'gitleaks']).status, 0);
    const digest = crypto.createHash('sha256').update(fs.readFileSync(archive)).digest('hex');
    const checksumFile = path.join(data.directory, 'checksums.txt');
    fs.writeFileSync(checksumFile, `${digest}  gitleaks_8.18.4_linux_x64.tar.gz\n`);
    const bin = path.join(data.directory, 'gitleaks-bin');
    fs.mkdirSync(bin);
    fs.writeFileSync(path.join(bin, 'gitleaks'), 'poisoned binary', { mode: 0o755 });
    const result = data.execute('download-gitleaks', { DC_RUN_GITLEAKS: 'true', DC_GITLEAKS_BIN_DIR: bin, DC_GITLEAKS_VERSION: '8.18.4', DOWNLOAD_SOURCE: archive, DOWNLOAD_CHECKSUM: checksumFile });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.calls.filter((call) => call[0] === 'curl').length, 2, 'archive and checksums were downloaded');
    assert.equal(fs.readFileSync(path.join(bin, 'gitleaks'), 'utf8'), 'fresh binary');
    fs.writeFileSync(checksumFile, `${'0'.repeat(64)}  gitleaks_8.18.4_linux_x64.tar.gz\n`);
    fs.writeFileSync(path.join(bin, 'gitleaks'), 'poisoned binary', { mode: 0o755 });
    const mismatch = data.execute('download-gitleaks', { DC_RUN_GITLEAKS: 'true', DC_GITLEAKS_BIN_DIR: bin, DC_GITLEAKS_VERSION: '8.18.4', DOWNLOAD_SOURCE: archive, DOWNLOAD_CHECKSUM: checksumFile });
    assert.notEqual(mismatch.status, 0);
  } finally { data.cleanup(); }
});

test('keeps Gitleaks out of the cache and installs it under the per-job temp directory', () => {
  const data = fixture();
  try {
    const result = data.execute('cache-keys', { RUNNER_TOOL_CACHE: '/tool-cache', RUNNER_TEMP: '/job-temp', DC_INPUT_USE_CHECKSUM: 'false', DC_INPUT_CACHE_VERSION: '0.0.0-0', DC_GITLEAKS_VERSION: '8.18.4' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.exported, /DC_GITLEAKS_BIN_DIR<<[^\n]+\n\/job-temp\/dc-gitleaks\/8\.18\.4\/x64\n/);
    assert.doesNotMatch(result.exported, /GITLEAKS_CACHE_KEY|GITLEAKS_TOOL_CACHE_ROOT/);
    assert.match(result.exported, /SMCTL_CACHE_KEY/);
  } finally { data.cleanup(); }
});

test('reuses release ID without calling external commands', () => {
  const data = fixture();
  try {
    const result = data.execute('create-release', { DC_INPUT_RELEASE_ID: ' release-42 ' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.exported, /DC_RELEASE_ID<<[^\n]+\nrelease-42\n/);
    assert.deepEqual(result.calls, []);
  } finally { data.cleanup(); }
});

test('release mode resolves and reuses a release from smctl JSON', () => {
  const data = fixture();
  try {
    const result = data.execute('create-release', {
      SMCTL_RESOLVE_SUPPORTED: 'true',
      SMCTL_RESPONSE: JSON.stringify({
        releaseId: 'release-42',
        reused: true,
        commitSha: 'tag-commit-sha',
        sourceBranch: 'main',
        warnings: ['GitHub release metadata was incomplete'],
      }),
      DC_INPUT_WITH_RELEASE: 'true',
      DC_INPUT_NAME: '',
      DC_INPUT_TAG: '',
      DC_INPUT_COMMIT_SHA: '',
      DC_INPUT_BRANCH: '',
      DC_REPO: 'sample-repo',
      DC_TRIGGER_EVENT: 'release',
      DC_TRIGGER_TAG: 'v1.2.3',
      DC_TRIGGER_BRANCH: '',
      DC_TRIGGER_COMMIT: '',
      DC_REF_NAME: 'v1.2.3',
      GITHUB_REPOSITORY_ID: '123456',
      GITHUB_SHA: 'release-event-default-branch-sha',
      GITHUB_ENV: path.join(data.directory, 'env'),
    });
    assert.equal(result.status, 0, result.stderr);
    const args = result.calls.find((call) => call[0] === 'smctl' && call[1] === 'release' && call[2] === 'resolve' && call.includes('--output-json'));
    assert.ok(args.includes('--release'));
    assert.ok(args.includes('--output-json'));
    assert.equal(args[args.indexOf('--vcs-repository-id') + 1], '123456');
    assert.equal(args[args.indexOf('--tag') + 1], 'v1.2.3');
    assert.equal(args[args.indexOf('--name') + 1], 'sample-repo-v1.2.3');
    assert.ok(!args.includes('--commit-sha'));
    assert.ok(!args.includes('--source-branch'));
    assert.equal(result.calls.filter((call) => call[0] === 'gh').length, 0);
    assert.match(result.exported, /DC_RELEASE_ID<<[^\n]+\nrelease-42\n/);
    assert.match(result.exported, /DC_COMMIT_SHA<<[^\n]+\ntag-commit-sha\n/);
    assert.match(result.exported, /DC_REF_NAME<<[^\n]+\nmain\n/);
    assert.match(result.stdout, /Reused DigiCert release: release-42/);
    assert.match(result.stderr, /GitHub release metadata was incomplete/);
  } finally { data.cleanup(); }
});

test('build-only resolve preserves action name defaults and explicit context overrides', () => {
  const data = fixture();
  try {
    const result = data.execute('create-release', {
      SMCTL_RESOLVE_SUPPORTED: 'true',
      SMCTL_RESPONSE: JSON.stringify({ releaseId: 'build-42', commitSha: 'override-sha', sourceBranch: 'release-branch' }),
      DC_INPUT_WITH_RELEASE: 'false',
      DC_INPUT_NAME: '',
      DC_INPUT_TAG: '',
      DC_INPUT_COMMIT_SHA: ' override-sha ',
      DC_INPUT_BRANCH: ' release-branch ',
      DC_REPO: 'sample-repo',
      DC_REF: 'refs/heads/main',
      DC_REF_NAME: 'main',
      GITHUB_WORKFLOW: 'daily-scan',
      GITHUB_EVENT_NAME: 'push',
      GITHUB_REPOSITORY_ID: '123456',
    });
    assert.equal(result.status, 0, result.stderr);
    const args = result.calls.find((call) => call[0] === 'smctl' && call[1] === 'release' && call[2] === 'resolve' && call.includes('--output-json'));
    assert.ok(!args.includes('--release'));
    assert.ok(!args.includes('--tag'));
    assert.equal(args[args.indexOf('--name') + 1], 'daily-scan-push');
    assert.equal(args[args.indexOf('--commit-sha') + 1], 'override-sha');
    assert.equal(args[args.indexOf('--source-branch') + 1], 'release-branch');
    assert.match(result.exported, /DC_COMMIT_SHA<<[^\n]+\noverride-sha\n/);
    assert.doesNotMatch(result.exported, /DC_REF_NAME<<[^\n]+\nrelease-branch\n/);
  } finally { data.cleanup(); }
});

test('build-only resolve forwards trigger branch and commit and keeps the upload branch', () => {
  const data = fixture();
  try {
    const result = data.execute('create-release', {
      SMCTL_RESOLVE_SUPPORTED: 'true',
      SMCTL_RESPONSE: JSON.stringify({ releaseId: 'build-7', commitSha: 'merge-sha' }),
      DC_INPUT_WITH_RELEASE: 'false',
      DC_INPUT_NAME: 'pr-scan',
      DC_INPUT_TAG: '',
      DC_INPUT_COMMIT_SHA: '',
      DC_INPUT_BRANCH: '',
      DC_TRIGGER_EVENT: 'pull_request',
      DC_TRIGGER_TAG: '',
      DC_TRIGGER_BRANCH: 'feature/login',
      DC_TRIGGER_COMMIT: 'merge-sha',
      DC_REF_NAME: 'feature/login',
    });
    assert.equal(result.status, 0, result.stderr);
    const args = result.calls.find((call) => call[0] === 'smctl' && call[1] === 'release' && call[2] === 'resolve' && call.includes('--output-json'));
    assert.ok(!args.includes('--tag'));
    assert.equal(args[args.indexOf('--commit-sha') + 1], 'merge-sha');
    assert.equal(args[args.indexOf('--source-branch') + 1], 'feature/login');
    assert.doesNotMatch(result.exported, /DC_REF_NAME<<[^\n]+\n\n/);
    assert.match(result.stdout, /Trigger 'pull_request': tag='' branch='feature\/login' commit='merge-sha'/);
  } finally { data.cleanup(); }
});

test('falls back to legacy release create when smctl lacks release resolve', () => {
  const data = fixture();
  try {
    const result = data.execute('create-release', {
      DC_INPUT_WITH_RELEASE: 'false',
      DC_INPUT_NAME: 'legacy-scan',
      DC_COMMIT_SHA: '1234567890',
      GITHUB_REPOSITORY: 'owner/repo',
      GITHUB_ACTOR: 'actor',
      GITHUB_RUN_ID: '456',
      GH_RESPONSE: '{}',
    });
    assert.equal(result.status, 0, result.stderr);
    assert.ok(result.calls.some((call) => call[0] === 'smctl' && call[1] === 'release' && call[2] === 'create'));
    assert.match(result.stderr, /does not support 'release resolve'/);
    assert.match(result.exported, /DC_RELEASE_ID<<[^\n]+\nrel-123\n/);
  } finally { data.cleanup(); }
});

test('fails explicitly when resolve output is invalid or incomplete', () => {
  const cases = [
    { response: 'not json', message: /Could not parse JSON/ },
    { response: JSON.stringify({ commitSha: 'abc' }), message: /valid releaseId/ },
    { response: JSON.stringify({ releaseId: 'release-42' }), message: /valid commitSha/ },
  ];
  for (const { response, message } of cases) {
    const data = fixture();
    try {
      const result = data.execute('create-release', {
        SMCTL_RESOLVE_SUPPORTED: 'true',
        SMCTL_RESPONSE: response,
        DC_INPUT_WITH_RELEASE: 'false',
      });
      assert.equal(result.status, 1);
      assert.match(result.stderr, message);
      assert.doesNotMatch(result.exported, /DC_RELEASE_ID<<[^\n]+\n/);
    } finally { data.cleanup(); }
  }
});

test('build release uses the commit override for metadata and the triggering SHA otherwise', () => {
  const data = fixture();
  try {
    const base = { DC_INPUT_WITH_RELEASE: 'false', DC_INPUT_NAME: '', DC_REF_NAME: 'main', GITHUB_SHA: '1234567890', GITHUB_REPOSITORY: 'owner/repo', GITHUB_ACTOR: 'actor', GITHUB_RUN_ID: '456', GH_RESPONSE: '{"id":9,"node_id":"author-node"}' };
    const result = data.execute('create-release', { ...base, DC_COMMIT_SHA: 'abcdef0123456789' });
    assert.equal(result.status, 0, result.stderr);
    const args = result.calls.find((call) => call[0] === 'smctl' && call[1] === 'release' && call[2] === 'create');
    assert.equal(args[args.indexOf('--commit-sha') + 1], 'abcdef0123456789');
    assert.equal(args[args.indexOf('--tag') + 1], 'abcdef01');
    assert.equal(args[args.indexOf('--release-url') + 1], 'https://github.com/owner/repo/commit/abcdef0123456789');
    assert.equal(args[args.indexOf('--external-global-id') + 1], 'abcdef0123456789-456');
    assert.equal(args[args.indexOf('--author-external-id') + 1], '9');
    assert.match(result.exported, /DC_RELEASE_ID<<[^\n]+\nrel-123\n/);
    const fallback = data.execute('create-release', { ...base, DC_COMMIT_SHA: '' });
    const fallbackArgs = fallback.calls.filter((call) => call[0] === 'smctl' && call[1] === 'release' && call[2] === 'create').at(-1);
    assert.equal(fallbackArgs[fallbackArgs.indexOf('--tag') + 1], '12345678');
  } finally { data.cleanup(); }
});

test('provided release metadata skips release API lookup', () => {
  const data = fixture();
  try {
    const result = data.execute('create-release', { DC_INPUT_WITH_RELEASE: 'true', DC_INPUT_NAME: 'project', DC_INPUT_TAG: 'v1', DC_INPUT_RELEASE_URL: 'https://github.com/o/r/releases/tag/v1', DC_INPUT_RELEASE_NODE_ID: 'node-id', DC_INPUT_RELEASED_AT: '2024-01-01T00:00:00Z', GITHUB_ACTOR: 'actor' });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.calls.filter((call) => call[0] === 'gh').length, 1);
    assert.match(result.calls.find((call) => call[0] === 'gh')[2], /^users\//);
    assert.ok(result.calls.find((call) => call[0] === 'smctl' && call[1] === 'release' && call[2] === 'create').includes('RELEASED'));
  } finally { data.cleanup(); }
});

test('fetches release metadata when caller supplies only part of it', () => {
  const data = fixture();
  try {
    const result = data.execute('create-release', { DC_INPUT_WITH_RELEASE: 'true', DC_INPUT_NAME: 'project', DC_INPUT_TAG: 'v1', DC_INPUT_RELEASE_URL: 'https://ignored.example', GITHUB_REPOSITORY: 'owner/repo', GH_RESPONSE: '{"id":7,"node_id":"node","html_url":"https://release.example","published_at":"2024-01-01T00:00:00Z","author":{"id":4}}' });
    assert.equal(result.status, 0, result.stderr);
    const args = result.calls.find((call) => call[0] === 'smctl' && call[1] === 'release' && call[2] === 'create');
    assert.equal(args[args.indexOf('--release-url') + 1], 'https://release.example');
    assert.equal(args[args.indexOf('--external-id') + 1], '7');
    assert.match(result.calls.find((call) => call[0] === 'gh')[2], /releases\/tags\/v1$/);
  } finally { data.cleanup(); }
});

test('preserves the original failure on JSON-only smctl output', () => {
  const data = fixture();
  try {
    const result = data.execute('create-release', { DC_INPUT_WITH_RELEASE: 'false', GITHUB_SHA: '1234567890', GITHUB_REPOSITORY: 'owner/repo', GITHUB_ACTOR: 'actor', SMCTL_RESPONSE: '{"id":"json-id"}' });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Could not parse Release ID/);
  } finally { data.cleanup(); }
});