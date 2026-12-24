/******/ (() => { // webpackBootstrap
/******/ 	"use strict";
/******/ 	var __webpack_modules__ = ({

/***/ 128:
/***/ ((module, __unused_webpack_exports, __nccwpck_require__) => {



const fs = __nccwpck_require__(24);
const path = __nccwpck_require__(760);
const crypto = __nccwpck_require__(598);
const { spawnSync } = __nccwpck_require__(421);

// Appends one file name to an absolute base; names with separators, NUL or dot segments are rejected.
function child(base, name) {
  const segment = String(name);
  if (!path.isAbsolute(base) || !/^[^/\\\0]+$/.test(segment) || segment === '.' || segment === '..') throw new Error('Invalid path segment.');
  return base.endsWith(path.sep) ? `${base}${segment}` : `${base}${path.sep}${segment}`;
}

function exportEnv(name, value) {
  const delimiter = `ghadelimiter_${crypto.randomUUID()}`;
  fs.appendFileSync(process.env.GITHUB_ENV, `${name}<<${delimiter}\n${value}\n${delimiter}\n`);
  process.env[name] = String(value);
}

function addPath(value) {
  if (/[\r\n]/.test(value)) throw new Error('Invalid PATH entry');
  fs.appendFileSync(process.env.GITHUB_PATH, `${value}\n`);
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: 'utf8', ...options });
  if (result.error) {
    if (options.allowFailure && result.error.code === 'ENOENT') return { status: 127, stdout: '', stderr: result.error.message };
    throw result.error;
  }
  if (result.status !== 0 && !options.allowFailure) {
    throw new Error(`${command} failed (exit ${result.status}): ${(result.stderr || '').trim()}`);
  }
  return result;
}

function xargs(value) {
  let output = run('xargs', [], { input: value }).stdout;
  while (output.endsWith('\n')) output = output.slice(0, -1);
  return output;
}

module.exports = { exportEnv, addPath, run, xargs, child };

/***/ }),

/***/ 650:
/***/ ((module, __unused_webpack_exports, __nccwpck_require__) => {



const fs = __nccwpck_require__(24);
const https = __nccwpck_require__(708);
const path = __nccwpck_require__(760);
const { pipeline } = __nccwpck_require__(466);
const { Transform } = __nccwpck_require__(75);
const { child } = __nccwpck_require__(128);

const MAX_BYTES = 512 * 1024 * 1024;

// The URL itself is the credential, so hide it from logs before any request.
function mask(url) {
  process.stdout.write(`::add-mask::${url}\n`);
}

function httpsUrl(value) {
  if (typeof value !== 'string' || !/^https:\/\//i.test(value) || /[\x00-\x20\x7f\\]/.test(value)) throw new Error('External artifact URL must be a valid HTTPS URL.');
  let url;
  try { url = new URL(value); } catch { throw new Error('External artifact URL must be a valid HTTPS URL.'); }
  if (url.protocol !== 'https:' || !url.hostname || url.username || url.password) {
    throw new Error('External artifact URL must use HTTPS and must not contain credentials.');
  }
  return url.href;
}

function entryList(raw) {
  const text = (raw || '').trim();
  if (!text) return [];
  if (!/^[[{]/.test(text)) return text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  let values;
  try { values = JSON.parse(text); } catch { throw new Error('external-paths must be one SCANNER_TYPE:URL per line or a JSON array of such strings.'); }
  if (!Array.isArray(values)) throw new Error('external-paths must be one SCANNER_TYPE:URL per line or a JSON array of such strings.');
  return values;
}

function parseExternal(raw, skipSbom, skipSarif) {
  const entries = [];
  for (const value of entryList(raw)) {
    if (typeof value !== 'string') throw new Error('Each external-paths entry must be a SCANNER_TYPE:URL string.');
    const separator = value.indexOf(':');
    const type = value.slice(0, separator).trim().toUpperCase();
    if (separator <= 0 || !/^[A-Z][A-Z0-9_]*$/.test(type)) throw new Error('Each external-paths entry must have a valid scanner type and URL.');
    if ((type === 'SBOM' && skipSbom) || (type !== 'SBOM' && skipSarif)) continue;
    entries.push({ type, url: httpsUrl(value.slice(separator + 1)) });
  }
  return entries;
}

function request(url, index) {
  return new Promise((resolve, reject) => {
    const operation = https.get(url, { signal: AbortSignal.timeout(120000) }, resolve);
    operation.on('error', () => reject(new Error(`External artifact ${index} download failed.`)));
  });
}

function redirectUrl(location, current, index) {
  try { return httpsUrl(new URL(location, current).href); } catch { throw new Error(`External artifact ${index} has an invalid redirect.`); }
}

async function downloadFile(entry, destination, index, maxBytes) {
  let url = entry.url;
  for (let redirects = 0; redirects <= 5; redirects++) {
    const response = await request(url, index);
    const status = response.statusCode || 0;
    if ([301, 302, 303, 307, 308].includes(status)) {
      response.resume();
      if (!response.headers.location || redirects === 5) throw new Error(`External artifact ${index} has an invalid redirect.`);
      url = redirectUrl(response.headers.location, url, index);
      mask(url);
      continue;
    }
    if (status < 200 || status >= 300) {
      response.resume();
      throw new Error(`External artifact ${index} download failed (HTTP ${status}).`);
    }
    const tooLarge = new Error(`External artifact ${index} exceeds the size limit.`);
    if (Number(response.headers['content-length']) > maxBytes) { response.resume(); throw tooLarge; }
    let size = 0;
    const counter = new Transform({ transform(chunk, _encoding, callback) { size += chunk.length; callback(size > maxBytes ? tooLarge : null, chunk); } });
    try { await pipeline(response, counter, fs.createWriteStream(destination, { flags: 'wx', mode: 0o600 })); }
    catch (error) { throw error === tooLarge ? tooLarge : new Error(`External artifact ${index} download failed.`); }
    if (fs.statSync(destination).size === 0) throw new Error(`External artifact ${index} is empty.`);
    return;
  }
}

async function downloadExternal(entries, runnerTemp, maxBytes = MAX_BYTES) {
  if (!entries.length) return [];
  const directory = fs.mkdtempSync(child(runnerTemp, 'dc-external-'));
  const files = [];
  try {
    for (const [index, entry] of entries.entries()) {
      const file = child(directory, `${index + 1}-${entry.type}${entry.type === 'SBOM' ? '.json' : '.zip'}`);
      mask(entry.url);
      await downloadFile(entry, file, index + 1, maxBytes);
      files.push({ type: entry.type, file });
      console.log(`Downloaded external ${entry.type} artifact ${index + 1}.`);
    }
    return files;
  } catch (error) {
    fs.rmSync(directory, { recursive: true, force: true });
    throw error;
  }
}

module.exports = { httpsUrl, parseExternal, downloadExternal };

/***/ }),

/***/ 712:
/***/ ((module, __unused_webpack_exports, __nccwpck_require__) => {



const { exportEnv, run, xargs } = __nccwpck_require__(128);

function actorInfo() {
  const result = run('gh', ['api', `users/${process.env.GITHUB_ACTOR}`, '--jq', '{id:.id,node_id:.node_id}'], { allowFailure: true });
  if (result.status !== 0) return {};
  return JSON.parse(result.stdout || '{}');
}

function authorArgs(args, author) {
  if (author.id) args.push('--author-external-id', String(author.id));
  if (author.node_id) args.push('--author-external-global-id', String(author.node_id));
}

function scanName(env, withRelease, tag) {
  let name = env.DC_INPUT_NAME || '';
  if (withRelease) {
    if (!name || name === 'null') name = env.DC_REPO || '';
    if (!name || name === 'null') throw new Error("Input 'name' is required when with-release is true and repository context is unavailable.");
    name = `${name}-${tag}`;
  } else if (!name || name === 'null') {
    name = `${env.GITHUB_WORKFLOW || 'code-analysis-scan'}-${env.GITHUB_EVENT_NAME || 'manual'}`;
  }
  name = name.replace(/\s+/g, '-').replace(/[/\\]+/g, '-').replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 100);
  return name || `code-analysis-${env.GITHUB_EVENT_NAME || 'manual'}`;
}

function resolveTag(env, withRelease) {
  let tagRaw = env.DC_INPUT_TAG || '';
  if (!tagRaw || tagRaw === 'null') tagRaw = env.DC_TRIGGER_TAG || '';
  if (withRelease && (!tagRaw || tagRaw === 'null')) {
    throw new Error("Input 'tag' is required when with-release is true (or trigger the workflow from a tag push).");
  }
  if (!tagRaw || tagRaw === 'null') return '';
  try {
    return xargs(tagRaw);
  } catch {
    throw new Error('Could not parse the tag input.');
  }
}

function releaseResolveSupported() {
  const result = run('smctl', ['release', 'resolve', '--help'], { allowFailure: true });
  if (result.status === 0) return true;
  const output = `${result.stdout || ''}\n${result.stderr || ''}`;
  if (/unknown command.*resolve|no help topic.*resolve/i.test(output)) return false;
  throw new Error(`Could not check whether smctl supports 'release resolve' (exit ${result.status}).\n${output.trim()}`);
}

function legacyCreateRelease(env, withRelease, tag, name) {
  const source = xargs((env.DC_INPUT_SOURCE || 'GITHUB_ACTION').toUpperCase()) || 'GITHUB_ACTION';
  if (!['GITHUB', 'GITHUB_ACTION'].includes(source)) throw new Error(`Invalid source: '${source}' (use GITHUB or GITHUB_ACTION).`);
  const args = ['release', 'create', '--vcs-repository-id', env.GITHUB_REPOSITORY_ID || '', '--repository-source', 'GITHUB', '--source', source, '--name', name, '--author', env.GITHUB_ACTOR || '', '--commit-sha', env.DC_COMMIT_SHA || '', '--source-branch', env.DC_REF_NAME || ''];
  if (withRelease) {
    let url, externalId, globalId, releasedAt, author;
    if (env.DC_INPUT_RELEASE_URL && env.DC_INPUT_RELEASE_NODE_ID && env.DC_INPUT_RELEASED_AT) {
      url = env.DC_INPUT_RELEASE_URL;
      globalId = env.DC_INPUT_RELEASE_NODE_ID.slice(0, 36);
      releasedAt = env.DC_INPUT_RELEASED_AT;
      author = actorInfo();
    } else {
      const result = run('gh', ['api', `repos/${env.GITHUB_REPOSITORY}/releases/tags/${tag}`], { allowFailure: true });
      if (result.status !== 0) throw new Error(`Failed to fetch GitHub release metadata for tag '${tag}'.\ngh api error: ${result.stderr || result.stdout}`);
      const metadata = JSON.parse(result.stdout);
      if (!metadata.node_id || !metadata.html_url) throw new Error(`GitHub release metadata for tag '${tag}' is missing required fields (node_id, html_url).`);
      url = metadata.html_url;
      externalId = metadata.id;
      globalId = metadata.node_id.slice(0, 36);
      releasedAt = env.DC_INPUT_RELEASED_AT || metadata.published_at || new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
      author = metadata.author || {};
    }
    args.push('--release-type', 'RELEASED', '--status', 'RELEASED', '--tag', tag, '--release-url', url, '--external-global-id', globalId, '--released-at', releasedAt);
    if (externalId) args.push('--external-id', String(externalId));
    authorArgs(args, author);
  } else {
    const sha = env.DC_COMMIT_SHA || env.GITHUB_SHA || '';
    const runId = env.GITHUB_RUN_ID || '0';
    args.push('--release-type', 'BUILD_ONLY', '--tag', sha.slice(0, 8), '--release-url', `https://github.com/${env.GITHUB_REPOSITORY}/commit/${sha}`, '--external-id', runId, '--external-global-id', `${sha.slice(0, 27)}-${runId.slice(0, 8)}`);
    authorArgs(args, actorInfo());
  }
  const result = run('smctl', args, { allowFailure: true });
  const output = `${result.stdout || ''}${result.stderr || ''}`;
  console.log(output.trimEnd());
  if (result.status !== 0) throw new Error(`smctl release create failed (exit ${result.status}).`);
  const match = /Release ID:[ \t\v\f\r]*([a-z0-9._-]+)/i.exec(output);
  const id = match?.[1];
  if (!id) throw new Error('Could not parse Release ID from smctl output.');
  exportEnv('DC_RELEASE_ID', String(id));
  console.log(`Release created: ${id}`);
}

function createRelease() {
  const env = process.env;
  const provided = xargs(env.DC_INPUT_RELEASE_ID || '');
  if (provided) {
    exportEnv('DC_RELEASE_ID', provided);
    console.log(`Using provided dc-release-id '${provided}' and skipping release creation.`);
    return;
  }

  const withRelease = env.DC_INPUT_WITH_RELEASE === 'true';
  const tag = resolveTag(env, withRelease);
  const name = scanName(env, withRelease, tag);
  if (!releaseResolveSupported()) {
    console.warn("This smctl version does not support 'release resolve'; using the legacy 'release create' flow.");
    legacyCreateRelease(env, withRelease, tag, name);
    return;
  }

  const args = ['release', 'resolve', '--output-json', '--name', name];
  if (withRelease) args.push('--release');
  if (env.GITHUB_REPOSITORY_ID) args.push('--vcs-repository-id', env.GITHUB_REPOSITORY_ID);
  if (tag) args.push('--tag', tag);
  // Explicit inputs win; otherwise forward what the trigger provides. Release and tag triggers
  // pass no branch so smctl can pick and verify the branch containing the tagged commit.
  const commit = xargs(env.DC_INPUT_COMMIT_SHA || '') || env.DC_TRIGGER_COMMIT || '';
  const branch = xargs(env.DC_INPUT_BRANCH || '') || env.DC_TRIGGER_BRANCH || '';
  if (commit) args.push('--commit-sha', commit);
  if (branch) args.push('--source-branch', branch);
  console.log(`Trigger '${env.DC_TRIGGER_EVENT || 'unknown'}': tag='${tag}' branch='${branch}' commit='${commit}'`);

  for (const [field, value] of [
    ['release-url', env.DC_INPUT_RELEASE_URL],
    ['release-node-id', env.DC_INPUT_RELEASE_NODE_ID],
    ['released-at', env.DC_INPUT_RELEASED_AT],
  ]) {
    if (value) console.warn(`Input '${field}' is deprecated and ignored when smctl supports 'release resolve'.`);
  }
  if (env.DC_INPUT_SOURCE && env.DC_INPUT_SOURCE !== 'GITHUB_ACTION') {
    console.warn("Input 'source' is deprecated and ignored when smctl supports 'release resolve'.");
  }

  const result = run('smctl', args, {
    allowFailure: true,
    env: { ...env, SM_LOG_OUTPUT: 'stderr' },
  });
  if (result.status !== 0) {
    throw new Error(`smctl release resolve failed (exit ${result.status}).\n${(result.stderr || result.stdout || '').trim()}`);
  }

  let resolved;
  try {
    resolved = JSON.parse((result.stdout || '').trim());
  } catch (error) {
    throw new Error(`Could not parse JSON from 'smctl release resolve': ${error.message}`);
  }
  if (!resolved || typeof resolved !== 'object' || Array.isArray(resolved)) {
    throw new Error("'smctl release resolve' returned an invalid JSON object.");
  }
  if (typeof resolved.releaseId !== 'string' || !resolved.releaseId.trim()) {
    throw new Error("'smctl release resolve' JSON did not include a valid releaseId.");
  }
  if (typeof resolved.commitSha !== 'string' || !resolved.commitSha.trim()) {
    throw new Error("'smctl release resolve' JSON did not include a valid commitSha.");
  }

  exportEnv('DC_RELEASE_ID', resolved.releaseId);
  exportEnv('DC_COMMIT_SHA', resolved.commitSha);
  if (!branch && typeof resolved.sourceBranch === 'string' && resolved.sourceBranch.trim()) exportEnv('DC_REF_NAME', resolved.sourceBranch);
  for (const warning of resolved.warnings || []) console.warn(`smctl: ${warning}`);
  console.log(`${resolved.reused ? 'Reused' : 'Created'} DigiCert release: ${resolved.releaseId}`);
}

module.exports = { createRelease };


/***/ }),

/***/ 491:
/***/ ((module, __unused_webpack_exports, __nccwpck_require__) => {



const fs = __nccwpck_require__(24);
const os = __nccwpck_require__(161);
const path = __nccwpck_require__(760);
const { exportEnv, run, xargs, child } = __nccwpck_require__(128);

function runLogged(command, args, log, options = {}) {
  const descriptor = fs.openSync(log, 'a');
  let result;
  try {
    result = run(command, args, { ...options, allowFailure: true, stdio: ['ignore', descriptor, descriptor] });
  } catch (error) {
    if (error.code === 'ETIMEDOUT') throw new Error(`${command} did not finish within the scan-timeout of ${process.env.DC_INPUT_SCAN_TIMEOUT || '600'}s.`);
    throw error;
  } finally {
    fs.closeSync(descriptor);
  }
  if (result.status !== 0 && !options.ignoreFailure) throw new Error(`${command} failed (exit ${result.status}).`);
  return result;
}

function scanJobs(env) {
  const jobs = [];
  if (env.DC_RUN_GITLEAKS === 'true') jobs.push('gitleaks');
  if (env.DC_RUN_SBOM === 'true') jobs.push('sbom');
  return jobs;
}

function runGitleaks(env, work, limits) {
  const gitleaksLog = child(work, 'gitleaks.log');
  fs.writeFileSync(gitleaksLog, '');
  const report = child(env.GITHUB_WORKSPACE, env.DC_GITLEAKS_SARIF_OUTPUT);
  const scanDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dc-scan-'));
  const archive = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'dc-archive-')), 'source.tar');
  // Remove any stale report so only this run's output is uploaded.
  fs.rmSync(report, { force: true });
  try {
    runLogged('git', ['archive', '--output', archive, 'HEAD'], gitleaksLog, { ...limits(), cwd: env.GITHUB_WORKSPACE, env: { ...env, GIT_LFS_SKIP_SMUDGE: '1' } });
    runLogged('tar', ['-xf', archive, '-C', scanDir], gitleaksLog, limits());
    runLogged('gitleaks', ['detect', '--source', scanDir, '--report-format', 'sarif', '--report-path', report, '--exit-code', '0', '--no-banner', '--redact', '--no-git'], gitleaksLog, { ...limits(), cwd: env.GITHUB_WORKSPACE });
    if (!fs.existsSync(report)) throw new Error('Gitleaks did not produce a SARIF report.');
    let findings = 0;
    try { findings = JSON.parse(fs.readFileSync(report, 'utf8')).runs[0].results.length; } catch { findings = 0; }
    fs.appendFileSync(gitleaksLog, `Gitleaks findings: ${findings}\n`);
  } catch (error) {
    fs.appendFileSync(gitleaksLog, `${error.message}\n`);
    fs.rmSync(report, { force: true });
    throw error;
  } finally {
    fs.rmSync(scanDir, { recursive: true, force: true });
    fs.rmSync(path.dirname(archive), { recursive: true, force: true });
  }
  fs.writeFileSync(child(work, 'gitleaks.exit'), '0\n');
}

function startScans() {
  const env = process.env;
  const work = child(env.RUNNER_TEMP, 'dc-bg-jobs');
  fs.mkdirSync(work, { recursive: true });
  exportEnv('DC_BG_WORK_DIR', work);
  // One shared budget for every scan, so a hung scanner cannot outlive scan-timeout.
  const deadline = Date.now() + Number(env.DC_INPUT_SCAN_TIMEOUT || '600') * 1000;
  const limits = () => ({ timeout: Math.max(1000, deadline - Date.now()), killSignal: 'SIGKILL' });
  // Remove a stale SBOM up front so a failure in an earlier scan cannot leave an old file to upload.
  const sbom = child(env.GITHUB_WORKSPACE, env.DC_SBOM_OUTPUT);
  if (env.DC_RUN_SBOM === 'true') fs.rmSync(sbom, { force: true });
  if (env.DC_RUN_GITLEAKS === 'true') runGitleaks(env, work, limits);
  if (env.DC_RUN_SBOM === 'true') {
    const sbomLog = child(work, 'sbom.log');
    fs.writeFileSync(sbomLog, '');
    try {
      runLogged('smctl', ['sbom', 'generate', '--path', '.', '--output', env.DC_SBOM_OUTPUT, '--spec-version', env.DC_INPUT_SBOM_SPEC], sbomLog, { ...limits(), cwd: env.GITHUB_WORKSPACE });
    } catch (error) {
      fs.appendFileSync(sbomLog, `${error.message}\n`);
      fs.rmSync(sbom, { force: true });
      throw error;
    }
    fs.writeFileSync(child(work, 'sbom.exit'), '0\n');
  }
  console.log('Requested scans and SBOM generation completed.');
}

function resolveLanguages() {
  const env = process.env;
  if (env.DC_RUN_CODEQL !== 'true') return;
  // Drop results from an earlier run so stale per-language SARIF files are never packaged.
  if (env.DC_SARIF_OUTPUT) fs.rmSync(env.DC_SARIF_OUTPUT, { recursive: true, force: true });
  const priority = xargs((env.DC_INPUT_CODEQL_BUILD_MODE || 'none').toLowerCase());
  if (!['none', 'autobuild'].includes(priority)) throw new Error(`Invalid codeql-build-mode: '${priority}' (use none or autobuild).`);
  let languages = env.DC_INPUT_LANGUAGES || '';
  if (!languages) {
    const result = run('gh', ['api', `repos/${env.GITHUB_REPOSITORY}/languages`, '--jq', 'keys[]'], { allowFailure: true });
    if (result.status !== 0) {
      throw new Error(`Failed to detect repository languages via the GitHub API (exit ${result.status}):\n${(result.stderr || '').trim()}\nEnsure github-token can read this repository, or set the 'languages' input explicitly.`);
    }
    const mapping = { 'C#': 'csharp', Go: 'go', Java: 'java', Kotlin: 'java', JavaScript: 'javascript', TypeScript: 'javascript', Python: 'python', Ruby: 'ruby', Swift: 'swift' };
    const mapped = [];
    const detected = result.stdout.split('\n').filter(Boolean);
    for (const language of detected) {
      if (language === 'C' || language === 'C++') console.log(`Skipping ${language}: not auto-scanned (no traced build available).`);
      const codeql = Object.hasOwn(mapping, language) ? mapping[language] : '';
      if (codeql && !mapped.includes(codeql)) mapped.push(codeql);
    }
    languages = mapped.join(',');
    if (!languages) console.error(detected.length ? 'No CodeQL-supported languages detected; CodeQL analysis will be skipped.' : 'GitHub reported no languages for this repository; CodeQL analysis will be skipped.');
  } else console.log(`Using languages override: ${languages}`);
  const list = languages.split(',').filter(Boolean);
  const hasBuild = list.some((language) => ['go', 'swift'].includes(language));
  const hasNone = list.some((language) => !['go', 'swift'].includes(language));
  let mode = priority;
  if (hasBuild && !hasNone) mode = 'autobuild';
  else if (hasNone && !hasBuild) mode = 'none';
  const output = list.filter((language) => mode === 'autobuild' ? ['go', 'swift'].includes(language) : !['go', 'swift'].includes(language)).join(',');
  exportEnv('DC_LANGUAGES', output);
  exportEnv('DC_CODEQL_BUILD_MODE', mode);
  console.log(`CodeQL build-mode: ${mode}; scanning: ${output || '<none matching this mode>'}`);
}

function verifyScans() {
  const work = process.env.DC_BG_WORK_DIR;
  let failed = false;
  for (const name of scanJobs(process.env)) {
    const label = name === 'sbom' ? 'SBOM generate' : 'Gitleaks scan';
    console.log(`----- ${name === 'sbom' ? 'sbom generate' : name} -----`);
    const log = child(work, `${name}.log`);
    if (fs.existsSync(log)) process.stdout.write(fs.readFileSync(log, 'utf8'));
    const marker = child(work, `${name}.exit`);
    if (!fs.existsSync(marker)) {
      console.error(`${label} did not complete.`);
      failed = true;
    } else if (fs.readFileSync(marker, 'utf8').trim() !== '0') {
      console.error(`${label} failed.`);
      failed = true;
    }
  }
  if (failed) throw new Error('One or more scans failed.');
}

function sarifFiles(directory) {
  const files = [];
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const file = child(directory, entry.name);
    if (entry.isDirectory()) files.push(...sarifFiles(file));
    else if (entry.isFile() && entry.name.endsWith('.sarif')) files.push(file);
  }
  return files.sort();
}

function externalFile(file, label) {
  try {
    if (!path.isAbsolute(file) || !fs.statSync(file).isFile()) throw new Error('not a regular file');
    fs.accessSync(file, fs.constants.R_OK);
  } catch {
    throw new Error(`${label} is not a readable file: ${file}`);
  }
}

function packageSarifs() {
  const env = process.env;
  if (env.DC_RUN_CODEQL === 'true') {
    // zip -j adds to an existing archive, so start from nothing to avoid stale entries.
    fs.rmSync(env.DC_CODEQL_SCAN_ZIP, { force: true });
    const codeql = env.DC_SARIF_OUTPUT;
    const files = fs.existsSync(codeql) ? (fs.statSync(codeql).isDirectory() ? sarifFiles(codeql) : [codeql]) : [];
    if (files.length) {
      const result = run('zip', ['-j', env.DC_CODEQL_SCAN_ZIP, ...files]);
      process.stdout.write(result.stdout || '');
    } else console.error(`CodeQL SARIF (${codeql}) not found or empty; skipping CodeQL scan upload.`);
  }
  if (env.DC_RUN_GITLEAKS === 'true') {
    fs.rmSync(env.DC_GITLEAKS_SCAN_ZIP, { force: true });
    if (fs.existsSync(env.DC_GITLEAKS_SARIF_OUTPUT)) {
      const result = run('zip', ['-j', env.DC_GITLEAKS_SCAN_ZIP, env.DC_GITLEAKS_SARIF_OUTPUT]);
      process.stdout.write(result.stdout || '');
    } else console.error(`Gitleaks SARIF (${env.DC_GITLEAKS_SARIF_OUTPUT}) not found; skipping its scan upload.`);
  }
}

function uploadTargets(env) {
  const targets = [];
  const addSarif = (name, file, scanner, required) => targets.push({ name, file, required, args: ['scan', 'upload', '--file', file, '--release-id', env.DC_RELEASE_ID, '--scanner-type', scanner, '--ref-branch', env.DC_REF_NAME || '', '--commit-sha', env.DC_COMMIT_SHA || ''] });
  const external = JSON.parse(env.DC_EXTERNAL_ARTIFACTS || '[]');
  const addSbom = (file, required) => targets.push({ name: 'SBOM', file, required, args: ['sbom', 'upload', '--file', file, '--release-id', env.DC_RELEASE_ID, '--commit-sha', env.DC_COMMIT_SHA || '', '--ref-branch', env.DC_REF_NAME || ''] });
  if (env.DC_RUN_CODEQL === 'true') addSarif('CodeQL SARIF', env.DC_CODEQL_SCAN_ZIP, 'CODEQL', false);
  if (env.DC_RUN_GITLEAKS === 'true') addSarif('Gitleaks SARIF', env.DC_GITLEAKS_SCAN_ZIP, 'GITLEAKS', false);
  if (env.DC_SKIP_SARIF !== 'true') {
    for (const artifact of external.filter((item) => item.type !== 'SBOM')) addSarif(`External ${artifact.type} SARIF`, artifact.file, artifact.type, true);
  }
  if (env.DC_RUN_SBOM === 'true') addSbom(env.DC_SBOM_OUTPUT, false);
  if (env.DC_SKIP_SBOM !== 'true') {
    for (const artifact of external.filter((item) => item.type === 'SBOM')) addSbom(artifact.file, true);
  }
  return targets;
}

function uploadTarget({ name, file, args, required }) {
  console.log(`--- Upload: ${name} ---`);
  if (required) {
    try { externalFile(file || '', name); } catch (error) { console.error(error.message); return false; }
  } else if (!fs.existsSync(file)) { console.log(`No ${name} file found; skipping.`); return true; }
  const result = run('smctl', args, { allowFailure: true });
  if (result.stdout) process.stdout.write(result.stdout);
  if (result.stderr) process.stderr.write(result.stderr);
  if (result.status !== 0) { console.error(`${name} upload: FAILED`); return false; }
  console.log(`${name} upload: OK`);
  return true;
}

function removeExternal(env) {
  for (const { file } of JSON.parse(env.DC_EXTERNAL_ARTIFACTS || '[]')) {
    try { if (fs.lstatSync(file).isFile()) fs.unlinkSync(file); } catch { continue; }
    const directory = path.dirname(file);
    if (path.basename(directory).startsWith('dc-external-')) fs.rmSync(directory, { recursive: true, force: true });
  }
}

function uploadAll(env) {
  if (env.DC_SKIP_SARIF === 'true' && env.DC_SKIP_SBOM === 'true') {
    console.log('SARIF and SBOM uploads skipped.');
    return;
  }
  if (!env.DC_RELEASE_ID) throw new Error('No RELEASE_ID available; cannot upload.');
  const results = uploadTargets(env).map(uploadTarget);
  const failed = results.some((result) => !result);
  if (failed) throw new Error('One or more uploads failed.');
  console.log(`All scans and SBOM uploaded to release ${env.DC_RELEASE_ID}.`);
}

function upload() {
  try { uploadAll(process.env); } finally { removeExternal(process.env); }
}

module.exports = { startScans, resolveLanguages, verifyScans, packageSarifs, upload };

/***/ }),

/***/ 292:
/***/ ((module, __unused_webpack_exports, __nccwpck_require__) => {



const { exportEnv, xargs } = __nccwpck_require__(128);
const { parseExternal, downloadExternal } = __nccwpck_require__(650);
const { detectTrigger } = __nccwpck_require__(981);

function rejectControls(value, name) {
  if (/[\x00-\x1f\x7f]/.test(value)) throw new Error(`Invalid ${name}: contains control characters.`);
}

// These values reach download URLs, cache keys and tool-cache paths, so allow only a safe charset.
function safeToken(value, pattern, message) {
  rejectControls(value, 'input');
  if (!pattern.test(value)) throw new Error(message);
  return value;
}

function toolInputs(env) {
  const useChecksum = xargs((env.RAW_USE_CHECKSUM || 'true').toLowerCase()) || 'true';
  if (!['true', 'false'].includes(useChecksum)) throw new Error(`Invalid use-binary-sha256-checksum: '${useChecksum}' (use true|false).`);
  const cacheVersion = safeToken(env.RAW_CACHE_VERSION || '0.0.0-0', /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/, 'Invalid cache-version: use 1-64 characters from [A-Za-z0-9._-], starting with an alphanumeric.');
  const gitleaksVersion = safeToken(env.RAW_GITLEAKS_VERSION || '8.18.4', /^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$/, 'Invalid gitleaks-version: use a plain X.Y.Z release version (e.g. 8.18.4).');
  const codeqlTools = env.RAW_CODEQL_TOOLS_VERSION ? safeToken(env.RAW_CODEQL_TOOLS_VERSION, /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/, 'Invalid codeql-tools-version: use a version such as 2.17.6 (1-64 characters from [A-Za-z0-9._-]).') : '';
  return { useChecksum, cacheVersion, gitleaksVersion, codeqlTools, scanTimeout: scanTimeoutInput(env) };
}

// Seconds; capped at GitHub's maximum job duration so the value is always a sane time limit.
function scanTimeoutInput(env) {
  const value = (env.RAW_SCAN_TIMEOUT || '600').trim();
  if (!/^[1-9][0-9]{0,4}$/.test(value) || Number(value) > 21600) throw new Error('Invalid scan-timeout: use a whole number of seconds from 1 to 21600.');
  return value;
}

function artifactInputs(env) {
  const skipSbom = (env.RAW_SKIP_SBOM || 'false').trim().toLowerCase();
  const skipSarif = (env.RAW_SKIP_SARIF || 'false').trim().toLowerCase();
  if (!['true', 'false'].includes(skipSbom)) throw new Error("Invalid skip-sbom input (use true|false).");
  if (!['true', 'false'].includes(skipSarif)) throw new Error("Invalid skip-sarif input (use true|false).");
  const entries = parseExternal(env.RAW_EXTERNAL_PATHS, skipSbom === 'true', skipSarif === 'true');
  return { skipSbom, skipSarif, entries };
}

async function normalizeInputs() {
  const env = process.env;
  let host = xargs(env.RAW_HOST || '');
  if (!host) throw new Error("Input 'host' is required.");
  rejectControls(host, 'host');
  if (!host.startsWith('https://')) throw new Error(`Invalid host: '${host}' must use HTTPS.`);
  host = host.replace(/\/$/, '');

  const withRelease = xargs((env.RAW_WITH_RELEASE || 'false').toLowerCase()) || 'false';
  if (!['true', 'false'].includes(withRelease)) throw new Error(`Invalid with-release input: '${withRelease}' (use true|false)`);
  if (withRelease === 'true' && env.GITHUB_EVENT_NAME === 'pull_request') {
    throw new Error('with-release: true is not supported on pull_request events; use a release or tag push trigger, or set with-release: false for a BUILD_ONLY scan.');
  }
  if (!env.RAW_API_KEY) throw new Error("Input 'api-key' is required.");
  rejectControls(env.RAW_API_KEY, 'api-key');

  const fields = [
    ['NAME', 'name'], ['TAG', 'tag'], ['RELEASE_ID', 'dc-release-id'],
    ['COMMIT_SHA', 'commit-sha'], ['BRANCH', 'branch'],
  ];
  for (const [field, name] of fields) rejectControls(env[`RAW_${field}`] || '', name);
  const { skipSbom, skipSarif, entries } = artifactInputs(env);
  const hasCodeql = entries.some((entry) => entry.type === 'CODEQL');
  const hasGitleaks = entries.some((entry) => entry.type === 'GITLEAKS');
  const hasSbom = entries.some((entry) => entry.type === 'SBOM');
  const languages = skipSarif === 'true' || hasCodeql ? '' : (env.RAW_LANGUAGES || '').toLowerCase().replace(/[\t\n\v\f\r ]/g, '');
  const tokens = languages.split(',');
  if (tokens.at(-1) === '') tokens.pop();
  if (languages && tokens.some((language) => !/^[a-z-]{1,32}$/.test(language))) {
    throw new Error('Invalid language identifier (use [a-z-]{1,32}, comma-separated).');
  }
  const spec = skipSbom === 'true' || hasSbom ? '1.6' : xargs(env.RAW_SBOM_SPEC || '1.6');
  if (!['1.5', '1.6'].includes(spec)) throw new Error(`Invalid sbom-spec-version: '${spec}' (use 1.5 or 1.6).`);
  let cdn = xargs(env.RAW_CDN || '');
  rejectControls(cdn, 'digicert-cdn');
  if (!cdn.startsWith('https://')) throw new Error(`Invalid digicert-cdn: '${cdn}' must use HTTPS.`);
  cdn = cdn.replace(/\/$/, '');
  const tools = toolInputs(env);
  const externalFiles = await downloadExternal(entries, env.RUNNER_TEMP);

  exportEnv('DC_INPUT_HOST', host);
  exportEnv('DC_INPUT_WITH_RELEASE', withRelease);
  exportEnv('DC_INPUT_SBOM_SPEC', spec);
  exportEnv('DC_INPUT_CDN', cdn);
  exportEnv('DC_INPUT_USE_CHECKSUM', tools.useChecksum);
  exportEnv('DC_INPUT_CACHE_VERSION', tools.cacheVersion);
  exportEnv('DC_GITLEAKS_VERSION', tools.gitleaksVersion);
  exportEnv('DC_CODEQL_TOOLS_VERSION', tools.codeqlTools);
  exportEnv('DC_INPUT_SCAN_TIMEOUT', tools.scanTimeout);
  for (const [field] of fields) exportEnv(`DC_INPUT_${field}`, env[`RAW_${field}`] || '');
  exportEnv('DC_INPUT_LANGUAGES', languages);
  exportEnv('DC_SKIP_SBOM', skipSbom);
  exportEnv('DC_SKIP_SARIF', skipSarif);
  // An external file of a type replaces its generation; skip disables it entirely.
  exportEnv('DC_RUN_CODEQL', String(skipSarif !== 'true' && !hasCodeql));
  exportEnv('DC_RUN_GITLEAKS', String(skipSarif !== 'true' && !hasGitleaks));
  exportEnv('DC_RUN_SBOM', String(skipSbom !== 'true' && !hasSbom));
  exportEnv('DC_EXTERNAL_ARTIFACTS', JSON.stringify(externalFiles));
}

function exportAuth() {
  exportEnv('SM_HOST', process.env.DC_INPUT_HOST);
  exportEnv('SM_API_KEY', process.env.DC_INPUT_API_KEY);
}

function resolveContext() {
  const env = process.env;
  if (!env.GITHUB_REPOSITORY_OWNER || !env.GITHUB_REPOSITORY) throw new Error('Missing GitHub repository context (GITHUB_REPOSITORY_OWNER/GITHUB_REPOSITORY).');
  const repo = env.GITHUB_REPOSITORY.includes('/') ? env.GITHUB_REPOSITORY.slice(env.GITHUB_REPOSITORY.indexOf('/') + 1) : env.GITHUB_REPOSITORY;
  if (!repo || repo === env.GITHUB_REPOSITORY) throw new Error(`Could not parse repo name from GITHUB_REPOSITORY=${env.GITHUB_REPOSITORY}`);
  const trigger = detectTrigger(env);
  const values = {
    DC_OWNER: env.GITHUB_REPOSITORY_OWNER,
    DC_REPO: repo,
    DC_COMMIT_SHA: xargs(env.DC_INPUT_COMMIT_SHA || '') || env.GITHUB_SHA || '',
    DC_REF: env.GITHUB_REF || '',
    // Upload branch label; never the tag name unless no branch can be found at all.
    DC_REF_NAME: xargs(env.DC_INPUT_BRANCH || '') || trigger.branch || trigger.fallbackBranch,
    DC_TRIGGER_EVENT: trigger.event,
    DC_TRIGGER_TAG: trigger.tag,
    DC_TRIGGER_BRANCH: trigger.branch,
    DC_TRIGGER_COMMIT: trigger.commit,
    DC_SARIF_OUTPUT: `${env.GITHUB_WORKSPACE}/codeql.sarif`,
    DC_GITLEAKS_SARIF_OUTPUT: 'gitleaks.sarif',
    DC_CODEQL_SCAN_ZIP: 'codeql-scan.zip',
    DC_GITLEAKS_SCAN_ZIP: 'gitleaks-scan.zip',
    DC_SBOM_OUTPUT: 'sbom.cdx.json',
  };
  for (const [name, value] of Object.entries(values)) exportEnv(name, value);
}

module.exports = { normalizeInputs, exportAuth, resolveContext };

/***/ }),

/***/ 606:
/***/ ((module, __unused_webpack_exports, __nccwpck_require__) => {



const fs = __nccwpck_require__(24);
const os = __nccwpck_require__(161);
const path = __nccwpck_require__(760);
const crypto = __nccwpck_require__(598);
const { exportEnv, addPath, run } = __nccwpck_require__(128);

const delay = (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds));

async function fetch(url, destination, maxTime) {
  for (let attempt = 1; attempt <= 3; attempt++) {
    const result = run('curl', ['-fsSL', '--connect-timeout', '10', '--max-time', String(maxTime), '-o', destination, url], { allowFailure: true });
    if (result.status === 0) return;
    if (attempt === 3) throw new Error(`Failed to download ${url} after 3 attempts.`);
    const seconds = 2 ** attempt;
    console.error(`Download of ${url} failed (attempt ${attempt}/3); retrying in ${seconds}s...`);
    await delay(seconds * 1000);
  }
}

function checksum(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

async function cacheKeys() {
  const env = process.env;
  const cache = env.RUNNER_TOOL_CACHE || `${env.RUNNER_TEMP || '/tmp'}/tool-cache`;
  let sha = '';
  let version = `0.0.0-${env.DC_INPUT_CACHE_VERSION}`;
  if (env.DC_INPUT_USE_CHECKSUM === 'true') {
    // Fail closed: without a valid digest smctl must not be run.
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'dc-sha-'));
    try {
      const file = path.join(temp, 'smctl.sha256');
      try { await fetch(`${env.DC_INPUT_CDN}/smctl.sha256`, file, 60); } catch {
        throw new Error(`SECURITY ERROR: could not fetch ${env.DC_INPUT_CDN}/smctl.sha256; refusing to run unverified smctl.\nSet use-binary-sha256-checksum: false only if you accept that risk.`);
      }
      const candidate = (fs.readFileSync(file, 'utf8').trim().split(/\s+/)[0] || '').toLowerCase();
      if (!/^[a-f0-9]{64}$/.test(candidate)) {
        throw new Error('SECURITY ERROR: unexpected smctl.sha256 content; refusing to run unverified smctl.\nSet use-binary-sha256-checksum: false only if you accept that risk.');
      }
      sha = candidate;
      version = `0.0.0-${sha}`;
    } finally {
      fs.rmSync(temp, { recursive: true, force: true });
    }
  }
  const values = {
    DC_SMCTL_BIN_DIR: `${cache}/smctl/${version}/x64`,
    DC_GITLEAKS_BIN_DIR: `${env.RUNNER_TEMP || '/tmp'}/dc-gitleaks/${env.DC_GITLEAKS_VERSION}/x64`,
    DC_SMCTL_TOOL_CACHE_ROOT: `${cache}/smctl`,
    DC_SMCTL_SHA256: sha,
    SMCTL_CACHE_KEY: `smctl-${version}-linux-x64`,
  };
  for (const [name, value] of Object.entries(values)) exportEnv(name, value);
}

function executable(file) {
  try { fs.accessSync(file, fs.constants.X_OK); return true; } catch { return false; }
}

async function downloadSmctl() {
  const env = process.env;
  const file = path.join(env.DC_SMCTL_BIN_DIR, 'smctl');
  // In checksum mode a cached binary is re-hashed so a corrupted or poisoned entry is never executed.
  if (executable(file)) {
    if (!env.DC_SMCTL_SHA256) return console.log(`smctl found in tool cache @ ${env.DC_SMCTL_BIN_DIR} (checksum verification disabled)`);
    if (checksum(file) === env.DC_SMCTL_SHA256) return console.log(`smctl found in tool cache @ ${env.DC_SMCTL_BIN_DIR}; checksum verified.`);
    console.error('WARNING: cached smctl does not match the expected checksum; discarding and redownloading.');
    fs.rmSync(file, { force: true });
  }
  fs.mkdirSync(env.DC_SMCTL_BIN_DIR, { recursive: true });
  console.log(`Downloading smctl from ${env.DC_INPUT_CDN}/smctl`);
  await fetch(`${env.DC_INPUT_CDN}/smctl`, file, 120);
  if (env.DC_SMCTL_SHA256) {
    const actual = checksum(file);
    if (actual !== env.DC_SMCTL_SHA256) {
      fs.rmSync(file, { force: true });
      throw new Error(`SECURITY ERROR: smctl checksum mismatch.\nExpected: ${env.DC_SMCTL_SHA256}\nActual:   ${actual}`);
    }
    console.log('smctl checksum verified.');
  } else console.error('WARNING: use-binary-sha256-checksum is false; smctl checksum verification skipped.');
  fs.chmodSync(file, 0o755);
}

function downloadGitleaks() {
  const env = process.env;
  if (env.DC_RUN_GITLEAKS !== 'true') return;
  const file = path.join(env.DC_GITLEAKS_BIN_DIR, 'gitleaks');
  // Always download and verify: the install directory is per job and never reused from a cache.
  const version = env.DC_GITLEAKS_VERSION;
  const tarball = `gitleaks_${version}_linux_x64.tar.gz`;
  const base = `https://github.com/gitleaks/gitleaks/releases/download/v${version}`;
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'dc-gitleaks-'));
  try {
    run('curl', ['-fsSL', '-o', tarball, `${base}/${tarball}`], { cwd: temp });
    run('curl', ['-fsSL', '-o', 'checksums.txt', `${base}/gitleaks_${version}_checksums.txt`], { cwd: temp });
    const entries = fs.readFileSync(path.join(temp, 'checksums.txt'), 'utf8').split('\n').filter((line) => line.includes(tarball));
    if (!entries.length) throw new Error('Gitleaks checksum not found.');
    run('sha256sum', ['-c', '-'], { cwd: temp, input: `${entries.join('\n')}\n` });
    run('tar', ['-xzf', tarball], { cwd: temp });
    fs.chmodSync(path.join(temp, 'gitleaks'), 0o755);
    fs.mkdirSync(env.DC_GITLEAKS_BIN_DIR, { recursive: true });
    fs.rmSync(file, { force: true });
    fs.copyFileSync(path.join(temp, 'gitleaks'), file);
    fs.chmodSync(file, 0o755);
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
}

function addTools() {
  const tools = [[process.env.DC_SMCTL_BIN_DIR, 'smctl', ['--version']]];
  if (process.env.DC_RUN_GITLEAKS === 'true') {
    tools.push([process.env.DC_GITLEAKS_BIN_DIR, 'gitleaks', ['version']]);
  }
  for (const [directory, name, args] of tools) {
    addPath(directory);
    const file = path.join(directory, name);
    console.log(`${name}: ${file}`);
    const result = run(file, args, { allowFailure: true });
    if (result.stdout) process.stdout.write(result.stdout);
    if (result.stderr) process.stderr.write(result.stderr);
    if (result.status !== 0) console.log(`${name} version check failed (non-fatal)`);
  }
}

module.exports = { cacheKeys, downloadSmctl, downloadGitleaks, addTools };

/***/ }),

/***/ 981:
/***/ ((module, __unused_webpack_exports, __nccwpck_require__) => {



const fs = __nccwpck_require__(24);

const RELEASE_ACTIONS = ['published', 'released', 'prereleased'];

function readEvent(env) {
  if (!env.GITHUB_EVENT_PATH) return {};
  try {
    const event = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, 'utf8'));
    return event && typeof event === 'object' ? event : {};
  } catch {
    return {};
  }
}

function clean(value) {
  if (typeof value !== 'string') return '';
  const trimmed = value.trim();
  return /[\x00-\x1f\x7f]/.test(trimmed) ? '' : trimmed;
}

// target_commitish may be a branch or a commit SHA; only branch-like values are usable.
function branchName(value) {
  const name = clean(value);
  if (!name || name === 'HEAD' || name.startsWith('-') || /\s/.test(name) || /^[0-9a-f]{7,64}$/i.test(name)) return '';
  return name.replace(/^refs\/heads\//, '');
}

function refParts(env) {
  const ref = clean(env.GITHUB_REF);
  if (ref.startsWith('refs/tags/')) return { tag: ref.slice('refs/tags/'.length), branch: '' };
  if (ref.startsWith('refs/heads/')) return { tag: '', branch: ref.slice('refs/heads/'.length) };
  return { tag: '', branch: '' };
}

// Values the trigger provides. tag/branch/commit are forwarded to smctl; fallbackBranch only
// labels uploads when no branch is known, so smctl can still verify its own branch choice.
function detectTrigger(env = process.env) {
  const event = clean(env.GITHUB_EVENT_NAME);
  const payload = readEvent(env);
  const defaultBranch = branchName(payload.repository?.default_branch);
  const sha = clean(env.GITHUB_SHA);
  const ref = refParts(env);
  const context = { event, action: clean(payload.action), tag: '', branch: '', commit: '', fallbackBranch: '', skip: false, reason: '' };

  if (event === 'release') {
    if (!RELEASE_ACTIONS.includes(context.action)) {
      return { ...context, skip: true, reason: `release '${context.action || 'unknown'}' events are not scanned; use release types published, released or prereleased.` };
    }
    // GITHUB_SHA is not guaranteed to be the tagged commit, so smctl derives the commit from the tag.
    const tag = clean(payload.release?.tag_name) || ref.tag;
    return { ...context, tag, fallbackBranch: branchName(payload.release?.target_commitish) || defaultBranch || tag };
  }
  if (event === 'pull_request') {
    return { ...context, branch: clean(env.GITHUB_HEAD_REF) || clean(env.GITHUB_REF_NAME), commit: sha };
  }
  if (ref.tag) return { ...context, tag: ref.tag, commit: sha, fallbackBranch: defaultBranch || ref.tag };
  return { ...context, branch: ref.branch || clean(env.GITHUB_REF_NAME), commit: sha };
}

module.exports = { detectTrigger, branchName, RELEASE_ACTIONS };


/***/ }),

/***/ 421:
/***/ ((module) => {

module.exports = require("node:child_process");

/***/ }),

/***/ 598:
/***/ ((module) => {

module.exports = require("node:crypto");

/***/ }),

/***/ 24:
/***/ ((module) => {

module.exports = require("node:fs");

/***/ }),

/***/ 708:
/***/ ((module) => {

module.exports = require("node:https");

/***/ }),

/***/ 161:
/***/ ((module) => {

module.exports = require("node:os");

/***/ }),

/***/ 760:
/***/ ((module) => {

module.exports = require("node:path");

/***/ }),

/***/ 75:
/***/ ((module) => {

module.exports = require("node:stream");

/***/ }),

/***/ 466:
/***/ ((module) => {

module.exports = require("node:stream/promises");

/***/ })

/******/ 	});
/************************************************************************/
/******/ 	// The module cache
/******/ 	var __webpack_module_cache__ = {};
/******/ 	
/******/ 	// The require function
/******/ 	function __nccwpck_require__(moduleId) {
/******/ 		// Check if module is in cache
/******/ 		var cachedModule = __webpack_module_cache__[moduleId];
/******/ 		if (cachedModule !== undefined) {
/******/ 			return cachedModule.exports;
/******/ 		}
/******/ 		// Create a new module (and put it into the cache)
/******/ 		var module = __webpack_module_cache__[moduleId] = {
/******/ 			// no module.id needed
/******/ 			// no module.loaded needed
/******/ 			exports: {}
/******/ 		};
/******/ 	
/******/ 		// Execute the module function
/******/ 		var threw = true;
/******/ 		try {
/******/ 			__webpack_modules__[moduleId](module, module.exports, __nccwpck_require__);
/******/ 			threw = false;
/******/ 		} finally {
/******/ 			if(threw) delete __webpack_module_cache__[moduleId];
/******/ 		}
/******/ 	
/******/ 		// Return the exports of the module
/******/ 		return module.exports;
/******/ 	}
/******/ 	
/************************************************************************/
/******/ 	/* webpack/runtime/compat */
/******/ 	
/******/ 	if (typeof __nccwpck_require__ !== 'undefined') __nccwpck_require__.ab = __dirname + "/";
/******/ 	
/************************************************************************/
var __webpack_exports__ = {};


const setup = __nccwpck_require__(292);
const tools = __nccwpck_require__(606);
const release = __nccwpck_require__(712);
const scans = __nccwpck_require__(491);
const { exportEnv } = __nccwpck_require__(128);
const { detectTrigger } = __nccwpck_require__(981);

function guardTrigger() {
  if (process.env.GITHUB_EVENT_NAME === 'pull_request_target') {
    throw new Error('This action must not run on pull_request_target due to secret exposure risk.\nUse pull_request (or push/workflow_dispatch) instead.');
  }
  const trigger = detectTrigger();
  if (trigger.skip) {
    console.log(`::notice title=DigiCert Code Monitoring skipped::${trigger.reason}`);
    exportEnv('DC_RUN_ACTION', 'false');
  }
}

const steps = {
  'guard-trigger': guardTrigger,
  'normalize-inputs': setup.normalizeInputs,
  'export-auth': setup.exportAuth,
  'resolve-context': setup.resolveContext,
  'cache-keys': tools.cacheKeys,
  'download-smctl': tools.downloadSmctl,
  'download-gitleaks': tools.downloadGitleaks,
  'add-tools': tools.addTools,
  'create-release': release.createRelease,
  'start-scans': scans.startScans,
  'resolve-languages': scans.resolveLanguages,
  'verify-scans': scans.verifyScans,
  'package-sarifs': scans.packageSarifs,
  'upload': scans.upload,
};

async function main() {
  if (Number(process.versions.node.split('.')[0]) < 20) {
    throw new Error('Node.js 20 or newer is required.');
  }
  const step = process.argv[2];
  if (!Object.hasOwn(steps, step)) {
    throw new Error(`Unknown action step: ${step}`);
  }
  // An unsupported trigger was detected by guard-trigger; every later step becomes a no-op.
  if (step !== 'guard-trigger' && process.env.DC_RUN_ACTION === 'false') return;
  await steps[step]();
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
module.exports = __webpack_exports__;
/******/ })()
;