'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { exportEnv, run, xargs, child } = require('./common');
const { DOCUMENT_TYPES } = require('./external');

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
  if (env.DC_RUN_CBOM === 'true') jobs.push('cbom');
  return jobs;
}

// The SBOM and CBOM are both produced by `smctl attest generate --type <type>`.
function generatedDocuments(env) {
  return [['sbom', env.DC_RUN_SBOM, env.DC_SBOM_OUTPUT], ['cbom', env.DC_RUN_CBOM, env.DC_CBOM_OUTPUT]]
    .filter(([, enabled]) => enabled === 'true')
    .map(([type, , output]) => ({ type, output }));
}

// smctl releases without `attest generate` print the parent command's help, which has no --type flag.
function requireAttestGenerate(documents, limits) {
  const result = run('smctl', ['attest', 'generate', '--help'], { ...limits(), allowFailure: true });
  if (/--type\b/.test(`${result.stdout}${result.stderr}`)) return;
  const types = documents.map(({ type }) => type);
  throw new Error(`The installed smctl does not support 'smctl attest generate --type ${types.join('|')}'. Update smctl (see digicert-cdn) or set ${types.map((type) => `skip-${type}: true`).join(' and ')}.`);
}

function generateDocument(env, work, limits, { type, output }) {
  const log = child(work, `${type}.log`);
  fs.writeFileSync(log, '');
  try {
    runLogged('smctl', ['attest', 'generate', '--type', type, '--path', '.', '--output', output], log, { ...limits(), cwd: env.GITHUB_WORKSPACE });
  } catch (error) {
    fs.appendFileSync(log, `${error.message}\n`);
    fs.rmSync(child(env.GITHUB_WORKSPACE, output), { force: true });
    throw error;
  }
  fs.writeFileSync(child(work, `${type}.exit`), '0\n');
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
  // Remove stale documents up front so a failure in an earlier scan cannot leave an old file to upload.
  const documents = generatedDocuments(env);
  for (const { output } of documents) fs.rmSync(child(env.GITHUB_WORKSPACE, output), { force: true });
  if (documents.length) requireAttestGenerate(documents, limits);
  if (env.DC_RUN_GITLEAKS === 'true') runGitleaks(env, work, limits);
  for (const document of documents) generateDocument(env, work, limits, document);
  console.log('Requested scans, SBOM and CBOM generation completed.');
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

const labels = { gitleaks: 'Gitleaks scan', sbom: 'SBOM generate', cbom: 'CBOM generate' };

function verifyScans() {
  const work = process.env.DC_BG_WORK_DIR;
  let failed = false;
  for (const name of scanJobs(process.env)) {
    const label = labels[name];
    console.log(`----- ${name === 'gitleaks' ? name : `${name} generate`} -----`);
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

// smctl rejects a CBOM with no cryptographic-asset component, and a repository can legitimately have none.
function lacksCryptoAssets(file) {
  try {
    const { components } = JSON.parse(fs.readFileSync(file, 'utf8'));
    return !(Array.isArray(components) && components.some((component) => component?.type === 'cryptographic-asset'));
  } catch {
    return false;
  }
}

function uploadTargets(env) {
  const targets = [];
  const addSarif = (name, file, scanner, required) => targets.push({ name, file, required, args: ['scan', 'upload', '--file', file, '--release-id', env.DC_RELEASE_ID, '--scanner-type', scanner, '--ref-branch', env.DC_REF_NAME || '', '--commit-sha', env.DC_COMMIT_SHA || ''] });
  const external = JSON.parse(env.DC_EXTERNAL_ARTIFACTS || '[]');
  const addDocument = (type, file, required, skipReason) => targets.push({ name: type.toUpperCase(), file, required, skipReason, args: ['attest', 'upload', '--type', type, '--file', file, '--release-id', env.DC_RELEASE_ID, '--commit-sha', env.DC_COMMIT_SHA || '', '--ref-branch', env.DC_REF_NAME || ''] });
  if (env.DC_RUN_CODEQL === 'true') addSarif('CodeQL SARIF', env.DC_CODEQL_SCAN_ZIP, 'CODEQL', false);
  if (env.DC_RUN_GITLEAKS === 'true') addSarif('Gitleaks SARIF', env.DC_GITLEAKS_SCAN_ZIP, 'GITLEAKS', false);
  if (env.DC_SKIP_SARIF !== 'true') {
    for (const artifact of external.filter((item) => !DOCUMENT_TYPES.includes(item.type))) addSarif(`External ${artifact.type} SARIF`, artifact.file, artifact.type, true);
  }
  if (env.DC_RUN_SBOM === 'true') addDocument('sbom', env.DC_SBOM_OUTPUT, false);
  if (env.DC_SKIP_SBOM !== 'true') {
    for (const artifact of external.filter((item) => item.type === 'SBOM')) addDocument('sbom', artifact.file, true);
  }
  if (env.DC_RUN_CBOM === 'true') addDocument('cbom', env.DC_CBOM_OUTPUT, false, (file) => lacksCryptoAssets(file) ? 'CBOM contains no cryptographic assets' : '');
  if (env.DC_SKIP_CBOM !== 'true') {
    for (const artifact of external.filter((item) => item.type === 'CBOM')) addDocument('cbom', artifact.file, true);
  }
  return targets;
}

function uploadTarget({ name, file, args, required, skipReason }) {
  console.log(`--- Upload: ${name} ---`);
  if (required) {
    try { externalFile(file || '', name); } catch (error) { console.error(error.message); return false; }
  } else if (!fs.existsSync(file)) { console.log(`No ${name} file found; skipping.`); return true; }
  const reason = skipReason?.(file);
  if (reason) { console.log(`${reason}; skipping.`); return true; }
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
  if (env.DC_SKIP_SARIF === 'true' && env.DC_SKIP_SBOM === 'true' && env.DC_SKIP_CBOM === 'true') {
    console.log('SARIF, SBOM and CBOM uploads skipped.');
    return;
  }
  if (!env.DC_RELEASE_ID) throw new Error('No RELEASE_ID available; cannot upload.');
  const results = uploadTargets(env).map(uploadTarget);
  const failed = results.some((result) => !result);
  if (failed) throw new Error('One or more uploads failed.');
  console.log(`All scans, SBOM and CBOM uploaded to release ${env.DC_RELEASE_ID}.`);
}

function upload() {
  try { uploadAll(process.env); } finally { removeExternal(process.env); }
}

module.exports = { startScans, resolveLanguages, verifyScans, packageSarifs, upload };