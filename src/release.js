'use strict';

const { exportEnv, run, xargs } = require('./common');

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
