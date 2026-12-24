'use strict';

const fs = require('node:fs');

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
