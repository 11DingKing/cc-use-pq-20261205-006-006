import { chmodSync, existsSync, mkdirSync, statSync } from 'node:fs';
import { isAbsolute, relative, resolve } from 'node:path';
import { expect, MAX_BLOB } from '../format.js';
import { sha } from '../sealed/capsule.js';
import { readLocal } from '../sealed/files.js';

// The duty-room yard keeps two custody areas strictly apart:
//   staging/ – verified reports waiting for the gated handover continuation
//   reading/ – reports actually handed to the reading end (plus basis sidecars)
export const STAGING_DIR = 'staging';
export const READING_DIR = 'reading';
export const REPORT_SUFFIX = '.report';
export const BASIS_SUFFIX = '.basis.json';

export function yardPaths(root) {
  const yard = resolve(root);
  return {
    yard,
    staging: resolve(yard, STAGING_DIR),
    reading: resolve(yard, READING_DIR),
  };
}

export function prepareYard(root) {
  const paths = yardPaths(root);
  for (const directory of [paths.yard, paths.staging, paths.reading]) {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    chmodSync(directory, 0o700);
  }
  return paths;
}

export function isInside(parent, target) {
  const parentPath = resolve(parent);
  const targetPath = resolve(target);
  if (parentPath === targetPath) {
    return true;
  }
  const rel = relative(parentPath, targetPath);
  return rel !== '' && !rel.startsWith('..') && !isAbsolute(rel);
}

export function requireInside(parent, target, code, message) {
  const resolved = resolve(target);
  expect(isInside(parent, resolved), code, message, 409);
  return resolved;
}

export function reportName(delivery) {
  return `delivery-${String(delivery).padStart(8, '0')}${REPORT_SUFFIX}`;
}

export function readingReportPath(readingDir, delivery) {
  return resolve(readingDir, reportName(delivery));
}

export function basisPathForReport(reportPath) {
  const resolved = resolve(reportPath);
  expect(resolved.endsWith(REPORT_SUFFIX), 'invalid_report_name',
    `Reading reports must use the ${REPORT_SUFFIX} suffix`, 400);
  return `${resolved.slice(0, -REPORT_SUFFIX.length)}${BASIS_SUFFIX}`;
}

export function isBasisSidecar(name) {
  return name.endsWith(BASIS_SUFFIX);
}

export function regularFile(path) {
  try {
    return existsSync(path) && statSync(path).isFile();
  } catch {
    return false;
  }
}

export function digestOfFile(path) {
  return sha(readLocal(path, MAX_BLOB));
}

export function verifyFileDigest(path, expectedDigest) {
  if (!regularFile(path)) {
    return false;
  }
  try {
    return digestOfFile(path) === expectedDigest;
  } catch {
    return false;
  }
}
