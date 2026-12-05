import { existsSync, mkdirSync, readdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { expect, MAX_BLOB } from '../format.js';
import { jsonFile, readLocal, saveNewFile } from '../sealed/files.js';
import { openYardLedger } from './ledger.js';
import {
  BASIS_SUFFIX, basisPathForReport, isBasisSidecar, isInside, regularFile,
  verifyFileDigest, yardPaths,
} from './workspace.js';

function summaryFromBasis(reportPath, basis) {
  return {
    delivery: basis.delivery,
    file: resolve(reportPath),
    basis: basisPathForReport(reportPath),
    contentDigest: basis.contentDigest,
    envelopeDigest: basis.envelopeDigest,
    handedAt: basis.handedAt,
    attestation: basis.attestation ?? null,
    route: basis.route ?? null,
    revision: basis.revision ?? null,
  };
}

function basisFromSidecar(basisPath) {
  const basis = jsonFile(basisPath);
  const reportPath = basis.readingPath
    ?? basisPath.slice(0, -BASIS_SUFFIX.length) + '.report';
  return { reportPath, basis };
}

// Inventory of everything the reading end is allowed to obtain: only reports
// with a recorded handover and a basis sidecar inside reading/.
export function listHandedReports({ yard, journal } = {}) {
  const paths = yardPaths(yard);
  const reports = [];
  const seen = new Set();
  if (journal && existsSync(journal)) {
    const ledger = openYardLedger(journal);
    try {
      for (const row of ledger.listHandovers()) {
        const basis = JSON.parse(row.basis);
        reports.push(summaryFromBasis(row.reading_path, basis));
        seen.add(String(basis.delivery));
      }
    } finally {
      ledger.close();
    }
  }
  if (existsSync(paths.reading)) {
    for (const name of readdirSync(paths.reading)) {
      if (!isBasisSidecar(name)) {
        continue;
      }
      const basisPath = resolve(paths.reading, name);
      const { basis } = basisFromSidecar(basisPath);
      if (seen.has(String(basis.delivery))) {
        continue;
      }
      reports.push(summaryFromBasis(
        basis.readingPath ?? basisPath.slice(0, -BASIS_SUFFIX.length) + '.report', basis));
    }
  }
  reports.sort((a, b) => a.delivery - b.delivery);
  return { reading: paths.reading, reports };
}

function findBasisByDelivery(yard, journal, delivery) {
  const paths = yardPaths(yard);
  if (journal && existsSync(journal)) {
    const ledger = openYardLedger(journal);
    try {
      const row = ledger.findHandoverByDelivery(delivery);
      if (row) {
        return { reportPath: row.reading_path, basis: JSON.parse(row.basis) };
      }
    } finally {
      ledger.close();
    }
  }
  if (existsSync(paths.reading)) {
    for (const name of readdirSync(paths.reading)) {
      if (!isBasisSidecar(name)) {
        continue;
      }
      const found = basisFromSidecar(resolve(paths.reading, name));
      if (found.basis.delivery === delivery) {
        return found;
      }
    }
  }
  return null;
}

// The reading entrance. It never touches staging: a staged-only file is
// refused here even if its plaintext is complete, because its current
// eligibility has not passed the handover gate.
export function readHandedReport({ yard, journal, delivery, file, out }) {
  const paths = yardPaths(yard);
  let reportPath;
  let basis;

  if (file) {
    reportPath = resolve(file);
    expect(regularFile(reportPath), 'report_missing', 'The requested report file does not exist', 404);
    expect(!reportPath.endsWith(BASIS_SUFFIX), 'basis_not_report',
      'A basis sidecar is not a report', 400);
    expect(isInside(paths.reading, reportPath), 'reading_area_only',
      'The reading entrance opens only reports handed into the reading directory; '
        + 'a file still in staging cannot be opened here until handover passes the current eligibility check',
      403);
    const basisPath = basisPathForReport(reportPath);
    expect(regularFile(basisPath), 'basis_missing',
      'The handed report has no frozen acquisition basis sidecar', 409);
    basis = jsonFile(basisPath);
  } else {
    expect(Number.isSafeInteger(delivery) && delivery > 0, 'invalid_delivery',
      'Provide a positive delivery number or --file inside the reading directory', 400);
    const found = findBasisByDelivery(yard, journal, delivery);
    expect(found, 'not_handed',
      `Delivery ${delivery} has not been handed to the reading area; continue it through handover first`,
      409);
    ({ reportPath, basis } = found);
  }

  expect(regularFile(reportPath), 'reading_file_missing',
    'The handed report file is missing from the reading area', 409);
  const bytes = readLocal(reportPath, MAX_BLOB);
  expect(verifyFileDigest(reportPath, basis.contentDigest), 'report_digest_mismatch',
    'The reading report fails the digest frozen in its handover basis', 409);

  let reused = false;
  if (out) {
    const target = resolve(out);
    if (existsSync(target)) {
      expect(verifyFileDigest(target, basis.contentDigest), 'output_conflict',
        'The reopen target already holds different data; choose a new --out path', 409);
      reused = true;
    } else {
      mkdirSync(dirname(target), { recursive: true, mode: 0o700 });
      saveNewFile(target, bytes);
    }
  }

  return {
    reportPath: resolve(reportPath),
    basis,
    bytes,
    out: out ? resolve(out) : null,
    reused,
  };
}
