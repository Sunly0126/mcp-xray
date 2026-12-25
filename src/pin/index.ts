export {
  canonicalizeValue,
  canonicalStringify,
  computeToolHash,
  createCanonicalToolSnapshot
} from "./canonical.js";
export {
  DEFAULT_LOCKFILE_NAME,
  pinToolsToLockfile,
  readLockfile,
  writeLockfile,
  diffToolsAgainstLockfile,
  buildDiffAuditReport,
  computeSnapshotFieldDiffs,
  formatFieldDiffSummary
} from "./lockfile.js";
