// ---------------------------------------------------------------------------
// 安全なオンライン・バックアップ & リストア実行モジュール (v2-v4 互換 + v5 統合バンドル)
// ---------------------------------------------------------------------------
// 目的:
//   - SQLite 本番DBを VACUUM INTO により一貫性を保った状態でオンライン複製する。
//   - schema_version >= 5 の環境では DB + 配信中画像(assets) + 削除ジャーナル + SHA-256
//     マニフェストを不変世代ディレクトリ（generations/<genId>/）へ検証付きで保存し、
//     単一ポインタファイル（current.json）の原子的置換により中断空白ゼロで切り替える（P2-2）。
//   - リストア時は期待環境名（media_env）の強制一致（P1-4）、最新削除記録の連続性・鮮度照合
//     （暗黙フォールバック廃止、P1-2）、元DB＋WAL＋SHMの3点退避（P2-1）、投稿・スレッド・
//     画像の全削除再適用＋最終自己監査（P1-1）を fail-closed で実施する。
// ---------------------------------------------------------------------------

'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const {
  PROJECT_ROOT,
  createBoardDb,
  resolveProjectDbPath,
  vacuumSqliteConnectionToFile,
} = require('./db');
const { resolveAssetsDir, createLocalStorageAdapter, normalizeSafeObjectKey } = require('./storage');
const { runMediaGc } = require('./media');
const {
  JOURNAL_SCHEMA_VERSION,
  assertJournalChainExtendsBaseline,
  createMediaDeleteJournal,
  flushDeleteJournalOutbox,
  parseAndInspectJournalFile,
  resolveDeleteJournalPath,
} = require('./media_journal');
const { validateMediaAssetId } = require('./validators');

const BUNDLE_FORMAT_V5 = 'basic_board_backup_v5';
const BACKUP_POINTER_FORMAT_V1 = 'basic_board_backup_pointer_v1';
const BACKUP_ENV_FORMAT_V1 = 'basic_board_backup_env_v1';
const BACKUP_ENV_FILENAME = '.backup-env.json';
const BACKUP_OUTPUT_LOCK_FILENAME = '.backup-output.lock';
const DEFAULT_OUTPUT_LOCK_STALE_MS = 30 * 60 * 1000;
const RESTORE_PENDING_CLEANUP_FILENAME = '.restore-pending-cleanup.json';
const OWN_BACKUP_ATOMIC_TMP_RE = /^\.(?:current\.json|\.backup-env\.json)\.tmp-\d+-\d+-[0-9a-f]{8}$/;
const EXPECTED_SCHEMA_V5 = 5;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const ISO_UTC_MS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const SAFE_GENERATION_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{3,80}$/;
const SAFE_MEDIA_ENV_RE = /^[a-z0-9_-]{1,16}$/i;

const RESTORE_CLEANUP_KIND_RULES = Object.freeze({
  prev_db: { prefix: '.restore-prev-db-', expectDir: false, area: 'db' },
  prev_wal: { prefix: '.restore-prev-wal-', expectDir: false, area: 'db' },
  prev_shm: { prefix: '.restore-prev-shm-', expectDir: false, area: 'db' },
  prev_assets: { prefix: '.restore-prev-assets-', expectDir: true, area: 'assets' },
});

class BackupOutputLockBusyError extends Error {
  constructor(message = '別の統合バックアップ処理が同一出力先で実行中のため中断しました (.backup-output.lock)') {
    super(message);
    this.name = 'BackupOutputLockBusyError';
    this.code = 'BACKUP_OUTPUT_LOCK_BUSY';
  }
}

function parseExpectedJournalCheckpoint({ expectedJournalSeq, expectedJournalHash }) {
  const hasSeq =
    expectedJournalSeq !== undefined &&
    expectedJournalSeq !== null &&
    String(expectedJournalSeq).trim() !== '';
  const hasHash =
    expectedJournalHash !== undefined &&
    expectedJournalHash !== null &&
    String(expectedJournalHash).trim() !== '';
  if (!hasSeq && !hasHash) {
    return null;
  }
  if (!hasSeq || !hasHash) {
    throw new Error(
      '期待削除ジャーナル検証には --expected-journal-seq と --expected-journal-hash の両方をペアで指定してください。'
    );
  }
  let seqNum;
  if (typeof expectedJournalSeq === 'number') {
    if (!Number.isSafeInteger(expectedJournalSeq) || expectedJournalSeq < 0) {
      throw new Error(`expectedJournalSeq が不正です: ${String(expectedJournalSeq)}`);
    }
    seqNum = expectedJournalSeq;
  } else {
    const seqStr = String(expectedJournalSeq).trim();
    if (!/^\d+$/.test(seqStr) || !Number.isSafeInteger(Number(seqStr))) {
      throw new Error(`expectedJournalSeq が非負整数ではありません: ${seqStr}`);
    }
    seqNum = Number(seqStr);
  }
  const cleanHash = String(expectedJournalHash).trim().toLowerCase();
  if (!SHA256_HEX_RE.test(cleanHash)) {
    throw new Error(`expectedJournalHash が 64 桁の 16 進 SHA-256 ではありません: ${cleanHash}`);
  }
  return { seq: seqNum, hash: cleanHash };
}

function normalizeUtcIsoStrict(rawValue) {
  if (typeof rawValue !== 'string' || !rawValue.trim()) {
    throw new Error('タイムスタンプは空でない ISO 文字列である必要があります。');
  }
  const parsed = new Date(rawValue);
  if (Number.isNaN(parsed.getTime())) {
    throw new Error(`タイムスタンプ形式が不正です: ${rawValue}`);
  }
  return parsed.toISOString();
}

function validateExpectedMediaEnv(rawEnv, label = '期待環境名 (MEDIA_ENV)') {
  if (typeof rawEnv !== 'string' || !SAFE_MEDIA_ENV_RE.test(rawEnv.trim())) {
    throw new Error(
      `${label} が未指定または不正です (prod / test / dev 等を明示してください): ${String(rawEnv || '(empty)')}`
    );
  }
  return rawEnv.trim();
}

function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function hashFileSha256(filePath) {
  const hash = crypto.createHash('sha256');
  const buf = Buffer.allocUnsafe(64 * 1024);
  const fd = fs.openSync(filePath, 'r');
  try {
    let bytesRead = 0;
    do {
      bytesRead = fs.readSync(fd, buf, 0, buf.length, null);
      if (bytesRead > 0) {
        hash.update(buf.subarray(0, bytesRead));
      }
    } while (bytesRead > 0);
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest('hex');
}

function assertNotSymlinkPath(targetPath, label = 'パス') {
  let st;
  try {
    st = fs.lstatSync(targetPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return null;
    }
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new Error(`${label} にシンボリックリンクは使用できません: ${targetPath}`);
  }
  return st;
}

function ensureSecureDir(dirPath, mode = 0o700) {
  assertNotSymlinkPath(dirPath, 'ディレクトリ');
  fs.mkdirSync(dirPath, { recursive: true, mode });
  const st = assertNotSymlinkPath(dirPath, 'ディレクトリ');
  if (!st || !st.isDirectory()) {
    throw new Error(`ディレクトリではありません: ${dirPath}`);
  }
  if (process.platform !== 'win32') {
    fs.chmodSync(dirPath, mode);
  }
}

function writeFileAtomicSecure(targetPath, contentStr, mode = 0o600) {
  assertNotSymlinkPath(targetPath, path.basename(targetPath));
  const dir = path.dirname(targetPath);
  ensureSecureDir(dir, 0o700);
  const tmpName = `.${path.basename(targetPath)}.tmp-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
  const tmpPath = path.join(dir, tmpName);
  try {
    const fd = fs.openSync(
      tmpPath,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0),
      mode
    );
    try {
      fs.writeSync(fd, contentStr, null, 'utf8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    if (process.platform !== 'win32') {
      fs.chmodSync(tmpPath, mode);
    }
    fs.renameSync(tmpPath, targetPath);
    if (process.platform !== 'win32') {
      fs.chmodSync(targetPath, mode);
    }
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) {
        fs.unlinkSync(tmpPath);
      }
    } catch {
      // ignore cleanup failure
    }
    throw err;
  }
}

function removeDirWithRetry(dirPath) {
  if (!dirPath || !fs.existsSync(dirPath)) {
    return;
  }
  fs.rmSync(dirPath, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
}

function isPathSameOrInside(parentPath, childPath) {
  const rel = path.relative(path.resolve(parentPath), path.resolve(childPath));
  return rel === '' || (!rel.startsWith(`..${path.sep}`) && rel !== '..' && !path.isAbsolute(rel));
}

function resolveBackupBundleDir(inputPath = process.env.BACKUP_BUNDLE_DIR || './data/backups') {
  if (typeof inputPath !== 'string') {
    throw new Error('BACKUP_BUNDLE_DIR は文字列である必要があります。');
  }
  const trimmed = inputPath.trim();
  if (!trimmed) {
    throw new Error('BACKUP_BUNDLE_DIR が空です。');
  }
  if (trimmed === ':memory:' || trimmed.toLowerCase().startsWith('file:')) {
    throw new Error('BACKUP_BUNDLE_DIR にメモリDB・URI指定は使用できません。');
  }
  return path.isAbsolute(trimmed)
    ? path.resolve(trimmed)
    : path.resolve(PROJECT_ROOT, trimmed);
}

function resolveCanonicalPathForCompare(targetPath) {
  const resolved = path.resolve(targetPath);
  const realFn =
    typeof fs.realpathSync.native === 'function' ? fs.realpathSync.native : fs.realpathSync;
  let real = resolved;
  try {
    real = realFn(resolved);
  } catch {
    try {
      const parentReal = realFn(path.dirname(resolved));
      real = path.join(parentReal, path.basename(resolved));
    } catch {
      real = resolved;
    }
  }
  return process.platform === 'win32' ? real.toLowerCase() : real;
}

function readJsonObjectNoSymlink(filePath, label) {
  const st = assertNotSymlinkPath(filePath, label);
  if (!st) {
    return null;
  }
  if (!st.isFile()) {
    throw new Error(`${label} が通常ファイルではありません: ${filePath}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    throw new Error(`${label} の JSON パースに失敗しました: ${filePath}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${label} の形式が不正です: ${filePath}`);
  }
  return parsed;
}

/**
 * バックアップ出力先ディレクトリの所有環境を事前検査し、他環境や判別不能な既存世代への混入・破壊を防止する（P1-1）。
 */
function assertBackupOutputDirOwnership(bundleBaseDir, expectedMediaEnv) {
  const cleanExpected = validateExpectedMediaEnv(expectedMediaEnv, 'MEDIA_ENV');
  const resolvedBase = resolveBackupBundleDir(bundleBaseDir);
  const baseStat = assertNotSymlinkPath(resolvedBase, 'バックアップ出力先ディレクトリ');
  if (!baseStat) {
    return {
      exists: false,
      hasEnvMarker: false,
      hasPointer: false,
      confirmedEnv: null,
      orphanedAtomicTmpFiles: [],
    };
  }
  if (!baseStat.isDirectory()) {
    throw new Error(`バックアップ出力先がディレクトリではありません: ${resolvedBase}`);
  }

  const allowedTopNames = new Set([
    BACKUP_ENV_FILENAME,
    BACKUP_OUTPUT_LOCK_FILENAME,
    'current.json',
    'generations',
    'latest',
  ]);
  const topEntries = fs.readdirSync(resolvedBase, { withFileTypes: true });
  const orphanedAtomicTmpFiles = [];
  let meaningfulTopCount = 0;
  for (const entry of topEntries) {
    if (entry.name === BACKUP_OUTPUT_LOCK_FILENAME) {
      continue;
    }
    meaningfulTopCount += 1;
    if (OWN_BACKUP_ATOMIC_TMP_RE.test(entry.name)) {
      const tmpFullPath = path.join(resolvedBase, entry.name);
      const tmpStat = assertNotSymlinkPath(tmpFullPath, `バックアップ一時ファイル (${entry.name})`);
      if (!tmpStat || !tmpStat.isFile()) {
        throw new Error(
          `バックアップ出力先 (${resolvedBase}) に不正な孤立一時エントリ (${entry.name}) が存在するため安全のため中断しました。`
        );
      }
      orphanedAtomicTmpFiles.push(tmpFullPath);
      continue;
    }
    if (!allowedTopNames.has(entry.name)) {
      throw new Error(
        `バックアップ出力先 (${resolvedBase}) に用途不明または別用途のエントリ (${entry.name}) が存在するため安全のため中断しました。専用ディレクトリを指定してください。`
      );
    }
  }

  if (meaningfulTopCount === 0) {
    return {
      exists: true,
      hasEnvMarker: false,
      hasPointer: false,
      confirmedEnv: null,
      orphanedAtomicTmpFiles: [],
    };
  }

  let hasEnvMarker = false;
  let hasPointer = false;
  let confirmedGenerationCount = 0;
  let confirmedLegacyLatest = false;

  const envMarker = readJsonObjectNoSymlink(
    path.join(resolvedBase, BACKUP_ENV_FILENAME),
    BACKUP_ENV_FILENAME
  );
  if (envMarker) {
    if (envMarker.env_format !== BACKUP_ENV_FORMAT_V1) {
      throw new Error(`${BACKUP_ENV_FILENAME} の形式バージョンが不正です: ${String(envMarker.env_format)}`);
    }
    const markerEnv = validateExpectedMediaEnv(envMarker.media_env, `${BACKUP_ENV_FILENAME} media_env`);
    if (markerEnv !== cleanExpected) {
      throw new Error(
        `バックアップ出力先 (${resolvedBase}) は環境 "${markerEnv}" 専用です。期待環境 "${cleanExpected}" による書込み・上書きを拒否しました。`
      );
    }
    hasEnvMarker = true;
  }

  const ptr = readJsonObjectNoSymlink(path.join(resolvedBase, 'current.json'), 'current.json');
  if (ptr) {
    if (ptr.pointer_format !== BACKUP_POINTER_FORMAT_V1) {
      throw new Error(`current.json の pointer_format が不正です: ${String(ptr.pointer_format)}`);
    }
    const ptrEnv = validateExpectedMediaEnv(ptr.media_env, 'current.json media_env');
    if (ptrEnv !== cleanExpected) {
      throw new Error(
        `既存ポインタ (current.json) の環境名 "${ptrEnv}" が期待環境 "${cleanExpected}" と一致しないためバックアップを中止しました。`
      );
    }
    hasPointer = true;
  }

  const generationsDir = path.join(resolvedBase, 'generations');
  const gensStat = assertNotSymlinkPath(generationsDir, 'generations ディレクトリ');
  if (gensStat) {
    if (!gensStat.isDirectory()) {
      throw new Error(`generations がディレクトリではありません: ${generationsDir}`);
    }
    const genEntries = fs.readdirSync(generationsDir, { withFileTypes: true });
    let stagingCount = 0;
    for (const entry of genEntries) {
      const fullEntryPath = path.join(generationsDir, entry.name);
      const entryStat = assertNotSymlinkPath(fullEntryPath, `世代エントリ (${entry.name})`);
      if (entry.name.startsWith('.staging-')) {
        if (!entryStat || !entryStat.isDirectory()) {
          throw new Error(`作業用一時エントリ (.staging-*) の形式が不正です: ${entry.name}`);
        }
        stagingCount += 1;
        continue;
      }
      if (!entryStat || !entryStat.isDirectory()) {
        throw new Error(`判別不能な既存世代エントリが存在するためバックアップを中止しました: ${entry.name}`);
      }
      const mf = readJsonObjectNoSymlink(
        path.join(fullEntryPath, 'manifest.json'),
        `世代 (${entry.name}) manifest.json`
      );
      if (!mf) {
        throw new Error(
          `既存世代 (${entry.name}) に manifest.json がなく環境判別できないためバックアップを中止しました。`
        );
      }
      const mfEnv = validateExpectedMediaEnv(mf.media_env, `generations/${entry.name}/manifest.json media_env`);
      if (mfEnv !== cleanExpected) {
        throw new Error(
          `既存世代 (${entry.name}) の環境名 "${mfEnv}" が期待環境 "${cleanExpected}" と一致しないためバックアップを中止しました。`
        );
      }
      confirmedGenerationCount += 1;
    }

    if (stagingCount > 0 && confirmedGenerationCount === 0 && !hasEnvMarker && !hasPointer) {
      throw new Error(
        '作業途中の .staging-* のみが残存しており出力先の所有環境を判別できないためバックアップを中止しました。'
      );
    }
  }

  const legacyLatestDir = path.join(resolvedBase, 'latest');
  const legacyStat = assertNotSymlinkPath(legacyLatestDir, 'legacy latest ディレクトリ');
  if (legacyStat) {
    if (!legacyStat.isDirectory()) {
      throw new Error(`legacy latest がディレクトリではありません: ${legacyLatestDir}`);
    }
    const legacyManifest = readJsonObjectNoSymlink(
      path.join(legacyLatestDir, 'manifest.json'),
      'latest/manifest.json'
    );
    if (!legacyManifest) {
      throw new Error('legacy latest に manifest.json がなく環境判別できないためバックアップを中止しました。');
    }
    const legacyEnv = validateExpectedMediaEnv(legacyManifest.media_env, 'latest/manifest.json media_env');
    if (legacyEnv !== cleanExpected) {
      throw new Error(
        `既存 legacy latest の環境名 "${legacyEnv}" が期待環境 "${cleanExpected}" と一致しないためバックアップを中止しました。`
      );
    }
    confirmedLegacyLatest = true;
  }

  if (!hasEnvMarker && !hasPointer && confirmedGenerationCount === 0 && !confirmedLegacyLatest) {
    throw new Error(
      `バックアップ出力先 (${resolvedBase}) の所有環境を判別できないため安全のため中断しました。`
    );
  }

  return {
    exists: true,
    hasEnvMarker,
    hasPointer,
    confirmedEnv: cleanExpected,
    orphanedAtomicTmpFiles,
  };
}

/**
 * 出力先ディレクトリ単位の排他ロック (.backup-output.lock) を取得し、世代昇格から旧世代掃除完了までを直列化する（P1-2）。
 */
function acquireBackupOutputLock(
  bundleBaseDir,
  {
    holder = 'integrated-backup',
    mediaEnv = 'dev',
    nowMs = Date.now(),
    staleMs = DEFAULT_OUTPUT_LOCK_STALE_MS,
  } = {}
) {
  const resolvedBase = resolveBackupBundleDir(bundleBaseDir);
  const lockPath = path.join(resolvedBase, BACKUP_OUTPUT_LOCK_FILENAME);
  const lockToken = crypto.randomBytes(16).toString('hex');
  const effectiveNowMs = Number.isFinite(Number(nowMs)) ? Number(nowMs) : Date.now();
  const effectiveStaleMs =
    Number.isFinite(Number(staleMs)) && Number(staleMs) > 0 ? Number(staleMs) : DEFAULT_OUTPUT_LOCK_STALE_MS;
  const payload = JSON.stringify({
    pid: process.pid,
    holder: String(holder || 'integrated-backup'),
    media_env: String(mediaEnv),
    createdAtMs: effectiveNowMs,
    createdAtIso: new Date(effectiveNowMs).toISOString(),
    lockToken,
  });

  for (let attempt = 0; attempt < 2; attempt += 1) {
    const existingStat = assertNotSymlinkPath(lockPath, BACKUP_OUTPUT_LOCK_FILENAME);
    if (existingStat && !existingStat.isFile()) {
      throw new BackupOutputLockBusyError();
    }
    try {
      const fd = fs.openSync(
        lockPath,
        fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0),
        0o600
      );
      try {
        fs.writeSync(fd, payload, null, 'utf8');
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      if (process.platform !== 'win32') {
        fs.chmodSync(lockPath, 0o600);
      }
      return {
        lockPath,
        lockToken,
        release() {
          try {
            const st = assertNotSymlinkPath(lockPath, BACKUP_OUTPUT_LOCK_FILENAME);
            if (!st) {
              return false;
            }
            if (!st.isFile()) {
              return false;
            }
            try {
              const cur = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
              if (cur?.lockToken && cur.lockToken !== lockToken) {
                return false;
              }
            } catch {
              return false;
            }
            fs.unlinkSync(lockPath);
            return true;
          } catch (err) {
            if (err && err.code === 'ENOENT') {
              return false;
            }
            throw err;
          }
        },
      };
    } catch (err) {
      if (err && err.code === 'EEXIST') {
        let isStale = false;
        try {
          const st = fs.lstatSync(lockPath);
          if (!st.isSymbolicLink() && st.isFile()) {
            let lockCreatedAtMs = Number(st.mtimeMs);
            try {
              const meta = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
              if (Number.isFinite(Number(meta?.createdAtMs))) {
                lockCreatedAtMs = Number(meta.createdAtMs);
              }
            } catch {
              // ignore parse failure and fall back to mtime
            }
            isStale = effectiveNowMs - lockCreatedAtMs > effectiveStaleMs;
          }
        } catch {
          isStale = false;
        }
        if (attempt === 0 && isStale) {
          try {
            fs.unlinkSync(lockPath);
            continue;
          } catch {
            // lost race to reap stale lock
          }
        }
        throw new BackupOutputLockBusyError();
      }
      throw err;
    }
  }
  throw new BackupOutputLockBusyError();
}

function readCurrentPointerGenerationId(pointerPath) {
  try {
    const ptr = readJsonObjectNoSymlink(pointerPath, 'current.json');
    if (
      ptr &&
      ptr.pointer_format === BACKUP_POINTER_FORMAT_V1 &&
      typeof ptr.generation_id === 'string' &&
      SAFE_GENERATION_ID_RE.test(ptr.generation_id)
    ) {
      return ptr.generation_id;
    }
  } catch {
    // ignore pointer read errors during defensive recheck
  }
  return null;
}

/**
 * リストア時に主削除記録と独立ミラーが同一パス・同一実体（シンボリックリンク/ハードリンク含む）でないことを検証する（P1-3）。
 */
function assertDistinctJournalFiles(mainPath, mirrorPath) {
  const resMain = path.resolve(mainPath);
  const resMirror = path.resolve(mirrorPath);
  const sameNormalized =
    process.platform === 'win32'
      ? resMain.toLowerCase() === resMirror.toLowerCase()
      : resMain === resMirror;
  if (sameNormalized) {
    throw new Error(`主削除記録と別保管先ミラーに同一ファイルは指定できません: ${resMirror}`);
  }

  const realMain = resolveCanonicalPathForCompare(resMain);
  const realMirror = resolveCanonicalPathForCompare(resMirror);
  if (realMain === realMirror) {
    throw new Error(`主削除記録と別保管先ミラーの実体パスが同一のため独立ミラーとして受理できません: ${resMirror}`);
  }

  try {
    const stMain = fs.statSync(resMain, { bigint: true });
    const stMirror = fs.statSync(resMirror, { bigint: true });
    if (stMain.dev === stMirror.dev && stMain.ino === stMirror.ino && stMain.ino !== 0n) {
      throw new Error(
        `主削除記録と別保管先ミラーが同一ファイル実体（ハードリンク等）のため独立ミラーとして受理できません: ${resMirror}`
      );
    }
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      throw err;
    }
  }
}

// ディレクトリ配下を再帰走査し、シンボリックリンクを拒否しつつ通常ファイルの相対キー一覧を返す
function listRelativeFilesNoSymlink(rootDir) {
  const rootStat = assertNotSymlinkPath(rootDir, 'アセットディレクトリ');
  if (!rootStat) {
    return [];
  }
  if (!rootStat.isDirectory()) {
    throw new Error(`アセットディレクトリがディレクトリではありません: ${rootDir}`);
  }
  const files = [];
  function walk(currentDir, prefix) {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(currentDir, entry.name);
      const st = fs.lstatSync(fullPath);
      if (st.isSymbolicLink()) {
        throw new Error(`バンドル内にシンボリックリンクが検出されました: ${prefix ? `${prefix}/` : ''}${entry.name}`);
      }
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (st.isDirectory()) {
        walk(fullPath, rel);
      } else if (st.isFile()) {
        files.push(rel);
      } else {
        throw new Error(`バンドル内に不正なファイル種別が検出されました: ${rel}`);
      }
    }
  }
  walk(rootDir, '');
  return files.sort();
}

function inspectDatabaseSchemaAndHealth(dbPath, { expectedSchemaVersion = null } = {}) {
  const probe = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const uvRow = probe.prepare('PRAGMA user_version').get();
    const schemaVersion = Number(uvRow?.user_version ?? 0);
    if (expectedSchemaVersion !== null && schemaVersion !== expectedSchemaVersion) {
      throw new Error(
        `想定スキーマバージョンと一致しません (期待: ${expectedSchemaVersion}, 実際: ${schemaVersion})`
      );
    }

    const qcRows = probe.prepare('PRAGMA quick_check').all();
    const qcOk = qcRows.length === 1 && qcRows[0]?.quick_check === 'ok';
    if (!qcOk) {
      throw new Error(`SQLite quick_check に失敗しました: ${JSON.stringify(qcRows)}`);
    }

    const fkRows = probe.prepare('PRAGMA foreign_key_check').all();
    if (fkRows.length > 0) {
      throw new Error(`SQLite 外部キー整合性エラーを検出しました (${fkRows.length}件)`);
    }

    const categoriesCount = Number(probe.prepare('SELECT COUNT(*) AS cnt FROM categories').get()?.cnt ?? 0);
    if (categoriesCount <= 0) {
      throw new Error('カテゴリ件数が 0 件のため、有効な掲示板DBではありません。');
    }

    const threadsCount = Number(probe.prepare('SELECT COUNT(*) AS cnt FROM threads').get()?.cnt ?? 0);
    const postsCount = Number(probe.prepare('SELECT COUNT(*) AS cnt FROM posts').get()?.cnt ?? 0);

    const baseCounts = {
      categories: categoriesCount,
      threads: threadsCount,
      posts: postsCount,
    };

    if (schemaVersion < EXPECTED_SCHEMA_V5) {
      return {
        schemaVersion,
        counts: baseCounts,
        attachedVariants: [],
        uncommittedAssetIds: [],
        pendingOutboxIds: [],
        pendingOutboxEvents: [],
      };
    }

    const brokenPostLinks = Number(
      probe
        .prepare(
          `SELECT COUNT(*) AS cnt
           FROM post_media pm
           JOIN posts p ON p.id = pm.post_id
           JOIN media_assets ma ON ma.id = pm.asset_id
           WHERE p.is_deleted = 1 OR ma.status != 'attached'`
        )
        .get()?.cnt ?? 0
    );
    if (brokenPostLinks > 0) {
      throw new Error(`削除済み投稿または非配信状態メディアへの参照が残っています (${brokenPostLinks}件)`);
    }

    const orphanAttachedAssets = Number(
      probe
        .prepare(
          `SELECT COUNT(*) AS cnt
           FROM media_assets ma
           WHERE ma.status = 'attached'
             AND NOT EXISTS (SELECT 1 FROM post_media pm WHERE pm.asset_id = ma.id)`
        )
        .get()?.cnt ?? 0
    );
    if (orphanAttachedAssets > 0) {
      throw new Error(`post_media 未紐付けの attached アセットが存在します (${orphanAttachedAssets}件)`);
    }

    const attachedAssetsWithoutVariants = Number(
      probe
        .prepare(
          `SELECT COUNT(*) AS cnt
           FROM media_assets ma
           WHERE ma.status = 'attached'
             AND NOT EXISTS (SELECT 1 FROM media_variants mv WHERE mv.asset_id = ma.id)`
        )
        .get()?.cnt ?? 0
    );
    if (attachedAssetsWithoutVariants > 0) {
      throw new Error(`media_variants 欠損の attached アセットが存在します (${attachedAssetsWithoutVariants}件)`);
    }

    const attachedAssetsCount = Number(
      probe.prepare(`SELECT COUNT(*) AS cnt FROM media_assets WHERE status = 'attached'`).get()?.cnt ?? 0
    );

    const uncommittedAssetIds = probe
      .prepare(`SELECT id FROM media_assets WHERE status IN ('processing', 'pending') ORDER BY id ASC`)
      .all()
      .map((r) => String(r.id));

    const attachedVariants = probe
      .prepare(
        `SELECT ma.id AS asset_id,
                ma.key_prefix AS key_prefix,
                mv.variant AS variant,
                mv.object_key AS object_key,
                mv.mime_type AS mime_type,
                mv.bytes AS byte_size,
                mv.width AS width,
                mv.height AS height,
                mv.sha256 AS sha256
         FROM media_assets ma
         JOIN media_variants mv ON mv.asset_id = ma.id
         WHERE ma.status = 'attached'
         ORDER BY ma.id ASC, mv.variant ASC`
      )
      .all()
      .map((r) => ({
        asset_id: String(r.asset_id),
        key_prefix: String(r.key_prefix),
        variant: String(r.variant),
        object_key: normalizeSafeObjectKey(String(r.object_key)),
        mime_type: String(r.mime_type),
        byte_size: Number(r.byte_size),
        width: Number(r.width),
        height: Number(r.height),
        sha256: String(r.sha256),
      }));

    let pendingOutboxIds = [];
    let pendingOutboxEvents = [];
    const outboxTbl = probe
      .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'delete_journal_outbox'")
      .get();
    if (outboxTbl) {
      const outboxCols = probe.prepare('PRAGMA table_info(delete_journal_outbox)').all();
      const hasEventIdCol = outboxCols.some((c) => c.name === 'event_id');
      const pendingRows = probe
        .prepare(
          hasEventIdCol
            ? 'SELECT id, event_id FROM delete_journal_outbox WHERE flushed_at IS NULL ORDER BY id ASC'
            : 'SELECT id, NULL AS event_id FROM delete_journal_outbox WHERE flushed_at IS NULL ORDER BY id ASC'
        )
        .all();
      pendingOutboxEvents = pendingRows.map((r) => ({
        id: Number(r.id),
        eventId: r.event_id ? String(r.event_id).toLowerCase() : null,
      }));
      pendingOutboxIds = pendingOutboxEvents.map((e) => e.id);
    }

    return {
      schemaVersion,
      counts: {
        ...baseCounts,
        attached_assets: attachedAssetsCount,
        attached_variants: attachedVariants.length,
      },
      attachedVariants,
      uncommittedAssetIds,
      pendingOutboxIds,
      pendingOutboxEvents,
    };
  } finally {
    probe.close();
  }
}

function validateManifestObject(rawManifest) {
  if (!rawManifest || typeof rawManifest !== 'object' || Array.isArray(rawManifest)) {
    throw new Error('manifest.json の形式が不正です。');
  }
  if (rawManifest.bundle_format !== BUNDLE_FORMAT_V5) {
    throw new Error(`サポートされていない bundle_format です: ${String(rawManifest.bundle_format)}`);
  }
  if (rawManifest.schema_version !== EXPECTED_SCHEMA_V5) {
    throw new Error(`サポートされていない schema_version です: ${String(rawManifest.schema_version)}`);
  }
  const createdAt = normalizeUtcIsoStrict(rawManifest.created_at);
  if (!ISO_UTC_MS_RE.test(createdAt)) {
    throw new Error('manifest.created_at が UTC ISO 形式ではありません。');
  }
  const mediaEnv = validateExpectedMediaEnv(rawManifest.media_env, 'manifest.media_env');

  const dbMeta = rawManifest.db;
  if (!dbMeta || typeof dbMeta !== 'object' || dbMeta.filename !== 'board_backup.db') {
    throw new Error('manifest.db の定義が不正です。');
  }
  if (!Number.isSafeInteger(dbMeta.size_bytes) || dbMeta.size_bytes <= 0) {
    throw new Error('manifest.db.size_bytes が不正です。');
  }
  if (typeof dbMeta.sha256 !== 'string' || !SHA256_HEX_RE.test(dbMeta.sha256)) {
    throw new Error('manifest.db.sha256 が不正です。');
  }

  const journalMeta = rawManifest.journal;
  if (!journalMeta || typeof journalMeta !== 'object' || typeof journalMeta.included !== 'boolean') {
    throw new Error('manifest.journal の定義が不正です。');
  }
  if (journalMeta.included) {
    if (journalMeta.filename !== 'audit/media_delete_journal.jsonl') {
      throw new Error('manifest.journal.filename が不正です。');
    }
    if (!Number.isSafeInteger(journalMeta.size_bytes) || journalMeta.size_bytes < 0) {
      throw new Error('manifest.journal.size_bytes が不正です。');
    }
    if (!Number.isSafeInteger(journalMeta.entries_count) || journalMeta.entries_count < 0) {
      throw new Error('manifest.journal.entries_count が不正です。');
    }
    if (typeof journalMeta.sha256 !== 'string' || !SHA256_HEX_RE.test(journalMeta.sha256)) {
      throw new Error('manifest.journal.sha256 が不正です。');
    }
    if (journalMeta.last_seq !== undefined) {
      if (!Number.isSafeInteger(journalMeta.last_seq) || journalMeta.last_seq < 0) {
        throw new Error('manifest.journal.last_seq が不正です。');
      }
      if (
        typeof journalMeta.last_entry_sha256 !== 'string' ||
        !SHA256_HEX_RE.test(journalMeta.last_entry_sha256)
      ) {
        throw new Error('manifest.journal.last_entry_sha256 が不正です。');
      }
    }
  }

  const counts = rawManifest.counts;
  if (!counts || typeof counts !== 'object') {
    throw new Error('manifest.counts が不足しています。');
  }
  for (const key of ['categories', 'threads', 'posts', 'attached_assets', 'attached_variants']) {
    if (!Number.isSafeInteger(counts[key]) || counts[key] < 0) {
      throw new Error(`manifest.counts.${key} が不正です。`);
    }
  }

  if (!Array.isArray(rawManifest.assets)) {
    throw new Error('manifest.assets は配列である必要があります。');
  }

  const assets = rawManifest.assets.map((item) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new Error('manifest.assets 要素の形式が不正です。');
    }
    const assetId = validateMediaAssetId(item.asset_id);
    const objectKey = normalizeSafeObjectKey(item.object_key);
    const variant = String(item.variant || '').trim();
    if (!variant) {
      throw new Error('manifest.assets[].variant が空です。');
    }
    if (!Number.isSafeInteger(item.byte_size) || item.byte_size <= 0) {
      throw new Error('manifest.assets[].byte_size が不正です。');
    }
    if (typeof item.sha256 !== 'string' || !SHA256_HEX_RE.test(item.sha256)) {
      throw new Error('manifest.assets[].sha256 が不正です。');
    }
    return {
      asset_id: assetId,
      variant,
      object_key: objectKey,
      mime_type: String(item.mime_type || ''),
      byte_size: item.byte_size,
      width: Number(item.width ?? 0),
      height: Number(item.height ?? 0),
      sha256: item.sha256,
    };
  });

  return {
    bundle_format: BUNDLE_FORMAT_V5,
    schema_version: EXPECTED_SCHEMA_V5,
    created_at: createdAt,
    media_env: mediaEnv,
    db: { ...dbMeta },
    journal: { ...journalMeta },
    counts: { ...counts },
    assets,
  };
}

/**
 * 既存の単体 SQLite オンラインバックアップ関数（v2/v3/v4 互換維持）
 */
function runBackup(options = {}) {
  const rawSrc = options.srcPath || process.env.DB_PATH || './data/board.db';
  const rawDest =
    options.destPath ||
    process.env.BACKUP_PATH ||
    process.env.BACKUP_DB_PATH ||
    './data/board_backup.db';

  const srcPath = resolveProjectDbPath(rawSrc);
  const destPath = resolveProjectDbPath(rawDest);

  if (srcPath === ':memory:') {
    throw new Error('インメモリDB（:memory:）はバックアップCLIの対象にできません。実DBファイルパスを指定してください。');
  }
  if (srcPath === destPath) {
    throw new Error(`バックアップ元とバックアップ先に同一のパスは指定できません (${srcPath})`);
  }
  if (!fs.existsSync(srcPath)) {
    throw new Error(`バックアップ元のDBファイルが存在しません (${srcPath})。バックアップを中断します。`);
  }
  const srcStat = fs.statSync(srcPath);
  if (srcStat.size === 0) {
    throw new Error(`バックアップ元のDBファイルが0バイトです (${srcPath})。バックアップを中断します。`);
  }

  let probe;
  try {
    probe = new DatabaseSync(srcPath, { readOnly: true });
    probe.exec('PRAGMA busy_timeout = 5000;');
    const qcRows = probe.prepare('PRAGMA quick_check;').all();
    const qcOk = qcRows.length === 1 && String(qcRows[0]?.quick_check).toLowerCase() === 'ok';
    if (!qcOk) {
      throw new Error(`元DBの整合性検査（quick_check）に失敗しました: ${qcRows[0]?.quick_check}`);
    }

    const fkRows = probe.prepare('PRAGMA foreign_key_check;').all();
    if (fkRows.length > 0) {
      throw new Error(`元DBで外部キー制約違反（foreign_key_check）が ${fkRows.length} 件検出されました。`);
    }

    const catCountRow = probe.prepare('SELECT COUNT(*) AS cnt FROM categories;').get();
    if (!catCountRow || Number(catCountRow.cnt) <= 0) {
      throw new Error('元DBのカテゴリ件数が0件（未初期化または空）です。既存バックアップを保護するため中断します。');
    }

    const finalPath = vacuumSqliteConnectionToFile(probe, destPath, {
      requireNonEmptyCategories: true,
    });
    const backupStat = fs.statSync(finalPath);

    return {
      success: true,
      srcPath,
      destPath: finalPath,
      sizeBytes: backupStat.size,
      timestamp: new Date().toISOString(),
    };
  } finally {
    if (probe) {
      probe.close();
    }
  }
}

/**
 * バックアップポインタ（current.json）から最新有効世代ディレクトリを解決・検証する（P2-2）。
 * 旧レイアウト（latest/manifest.json のみ）に対する移行互換も持つ。
 */
function resolveLatestBackupBundleDir(bundleBaseDir, { expectedMediaEnv = null } = {}) {
  const baseDir = resolveBackupBundleDir(bundleBaseDir);
  const baseStat = assertNotSymlinkPath(baseDir, 'バックアップディレクトリ');
  if (!baseStat || !baseStat.isDirectory()) {
    throw new Error(`バックアップディレクトリが存在しません: ${baseDir}`);
  }

  const pointerPath = path.join(baseDir, 'current.json');
  const ptrStat = assertNotSymlinkPath(pointerPath, 'バックアップポインタ current.json');
  if (ptrStat) {
    if (!ptrStat.isFile()) {
      throw new Error(`current.json が通常ファイルではありません: ${pointerPath}`);
    }
    let ptr;
    try {
      ptr = JSON.parse(fs.readFileSync(pointerPath, 'utf8'));
    } catch {
      throw new Error('current.json の JSON パースに失敗しました。');
    }
    if (!ptr || typeof ptr !== 'object' || Array.isArray(ptr)) {
      throw new Error('current.json の形式が不正です。');
    }
    if (ptr.pointer_format !== BACKUP_POINTER_FORMAT_V1) {
      throw new Error(`未対応の pointer_format です: ${String(ptr.pointer_format)}`);
    }
    if (typeof ptr.generation_id !== 'string' || !SAFE_GENERATION_ID_RE.test(ptr.generation_id)) {
      throw new Error(`current.json の generation_id が不正です: ${String(ptr.generation_id)}`);
    }
    if (ptr.relative_dir !== `generations/${ptr.generation_id}`) {
      throw new Error(`current.json の relative_dir が不正です: ${String(ptr.relative_dir)}`);
    }
    if (ptr.schema_version !== EXPECTED_SCHEMA_V5) {
      throw new Error(`current.json の schema_version が不正です: ${String(ptr.schema_version)}`);
    }
    const ptrEnv = validateExpectedMediaEnv(ptr.media_env, 'current.json media_env');
    if (expectedMediaEnv) {
      const cleanExpected = validateExpectedMediaEnv(expectedMediaEnv);
      if (ptrEnv !== cleanExpected) {
        throw new Error(
          `current.json の環境名 (media_env) が一致しません (期待: ${cleanExpected}, 実際: ${ptrEnv})`
        );
      }
    }
    if (typeof ptr.manifest_sha256 !== 'string' || !SHA256_HEX_RE.test(ptr.manifest_sha256)) {
      throw new Error('current.json の manifest_sha256 が不正です。');
    }

    const gensDir = path.join(baseDir, 'generations');
    const gensStat = assertNotSymlinkPath(gensDir, 'generations ディレクトリ');
    if (!gensStat || !gensStat.isDirectory()) {
      throw new Error(`generations ディレクトリが見つかりません: ${gensDir}`);
    }

    const genDir = path.join(gensDir, ptr.generation_id);
    const genStat = assertNotSymlinkPath(genDir, '対象世代ディレクトリ');
    if (!genStat || !genStat.isDirectory()) {
      throw new Error(`ポインタ参照先の世代ディレクトリが見つかりません: ${genDir}`);
    }

    const manifestPath = path.join(genDir, 'manifest.json');
    const mfStat = assertNotSymlinkPath(manifestPath, 'manifest.json');
    if (!mfStat || !mfStat.isFile()) {
      throw new Error(`世代ディレクトリ内に manifest.json がありません: ${manifestPath}`);
    }
    const actualManifestSha = hashFileSha256(manifestPath);
    if (actualManifestSha !== ptr.manifest_sha256) {
      throw new Error('current.json の manifest_sha256 が世代内の manifest.json と一致しません。');
    }
    return genDir;
  }

  // 旧レイアウト（latest/manifest.json）互換
  const legacyLatestDir = path.join(baseDir, 'latest');
  const legacyManifest = path.join(legacyLatestDir, 'manifest.json');
  const legacyStat = assertNotSymlinkPath(legacyLatestDir, 'legacy latest ディレクトリ');
  if (legacyStat && legacyStat.isDirectory() && fs.existsSync(legacyManifest)) {
    if (expectedMediaEnv) {
      const parsed = JSON.parse(fs.readFileSync(legacyManifest, 'utf8'));
      const cleanExpected = validateExpectedMediaEnv(expectedMediaEnv);
      if (parsed?.media_env !== cleanExpected) {
        throw new Error(
          `バックアップの環境名 (media_env) が一致しません (期待: ${cleanExpected}, 実際: ${String(parsed?.media_env)})`
        );
      }
    }
    return legacyLatestDir;
  }

  throw new Error(`v5 統合バックアップが見つかりません (current.json 不在): ${baseDir}`);
}

/**
 * current.json 欠損や切替中断時に generations/ 配下から最新の全量検証済み世代を探索・回収する（P2-2）。
 */
function recoverLatestValidGeneration(bundleBaseDir, { expectedMediaEnv = null } = {}) {
  const baseDir = resolveBackupBundleDir(bundleBaseDir);
  const gensDir = path.join(baseDir, 'generations');
  const gensStat = assertNotSymlinkPath(gensDir, 'generations ディレクトリ');
  if (!gensStat || !gensStat.isDirectory()) {
    throw new Error(`generations ディレクトリが存在しないため回収できません: ${gensDir}`);
  }
  const cleanExpectedEnv = expectedMediaEnv ? validateExpectedMediaEnv(expectedMediaEnv) : null;

  const entries = fs
    .readdirSync(gensDir, { withFileTypes: true })
    .filter((d) => !d.name.startsWith('.') && SAFE_GENERATION_ID_RE.test(d.name))
    .map((d) => d.name)
    .sort()
    .reverse();

  for (const genId of entries) {
    const candDir = path.join(gensDir, genId);
    try {
      const st = fs.lstatSync(candDir);
      if (st.isSymbolicLink() || !st.isDirectory()) continue;
      const verified = verifyIntegratedBackupBundle(candDir, {
        ...(cleanExpectedEnv ? { expectedMediaEnv: cleanExpectedEnv } : {}),
      });
      return {
        generationId: genId,
        bundleDir: candDir,
        manifest: verified.manifest,
        manifestSha256: verified.manifestSha256,
      };
    } catch {
      // 未完成または破損世代はスキップし、直前の健全世代を探索する
    }
  }

  throw new Error(`検証可能な有効世代が ${gensDir} 内に見つかりませんでした。`);
}

/**
 * v5 統合バックアップバンドルの完全検証（fail-closed）
 * - 直接世代ディレクトリまたはベースディレクトリ（current.json 経由）の双方を受け付ける。
 */
function verifyIntegratedBackupBundle(bundleDirOrBase, options = {}) {
  let resolvedInput = path.resolve(bundleDirOrBase);
  const inputStat = assertNotSymlinkPath(resolvedInput, 'バックアップバンドル');
  if (!inputStat || !inputStat.isDirectory()) {
    throw new Error(`バックアップバンドルディレクトリが存在しません: ${resolvedInput}`);
  }

  const directManifestPath = path.join(resolvedInput, 'manifest.json');
  const pointerPath = path.join(resolvedInput, 'current.json');
  if (!fs.existsSync(directManifestPath) && fs.existsSync(pointerPath)) {
    resolvedInput = resolveLatestBackupBundleDir(resolvedInput, {
      expectedMediaEnv: options.expectedMediaEnv || null,
    });
  }

  const resolvedBundleDir = resolvedInput;
  const manifestPath = path.join(resolvedBundleDir, 'manifest.json');
  const manifestStat = assertNotSymlinkPath(manifestPath, 'manifest.json');
  if (!manifestStat || !manifestStat.isFile()) {
    throw new Error(`manifest.json が見つかりません: ${manifestPath}`);
  }

  let parsedManifest;
  try {
    parsedManifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  } catch {
    throw new Error('manifest.json の JSON パースに失敗しました。');
  }
  const manifest = validateManifestObject(parsedManifest);
  const manifestSha256 = hashFileSha256(manifestPath);

  if (options.expectedMediaEnv) {
    const cleanExpectedEnv = validateExpectedMediaEnv(options.expectedMediaEnv);
    if (manifest.media_env !== cleanExpectedEnv) {
      throw new Error(
        `manifest.media_env が一致しません (期待: ${cleanExpectedEnv}, 実際: ${manifest.media_env})`
      );
    }
  }

  // DB ファイルサイズ・SHA-256・内部状態検証
  const dbPath = path.join(resolvedBundleDir, manifest.db.filename);
  const dbStat = assertNotSymlinkPath(dbPath, 'バックアップDB');
  if (!dbStat || !dbStat.isFile()) {
    throw new Error(`バックアップDBファイルが見つかりません: ${dbPath}`);
  }
  if (dbStat.size !== manifest.db.size_bytes) {
    throw new Error(`バックアップDBのサイズが manifest と一致しません (期待: ${manifest.db.size_bytes}, 実際: ${dbStat.size})`);
  }
  const actualDbSha256 = hashFileSha256(dbPath);
  if (actualDbSha256 !== manifest.db.sha256) {
    throw new Error('バックアップDBの SHA-256 が manifest と一致しません（破損または改ざん）。');
  }

  const dbInfo = inspectDatabaseSchemaAndHealth(dbPath, { expectedSchemaVersion: EXPECTED_SCHEMA_V5 });
  for (const key of ['categories', 'threads', 'posts', 'attached_assets', 'attached_variants']) {
    if (dbInfo.counts[key] !== manifest.counts[key]) {
      throw new Error(
        `manifest.counts.${key} がバックアップDBと一致しません (manifest: ${manifest.counts[key]}, DB: ${dbInfo.counts[key]})`
      );
    }
  }

  // DB 内の全 attached variants と manifest.assets の 1 対 1 一致検査
  if (dbInfo.attachedVariants.length !== manifest.assets.length) {
    throw new Error(
      `manifest.assets 件数が DB と一致しません (manifest: ${manifest.assets.length}, DB: ${dbInfo.attachedVariants.length})`
    );
  }
  const manifestByKey = new Map();
  for (const item of manifest.assets) {
    if (manifestByKey.has(item.object_key)) {
      throw new Error(`manifest.assets に重複キーがあります: ${item.object_key}`);
    }
    manifestByKey.set(item.object_key, item);
  }
  for (const dbVar of dbInfo.attachedVariants) {
    if (!dbVar.object_key.startsWith(`${manifest.media_env}/`)) {
      throw new Error(
        `環境プレフィックスが一致しないアセットを検出しました (期待: ${manifest.media_env}/, 実際: ${dbVar.object_key})`
      );
    }
    const mItem = manifestByKey.get(dbVar.object_key);
    if (!mItem) {
      throw new Error(`DB の attached アセットが manifest に存在しません: ${dbVar.object_key}`);
    }
    if (
      mItem.asset_id !== dbVar.asset_id ||
      mItem.variant !== dbVar.variant ||
      mItem.byte_size !== dbVar.byte_size ||
      mItem.sha256 !== dbVar.sha256
    ) {
      throw new Error(`manifest.assets[${dbVar.object_key}] のメタデータが DB と一致しません。`);
    }
  }

  // assets ディレクトリ内の全ファイル SHA-256 検証＋余剰・欠損ファイル拒否
  const bundleAssetsDir = path.join(resolvedBundleDir, 'assets');
  const presentAssetFiles = listRelativeFilesNoSymlink(bundleAssetsDir);
  if (presentAssetFiles.includes('.backup.lock')) {
    throw new Error('バックアップバンドル内に .backup.lock が残存しています。');
  }
  if (presentAssetFiles.length !== manifest.assets.length) {
    throw new Error(
      `バンドル内 assets ファイル数が manifest と一致しません (実ファイル: ${presentAssetFiles.length}, manifest: ${manifest.assets.length})`
    );
  }

  const bundleStorage = createLocalStorageAdapter({
    rootDir: bundleAssetsDir,
    envName: manifest.media_env,
  });

  for (const item of manifest.assets) {
    const buf = bundleStorage.readBuffer(item.object_key);
    if (!buf) {
      throw new Error(`バンドル内に画像ファイルが存在しません: ${item.object_key}`);
    }
    if (buf.length !== item.byte_size) {
      throw new Error(`画像ファイルサイズが manifest と一致しません: ${item.object_key}`);
    }
    const actualSha = sha256Buffer(buf);
    if (actualSha !== item.sha256) {
      throw new Error(`画像ファイルの SHA-256 が一致しません（破損または改ざん）: ${item.object_key}`);
    }
  }

  // 削除ジャーナル同封分の整合・チェーン・環境検証
  const bundleJournalPath = path.join(resolvedBundleDir, 'audit', 'media_delete_journal.jsonl');
  let journalInfo = null;
  if (manifest.journal.included) {
    const jStat = assertNotSymlinkPath(bundleJournalPath, 'バンドル内削除ジャーナル');
    if (!jStat || !jStat.isFile()) {
      throw new Error('manifest.journal.included=true ですが削除ジャーナルファイルが見つかりません。');
    }
    if (jStat.size !== manifest.journal.size_bytes) {
      throw new Error('バンドル内削除ジャーナルのサイズが manifest と一致しません。');
    }
    const jSha = hashFileSha256(bundleJournalPath);
    if (jSha !== manifest.journal.sha256) {
      throw new Error('バンドル内削除ジャーナルの SHA-256 が manifest と一致しません。');
    }
    journalInfo = parseAndInspectJournalFile(bundleJournalPath, {
      expectedMediaEnv: manifest.media_env,
    });
    if (journalInfo.entriesCount !== manifest.journal.entries_count) {
      throw new Error('バンドル内削除ジャーナルの行数が manifest と一致しません。');
    }
    if (manifest.journal.last_seq !== undefined) {
      if (
        journalInfo.formatVersion !== JOURNAL_SCHEMA_VERSION ||
        journalInfo.lastSeq !== manifest.journal.last_seq ||
        journalInfo.lastEntrySha256 !== manifest.journal.last_entry_sha256
      ) {
        throw new Error('バンドル内削除ジャーナルの連番または最終ハッシュが manifest と一致しません。');
      }
    }
  } else if (fs.existsSync(bundleJournalPath)) {
    throw new Error('manifest.journal.included=false ですが削除ジャーナルファイルが存在します。');
  }

  return {
    valid: true,
    bundleDir: resolvedBundleDir,
    dbPath,
    manifestPath,
    manifestSha256,
    manifest,
    journalInfo,
    uncommittedAssetIds: dbInfo.uncommittedAssetIds,
    pendingOutboxIds: dbInfo.pendingOutboxIds || [],
    pendingOutboxEvents: dbInfo.pendingOutboxEvents || [],
  };
}

/**
 * v5 統合バックアップ実行:
 *   1. Live DB の delete_journal_outbox 未転記を確認・フラッシュ（未転記が残る場合は fail-closed 拒否）
 *   2. 削除ジャーナルを初期化・チェーン検証
 *   3. assets/.backup.lock 取得 ＋ generations/.staging-* へ VACUUM INTO + 画像 + ジャーナル複製 + 全量検証
 *   4. generations/<genId>/ へ昇格後、current.json を単一原子的置換で切替（中断空白ゼロ）
 *   5. 切替完了後に旧世代ディレクトリを掃除
 */
function runIntegratedBackup(options = {}) {
  const srcPath = resolveProjectDbPath(options.srcPath || process.env.DB_PATH || './data/board.db');
  const bundleBaseDir = resolveBackupBundleDir(
    options.bundleBaseDir || process.env.BACKUP_BUNDLE_DIR || './data/backups'
  );
  const assetsDir = resolveAssetsDir(options.assetsDir || process.env.ASSETS_DIR || './data/assets');
  const mediaEnv = validateExpectedMediaEnv(options.mediaEnv || process.env.MEDIA_ENV || 'dev', 'MEDIA_ENV');
  const journalPath = resolveDeleteJournalPath(
    options.journalPath || process.env.MEDIA_DELETE_JOURNAL_PATH || './data/audit/media_delete_journal.jsonl'
  );
  const rawMirrorPath =
    options.mirrorJournalPath !== undefined
      ? options.mirrorJournalPath
      : process.env.MEDIA_DELETE_JOURNAL_MIRROR_PATH;
  const mirrorJournalPath =
    typeof rawMirrorPath === 'string' && rawMirrorPath.trim()
      ? resolveDeleteJournalPath(rawMirrorPath)
      : null;
  const backupCreatedAt = normalizeUtcIsoStrict(options.nowIso || new Date().toISOString());
  const beforePromoteHook = typeof options.beforePromoteHook === 'function' ? options.beforePromoteHook : null;
  const afterPointerCommitBeforeCleanupHook =
    typeof options.afterPointerCommitBeforeCleanupHook === 'function'
      ? options.afterPointerCommitBeforeCleanupHook
      : null;
  const cleanupRemoveDirFn =
    typeof options.cleanupRemoveDirFn === 'function' ? options.cleanupRemoveDirFn : null;
  const outputLockStaleMs = options.outputLockStaleMs;
  const lockNowMs = options.lockNowMs;

  if (srcPath === ':memory:') {
    throw new Error('インメモリDBの統合バックアップには対応していません。');
  }
  if (!fs.existsSync(srcPath)) {
    throw new Error(`元データベースが見つかりません: ${srcPath}`);
  }
  const srcStat = fs.statSync(srcPath);
  if (srcStat.size === 0) {
    throw new Error(`元データベースが空（0バイト）のためバックアップを中断しました: ${srcPath}`);
  }

  // ロック前 P1-1 所有環境検証: 異環境や判別不能な既存出力先なら 1 バイトも書き込まず即中断
  assertBackupOutputDirOwnership(bundleBaseDir, mediaEnv);

  const liveJournal = createMediaDeleteJournal({
    journalPath,
    mediaEnv,
    mirrorPath: mirrorJournalPath,
  });

  function ensureOutboxFlushedOrThrow() {
    let probeOutboxCount = 0;
    const roProbe = new DatabaseSync(srcPath, { readOnly: true });
    try {
      const hasTbl = roProbe
        .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'delete_journal_outbox'")
        .get();
      if (hasTbl) {
        probeOutboxCount = Number(
          roProbe.prepare('SELECT COUNT(*) AS cnt FROM delete_journal_outbox WHERE flushed_at IS NULL').get()?.cnt ?? 0
        );
      }
    } finally {
      roProbe.close();
    }
    if (probeOutboxCount > 0) {
      const rwDb = createBoardDb({ dbPath: srcPath });
      try {
        flushDeleteJournalOutbox({
          db: rwDb,
          journal: liveJournal,
          nowIso: backupCreatedAt,
          throwOnError: true,
        });
        const remaining = rwDb.countPendingDeleteJournalOutbox();
        if (remaining > 0) {
          throw new Error(`未転記の削除ジャーナル Outbox が ${remaining} 件残っているためバックアップを中断しました。`);
        }
      } finally {
        rwDb.close();
      }
    }
  }

  ensureSecureDir(bundleBaseDir, 0o700);
  const outputLock = acquireBackupOutputLock(bundleBaseDir, {
    holder: 'integrated-backup',
    mediaEnv,
    nowMs: lockNowMs !== undefined ? lockNowMs : Date.now(),
    staleMs: outputLockStaleMs,
  });

  const cleanupWarnings = [];
  let pointerPath;
  let genId;
  let finalGenDir;
  let pointerPayload;
  let verified;
  let lockInfo;

  try {
    // ロック取得後の再検証（TOCTOU 防止）・孤立一時ファイル回収・所有環境マーカー確立
    const postLockOwnership = assertBackupOutputDirOwnership(bundleBaseDir, mediaEnv);
    for (const tmpFilePath of postLockOwnership.orphanedAtomicTmpFiles || []) {
      try {
        const tmpStat = assertNotSymlinkPath(tmpFilePath, '孤立一時ファイル');
        if (tmpStat && tmpStat.isFile()) {
          fs.rmSync(tmpFilePath, { force: true });
        }
      } catch (tmpErr) {
        const errMsg = String(tmpErr?.message || tmpErr || 'TMP_CLEANUP_FAILED').slice(0, 300);
        cleanupWarnings.push({
          path: tmpFilePath,
          kind: 'orphaned_atomic_tmp',
          error: errMsg,
        });
        console.warn(
          `[BACKUP] [CLEANUP_WARN] 孤立一時ファイルの回収に失敗しました: ${tmpFilePath} (${errMsg})`
        );
      }
    }
    if (!postLockOwnership.hasEnvMarker) {
      writeFileAtomicSecure(
        path.join(bundleBaseDir, BACKUP_ENV_FILENAME),
        `${JSON.stringify(
          {
            env_format: BACKUP_ENV_FORMAT_V1,
            media_env: mediaEnv,
            created_at: backupCreatedAt,
          },
          null,
          2
        )}\n`,
        0o600
      );
    }

    // 0. 出力先ロック配下で削除ジャーナル初期化＋未転記 Outbox の事前チェックとフラッシュ（P1 直列化）
    liveJournal.ensureInitialized({ mediaEnv, nowIso: backupCreatedAt });
    ensureOutboxFlushedOrThrow();

    const generationsDir = path.join(bundleBaseDir, 'generations');
    ensureSecureDir(generationsDir, 0o700);
    pointerPath = path.join(bundleBaseDir, 'current.json');

    const compactTs = backupCreatedAt.replace(/[-:.]/g, '');
    genId = `${compactTs}-${crypto.randomBytes(4).toString('hex')}`;
    if (!SAFE_GENERATION_ID_RE.test(genId)) {
      throw new Error(`生成された generationId が不正です: ${genId}`);
    }
    const stagingDir = path.join(generationsDir, `.staging-${genId}`);
    finalGenDir = path.join(generationsDir, genId);

    const liveStorage = createLocalStorageAdapter({ rootDir: assetsDir, envName: mediaEnv });
    lockInfo = liveStorage.acquireBackupLock({ holder: 'integrated-backup' });

    let promotedDirCreated = false;
    let pointerCommitted = false;
    try {
    ensureSecureDir(stagingDir, 0o700);
    const stagingDbPath = path.join(stagingDir, 'board_backup.db');
    const stagingAssetsDir = path.join(stagingDir, 'assets');
    ensureSecureDir(stagingAssetsDir, 0o700);

    // 1. Live DB の健全性検証＋VACUUM INTO による一貫スナップショット作成
    let liveProbe;
    try {
      liveProbe = new DatabaseSync(srcPath, { readOnly: true });
      const uv = Number(liveProbe.prepare('PRAGMA user_version').get()?.user_version ?? 0);
      if (uv !== EXPECTED_SCHEMA_V5) {
        throw new Error(`統合バックアップには schema_version=${EXPECTED_SCHEMA_V5} が必要です (現在: ${uv})`);
      }
      const qcRows = liveProbe.prepare('PRAGMA quick_check').all();
      if (!(qcRows.length === 1 && qcRows[0]?.quick_check === 'ok')) {
        throw new Error(`元データベースの quick_check に失敗しました: ${JSON.stringify(qcRows)}`);
      }
      const fkRows = liveProbe.prepare('PRAGMA foreign_key_check').all();
      if (fkRows.length > 0) {
        throw new Error(`元データベースに外部キー整合性エラーがあります (${fkRows.length}件)`);
      }
      vacuumSqliteConnectionToFile(liveProbe, stagingDbPath, {
        requireNonEmptyCategories: true,
      });
    } finally {
      if (liveProbe) {
        liveProbe.close();
      }
    }

    // 2. スナップショットDB検証＋スナップショット時点の削除ジャーナル同封整合チェック
    const snapInfo = inspectDatabaseSchemaAndHealth(stagingDbPath, {
      expectedSchemaVersion: EXPECTED_SCHEMA_V5,
    });
    if (snapInfo.pendingOutboxIds.length > 0) {
      ensureOutboxFlushedOrThrow();
    }

    const stagingStorage = createLocalStorageAdapter({
      rootDir: stagingAssetsDir,
      envName: mediaEnv,
    });

    const manifestAssets = [];
    for (const row of snapInfo.attachedVariants) {
      if (!row.object_key.startsWith(`${mediaEnv}/`)) {
        throw new Error(
          `環境プレフィックスが一致しないためバックアップを拒否しました (期待: ${mediaEnv}/, 実際: ${row.object_key})`
        );
      }
      const buf = liveStorage.readBuffer(row.object_key);
      if (!buf) {
        throw new Error(`配信中画像ファイルがストレージ上に見つかりません: ${row.object_key}`);
      }
      if (buf.length !== row.byte_size) {
        throw new Error(`配信中画像サイズがDB記録と一致しません: ${row.object_key}`);
      }
      const actualSha = sha256Buffer(buf);
      if (actualSha !== row.sha256) {
        throw new Error(`配信中画像の SHA-256 がDB記録と一致しません: ${row.object_key}`);
      }
      stagingStorage.putBuffer(row.object_key, buf);
      manifestAssets.push({
        asset_id: row.asset_id,
        variant: row.variant,
        object_key: row.object_key,
        mime_type: row.mime_type,
        byte_size: row.byte_size,
        width: row.width,
        height: row.height,
        sha256: row.sha256,
      });
    }

    // 3. 削除ジャーナル（v2 ヘッダ＋連鎖含む）を主記録ロック下で一貫スナップショット取得・同封（常に included=true）
    const stagingAuditDir = path.join(stagingDir, 'audit');
    ensureSecureDir(stagingAuditDir, 0o700);
    const stagingJournalPath = path.join(stagingAuditDir, 'media_delete_journal.jsonl');
    const liveJournalInfo = liveJournal.snapshotToFile(stagingJournalPath, {
      expectedMediaEnv: mediaEnv,
    });
    if (snapInfo.pendingOutboxEvents && snapInfo.pendingOutboxEvents.length > 0) {
      const recordedEventIds = new Set(
        liveJournalInfo.entries.map((e) => e.event_id).filter((eid) => eid !== null)
      );
      const recordedOutboxIds = new Set(
        liveJournalInfo.entries.map((e) => e.outbox_id).filter((id) => id !== null)
      );
      for (const pendingEv of snapInfo.pendingOutboxEvents) {
        const isRecorded =
          pendingEv.eventId !== null
            ? recordedEventIds.has(pendingEv.eventId)
            : recordedOutboxIds.has(pendingEv.id);
        if (!isRecorded) {
          throw new Error(
            `スナップショット時点の削除 Outbox (${pendingEv.eventId ? `event_id=${pendingEv.eventId}` : `outbox_id=${pendingEv.id}`}) が削除ジャーナルに未反映のためバックアップを中断しました。`
          );
        }
      }
    }
    const stJStat = fs.statSync(stagingJournalPath);
    const journalMeta = {
      included: true,
      filename: 'audit/media_delete_journal.jsonl',
      entries_count: liveJournalInfo.entriesCount,
      last_seq: liveJournalInfo.lastSeq,
      last_entry_sha256: liveJournalInfo.lastEntrySha256,
      size_bytes: stJStat.size,
      sha256: hashFileSha256(stagingJournalPath),
    };

    // 4. manifest.json 生成＆ステージング全量検証
    const dbFileStat = fs.statSync(stagingDbPath);
    const manifest = {
      bundle_format: BUNDLE_FORMAT_V5,
      schema_version: EXPECTED_SCHEMA_V5,
      created_at: backupCreatedAt,
      media_env: mediaEnv,
      db: {
        filename: 'board_backup.db',
        size_bytes: dbFileStat.size,
        sha256: hashFileSha256(stagingDbPath),
      },
      journal: journalMeta,
      counts: snapInfo.counts,
      assets: manifestAssets,
    };

    const manifestPath = path.join(stagingDir, 'manifest.json');
    writeFileAtomicSecure(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 0o600);

    verified = verifyIntegratedBackupBundle(stagingDir, { expectedMediaEnv: mediaEnv });

    // 5. 不変世代ディレクトリへ確定昇格 → フック → 単一ポインタ current.json を原子的切替
    fs.renameSync(stagingDir, finalGenDir);
    promotedDirCreated = true;

    if (beforePromoteHook) {
      beforePromoteHook({
        stagingDir: finalGenDir,
        generationId: genId,
        pointerPath,
        manifest: verified.manifest,
      });
    }

    pointerPayload = {
      pointer_format: BACKUP_POINTER_FORMAT_V1,
      generation_id: genId,
      relative_dir: `generations/${genId}`,
      media_env: mediaEnv,
      schema_version: EXPECTED_SCHEMA_V5,
      created_at: backupCreatedAt,
      manifest_sha256: verified.manifestSha256,
    };
    writeFileAtomicSecure(pointerPath, `${JSON.stringify(pointerPayload, null, 2)}\n`, 0o600);
      pointerCommitted = true;
    } catch (err) {
      removeDirWithRetry(stagingDir);
      if (promotedDirCreated && !pointerCommitted && fs.existsSync(finalGenDir)) {
        removeDirWithRetry(finalGenDir);
      }
      throw err;
    } finally {
      liveStorage.releaseBackupLock();
    }

    if (afterPointerCommitBeforeCleanupHook) {
      afterPointerCommitBeforeCleanupHook({
        bundleBaseDir,
        generationId: genId,
        pointerPath,
        bundleDir: finalGenDir,
        outputLockPath: outputLock.lockPath,
        manifest: verified.manifest,
      });
    }

    // 6. 出力先ロック保持中かつ現行ポインタ再確認付きで旧世代を安全掃除（P1-2 + P1-4）
    function removeOldDirSafely(dirPath, kindLabel) {
      try {
        if (cleanupRemoveDirFn) {
          cleanupRemoveDirFn(dirPath, kindLabel);
        } else {
          removeDirWithRetry(dirPath);
        }
      } catch (cleanupErr) {
        const errMsg = String(cleanupErr?.message || cleanupErr || 'BACKUP_CLEANUP_FAILED').slice(0, 300);
        cleanupWarnings.push({
          path: dirPath,
          kind: kindLabel,
          error: errMsg,
        });
        console.warn(
          `[BACKUP] [CLEANUP_WARN] 新世代は確定済みですが旧バックアップ(${kindLabel})の削除に失敗しました: ${dirPath} (${errMsg})`
        );
      }
    }

    const activePointerGenId = readCurrentPointerGenerationId(pointerPath);
    const protectedGenIds = new Set([genId]);
    if (activePointerGenId) {
      protectedGenIds.add(activePointerGenId);
    }

    try {
      for (const entry of fs.readdirSync(generationsDir, { withFileTypes: true })) {
        if (!protectedGenIds.has(entry.name)) {
          removeOldDirSafely(path.join(generationsDir, entry.name), `old_generation:${entry.name}`);
        }
      }
    } catch (readGenErr) {
      cleanupWarnings.push({
        path: generationsDir,
        kind: 'list_generations',
        error: String(readGenErr?.message || readGenErr || 'READDIR_FAILED').slice(0, 300),
      });
    }

    const legacyLatestDir = path.join(bundleBaseDir, 'latest');
    try {
      if (fs.existsSync(legacyLatestDir)) {
        const lst = assertNotSymlinkPath(legacyLatestDir, 'legacy latest');
        if (lst && lst.isDirectory()) {
          removeOldDirSafely(legacyLatestDir, 'legacy_latest');
        }
      }
    } catch (legacyErr) {
      cleanupWarnings.push({
        path: legacyLatestDir,
        kind: 'legacy_latest',
        error: String(legacyErr?.message || legacyErr || 'LEGACY_CLEANUP_FAILED').slice(0, 300),
      });
    }
  } finally {
    outputLock.release();
  }

  return {
    success: true,
    mode: 'integrated_v5',
    bundleBaseDir,
    pointerPath,
    generationId: genId,
    bundleDir: finalGenDir,
    dbPath: path.join(finalGenDir, 'board_backup.db'),
    manifestPath: path.join(finalGenDir, 'manifest.json'),
    manifest: verified.manifest,
    lockInfo,
    cleanupWarnings,
  };
}

/**
 * v5 統合バックアップからの安全なリストア（fail-closed）:
 *   1. 復元先期待環境（expectedMediaEnv / mediaEnv）を必須検証（暗黙採用禁止: P1-4）
 *   2. 公開モード時は最新削除ジャーナルの存在・連鎖・連続性を厳格照合（フォールバック禁止: P1-2）
 *   3. 元 DB + -wal + -shm の 3 点を排他確認の上で退避し、ロールバック時は全3点を復元（P2-1）
 *   4. 投稿・スレッド・画像の全削除リプレイ（created_at 一致検証付き: P1-1）＋全セッション無効化＋GC
 *   5. 最終自己監査（削除投稿本文非露出・物理削除スレ/投稿不在・画像再公開0・SHA-256一致）
 */
function restoreIntegratedBackup(options = {}) {
  if (!options.bundleDir || typeof options.bundleDir !== 'string') {
    throw new Error('restoreIntegratedBackup には bundleDir が必須です。');
  }

  // P1-4: 期待環境名の明示または env 注入を必須とし、bundle からの暗黙採用を禁止
  const expectedMediaEnv = validateExpectedMediaEnv(
    options.expectedMediaEnv !== undefined
      ? options.expectedMediaEnv
      : options.mediaEnv !== undefined
        ? options.mediaEnv
        : process.env.MEDIA_ENV,
    '復元先期待環境名 (expectedMediaEnv / MEDIA_ENV)'
  );

  const verified = verifyIntegratedBackupBundle(options.bundleDir, {
    expectedMediaEnv,
  });
  const manifest = verified.manifest;

  const allowIncompleteJournal = options.allowIncompleteJournal === true;
  const hasIsolatedDir =
    typeof options.isolatedDir === 'string' && options.isolatedDir.trim() !== '';
  if (allowIncompleteJournal && !hasIsolatedDir) {
    throw new Error(
      '不完全ジャーナルでのリストア (--allow-incomplete-journal) は --isolated-dir による隔離展開時のみ許可されます。公開用パスへの適用は禁止されています。'
    );
  }
  const isIsolatedRestore = hasIsolatedDir && allowIncompleteJournal;

  let destDbPath;
  let destAssetsDir;
  if (hasIsolatedDir) {
    const isoRoot = path.resolve(options.isolatedDir.trim());
    assertNotSymlinkPath(isoRoot, '隔離リストア先ディレクトリ');
    const prodLikeDb = resolveProjectDbPath(options.destDbPath || process.env.DB_PATH || './data/board.db');
    const prodLikeAssets = resolveAssetsDir(options.destAssetsDir || process.env.ASSETS_DIR || './data/assets');
    destDbPath = path.join(isoRoot, 'data', 'board.db');
    destAssetsDir = path.join(isoRoot, 'data', 'assets');
    if (
      prodLikeDb !== ':memory:' &&
      (path.resolve(destDbPath) === path.resolve(prodLikeDb) || isPathSameOrInside(isoRoot, prodLikeDb))
    ) {
      throw new Error('隔離先ディレクトリが公開用DBパスと重複しているため拒否しました。');
    }
    if (
      path.resolve(destAssetsDir) === path.resolve(prodLikeAssets) ||
      isPathSameOrInside(isoRoot, prodLikeAssets)
    ) {
      throw new Error('隔離先ディレクトリが公開用アセットパスと重複しているため拒否しました。');
    }
  } else {
    destDbPath = resolveProjectDbPath(options.destDbPath || process.env.DB_PATH || './data/board.db');
    destAssetsDir = resolveAssetsDir(options.destAssetsDir || process.env.ASSETS_DIR || './data/assets');
  }

  if (destDbPath === ':memory:') {
    throw new Error('インメモリDBへのリストアには対応していません。');
  }

  const journalPath = resolveDeleteJournalPath(
    options.journalPath || process.env.MEDIA_DELETE_JOURNAL_PATH || './data/audit/media_delete_journal.jsonl'
  );
  const rawMirrorPath =
    options.mirrorJournalPath !== undefined
      ? options.mirrorJournalPath
      : process.env.MEDIA_DELETE_JOURNAL_MIRROR_PATH;
  const mirrorJournalPath =
    typeof rawMirrorPath === 'string' && rawMirrorPath.trim()
      ? resolveDeleteJournalPath(rawMirrorPath)
      : null;
  const restoreNowIso = normalizeUtcIsoStrict(options.nowIso || new Date().toISOString());
  const expectedCheckpoint = parseExpectedJournalCheckpoint({
    expectedJournalSeq: options.expectedJournalSeq,
    expectedJournalHash: options.expectedJournalHash,
  });

  // P1-2: 公開先復元時は最新削除記録の存在・連鎖連続性・ミラー／期待連番ハッシュ・既存DB全Outbox をファイル変更前に厳格検証
  let replayEntries = [];
  if (!isIsolatedRestore) {
    const liveJournalInfo = parseAndInspectJournalFile(journalPath, {
      expectedMediaEnv,
    });
    if (!liveJournalInfo.exists || liveJournalInfo.sizeBytes === 0) {
      throw new Error(
        `最新の削除記録 (${journalPath}) が見つからないため、削除済み内容の再公開を防ぐ目的で公開先へのリストアを中止しました。必要に応じて --isolated-dir と --allow-incomplete-journal で隔離展開してください。`
      );
    }
    if (liveJournalInfo.formatVersion !== JOURNAL_SCHEMA_VERSION) {
      throw new Error(
        `最新の削除記録が v2 形式ではないため連鎖照合できません。公開先へのリストアを中止しました。`
      );
    }
    if (!verified.journalInfo || verified.journalInfo.formatVersion !== JOURNAL_SCHEMA_VERSION) {
      throw new Error(
        'バックアップバンドル側に照合可能な v2 削除記録が同封されていないため、公開先への完全照合を行えません。'
      );
    }
    assertJournalChainExtendsBaseline(verified.journalInfo, liveJournalInfo, {
      baselineLabel: 'バックアップ時点の削除記録',
      currentLabel: '最新の削除記録',
    });

    let hasLiveDbFreshnessProof = false;
    let hasMirrorFreshnessProof = false;
    let hasExplicitCheckpointProof = false;

    if (mirrorJournalPath) {
      assertDistinctJournalFiles(journalPath, mirrorJournalPath);
      const mirrorInfo = parseAndInspectJournalFile(mirrorJournalPath, { expectedMediaEnv });
      if (!mirrorInfo.exists || mirrorInfo.sizeBytes === 0) {
        throw new Error(`指定された別保管先削除記録ミラーが見つかりません: ${mirrorJournalPath}`);
      }
      assertDistinctJournalFiles(journalPath, mirrorJournalPath);
      assertJournalChainExtendsBaseline(liveJournalInfo, mirrorInfo, {
        baselineLabel: '主削除記録',
        currentLabel: 'ミラー削除記録',
      });
      if (mirrorInfo.lastSeq > liveJournalInfo.lastSeq) {
        throw new Error(
          `ミラー側の削除記録 (seq=${mirrorInfo.lastSeq}) が主記録 (seq=${liveJournalInfo.lastSeq}) より進んでおり、主記録が欠落しています。`
        );
      }
      if (
        mirrorInfo.lastSeq !== liveJournalInfo.lastSeq ||
        mirrorInfo.lastEntrySha256 !== liveJournalInfo.lastEntrySha256
      ) {
        throw new Error(
          `ミラー側の削除記録 (seq=${mirrorInfo.lastSeq}) と主記録 (seq=${liveJournalInfo.lastSeq}) の末尾状態が一致しません。`
        );
      }
      hasMirrorFreshnessProof = true;
    }

    if (expectedCheckpoint) {
      if (liveJournalInfo.lastSeq < expectedCheckpoint.seq) {
        throw new Error(
          `最新の削除記録 (seq=${liveJournalInfo.lastSeq}) が期待連番 (seq=${expectedCheckpoint.seq}) より古く、最新削除記録が欠落しています。`
        );
      }
      const checkpointRow = liveJournalInfo.allRows[expectedCheckpoint.seq];
      if (!checkpointRow || checkpointRow.entry_sha256 !== expectedCheckpoint.hash) {
        throw new Error(
          `最新の削除記録 seq=${expectedCheckpoint.seq} のハッシュが期待値と一致しません（別系統または古い記録）。`
        );
      }
      hasExplicitCheckpointProof = true;
    }

    // 既存公開DBが開ける場合は、flushed_at を問わず全 deletion Outbox が最新ジャーナルへ含まれるか厳格検査（P1-2 + P1-3）
    if (fs.existsSync(destDbPath)) {
      let existingOutboxRows = [];
      let destCheckProbe = null;
      let probeValidV5WithOutbox = false;
      try {
        destCheckProbe = new DatabaseSync(destDbPath, { readOnly: true });
        const uv = Number(destCheckProbe.prepare('PRAGMA user_version').get()?.user_version ?? 0);
        const hasOutbox = destCheckProbe
          .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'delete_journal_outbox'")
          .get();
        if (uv === EXPECTED_SCHEMA_V5 && hasOutbox) {
          probeValidV5WithOutbox = true;
          const outboxCols = destCheckProbe.prepare('PRAGMA table_info(delete_journal_outbox)').all();
          const hasEventIdCol = outboxCols.some((c) => c.name === 'event_id');
          existingOutboxRows = destCheckProbe
            .prepare(
              hasEventIdCol
                ? 'SELECT id, event_id, flushed_at FROM delete_journal_outbox ORDER BY id ASC'
                : 'SELECT id, NULL AS event_id, flushed_at FROM delete_journal_outbox ORDER BY id ASC'
            )
            .all()
            .map((r) => ({
              id: Number(r.id),
              eventId: r.event_id ? String(r.event_id).toLowerCase() : null,
              flushedAt: r.flushed_at ? String(r.flushed_at) : null,
            }));
        }
      } catch {
        // 既存DB自体が破損または非SQLiteで開けない災害時は、独立鮮度証明（ミラーまたは期待ハッシュ）で検証する
        probeValidV5WithOutbox = false;
      } finally {
        if (destCheckProbe) {
          destCheckProbe.close();
        }
      }

      if (probeValidV5WithOutbox) {
        hasLiveDbFreshnessProof = true;
        if (existingOutboxRows.length > 0) {
          const recordedEventIds = new Set(
            liveJournalInfo.entries.map((e) => e.event_id).filter((eid) => eid !== null)
          );
          const recordedOutboxIds = new Set(
            liveJournalInfo.entries.map((e) => e.outbox_id).filter((id) => id !== null)
          );
          const missingLabels = [];
          for (const row of existingOutboxRows) {
            const isRecorded =
              row.eventId !== null
                ? recordedEventIds.has(row.eventId)
                : recordedOutboxIds.has(row.id);
            if (!isRecorded) {
              missingLabels.push(row.eventId ? `event_id=${row.eventId}` : `outbox_id=${row.id}`);
            }
          }
          if (missingLabels.length > 0) {
            throw new Error(
              `稼働先DBに存在する削除記録 (${missingLabels.join(', ')}) が指定された削除ジャーナルに含まれていないため（古いジャーナルまたは未転記 Outbox）、公開先へのリストアを中止しました。最新の削除ジャーナルを指定してください。`
            );
          }
        }
      }
    }

    if (!hasLiveDbFreshnessProof && !hasMirrorFreshnessProof && !hasExplicitCheckpointProof) {
      throw new Error(
        '元DBが不在または読み取り不能なため削除ジャーナルの鮮度を検証できません。公開先へリストアするには別保管先ミラー (--mirror-journal / MEDIA_DELETE_JOURNAL_MIRROR_PATH) または最終記録の期待値 (--expected-journal-seq と --expected-journal-hash) を指定するか、確認用途の場合は --isolated-dir <dir> --allow-incomplete-journal を使用してください。'
      );
    }

    const bundleLastSeq = verified.journalInfo.lastSeq;
    replayEntries = liveJournalInfo.entries.filter(
      (entry) => entry.seq > bundleLastSeq || entry.deleted_at > manifest.created_at
    );
  } else {
    const optLive = parseAndInspectJournalFile(journalPath, { expectedMediaEnv });
    if (optLive.exists && optLive.entries.length > 0) {
      replayEntries = optLive.entries.filter((entry) => entry.deleted_at >= manifest.created_at);
    } else if (verified.journalInfo) {
      replayEntries = verified.journalInfo.entries.filter(
        (entry) => entry.deleted_at >= manifest.created_at
      );
    }
  }

  // 稼働中バックアップロックが残っている場合は安全のためリストア拒否
  const preCheckStorage = createLocalStorageAdapter({ rootDir: destAssetsDir, envName: expectedMediaEnv });
  if (preCheckStorage.isBackupLockActive()) {
    throw new Error('バックアップロック中のためリストアできません (.backup.lock が有効です)');
  }

  // 一時ステージへ DB と画像群を展開
  const dbParentDir = path.dirname(destDbPath);
  const assetsParentDir = path.dirname(destAssetsDir);
  ensureSecureDir(dbParentDir, 0o700);
  ensureSecureDir(assetsParentDir, 0o700);
  assertNotSymlinkPath(destDbPath, 'リストア先DB');
  assertNotSymlinkPath(`${destDbPath}-wal`, 'リストア先DB WAL');
  assertNotSymlinkPath(`${destDbPath}-shm`, 'リストア先DB SHM');
  assertNotSymlinkPath(destAssetsDir, 'リストア先assets');

  // P2-1: 元 DB が存在する場合は排他ロック取得可否を確認し、他プロセスの稼働中上書きを阻止
  const walPath = `${destDbPath}-wal`;
  const shmPath = `${destDbPath}-shm`;
  if (fs.existsSync(destDbPath)) {
    let exclProbe = null;
    try {
      exclProbe = new DatabaseSync(destDbPath);
      exclProbe.exec('PRAGMA busy_timeout = 300;');
      exclProbe.exec('BEGIN EXCLUSIVE; ROLLBACK;');
    } catch (lockErr) {
      throw new Error(
        `リストア先DBが他プロセスに使用中のため排他取得できません。サービスを停止してから再試行してください: ${lockErr?.message || 'BUSY'}`
      );
    } finally {
      if (exclProbe) {
        exclProbe.close();
      }
    }
  }

  const uniqueSuffix = `${Date.now()}-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  const tempDbPath = path.join(dbParentDir, `.restore-db-${uniqueSuffix}.db`);
  const prevDbPath = path.join(dbParentDir, `.restore-prev-db-${uniqueSuffix}.db`);
  const prevWalPath = path.join(dbParentDir, `.restore-prev-wal-${uniqueSuffix}.db-wal`);
  const prevShmPath = path.join(dbParentDir, `.restore-prev-shm-${uniqueSuffix}.db-shm`);
  const stagingAssetsDir = path.join(assetsParentDir, `.restore-assets-${uniqueSuffix}`);
  const prevAssetsDir = path.join(assetsParentDir, `.restore-prev-assets-${uniqueSuffix}`);

  let dbSwapped = false;
  let hadPrevDb = false;
  let hadPrevWal = false;
  let hadPrevShm = false;
  let assetsSwapped = false;
  let hadPrevAssets = false;
  let restoreCommitted = false;

  const beforeCommitCleanupHook =
    typeof options.beforeCommitCleanupHook === 'function' ? options.beforeCommitCleanupHook : null;
  const cleanupRemoveFn =
    typeof options.cleanupRemoveFn === 'function' ? options.cleanupRemoveFn : null;

  let auditedDb = null;
  let gcResult = { deletedCount: 0 };
  let replayedSoftDeletedPosts = 0;
  let replayedPurgedPosts = 0;
  let replayedPurgedThreads = 0;
  let replayedDetachedMedia = 0;
  const replayedAssetSet = new Set();

  try {
    fs.copyFileSync(verified.dbPath, tempDbPath);
    if (process.platform !== 'win32') {
      fs.chmodSync(tempDbPath, 0o600);
    }

    ensureSecureDir(stagingAssetsDir, 0o700);
    const stagingStorage = createLocalStorageAdapter({
      rootDir: stagingAssetsDir,
      envName: expectedMediaEnv,
    });
    const bundleStorage = createLocalStorageAdapter({
      rootDir: path.join(verified.bundleDir, 'assets'),
      envName: manifest.media_env,
    });
    for (const item of manifest.assets) {
      const buf = bundleStorage.readBuffer(item.object_key);
      if (!buf || buf.length !== item.byte_size || sha256Buffer(buf) !== item.sha256) {
        throw new Error(`リストア展開中の画像検証に失敗しました: ${item.object_key}`);
      }
      stagingStorage.putBuffer(item.object_key, buf);
    }

    // P2-1: 元 DB + WAL + SHM の 3 点を削除せず一時退避する（失敗時の完全原状回復用）
    hadPrevDb = fs.existsSync(destDbPath);
    if (hadPrevDb) {
      fs.renameSync(destDbPath, prevDbPath);
    }
    hadPrevWal = fs.existsSync(walPath);
    if (hadPrevWal) {
      fs.renameSync(walPath, prevWalPath);
    }
    hadPrevShm = fs.existsSync(shmPath);
    if (hadPrevShm) {
      fs.renameSync(shmPath, prevShmPath);
    }

    fs.renameSync(tempDbPath, destDbPath);
    dbSwapped = true;

    hadPrevAssets = fs.existsSync(destAssetsDir);
    if (hadPrevAssets) {
      fs.renameSync(destAssetsDir, prevAssetsDir);
    }
    fs.renameSync(stagingAssetsDir, destAssetsDir);
    assetsSwapped = true;

    // リストア後処理: 全セッション無効化 + 未確定破棄 + P1-1 全削除リプレイ + GC
    const restoredStorage = createLocalStorageAdapter({ rootDir: destAssetsDir, envName: expectedMediaEnv });
    const expectedSoftDeletedPostIds = new Set();
    const expectedPurgedPostIds = new Set();
    const expectedPurgedThreadIds = new Set();

    const db = createBoardDb({ dbPath: destDbPath });
    try {
      db.clearAllSessions();
      db.reconcileOrphanedDeletedPostMedia(restoreNowIso);

      // バックアップ時点の未確定画像(processing/pending)はファイル未同封のため一律破棄
      for (const uncommittedId of verified.uncommittedAssetIds || []) {
        db.forceDetachAndMarkMediaDeleting(
          uncommittedId,
          'RESTORE_UNCOMMITTED_PURGE',
          restoreNowIso
        );
      }

      for (const entry of replayEntries) {
        const repRes = db.replayDeleteJournalEntry(entry, restoreNowIso);
        replayedSoftDeletedPosts += repRes.softDeletedPosts;
        replayedPurgedPosts += repRes.purgedPosts;
        replayedPurgedThreads += repRes.purgedThreads;
        replayedDetachedMedia += repRes.detachedMediaCount;

        for (const aid of entry.assets || []) {
          replayedAssetSet.add(aid);
        }
        const entryPostIds = entry.post_ids || [];
        if (
          entry.action === 'admin_delete_post' ||
          entry.action === 'cli_delete' ||
          entry.action === 'startup_reconcile' ||
          entry.action === 'cli_reconcile'
        ) {
          for (const pid of entryPostIds) {
            expectedSoftDeletedPostIds.add(pid);
          }
        } else if (entry.action === 'cli_purge_tree') {
          for (const pid of entryPostIds) {
            expectedPurgedPostIds.add(pid);
          }
        } else if (entry.action === 'admin_purge_thread' || entry.action === 'cli_purge_thread') {
          if (entry.thread_id !== null && entry.thread_id !== undefined) {
            expectedPurgedThreadIds.add(Number(entry.thread_id));
          }
          for (const pid of entryPostIds) {
            expectedPurgedPostIds.add(pid);
          }
        }
      }

      gcResult = runMediaGc({ db, storage: restoredStorage, nowIso: restoreNowIso });
    } finally {
      db.close();
    }

    if (beforeCommitCleanupHook) {
      beforeCommitCleanupHook({ destDbPath, destAssetsDir, restoreNowIso });
    }

    // 最終自己監査（P1-1 再公開ゼロ + broken ref=0 + 全 attached 画像 SHA-256 一致）
    auditedDb = inspectDatabaseSchemaAndHealth(destDbPath, {
      expectedSchemaVersion: EXPECTED_SCHEMA_V5,
    });
    const auditProbe = new DatabaseSync(destDbPath, { readOnly: true });
    try {
      const checkSoftStmt = auditProbe.prepare('SELECT id, is_deleted, is_pinned FROM posts WHERE id = ?');
      for (const pid of expectedSoftDeletedPostIds) {
        const row = checkSoftStmt.get(pid);
        if (row && (Number(row.is_deleted) !== 1 || Number(row.is_pinned) !== 0)) {
          throw new Error(`リストア後自己監査: 削除済み投稿 #${pid} が再公開状態です。`);
        }
      }
      const checkPurgedPostStmt = auditProbe.prepare('SELECT id FROM posts WHERE id = ?');
      for (const pid of expectedPurgedPostIds) {
        if (checkPurgedPostStmt.get(pid)) {
          throw new Error(`リストア後自己監査: 物理削除済み投稿 #${pid} が残存しています。`);
        }
      }
      const checkPurgedThreadStmt = auditProbe.prepare('SELECT id FROM threads WHERE id = ?');
      for (const tid of expectedPurgedThreadIds) {
        if (checkPurgedThreadStmt.get(tid)) {
          throw new Error(`リストア後自己監査: 物理削除済みスレッド #${tid} が残存しています。`);
        }
      }
    } finally {
      auditProbe.close();
    }

    for (const attached of auditedDb.attachedVariants) {
      if (replayedAssetSet.has(attached.asset_id)) {
        throw new Error(`削除ジャーナル対象アセットがリストア後に再公開状態です: ${attached.asset_id}`);
      }
      const buf = restoredStorage.readBuffer(attached.object_key);
      if (!buf) {
        throw new Error(`リストア後自己監査: 配信中画像ファイルが欠損しています: ${attached.object_key}`);
      }
      if (buf.length !== attached.byte_size || sha256Buffer(buf) !== attached.sha256) {
        throw new Error(`リストア後自己監査: 配信中画像 SHA-256 が一致しません: ${attached.object_key}`);
      }
    }

    // 確定点（P1-3）: この行を超えたらロールバックパスには二度と入らない
    restoreCommitted = true;
  } catch (err) {
    if (!restoreCommitted) {
      // 原子的ロールバック（DB + WAL + SHM の 3 点を完全に復元する）
      try {
        if (assetsSwapped && fs.existsSync(destAssetsDir)) {
          removeDirWithRetry(destAssetsDir);
        }
        if (hadPrevAssets && !fs.existsSync(destAssetsDir) && fs.existsSync(prevAssetsDir)) {
          fs.renameSync(prevAssetsDir, destAssetsDir);
        }
      } catch {
        // rollback best-effort
      }
      try {
        if (dbSwapped) {
          for (const candidate of [destDbPath, walPath, shmPath]) {
            if (fs.existsSync(candidate)) {
              fs.rmSync(candidate, { force: true });
            }
          }
        }
        if (hadPrevDb && !fs.existsSync(destDbPath) && fs.existsSync(prevDbPath)) {
          fs.renameSync(prevDbPath, destDbPath);
        }
        if (hadPrevWal && !fs.existsSync(walPath) && fs.existsSync(prevWalPath)) {
          fs.renameSync(prevWalPath, walPath);
        }
        if (hadPrevShm && !fs.existsSync(shmPath) && fs.existsSync(prevShmPath)) {
          fs.renameSync(prevShmPath, shmPath);
        }
      } catch {
        // rollback best-effort
      }
    }
    if (fs.existsSync(tempDbPath)) {
      fs.rmSync(tempDbPath, { force: true });
    }
    if (fs.existsSync(stagingAssetsDir)) {
      removeDirWithRetry(stagingAssetsDir);
    }
    throw err;
  }

  // 確定後cleanup（失敗しても復元済みDB・画像には触れず、未削除リストを永続化する: P1-3）
  const pendingManifestPath = path.join(dbParentDir, RESTORE_PENDING_CLEANUP_FILENAME);
  const cleanupTargets = [];
  if (hadPrevDb) cleanupTargets.push({ path: prevDbPath, kind: 'prev_db' });
  if (hadPrevWal) cleanupTargets.push({ path: prevWalPath, kind: 'prev_wal' });
  if (hadPrevShm) cleanupTargets.push({ path: prevShmPath, kind: 'prev_shm' });
  if (hadPrevAssets) cleanupTargets.push({ path: prevAssetsDir, kind: 'prev_assets' });

  const cleanupPending = [];
  for (const target of cleanupTargets) {
    try {
      if (cleanupRemoveFn) {
        cleanupRemoveFn(target.path, target.kind);
      } else if (target.kind === 'prev_assets') {
        removeDirWithRetry(target.path);
      } else if (fs.existsSync(target.path)) {
        fs.rmSync(target.path, { force: true });
      }
    } catch (cleanupErr) {
      const errMsg = String(cleanupErr?.message || cleanupErr || 'CLEANUP_FAILED').slice(0, 300);
      cleanupPending.push({
        path: target.path,
        kind: target.kind,
        failed_at: restoreNowIso,
        error: errMsg,
      });
      console.warn(
        `[BACKUP] [RESTORE_CLEANUP_PENDING] リストアは確定しましたが旧退避(${target.kind})の削除に失敗しました: ${target.path} (${errMsg})`
      );
    }
  }

  let savedPendingManifestPath = null;
  if (cleanupPending.length > 0) {
    try {
      let existingItems = [];
      const existingStat = assertNotSymlinkPath(pendingManifestPath, RESTORE_PENDING_CLEANUP_FILENAME);
      if (existingStat && existingStat.isFile()) {
        try {
          const parsed = JSON.parse(fs.readFileSync(pendingManifestPath, 'utf8'));
          if (Array.isArray(parsed?.pending)) {
            existingItems = parsed.pending;
          }
        } catch {
          existingItems = [];
        }
      }
      const mergedByPath = new Map();
      for (const item of [...existingItems, ...cleanupPending]) {
        if (item && typeof item.path === 'string') {
          mergedByPath.set(item.path, item);
        }
      }
      writeFileAtomicSecure(
        pendingManifestPath,
        `${JSON.stringify({ updated_at: restoreNowIso, pending: Array.from(mergedByPath.values()) }, null, 2)}\n`,
        0o600
      );
      savedPendingManifestPath = pendingManifestPath;
    } catch (manifestErr) {
      console.warn(
        `[BACKUP] [RESTORE_CLEANUP_PENDING] 未削除リストファイル(${pendingManifestPath})の保存に失敗しました: ${manifestErr?.message || manifestErr}`
      );
    }
  }

  return {
    success: true,
    isolatedRestore: isIsolatedRestore,
    mediaEnv: expectedMediaEnv,
    restoredFrom: verified.bundleDir,
    destDbPath,
    destAssetsDir,
    manifestCreatedAt: manifest.created_at,
    journalEntriesReplayed: replayEntries.length,
    replayedAssetsCount: replayedAssetSet.size,
    replayedDetachedCount: replayedDetachedMedia,
    replayedSoftDeletedPosts,
    replayedPurgedPosts,
    replayedPurgedThreads,
    gcDeletedCount: gcResult.deletedCount,
    remainingAttachedVariants: auditedDb.attachedVariants.length,
    cleanupPending,
    cleanupPendingManifestPath: savedPendingManifestPath,
  };
}

/**
 * リストア確定後に削除失敗して残存した旧退避ファイル群（.restore-prev-*）を安全に再削除する。
 * P2-4: 実行前に全要素の種別・接頭辞・対象環境ディレクトリ配下一致・実体種別を検証し、
 * 1 件でも環境外や不整合があれば一切削除せず拒否する。
 */
function cleanupPendingRestoreArtifacts({
  dbPath = process.env.DB_PATH || './data/board.db',
  assetsDir = undefined,
  removeFn = null,
} = {}) {
  const destDbPath = resolveProjectDbPath(dbPath);
  if (destDbPath === ':memory:') {
    throw new Error('インメモリDBには対応していません。');
  }
  const dbParentDir = path.dirname(destDbPath);
  const rawAssetsDir =
    assetsDir !== undefined && assetsDir !== null && String(assetsDir).trim() !== ''
      ? assetsDir
      : process.env.ASSETS_DIR && process.env.ASSETS_DIR.trim() !== ''
        ? process.env.ASSETS_DIR
        : path.join(dbParentDir, 'assets');
  const destAssetsDir = resolveAssetsDir(rawAssetsDir);
  const assetsParentDir = path.dirname(destAssetsDir);

  assertNotSymlinkPath(dbParentDir, 'DB親ディレクトリ');
  assertNotSymlinkPath(assetsParentDir, 'アセット親ディレクトリ');
  const expectedDbParentCanonical = resolveCanonicalPathForCompare(dbParentDir);
  const expectedAssetsParentCanonical = resolveCanonicalPathForCompare(assetsParentDir);

  const pendingManifestPath = path.join(dbParentDir, RESTORE_PENDING_CLEANUP_FILENAME);
  const manifestStat = assertNotSymlinkPath(pendingManifestPath, RESTORE_PENDING_CLEANUP_FILENAME);
  if (!manifestStat) {
    return {
      foundManifest: false,
      manifestPath: pendingManifestPath,
      removedCount: 0,
      remainingCount: 0,
      remaining: [],
      manifestRemoved: false,
    };
  }
  if (!manifestStat.isFile()) {
    throw new Error(`${RESTORE_PENDING_CLEANUP_FILENAME} が通常ファイルではありません: ${pendingManifestPath}`);
  }

  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(pendingManifestPath, 'utf8'));
  } catch {
    throw new Error(`${RESTORE_PENDING_CLEANUP_FILENAME} の JSON パースに失敗しました。`);
  }
  if (!parsed || !Array.isArray(parsed.pending)) {
    throw new Error(`${RESTORE_PENDING_CLEANUP_FILENAME} の pending 配列が不正です。`);
  }

  // Phase 1: 1 件も削除する前に全要素の許可種別・接頭辞・環境内親ディレクトリ・ファイル種別を厳格検証
  const validatedTargets = [];
  for (const item of parsed.pending) {
    if (!item || typeof item.path !== 'string' || !item.path.trim()) {
      throw new Error(`${RESTORE_PENDING_CLEANUP_FILENAME} に不正なパス要素が含まれています。`);
    }
    const kind = typeof item.kind === 'string' ? item.kind.trim() : '';
    const rule = Object.prototype.hasOwnProperty.call(RESTORE_CLEANUP_KIND_RULES, kind)
      ? RESTORE_CLEANUP_KIND_RULES[kind]
      : null;
    if (!rule) {
      throw new Error(`${RESTORE_PENDING_CLEANUP_FILENAME} に許可されていない kind が含まれています: ${String(item.kind)}`);
    }

    const targetPath = path.resolve(item.path.trim());
    const baseName = path.basename(targetPath);
    if (!baseName.startsWith(rule.prefix)) {
      throw new Error(
        `安全ガード: kind=${kind} に対して許可された接頭辞 (${rule.prefix}*) と一致しません: ${targetPath}`
      );
    }

    const itemParentDir = path.dirname(targetPath);
    const itemParentStat = assertNotSymlinkPath(itemParentDir, `退避項目 (${kind}) の親ディレクトリ`);
    if (itemParentStat && !itemParentStat.isDirectory()) {
      throw new Error(`退避項目 (${kind}) の親パスがディレクトリではありません: ${itemParentDir}`);
    }
    const expectedParent =
      rule.area === 'db' ? expectedDbParentCanonical : expectedAssetsParentCanonical;
    const actualParent = resolveCanonicalPathForCompare(itemParentDir);
    if (actualParent !== expectedParent) {
      throw new Error(
        `安全ガード: 対象環境の退避先配下外のパス削除を拒否しました (kind=${kind}, path=${targetPath})`
      );
    }

    const st = assertNotSymlinkPath(targetPath, kind);
    if (st) {
      if (rule.expectDir && !st.isDirectory()) {
        throw new Error(`安全ガード: kind=${kind} の実体がディレクトリではありません: ${targetPath}`);
      }
      if (!rule.expectDir && !st.isFile()) {
        throw new Error(`安全ガード: kind=${kind} の実体が通常ファイルではありません: ${targetPath}`);
      }
    }

    validatedTargets.push({
      item: { ...item, kind },
      targetPath,
      stat: st,
    });
  }

  // Phase 2: 全件検証完了後にのみ削除を実行
  const customRemoveFn = typeof removeFn === 'function' ? removeFn : null;
  const nowIso = new Date().toISOString();
  let removedCount = 0;
  const remaining = [];

  for (const validated of validatedTargets) {
    const { item, targetPath, stat } = validated;
    if (!stat) {
      removedCount += 1;
      continue;
    }
    try {
      if (customRemoveFn) {
        customRemoveFn(targetPath, item.kind);
      } else if (stat.isDirectory()) {
        removeDirWithRetry(targetPath);
      } else {
        fs.rmSync(targetPath, { force: true });
      }
      removedCount += 1;
    } catch (cleanupErr) {
      remaining.push({
        ...item,
        last_retry_at: nowIso,
        error: String(cleanupErr?.message || cleanupErr || 'CLEANUP_RETRY_FAILED').slice(0, 300),
      });
    }
  }

  if (remaining.length === 0) {
    fs.rmSync(pendingManifestPath, { force: true });
    return {
      foundManifest: true,
      manifestPath: pendingManifestPath,
      removedCount,
      remainingCount: 0,
      remaining: [],
      manifestRemoved: true,
    };
  }

  writeFileAtomicSecure(
    pendingManifestPath,
    `${JSON.stringify({ updated_at: nowIso, pending: remaining }, null, 2)}\n`,
    0o600
  );
  return {
    foundManifest: true,
    manifestPath: pendingManifestPath,
    removedCount,
    remainingCount: remaining.length,
    remaining,
    manifestRemoved: false,
  };
}

function detectLiveSchemaVersion(rawSrcPath = process.env.DB_PATH || './data/board.db') {
  const srcPath = resolveProjectDbPath(rawSrcPath);
  if (srcPath === ':memory:' || !fs.existsSync(srcPath)) {
    return 0;
  }
  const probe = new DatabaseSync(srcPath, { readOnly: true });
  try {
    return Number(probe.prepare('PRAGMA user_version').get()?.user_version ?? 0);
  } finally {
    probe.close();
  }
}

function parseCliFlagValue(args, flagName) {
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === flagName) {
      const val = args[i + 1];
      if (!val || val.startsWith('-')) {
        throw new Error(`${flagName} の後に値を指定してください。`);
      }
      return val;
    }
    if (args[i].startsWith(`${flagName}=`)) {
      return args[i].slice(`${flagName}=`.length);
    }
  }
  return undefined;
}

// スクリプト単体実行時のエントリーポイント
function main() {
  const args = process.argv.slice(2);
  const subcommand = args[0] || 'auto';

  try {
    if (subcommand === 'verify') {
      const expectedEnv = parseCliFlagValue(args, '--expected-env') || process.env.MEDIA_ENV || undefined;
      const targetArg = args[1] && !args[1].startsWith('-') ? args[1] : resolveBackupBundleDir();
      const res = verifyIntegratedBackupBundle(targetArg, {
        ...(expectedEnv ? { expectedMediaEnv: expectedEnv } : {}),
      });
      console.log(
        `[BACKUP] [VERIFY-OK] bundle=${res.bundleDir} env=${res.manifest.media_env} schema=${res.manifest.schema_version} createdAt=${res.manifest.created_at} assets=${res.manifest.assets.length} journalEntries=${res.manifest.journal.entries_count}`
      );
      return;
    }

    if (subcommand === 'restore') {
      const target = args[1];
      if (!target || target.startsWith('-')) {
        console.error(
          '使い方: MEDIA_ENV=<prod|test|dev> node src/backup.js restore <bundleDir> --force [--expected-env <env>] [--journal <path>] [--mirror-journal <path>] [--expected-journal-seq <N> --expected-journal-hash <64hex>] [--isolated-dir <dir> --allow-incomplete-journal]'
        );
        process.exitCode = 1;
        return;
      }
      if (!args.includes('--force')) {
        console.error('[BACKUP] エラー: 本コマンドは対象DB・画像を上書きします。実行するには --force を付与してください。');
        process.exitCode = 1;
        return;
      }
      const expectedEnv = parseCliFlagValue(args, '--expected-env') || process.env.MEDIA_ENV;
      const journalFlag = parseCliFlagValue(args, '--journal');
      const mirrorJournalFlag = parseCliFlagValue(args, '--mirror-journal');
      const expectedJournalSeqFlag = parseCliFlagValue(args, '--expected-journal-seq');
      const expectedJournalHashFlag = parseCliFlagValue(args, '--expected-journal-hash');
      const isolatedDir = parseCliFlagValue(args, '--isolated-dir');
      const allowIncomplete = args.includes('--allow-incomplete-journal');

      const res = restoreIntegratedBackup({
        bundleDir: target,
        expectedMediaEnv: expectedEnv,
        ...(journalFlag ? { journalPath: journalFlag } : {}),
        ...(mirrorJournalFlag ? { mirrorJournalPath: mirrorJournalFlag } : {}),
        ...(expectedJournalSeqFlag !== undefined ? { expectedJournalSeq: expectedJournalSeqFlag } : {}),
        ...(expectedJournalHashFlag !== undefined ? { expectedJournalHash: expectedJournalHashFlag } : {}),
        ...(isolatedDir ? { isolatedDir } : {}),
        allowIncompleteJournal: allowIncomplete,
      });
      console.log(
        `[BACKUP] [RESTORE-OK] env=${res.mediaEnv} isolated=${res.isolatedRestore} db=${res.destDbPath} assets=${res.destAssetsDir} manifestCreatedAt=${res.manifestCreatedAt} replayedEntries=${res.journalEntriesReplayed} softDeletedPosts=${res.replayedSoftDeletedPosts} purgedPosts=${res.replayedPurgedPosts} purgedThreads=${res.replayedPurgedThreads} replayedAssets=${res.replayedAssetsCount} gcDeleted=${res.gcDeletedCount} verifiedAttachedVariants=${res.remainingAttachedVariants} cleanupPending=${res.cleanupPending.length}`
      );
      if (res.cleanupPending.length > 0) {
        console.warn(
          `[BACKUP] [RESTORE_CLEANUP_PENDING] ${res.cleanupPending.length} 件の旧退避ファイルを後で清掃する必要があります。運用中に "node src/backup.js cleanup-restore" を実行してください。`
        );
      }
      console.log(
        '[BACKUP] [MANUAL-CHECK-REQUIRED] サービス再開前に、バンドル時点以降の人手対応操作（アカウント削除・仮パスワードリセット・ロール変更・権限変更・直近の監査ログ）を運用手順書に従い手動照合・再適用してください。'
      );
      return;
    }

    if (subcommand === 'cleanup-restore') {
      const dbFlag = parseCliFlagValue(args, '--db') || process.env.DB_PATH || './data/board.db';
      const assetsFlag = parseCliFlagValue(args, '--assets-dir');
      const res = cleanupPendingRestoreArtifacts({
        dbPath: dbFlag,
        ...(assetsFlag !== undefined ? { assetsDir: assetsFlag } : {}),
      });
      console.log(
        `[BACKUP] [CLEANUP-RESTORE-OK] foundManifest=${res.foundManifest} removed=${res.removedCount} remaining=${res.remainingCount} manifestRemoved=${res.manifestRemoved}`
      );
      if (res.remainingCount > 0) {
        console.error(
          `[BACKUP] [CLEANUP-RESTORE-INCOMPLETE] ${res.remainingCount} 件の退避ファイル削除が残存しています。権限やロックを確認後に再試行してください。`
        );
        process.exitCode = 1;
      }
      return;
    }

    if (subcommand === 'legacy') {
      const res = runBackup();
      console.log(
        `[BACKUP] [SUCCESS] SQLiteのオンラインバックアップが完了しました: ${res.destPath} (${res.sizeBytes} bytes)`
      );
      return;
    }

    const schemaVersion = subcommand === 'integrated' ? EXPECTED_SCHEMA_V5 : detectLiveSchemaVersion();
    if (schemaVersion >= EXPECTED_SCHEMA_V5) {
      const res = runIntegratedBackup();
      console.log(
        `[BACKUP] [SUCCESS] v5 統合バックアップが完了しました: ${res.bundleDir} (gen=${res.generationId}, env=${res.manifest.media_env}, db=${res.manifest.db.size_bytes} bytes, assets=${res.manifest.assets.length}, journalEntries=${res.manifest.journal.entries_count})`
      );
      return;
    }

    const res = runBackup();
    console.log(
      `[BACKUP] [SUCCESS] SQLiteのオンラインバックアップが完了しました: ${res.destPath} (${res.sizeBytes} bytes)`
    );
  } catch (err) {
    console.error(`[BACKUP] [ERROR] バックアップ／復元処理が失敗しました: ${err.message}`);
    process.exitCode = 1;
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  BUNDLE_FORMAT_V5,
  BACKUP_POINTER_FORMAT_V1,
  BACKUP_ENV_FORMAT_V1,
  BACKUP_ENV_FILENAME,
  BACKUP_OUTPUT_LOCK_FILENAME,
  RESTORE_PENDING_CLEANUP_FILENAME,
  BackupOutputLockBusyError,
  EXPECTED_SCHEMA_V5,
  hashFileSha256,
  resolveBackupBundleDir,
  resolveLatestBackupBundleDir,
  recoverLatestValidGeneration,
  runBackup,
  verifyIntegratedBackupBundle,
  runIntegratedBackup,
  restoreIntegratedBackup,
  cleanupPendingRestoreArtifacts,
};
