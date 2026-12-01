'use strict';

/**
 * =====================================================================
 * src/storage.js
 * 役割：【保管庫】ローカル画像ストレージ操作・決定的キー規則・バックアップ排他ロック・容量計測
 * 方針：
 *   - 本番(/var/www/basic_board/data/assets)とテスト(/var/www/basic_board_test/data/assets)を
 *     設定注入で完全分離し、相互参照や誤削除を構造的に防ぐ。
 *   - すべてのキーを厳格検証し、シンボリックリンク・ジャンクション経由のルート脱出を拒否する。
 *   - 一体バックアップ中の物理削除（unlink）を抑止する排他ロック（.backup.lock）を提供する。
 * =====================================================================
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { validateMediaAssetId } = require('./validators');

const PROJECT_ROOT = path.resolve(__dirname, '..');
const SAFE_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const SAFE_ENV_RE = /^[a-z0-9_-]{1,16}$/;
const DEFAULT_BACKUP_LOCK_FILE = '.backup.lock';
const DEFAULT_BACKUP_LOCK_STALE_MS = 15 * 60 * 1000;

class BackupLockBusyError extends Error {
  constructor(message = 'バックアップ処理が実行中のためロックを取得できません。') {
    super(message);
    this.name = 'BackupLockBusyError';
    this.code = 'BACKUP_LOCK_BUSY';
  }
}

function enforcePosixMode(targetPath, mode) {
  if (process.platform !== 'win32') {
    fs.chmodSync(targetPath, mode);
  }
}

function enforcePosixDirTree(dirPath, rootDir, mode = 0o700) {
  if (process.platform === 'win32') {
    return;
  }
  const resolvedRoot = path.resolve(rootDir);
  let cur = path.resolve(dirPath);
  while (true) {
    const rel = path.relative(resolvedRoot, cur);
    if (!rel || rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
      break;
    }
    fs.chmodSync(cur, mode);
    const parent = path.dirname(cur);
    if (parent === cur) {
      break;
    }
    cur = parent;
  }
}

// ---------------------------------------------------------------------
// 1. ストレージルート解決＆決定的ストレージキー生成（F2回収漏えい防止）
// ---------------------------------------------------------------------
function resolveAssetsDir(rawAssetsDir = './data/assets') {
  if (typeof rawAssetsDir !== 'string' || rawAssetsDir.trim() === '') {
    throw new Error('ASSETS_DIR が空です。有効なディレクトリパスを指定してください。');
  }
  const trimmed = rawAssetsDir.trim();
  if (path.isAbsolute(trimmed)) {
    return path.normalize(trimmed);
  }
  return path.resolve(PROJECT_ROOT, trimmed);
}

function buildKeyPrefix({ envName = 'dev', kind = 'post', now = new Date() } = {}) {
  if (typeof envName !== 'string' || !SAFE_ENV_RE.test(envName)) {
    throw new Error(`envName の形式が不正です: ${envName}`);
  }
  if (typeof kind !== 'string' || !SAFE_SEGMENT_RE.test(kind)) {
    throw new Error(`kind の形式が不正です: ${kind}`);
  }
  const dateObj = now instanceof Date ? now : new Date(now);
  if (Number.isNaN(dateObj.getTime())) {
    throw new Error('keyPrefix 用の日時が不正です。');
  }
  const yyyy = dateObj.getUTCFullYear();
  const mm = String(dateObj.getUTCMonth() + 1).padStart(2, '0');
  return `${envName}/${kind}/${yyyy}${mm}`;
}

function buildObjectKey({ keyPrefix, assetId, variant, ext = 'webp' }) {
  const cleanPrefix = normalizeSafeObjectKey(keyPrefix);
  const cleanAssetId = validateMediaAssetId(assetId);
  if (typeof variant !== 'string' || !SAFE_SEGMENT_RE.test(variant)) {
    throw new Error(`variant の形式が不正です: ${variant}`);
  }
  if (typeof ext !== 'string' || !/^[a-z0-9]{1,8}$/.test(ext)) {
    throw new Error(`ext の形式が不正です: ${ext}`);
  }
  return `${cleanPrefix}/${cleanAssetId}/${variant}.${ext}`;
}

function buildDeterministicCandidateKeys({ keyPrefix, assetId, variants = ['sm', 'md'] }) {
  const keys = [];
  for (const variant of variants) {
    keys.push(buildObjectKey({ keyPrefix, assetId, variant, ext: 'webp' }));
    keys.push(buildObjectKey({ keyPrefix, assetId, variant, ext: 'tmp' }));
  }
  return keys;
}

// ---------------------------------------------------------------------
// 2. パス境界検査・シンボリックリンク／ジャンクション脱出遮断
// ---------------------------------------------------------------------
function normalizeSafeObjectKey(rawKey) {
  if (typeof rawKey !== 'string' || rawKey.trim() === '' || rawKey.includes('\0') || rawKey.includes('\\')) {
    throw new Error('ストレージキーに許可されない文字が含まれています。');
  }
  if (rawKey.startsWith('/') || rawKey.endsWith('/')) {
    throw new Error('ストレージキーの先頭・末尾にスラッシュは使えません。');
  }
  const segments = rawKey.split('/');
  if (segments.length === 0 || segments.length > 8) {
    throw new Error('ストレージキーの階層が不正です。');
  }
  for (const seg of segments) {
    if (!SAFE_SEGMENT_RE.test(seg) || seg === '.' || seg === '..') {
      throw new Error(`ストレージキーのセグメントが不正です: ${seg}`);
    }
  }
  return segments.join('/');
}

function assertPathInsideRoot(realRoot, targetPath) {
  const rel = path.relative(realRoot, targetPath);
  if (rel === '' || rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
    throw new Error('ストレージルート外のパスへのアクセスは禁止されています。');
  }
}

function assertNoSymlinkSegmentsFromRoot(resolvedRoot, targetPath) {
  const rel = path.relative(resolvedRoot, targetPath);
  if (rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
    throw new Error('ストレージルート外のパスへのアクセスは禁止されています。');
  }
  if (rel === '') {
    return;
  }
  let cursor = resolvedRoot;
  for (const seg of rel.split(path.sep)) {
    cursor = path.join(cursor, seg);
    if (!fs.existsSync(cursor)) {
      break;
    }
    const st = fs.lstatSync(cursor);
    if (st.isSymbolicLink()) {
      throw new Error(`シンボリックリンクまたはジャンクションは許可されていません: ${seg}`);
    }
  }
}

// ---------------------------------------------------------------------
// 3. ローカルストレージアダプタ生成ファクトリ
// ---------------------------------------------------------------------
function createLocalStorageAdapter(options = {}) {
  const {
    rootDir,
    envName = 'dev',
    lockFileName = DEFAULT_BACKUP_LOCK_FILE,
    lockStaleMs = DEFAULT_BACKUP_LOCK_STALE_MS,
  } = options;

  if (typeof rootDir !== 'string' || rootDir.trim() === '') {
    throw new Error('createLocalStorageAdapter には rootDir の明示指定が必須です。');
  }
  if (typeof envName !== 'string' || !SAFE_ENV_RE.test(envName)) {
    throw new Error(`ストレージの envName が不正です: ${envName}`);
  }

  const resolvedRootDir = path.resolve(rootDir.trim());
  fs.mkdirSync(resolvedRootDir, { recursive: true, mode: 0o700 });
  const rootStat = fs.lstatSync(resolvedRootDir);
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new Error('画像保存ルートディレクトリ自体をシンボリックリンクにすることはできません。');
  }
  enforcePosixMode(resolvedRootDir, 0o700);
  const realRootDir = fs.realpathSync(resolvedRootDir);
  const lockFilePath = path.join(resolvedRootDir, lockFileName);

  function resolveSafeAssetPath(objectKey) {
    const cleanKey = normalizeSafeObjectKey(objectKey);
    const segments = cleanKey.split('/');
    const targetPath = path.resolve(resolvedRootDir, ...segments);
    assertPathInsideRoot(resolvedRootDir, targetPath);
    assertNoSymlinkSegmentsFromRoot(resolvedRootDir, targetPath);
    const parentReal = fs.existsSync(path.dirname(targetPath))
      ? fs.realpathSync(path.dirname(targetPath))
      : null;
    if (parentReal) {
      const rel = path.relative(realRootDir, parentReal);
      if (rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
        throw new Error('シンボリックリンク経由でルート外に出るため拒否しました。');
      }
    }
    return targetPath;
  }

  function putBuffer(objectKey, buffer) {
    if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
      throw new Error('保存対象は空でない Buffer である必要があります。');
    }
    const targetPath = resolveSafeAssetPath(objectKey);
    const dirPath = path.dirname(targetPath);
    fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
    assertNoSymlinkSegmentsFromRoot(resolvedRootDir, dirPath);
    enforcePosixDirTree(dirPath, resolvedRootDir, 0o700);

    const tmpName = `.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    const tmpPath = path.join(dirPath, tmpName);
    const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');

    try {
      fs.writeFileSync(tmpPath, buffer, { mode: 0o600 });
      enforcePosixMode(tmpPath, 0o600);
      fs.renameSync(tmpPath, targetPath);
      return {
        objectKey: normalizeSafeObjectKey(objectKey),
        bytes: buffer.length,
        sha256,
      };
    } catch (err) {
      try {
        if (fs.existsSync(tmpPath)) {
          fs.unlinkSync(tmpPath);
        }
      } catch {
        // 一時ファイル片付け失敗は元のエラーを優先
      }
      throw err;
    }
  }

  function openSafeRegularFileFd(objectKey) {
    const targetPath = resolveSafeAssetPath(objectKey);
    const lstat = fs.lstatSync(targetPath);
    if (lstat.isSymbolicLink() || !lstat.isFile()) {
      throw new Error('通常ファイル以外は読み取れません。');
    }
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
    const fd = fs.openSync(targetPath, flags);
    try {
      const fstat = fs.fstatSync(fd);
      if (!fstat.isFile()) {
        throw new Error('通常ファイル以外は読み取れません。');
      }
      return { fd, size: Number(fstat.size), targetPath };
    } catch (err) {
      try {
        fs.closeSync(fd);
      } catch {
        // クローズ失敗は無視
      }
      throw err;
    }
  }

  function readBuffer(objectKey) {
    const { fd } = openSafeRegularFileFd(objectKey);
    try {
      const st = fs.fstatSync(fd);
      const buf = Buffer.allocUnsafe(st.size);
      let offset = 0;
      while (offset < st.size) {
        const read = fs.readSync(fd, buf, offset, st.size - offset, offset);
        if (read === 0) break;
        offset += read;
      }
      return offset === st.size ? buf : buf.subarray(0, offset);
    } finally {
      fs.closeSync(fd);
    }
  }

  function createReadStream(objectKey) {
    const { fd } = openSafeRegularFileFd(objectKey);
    return fs.createReadStream(null, { fd, autoClose: true });
  }

  function openReadStreamWithStat(objectKey) {
    const { fd, size } = openSafeRegularFileFd(objectKey);
    try {
      const stream = fs.createReadStream(null, { fd, autoClose: true });
      return { stream, bytes: size };
    } catch (err) {
      try {
        fs.closeSync(fd);
      } catch {
        // クローズ失敗は無視
      }
      throw err;
    }
  }

  function statObject(objectKey) {
    const targetPath = resolveSafeAssetPath(objectKey);
    const st = fs.lstatSync(targetPath);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new Error('通常ファイルではありません。');
    }
    return {
      bytes: Number(st.size),
      mtimeMs: Number(st.mtimeMs),
    };
  }

  // バックアップ排他ロック制御（GC/CLI との physical unlink 競合を抑止）
  function readLockMetadata() {
    const raw = fs.readFileSync(lockFilePath, 'utf8');
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : null;
  }

  function isBackupLockActive({ nowMs = Date.now() } = {}) {
    let st;
    try {
      st = fs.lstatSync(lockFilePath);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        return false;
      }
      throw err;
    }
    if (st.isSymbolicLink() || !st.isFile()) {
      return true;
    }
    try {
      const meta = readLockMetadata();
      const createdAtMs = Number(meta?.createdAtMs);
      if (Number.isFinite(createdAtMs)) {
        return nowMs - createdAtMs <= lockStaleMs;
      }
    } catch {
      // 読取不能な直後ロックは mtime で判定
    }
    return nowMs - Number(st.mtimeMs) <= lockStaleMs;
  }

  function acquireBackupLock({ holder = 'backup', nowMs = Date.now() } = {}) {
    const payload = JSON.stringify({
      pid: process.pid,
      holder: String(holder || 'backup'),
      createdAtMs: Number(nowMs),
      createdAtIso: new Date(nowMs).toISOString(),
    });

    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        const fd = fs.openSync(
          lockFilePath,
          fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL,
          0o600
        );
        try {
          fs.writeFileSync(fd, payload, 'utf8');
          if (process.platform !== 'win32' && typeof fs.fchmodSync === 'function') {
            fs.fchmodSync(fd, 0o600);
          }
        } finally {
          fs.closeSync(fd);
        }
        return { lockFilePath, holder, createdAtMs: Number(nowMs) };
      } catch (err) {
        if (err && err.code === 'EEXIST') {
          if (attempt === 0 && !isBackupLockActive({ nowMs })) {
            try {
              fs.unlinkSync(lockFilePath);
              continue;
            } catch {
              // 再競合時はロック中として扱う
            }
          }
          throw new BackupLockBusyError();
        }
        throw err;
      }
    }
    throw new BackupLockBusyError();
  }

  function releaseBackupLock() {
    try {
      fs.unlinkSync(lockFilePath);
      return true;
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        return false;
      }
      throw err;
    }
  }

  function deleteAssetFiles({
    keyPrefix,
    assetId,
    knownKeys = [],
    variants = ['sm', 'md'],
    respectBackupLock = true,
    nowMs = Date.now(),
  }) {
    if (respectBackupLock && isBackupLockActive({ nowMs })) {
      return {
        deleted: false,
        deferredByBackupLock: true,
        removedKeys: [],
      };
    }

    const cleanPrefix = normalizeSafeObjectKey(keyPrefix);
    const cleanAssetId = validateMediaAssetId(assetId);
    const keySet = new Set();

    for (const k of knownKeys || []) {
      if (typeof k === 'string' && k.trim() !== '') {
        keySet.add(normalizeSafeObjectKey(k));
      }
    }
    for (const candidate of buildDeterministicCandidateKeys({
      keyPrefix: cleanPrefix,
      assetId: cleanAssetId,
      variants,
    })) {
      keySet.add(candidate);
    }

    const removedKeys = [];
    for (const key of keySet) {
      const targetPath = resolveSafeAssetPath(key);
      try {
        const st = fs.lstatSync(targetPath);
        if (st.isSymbolicLink() || !st.isFile()) {
          throw new Error(`削除対象が通常ファイルではありません: ${key}`);
        }
        fs.unlinkSync(targetPath);
        removedKeys.push(key);
      } catch (err) {
        if (!err || err.code !== 'ENOENT') {
          throw err;
        }
      }
    }

    // アセット固有ディレクトリ内のクラッシュ残存 .tmp-* ファイルも回収し、空ならディレクトリを片付ける
    const assetDirKey = `${cleanPrefix}/${cleanAssetId}`;
    const assetDirPath = resolveSafeAssetPath(assetDirKey);
    try {
      const dirStat = fs.lstatSync(assetDirPath);
      if (!dirStat.isSymbolicLink() && dirStat.isDirectory()) {
        for (const entryName of fs.readdirSync(assetDirPath)) {
          if (entryName.startsWith('.tmp-')) {
            const tmpPath = path.join(assetDirPath, entryName);
            const tmpStat = fs.lstatSync(tmpPath);
            if (!tmpStat.isSymbolicLink() && tmpStat.isFile()) {
              fs.unlinkSync(tmpPath);
              removedKeys.push(`${assetDirKey}/${entryName}`);
            }
          }
        }
        if (fs.readdirSync(assetDirPath).length === 0) {
          fs.rmdirSync(assetDirPath);
        }
      }
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        throw err;
      }
    }

    return {
      deleted: true,
      deferredByBackupLock: false,
      removedKeys,
    };
  }

  function measureFreeDiskSpace() {
    let freeBytes = null;
    let totalDiskBytes = null;
    if (typeof fs.statfsSync === 'function') {
      const stats = fs.statfsSync(resolvedRootDir);
      freeBytes = Number(stats.bavail) * Number(stats.bsize);
      totalDiskBytes = Number(stats.blocks) * Number(stats.bsize);
    }
    return {
      rootDir: resolvedRootDir,
      envName,
      freeBytes,
      totalDiskBytes,
    };
  }

  function measureDiskHealth() {
    const space = measureFreeDiskSpace();
    let assetsDirBytes = 0;
    let tmpBytes = 0;
    let fileCount = 0;

    function walkDir(dirPath) {
      const entries = fs.readdirSync(dirPath, { withFileTypes: true });
      for (const entry of entries) {
        const fullPath = path.join(dirPath, entry.name);
        if (entry.name === lockFileName && dirPath === resolvedRootDir) {
          continue;
        }
        const st = fs.lstatSync(fullPath);
        if (st.isSymbolicLink()) {
          continue;
        }
        if (st.isDirectory()) {
          walkDir(fullPath);
        } else if (st.isFile()) {
          const size = Number(st.size);
          assetsDirBytes += size;
          fileCount += 1;
          if (entry.name.startsWith('.tmp-') || entry.name.endsWith('.tmp')) {
            tmpBytes += size;
          }
        }
      }
    }

    walkDir(resolvedRootDir);

    return {
      rootDir: space.rootDir,
      envName: space.envName,
      freeBytes: space.freeBytes,
      totalDiskBytes: space.totalDiskBytes,
      assetsDirBytes,
      tmpBytes,
      fileCount,
    };
  }

  return {
    rootDir: resolvedRootDir,
    realRootDir,
    envName,
    resolveSafeAssetPath,
    putBuffer,
    readBuffer,
    createReadStream,
    openReadStreamWithStat,
    statObject,
    isBackupLockActive,
    acquireBackupLock,
    releaseBackupLock,
    deleteAssetFiles,
    measureFreeDiskSpace,
    measureDiskHealth,
  };
}

module.exports = {
  PROJECT_ROOT,
  DEFAULT_BACKUP_LOCK_FILE,
  DEFAULT_BACKUP_LOCK_STALE_MS,
  BackupLockBusyError,
  resolveAssetsDir,
  buildKeyPrefix,
  buildObjectKey,
  buildDeterministicCandidateKeys,
  normalizeSafeObjectKey,
  createLocalStorageAdapter,
};
