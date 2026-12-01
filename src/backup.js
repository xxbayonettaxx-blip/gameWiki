// ---------------------------------------------------------------------------
// 安全なオンライン・バックアップ & リストア実行モジュール (v2-v4 互換 + v5 統合バンドル)
// ---------------------------------------------------------------------------
// 目的:
//   - SQLite 本番DBを VACUUM INTO により一貫性を保った状態でオンライン複製する。
//   - schema_version >= 5 の環境では DB + 配信中画像(assets) + 削除ジャーナル + SHA-256
//     マニフェストを統合バンドル（backups/latest）としてステージング検証後に原子的に切り替える。
//   - v5 リストア時は fail-closed でマニフェスト・全ファイル SHA-256 を検証したうえで、
//     DB・画像展開、全セッション無効化、DB外削除ジャーナルのリプレイ、最終自己監査を行う。
// セキュリティ・可用性設計:
//   - manifest.json / エラー出力に投稿本文・ユーザー名・秘密値・ホスト情報を含めない。
//   - バックアップ中は storage の .backup.lock を取得し、GC との削除競合を排他制御する。
//   - v4 以下の環境（ロールバック時等）では従来通りの runBackup() のみ実行し backups/latest を上書きしない。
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
const { createMediaDeleteJournal, resolveDeleteJournalPath } = require('./media_journal');
const { validateMediaAssetId } = require('./validators');

const BUNDLE_FORMAT_V5 = 'basic_board_backup_v5';
const EXPECTED_SCHEMA_V5 = 5;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const ISO_UTC_MS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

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

function removeDirWithRetry(dirPath) {
  if (!dirPath || !fs.existsSync(dirPath)) {
    return;
  }
  fs.rmSync(dirPath, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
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
      return { schemaVersion, counts: baseCounts, attachedVariants: [] };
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

    return {
      schemaVersion,
      counts: {
        ...baseCounts,
        attached_assets: attachedAssetsCount,
        attached_variants: attachedVariants.length,
      },
      attachedVariants,
      uncommittedAssetIds,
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
  const mediaEnv = String(rawManifest.media_env || '').trim();
  if (!mediaEnv) {
    throw new Error('manifest.media_env が空です。');
  }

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
 *
 * @param {object} [options]
 * @param {string} [options.srcPath]
 * @param {string} [options.destPath]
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
 * v5 統合バックアップバンドルの完全検証（fail-closed）
 * - マニフェスト構造・DB quick_check/FK/参照整合性・DB/画像の全 SHA-256・余剰ファイル不在を検証する。
 *
 * @param {string} bundleDir
 * @param {object} [options]
 * @param {string} [options.expectedMediaEnv]
 */
function verifyIntegratedBackupBundle(bundleDir, options = {}) {
  const resolvedBundleDir = path.resolve(bundleDir);
  const rootStat = assertNotSymlinkPath(resolvedBundleDir, 'バックアップバンドル');
  if (!rootStat || !rootStat.isDirectory()) {
    throw new Error(`バックアップバンドルディレクトリが存在しません: ${resolvedBundleDir}`);
  }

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

  if (options.expectedMediaEnv && manifest.media_env !== options.expectedMediaEnv) {
    throw new Error(
      `manifest.media_env が一致しません (期待: ${options.expectedMediaEnv}, 実際: ${manifest.media_env})`
    );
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

  // 削除ジャーナル同封分の整合検証
  const bundleJournalPath = path.join(resolvedBundleDir, 'audit', 'media_delete_journal.jsonl');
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
    const parsedEntries = createMediaDeleteJournal({ journalPath: bundleJournalPath }).readEntries();
    if (parsedEntries.length !== manifest.journal.entries_count) {
      throw new Error('バンドル内削除ジャーナルの行数が manifest と一致しません。');
    }
  } else if (fs.existsSync(bundleJournalPath)) {
    throw new Error('manifest.journal.included=false ですが削除ジャーナルファイルが存在します。');
  }

  return {
    valid: true,
    bundleDir: resolvedBundleDir,
    dbPath,
    manifestPath,
    manifest,
    uncommittedAssetIds: dbInfo.uncommittedAssetIds,
  };
}

/**
 * v5 統合バックアップ実行:
 *   1. assets/.backup.lock を取得し GC と排他
 *   2. 一時ステージング領域へ DB VACUUM INTO + attached 画像複製 + ジャーナル複製 + manifest.json 作成
 *   3. ステージング全量検証 (verifyIntegratedBackupBundle)
 *   4. 既存 latest -> previous 退避 → staging -> latest 原子的切替（失敗時は rollback）
 */
function runIntegratedBackup(options = {}) {
  const srcPath = resolveProjectDbPath(options.srcPath || process.env.DB_PATH || './data/board.db');
  const bundleBaseDir = resolveBackupBundleDir(
    options.bundleBaseDir || process.env.BACKUP_BUNDLE_DIR || './data/backups'
  );
  const assetsDir = resolveAssetsDir(options.assetsDir || process.env.ASSETS_DIR || './data/assets');
  const mediaEnv = String(options.mediaEnv || process.env.MEDIA_ENV || 'dev').trim();
  const journalPath = resolveDeleteJournalPath(
    options.journalPath || process.env.MEDIA_DELETE_JOURNAL_PATH || './data/audit/media_delete_journal.jsonl'
  );
  const backupCreatedAt = normalizeUtcIsoStrict(options.nowIso || new Date().toISOString());
  const beforePromoteHook = typeof options.beforePromoteHook === 'function' ? options.beforePromoteHook : null;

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

  ensureSecureDir(bundleBaseDir, 0o700);
  const latestDir = path.join(bundleBaseDir, 'latest');
  assertNotSymlinkPath(latestDir, 'latest バックアップディレクトリ');

  const uniqueSuffix = `${Date.now()}-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  const stagingDir = path.join(bundleBaseDir, `.staging-${uniqueSuffix}`);
  const previousDir = path.join(bundleBaseDir, `.previous-${uniqueSuffix}`);

  const liveStorage = createLocalStorageAdapter({ rootDir: assetsDir, envName: mediaEnv });
  const lockInfo = liveStorage.acquireBackupLock({ holder: 'integrated-backup' });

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

    // 2. スナップショットDBから attached 画像一覧・整合性を厳格抽出
    const snapInfo = inspectDatabaseSchemaAndHealth(stagingDbPath, {
      expectedSchemaVersion: EXPECTED_SCHEMA_V5,
    });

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

    // 3. 削除ジャーナルの検証・スナップショット時点のコピー同封
    const liveJournalStat = assertNotSymlinkPath(journalPath, '削除ジャーナル');
    let journalMeta = {
      included: false,
      filename: null,
      entries_count: 0,
      size_bytes: 0,
      sha256: null,
    };
    if (liveJournalStat) {
      if (!liveJournalStat.isFile()) {
        throw new Error(`削除ジャーナルパスが通常ファイルではありません: ${journalPath}`);
      }
      const entries = createMediaDeleteJournal({ journalPath }).readEntries();
      const stagingAuditDir = path.join(stagingDir, 'audit');
      ensureSecureDir(stagingAuditDir, 0o700);
      const stagingJournalPath = path.join(stagingAuditDir, 'media_delete_journal.jsonl');
      fs.copyFileSync(journalPath, stagingJournalPath);
      if (process.platform !== 'win32') {
        fs.chmodSync(stagingJournalPath, 0o600);
      }
      const stJStat = fs.statSync(stagingJournalPath);
      journalMeta = {
        included: true,
        filename: 'audit/media_delete_journal.jsonl',
        entries_count: entries.length,
        size_bytes: stJStat.size,
        sha256: hashFileSha256(stagingJournalPath),
      };
    }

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
    fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, {
      encoding: 'utf8',
      mode: 0o600,
    });
    if (process.platform !== 'win32') {
      fs.chmodSync(manifestPath, 0o600);
    }

    const verified = verifyIntegratedBackupBundle(stagingDir, { expectedMediaEnv: mediaEnv });
    if (beforePromoteHook) {
      beforePromoteHook({ stagingDir, latestDir, manifest: verified.manifest });
    }

    // 5. 原子的切替（既存 latest を previous へ退避し、staging を latest へ昇格）
    const hadPreviousLatest = fs.existsSync(latestDir);
    if (hadPreviousLatest) {
      fs.renameSync(latestDir, previousDir);
    }
    try {
      fs.renameSync(stagingDir, latestDir);
    } catch (promoteErr) {
      if (hadPreviousLatest && !fs.existsSync(latestDir) && fs.existsSync(previousDir)) {
        fs.renameSync(previousDir, latestDir);
      }
      throw promoteErr;
    }

    if (hadPreviousLatest && fs.existsSync(previousDir)) {
      removeDirWithRetry(previousDir);
    }

    return {
      success: true,
      mode: 'integrated_v5',
      bundleDir: latestDir,
      dbPath: path.join(latestDir, 'board_backup.db'),
      manifestPath: path.join(latestDir, 'manifest.json'),
      manifest: verified.manifest,
      lockInfo,
    };
  } catch (err) {
    removeDirWithRetry(stagingDir);
    throw err;
  } finally {
    liveStorage.releaseBackupLock();
  }
}

/**
 * v5 統合バックアップからの安全なリストア（fail-closed）:
 *   1. バンドルを全量検証（改ざん・欠損時は実データ無変更で即エラー終了）
 *   2. 追記専用削除ジャーナルから manifest.created_at 以降の削除記録を読み出す
 *   3. DB と画像領域を一時ステージ経由で原子的に展開し、旧 WAL/SHM を除去
 *   4. clearAllSessions() 実行＋ロールバック補正＋削除ジャーナル全件強制リプレイ＋即時GC
 *   5. 最終自己監査（broken ref=0・再公開=0・全 attached 画像 SHA-256 一致）
 */
function restoreIntegratedBackup(options = {}) {
  if (!options.bundleDir || typeof options.bundleDir !== 'string') {
    throw new Error('restoreIntegratedBackup には bundleDir が必須です。');
  }

  const verified = verifyIntegratedBackupBundle(options.bundleDir, {
    expectedMediaEnv: options.mediaEnv || undefined,
  });
  const manifest = verified.manifest;
  const mediaEnv = String(options.mediaEnv || manifest.media_env).trim();

  const destDbPath = resolveProjectDbPath(options.destDbPath || process.env.DB_PATH || './data/board.db');
  if (destDbPath === ':memory:') {
    throw new Error('インメモリDBへのリストアには対応していません。');
  }
  const destAssetsDir = resolveAssetsDir(
    options.destAssetsDir || process.env.ASSETS_DIR || './data/assets'
  );
  const journalPath = resolveDeleteJournalPath(
    options.journalPath || process.env.MEDIA_DELETE_JOURNAL_PATH || './data/audit/media_delete_journal.jsonl'
  );
  const restoreNowIso = normalizeUtcIsoStrict(options.nowIso || new Date().toISOString());

  // 稼働中バックアップロックが残っている場合は安全のためリストア拒否
  const preCheckStorage = createLocalStorageAdapter({ rootDir: destAssetsDir, envName: mediaEnv });
  if (preCheckStorage.isBackupLockActive()) {
    throw new Error('バックアップロック中のためリストアできません (.backup.lock が有効です)');
  }

  // DB外削除ジャーナルの読出・検証（既存ライブジャーナルを優先し、無ければバンドル同封分をシード）
  const liveJournal = createMediaDeleteJournal({ journalPath });
  const liveJournalStat = assertNotSymlinkPath(journalPath, '削除ジャーナル');
  if (!liveJournalStat && manifest.journal.included) {
    ensureSecureDir(path.dirname(journalPath), 0o700);
    fs.copyFileSync(
      path.join(verified.bundleDir, manifest.journal.filename),
      journalPath
    );
    if (process.platform !== 'win32') {
      fs.chmodSync(journalPath, 0o600);
    }
  }
  const replayEntries = liveJournal.readEntries({ sinceIso: manifest.created_at });
  const replayedAssetSet = new Set();
  for (const entry of replayEntries) {
    for (const assetId of entry.assets) {
      replayedAssetSet.add(assetId);
    }
  }

  // 一時ステージへ DB と画像群を展開
  const dbParentDir = path.dirname(destDbPath);
  const assetsParentDir = path.dirname(destAssetsDir);
  ensureSecureDir(dbParentDir, 0o700);
  ensureSecureDir(assetsParentDir, 0o700);
  assertNotSymlinkPath(destDbPath, 'リストア先DB');
  assertNotSymlinkPath(destAssetsDir, 'リストア先assets');

  const uniqueSuffix = `${Date.now()}-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  const tempDbPath = path.join(dbParentDir, `.restore-db-${uniqueSuffix}.db`);
  const prevDbPath = path.join(dbParentDir, `.restore-prev-db-${uniqueSuffix}.db`);
  const stagingAssetsDir = path.join(assetsParentDir, `.restore-assets-${uniqueSuffix}`);
  const prevAssetsDir = path.join(assetsParentDir, `.restore-prev-assets-${uniqueSuffix}`);

  let dbSwapped = false;
  let hadPrevDb = false;
  let assetsSwapped = false;
  let hadPrevAssets = false;

  try {
    fs.copyFileSync(verified.dbPath, tempDbPath);
    if (process.platform !== 'win32') {
      fs.chmodSync(tempDbPath, 0o600);
    }

    ensureSecureDir(stagingAssetsDir, 0o700);
    const stagingStorage = createLocalStorageAdapter({
      rootDir: stagingAssetsDir,
      envName: mediaEnv,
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

    // 古い DB / WAL / SHM との原子的差し替え
    hadPrevDb = fs.existsSync(destDbPath);
    if (hadPrevDb) {
      fs.renameSync(destDbPath, prevDbPath);
    }
    for (const sidecar of [`${destDbPath}-wal`, `${destDbPath}-shm`]) {
      if (fs.existsSync(sidecar)) {
        fs.rmSync(sidecar, { force: true });
      }
    }
    fs.renameSync(tempDbPath, destDbPath);
    dbSwapped = true;

    hadPrevAssets = fs.existsSync(destAssetsDir);
    if (hadPrevAssets) {
      fs.renameSync(destAssetsDir, prevAssetsDir);
    }
    fs.renameSync(stagingAssetsDir, destAssetsDir);
    assetsSwapped = true;

    // リストア後処理: 全セッション無効化 + 孤立補正 + 削除ジャーナルリプレイ + GC + 最終自己監査
    const restoredStorage = createLocalStorageAdapter({ rootDir: destAssetsDir, envName: mediaEnv });
    let gcResult;
    let replayedDetachedCount = 0;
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

      for (const assetId of replayedAssetSet) {
        const res = db.forceDetachAndMarkMediaDeleting(
          assetId,
          'RESTORE_JOURNAL_REPLAY',
          restoreNowIso
        );
        if (res.detachedPostLinks > 0 || res.markedDeleting) {
          replayedDetachedCount += 1;
        }
      }

      gcResult = runMediaGc({ db, storage: restoredStorage, nowIso: restoreNowIso });
    } finally {
      db.close();
    }

    // 最終自己監査（broken ref=0 / 再公開=0 / 全 attached 画像 SHA-256 一致）
    const auditedDb = inspectDatabaseSchemaAndHealth(destDbPath, {
      expectedSchemaVersion: EXPECTED_SCHEMA_V5,
    });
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

    if (hadPrevDb && fs.existsSync(prevDbPath)) {
      fs.rmSync(prevDbPath, { force: true });
    }
    if (hadPrevAssets && fs.existsSync(prevAssetsDir)) {
      removeDirWithRetry(prevAssetsDir);
    }

    return {
      success: true,
      restoredFrom: verified.bundleDir,
      destDbPath,
      destAssetsDir,
      manifestCreatedAt: manifest.created_at,
      journalEntriesReplayed: replayEntries.length,
      replayedAssetsCount: replayedAssetSet.size,
      replayedDetachedCount,
      gcDeletedCount: gcResult.deletedCount,
      remainingAttachedVariants: auditedDb.attachedVariants.length,
    };
  } catch (err) {
    // 原子的ロールバック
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
      if (dbSwapped && fs.existsSync(destDbPath)) {
        fs.rmSync(destDbPath, { force: true });
      }
      if (hadPrevDb && !fs.existsSync(destDbPath) && fs.existsSync(prevDbPath)) {
        fs.renameSync(prevDbPath, destDbPath);
      }
    } catch {
      // rollback best-effort
    }
    if (fs.existsSync(tempDbPath)) {
      fs.rmSync(tempDbPath, { force: true });
    }
    if (fs.existsSync(stagingAssetsDir)) {
      removeDirWithRetry(stagingAssetsDir);
    }
    throw err;
  }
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

// スクリプト単体実行時のエントリーポイント
function main() {
  const args = process.argv.slice(2);
  const subcommand = args[0] || 'auto';

  try {
    if (subcommand === 'verify') {
      const target = args[1] || path.join(resolveBackupBundleDir(), 'latest');
      const res = verifyIntegratedBackupBundle(target);
      console.log(
        `[BACKUP] [VERIFY-OK] bundle=${res.bundleDir} schema=${res.manifest.schema_version} createdAt=${res.manifest.created_at} assets=${res.manifest.assets.length} journalEntries=${res.manifest.journal.entries_count}`
      );
      return;
    }

    if (subcommand === 'restore') {
      const target = args[1];
      if (!target || target.startsWith('-')) {
        console.error('使い方: node src/backup.js restore <bundleDir> --force');
        process.exitCode = 1;
        return;
      }
      if (!args.includes('--force')) {
        console.error('[BACKUP] エラー: 本コマンドは本番DB・画像を上書きします。実行するには --force を付与してください。');
        process.exitCode = 1;
        return;
      }
      const res = restoreIntegratedBackup({ bundleDir: target });
      console.log(
        `[BACKUP] [RESTORE-OK] db=${res.destDbPath} assets=${res.destAssetsDir} manifestCreatedAt=${res.manifestCreatedAt} replayedEntries=${res.journalEntriesReplayed} replayedAssets=${res.replayedAssetsCount} gcDeleted=${res.gcDeletedCount} verifiedAttachedVariants=${res.remainingAttachedVariants}`
      );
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
        `[BACKUP] [SUCCESS] v5 統合バックアップが完了しました: ${res.bundleDir} (db=${res.manifest.db.size_bytes} bytes, assets=${res.manifest.assets.length}, journalEntries=${res.manifest.journal.entries_count})`
      );
      return;
    }

    const res = runBackup();
    console.log(
      `[BACKUP] [SUCCESS] SQLiteのオンラインバックアップが完了しました: ${res.destPath} (${res.sizeBytes} bytes)`
    );
  } catch (err) {
    console.error(`[BACKUP] [ERROR] バックアップ処理が失敗しました: ${err.message}`);
    process.exitCode = 1;
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  BUNDLE_FORMAT_V5,
  EXPECTED_SCHEMA_V5,
  hashFileSha256,
  resolveBackupBundleDir,
  runBackup,
  verifyIntegratedBackupBundle,
  runIntegratedBackup,
  restoreIntegratedBackup,
};
