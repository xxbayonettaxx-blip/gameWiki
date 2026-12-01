// ---------------------------------------------------------------------------
// DB外メディア削除ジャーナル（追記専用 JSONL / Restore 後再公開防止監査ログ）
// ---------------------------------------------------------------------------
// 目的:
//   - 管理削除・スレッド削除・CLI パージ等で画像アセットが切り離された事実を、
//     SQLite DB とは独立したファイル（data/audit/media_delete_journal.jsonl）へ記録する。
//   - 旧世代バックアップをリストアした際、バックアップ時点以降に削除された投稿や画像が
//     「再公開（復活）」される事故を防ぐため、リストア時に当ジャーナルをリプレイして強制切り離しする。
// セキュリティ設計:
//   - 投稿本文・ユーザー名・IPアドレス・認証情報は一切記録せず、ID とタイムスタンプのみを保持する。
//   - シンボリックリンク（O_NOFOLLOW / lstat）を拒否し、監査ディレクトリは 0700、ファイルは 0600 に固定する。
//   - 読み取り時は未知キーや不正 JSON に対して fail-closed（即エラー終了）で検査する。
// ---------------------------------------------------------------------------

'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { validateMediaAssetId } = require('./validators');

const PROJECT_ROOT = path.resolve(__dirname, '..');
const DEFAULT_DELETE_JOURNAL_PATH = path.join(PROJECT_ROOT, 'data', 'audit', 'media_delete_journal.jsonl');

const JOURNAL_SCHEMA_VERSION = 1;
const ALLOWED_JOURNAL_KEYS = new Set([
  'v',
  'deleted_at',
  'action',
  'thread_id',
  'post_ids',
  'assets',
]);

const ALLOWED_DELETE_ACTIONS = new Set([
  'admin_delete_post',
  'admin_purge_thread',
  'cli_delete',
  'cli_purge_tree',
  'cli_purge_thread',
  'cli_reconcile',
  'startup_reconcile',
]);

const ISO_UTC_MS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

function normalizeUtcIsoStrict(value) {
  if (typeof value !== 'string' || !value.trim()) {
    throw new Error('削除ジャーナルのタイムスタンプは空でない ISO 文字列である必要があります。');
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new Error('削除ジャーナルのタイムスタンプ形式が不正です。');
  }
  return date.toISOString();
}

function assertNotSymlink(targetPath, label) {
  let stat;
  try {
    stat = fs.lstatSync(targetPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return null;
    }
    throw err;
  }
  if (stat.isSymbolicLink()) {
    throw new Error(`${label} にシンボリックリンクは使用できません: ${targetPath}`);
  }
  return stat;
}

function ensureSecureAuditDirectory(filePath) {
  const dirPath = path.dirname(filePath);
  const parentDir = path.dirname(dirPath);
  // data ディレクトリおよび audit ディレクトリ自体がシンボリックリンクでないことを検査
  assertNotSymlink(parentDir, '監査親ディレクトリ');
  assertNotSymlink(dirPath, '監査ディレクトリ');

  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  const dirStat = assertNotSymlink(dirPath, '監査ディレクトリ');
  if (!dirStat || !dirStat.isDirectory()) {
    throw new Error(`監査ディレクトリがディレクトリではありません: ${dirPath}`);
  }
  if (process.platform !== 'win32') {
    fs.chmodSync(dirPath, 0o700);
  }
}

function validateAndNormalizeJournalEntry(rawInput) {
  if (!rawInput || typeof rawInput !== 'object' || Array.isArray(rawInput)) {
    throw new Error('削除ジャーナルエントリはオブジェクトである必要があります。');
  }

  const keys = Object.keys(rawInput);
  for (const key of keys) {
    if (!ALLOWED_JOURNAL_KEYS.has(key)) {
      throw new Error(`削除ジャーナルに許可されていないキーが含まれています: ${key}`);
    }
  }

  const version = rawInput.v === undefined ? JOURNAL_SCHEMA_VERSION : rawInput.v;
  if (version !== JOURNAL_SCHEMA_VERSION) {
    throw new Error(`サポートされていない削除ジャーナルバージョンです: ${String(version)}`);
  }

  const rawDeletedAt = rawInput.deleted_at !== undefined ? rawInput.deleted_at : rawInput.deletedAt;
  const deletedAt = normalizeUtcIsoStrict(rawDeletedAt);
  if (!ISO_UTC_MS_RE.test(deletedAt)) {
    throw new Error('削除ジャーナルの deleted_at が UTC ミリ秒形式ではありません。');
  }

  const action = String(rawInput.action || '').trim();
  if (!ALLOWED_DELETE_ACTIONS.has(action)) {
    throw new Error(`許可されていない削除ジャーナル action です: ${action || '(empty)'}`);
  }

  const rawThreadId = rawInput.thread_id !== undefined ? rawInput.thread_id : rawInput.threadId;
  let threadId = null;
  if (rawThreadId !== null && rawThreadId !== undefined) {
    if (!Number.isSafeInteger(rawThreadId) || rawThreadId <= 0) {
      throw new Error('削除ジャーナルの thread_id は正の整数または null である必要があります。');
    }
    threadId = rawThreadId;
  }

  const rawPostIds = rawInput.post_ids !== undefined ? rawInput.post_ids : rawInput.postIds;
  if (!Array.isArray(rawPostIds)) {
    throw new Error('削除ジャーナルの post_ids は配列である必要があります。');
  }
  const postIdSet = new Set();
  for (const pid of rawPostIds) {
    if (!Number.isSafeInteger(pid) || pid <= 0) {
      throw new Error('削除ジャーナルの post_ids 要素は正の整数である必要があります。');
    }
    postIdSet.add(pid);
  }
  const postIds = Array.from(postIdSet).sort((a, b) => a - b);

  if (!Array.isArray(rawInput.assets)) {
    throw new Error('削除ジャーナルの assets は配列である必要があります。');
  }
  const assetSet = new Set();
  for (const assetId of rawInput.assets) {
    assetSet.add(validateMediaAssetId(assetId));
  }
  const assets = Array.from(assetSet);

  return {
    v: JOURNAL_SCHEMA_VERSION,
    deleted_at: deletedAt,
    action,
    thread_id: threadId,
    post_ids: postIds,
    assets,
  };
}

/**
 * 削除ジャーナルファイルのパスを安全に解決する。
 * 相対パスはプロジェクトルート基準、空白・`:memory:` は拒否する。
 *
 * @param {string} [inputPath]
 * @returns {string}
 */
function resolveDeleteJournalPath(inputPath = DEFAULT_DELETE_JOURNAL_PATH) {
  if (typeof inputPath !== 'string') {
    throw new Error('MEDIA_DELETE_JOURNAL_PATH は文字列である必要があります。');
  }
  const trimmed = inputPath.trim();
  if (!trimmed) {
    throw new Error('MEDIA_DELETE_JOURNAL_PATH が空です。');
  }
  if (trimmed === ':memory:' || trimmed.toLowerCase().startsWith('file:')) {
    throw new Error('MEDIA_DELETE_JOURNAL_PATH にメモリDB・URI指定は使用できません。');
  }
  return path.isAbsolute(trimmed)
    ? path.resolve(trimmed)
    : path.resolve(PROJECT_ROOT, trimmed);
}

/**
 * 追記専用の DB 外削除ジャーナルインスタンスを作成する。
 *
 * @param {object} [options]
 * @param {string} [options.journalPath]
 */
function createMediaDeleteJournal(options = {}) {
  const journalPath = resolveDeleteJournalPath(options.journalPath || DEFAULT_DELETE_JOURNAL_PATH);

  return {
    journalPath,

    /**
     * 1 件の削除記録を最小メタデータ（ID と時刻のみ）で追記＋fsync する。
     *
     * @param {object} params
     * @param {string} params.action
     * @param {string} [params.deletedAt]
     * @param {number|null} [params.threadId]
     * @param {number[]} [params.postIds]
     * @param {string[]} [params.assets]
     */
    appendEntry({
      action,
      deletedAt = new Date().toISOString(),
      threadId = null,
      postIds = [],
      assets = [],
    }) {
      const normalized = validateAndNormalizeJournalEntry({
        v: JOURNAL_SCHEMA_VERSION,
        deleted_at: deletedAt,
        action,
        thread_id: threadId,
        post_ids: postIds,
        assets,
      });

      ensureSecureAuditDirectory(journalPath);
      const existingStat = assertNotSymlink(journalPath, '削除ジャーナルファイル');
      if (existingStat && !existingStat.isFile()) {
        throw new Error(`削除ジャーナルパスが通常ファイルではありません: ${journalPath}`);
      }

      const openFlags =
        fs.constants.O_WRONLY |
        fs.constants.O_CREAT |
        fs.constants.O_APPEND |
        (fs.constants.O_NOFOLLOW || 0);

      const line = `${JSON.stringify(normalized)}\n`;
      const fd = fs.openSync(journalPath, openFlags, 0o600);
      try {
        fs.writeSync(fd, line, null, 'utf8');
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }

      if (process.platform !== 'win32') {
        fs.chmodSync(journalPath, 0o600);
      }

      return normalized;
    },

    /**
     * 削除ジャーナル全行を厳格検証付き（fail-closed）で読み出す。
     * sinceIso 指定時は deleted_at >= normalizedSinceIso のエントリのみ返す。
     *
     * @param {object} [params]
     * @param {string|null} [params.sinceIso]
     */
    readEntries({ sinceIso = null } = {}) {
      const normalizedSince = sinceIso ? normalizeUtcIsoStrict(sinceIso) : null;
      const stat = assertNotSymlink(journalPath, '削除ジャーナルファイル');
      if (!stat) {
        return [];
      }
      if (!stat.isFile()) {
        throw new Error(`削除ジャーナルパスが通常ファイルではありません: ${journalPath}`);
      }

      const raw = fs.readFileSync(journalPath, 'utf8');
      if (!raw) {
        return [];
      }

      const lines = raw.split(/\r?\n/);
      // ファイル末尾の正規改行による最後の空文字のみ許容
      if (lines.length > 0 && lines[lines.length - 1] === '') {
        lines.pop();
      }

      const entries = [];
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        if (!line.trim()) {
          throw new Error(`削除ジャーナルの ${i + 1} 行目が空行です（改ざんまたは破損）。`);
        }
        let parsed;
        try {
          parsed = JSON.parse(line);
        } catch {
          throw new Error(`削除ジャーナルの ${i + 1} 行目が不正な JSON です。`);
        }
        const entry = validateAndNormalizeJournalEntry(parsed);
        if (!normalizedSince || entry.deleted_at >= normalizedSince) {
          entries.push(entry);
        }
      }

      return entries;
    },
  };
}

module.exports = {
  ALLOWED_DELETE_ACTIONS,
  DEFAULT_DELETE_JOURNAL_PATH,
  JOURNAL_SCHEMA_VERSION,
  createMediaDeleteJournal,
  resolveDeleteJournalPath,
};
