// ---------------------------------------------------------------------------
// DB外メディア／投稿削除ジャーナル v2（追記専用 JSONL / 連番ハッシュ連鎖・Outbox転記・リストア再公開防止）
// ---------------------------------------------------------------------------
// 目的:
//   - 管理削除・スレッド削除・CLI パージ・復帰補正（画像あり／なし全て）の削除記録を、
//     SQLite DB と独立した追記専用 JSONL（data/audit/media_delete_journal.jsonl）へ記録する。
//   - 先頭ヘッダ（seq=0）＋単調連番（seq=1,2,...）＋SHA-256 ハッシュ連鎖（prev_sha256 / entry_sha256）により
//     欠落・切り詰め・改ざん・環境不一致（prod/test）をリストア前に fail-closed で検知する。
// セキュリティ設計:
//   - 投稿本文・ユーザー名・IPアドレス・認証情報は一切記録せず、非PIIの識別子と日時のみ保持する。
//   - シンボリックリンク（O_NOFOLLOW / lstat）を拒否し、監査ディレクトリは 0700、ファイルは 0600 に固定する。
//   - flushDeleteJournalOutbox により DB の Transactional Outbox から不変 UUID (event_id) 重複排除付きで冪等転記する。
//   - 主削除記録ごとの OS カーネル排他ファイルロック (.lock / SQLite BEGIN EXCLUSIVE) により初期化・重複照合・連番採番・追記・ミラー同期を直列化する（保持プロセス生存中は時間経過で奪われず、プロセス終了時に OS が自動解放する）。
// ---------------------------------------------------------------------------

'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { validateMediaAssetId } = require('./validators');

const PROJECT_ROOT = path.resolve(__dirname, '..');
const DEFAULT_DELETE_JOURNAL_PATH = path.join(PROJECT_ROOT, 'data', 'audit', 'media_delete_journal.jsonl');

const JOURNAL_SCHEMA_VERSION_V1 = 1;
const JOURNAL_SCHEMA_VERSION = 2;
const JOURNAL_LOCK_SUFFIX = '.lock';
const DEFAULT_JOURNAL_LOCK_WAIT_MS = 5000;
const ZERO_HASH_64 = '0'.repeat(64);
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ISO_UTC_MS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const SAFE_MEDIA_ENV_RE = /^[a-z0-9_-]{1,16}$/i;

class MediaJournalLockBusyError extends Error {
  constructor(message = '削除ジャーナル書込排他ロックの待機上限を超過しました (.lock)') {
    super(message);
    this.name = 'MediaJournalLockBusyError';
    this.code = 'MEDIA_JOURNAL_LOCK_BUSY';
  }
}

const SLEEP_WAIT_ARRAY = new Int32Array(new SharedArrayBuffer(4));

function sleepSyncMs(ms) {
  const waitMs = Math.max(1, Math.min(250, Number(ms) || 10));
  Atomics.wait(SLEEP_WAIT_ARRAY, 0, 0, waitMs);
}

const ALLOWED_V1_JOURNAL_KEYS = new Set([
  'v',
  'deleted_at',
  'action',
  'thread_id',
  'post_ids',
  'assets',
]);

const ALLOWED_V2_HEADER_KEYS = new Set([
  'v',
  'type',
  'seq',
  'media_env',
  'created_at',
  'prev_sha256',
  'entry_sha256',
]);

const ALLOWED_V2_DELETE_KEYS = new Set([
  'v',
  'type',
  'seq',
  'outbox_id',
  'event_id',
  'media_env',
  'deleted_at',
  'action',
  'thread_id',
  'thread_created_at',
  'post_ids',
  'post_refs',
  'assets',
  'prev_sha256',
  'entry_sha256',
]);

const ALLOWED_POST_REF_KEYS = new Set(['id', 'thread_id', 'created_at']);

const ALLOWED_DELETE_ACTIONS = new Set([
  'admin_delete_post',
  'admin_purge_thread',
  'admin_update_site_assets',
  'cli_delete',
  'cli_purge_tree',
  'cli_purge_thread',
  'cli_reconcile',
  'startup_reconcile',
]);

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

function validateMediaEnvName(rawEnv, label = 'media_env') {
  if (typeof rawEnv !== 'string' || !SAFE_MEDIA_ENV_RE.test(rawEnv.trim())) {
    throw new Error(`削除ジャーナルの ${label} が不正です: ${String(rawEnv || '')}`);
  }
  return rawEnv.trim();
}

function normalizeEventId(rawEventId) {
  if (rawEventId === null || rawEventId === undefined) {
    return null;
  }
  if (typeof rawEventId !== 'string') {
    throw new Error('削除ジャーナルの event_id は UUID 文字列である必要があります。');
  }
  const normalized = rawEventId.trim().toLowerCase();
  if (!UUID_RE.test(normalized)) {
    throw new Error(`削除ジャーナルの event_id が不正な UUID です: ${normalized || '(empty)'}`);
  }
  return normalized;
}

function extractDeletePayloadForComparison(row) {
  return {
    media_env: row.media_env,
    deleted_at: row.deleted_at,
    action: row.action,
    thread_id: row.thread_id,
    thread_created_at: row.thread_created_at,
    post_ids: row.post_ids,
    post_refs: row.post_refs,
    assets: row.assets,
  };
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function computeEntrySha256(entryObj) {
  const copy = { ...entryObj };
  delete copy.entry_sha256;
  return crypto.createHash('sha256').update(canonicalJson(copy), 'utf8').digest('hex');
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

function ensureSecureAuditDirectory(filePath, labelPrefix = '監査') {
  const dirPath = path.dirname(filePath);
  const parentDir = path.dirname(dirPath);
  assertNotSymlink(parentDir, `${labelPrefix}親ディレクトリ`);
  assertNotSymlink(dirPath, `${labelPrefix}ディレクトリ`);

  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  const dirStat = assertNotSymlink(dirPath, `${labelPrefix}ディレクトリ`);
  if (!dirStat || !dirStat.isDirectory()) {
    throw new Error(`${labelPrefix}ディレクトリがディレクトリではありません: ${dirPath}`);
  }
  if (process.platform !== 'win32') {
    fs.chmodSync(dirPath, 0o700);
  }
}

function normalizePostRefsAndIds({ postIds = [], postRefs = [], defaultThreadId = null }) {
  const refMap = new Map();

  if (Array.isArray(postRefs)) {
    for (const ref of postRefs) {
      if (!ref || typeof ref !== 'object' || Array.isArray(ref)) {
        throw new Error('削除ジャーナルの post_refs 要素はオブジェクトである必要があります。');
      }
      for (const k of Object.keys(ref)) {
        if (!ALLOWED_POST_REF_KEYS.has(k)) {
          throw new Error(`削除ジャーナルの post_refs に許可されていないキーが含まれています: ${k}`);
        }
      }
      if (!Number.isSafeInteger(ref.id) || ref.id <= 0) {
        throw new Error('削除ジャーナルの post_refs[].id は正の整数である必要があります。');
      }
      let refThreadId = defaultThreadId;
      if (ref.thread_id !== null && ref.thread_id !== undefined) {
        if (!Number.isSafeInteger(ref.thread_id) || ref.thread_id <= 0) {
          throw new Error('削除ジャーナルの post_refs[].thread_id は正の整数または null である必要があります。');
        }
        refThreadId = ref.thread_id;
      }
      let refCreatedAt = null;
      if (ref.created_at !== null && ref.created_at !== undefined) {
        if (typeof ref.created_at !== 'string' || !ref.created_at.trim()) {
          throw new Error('削除ジャーナルの post_refs[].created_at が不正です。');
        }
        refCreatedAt = ref.created_at.trim();
      }
      if (!refMap.has(ref.id)) {
        refMap.set(ref.id, {
          id: ref.id,
          thread_id: refThreadId,
          created_at: refCreatedAt,
        });
      }
    }
  } else if (postRefs !== undefined && postRefs !== null) {
    throw new Error('削除ジャーナルの post_refs は配列である必要があります。');
  }

  if (Array.isArray(postIds)) {
    for (const pid of postIds) {
      if (!Number.isSafeInteger(pid) || pid <= 0) {
        throw new Error('削除ジャーナルの post_ids 要素は正の整数である必要があります。');
      }
      if (!refMap.has(pid)) {
        refMap.set(pid, {
          id: pid,
          thread_id: defaultThreadId,
          created_at: null,
        });
      }
    }
  } else {
    throw new Error('削除ジャーナルの post_ids は配列である必要があります。');
  }

  const normalizedRefs = Array.from(refMap.values()).sort((a, b) => a.id - b.id);
  const normalizedIds = normalizedRefs.map((r) => r.id);
  return { postIds: normalizedIds, postRefs: normalizedRefs };
}

function validateAndNormalizeV1Entry(rawInput) {
  if (!rawInput || typeof rawInput !== 'object' || Array.isArray(rawInput)) {
    throw new Error('削除ジャーナルエントリはオブジェクトである必要があります。');
  }
  for (const key of Object.keys(rawInput)) {
    if (!ALLOWED_V1_JOURNAL_KEYS.has(key)) {
      throw new Error(`削除ジャーナル(v1)に許可されていないキーが含まれています: ${key}`);
    }
  }
  if (rawInput.v !== JOURNAL_SCHEMA_VERSION_V1) {
    throw new Error(`削除ジャーナル(v1)のバージョンが不正です: ${String(rawInput.v)}`);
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
  const { postIds } = normalizePostRefsAndIds({ postIds: rawPostIds, postRefs: [], defaultThreadId: threadId });

  if (!Array.isArray(rawInput.assets)) {
    throw new Error('削除ジャーナルの assets は配列である必要があります。');
  }
  const assets = Array.from(new Set(rawInput.assets.map((aid) => validateMediaAssetId(aid))));

  return {
    v: JOURNAL_SCHEMA_VERSION_V1,
    deleted_at: deletedAt,
    action,
    thread_id: threadId,
    post_ids: postIds,
    assets,
  };
}

function validateAndNormalizeV2Row(rawInput) {
  if (!rawInput || typeof rawInput !== 'object' || Array.isArray(rawInput)) {
    throw new Error('削除ジャーナルエントリはオブジェクトである必要があります。');
  }
  if (rawInput.v !== JOURNAL_SCHEMA_VERSION) {
    throw new Error(`削除ジャーナル(v2)のバージョンが不正です: ${String(rawInput.v)}`);
  }

  if (rawInput.type === 'header') {
    for (const key of Object.keys(rawInput)) {
      if (!ALLOWED_V2_HEADER_KEYS.has(key)) {
        throw new Error(`削除ジャーナルヘッダに許可されていないキーが含まれています: ${key}`);
      }
    }
    if (rawInput.seq !== 0) {
      throw new Error(`削除ジャーナルヘッダの seq は 0 である必要があります (実際: ${String(rawInput.seq)})`);
    }
    const mediaEnv = validateMediaEnvName(rawInput.media_env);
    const createdAt = normalizeUtcIsoStrict(rawInput.created_at);
    if (!ISO_UTC_MS_RE.test(createdAt)) {
      throw new Error('削除ジャーナルヘッダの created_at が UTC ミリ秒形式ではありません。');
    }
    if (rawInput.prev_sha256 !== ZERO_HASH_64) {
      throw new Error('削除ジャーナルヘッダの prev_sha256 がゼロハッシュではありません。');
    }
    if (typeof rawInput.entry_sha256 !== 'string' || !SHA256_HEX_RE.test(rawInput.entry_sha256)) {
      throw new Error('削除ジャーナルヘッダの entry_sha256 が不正です。');
    }
    const normalizedHeader = {
      v: JOURNAL_SCHEMA_VERSION,
      type: 'header',
      seq: 0,
      media_env: mediaEnv,
      created_at: createdAt,
      prev_sha256: ZERO_HASH_64,
      entry_sha256: rawInput.entry_sha256,
    };
    const expectedHash = computeEntrySha256(normalizedHeader);
    if (normalizedHeader.entry_sha256 !== expectedHash) {
      throw new Error('削除ジャーナルヘッダの SHA-256 検証に失敗しました（改ざんまたは破損）。');
    }
    return normalizedHeader;
  }

  if (rawInput.type !== 'delete') {
    throw new Error(`サポートされていない削除ジャーナル行 type です: ${String(rawInput.type)}`);
  }

  for (const key of Object.keys(rawInput)) {
    if (!ALLOWED_V2_DELETE_KEYS.has(key)) {
      throw new Error(`削除ジャーナル(v2)に許可されていないキーが含まれています: ${key}`);
    }
  }
  if (!Number.isSafeInteger(rawInput.seq) || rawInput.seq <= 0) {
    throw new Error(`削除ジャーナル(v2)の seq は正の整数である必要があります (実際: ${String(rawInput.seq)})`);
  }
  let outboxId = null;
  if (rawInput.outbox_id !== null && rawInput.outbox_id !== undefined) {
    if (!Number.isSafeInteger(rawInput.outbox_id) || rawInput.outbox_id <= 0) {
      throw new Error('削除ジャーナル(v2)の outbox_id が不正です。');
    }
    outboxId = rawInput.outbox_id;
  }
  const eventId = normalizeEventId(rawInput.event_id);
  const mediaEnv = validateMediaEnvName(rawInput.media_env);
  const deletedAt = normalizeUtcIsoStrict(rawInput.deleted_at);
  if (!ISO_UTC_MS_RE.test(deletedAt)) {
    throw new Error('削除ジャーナル(v2)の deleted_at が UTC ミリ秒形式ではありません。');
  }
  const action = String(rawInput.action || '').trim();
  if (!ALLOWED_DELETE_ACTIONS.has(action)) {
    throw new Error(`許可されていない削除ジャーナル action です: ${action || '(empty)'}`);
  }
  let threadId = null;
  if (rawInput.thread_id !== null && rawInput.thread_id !== undefined) {
    if (!Number.isSafeInteger(rawInput.thread_id) || rawInput.thread_id <= 0) {
      throw new Error('削除ジャーナル(v2)の thread_id が不正です。');
    }
    threadId = rawInput.thread_id;
  }
  let threadCreatedAt = null;
  if (rawInput.thread_created_at !== null && rawInput.thread_created_at !== undefined) {
    if (typeof rawInput.thread_created_at !== 'string' || !rawInput.thread_created_at.trim()) {
      throw new Error('削除ジャーナル(v2)の thread_created_at が不正です。');
    }
    threadCreatedAt = rawInput.thread_created_at.trim();
  }
  const { postIds, postRefs } = normalizePostRefsAndIds({
    postIds: rawInput.post_ids,
    postRefs: rawInput.post_refs,
    defaultThreadId: threadId,
  });
  if (!Array.isArray(rawInput.assets)) {
    throw new Error('削除ジャーナル(v2)の assets は配列である必要があります。');
  }
  const assets = Array.from(new Set(rawInput.assets.map((aid) => validateMediaAssetId(aid))));
  if (typeof rawInput.prev_sha256 !== 'string' || !SHA256_HEX_RE.test(rawInput.prev_sha256)) {
    throw new Error('削除ジャーナル(v2)の prev_sha256 が不正です。');
  }
  if (typeof rawInput.entry_sha256 !== 'string' || !SHA256_HEX_RE.test(rawInput.entry_sha256)) {
    throw new Error('削除ジャーナル(v2)の entry_sha256 が不正です。');
  }

  const normalizedEntry = {
    v: JOURNAL_SCHEMA_VERSION,
    type: 'delete',
    seq: rawInput.seq,
    outbox_id: outboxId,
    event_id: eventId,
    media_env: mediaEnv,
    deleted_at: deletedAt,
    action,
    thread_id: threadId,
    thread_created_at: threadCreatedAt,
    post_ids: postIds,
    post_refs: postRefs,
    assets,
    prev_sha256: rawInput.prev_sha256,
    entry_sha256: rawInput.entry_sha256,
  };
  const expectedHash = computeEntrySha256(normalizedEntry);
  if (normalizedEntry.entry_sha256 !== expectedHash) {
    throw new Error(
      `削除ジャーナル seq=${normalizedEntry.seq} の SHA-256 検証に失敗しました（改ざんまたは破損）。`
    );
  }
  return normalizedEntry;
}

function buildHeaderRow({ mediaEnv, createdAt }) {
  const base = {
    v: JOURNAL_SCHEMA_VERSION,
    type: 'header',
    seq: 0,
    media_env: validateMediaEnvName(mediaEnv),
    created_at: normalizeUtcIsoStrict(createdAt),
    prev_sha256: ZERO_HASH_64,
  };
  return {
    ...base,
    entry_sha256: computeEntrySha256(base),
  };
}

function buildDeleteRow({
  seq,
  prevSha256,
  outboxId = null,
  eventId = null,
  mediaEnv,
  deletedAt,
  action,
  threadId = null,
  threadCreatedAt = null,
  postIds = [],
  postRefs = [],
  assets = [],
}) {
  const cleanAction = String(action || '').trim();
  if (!ALLOWED_DELETE_ACTIONS.has(cleanAction)) {
    throw new Error(`許可されていない削除ジャーナル action です: ${cleanAction || '(empty)'}`);
  }
  const cleanThreadId =
    threadId !== null && threadId !== undefined ? Number(threadId) : null;
  if (cleanThreadId !== null && (!Number.isSafeInteger(cleanThreadId) || cleanThreadId <= 0)) {
    throw new Error('削除ジャーナルの thread_id が不正です。');
  }
  const cleanThreadCreatedAt =
    threadCreatedAt !== null && threadCreatedAt !== undefined && String(threadCreatedAt).trim() !== ''
      ? String(threadCreatedAt).trim()
      : null;
  const cleanOutboxId =
    outboxId !== null && outboxId !== undefined ? Number(outboxId) : null;
  if (cleanOutboxId !== null && (!Number.isSafeInteger(cleanOutboxId) || cleanOutboxId <= 0)) {
    throw new Error('削除ジャーナルの outbox_id が不正です。');
  }
  const cleanEventId = normalizeEventId(eventId);
  const normalizedPosts = normalizePostRefsAndIds({
    postIds,
    postRefs,
    defaultThreadId: cleanThreadId,
  });
  const cleanAssets = Array.from(new Set((assets || []).map((aid) => validateMediaAssetId(aid))));
  const base = {
    v: JOURNAL_SCHEMA_VERSION,
    type: 'delete',
    seq,
    outbox_id: cleanOutboxId,
    event_id: cleanEventId,
    media_env: validateMediaEnvName(mediaEnv),
    deleted_at: normalizeUtcIsoStrict(deletedAt),
    action: cleanAction,
    thread_id: cleanThreadId,
    thread_created_at: cleanThreadCreatedAt,
    post_ids: normalizedPosts.postIds,
    post_refs: normalizedPosts.postRefs,
    assets: cleanAssets,
    prev_sha256: prevSha256,
  };
  const row = {
    ...base,
    entry_sha256: computeEntrySha256(base),
  };
  return validateAndNormalizeV2Row(row);
}

function readJournalFileRawNoFollow(filePath) {
  const stat = assertNotSymlink(filePath, '削除ジャーナルファイル');
  if (!stat) {
    return null;
  }
  if (!stat.isFile()) {
    throw new Error(`削除ジャーナルパスが通常ファイルではありません: ${filePath}`);
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const fstat = fs.fstatSync(fd);
    if (!fstat.isFile()) {
      throw new Error(`削除ジャーナルパスが通常ファイルではありません: ${filePath}`);
    }
    const buf = fs.readFileSync(fd);
    return { buf, sizeBytes: buf.length };
  } finally {
    fs.closeSync(fd);
  }
}

function parseAndInspectJournalFile(filePath, { expectedMediaEnv = null } = {}) {
  const readRes = readJournalFileRawNoFollow(filePath);
  if (!readRes) {
    return {
      exists: false,
      formatVersion: null,
      mediaEnv: null,
      header: null,
      allRows: [],
      entries: [],
      entriesCount: 0,
      lastSeq: -1,
      lastEntrySha256: null,
      sizeBytes: 0,
      fileSha256: null,
    };
  }

  const { buf, sizeBytes } = readRes;
  const fileSha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const raw = buf.toString('utf8');
  if (!raw) {
    return {
      exists: true,
      formatVersion: null,
      mediaEnv: null,
      header: null,
      allRows: [],
      entries: [],
      entriesCount: 0,
      lastSeq: -1,
      lastEntrySha256: null,
      sizeBytes: 0,
      fileSha256,
    };
  }

  const lines = raw.split(/\r?\n/);
  if (lines.length > 0 && lines[lines.length - 1] === '') {
    lines.pop();
  }
  if (lines.length === 0) {
    return {
      exists: true,
      formatVersion: null,
      mediaEnv: null,
      header: null,
      allRows: [],
      entries: [],
      entriesCount: 0,
      lastSeq: -1,
      lastEntrySha256: null,
      sizeBytes,
      fileSha256,
    };
  }

  const parsedRows = lines.map((line, idx) => {
    if (!line.trim()) {
      throw new Error(`削除ジャーナルの ${idx + 1} 行目が空行です（改ざんまたは破損）。`);
    }
    try {
      return JSON.parse(line);
    } catch {
      throw new Error(`削除ジャーナルの ${idx + 1} 行目が不正な JSON です。`);
    }
  });

  const firstVersion = parsedRows[0]?.v;
  if (firstVersion === JOURNAL_SCHEMA_VERSION_V1) {
    const v1Entries = parsedRows.map((row) => validateAndNormalizeV1Entry(row));
    return {
      exists: true,
      formatVersion: JOURNAL_SCHEMA_VERSION_V1,
      mediaEnv: null,
      header: null,
      allRows: v1Entries,
      entries: v1Entries,
      entriesCount: v1Entries.length,
      lastSeq: v1Entries.length,
      lastEntrySha256: null,
      sizeBytes,
      fileSha256,
    };
  }

  if (firstVersion !== JOURNAL_SCHEMA_VERSION) {
    throw new Error(`サポートされていない削除ジャーナルバージョンです: ${String(firstVersion)}`);
  }

  const header = validateAndNormalizeV2Row(parsedRows[0]);
  if (header.type !== 'header') {
    throw new Error('削除ジャーナル(v2)の 1 行目がヘッダではありません（先頭欠落または破損）。');
  }
  if (expectedMediaEnv && header.media_env !== expectedMediaEnv) {
    throw new Error(
      `削除ジャーナルの環境名 (media_env) が一致しません (期待: ${expectedMediaEnv}, 実際: ${header.media_env})`
    );
  }

  const allRows = [header];
  const entries = [];
  // リストアをまたいだ DB 再初期化で SQLite AUTOINCREMENT の outbox_id は再利用され得るため、
  // 一意性検査は不変 UUID である event_id でのみ行う。
  const seenEventIds = new Set();
  let prevHash = header.entry_sha256;

  for (let i = 1; i < parsedRows.length; i += 1) {
    const row = validateAndNormalizeV2Row(parsedRows[i]);
    if (row.type !== 'delete') {
      throw new Error(`削除ジャーナル ${i + 1} 行目の type が不正です: ${row.type}`);
    }
    if (row.seq !== i) {
      throw new Error(`削除ジャーナルの seq が連続していません (期待: ${i}, 実際: ${row.seq})`);
    }
    if (row.media_env !== header.media_env) {
      throw new Error(
        `削除ジャーナル seq=${row.seq} の media_env がヘッダと一致しません (${row.media_env} vs ${header.media_env})`
      );
    }
    if (row.prev_sha256 !== prevHash) {
      throw new Error(
        `削除ジャーナル seq=${row.seq} のハッシュ連鎖 (prev_sha256) が一致しません（中間行の欠落または改ざん）。`
      );
    }
    if (row.event_id !== null) {
      if (seenEventIds.has(row.event_id)) {
        throw new Error(`削除ジャーナル内に重複した event_id=${row.event_id} が存在します。`);
      }
      seenEventIds.add(row.event_id);
    }
    prevHash = row.entry_sha256;
    allRows.push(row);
    entries.push(row);
  }

  const tail = allRows[allRows.length - 1];
  return {
    exists: true,
    formatVersion: JOURNAL_SCHEMA_VERSION,
    mediaEnv: header.media_env,
    header,
    allRows,
    entries,
    entriesCount: entries.length,
    lastSeq: tail.seq,
    lastEntrySha256: tail.entry_sha256,
    sizeBytes,
    fileSha256,
  };
}

/**
 * 削除ジャーナルファイルのパスを安全に解決する。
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
 * 2 本の検査済み削除ジャーナル間で「extension が baseline の真の延長（前方一致＋延長）」であるか検証する。
 *
 * @param {object} baselineInfo parseAndInspectJournalFile の戻り値（例: バンドル同封分またはミラー既存）
 * @param {object} currentInfo  parseAndInspectJournalFile の戻り値（例: 最新ライブジャーナル）
 */
function assertJournalChainExtendsBaseline(baselineInfo, currentInfo, {
  baselineLabel = 'ベースライン記録',
  currentLabel = '最新記録',
} = {}) {
  if (!currentInfo || !currentInfo.exists || currentInfo.formatVersion !== JOURNAL_SCHEMA_VERSION) {
    throw new Error(`${currentLabel}が有効な v2 削除ジャーナルではありません。`);
  }
  if (!baselineInfo || !baselineInfo.exists || baselineInfo.formatVersion !== JOURNAL_SCHEMA_VERSION) {
    throw new Error(`${baselineLabel}が有効な v2 削除ジャーナルではありません。`);
  }
  if (baselineInfo.mediaEnv !== currentInfo.mediaEnv) {
    throw new Error(
      `削除ジャーナルの環境が一致しません (${baselineLabel}: ${baselineInfo.mediaEnv}, ${currentLabel}: ${currentInfo.mediaEnv})`
    );
  }
  if (currentInfo.lastSeq < baselineInfo.lastSeq) {
    throw new Error(
      `${currentLabel}の連番 (seq=${currentInfo.lastSeq}) が${baselineLabel} (seq=${baselineInfo.lastSeq}) より古く、最新削除記録が欠落しています。`
    );
  }
  for (let i = 0; i < baselineInfo.allRows.length; i += 1) {
    if (currentInfo.allRows[i]?.entry_sha256 !== baselineInfo.allRows[i]?.entry_sha256) {
      throw new Error(
        `seq=${i} で${currentLabel}と${baselineLabel}のハッシュ連鎖が分岐しています（別系統または破損）。`
      );
    }
  }
}

/**
 * 追記専用の DB 外削除ジャーナルインスタンスを作成する。
 *
 * @param {object} [options]
 * @param {string} [options.journalPath]
 * @param {string} [options.mediaEnv]
 * @param {string|null} [options.mirrorPath]
 */
function createMediaDeleteJournal(options = {}) {
  const journalPath = resolveDeleteJournalPath(options.journalPath || DEFAULT_DELETE_JOURNAL_PATH);
  const configuredMediaEnv =
    options.mediaEnv !== undefined && options.mediaEnv !== null && String(options.mediaEnv).trim() !== ''
      ? validateMediaEnvName(options.mediaEnv)
      : process.env.MEDIA_ENV
        ? validateMediaEnvName(process.env.MEDIA_ENV)
        : 'dev';
  const mirrorPath =
    options.mirrorPath !== undefined && options.mirrorPath !== null && String(options.mirrorPath).trim() !== ''
      ? resolveDeleteJournalPath(options.mirrorPath)
      : null;
  const lockPath = `${journalPath}${JOURNAL_LOCK_SUFFIX}`;
  const lockRollbackPath = `${lockPath}-journal`;
  const isSameFilePath = (a, b) =>
    process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
  if (
    mirrorPath &&
    (isSameFilePath(mirrorPath, journalPath) ||
      isSameFilePath(mirrorPath, lockPath) ||
      isSameFilePath(mirrorPath, lockRollbackPath))
  ) {
    throw new Error('削除ジャーナルのミラー先に同一ファイル・ロックパスは指定できません。');
  }

  const lockWaitTimeoutMs =
    options.lockWaitTimeoutMs !== undefined &&
    Number.isFinite(Number(options.lockWaitTimeoutMs)) &&
    Number(options.lockWaitTimeoutMs) >= 0
      ? Number(options.lockWaitTimeoutMs)
      : DEFAULT_JOURNAL_LOCK_WAIT_MS;
  // options.lockStaleMs は既存呼び出し互換のため受理のみ行う（OS カーネル排他により時間経過でのロック奪取は禁止）。
  const onBeforeAppendForTesting =
    typeof options.onBeforeAppendForTesting === 'function' ? options.onBeforeAppendForTesting : null;

  function isSqliteLockBusyError(err) {
    const errcode = Number(err?.errcode);
    if (Number.isInteger(errcode) && ((errcode & 0xff) === 5 || (errcode & 0xff) === 6)) {
      return true;
    }
    return /database is locked|database table is locked|SQLITE_BUSY|SQLITE_LOCKED/i.test(
      String(err?.message || '')
    );
  }

  function ensureLockAnchorFile() {
    ensureSecureAuditDirectory(journalPath);
    const existingStat = assertNotSymlink(lockPath, '削除ジャーナル排他ロック');
    if (existingStat && !existingStat.isFile()) {
      throw new Error(`削除ジャーナル排他ロックパスが通常ファイルではありません: ${lockPath}`);
    }
    const rollbackStat = assertNotSymlink(lockRollbackPath, '削除ジャーナル排他ロック一時記録');
    if (rollbackStat && !rollbackStat.isFile()) {
      throw new Error(`削除ジャーナル排他ロック一時記録パスが通常ファイルではありません: ${lockRollbackPath}`);
    }
    if (!existingStat) {
      try {
        const fd = fs.openSync(
          lockPath,
          fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0),
          0o600
        );
        fs.closeSync(fd);
        if (process.platform !== 'win32') {
          fs.chmodSync(lockPath, 0o600);
        }
      } catch (createErr) {
        if (!createErr || (createErr.code !== 'EEXIST' && !(process.platform === 'win32' && createErr.code === 'EPERM'))) {
          throw createErr;
        }
      }
      const afterStat = assertNotSymlink(lockPath, '削除ジャーナル排他ロック');
      if (!afterStat || !afterStat.isFile()) {
        throw new Error(`削除ジャーナル排他ロックパスが通常ファイルではありません: ${lockPath}`);
      }
    }
  }

  // OS カーネルレベルの排他ロック（Windows LockFileEx / Linux fcntl）を取得する。
  // 保持プロセスが生存している限り期限超過でも別処理は割り込めず、クラッシュ/強制終了時は OS が即座に解放する。
  function acquireWriteLock(callOptions = {}) {
    const effectiveWaitTimeoutMs =
      callOptions.lockWaitTimeoutMs !== undefined &&
      Number.isFinite(Number(callOptions.lockWaitTimeoutMs)) &&
      Number(callOptions.lockWaitTimeoutMs) >= 0
        ? Number(callOptions.lockWaitTimeoutMs)
        : lockWaitTimeoutMs;
    const startedAtMs = Date.now();

    while (true) {
      ensureLockAnchorFile();
      const lockDb = new DatabaseSync(lockPath, { timeout: 0 });
      try {
        lockDb.exec('PRAGMA busy_timeout = 0;');
        lockDb.exec('BEGIN EXCLUSIVE;');
        const uv = Number(lockDb.prepare('PRAGMA user_version;').get()?.user_version ?? 0);
        if (uv < 1) {
          lockDb.exec(
            'CREATE TABLE IF NOT EXISTS journal_write_lock (id INTEGER PRIMARY KEY CHECK (id = 1)); PRAGMA user_version = 1;'
          );
        }
        if (process.platform !== 'win32') {
          try {
            fs.chmodSync(lockPath, 0o600);
          } catch {
            // 排他保持中のパーミッション調整失敗は無視
          }
        }
        let released = false;
        return {
          lockPath,
          release() {
            if (released) {
              return false;
            }
            released = true;
            try {
              try {
                lockDb.exec('COMMIT;');
              } catch {
                try {
                  lockDb.exec('ROLLBACK;');
                } catch {
                  // ロールバック失敗は無視
                }
              }
            } finally {
              try {
                lockDb.close();
              } catch {
                // クローズ失敗は無視
              }
            }
            if (process.platform !== 'win32') {
              try {
                if (fs.existsSync(lockPath)) {
                  fs.chmodSync(lockPath, 0o600);
                }
              } catch {
                // 解放後のパーミッション調整失敗は無視
              }
            }
            return true;
          },
        };
      } catch (err) {
        try {
          lockDb.close();
        } catch {
          // クローズ失敗は無視
        }
        if (!isSqliteLockBusyError(err)) {
          throw err;
        }
        const elapsedMs = Date.now() - startedAtMs;
        // 待機上限 0ms の非ブロッキング指定時、または待機上限到達時は sleep せず即座に競合エラーを返す。
        if (effectiveWaitTimeoutMs <= 0 || elapsedMs >= effectiveWaitTimeoutMs) {
          throw new MediaJournalLockBusyError(
            `削除ジャーナル書込排他ロックの待機上限 (${effectiveWaitTimeoutMs}ms) を超過しました: ${lockPath}`
          );
        }
        sleepSyncMs(Math.min(25, Math.max(5, effectiveWaitTimeoutMs - elapsedMs)));
      }
    }
  }

  function withWriteLock(fn, lockOptions = {}) {
    const lock = acquireWriteLock(lockOptions);
    try {
      return fn();
    } finally {
      lock.release();
    }
  }

  function appendLineNoFollow(targetPath, lineText) {
    ensureSecureAuditDirectory(targetPath);
    const existingStat = assertNotSymlink(targetPath, '削除ジャーナルファイル');
    if (existingStat && !existingStat.isFile()) {
      throw new Error(`削除ジャーナルパスが通常ファイルではありません: ${targetPath}`);
    }
    const openFlags =
      fs.constants.O_WRONLY |
      fs.constants.O_CREAT |
      fs.constants.O_APPEND |
      (fs.constants.O_NOFOLLOW || 0);
    const fd = fs.openSync(targetPath, openFlags, 0o600);
    try {
      fs.writeSync(fd, lineText, null, 'utf8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    if (process.platform !== 'win32') {
      fs.chmodSync(targetPath, 0o600);
    }
  }

  function syncMirrorFromMain(mainInfo) {
    if (!mirrorPath) {
      return;
    }
    const existingMirror = parseAndInspectJournalFile(mirrorPath, {
      expectedMediaEnv: mainInfo.mediaEnv,
    });
    if (existingMirror.exists && existingMirror.sizeBytes > 0) {
      assertJournalChainExtendsBaseline(existingMirror, mainInfo, {
        baselineLabel: 'ミラー側削除記録',
        currentLabel: '主削除記録',
      });
    }
    ensureSecureAuditDirectory(mirrorPath, 'ミラー監査');
    assertNotSymlink(mirrorPath, 'ミラー削除ジャーナルファイル');
    const dir = path.dirname(mirrorPath);
    const tmpName = `.tmp-mirror-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
    const tmpPath = path.join(dir, tmpName);
    const serialized = `${mainInfo.allRows.map((r) => JSON.stringify(r)).join('\n')}\n`;
    try {
      const fd = fs.openSync(
        tmpPath,
        fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0),
        0o600
      );
      try {
        fs.writeSync(fd, serialized, null, 'utf8');
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      if (process.platform !== 'win32') {
        fs.chmodSync(tmpPath, 0o600);
      }
      fs.renameSync(tmpPath, mirrorPath);
      if (process.platform !== 'win32') {
        fs.chmodSync(mirrorPath, 0o600);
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

  function ensureInitializedUnlocked({ mediaEnv = configuredMediaEnv, nowIso = new Date().toISOString() } = {}) {
    const cleanEnv = validateMediaEnvName(mediaEnv);
    const current = parseAndInspectJournalFile(journalPath, { expectedMediaEnv: cleanEnv });
    if (!current.exists || current.sizeBytes === 0) {
      const headerRow = buildHeaderRow({ mediaEnv: cleanEnv, createdAt: nowIso });
      appendLineNoFollow(journalPath, `${JSON.stringify(headerRow)}\n`);
      const afterInit = parseAndInspectJournalFile(journalPath, { expectedMediaEnv: cleanEnv });
      syncMirrorFromMain(afterInit);
      return afterInit;
    }
    if (current.formatVersion !== JOURNAL_SCHEMA_VERSION) {
      throw new Error('既存の削除ジャーナルが旧形式(v1)のため v2 連鎖追記と互換性がありません。');
    }
    syncMirrorFromMain(current);
    return current;
  }

  function ensureInitialized(params = {}) {
    const { lockWaitTimeoutMs: callWaitMs, ...initParams } = params || {};
    return withWriteLock(() => ensureInitializedUnlocked(initParams), {
      lockWaitTimeoutMs: callWaitMs,
    });
  }

  function inspect({ expectedMediaEnv = null } = {}) {
    return parseAndInspectJournalFile(journalPath, {
      expectedMediaEnv: expectedMediaEnv ? validateMediaEnvName(expectedMediaEnv) : null,
    });
  }

  function snapshotToFile(
    destPath,
    { expectedMediaEnv = configuredMediaEnv, lockWaitTimeoutMs: callWaitMs } = {}
  ) {
    const cleanEnv = validateMediaEnvName(expectedMediaEnv);
    const cleanDest = path.resolve(String(destPath || ''));
    if (
      isSameFilePath(cleanDest, journalPath) ||
      isSameFilePath(cleanDest, lockPath) ||
      isSameFilePath(cleanDest, lockRollbackPath)
    ) {
      throw new Error('削除ジャーナルのスナップショット先に同一パスは指定できません。');
    }
    assertNotSymlink(cleanDest, 'コピー先削除ジャーナル');
    ensureSecureAuditDirectory(cleanDest, 'コピー先監査');

    return withWriteLock(
      () => {
        const info = parseAndInspectJournalFile(journalPath, { expectedMediaEnv: cleanEnv });
        if (!info.exists || info.formatVersion !== JOURNAL_SCHEMA_VERSION) {
          throw new Error('有効な v2 削除ジャーナルが存在しないためスナップショットを取得できません。');
        }
        const rawRes = readJournalFileRawNoFollow(journalPath);
        if (!rawRes) {
          throw new Error('削除ジャーナルの読取りに失敗しました。');
        }
        const fd = fs.openSync(
          cleanDest,
          fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | (fs.constants.O_NOFOLLOW || 0),
          0o600
        );
        try {
          fs.writeSync(fd, rawRes.buf, 0, rawRes.buf.length, null);
          fs.fsyncSync(fd);
        } finally {
          fs.closeSync(fd);
        }
        if (process.platform !== 'win32') {
          fs.chmodSync(cleanDest, 0o600);
        }
        return info;
      },
      { lockWaitTimeoutMs: callWaitMs }
    );
  }

  return {
    journalPath,
    lockPath,
    mirrorPath,
    mediaEnv: configuredMediaEnv,
    ensureInitialized,
    inspect,
    snapshotToFile,

    appendEntry({
      action,
      deletedAt = new Date().toISOString(),
      threadId = null,
      threadCreatedAt = null,
      postIds = [],
      postRefs = [],
      assets = [],
      outboxId = null,
      eventId = null,
      mediaEnv = configuredMediaEnv,
      lockWaitTimeoutMs: callWaitMs,
    }) {
      const cleanEnv = validateMediaEnvName(mediaEnv);
      let cleanOutboxId = null;
      if (outboxId !== null && outboxId !== undefined) {
        cleanOutboxId = Number(outboxId);
        if (!Number.isSafeInteger(cleanOutboxId) || cleanOutboxId <= 0) {
          throw new Error(`削除ジャーナルの outboxId が不正です: ${String(outboxId)}`);
        }
      }
      const cleanEventId = normalizeEventId(eventId);
      if (cleanOutboxId !== null && cleanEventId === null) {
        throw new Error('削除ジャーナルに outboxId を指定する場合は一意な eventId (UUID) の指定が必須です。');
      }

      return withWriteLock(
        () => {
          const current = ensureInitializedUnlocked({ mediaEnv: cleanEnv, nowIso: deletedAt });

          // 不変 UUID (event_id) による重複排除（既記録なら削除ペイロード完全一致を検証してから既存記録を返す）
          if (cleanEventId !== null) {
            const existingEntry = current.entries.find((e) => e.event_id === cleanEventId);
            if (existingEntry) {
              const candidateRow = buildDeleteRow({
                seq: 1,
                prevSha256: ZERO_HASH_64,
                outboxId: cleanOutboxId,
                eventId: cleanEventId,
                mediaEnv: cleanEnv,
                deletedAt,
                action,
                threadId,
                threadCreatedAt,
                postIds,
                postRefs,
                assets,
              });
              const existingSig = canonicalJson(extractDeletePayloadForComparison(existingEntry));
              const candidateSig = canonicalJson(extractDeletePayloadForComparison(candidateRow));
              if (existingSig !== candidateSig) {
                throw new Error(
                  `既存の event_id=${cleanEventId} と削除ペイロードが一致しません（改ざんまたは衝突）。`
                );
              }
              syncMirrorFromMain(current);
              return existingEntry;
            }
          }

          const nextSeq = current.lastSeq + 1;
          const newRow = buildDeleteRow({
            seq: nextSeq,
            prevSha256: current.lastEntrySha256,
            outboxId: cleanOutboxId,
            eventId: cleanEventId,
            mediaEnv: cleanEnv,
            deletedAt,
            action,
            threadId,
            threadCreatedAt,
            postIds,
            postRefs,
            assets,
          });

          if (onBeforeAppendForTesting) {
            onBeforeAppendForTesting({ nextSeq, journalPath, lockPath });
          }

          appendLineNoFollow(journalPath, `${JSON.stringify(newRow)}\n`);
          const updatedInfo = parseAndInspectJournalFile(journalPath, { expectedMediaEnv: cleanEnv });
          syncMirrorFromMain(updatedInfo);
          return newRow;
        },
        { lockWaitTimeoutMs: callWaitMs }
      );
    },

    readEntries({ sinceIso = null, expectedMediaEnv = null } = {}) {
      const normalizedSince = sinceIso ? normalizeUtcIsoStrict(sinceIso) : null;
      const info = inspect({ expectedMediaEnv });
      if (!info.exists) {
        return [];
      }
      if (!normalizedSince) {
        return info.entries;
      }
      return info.entries.filter((entry) => entry.deleted_at >= normalizedSince);
    },
  };
}

/**
 * DB 内の Transactional Outbox（未転記削除イベント）を外部削除ジャーナルへ冪等転記する。
 *
 * @param {object} params
 * @param {object} params.db createBoardDb インスタンス
 * @param {object} params.journal createMediaDeleteJournal インスタンス
 * @param {string} [params.nowIso]
 * @param {number} [params.limit]
 * @param {number} [params.lockWaitTimeoutMs]
 * @param {boolean} [params.throwOnError]
 */
function flushDeleteJournalOutbox({
  db,
  journal,
  nowIso = new Date().toISOString(),
  limit = 500,
  lockWaitTimeoutMs,
  throwOnError = false,
}) {
  if (!db || !journal) {
    throw new Error('flushDeleteJournalOutbox には db と journal が必須です。');
  }

  const isLockBusyError = (err) =>
    Boolean(err && (err instanceof MediaJournalLockBusyError || err.code === 'MEDIA_JOURNAL_LOCK_BUSY'));
  const lockCallOption = lockWaitTimeoutMs !== undefined ? { lockWaitTimeoutMs } : {};

  let flushedCount = 0;
  let failedCount = 0;
  let deferredByLock = false;
  let lastError = null;
  const pending = db.listPendingDeleteJournalOutbox(limit);

  try {
    if (typeof journal.ensureInitialized === 'function') {
      journal.ensureInitialized({ nowIso, ...lockCallOption });
    }
  } catch (initErr) {
    lastError = initErr;
    if (isLockBusyError(initErr)) {
      deferredByLock = true;
    } else {
      failedCount = pending.length > 0 ? 1 : 1;
      if (pending.length > 0) {
        db.recordDeleteJournalOutboxFailure(
          pending[0].id,
          initErr?.message || 'JOURNAL_INIT_FAILED'
        );
      }
    }
    const remainingPending = db.countPendingDeleteJournalOutbox();
    if (throwOnError) {
      throw initErr;
    }
    return {
      flushedCount,
      failedCount,
      deferredByLock,
      remainingPending,
      lastError: initErr?.message || 'JOURNAL_INIT_FAILED',
    };
  }

  for (const row of pending) {
    try {
      journal.appendEntry({
        action: row.action,
        deletedAt: row.deletedAt,
        threadId: row.threadId,
        threadCreatedAt: row.threadCreatedAt,
        postIds: row.postIds,
        postRefs: row.postRefs,
        assets: row.assets,
        outboxId: row.id,
        eventId: row.eventId,
        ...lockCallOption,
      });
      db.markDeleteJournalOutboxFlushed(row.id, nowIso);
      flushedCount += 1;
    } catch (err) {
      lastError = err;
      if (isLockBusyError(err)) {
        // 他プロセス（バックアップやCLI等）が排他保持中のため失敗扱いせず未転記のまま次回再試行へ委ねる
        deferredByLock = true;
      } else {
        failedCount += 1;
        db.recordDeleteJournalOutboxFailure(
          row.id,
          err?.message || 'JOURNAL_APPEND_FAILED'
        );
      }
      break;
    }
  }

  const remainingPending = db.countPendingDeleteJournalOutbox();
  if (throwOnError && lastError) {
    throw lastError;
  }

  return {
    flushedCount,
    failedCount,
    deferredByLock,
    remainingPending,
    lastError: lastError ? lastError.message : null,
  };
}

module.exports = {
  ALLOWED_DELETE_ACTIONS,
  DEFAULT_DELETE_JOURNAL_PATH,
  JOURNAL_SCHEMA_VERSION_V1,
  JOURNAL_SCHEMA_VERSION,
  JOURNAL_LOCK_SUFFIX,
  ZERO_HASH_64,
  MediaJournalLockBusyError,
  computeEntrySha256,
  assertJournalChainExtendsBaseline,
  parseAndInspectJournalFile,
  createMediaDeleteJournal,
  flushDeleteJournalOutbox,
  resolveDeleteJournalPath,
};
