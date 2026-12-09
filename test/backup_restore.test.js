'use strict';

/**
 * =====================================================================
 * test/backup_restore.test.js
 * 役割：Step 3 Phase 3-2b（v5 統合バックアップ・削除ジャーナル・リストア自己監査・
 *       .backup.lock 排他制御・v1.2 ロールバック互換・moderate.js CLI 連携）総合検証
 * 方針：
 *   - すべて os.tmpdir() 内の独立ディレクトリで完結し、リポジトリ ./data/ には一切触れない。
 *   - 6 シナリオ（E2E統合、.backup.lock遅延+即時404、ステージング障害+改ざんfail-closed、
 *     旧世代リストア+削除ジャーナルリプレイ、v5->v1.2互換/復帰補正、moderate.js CLI）を網羅する。
 * =====================================================================
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync, spawn } = require('node:child_process');
const { DatabaseSync } = require('node:sqlite');
const sharp = require('sharp');

const { createBoardDb, PROJECT_ROOT } = require('../src/db');
const { runSeed } = require('../src/seed');
const { createApp } = require('../src/app');
const {
  createScryptQueue,
  generateSessionToken,
  hashSessionToken,
  DEV_SESSION_COOKIE_NAME,
} = require('../src/auth');
const { createLocalStorageAdapter } = require('../src/storage');
const { createImageQueue, runMediaGc } = require('../src/media');
const {
  JOURNAL_LOCK_SUFFIX,
  JOURNAL_SCHEMA_VERSION,
  MediaJournalLockBusyError,
  computeEntrySha256,
  createMediaDeleteJournal,
  flushDeleteJournalOutbox,
  parseAndInspectJournalFile,
} = require('../src/media_journal');
const {
  BACKUP_ENV_FILENAME,
  BACKUP_OUTPUT_LOCK_FILENAME,
  RESTORE_PENDING_CLEANUP_FILENAME,
  BackupOutputLockBusyError,
  hashFileSha256,
  resolveLatestBackupBundleDir,
  recoverLatestValidGeneration,
  runBackup,
  runIntegratedBackup,
  verifyIntegratedBackupBundle,
  restoreIntegratedBackup,
  cleanupPendingRestoreArtifacts,
} = require('../src/backup');

const TEST_ID_SECRET = 'test_secret_key_for_backup_restore_32!';

function makeFastScryptFn() {
  return async (password, salt, keylen) => {
    const h = crypto.createHmac('sha256', salt).update(String(password)).digest();
    if (h.length >= keylen) return h.subarray(0, keylen);
    return Buffer.concat([
      h,
      crypto.createHmac('sha256', salt).update(`ext:${password}`).digest(),
    ]).subarray(0, keylen);
  };
}

async function makeSamplePng(rgb = { r: 30, g: 160, b: 220 }) {
  return sharp({
    create: { width: 320, height: 200, channels: 3, background: rgb },
  })
    .png()
    .toBuffer();
}

function listFilesNoLock(dirPath) {
  if (!fs.existsSync(dirPath)) return [];
  const files = [];
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      files.push(...listFilesNoLock(full));
    } else if (entry.isFile() && entry.name !== '.backup.lock') {
      files.push(full);
    }
  }
  return files.sort();
}

function copyDirRecursiveSync(srcDir, destDir) {
  fs.mkdirSync(destDir, { recursive: true });
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    const src = path.join(srcDir, entry.name);
    const dest = path.join(destDir, entry.name);
    if (entry.isDirectory()) {
      copyDirRecursiveSync(src, dest);
    } else if (entry.isFile()) {
      fs.copyFileSync(src, dest);
    }
  }
}

async function createIsolatedEnvironment(options = {}) {
  const rootDir = options.rootDir || fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-bak-'));
  const dbPath = path.join(rootDir, 'data', 'board.db');
  const assetsDir = path.join(rootDir, 'data', 'assets');
  const journalPath = path.join(rootDir, 'data', 'audit', 'media_delete_journal.jsonl');
  const bundleBaseDir = path.join(rootDir, 'data', 'backups');

  fs.mkdirSync(path.dirname(dbPath), { recursive: true });

  const mediaEnv = options.mediaEnv || 'test';
  const db = createBoardDb({ dbPath });
  if (options.seed !== false) {
    runSeed(db);
  }
  const mediaStorage = createLocalStorageAdapter({ rootDir: assetsDir, envName: mediaEnv });
  const mediaJournal =
    options.mediaJournal !== undefined
      ? options.mediaJournal
      : createMediaDeleteJournal({
          journalPath,
          mediaEnv,
          mirrorPath: options.mirrorJournalPath || null,
        });
  const imageQueue = createImageQueue({ configureOnInit: false });

  let currentNowMs = options.initialNowMs ?? Date.parse('2026-12-01T10:00:00.000Z');
  const nowFn = () => new Date(currentNowMs);

  const server = createApp({
    db,
    idSecret: TEST_ID_SECRET,
    devInsecureCookie: true,
    scryptQueue: createScryptQueue({ scryptFn: makeFastScryptFn() }),
    mediaStorage,
    mediaJournal,
    imageQueue,
    enableImageUpload: true,
    mediaQuotas: { cooldownSeconds: 0, ...(options.mediaQuotas || {}) },
    nowFn,
    quiet: true,
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  function createSession({ username, role = 'user' }) {
    const rawToken = generateSessionToken();
    const tokenHash = hashSessionToken(rawToken);
    const nowIso = nowFn().toISOString();
    const expiresAt = new Date(Date.parse(nowIso) + 7 * 24 * 60 * 60 * 1000).toISOString();
    const user = db.createUserWithSession({
      username,
      passwordHash: 'scrypt-dummy-hash',
      role,
      tokenHash,
      expiresAt,
      nowIso,
      mustChangePassword: false,
    });
    return { user, rawToken, cookie: `${DEV_SESSION_COOKIE_NAME}=${rawToken}` };
  }

  async function uploadAndPost(cookie, { threadId = 1, content, rgb }) {
    const png = await makeSamplePng(rgb);
    const upRes = await fetch(`${baseUrl}/api/media/upload`, {
      method: 'POST',
      headers: { Origin: baseUrl, Cookie: cookie, 'Content-Type': 'image/png' },
      body: png,
    });
    assert.equal(upRes.status, 201);
    const upJson = await upRes.json();

    const postRes = await fetch(`${baseUrl}/api/posts`, {
      method: 'POST',
      headers: { Origin: baseUrl, Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        thread_id: threadId,
        content,
        attachments: [{ asset_id: upJson.asset_id, alt_text: '検証用添付画像' }],
      }),
    });
    assert.equal(postRes.status, 201);
    const postJson = await postRes.json();
    return { assetId: upJson.asset_id, post: postJson.post, variants: upJson.variants };
  }

  async function stop({ cleanupDir = true } = {}) {
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    await new Promise((resolve) => server.close(resolve));
    db.close();
    if (cleanupDir) {
      fs.rmSync(rootDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  }

  return {
    rootDir,
    dbPath,
    assetsDir,
    journalPath,
    bundleBaseDir,
    db,
    mediaStorage,
    mediaJournal,
    server,
    baseUrl,
    setNowIso: (iso) => {
      currentNowMs = Date.parse(iso);
    },
    getNowIso: () => nowFn().toISOString(),
    createSession,
    uploadAndPost,
    stop,
  };
}

test('Phase 3-2b (1/6): アップロード→添付→配信→v5統合バックアップ生成・SHA-256検証E2E', async (t) => {
  const env = await createIsolatedEnvironment();
  t.after(() => env.stop());

  const alice = env.createSession({ username: 'alice_bak1', role: 'user' });
  const item = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: '秘密語 SecretPostText_DoNotLeak を含む検証投稿',
    rgb: { r: 20, g: 120, b: 200 },
  });

  const smRes = await fetch(`${env.baseUrl}/api/media/${item.assetId}/sm`);
  assert.equal(smRes.status, 200);
  assert.equal(smRes.headers.get('cache-control'), 'no-store');
  const mdRes = await fetch(`${env.baseUrl}/api/media/${item.assetId}/md`);
  assert.equal(mdRes.status, 200);

  const bakRes = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    nowIso: env.getNowIso(),
  });

  assert.equal(bakRes.success, true);
  assert.equal(bakRes.mode, 'integrated_v5');
  assert.equal(fs.existsSync(bakRes.dbPath), true);
  assert.equal(fs.existsSync(bakRes.manifestPath), true);
  assert.equal(bakRes.manifest.counts.attached_assets, 1);
  assert.equal(bakRes.manifest.counts.attached_variants, 2);

  // manifest.json に投稿本文・ユーザー名・パスワード等が一切含まれないこと
  const rawManifestText = fs.readFileSync(bakRes.manifestPath, 'utf8');
  assert.equal(rawManifestText.includes('SecretPostText_DoNotLeak'), false);
  assert.equal(rawManifestText.includes('alice_bak1'), false);

  // verifyIntegratedBackupBundle がそのまま通過すること
  const verified = verifyIntegratedBackupBundle(bakRes.bundleDir, { expectedMediaEnv: 'test' });
  assert.equal(verified.valid, true);
  assert.equal(verified.manifest.assets.length, 2);

  // ロック・一時ステージングが残存せず、.backup-env.json + current.json + generations/ 構成で解決できること
  assert.equal(env.mediaStorage.isBackupLockActive(), false);
  const bundleSiblings = fs.readdirSync(env.bundleBaseDir).sort();
  assert.deepEqual(bundleSiblings, [BACKUP_ENV_FILENAME, 'current.json', 'generations']);
  assert.equal(bundleSiblings.includes(BACKUP_OUTPUT_LOCK_FILENAME), false);
  assert.equal(resolveLatestBackupBundleDir(env.bundleBaseDir, { expectedMediaEnv: 'test' }), bakRes.bundleDir);
});

test('Phase 3-2b (2/6): .backup.lock 中の削除は即時 GET 404＋実ファイルGC延期・解除後回収＋スレッド削除即時回収', async (t) => {
  const env = await createIsolatedEnvironment();
  t.after(() => env.stop());

  const alice = env.createSession({ username: 'alice_bak2', role: 'user' });
  const admin = env.createSession({ username: 'admin_bak2', role: 'admin' });

  const postItem = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: '投稿論理削除対象のテキスト本文_PrivateText2',
    rgb: { r: 200, g: 50, b: 60 },
  });

  const thRes = await fetch(`${env.baseUrl}/api/admin/threads`, {
    method: 'POST',
    headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ categoryId: 1, title: '物理削除検証スレ' }),
  });
  assert.equal(thRes.status, 201);
  const newThreadId = (await thRes.json()).thread.id;
  const threadItem = await env.uploadAndPost(alice.cookie, {
    threadId: newThreadId,
    content: 'スレッド物理削除対象のテキスト',
    rgb: { r: 50, g: 200, b: 80 },
  });

  // .backup.lock 取得中に投稿論理削除を実行
  env.mediaStorage.acquireBackupLock({ holder: 'test-bak-lock' });
  env.setNowIso('2026-12-01T10:02:00.000Z');
  const delPostRes = await fetch(`${env.baseUrl}/api/admin/posts/${postItem.post.id}/delete`, {
    method: 'POST',
    headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  });
  assert.equal(delPostRes.status, 200);

  // Web配信は即座に 404 になる一方、.backup.lock 中のため実ファイルは保持される
  const immediateGet = await fetch(`${env.baseUrl}/api/media/${postItem.assetId}/sm`);
  assert.equal(immediateGet.status, 404);
  const filesWhileLocked = listFilesNoLock(env.assetsDir);
  assert.equal(filesWhileLocked.some((f) => f.includes(postItem.assetId)), true);

  // .backup.lock 解除後はスレッド削除トリガの GC でまとめて実ファイルが消えること
  env.mediaStorage.releaseBackupLock();
  env.setNowIso('2026-12-01T10:03:00.000Z');
  const purgeRes = await fetch(`${env.baseUrl}/api/admin/threads/${newThreadId}`, {
    method: 'DELETE',
    headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ confirmTitle: '物理削除検証スレ', expectedPostCount: 1 }),
  });
  assert.equal(purgeRes.status, 200);

  const filesAfterUnlockGc = listFilesNoLock(env.assetsDir);
  assert.equal(filesAfterUnlockGc.some((f) => f.includes(postItem.assetId)), false);
  assert.equal(filesAfterUnlockGc.some((f) => f.includes(threadItem.assetId)), false);

  // DB状態と削除ジャーナル確認（本文・ユーザー名は一切記録されない）
  const entries = env.mediaJournal.readEntries();
  assert.equal(entries.length, 2);
  assert.equal(entries[0].action, 'admin_delete_post');
  assert.deepEqual(entries[0].assets, [postItem.assetId]);
  assert.equal(entries[1].action, 'admin_purge_thread');
  assert.deepEqual(entries[1].assets, [threadItem.assetId]);

  const rawJournal = fs.readFileSync(env.journalPath, 'utf8');
  assert.equal(rawJournal.includes('PrivateText2'), false);
  assert.equal(rawJournal.includes('alice_bak2'), false);
});

test('Phase 3-2b (3/6): ステージング失敗時は既存latest無傷＋改ざんバンドルはリストア前fail-closed拒否', async (t) => {
  const env = await createIsolatedEnvironment();
  t.after(() => env.stop());

  const alice = env.createSession({ username: 'alice_bak3', role: 'user' });
  const item = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'Gen1 有効バックアップ投稿',
    rgb: { r: 90, g: 90, b: 220 },
  });

  const gen1 = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    nowIso: '2026-12-01T10:00:00.000Z',
  });
  const gen1DbSha = hashFileSha256(gen1.dbPath);

  // 3a. promote直前フックで障害発生 -> latest は Gen1 のまま無傷 & .staging-* 不残存
  assert.throws(
    () =>
      runIntegratedBackup({
        srcPath: env.dbPath,
        bundleBaseDir: env.bundleBaseDir,
        assetsDir: env.assetsDir,
        mediaEnv: 'test',
        journalPath: env.journalPath,
        nowIso: '2026-12-01T10:05:00.000Z',
        beforePromoteHook: () => {
          throw new Error('simulated_staging_failure');
        },
      }),
    /simulated_staging_failure/
  );
  assert.equal(hashFileSha256(gen1.dbPath), gen1DbSha);
  assert.deepEqual(fs.readdirSync(env.bundleBaseDir).sort(), [BACKUP_ENV_FILENAME, 'current.json', 'generations']);
  assert.deepEqual(fs.readdirSync(path.join(env.bundleBaseDir, 'generations')), [gen1.generationId]);
  assert.equal(env.mediaStorage.isBackupLockActive(), false);

  // .backup.lock 有効中は restoreIntegratedBackup も拒否されること
  env.mediaStorage.acquireBackupLock({ holder: 'restore-guard-test' });
  try {
    assert.throws(
      () =>
        restoreIntegratedBackup({
          bundleDir: gen1.bundleDir,
          destDbPath: env.dbPath,
          destAssetsDir: env.assetsDir,
          journalPath: env.journalPath,
          expectedMediaEnv: 'test',
        }),
      /バックアップロック中/
    );
  } finally {
    env.mediaStorage.releaseBackupLock();
  }

  // 3b. 改ざんケース群はすべて verifyIntegratedBackupBundle / restoreIntegratedBackup で fail-closed
  const restoreTargetRoot = path.join(env.rootDir, 'restore_guard_target');
  const guardDbPath = path.join(restoreTargetRoot, 'board.db');
  const guardAssetsDir = path.join(restoreTargetRoot, 'assets');
  fs.mkdirSync(restoreTargetRoot, { recursive: true });
  fs.writeFileSync(guardDbPath, 'UNCHANGED_DB_MARKER');

  // 改ざん1: 画像ファイル 1 バイト改変
  const tamperedImgDir = path.join(env.rootDir, 'tamper_img');
  copyDirRecursiveSync(gen1.bundleDir, tamperedImgDir);
  const smKey = gen1.manifest.assets.find((a) => a.variant === 'sm').object_key;
  const smFilePath = path.join(tamperedImgDir, 'assets', ...smKey.split('/'));
  const imgBuf = fs.readFileSync(smFilePath);
  imgBuf[0] = imgBuf[0] ^ 0xff;
  fs.writeFileSync(smFilePath, imgBuf);
  assert.throws(() => verifyIntegratedBackupBundle(tamperedImgDir, { expectedMediaEnv: 'test' }), /SHA-256/);
  assert.throws(
    () =>
      restoreIntegratedBackup({
        bundleDir: tamperedImgDir,
        destDbPath: guardDbPath,
        destAssetsDir: guardAssetsDir,
        journalPath: env.journalPath,
        expectedMediaEnv: 'test',
      }),
    /SHA-256/
  );
  assert.equal(fs.readFileSync(guardDbPath, 'utf8'), 'UNCHANGED_DB_MARKER');

  // 改ざん2: manifest の db.sha256 偽装
  const tamperedManifestDir = path.join(env.rootDir, 'tamper_manifest');
  copyDirRecursiveSync(gen1.bundleDir, tamperedManifestDir);
  const mObj = JSON.parse(fs.readFileSync(path.join(tamperedManifestDir, 'manifest.json'), 'utf8'));
  mObj.db.sha256 = '0'.repeat(64);
  fs.writeFileSync(path.join(tamperedManifestDir, 'manifest.json'), JSON.stringify(mObj));
  assert.throws(() => verifyIntegratedBackupBundle(tamperedManifestDir), /SHA-256/);

  // 改ざん3: バンドル assets 内へ未宣言ファイル混入
  const strayFileDir = path.join(env.rootDir, 'tamper_stray');
  copyDirRecursiveSync(gen1.bundleDir, strayFileDir);
  fs.writeFileSync(path.join(strayFileDir, 'assets', 'stray_unlisted.webp'), 'junk');
  assert.throws(() => verifyIntegratedBackupBundle(strayFileDir), /ファイル数/);

  // 改ざん4: included=false 改変＋不正ジャーナル残存、または破損行混入の双方を fail-closed 拒否
  const strayJournalDir = path.join(env.rootDir, 'tamper_journal');
  copyDirRecursiveSync(gen1.bundleDir, strayJournalDir);
  const mjObj = JSON.parse(fs.readFileSync(path.join(strayJournalDir, 'manifest.json'), 'utf8'));
  mjObj.journal.included = false;
  fs.writeFileSync(path.join(strayJournalDir, 'manifest.json'), JSON.stringify(mjObj));
  fs.writeFileSync(path.join(strayJournalDir, 'audit', 'media_delete_journal.jsonl'), '{corrupt\n');
  assert.throws(() => verifyIntegratedBackupBundle(strayJournalDir), /ジャーナル/);

  // 3c. live storage から画像実ファイルが欠落した場合、runIntegratedBackup が中断し既存 latest は無傷
  fs.rmSync(path.join(env.assetsDir, ...smKey.split('/')));
  assert.throws(
    () =>
      runIntegratedBackup({
        srcPath: env.dbPath,
        bundleBaseDir: env.bundleBaseDir,
        assetsDir: env.assetsDir,
        mediaEnv: 'test',
        journalPath: env.journalPath,
        nowIso: '2026-12-01T10:06:00.000Z',
      }),
    /ENOENT|見つかりません/
  );
  assert.equal(verifyIntegratedBackupBundle(gen1.bundleDir).valid, true);
});

test('Phase 3-2b (4/6): 旧世代リストア＋削除ジャーナルリプレイ（再公開ゼロ・破損参照ゼロ・全セッション失効）', async (t) => {
  const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-restore-'));
  let env1 = null;
  let env1Stopped = false;
  let app2 = null;
  let db2 = null;
  t.after(async () => {
    if (app2) {
      if (typeof app2.closeAllConnections === 'function') {
        app2.closeAllConnections();
      }
      await new Promise((resolve) => app2.close(resolve));
    }
    if (db2) {
      db2.close();
    }
    if (env1 && !env1Stopped) {
      await env1.stop({ cleanupDir: false });
    }
    fs.rmSync(sharedRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  env1 = await createIsolatedEnvironment({
    rootDir: sharedRoot,
    initialNowMs: Date.parse('2026-12-01T10:00:00.000Z'),
  });

  const alice = env1.createSession({ username: 'alice_r', role: 'user' });
  const admin = env1.createSession({ username: 'admin_r', role: 'admin' });

  const keepItem = await env1.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'Gen1残存画像つき投稿A',
    rgb: { r: 40, g: 180, b: 90 },
  });
  const deleteAfterGen1Item = await env1.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'Gen1時点では存在し、Gen1後に削除された投稿B',
    rgb: { r: 220, g: 40, b: 40 },
  });

  // Gen1 統合バックアップ作成（keepItem と deleteAfterGen1Item 両方を含む）
  const gen1SnapDir = path.join(sharedRoot, 'gen1_archive');
  const bakRes = runIntegratedBackup({
    srcPath: env1.dbPath,
    bundleBaseDir: env1.bundleBaseDir,
    assetsDir: env1.assetsDir,
    mediaEnv: 'test',
    journalPath: env1.journalPath,
    nowIso: '2026-12-01T10:00:00.000Z',
  });
  copyDirRecursiveSync(bakRes.bundleDir, gen1SnapDir);

  // T2: Gen1 より後に投稿Bを管理削除（削除ジャーナル記録＋GC）＆投稿Cを新規作成
  env1.setNowIso('2026-12-01T10:05:00.000Z');
  const delBRes = await fetch(`${env1.baseUrl}/api/admin/posts/${deleteAfterGen1Item.post.id}/delete`, {
    method: 'POST',
    headers: { Origin: env1.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  });
  assert.equal(delBRes.status, 200);

  const postAfterGen1Item = await env1.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'Gen1後に新規投稿された投稿C',
    rgb: { r: 120, g: 120, b: 120 },
  });

  const keepKeySmBefore = env1.db.getMediaAssetById(keepItem.assetId).variants.find((v) => v.variant === 'sm').sha256;

  // サーバー停止後、Gen1 バックアップからリストア
  await env1.stop({ cleanupDir: false });
  env1Stopped = true;

  const restoreRes = restoreIntegratedBackup({
    bundleDir: gen1SnapDir,
    destDbPath: env1.dbPath,
    destAssetsDir: env1.assetsDir,
    journalPath: env1.journalPath,
    expectedMediaEnv: 'test',
    nowIso: '2026-12-01T10:10:00.000Z',
  });

  assert.equal(restoreRes.success, true);
  assert.equal(restoreRes.journalEntriesReplayed, 1);
  assert.equal(restoreRes.replayedSoftDeletedPosts, 1);
  assert.equal(restoreRes.replayedAssetsCount, 1);
  assert.equal(restoreRes.replayedDetachedCount, 1);
  assert.equal(restoreRes.remainingAttachedVariants, 2); // keepItem の sm/md のみ残存

  // 実ストレージ上に残っているのは keepItem のファイルのみ（deleteAfterGen1Item・postAfterGen1Item ともに不在）
  const restoredDiskFiles = listFilesNoLock(env1.assetsDir);
  assert.equal(restoredDiskFiles.length, 2);
  assert.equal(restoredDiskFiles.every((f) => f.includes(keepItem.assetId)), true);
  assert.equal(restoredDiskFiles.some((f) => f.includes(deleteAfterGen1Item.assetId)), false);
  assert.equal(restoredDiskFiles.some((f) => f.includes(postAfterGen1Item.assetId)), false);

  // サーバー再起動して HTTP / DB 上の挙動を検証
  db2 = createBoardDb({ dbPath: env1.dbPath });
  const storage2 = createLocalStorageAdapter({ rootDir: env1.assetsDir, envName: 'test' });
  app2 = createApp({
    db: db2,
    idSecret: TEST_ID_SECRET,
    devInsecureCookie: true,
    scryptQueue: createScryptQueue({ scryptFn: makeFastScryptFn() }),
    mediaStorage: storage2,
    mediaJournal: createMediaDeleteJournal({ journalPath: env1.journalPath }),
    imageQueue: createImageQueue({ configureOnInit: false }),
    enableImageUpload: true,
    mediaQuotas: { cooldownSeconds: 0 },
    quiet: true,
  });
  await new Promise((resolve) => app2.listen(0, '127.0.0.1', resolve));
  const baseUrl2 = `http://127.0.0.1:${app2.address().port}`;

  // 全セッション失効確認
  const oldSessionUpload = await fetch(`${baseUrl2}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: baseUrl2, Cookie: alice.cookie, 'Content-Type': 'image/png' },
    body: await makeSamplePng(),
  });
  assert.equal(oldSessionUpload.status, 401);

  // keepItem は 200 OK & SHA-256 一致、削除済み deleteAfterGen1Item は 404（再公開ゼロ）
  const keepGet = await fetch(`${baseUrl2}/api/media/${keepItem.assetId}/sm`);
  assert.equal(keepGet.status, 200);
  const keepBytes = Buffer.from(await keepGet.arrayBuffer());
  assert.equal(crypto.createHash('sha256').update(keepBytes).digest('hex'), keepKeySmBefore);

  const deletedGet = await fetch(`${baseUrl2}/api/media/${deleteAfterGen1Item.assetId}/sm`);
  assert.equal(deletedGet.status, 404);

  // スレッド一覧上の添付参照も破損ゼロ、削除済み投稿Bの本文・投稿者名も再公開されないこと
  const threadRes = await fetch(`${baseUrl2}/api/threads/1`);
  assert.equal(threadRes.status, 200);
  const threadJson = await threadRes.json();
  const postA = threadJson.posts.find((p) => p.id === keepItem.post.id);
  const postB = threadJson.posts.find((p) => p.id === deleteAfterGen1Item.post.id);
  assert.equal(postA.attachments.length, 1);
  assert.equal(postA.attachments[0].assetId, keepItem.assetId);
  assert.equal(postB.is_deleted, 1);
  assert.equal(postB.content, 'この投稿は削除されました。');
  assert.equal(postB.author_name, '削除済み');
  assert.equal(postB.attachments.length, 0);
  assert.equal(db2.getMediaAssetById(deleteAfterGen1Item.assetId).status, 'deleted');
});

test('Phase 3-2b (5/6): v5->v1.2 ロールバック制約・再昇格時孤立メディア補正・legacy cron非上書き', async (t) => {
  const env = await createIsolatedEnvironment();
  t.after(() => env.stop());

  const alice = env.createSession({ username: 'alice_rb', role: 'user' });
  const item1 = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'ロールバック制約用投稿1',
    rgb: { r: 200, g: 140, b: 30 },
  });
  const item2 = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'ロールバック中に論理削除される投稿2',
    rgb: { r: 60, g: 140, b: 200 },
  });

  // Gen1 統合バックアップ作成
  const bakRes = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    nowIso: '2026-12-01T10:00:00.000Z',
  });
  const latestManifestBefore = fs.readFileSync(bakRes.manifestPath, 'utf8');

  // 5a. ON DELETE RESTRICT により、v1.2相当の生の DELETE FROM posts は外部キー制約で阻止されること
  const rawConn = new DatabaseSync(env.dbPath);
  rawConn.exec('PRAGMA foreign_keys = ON;');
  try {
    assert.throws(
      () => rawConn.prepare('DELETE FROM posts WHERE id = ?').run(item1.post.id),
      /FOREIGN KEY constraint failed/
    );

    // 5b. ロールバック中に v1.2 コードが detachMedia なしで is_deleted = 1 にした状態を模擬
    rawConn.prepare('UPDATE posts SET is_deleted = 1 WHERE id = ?').run(item2.post.id);
  } finally {
    rawConn.close();
  }

  // v5 復帰時の補正 + 削除ジャーナル記録 + GC
  const recNow = '2026-12-01T10:15:00.000Z';
  const rec = env.db.reconcileOrphanedDeletedPostMedia(recNow);
  assert.equal(rec.reconciledPosts, 1);
  assert.equal(rec.detachedMedia.length, 1);
  assert.equal(rec.detachedMedia[0].assetId, item2.assetId);

  env.mediaJournal.appendEntry({
    action: 'startup_reconcile',
    deletedAt: recNow,
    threadId: null,
    postIds: [],
    assets: rec.detachedMedia.map((m) => m.assetId),
  });
  const gcAfterRec = runMediaGc({ db: env.db, storage: env.mediaStorage, nowIso: recNow });
  assert.equal(gcAfterRec.deletedCount, 1);
  assert.equal(env.db.getMediaAssetById(item2.assetId).status, 'deleted');
  assert.equal((await fetch(`${env.baseUrl}/api/media/${item2.assetId}/sm`)).status, 404);

  // 5c. 従来の runBackup (v4 cron 相当) を実行しても backups/latest は一切上書きされないこと
  const legacyDestPath = path.join(env.rootDir, 'data', 'board_backup_legacy.db');
  const legacyRes = runBackup({ srcPath: env.dbPath, destPath: legacyDestPath });
  assert.equal(legacyRes.success, true);
  assert.equal(fs.existsSync(legacyDestPath), true);
  assert.equal(fs.readFileSync(bakRes.manifestPath, 'utf8'), latestManifestBefore);
});

test('Phase 3-2b (6/6): moderate.js CLI 隔離動作（delete / purge-tree / purge-thread / reconcile-media / media-gc）', async (t) => {
  const env = await createIsolatedEnvironment();
  t.after(() => env.stop());

  const alice = env.createSession({ username: 'alice_cli', role: 'user' });
  const admin = env.createSession({ username: 'admin_cli', role: 'admin' });

  const itemDel = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'CLI delete テスト用投稿',
    rgb: { r: 210, g: 20, b: 140 },
  });
  const itemTree = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'CLI purge-tree テスト用投稿',
    rgb: { r: 140, g: 210, b: 20 },
  });

  // スレッド2作成 + 添付投稿
  const th2Res = await fetch(`${env.baseUrl}/api/admin/threads`, {
    method: 'POST',
    headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ categoryId: 1, title: 'CLI purge-thread 対象スレ' }),
  });
  assert.equal(th2Res.status, 201);
  const thread2Id = (await th2Res.json()).thread.id;
  const itemThread = await env.uploadAndPost(alice.cookie, {
    threadId: thread2Id,
    content: 'CLI purge-thread テスト用投稿',
    rgb: { r: 20, g: 90, b: 210 },
  });

  // ロールバック孤立データも1件作る
  const itemOrphan = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'CLI reconcile-media テスト用孤立投稿',
    rgb: { r: 80, g: 80, b: 80 },
  });
  const rawConn = new DatabaseSync(env.dbPath);
  try {
    rawConn.prepare('UPDATE posts SET is_deleted = 1 WHERE id = ?').run(itemOrphan.post.id);
  } finally {
    rawConn.close();
  }

  function runCli(args) {
    return execFileSync(process.execPath, [path.join(PROJECT_ROOT, 'src', 'moderate.js'), ...args], {
      cwd: PROJECT_ROOT,
      env: {
        ...process.env,
        DB_PATH: env.dbPath,
        ASSETS_DIR: env.assetsDir,
        MEDIA_DELETE_JOURNAL_PATH: env.journalPath,
        MEDIA_ENV: 'test',
      },
      encoding: 'utf8',
    });
  }

  // 1. CLI delete
  const outDel = runCli(['delete', String(itemDel.post.id)]);
  assert.match(outDel, /添付画像後処理: detached=1 deleted=1/);

  // 2. CLI purge-tree --force
  const outTree = runCli(['purge-tree', String(itemTree.post.id), '--force']);
  assert.match(outTree, /添付画像後処理: detached=1 deleted=1/);

  // 3. CLI purge-thread --force
  const outTh = runCli(['purge-thread', String(thread2Id), '--force']);
  assert.match(outTh, /添付画像後処理: detached=1 deleted=1/);

  // 4. CLI reconcile-media
  const outRec = runCli(['reconcile-media']);
  assert.match(outRec, /reconciledPosts=1 detached=1/);
  assert.match(outRec, /deleted=1/);

  // 5. .backup.lock 中の CLI media-gc は deferredByLock=true になること
  env.mediaStorage.acquireBackupLock({ holder: 'cli-gc-test' });
  const outGcLocked = runCli(['media-gc']);
  assert.match(outGcLocked, /deferredByLock=true/);
  env.mediaStorage.releaseBackupLock();

  const outGcUnlocked = runCli(['media-gc']);
  assert.match(outGcUnlocked, /deferredByLock=false/);

  // すべての対象アセットの実ファイルが削除済みで、ジャーナルにも4件記録されていること
  assert.equal(listFilesNoLock(env.assetsDir).length, 0);
  const journalEntries = env.mediaJournal.readEntries();
  assert.deepEqual(
    journalEntries.map((e) => e.action),
    ['cli_delete', 'cli_purge_tree', 'cli_purge_thread', 'cli_reconcile']
  );
});

test('Phase 3-4 P1-1: 画像あり・画像なし投稿削除とスレッド物理削除の復元時再適用（子返信・無関係投稿は保持）', async (t) => {
  const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-p11-'));
  let env = null;
  let envStopped = false;
  let dbAfter = null;
  t.after(async () => {
    if (dbAfter) dbAfter.close();
    if (env && !envStopped) await env.stop({ cleanupDir: false });
    fs.rmSync(sharedRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  env = await createIsolatedEnvironment({
    rootDir: sharedRoot,
    initialNowMs: Date.parse('2026-12-01T10:00:00.000Z'),
  });
  const alice = env.createSession({ username: 'p11_alice', role: 'user' });
  const admin = env.createSession({ username: 'p11_admin', role: 'admin' });

  // 1. 画像あり親投稿 ＋ 残すべき子返信
  const parentImg = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'P1-1_画像付き削除親本文_MustHide',
    rgb: { r: 210, g: 50, b: 50 },
  });
  const replyToImgRes = await fetch(`${env.baseUrl}/api/posts`, {
    method: 'POST',
    headers: { Origin: env.baseUrl, Cookie: alice.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      thread_id: 1,
      parent_id: parentImg.post.id,
      content: '残るべき子返信1_KeepMe',
    }),
  });
  assert.equal(replyToImgRes.status, 201);
  const childOfImg = (await replyToImgRes.json()).post;

  // 2. 画像なし親投稿 ＋ 残すべき子返信 ＋ 無関係投稿
  const txtParentRes = await fetch(`${env.baseUrl}/api/posts`, {
    method: 'POST',
    headers: { Origin: env.baseUrl, Cookie: alice.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      thread_id: 1,
      content: 'P1-1_画像なし削除親本文_MustHideTextOnly',
    }),
  });
  assert.equal(txtParentRes.status, 201);
  const textOnlyParent = (await txtParentRes.json()).post;

  const replyToTxtRes = await fetch(`${env.baseUrl}/api/posts`, {
    method: 'POST',
    headers: { Origin: env.baseUrl, Cookie: alice.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      thread_id: 1,
      parent_id: textOnlyParent.id,
      content: '残るべき子返信2_KeepMe',
    }),
  });
  assert.equal(replyToTxtRes.status, 201);
  const childOfTxt = (await replyToTxtRes.json()).post;

  const unrelatedRes = await fetch(`${env.baseUrl}/api/posts`, {
    method: 'POST',
    headers: { Origin: env.baseUrl, Cookie: alice.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ thread_id: 1, content: '無関係な投稿_KeepMe' }),
  });
  assert.equal(unrelatedRes.status, 201);
  const unrelatedPost = (await unrelatedRes.json()).post;

  // 3. 物理削除予定スレッド＋投稿（画像付き）
  const th2Res = await fetch(`${env.baseUrl}/api/admin/threads`, {
    method: 'POST',
    headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ categoryId: 1, title: 'P1-1物理削除スレ' }),
  });
  assert.equal(th2Res.status, 201);
  const thread2 = (await th2Res.json()).thread;
  const thread2Item = await env.uploadAndPost(alice.cookie, {
    threadId: thread2.id,
    content: 'P1-1スレッド物理削除本文_PurgeMe',
    rgb: { r: 30, g: 30, b: 220 },
  });

  // Gen1 統合バックアップ作成
  const gen1Copy = path.join(sharedRoot, 'gen1_snapshot');
  const gen1 = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    nowIso: '2026-12-01T10:01:00.000Z',
  });
  copyDirRecursiveSync(gen1.bundleDir, gen1Copy);

  // Gen1後に削除を実行: 画像あり親削除・画像なし親削除・スレッド物理削除
  env.setNowIso('2026-12-01T10:05:00.000Z');
  assert.equal(
    (
      await fetch(`${env.baseUrl}/api/admin/posts/${parentImg.post.id}/delete`, {
        method: 'POST',
        headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
        body: '{}',
      })
    ).status,
    200
  );
  env.setNowIso('2026-12-01T10:06:00.000Z');
  assert.equal(
    (
      await fetch(`${env.baseUrl}/api/admin/posts/${textOnlyParent.id}/delete`, {
        method: 'POST',
        headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
        body: '{}',
      })
    ).status,
    200
  );
  env.setNowIso('2026-12-01T10:07:00.000Z');
  assert.equal(
    (
      await fetch(`${env.baseUrl}/api/admin/threads/${thread2.id}`, {
        method: 'DELETE',
        headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirmTitle: 'P1-1物理削除スレ', expectedPostCount: 1 }),
      })
    ).status,
    200
  );

  // 停止して Gen1 から復元
  await env.stop({ cleanupDir: false });
  envStopped = true;

  const restoreRes = restoreIntegratedBackup({
    bundleDir: gen1Copy,
    destDbPath: env.dbPath,
    destAssetsDir: env.assetsDir,
    journalPath: env.journalPath,
    expectedMediaEnv: 'test',
    nowIso: '2026-12-01T10:10:00.000Z',
  });
  assert.equal(restoreRes.replayedSoftDeletedPosts, 2);
  assert.equal(restoreRes.replayedPurgedThreads, 1);

  dbAfter = createBoardDb({ dbPath: env.dbPath });
  const th1Detail = dbAfter.getThreadDetail(1);
  const serializedTh1 = JSON.stringify(th1Detail);

  // 元本文・元投稿者名が一覧/詳細に出ないこと
  assert.equal(serializedTh1.includes('MustHide'), false);
  assert.equal(serializedTh1.includes('MustHideTextOnly'), false);
  assert.equal(serializedTh1.includes('p11_alice'), true); // 残る子返信・無関係投稿の投稿者

  const rParentImg = th1Detail.posts.find((p) => p.id === parentImg.post.id);
  const rTextOnly = th1Detail.posts.find((p) => p.id === textOnlyParent.id);
  const rChildImg = th1Detail.posts.find((p) => p.id === childOfImg.id);
  const rChildTxt = th1Detail.posts.find((p) => p.id === childOfTxt.id);
  const rUnrelated = th1Detail.posts.find((p) => p.id === unrelatedPost.id);

  assert.equal(rParentImg.is_deleted, 1);
  assert.equal(rParentImg.author_name, '削除済み');
  assert.equal(rParentImg.attachments.length, 0);
  assert.equal(rTextOnly.is_deleted, 1);
  assert.equal(rTextOnly.author_name, '削除済み');

  // 子返信・無関係投稿は完全保持され、スレッド2は完全非公開
  assert.equal(rChildImg.is_deleted, 0);
  assert.equal(rChildImg.content, '残るべき子返信1_KeepMe');
  assert.equal(rChildTxt.is_deleted, 0);
  assert.equal(rChildTxt.content, '残るべき子返信2_KeepMe');
  assert.equal(rUnrelated.is_deleted, 0);
  assert.equal(rUnrelated.content, '無関係な投稿_KeepMe');
  assert.equal(dbAfter.getThreadDetail(thread2.id), null);
  assert.equal(dbAfter.getDeliverableMediaVariant({ assetId: parentImg.assetId, variant: 'sm' }), null);
  assert.equal(dbAfter.getDeliverableMediaVariant({ assetId: thread2Item.assetId, variant: 'sm' }), null);
});

test('Phase 3-4 P1-2: 削除記録欠落・古い記録・ミラー不一致を公開先切替前に拒否し、隔離展開のみ許可すること', async (t) => {
  const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-p12-'));
  const mirrorPath = path.join(sharedRoot, 'mirror_audit', 'media_delete_journal.jsonl');
  let env = null;
  let envStopped = false;
  t.after(async () => {
    if (env && !envStopped) await env.stop({ cleanupDir: false });
    fs.rmSync(sharedRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  env = await createIsolatedEnvironment({
    rootDir: sharedRoot,
    mirrorJournalPath: mirrorPath,
    initialNowMs: Date.parse('2026-12-01T11:00:00.000Z'),
  });
  const alice = env.createSession({ username: 'p12_alice', role: 'user' });
  const admin = env.createSession({ username: 'p12_admin', role: 'admin' });

  const item1 = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'P1-2 Gen1時点削除予定',
    rgb: { r: 20, g: 180, b: 180 },
  });
  const item2 = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'P1-2 Gen2時点削除予定',
    rgb: { r: 180, g: 180, b: 20 },
  });

  // Gen1 (seq=0)
  const gen1Dir = path.join(sharedRoot, 'snap_gen1');
  const gen1 = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    mirrorJournalPath: mirrorPath,
    nowIso: '2026-12-01T11:01:00.000Z',
  });
  copyDirRecursiveSync(gen1.bundleDir, gen1Dir);
  const staleSeq0JournalPath = path.join(sharedRoot, 'stale_seq0.jsonl');
  fs.copyFileSync(env.journalPath, staleSeq0JournalPath);

  // item1削除 -> seq=1 の時点で Gen2 を作成
  env.setNowIso('2026-12-01T11:02:00.000Z');
  assert.equal(
    (
      await fetch(`${env.baseUrl}/api/admin/posts/${item1.post.id}/delete`, {
        method: 'POST',
        headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
        body: '{}',
      })
    ).status,
    200
  );
  const gen2Dir = path.join(sharedRoot, 'snap_gen2');
  const gen2 = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    mirrorJournalPath: mirrorPath,
    nowIso: '2026-12-01T11:03:00.000Z',
  });
  copyDirRecursiveSync(gen2.bundleDir, gen2Dir);

  // Gen2 後に item2 削除 -> ライブ & ミラーは seq=2
  env.setNowIso('2026-12-01T11:04:00.000Z');
  assert.equal(
    (
      await fetch(`${env.baseUrl}/api/admin/posts/${item2.post.id}/delete`, {
        method: 'POST',
        headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
        body: '{}',
      })
    ).status,
    200
  );
  await env.stop({ cleanupDir: false });
  envStopped = true;

  // 公開先ターゲット（切替前に異常終了時は1バイトも変更されないことを確認）
  const pubRoot = path.join(sharedRoot, 'pub_target');
  const pubDb = path.join(pubRoot, 'board.db');
  const pubAssets = path.join(pubRoot, 'assets');
  fs.mkdirSync(pubAssets, { recursive: true });
  fs.writeFileSync(pubDb, 'LIVE_DB_UNTOUCHED_MARKER');
  fs.writeFileSync(path.join(pubAssets, 'marker.txt'), 'LIVE_ASSETS_UNTOUCHED');

  // 1. 新規ディレクトリで最新削除記録不在 -> 異常終了・無変更
  assert.throws(
    () =>
      restoreIntegratedBackup({
        bundleDir: gen1Dir,
        destDbPath: pubDb,
        destAssetsDir: pubAssets,
        journalPath: path.join(sharedRoot, 'nonexistent_dir', 'missing.jsonl'),
        expectedMediaEnv: 'test',
      }),
    /最新の削除記録.*見つからない/
  );
  assert.equal(fs.readFileSync(pubDb, 'utf8'), 'LIVE_DB_UNTOUCHED_MARKER');
  assert.equal(fs.readFileSync(path.join(pubAssets, 'marker.txt'), 'utf8'), 'LIVE_ASSETS_UNTOUCHED');

  // 2. Gen2 (lastSeq=1) に対して古い seq=0 ジャーナルを指定 -> 連番不足で異常終了・無変更
  assert.throws(
    () =>
      restoreIntegratedBackup({
        bundleDir: gen2Dir,
        destDbPath: pubDb,
        destAssetsDir: pubAssets,
        journalPath: staleSeq0JournalPath,
        expectedMediaEnv: 'test',
      }),
    /最新削除記録が欠落/
  );
  assert.equal(fs.readFileSync(pubDb, 'utf8'), 'LIVE_DB_UNTOUCHED_MARKER');

  // 3. Gen1 (lastSeq=0) に古い seq=0 ジャーナルを渡しても、ミラー(seq=2)と突き合わせて不足を検知し拒否すること
  assert.throws(
    () =>
      restoreIntegratedBackup({
        bundleDir: gen1Dir,
        destDbPath: pubDb,
        destAssetsDir: pubAssets,
        journalPath: staleSeq0JournalPath,
        mirrorJournalPath: mirrorPath,
        expectedMediaEnv: 'test',
      }),
    /ミラー側.*主記録が欠落/
  );
  assert.equal(fs.readFileSync(pubDb, 'utf8'), 'LIVE_DB_UNTOUCHED_MARKER');

  // 4. allowIncompleteJournal=true を公開先へ使おうとしたら拒否
  assert.throws(
    () =>
      restoreIntegratedBackup({
        bundleDir: gen1Dir,
        destDbPath: pubDb,
        destAssetsDir: pubAssets,
        journalPath: path.join(sharedRoot, 'missing.jsonl'),
        expectedMediaEnv: 'test',
        allowIncompleteJournal: true,
      }),
    /isolated-dir/
  );

  // 5. --isolated-dir + --allow-incomplete-journal なら公開先無変更のまま隔離先にのみ展開できること
  const isoOutDir = path.join(sharedRoot, 'isolated_inspect_only');
  const isoRes = restoreIntegratedBackup({
    bundleDir: gen1Dir,
    destDbPath: pubDb,
    destAssetsDir: pubAssets,
    journalPath: path.join(sharedRoot, 'missing.jsonl'),
    expectedMediaEnv: 'test',
    isolatedDir: isoOutDir,
    allowIncompleteJournal: true,
  });
  assert.equal(isoRes.isolatedRestore, true);
  assert.equal(fs.existsSync(path.join(isoOutDir, 'data', 'board.db')), true);
  assert.equal(fs.readFileSync(pubDb, 'utf8'), 'LIVE_DB_UNTOUCHED_MARKER');

  // 6. 完全な最新削除記録(seq=2)を使った別先復元なら削除済み2件とも確実に非公開となること
  const cleanPubRoot = path.join(sharedRoot, 'clean_pub_restore');
  const okRes = restoreIntegratedBackup({
    bundleDir: gen1Dir,
    destDbPath: path.join(cleanPubRoot, 'board.db'),
    destAssetsDir: path.join(cleanPubRoot, 'assets'),
    journalPath: env.journalPath,
    mirrorJournalPath: mirrorPath,
    expectedMediaEnv: 'test',
  });
  assert.equal(okRes.replayedSoftDeletedPosts, 2);
  const checkDb = createBoardDb({ dbPath: path.join(cleanPubRoot, 'board.db') });
  try {
    assert.equal(checkDb.getDeliverableMediaVariant({ assetId: item1.assetId, variant: 'sm' }), null);
    assert.equal(checkDb.getDeliverableMediaVariant({ assetId: item2.assetId, variant: 'sm' }), null);
  } finally {
    checkDb.close();
  }
});

test('Phase 3-4 P1-3: 削除記録書込失敗時の即時遮断・Outbox永続化・バックアップ拒否・再試行重複排除・復元非公開', async (t) => {
  const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-p13-'));
  let env = null;
  let envStopped = false;
  let dbRestored = null;
  t.after(async () => {
    if (dbRestored) dbRestored.close();
    if (env && !envStopped) await env.stop({ cleanupDir: false });
    fs.rmSync(sharedRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  env = await createIsolatedEnvironment({
    rootDir: sharedRoot,
    initialNowMs: Date.parse('2026-12-01T12:00:00.000Z'),
  });
  const alice = env.createSession({ username: 'p13_alice', role: 'user' });
  const admin = env.createSession({ username: 'p13_admin', role: 'admin' });

  const itemImg = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'P1-3障害中画像削除_HideMe',
    rgb: { r: 240, g: 80, b: 10 },
  });
  const postTxtRes = await fetch(`${env.baseUrl}/api/posts`, {
    method: 'POST',
    headers: { Origin: env.baseUrl, Cookie: alice.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ thread_id: 1, content: 'P1-3障害中文字削除_HideMeTxt' }),
  });
  const postTxt = (await postTxtRes.json()).post;
  const postCliRes = await fetch(`${env.baseUrl}/api/posts`, {
    method: 'POST',
    headers: { Origin: env.baseUrl, Cookie: alice.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ thread_id: 1, content: 'P1-3障害中CLI削除_HideMeCli' }),
  });
  const postCli = (await postCliRes.json()).post;

  // Gen1 正常バックアップ取得（この時点のクリーンなジャーナルを退避）
  const gen1Copy = path.join(sharedRoot, 'gen1_snap');
  const gen1 = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    nowIso: '2026-12-01T12:01:00.000Z',
  });
  copyDirRecursiveSync(gen1.bundleDir, gen1Copy);
  const savedPreFaultJournal = fs.readFileSync(env.journalPath);

  // 障害発生模擬: journalPath をディレクトリへ置換し書込を失敗させる
  fs.rmSync(env.journalPath, { force: true });
  fs.mkdirSync(env.journalPath, { recursive: true });

  env.setNowIso('2026-12-01T12:05:00.000Z');
  const delImgRes = await fetch(`${env.baseUrl}/api/admin/posts/${itemImg.post.id}/delete`, {
    method: 'POST',
    headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
    body: '{}',
  });
  assert.equal(delImgRes.status, 200);
  assert.equal((await fetch(`${env.baseUrl}/api/media/${itemImg.assetId}/sm`)).status, 404);
  assert.equal(env.server.getMediaMetrics().journalWriteErrors, 1);
  assert.equal(env.server.getMediaMetrics().pendingDeleteJournalOutbox, 1);

  // 再削除しても alreadyDeleted で諦めず Outbox 未転記が残っている限り再挑戦する
  const retrySameRes = await fetch(`${env.baseUrl}/api/admin/posts/${itemImg.post.id}/delete`, {
    method: 'POST',
    headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
    body: '{}',
  });
  assert.equal(retrySameRes.status, 200);
  assert.equal(env.server.getMediaMetrics().journalWriteErrors, 2);
  assert.equal(env.server.getMediaMetrics().pendingDeleteJournalOutbox, 1);

  // 画像なし削除も同様
  const delTxtRes = await fetch(`${env.baseUrl}/api/admin/posts/${postTxt.id}/delete`, {
    method: 'POST',
    headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
    body: '{}',
  });
  assert.equal(delTxtRes.status, 200);
  assert.equal(env.server.getMediaMetrics().pendingDeleteJournalOutbox, 2);

  // CLI moderate.js delete も外部ジャーナル失敗時は非0終了＋Outbox永続＋DB即時非公開
  let cliFailed = false;
  try {
    execFileSync(process.execPath, [path.join(PROJECT_ROOT, 'src', 'moderate.js'), 'delete', String(postCli.id)], {
      cwd: PROJECT_ROOT,
      env: {
        ...process.env,
        DB_PATH: env.dbPath,
        ASSETS_DIR: env.assetsDir,
        MEDIA_DELETE_JOURNAL_PATH: env.journalPath,
        MEDIA_ENV: 'test',
      },
      encoding: 'utf8',
    });
  } catch (err) {
    cliFailed = err.status !== 0;
  }
  assert.equal(cliFailed, true);
  assert.equal(env.db.countPendingDeleteJournalOutbox(), 3);

  // 障害中はバックアップも fail-closed で拒否されること
  assert.throws(
    () =>
      runIntegratedBackup({
        srcPath: env.dbPath,
        bundleBaseDir: env.bundleBaseDir,
        assetsDir: env.assetsDir,
        mediaEnv: 'test',
        journalPath: env.journalPath,
      }),
    /.*/
  );

  // 障害復旧（ディレクトリを取り除き元のジャーナルファイルを復帰）→ Outbox 再送（2回呼んでも重複排除）
  fs.rmdirSync(env.journalPath);
  fs.writeFileSync(env.journalPath, savedPreFaultJournal);

  const flush1 = env.server.flushDeleteJournalOutbox('2026-12-01T12:08:00.000Z');
  assert.equal(flush1.flushedCount, 3);
  assert.equal(flush1.remainingPending, 0);
  assert.equal(env.server.getMediaMetrics().pendingDeleteJournalOutbox, 0);

  // 重複排除確認: 同一 eventId (+ outboxId) を再度渡しても行が増えないこと
  const entriesAfterFlush1 = env.mediaJournal.readEntries();
  assert.equal(entriesAfterFlush1.length, 3);
  assert.match(
    entriesAfterFlush1[0].event_id,
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
  );
  env.mediaJournal.appendEntry({
    action: entriesAfterFlush1[0].action,
    deletedAt: entriesAfterFlush1[0].deleted_at,
    threadId: entriesAfterFlush1[0].thread_id,
    postIds: entriesAfterFlush1[0].post_ids,
    postRefs: entriesAfterFlush1[0].post_refs,
    assets: entriesAfterFlush1[0].assets,
    outboxId: entriesAfterFlush1[0].outbox_id,
    eventId: entriesAfterFlush1[0].event_id,
  });
  assert.equal(env.mediaJournal.readEntries().length, 3);

  // 旧世代 Gen1 から復元しても3件すべて再公開されないこと
  await env.stop({ cleanupDir: false });
  envStopped = true;

  const rest = restoreIntegratedBackup({
    bundleDir: gen1Copy,
    destDbPath: env.dbPath,
    destAssetsDir: env.assetsDir,
    journalPath: env.journalPath,
    expectedMediaEnv: 'test',
    nowIso: '2026-12-01T12:10:00.000Z',
  });
  assert.equal(rest.replayedSoftDeletedPosts, 3);

  dbRestored = createBoardDb({ dbPath: env.dbPath });
  const serialized = JSON.stringify(dbRestored.getThreadDetail(1));
  assert.equal(serialized.includes('HideMe'), false);
  assert.equal(dbRestored.getDeliverableMediaVariant({ assetId: itemImg.assetId, variant: 'sm' }), null);
});

test('Phase 3-4 P1-4: 復元CLIが環境名(prod/test)不一致・未指定をファイル変更前に拒否し、同一環境で復元できること', async (t) => {
  const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-p14-'));
  let envTest = null;
  let envProd = null;
  let testStopped = false;
  let prodStopped = false;
  t.after(async () => {
    if (envTest && !testStopped) await envTest.stop({ cleanupDir: false });
    if (envProd && !prodStopped) await envProd.stop({ cleanupDir: false });
    fs.rmSync(sharedRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  envTest = await createIsolatedEnvironment({ rootDir: path.join(sharedRoot, 'env_test'), mediaEnv: 'test' });
  envProd = await createIsolatedEnvironment({ rootDir: path.join(sharedRoot, 'env_prod'), mediaEnv: 'prod' });

  const testUser = envTest.createSession({ username: 'p14_tu', role: 'user' });
  await envTest.uploadAndPost(testUser.cookie, { threadId: 1, content: 'テスト環境データ', rgb: { r: 10, g: 10, b: 10 } });
  const prodUser = envProd.createSession({ username: 'p14_pu', role: 'user' });
  await envProd.uploadAndPost(prodUser.cookie, { threadId: 1, content: '本番環境データ', rgb: { r: 200, g: 200, b: 200 } });

  const testBak = runIntegratedBackup({
    srcPath: envTest.dbPath,
    bundleBaseDir: envTest.bundleBaseDir,
    assetsDir: envTest.assetsDir,
    mediaEnv: 'test',
    journalPath: envTest.journalPath,
    nowIso: '2026-12-01T13:00:00.000Z',
  });
  const prodBak = runIntegratedBackup({
    srcPath: envProd.dbPath,
    bundleBaseDir: envProd.bundleBaseDir,
    assetsDir: envProd.assetsDir,
    mediaEnv: 'prod',
    journalPath: envProd.journalPath,
    nowIso: '2026-12-01T13:00:00.000Z',
  });

  await envTest.stop({ cleanupDir: false });
  testStopped = true;
  await envProd.stop({ cleanupDir: false });
  prodStopped = true;

  const targetDir = path.join(sharedRoot, 'protected_target');
  const targetDb = path.join(targetDir, 'board.db');
  const targetAssets = path.join(targetDir, 'assets');
  fs.mkdirSync(targetAssets, { recursive: true });
  fs.writeFileSync(targetDb, 'PROTECTED_MARKER');

  const { spawnSync } = require('node:child_process');
  function runBackupCli(args, envOverrides = {}) {
    return spawnSync(process.execPath, [path.join(PROJECT_ROOT, 'src', 'backup.js'), ...args], {
      cwd: PROJECT_ROOT,
      env: { ...process.env, ...envOverrides },
      encoding: 'utf8',
    });
  }

  // 1. MEDIA_ENV 未指定 -> 非0かつ無変更
  const noEnv = runBackupCli(['restore', testBak.bundleDir, '--force'], {
    MEDIA_ENV: '',
    DB_PATH: targetDb,
    ASSETS_DIR: targetAssets,
    MEDIA_DELETE_JOURNAL_PATH: envTest.journalPath,
  });
  assert.notEqual(noEnv.status, 0);
  assert.equal(fs.readFileSync(targetDb, 'utf8'), 'PROTECTED_MARKER');

  // 2. test -> prod 取り違え -> 非0かつ無変更
  const testToProd = runBackupCli(['restore', testBak.bundleDir, '--force'], {
    MEDIA_ENV: 'prod',
    DB_PATH: targetDb,
    ASSETS_DIR: targetAssets,
    MEDIA_DELETE_JOURNAL_PATH: envTest.journalPath,
  });
  assert.notEqual(testToProd.status, 0);
  assert.match(testToProd.stderr, /media_env/);
  assert.equal(fs.readFileSync(targetDb, 'utf8'), 'PROTECTED_MARKER');

  // 3. prod -> test 取り違え -> 非0かつ無変更
  const prodToTest = runBackupCli(['restore', prodBak.bundleDir, '--force'], {
    MEDIA_ENV: 'test',
    DB_PATH: targetDb,
    ASSETS_DIR: targetAssets,
    MEDIA_DELETE_JOURNAL_PATH: envProd.journalPath,
  });
  assert.notEqual(prodToTest.status, 0);
  assert.match(prodToTest.stderr, /media_env/);
  assert.equal(fs.readFileSync(targetDb, 'utf8'), 'PROTECTED_MARKER');

  // 4. verify CLI でも --expected-env 不一致を非0拒否
  const verifyMismatch = runBackupCli(['verify', testBak.bundleDir, '--expected-env', 'prod'], {
    MEDIA_ENV: '',
  });
  assert.notEqual(verifyMismatch.status, 0);

  // 5. 同一環境 (test + testBak + 最新ジャーナル + 期待seq/hash) なら新規空先へも正常復元 + 人手照合メッセージ出力
  const sameEnvOk = runBackupCli(
    [
      'restore',
      testBak.bundleDir,
      '--force',
      '--expected-journal-seq',
      String(testBak.manifest.journal.last_seq),
      '--expected-journal-hash',
      testBak.manifest.journal.last_entry_sha256,
    ],
    {
      MEDIA_ENV: 'test',
      DB_PATH: path.join(sharedRoot, 'restored_test', 'board.db'),
      ASSETS_DIR: path.join(sharedRoot, 'restored_test', 'assets'),
      MEDIA_DELETE_JOURNAL_PATH: envTest.journalPath,
    }
  );
  assert.equal(sameEnvOk.status, 0);
  assert.match(sameEnvOk.stdout, /\[RESTORE-OK\]/);
  assert.match(sameEnvOk.stdout, /\[MANUAL-CHECK-REQUIRED\]/);
});

test('Phase 3-4 P2-1 & P2-2: 未チェックポイントWAL保全と current.json 単一原子的切替＆中断回収', async (t) => {
  const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-p2122-'));
  let env = null;
  let envStopped = false;
  t.after(async () => {
    if (env && !envStopped) await env.stop({ cleanupDir: false });
    fs.rmSync(sharedRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  env = await createIsolatedEnvironment({ rootDir: sharedRoot, mediaEnv: 'test' });
  const alice = env.createSession({ username: 'p2_alice', role: 'user' });
  await env.uploadAndPost(alice.cookie, { threadId: 1, content: 'Gen1 基準投稿', rgb: { r: 40, g: 40, b: 180 } });

  // P2-2: Gen1 生成後に Gen2 昇格フックで失敗しても current.json は Gen1 のまま無傷
  const gen1 = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    nowIso: '2026-12-01T14:00:00.000Z',
  });
  assert.throws(
    () =>
      runIntegratedBackup({
        srcPath: env.dbPath,
        bundleBaseDir: env.bundleBaseDir,
        assetsDir: env.assetsDir,
        mediaEnv: 'test',
        journalPath: env.journalPath,
        nowIso: '2026-12-01T14:05:00.000Z',
        beforePromoteHook: () => {
          throw new Error('simulated_pointer_interrupt');
        },
      }),
    /simulated_pointer_interrupt/
  );
  assert.equal(resolveLatestBackupBundleDir(env.bundleBaseDir, { expectedMediaEnv: 'test' }), gen1.bundleDir);

  // current.json 欠損時でも recoverLatestValidGeneration で有効世代を回収できること
  fs.unlinkSync(gen1.pointerPath);
  assert.throws(() => resolveLatestBackupBundleDir(env.bundleBaseDir, { expectedMediaEnv: 'test' }), /current\.json/);
  const recovered = recoverLatestValidGeneration(env.bundleBaseDir, { expectedMediaEnv: 'test' });
  assert.equal(recovered.generationId, gen1.generationId);
  assert.equal(recovered.bundleDir, gen1.bundleDir);

  await env.stop({ cleanupDir: false });
  envStopped = true;

  // P2-1: 未チェックポイント -wal が残った元DBへリストアして途中失敗しても、直前コミットが保全されること
  const walTargetDir = path.join(sharedRoot, 'wal_target');
  const walDbPath = path.join(walTargetDir, 'board.db');
  const walAssetsDir = path.join(walTargetDir, 'assets');
  fs.mkdirSync(walAssetsDir, { recursive: true });

  const seedDb = createBoardDb({ dbPath: walDbPath });
  runSeed(seedDb);
  seedDb.close();

  // PRAGMA wal_autocheckpoint = 0 のまま書き込みし、未チェックポイント状態(db + wal + shm)を物理スナップショット復元
  const liveWalConn = new DatabaseSync(walDbPath);
  liveWalConn.exec('PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;');
  liveWalConn
    .prepare(
      "INSERT INTO posts (thread_id, author_name, visitor_id, content) VALUES (1, 'WALテスト', 'wal01', 'WAL_UNCHECKPOINTED_POST_MUST_SURVIVE')"
    )
    .run();
  const walPath = `${walDbPath}-wal`;
  const shmPath = `${walDbPath}-shm`;
  assert.ok(fs.existsSync(walPath) && fs.statSync(walPath).size > 0, '-wal must be non-empty');
  const snapDbBuf = fs.readFileSync(walDbPath);
  const snapWalBuf = fs.readFileSync(walPath);
  const snapShmBuf = fs.existsSync(shmPath) ? fs.readFileSync(shmPath) : null;
  liveWalConn.close();

  // クローズ時自動チェックポイントを巻き戻し、WAL未チェックポイント実ファイルを再現
  fs.writeFileSync(walDbPath, snapDbBuf);
  fs.writeFileSync(walPath, snapWalBuf);
  if (snapShmBuf) fs.writeFileSync(shmPath, snapShmBuf);

  assert.throws(
    () =>
      restoreIntegratedBackup({
        bundleDir: gen1.bundleDir,
        destDbPath: walDbPath,
        destAssetsDir: walAssetsDir,
        journalPath: env.journalPath,
        expectedMediaEnv: 'test',
        beforeCommitCleanupHook: () => {
          throw new Error('simulated_mid_restore_crash');
        },
      }),
    /simulated_mid_restore_crash/
  );

  // ロールバック後の DB を開き直し、WAL 内にあった未チェックポイント投稿が 100% 保全されていること
  const verifyWalDb = createBoardDb({ dbPath: walDbPath });
  try {
    const posts = verifyWalDb.getThreadDetail(1).posts;
    assert.equal(posts.some((p) => p.content === 'WAL_UNCHECKPOINTED_POST_MUST_SURVIVE'), true);
  } finally {
    verifyWalDb.close();
  }
  const leftoverPrev = fs
    .readdirSync(walTargetDir)
    .filter((name) => name.startsWith('.restore-prev-'));
  assert.deepEqual(leftoverPrev, []);
});

test('Phase 3-4 Codex2 P1-1: リストア跨ぎの outbox_id 衝突でも event_id により後続削除をスキップせず、異ペイロード衝突を拒否し、両投稿が非公開になること', async (t) => {
  const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-c2p11-'));
  let env = null;
  let envStopped = false;
  let app2 = null;
  let db2 = null;
  let db3 = null;
  t.after(async () => {
    if (app2) {
      if (typeof app2.closeAllConnections === 'function') {
        app2.closeAllConnections();
      }
      await new Promise((resolve) => app2.close(resolve));
    }
    if (db2) db2.close();
    if (db3) db3.close();
    if (env && !envStopped) await env.stop({ cleanupDir: false });
    fs.rmSync(sharedRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  // 1. 直接単体検証: 同一 outboxId=1 でも別 eventId (UUID) なら両方追記され、parseAndInspectJournalFile も通過する
  const unitJournalPath = path.join(sharedRoot, 'unit_audit', 'media_delete_journal.jsonl');
  const unitJournal = createMediaDeleteJournal({ journalPath: unitJournalPath, mediaEnv: 'test' });
  const eventUuid1 = crypto.randomUUID();
  const eventUuid2 = crypto.randomUUID();
  unitJournal.appendEntry({
    action: 'admin_delete_post',
    deletedAt: '2026-12-02T01:00:00.000Z',
    threadId: 1,
    postIds: [101],
    postRefs: [{ id: 101, thread_id: 1, created_at: '2026-12-02T00:50:00Z' }],
    assets: [],
    outboxId: 1,
    eventId: eventUuid1,
  });
  unitJournal.appendEntry({
    action: 'admin_delete_post',
    deletedAt: '2026-12-02T01:05:00.000Z',
    threadId: 1,
    postIds: [102],
    postRefs: [{ id: 102, thread_id: 1, created_at: '2026-12-02T00:51:00Z' }],
    assets: [],
    outboxId: 1,
    eventId: eventUuid2,
  });
  assert.equal(unitJournal.readEntries().length, 2);
  const inspected = parseAndInspectJournalFile(unitJournalPath, { expectedMediaEnv: 'test' });
  assert.equal(inspected.entriesCount, 2);

  // 同一 eventId + 同一ペイロードは冪等重複排除、異ペイロードは fail-closed、outboxId 単独 (eventId なし) は拒否
  unitJournal.appendEntry({
    action: 'admin_delete_post',
    deletedAt: '2026-12-02T01:00:00.000Z',
    threadId: 1,
    postIds: [101],
    postRefs: [{ id: 101, thread_id: 1, created_at: '2026-12-02T00:50:00Z' }],
    assets: [],
    outboxId: 1,
    eventId: eventUuid1,
  });
  assert.equal(unitJournal.readEntries().length, 2);
  assert.throws(
    () =>
      unitJournal.appendEntry({
        action: 'admin_delete_post',
        deletedAt: '2026-12-02T01:00:00.000Z',
        threadId: 1,
        postIds: [999],
        postRefs: [{ id: 999, thread_id: 1, created_at: '2026-12-02T00:50:00Z' }],
        assets: [],
        outboxId: 1,
        eventId: eventUuid1,
      }),
    /一致しません/
  );
  assert.throws(
    () =>
      unitJournal.appendEntry({
        action: 'admin_delete_post',
        deletedAt: '2026-12-02T01:10:00.000Z',
        threadId: 1,
        postIds: [103],
        postRefs: [],
        assets: [],
        outboxId: 2,
      }),
    /eventId/
  );

  // 2. 既存 v5 DB (event_id 列欠落状態) を開いた際の自動バックフィル移行を検証
  const legacyV5DbPath = path.join(sharedRoot, 'legacy_v5_no_event_id.db');
  const rawV5 = new DatabaseSync(legacyV5DbPath);
  try {
    rawV5.exec(fs.readFileSync(path.join(PROJECT_ROOT, 'src', 'schema.sql'), 'utf8'));
    rawV5.exec(`
      DROP TABLE delete_journal_outbox;
      CREATE TABLE delete_journal_outbox (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        action TEXT NOT NULL,
        thread_id INTEGER,
        thread_created_at TEXT,
        post_ids_json TEXT NOT NULL,
        post_refs_json TEXT NOT NULL,
        assets_json TEXT NOT NULL,
        deleted_at TEXT NOT NULL,
        flushed_at TEXT,
        flush_attempts INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
      );
      INSERT INTO delete_journal_outbox (action, thread_id, thread_created_at, post_ids_json, post_refs_json, assets_json, deleted_at)
      VALUES ('admin_delete_post', 1, NULL, '[1]', '[]', '[]', '2026-12-02T00:00:00.000Z');
      PRAGMA user_version = 5;
    `);
  } finally {
    rawV5.close();
  }
  const migratedDb = createBoardDb({ dbPath: legacyV5DbPath });
  try {
    const pendingMig = migratedDb.listPendingDeleteJournalOutbox();
    assert.equal(pendingMig.length, 1);
    assert.match(pendingMig[0].eventId, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  } finally {
    migratedDb.close();
  }

  // 3. 実シナリオ E2E: Gen1 保存 -> 投稿1削除 -> Gen1 復元 -> 投稿2削除 -> 再度 Gen1 復元 => 両投稿非公開・再復活0
  env = await createIsolatedEnvironment({
    rootDir: path.join(sharedRoot, 'e2e_root'),
    initialNowMs: Date.parse('2026-12-02T02:00:00.000Z'),
  });
  const alice = env.createSession({ username: 'c2p11_alice', role: 'user' });
  const admin = env.createSession({ username: 'c2p11_admin', role: 'admin' });

  const item1 = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'C2P11_投稿1_MustStayDeleted',
    rgb: { r: 10, g: 180, b: 120 },
  });
  const item2 = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'C2P11_投稿2_MustStayDeleted',
    rgb: { r: 220, g: 100, b: 20 },
  });

  const gen1Copy = path.join(sharedRoot, 'gen1_archive');
  const gen1 = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    nowIso: '2026-12-02T02:01:00.000Z',
  });
  copyDirRecursiveSync(gen1.bundleDir, gen1Copy);

  // Gen1 後に投稿 1 を削除 (seq=1, outbox_id=1)
  env.setNowIso('2026-12-02T02:02:00.000Z');
  assert.equal(
    (
      await fetch(`${env.baseUrl}/api/admin/posts/${item1.post.id}/delete`, {
        method: 'POST',
        headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
        body: '{}',
      })
    ).status,
    200
  );

  await env.stop({ cleanupDir: false });
  envStopped = true;

  // Gen1 を 1 回目のリストア（投稿 1 が非公開化される）
  const r1 = restoreIntegratedBackup({
    bundleDir: gen1Copy,
    destDbPath: env.dbPath,
    destAssetsDir: env.assetsDir,
    journalPath: env.journalPath,
    expectedMediaEnv: 'test',
    nowIso: '2026-12-02T02:03:00.000Z',
  });
  assert.equal(r1.replayedSoftDeletedPosts, 1);

  // リストア後の環境を再起動して投稿 2 を削除（さらに seq=2 が追記される）
  db2 = createBoardDb({ dbPath: env.dbPath });
  const admin2RawToken = generateSessionToken();
  const admin2User = db2.getUserForAuthByUsername('c2p11_admin');
  const issued2 = db2.issueSessionIfVersionMatches({
    userId: admin2User.id,
    expectedAuthVersion: admin2User.auth_version,
    tokenHash: hashSessionToken(admin2RawToken),
    expiresAt: '2026-12-10T00:00:00.000Z',
    nowIso: '2026-12-02T02:04:00.000Z',
  });
  assert.equal(issued2.issued, true);
  const journal2 = createMediaDeleteJournal({ journalPath: env.journalPath, mediaEnv: 'test' });
  app2 = createApp({
    db: db2,
    idSecret: TEST_ID_SECRET,
    devInsecureCookie: true,
    scryptQueue: createScryptQueue({ scryptFn: makeFastScryptFn() }),
    mediaStorage: createLocalStorageAdapter({ rootDir: env.assetsDir, envName: 'test' }),
    mediaJournal: journal2,
    imageQueue: createImageQueue({ configureOnInit: false }),
    enableImageUpload: true,
    mediaQuotas: { cooldownSeconds: 0 },
    nowFn: () => new Date('2026-12-02T02:04:00.000Z'),
    quiet: true,
  });
  await new Promise((resolve) => app2.listen(0, '127.0.0.1', resolve));
  const baseUrl2 = `http://127.0.0.1:${app2.address().port}`;
  assert.equal(
    (
      await fetch(`${baseUrl2}/api/admin/posts/${item2.post.id}/delete`, {
        method: 'POST',
        headers: {
          Origin: baseUrl2,
          Cookie: `${DEV_SESSION_COOKIE_NAME}=${admin2RawToken}`,
          'Content-Type': 'application/json',
        },
        body: '{}',
      })
    ).status,
    200
  );
  assert.equal(journal2.readEntries().length, 2);

  if (typeof app2.closeAllConnections === 'function') app2.closeAllConnections();
  await new Promise((resolve) => app2.close(resolve));
  app2 = null;
  db2.close();
  db2 = null;

  // 2 回目の Gen1 リストア -> 投稿 1・投稿 2 の両方とも非公開＆画像 404（再復活 0）
  const r2 = restoreIntegratedBackup({
    bundleDir: gen1Copy,
    destDbPath: env.dbPath,
    destAssetsDir: env.assetsDir,
    journalPath: env.journalPath,
    expectedMediaEnv: 'test',
    nowIso: '2026-12-02T02:05:00.000Z',
  });
  assert.equal(r2.journalEntriesReplayed, 2);
  assert.equal(r2.replayedSoftDeletedPosts, 2);

  db3 = createBoardDb({ dbPath: env.dbPath });
  const detail = db3.getThreadDetail(1);
  const serialized = JSON.stringify(detail);
  assert.equal(serialized.includes('C2P11_投稿1_MustStayDeleted'), false);
  assert.equal(serialized.includes('C2P11_投稿2_MustStayDeleted'), false);
  assert.equal(detail.posts.find((p) => p.id === item1.post.id).is_deleted, 1);
  assert.equal(detail.posts.find((p) => p.id === item2.post.id).is_deleted, 1);
  assert.equal(db3.getDeliverableMediaVariant({ assetId: item1.assetId, variant: 'sm' }), null);
  assert.equal(db3.getDeliverableMediaVariant({ assetId: item2.assetId, variant: 'sm' }), null);
});

test('Phase 3-4 Codex2 P1-2: flushed 済み Outbox に対する古いジャーナル持込・元DB不在時の無証明公開復元を拒否し、隔離展開または期待seq+hashで解決できること', async (t) => {
  const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-c2p12-'));
  let env = null;
  let envStopped = false;
  let verifyDb = null;
  t.after(async () => {
    if (verifyDb) verifyDb.close();
    if (env && !envStopped) await env.stop({ cleanupDir: false });
    fs.rmSync(sharedRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  env = await createIsolatedEnvironment({
    rootDir: path.join(sharedRoot, 'live_env'),
    initialNowMs: Date.parse('2026-12-02T03:00:00.000Z'),
  });
  const alice = env.createSession({ username: 'c2p12_alice', role: 'user' });
  const admin = env.createSession({ username: 'c2p12_admin', role: 'admin' });

  const item1 = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'C2P12_削除予定投稿',
    rgb: { r: 200, g: 30, b: 150 },
  });

  // Gen1 (seq=0) と古い seq=0 ジャーナル退避
  const gen1Copy = path.join(sharedRoot, 'gen1_snap');
  const gen1 = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    nowIso: '2026-12-02T03:01:00.000Z',
  });
  copyDirRecursiveSync(gen1.bundleDir, gen1Copy);
  const staleSeq0JournalPath = path.join(sharedRoot, 'stale_seq0.jsonl');
  fs.copyFileSync(env.journalPath, staleSeq0JournalPath);

  // item1 を削除（flushed_at IS NOT NULL で Outbox 記録 & live journal は seq=1 に進む）＋区別用残存投稿追加
  env.setNowIso('2026-12-02T03:02:00.000Z');
  assert.equal(
    (
      await fetch(`${env.baseUrl}/api/admin/posts/${item1.post.id}/delete`, {
        method: 'POST',
        headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
        body: '{}',
      })
    ).status,
    200
  );
  const postSentinelRes = await fetch(`${env.baseUrl}/api/posts`, {
    method: 'POST',
    headers: { Origin: env.baseUrl, Cookie: alice.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ thread_id: 1, content: 'C2P12_LIVE_DB_UNTOUCHED_SENTINEL' }),
  });
  assert.equal(postSentinelRes.status, 201);
  const liveJournalTip = env.mediaJournal.inspect({ expectedMediaEnv: 'test' });
  assert.equal(liveJournalTip.lastSeq, 1);

  await env.stop({ cleanupDir: false });
  envStopped = true;

  // (a) ミラー省略で flushed 済み Outbox を含まない古い seq=0 ジャーナルを稼働 DB に渡す公開復元 -> 拒否＋無変更
  assert.throws(
    () =>
      restoreIntegratedBackup({
        bundleDir: gen1Copy,
        destDbPath: env.dbPath,
        destAssetsDir: env.assetsDir,
        journalPath: staleSeq0JournalPath,
        expectedMediaEnv: 'test',
      }),
    /削除ジャーナルに含まれていない/
  );
  const untouchedProbe = createBoardDb({ dbPath: env.dbPath });
  try {
    assert.equal(
      untouchedProbe.getThreadDetail(1).posts.some((p) => p.content === 'C2P12_LIVE_DB_UNTOUCHED_SENTINEL'),
      true
    );
  } finally {
    untouchedProbe.close();
  }

  // (b) 元 DB 不在の新規空先に対する無証明の公開復元 -> 拒否＋空ディレクトリ無変更
  const lostDbRoot = path.join(sharedRoot, 'lost_db_pub_target');
  const lostDb = path.join(lostDbRoot, 'board.db');
  const lostAssets = path.join(lostDbRoot, 'assets');
  assert.throws(
    () =>
      restoreIntegratedBackup({
        bundleDir: gen1Copy,
        destDbPath: lostDb,
        destAssetsDir: lostAssets,
        journalPath: env.journalPath,
        expectedMediaEnv: 'test',
      }),
    /鮮度を検証できません/
  );
  assert.equal(fs.existsSync(lostDb), false);

  // 古い期待値を渡しても拒否、異なるハッシュを渡しても拒否
  assert.throws(
    () =>
      restoreIntegratedBackup({
        bundleDir: gen1Copy,
        destDbPath: lostDb,
        destAssetsDir: lostAssets,
        journalPath: staleSeq0JournalPath,
        expectedMediaEnv: 'test',
        expectedJournalSeq: 1,
        expectedJournalHash: liveJournalTip.lastEntrySha256,
      }),
    /最新削除記録が欠落/
  );
  assert.throws(
    () =>
      restoreIntegratedBackup({
        bundleDir: gen1Copy,
        destDbPath: lostDb,
        destAssetsDir: lostAssets,
        journalPath: env.journalPath,
        expectedMediaEnv: 'test',
        expectedJournalSeq: 1,
        expectedJournalHash: 'f'.repeat(64),
      }),
    /ハッシュが期待値と一致しません/
  );

  // 隔離展開（--isolated-dir + --allow-incomplete-journal）なら証明なしでも公開パス外へ展開可
  const isoInspectDir = path.join(sharedRoot, 'iso_disaster_inspect');
  const isoRes = restoreIntegratedBackup({
    bundleDir: gen1Copy,
    destDbPath: lostDb,
    destAssetsDir: lostAssets,
    journalPath: staleSeq0JournalPath,
    expectedMediaEnv: 'test',
    isolatedDir: isoInspectDir,
    allowIncompleteJournal: true,
  });
  assert.equal(isoRes.isolatedRestore, true);
  assert.equal(fs.existsSync(lostDb), false);

  // 期待連番・ハッシュを正しく渡せば公開復元が成功し、item1 削除も確実に再適用される
  const recoveredRes = restoreIntegratedBackup({
    bundleDir: gen1Copy,
    destDbPath: lostDb,
    destAssetsDir: lostAssets,
    journalPath: env.journalPath,
    expectedMediaEnv: 'test',
    expectedJournalSeq: liveJournalTip.lastSeq,
    expectedJournalHash: liveJournalTip.lastEntrySha256,
  });
  assert.equal(recoveredRes.success, true);
  assert.equal(recoveredRes.replayedSoftDeletedPosts, 1);

  verifyDb = createBoardDb({ dbPath: lostDb });
  assert.equal(verifyDb.getDeliverableMediaVariant({ assetId: item1.assetId, variant: 'sm' }), null);
});

test('Phase 3-4 Codex2 P1-3: リストア確定後の旧退避ファイル削除失敗時にロールバックせず新DBを保全し、cleanupPendingRestoreArtifacts で事後回収できること', async (t) => {
  const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-c2p13-'));
  let env = null;
  let envStopped = false;
  let restoredDb = null;
  t.after(async () => {
    if (restoredDb) restoredDb.close();
    if (env && !envStopped) await env.stop({ cleanupDir: false });
    fs.rmSync(sharedRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  env = await createIsolatedEnvironment({
    rootDir: path.join(sharedRoot, 'c2p13_env'),
    initialNowMs: Date.parse('2026-12-02T04:00:00.000Z'),
  });
  const alice = env.createSession({ username: 'c2p13_alice', role: 'user' });
  const itemGen1 = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'C2P13_Gen1保全対象画像投稿',
    rgb: { r: 70, g: 130, b: 180 },
  });
  const gen1SmSha = env.db.getMediaAssetById(itemGen1.assetId).variants.find((v) => v.variant === 'sm').sha256;

  const gen1Copy = path.join(sharedRoot, 'gen1_snap');
  const gen1 = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    nowIso: '2026-12-02T04:01:00.000Z',
  });
  copyDirRecursiveSync(gen1.bundleDir, gen1Copy);

  // Gen1 後に追加投稿し、旧DB/旧assets 退避物が確実に存在する状態で復元を実行
  const itemAfter = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'C2P13_Gen1後投稿',
    rgb: { r: 10, g: 10, b: 10 },
  });

  await env.stop({ cleanupDir: false });
  envStopped = true;

  // prev_db 削除後、prev_assets の削除でのみ失敗を模擬（従来なら prev_db 消失済みロールバックでDB全損していた）
  const restRes = restoreIntegratedBackup({
    bundleDir: gen1Copy,
    destDbPath: env.dbPath,
    destAssetsDir: env.assetsDir,
    journalPath: env.journalPath,
    expectedMediaEnv: 'test',
    nowIso: '2026-12-02T04:05:00.000Z',
    cleanupRemoveFn: (targetPath, kind) => {
      if (kind === 'prev_assets') {
        throw new Error('simulated_EACCES_on_prev_assets');
      }
      if (fs.existsSync(targetPath)) {
        fs.rmSync(targetPath, { force: true });
      }
    },
  });

  assert.equal(restRes.success, true);
  assert.equal(restRes.cleanupPending.length, 1);
  assert.equal(restRes.cleanupPending[0].kind, 'prev_assets');
  assert.ok(restRes.cleanupPendingManifestPath);
  assert.equal(fs.existsSync(path.join(path.dirname(env.dbPath), RESTORE_PENDING_CLEANUP_FILENAME)), true);

  // 新 DB および Gen1 画像は無傷保全されていること（ロールバックで消えていない）
  restoredDb = createBoardDb({ dbPath: env.dbPath });
  const posts = restoredDb.getThreadDetail(1).posts;
  assert.equal(posts.some((p) => p.content === 'C2P13_Gen1保全対象画像投稿'), true);
  assert.equal(posts.some((p) => p.id === itemAfter.post.id), false);
  const restoredStorage = createLocalStorageAdapter({ rootDir: env.assetsDir, envName: 'test' });
  const smVariant = restoredDb.getDeliverableMediaVariant({ assetId: itemGen1.assetId, variant: 'sm' });
  assert.ok(smVariant);
  const smBuf = restoredStorage.readBuffer(smVariant.objectKey);
  assert.equal(crypto.createHash('sha256').update(smBuf).digest('hex'), gen1SmSha);
  restoredDb.close();
  restoredDb = null;

  // 事後回収ユーティリティで残存していた .restore-prev-assets-* とマニフェストが完全回収されること
  const cleanupRes = cleanupPendingRestoreArtifacts({ dbPath: env.dbPath, assetsDir: env.assetsDir });
  assert.equal(cleanupRes.foundManifest, true);
  assert.equal(cleanupRes.removedCount, 1);
  assert.equal(cleanupRes.remainingCount, 0);
  assert.equal(cleanupRes.manifestRemoved, true);
  const remainingTempDirs = fs
    .readdirSync(path.dirname(env.assetsDir))
    .filter((name) => name.startsWith('.restore-prev-'));
  assert.deepEqual(remainingTempDirs, []);
});

test('Phase 3-4 Codex2 P1-4: ポインタ切替後の旧世代削除失敗でも current.json と新世代を保全し、後続バックアップで自動掃除されること', async (t) => {
  const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-c2p14-'));
  let env = null;
  t.after(() => env && env.stop());

  env = await createIsolatedEnvironment({
    rootDir: sharedRoot,
    initialNowMs: Date.parse('2026-12-02T05:00:00.000Z'),
  });
  const alice = env.createSession({ username: 'c2p14_alice', role: 'user' });
  await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'C2P14_Gen1基準投稿',
    rgb: { r: 20, g: 160, b: 80 },
  });

  const gen1 = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    nowIso: '2026-12-02T05:01:00.000Z',
  });

  // 2 回目のバックアップでは Gen2 のポインタ確定後の旧世代削除を失敗させる
  await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'C2P14_Gen2追加投稿',
    rgb: { r: 160, g: 20, b: 80 },
  });
  const gen2 = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    nowIso: '2026-12-02T05:02:00.000Z',
    cleanupRemoveDirFn: () => {
      throw new Error('simulated_EBUSY_old_generation');
    },
  });

  assert.equal(gen2.success, true);
  assert.equal(gen2.cleanupWarnings.length, 1);
  assert.equal(fs.existsSync(gen2.bundleDir), true);
  assert.equal(fs.existsSync(gen1.bundleDir), true);
  assert.equal(env.mediaStorage.isBackupLockActive(), false);
  assert.equal(
    resolveLatestBackupBundleDir(env.bundleBaseDir, { expectedMediaEnv: 'test' }),
    gen2.bundleDir
  );
  const verifiedGen2 = verifyIntegratedBackupBundle(env.bundleBaseDir, { expectedMediaEnv: 'test' });
  assert.equal(verifiedGen2.manifest.counts.attached_assets, 2);

  // 3 回目の通常バックアップで旧世代 (Gen1 / Gen2) が自動回収され Gen3 単一になること
  const gen3 = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    nowIso: '2026-12-02T05:03:00.000Z',
  });
  assert.equal(gen3.success, true);
  assert.equal(gen3.cleanupWarnings.length, 0);
  assert.deepEqual(fs.readdirSync(path.join(env.bundleBaseDir, 'generations')), [gen3.generationId]);
  assert.equal(
    resolveLatestBackupBundleDir(env.bundleBaseDir, { expectedMediaEnv: 'test' }),
    gen3.bundleDir
  );
});

test('Phase 3-4 Codex3 P1-1: 出力先のみ他環境と取り違えてもポインタ・既存世代・所有マーカーを書込前に照合して拒否し、本番側が1バイトも変化しないこと', async (t) => {
  const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-c3p11-'));
  let envProd = null;
  let envTest = null;
  t.after(async () => {
    if (envProd) await envProd.stop({ cleanupDir: false });
    if (envTest) await envTest.stop({ cleanupDir: false });
    fs.rmSync(sharedRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  function snapshotTreeSha256(rootDir) {
    const out = [];
    function walk(dir, prefix) {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
        const full = path.join(dir, entry.name);
        const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
        if (entry.isDirectory()) {
          out.push(`${rel}/<DIR>`);
          walk(full, rel);
        } else {
          out.push(`${rel}:${hashFileSha256(full)}`);
        }
      }
    }
    walk(rootDir, '');
    return out;
  }

  envProd = await createIsolatedEnvironment({
    rootDir: path.join(sharedRoot, 'prod_env'),
    mediaEnv: 'prod',
    initialNowMs: Date.parse('2026-12-02T06:00:00.000Z'),
  });
  envTest = await createIsolatedEnvironment({
    rootDir: path.join(sharedRoot, 'test_env'),
    mediaEnv: 'test',
    initialNowMs: Date.parse('2026-12-02T06:00:00.000Z'),
  });

  const prodUser = envProd.createSession({ username: 'c3p11_prod', role: 'user' });
  await envProd.uploadAndPost(prodUser.cookie, {
    threadId: 1,
    content: 'C3P11本番保護投稿',
    rgb: { r: 220, g: 50, b: 50 },
  });
  const testUser = envTest.createSession({ username: 'c3p11_test', role: 'user' });
  await envTest.uploadAndPost(testUser.cookie, {
    threadId: 1,
    content: 'C3P11テスト投稿',
    rgb: { r: 50, g: 50, b: 220 },
  });

  const prodGen1 = runIntegratedBackup({
    srcPath: envProd.dbPath,
    bundleBaseDir: envProd.bundleBaseDir,
    assetsDir: envProd.assetsDir,
    mediaEnv: 'prod',
    journalPath: envProd.journalPath,
    nowIso: '2026-12-02T06:01:00.000Z',
  });
  const envMarkerPath = path.join(envProd.bundleBaseDir, BACKUP_ENV_FILENAME);
  assert.equal(fs.existsSync(envMarkerPath), true);
  assert.equal(JSON.parse(fs.readFileSync(envMarkerPath, 'utf8')).media_env, 'prod');
  const prodSnapshotBefore = snapshotTreeSha256(envProd.bundleBaseDir);

  // 1. テスト側の DB/画像/記録/環境名のまま出力先だけ本番と共有 -> 拒否＋本番出力先1バイトも不変
  assert.throws(
    () =>
      runIntegratedBackup({
        srcPath: envTest.dbPath,
        bundleBaseDir: envProd.bundleBaseDir,
        assetsDir: envTest.assetsDir,
        mediaEnv: 'test',
        journalPath: envTest.journalPath,
        nowIso: '2026-12-02T06:02:00.000Z',
      }),
    /専用|一致しません/
  );
  assert.deepEqual(snapshotTreeSha256(envProd.bundleBaseDir), prodSnapshotBefore);
  assert.equal(fs.existsSync(path.join(envProd.bundleBaseDir, BACKUP_OUTPUT_LOCK_FILENAME)), false);

  // 2. .backup-env.json 欠損（current.json + generations のみ）でも current.json で検出・拒否＋本番世代保持
  fs.rmSync(envMarkerPath, { force: true });
  const snapWithoutMarker = snapshotTreeSha256(envProd.bundleBaseDir);
  assert.throws(
    () =>
      runIntegratedBackup({
        srcPath: envTest.dbPath,
        bundleBaseDir: envProd.bundleBaseDir,
        assetsDir: envTest.assetsDir,
        mediaEnv: 'test',
        journalPath: envTest.journalPath,
        nowIso: '2026-12-02T06:03:00.000Z',
      }),
    /current\.json.*一致しない/
  );
  assert.deepEqual(snapshotTreeSha256(envProd.bundleBaseDir), snapWithoutMarker);

  // 3. .backup-env.json も current.json も欠損（generations/ のみ）でも既存世代の manifest.json で拒否
  const ptrPath = path.join(envProd.bundleBaseDir, 'current.json');
  fs.rmSync(ptrPath, { force: true });
  const snapGensOnly = snapshotTreeSha256(envProd.bundleBaseDir);
  assert.throws(
    () =>
      runIntegratedBackup({
        srcPath: envTest.dbPath,
        bundleBaseDir: envProd.bundleBaseDir,
        assetsDir: envTest.assetsDir,
        mediaEnv: 'test',
        journalPath: envTest.journalPath,
        nowIso: '2026-12-02T06:04:00.000Z',
      }),
    /既存世代.*一致しない/
  );
  assert.deepEqual(snapshotTreeSha256(envProd.bundleBaseDir), snapGensOnly);

  // 4. 判別不能な破損ディレクトリが generations/ にある場合は、test も prod も変更・削除せず中断すること
  const corruptDir = path.join(envProd.bundleBaseDir, 'generations', 'corrupt_unidentifiable_gen');
  fs.mkdirSync(corruptDir, { recursive: true });
  fs.writeFileSync(path.join(corruptDir, 'unknown.txt'), 'ambiguous');
  const snapWithCorrupt = snapshotTreeSha256(envProd.bundleBaseDir);
  assert.throws(
    () =>
      runIntegratedBackup({
        srcPath: envProd.dbPath,
        bundleBaseDir: envProd.bundleBaseDir,
        assetsDir: envProd.assetsDir,
        mediaEnv: 'prod',
        journalPath: envProd.journalPath,
        nowIso: '2026-12-02T06:05:00.000Z',
      }),
    /manifest\.json がなく環境判別できない/
  );
  assert.deepEqual(snapshotTreeSha256(envProd.bundleBaseDir), snapWithCorrupt);
  fs.rmSync(corruptDir, { recursive: true, force: true });

  // 正規の prod 環境なら復元・再バックアップで .backup-env.json と current.json を再確立できる
  const prodGen2 = runIntegratedBackup({
    srcPath: envProd.dbPath,
    bundleBaseDir: envProd.bundleBaseDir,
    assetsDir: envProd.assetsDir,
    mediaEnv: 'prod',
    journalPath: envProd.journalPath,
    nowIso: '2026-12-02T06:06:00.000Z',
  });
  assert.equal(prodGen2.success, true);
  assert.equal(fs.existsSync(envMarkerPath), true);
  assert.notEqual(prodGen2.generationId, prodGen1.generationId);
});

test('Phase 3-4 Codex3 P1-2: 出力先排他ロック (.backup-output.lock) による重複実行阻止と掃除時ポインタ再確認による新世代保護', async (t) => {
  const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-c3p12-'));
  let env = null;
  t.after(() => env && env.stop());

  env = await createIsolatedEnvironment({
    rootDir: sharedRoot,
    mediaEnv: 'test',
    initialNowMs: Date.parse('2026-12-02T07:00:00.000Z'),
  });
  const alice = env.createSession({ username: 'c3p12_alice', role: 'user' });
  await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'C3P12_Gen1投稿',
    rgb: { r: 30, g: 180, b: 120 },
  });

  const gen1 = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    nowIso: '2026-12-02T07:01:00.000Z',
  });

  // 1. A がポインタ切替後に assets/.backup.lock を解放した直後・旧世代掃除前の区間に B が重なっても
  //    .backup-output.lock により B が BackupOutputLockBusyError で拒否され、Gen2 が完全保全されること
  await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'C3P12_Gen2投稿',
    rgb: { r: 180, g: 30, b: 120 },
  });
  let observedLockActiveDuringCleanup = false;
  let concurrentBlocked = false;

  const gen2 = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    nowIso: '2026-12-02T07:02:00.000Z',
    afterPointerCommitBeforeCleanupHook: ({ outputLockPath }) => {
      observedLockActiveDuringCleanup = fs.existsSync(outputLockPath);
      assert.equal(env.mediaStorage.isBackupLockActive(), false);
      try {
        runIntegratedBackup({
          srcPath: env.dbPath,
          bundleBaseDir: env.bundleBaseDir,
          assetsDir: env.assetsDir,
          mediaEnv: 'test',
          journalPath: env.journalPath,
          nowIso: '2026-12-02T07:02:30.000Z',
        });
      } catch (err) {
        concurrentBlocked = err instanceof BackupOutputLockBusyError && err.code === 'BACKUP_OUTPUT_LOCK_BUSY';
      }
    },
  });

  assert.equal(observedLockActiveDuringCleanup, true);
  assert.equal(concurrentBlocked, true);
  assert.equal(gen2.success, true);
  assert.equal(fs.existsSync(path.join(env.bundleBaseDir, BACKUP_OUTPUT_LOCK_FILENAME)), false);
  assert.equal(resolveLatestBackupBundleDir(env.bundleBaseDir, { expectedMediaEnv: 'test' }), gen2.bundleDir);
  assert.equal(verifyIntegratedBackupBundle(env.bundleBaseDir, { expectedMediaEnv: 'test' }).valid, true);
  assert.equal(fs.existsSync(gen1.bundleDir), false);

  // 2. 二重防御検証: 掃除開始前に別の最新確定世代 Gen4 へ current.json が進んでいても、Gen3 の掃除で Gen4 を絶対に消さないこと
  const injectedGen4Id = '20261202T079900000Z-gen4safe';
  const injectedGen4Dir = path.join(env.bundleBaseDir, 'generations', injectedGen4Id);
  const gen3 = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    nowIso: '2026-12-02T07:03:00.000Z',
    afterPointerCommitBeforeCleanupHook: ({ bundleDir, pointerPath }) => {
      // Gen3 自身のディレクトリ内容をベースに別世代 Gen4 を確定配置しポインタを Gen4 へ進めた状態を再現
      copyDirRecursiveSync(bundleDir, injectedGen4Dir);
      const mfSha = hashFileSha256(path.join(injectedGen4Dir, 'manifest.json'));
      fs.writeFileSync(
        pointerPath,
        `${JSON.stringify(
          {
            pointer_format: 'basic_board_backup_pointer_v1',
            generation_id: injectedGen4Id,
            relative_dir: `generations/${injectedGen4Id}`,
            media_env: 'test',
            schema_version: 5,
            created_at: '2026-12-02T07:04:00.000Z',
            manifest_sha256: mfSha,
          },
          null,
          2
        )}\n`
      );
    },
  });

  assert.equal(gen3.success, true);
  assert.equal(fs.existsSync(injectedGen4Dir), true);
  assert.equal(fs.existsSync(gen2.bundleDir), false);
  assert.equal(resolveLatestBackupBundleDir(env.bundleBaseDir, { expectedMediaEnv: 'test' }), injectedGen4Dir);
  assert.equal(verifyIntegratedBackupBundle(env.bundleBaseDir, { expectedMediaEnv: 'test' }).valid, true);
});

test('Phase 3-4 Codex3 P1-3: 復元時に主削除記録と同一パスまたはハードリンク実体のミラーを独立ミラーとして拒否し、真の別実体ミラーでは復元成功すること', async (t) => {
  const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-c3p13-'));
  let env = null;
  let envStopped = false;
  let verifyDb = null;
  t.after(async () => {
    if (verifyDb) verifyDb.close();
    if (env && !envStopped) await env.stop({ cleanupDir: false });
    fs.rmSync(sharedRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  env = await createIsolatedEnvironment({
    rootDir: path.join(sharedRoot, 'src_env'),
    mediaEnv: 'test',
    initialNowMs: Date.parse('2026-12-02T08:00:00.000Z'),
  });
  const alice = env.createSession({ username: 'c3p13_alice', role: 'user' });
  const admin = env.createSession({ username: 'c3p13_admin', role: 'admin' });

  const item1 = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'C3P13_削除対象投稿',
    rgb: { r: 210, g: 80, b: 10 },
  });
  const gen1Copy = path.join(sharedRoot, 'gen1_snap');
  const gen1 = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    nowIso: '2026-12-02T08:01:00.000Z',
  });
  copyDirRecursiveSync(gen1.bundleDir, gen1Copy);
  const staleJournalPath = path.join(sharedRoot, 'stale_seq0.jsonl');
  fs.copyFileSync(env.journalPath, staleJournalPath);

  env.setNowIso('2026-12-02T08:02:00.000Z');
  assert.equal(
    (
      await fetch(`${env.baseUrl}/api/admin/posts/${item1.post.id}/delete`, {
        method: 'POST',
        headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
        body: '{}',
      })
    ).status,
    200
  );
  await env.stop({ cleanupDir: false });
  envStopped = true;

  const lostDb = path.join(sharedRoot, 'lost_target', 'board.db');
  const lostAssets = path.join(sharedRoot, 'lost_target', 'assets');

  // 1. 同一パスを mirrorJournalPath に指定 -> 拒否・未生成
  assert.throws(
    () =>
      restoreIntegratedBackup({
        bundleDir: gen1Copy,
        destDbPath: lostDb,
        destAssetsDir: lostAssets,
        journalPath: staleJournalPath,
        mirrorJournalPath: staleJournalPath,
        expectedMediaEnv: 'test',
      }),
    /同一ファイル/
  );
  assert.equal(fs.existsSync(lostDb), false);

  // 2. 別名ハードリンクを mirrorJournalPath に指定 -> dev/ino 一致で拒否・未生成
  const hardlinkMirrorPath = path.join(sharedRoot, 'hardlink_alias_journal.jsonl');
  fs.linkSync(staleJournalPath, hardlinkMirrorPath);
  assert.throws(
    () =>
      restoreIntegratedBackup({
        bundleDir: gen1Copy,
        destDbPath: lostDb,
        destAssetsDir: lostAssets,
        journalPath: staleJournalPath,
        mirrorJournalPath: hardlinkMirrorPath,
        expectedMediaEnv: 'test',
      }),
    /同一ファイル実体|ハードリンク/
  );
  assert.equal(fs.existsSync(lostDb), false);

  // 3. 物理的に別実体の独立最新ミラーを指定 -> 公開復元成功＆削除再適用
  const independentMirrorPath = path.join(sharedRoot, 'independent_mirror', 'media_delete_journal.jsonl');
  fs.mkdirSync(path.dirname(independentMirrorPath), { recursive: true });
  fs.copyFileSync(env.journalPath, independentMirrorPath);
  const okRes = restoreIntegratedBackup({
    bundleDir: gen1Copy,
    destDbPath: lostDb,
    destAssetsDir: lostAssets,
    journalPath: env.journalPath,
    mirrorJournalPath: independentMirrorPath,
    expectedMediaEnv: 'test',
  });
  assert.equal(okRes.success, true);
  assert.equal(okRes.replayedSoftDeletedPosts, 1);

  verifyDb = createBoardDb({ dbPath: lostDb });
  assert.equal(verifyDb.getDeliverableMediaVariant({ assetId: item1.assetId, variant: 'sm' }), null);
});

test('Phase 3-4 Codex3 P2-4: cleanupPendingRestoreArtifacts が環境外の退避パスや種別不一致を含むマニフェストを1件も削除せず拒否すること', (t) => {
  const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-c3p24-'));
  t.after(() => {
    fs.rmSync(sharedRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  const envADbParent = path.join(sharedRoot, 'env_a', 'db_area');
  const envAAssetsParent = path.join(sharedRoot, 'env_a', 'assets_area');
  const envADbPath = path.join(envADbParent, 'board.db');
  const envAAssetsDir = path.join(envAAssetsParent, 'assets');

  const envBDbParent = path.join(sharedRoot, 'env_b', 'db_area');
  const envBAssetsParent = path.join(sharedRoot, 'env_b', 'assets_area');

  fs.mkdirSync(envADbParent, { recursive: true });
  fs.mkdirSync(envAAssetsDir, { recursive: true });
  fs.mkdirSync(envBDbParent, { recursive: true });
  fs.mkdirSync(envBAssetsParent, { recursive: true });
  fs.writeFileSync(envADbPath, 'ENV_A_LIVE_DB');

  const validEnvADbPrev = path.join(envADbParent, '.restore-prev-db-111.db');
  const validEnvAAssetsPrev = path.join(envAAssetsParent, '.restore-prev-assets-111');
  const foreignEnvBAssetsPrev = path.join(envBAssetsParent, '.restore-prev-assets-222');

  fs.writeFileSync(validEnvADbPrev, 'ENV_A_OLD_DB');
  fs.mkdirSync(validEnvAAssetsPrev, { recursive: true });
  fs.writeFileSync(path.join(validEnvAAssetsPrev, 'a.webp'), 'imgA');
  fs.mkdirSync(foreignEnvBAssetsPrev, { recursive: true });
  fs.writeFileSync(path.join(foreignEnvBAssetsPrev, 'b.webp'), 'imgB_MUST_SURVIVE');

  const manifestPath = path.join(envADbParent, RESTORE_PENDING_CLEANUP_FILENAME);

  // 1. 環境Aの正常要素と環境Bの退避ディレクトリが混在するマニフェスト -> Phase1で全件検証して1件も消さずに拒否
  fs.writeFileSync(
    manifestPath,
    JSON.stringify({
      updated_at: '2026-12-02T09:00:00.000Z',
      pending: [
        { path: validEnvADbPrev, kind: 'prev_db' },
        { path: foreignEnvBAssetsPrev, kind: 'prev_assets' },
      ],
    })
  );
  assert.throws(
    () => cleanupPendingRestoreArtifacts({ dbPath: envADbPath, assetsDir: envAAssetsDir }),
    /配下外/
  );
  assert.equal(fs.existsSync(validEnvADbPrev), true);
  assert.equal(fs.existsSync(path.join(foreignEnvBAssetsPrev, 'b.webp')), true);
  assert.equal(fs.existsSync(manifestPath), true);

  // 2. 環境内でも実体種別が不一致 (prev_db なのに実体がディレクトリ) -> 1件も消さずに拒否
  const wrongTypePrevDb = path.join(envADbParent, '.restore-prev-db-333.db');
  fs.mkdirSync(wrongTypePrevDb, { recursive: true });
  fs.writeFileSync(
    manifestPath,
    JSON.stringify({
      updated_at: '2026-12-02T09:01:00.000Z',
      pending: [
        { path: validEnvADbPrev, kind: 'prev_db' },
        { path: wrongTypePrevDb, kind: 'prev_db' },
      ],
    })
  );
  assert.throws(
    () => cleanupPendingRestoreArtifacts({ dbPath: envADbPath, assetsDir: envAAssetsDir }),
    /通常ファイルではありません/
  );
  assert.equal(fs.existsSync(validEnvADbPrev), true);
  assert.equal(fs.existsSync(wrongTypePrevDb), true);

  // 3. 環境A配下の正当な prev_db と分離された assets 親配下の prev_assets のみの場合は CLI 経由でも完全回収できること
  fs.writeFileSync(
    manifestPath,
    JSON.stringify({
      updated_at: '2026-12-02T09:02:00.000Z',
      pending: [
        { path: validEnvADbPrev, kind: 'prev_db' },
        { path: validEnvAAssetsPrev, kind: 'prev_assets' },
      ],
    })
  );
  const cliOut = execFileSync(
    process.execPath,
    [
      path.join(PROJECT_ROOT, 'src', 'backup.js'),
      'cleanup-restore',
      '--db',
      envADbPath,
      '--assets-dir',
      envAAssetsDir,
    ],
    { cwd: PROJECT_ROOT, encoding: 'utf8' }
  );
  assert.match(cliOut, /\[CLEANUP-RESTORE-OK\].*removed=2.*remaining=0.*manifestRemoved=true/);
  assert.equal(fs.existsSync(validEnvADbPrev), false);
  assert.equal(fs.existsSync(validEnvAAssetsPrev), false);
  assert.equal(fs.existsSync(manifestPath), false);
  // 環境B側・環境A本体DBは無傷
  assert.equal(fs.readFileSync(envADbPath, 'utf8'), 'ENV_A_LIVE_DB');
  assert.equal(fs.existsSync(path.join(foreignEnvBAssetsPrev, 'b.webp')), true);
});

test('Phase 3-4 Codex4 P1: 複数プロセスによる未転記削除記録の並行フラッシュ・連続削除追記を主記録ロックで直列化し、ロック競合と古ロック回収も正しく動作すること', async (t) => {
  const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-c4p1-'));
  const mirrorPath = path.join(sharedRoot, 'mirror_audit', 'media_delete_journal.jsonl');
  let env = null;
  let envStopped = false;
  let checkDb = null;
  let restoredDb = null;
  t.after(async () => {
    if (checkDb) checkDb.close();
    if (restoredDb) restoredDb.close();
    if (env && !envStopped) await env.stop({ cleanupDir: false });
    fs.rmSync(sharedRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  function spawnNodeInline(scriptBody, args = []) {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ['-e', scriptBody, ...args], {
        cwd: PROJECT_ROOT,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (chunk) => {
        stdout += chunk.toString('utf8');
      });
      child.stderr.on('data', (chunk) => {
        stderr += chunk.toString('utf8');
      });
      child.on('error', reject);
      child.on('close', (code) => {
        resolve({ code, stdout, stderr });
      });
    });
  }

  // 1. 単体検証: 別プロセスが OS 排他ロック保持中は待機上限で MediaJournalLockBusyError、解放後は即座に追記できること
  const lockTestJournalPath = path.join(sharedRoot, 'unit_lock', 'media_delete_journal.jsonl');
  fs.mkdirSync(path.dirname(lockTestJournalPath), { recursive: true });
  const activeLockPath = `${lockTestJournalPath}${JOURNAL_LOCK_SUFFIX}`;
  const lockHolderScript = `
    const { createMediaDeleteJournal } = require('./src/media_journal');
    const [jPath] = process.argv.slice(1);
    const arr = new Int32Array(new SharedArrayBuffer(4));
    const j = createMediaDeleteJournal({
      journalPath: jPath,
      mediaEnv: 'test',
      onBeforeAppendForTesting: () => {
        process.stdout.write('LOCK_HELD\\n');
        Atomics.wait(arr, 0, 0, 220);
      },
    });
    j.appendEntry({
      action: 'admin_delete_post',
      deletedAt: '2026-12-02T09:59:00.000Z',
      threadId: 1,
      postIds: [99],
      postRefs: [{ id: 99, thread_id: 1, created_at: '2026-12-02T09:49:00Z' }],
      assets: [],
      outboxId: 99,
      eventId: require('node:crypto').randomUUID(),
    });
  `;
  const lockHolderProc = spawn(process.execPath, ['-e', lockHolderScript, lockTestJournalPath], {
    cwd: PROJECT_ROOT,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let holderStderr = '';
  lockHolderProc.stderr.on('data', (chunk) => {
    holderStderr += chunk.toString('utf8');
  });
  await new Promise((resolve, reject) => {
    let out = '';
    const timer = setTimeout(() => reject(new Error(`lockHolder timeout stderr=${holderStderr}`)), 5000);
    lockHolderProc.stdout.on('data', (chunk) => {
      out += chunk.toString('utf8');
      if (out.includes('LOCK_HELD')) {
        clearTimeout(timer);
        resolve();
      }
    });
    lockHolderProc.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    lockHolderProc.on('close', (code) => {
      if (!out.includes('LOCK_HELD')) {
        clearTimeout(timer);
        reject(new Error(`lockHolder exited early code=${code} stderr=${holderStderr}`));
      }
    });
  });

  const shortWaitJournal = createMediaDeleteJournal({
    journalPath: lockTestJournalPath,
    mediaEnv: 'test',
    lockWaitTimeoutMs: 60,
  });
  assert.throws(
    () =>
      shortWaitJournal.appendEntry({
        action: 'admin_delete_post',
        deletedAt: '2026-12-02T10:00:00.000Z',
        threadId: 1,
        postIds: [1],
        postRefs: [{ id: 1, thread_id: 1, created_at: '2026-12-02T09:50:00Z' }],
        assets: [],
        outboxId: 1,
        eventId: crypto.randomUUID(),
      }),
    (err) => err instanceof MediaJournalLockBusyError && err.code === 'MEDIA_JOURNAL_LOCK_BUSY'
  );

  const holderExit = await new Promise((resolve, reject) => {
    lockHolderProc.on('error', reject);
    lockHolderProc.on('close', (code) => resolve(code));
  });
  assert.equal(holderExit, 0, `lockHolder stderr=${holderStderr}`);

  // 保持プロセスが解放した直後はロールバック残骸がなく、後続追記 (seq=2) が成功すること
  assert.equal(fs.existsSync(`${activeLockPath}-journal`), false);
  const afterReleaseJournal = createMediaDeleteJournal({
    journalPath: lockTestJournalPath,
    mediaEnv: 'test',
    lockWaitTimeoutMs: 500,
  });
  afterReleaseJournal.appendEntry({
    action: 'admin_delete_post',
    deletedAt: '2026-12-02T10:00:00.000Z',
    threadId: 1,
    postIds: [1],
    postRefs: [{ id: 1, thread_id: 1, created_at: '2026-12-02T09:50:00Z' }],
    assets: [],
    outboxId: 1,
    eventId: crypto.randomUUID(),
  });
  assert.equal(afterReleaseJournal.readEntries().length, 2);
  assert.equal(fs.existsSync(`${activeLockPath}-journal`), false);

  // 2. 実マルチプロセス並行試験: Gen1 取得後、未転記 Outbox が 1 件ある状態で
  //    OS 子プロセス A (定期Outboxフラッシュ相当) と OS 子プロセス B (統合バックアップ) を同時実行
  env = await createIsolatedEnvironment({
    rootDir: path.join(sharedRoot, 'multi_proc_env'),
    mediaEnv: 'test',
    mirrorJournalPath: mirrorPath,
    initialNowMs: Date.parse('2026-12-02T10:00:00.000Z'),
  });
  const alice = env.createSession({ username: 'c4p1_alice', role: 'user' });
  const admin = env.createSession({ username: 'c4p1_admin', role: 'admin' });

  const item1 = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'C4P1_投稿1_並列転記対象',
    rgb: { r: 220, g: 70, b: 70 },
  });
  const item2 = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'C4P1_投稿2_並列削除対象',
    rgb: { r: 70, g: 220, b: 70 },
  });
  const item3 = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'C4P1_投稿3_並列削除対象',
    rgb: { r: 70, g: 70, b: 220 },
  });

  const gen1Copy = path.join(sharedRoot, 'gen1_snap');
  const gen1 = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    mirrorJournalPath: mirrorPath,
    nowIso: '2026-12-02T10:01:00.000Z',
  });
  copyDirRecursiveSync(gen1.bundleDir, gen1Copy);
  const savedSeq0Journal = fs.readFileSync(env.journalPath);

  // 一時障害を作って投稿 1 の削除 Outbox を未転記状態で DB に積む
  fs.rmSync(env.journalPath, { force: true });
  fs.mkdirSync(env.journalPath, { recursive: true });
  env.setNowIso('2026-12-02T10:02:00.000Z');
  assert.equal(
    (
      await fetch(`${env.baseUrl}/api/admin/posts/${item1.post.id}/delete`, {
        method: 'POST',
        headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
        body: '{}',
      })
    ).status,
    200
  );
  assert.equal(env.db.countPendingDeleteJournalOutbox(), 1);
  await env.stop({ cleanupDir: false });
  envStopped = true;

  // ジャーナルファイルを seq=0 に復旧し、子プロセス A (フラッシュ) と子プロセス B (統合バックアップ) を同時起動
  fs.rmdirSync(env.journalPath);
  fs.writeFileSync(env.journalPath, savedSeq0Journal);

  const flushWorkerScript = `
    const { createBoardDb } = require('./src/db');
    const { createMediaDeleteJournal, flushDeleteJournalOutbox } = require('./src/media_journal');
    const [dbPath, journalPath, mirrorPath, nowIso] = process.argv.slice(1);
    const db = createBoardDb({ dbPath });
    try {
      const journal = createMediaDeleteJournal({ journalPath, mediaEnv: 'test', mirrorPath });
      const res = flushDeleteJournalOutbox({ db, journal, nowIso, throwOnError: true });
      console.log(JSON.stringify(res));
    } finally {
      db.close();
    }
  `;
  const backupWorkerScript = `
    const { runIntegratedBackup } = require('./src/backup');
    const [srcPath, bundleBaseDir, assetsDir, journalPath, mirrorPath, nowIso] = process.argv.slice(1);
    const res = runIntegratedBackup({
      srcPath, bundleBaseDir, assetsDir, mediaEnv: 'test',
      journalPath, mirrorJournalPath: mirrorPath, nowIso,
    });
    console.log(JSON.stringify({ success: res.success, entries: res.manifest.journal.entries_count }));
  `;

  const [resFlushProc, resBakProc] = await Promise.all([
    spawnNodeInline(flushWorkerScript, [
      env.dbPath,
      env.journalPath,
      mirrorPath,
      '2026-12-02T10:03:00.000Z',
    ]),
    spawnNodeInline(backupWorkerScript, [
      env.dbPath,
      env.bundleBaseDir,
      env.assetsDir,
      env.journalPath,
      mirrorPath,
      '2026-12-02T10:03:05.000Z',
    ]),
  ]);
  assert.equal(resFlushProc.code, 0, `flush stderr=${resFlushProc.stderr}`);
  assert.equal(resBakProc.code, 0, `backup stderr=${resBakProc.stderr}`);

  const infoAfterRace1 = parseAndInspectJournalFile(env.journalPath, { expectedMediaEnv: 'test' });
  const mirrorAfterRace1 = parseAndInspectJournalFile(mirrorPath, { expectedMediaEnv: 'test' });
  assert.equal(infoAfterRace1.entriesCount, 1);
  assert.equal(infoAfterRace1.lastSeq, 1);
  assert.equal(mirrorAfterRace1.lastEntrySha256, infoAfterRace1.lastEntrySha256);

  // 3. さらに別の 2 投稿 (item2 / item3) の削除＋転記を 2 本の OS 子プロセスで同時実行しても連番が衝突しないこと
  const deleteAndFlushScript = `
    const { createBoardDb } = require('./src/db');
    const { createMediaDeleteJournal, flushDeleteJournalOutbox } = require('./src/media_journal');
    const [dbPath, journalPath, mirrorPath, postIdStr, nowIso] = process.argv.slice(1);
    const db = createBoardDb({ dbPath });
    try {
      db.softDeletePost(Number(postIdStr), { nowIso, journalAction: 'admin_delete_post' });
      const journal = createMediaDeleteJournal({ journalPath, mediaEnv: 'test', mirrorPath });
      const res = flushDeleteJournalOutbox({ db, journal, nowIso, throwOnError: true });
      console.log(JSON.stringify(res));
    } finally {
      db.close();
    }
  `;

  const [delProc2, delProc3] = await Promise.all([
    spawnNodeInline(deleteAndFlushScript, [
      env.dbPath,
      env.journalPath,
      mirrorPath,
      String(item2.post.id),
      '2026-12-02T10:04:00.000Z',
    ]),
    spawnNodeInline(deleteAndFlushScript, [
      env.dbPath,
      env.journalPath,
      mirrorPath,
      String(item3.post.id),
      '2026-12-02T10:04:05.000Z',
    ]),
  ]);
  assert.equal(delProc2.code, 0, `del2 stderr=${delProc2.stderr}`);
  assert.equal(delProc3.code, 0, `del3 stderr=${delProc3.stderr}`);

  checkDb = createBoardDb({ dbPath: env.dbPath });
  assert.equal(checkDb.countPendingDeleteJournalOutbox(), 0);
  checkDb.close();
  checkDb = null;

  const infoAfterRace2 = parseAndInspectJournalFile(env.journalPath, { expectedMediaEnv: 'test' });
  const mirrorAfterRace2 = parseAndInspectJournalFile(mirrorPath, { expectedMediaEnv: 'test' });
  assert.equal(infoAfterRace2.entriesCount, 3);
  assert.equal(infoAfterRace2.lastSeq, 3);
  assert.equal(mirrorAfterRace2.lastEntrySha256, infoAfterRace2.lastEntrySha256);
  assert.equal(fs.existsSync(`${env.journalPath}${JOURNAL_LOCK_SUFFIX}-journal`), false);
  // ロックが完全に解放されており 0ms 待機でも即座に初期化検査が通ること
  createMediaDeleteJournal({
    journalPath: env.journalPath,
    mediaEnv: 'test',
    mirrorPath,
    lockWaitTimeoutMs: 0,
  }).ensureInitialized();

  // 4. 次の通常バックアップおよび Gen1 からの復元が成功し、3投稿すべて非公開・画像404になること
  const nextBak = runIntegratedBackup({
    srcPath: env.dbPath,
    bundleBaseDir: env.bundleBaseDir,
    assetsDir: env.assetsDir,
    mediaEnv: 'test',
    journalPath: env.journalPath,
    mirrorJournalPath: mirrorPath,
    nowIso: '2026-12-02T10:05:00.000Z',
  });
  assert.equal(nextBak.success, true);
  assert.equal(nextBak.manifest.journal.entries_count, 3);

  const restoreRes = restoreIntegratedBackup({
    bundleDir: gen1Copy,
    destDbPath: env.dbPath,
    destAssetsDir: env.assetsDir,
    journalPath: env.journalPath,
    mirrorJournalPath: mirrorPath,
    expectedMediaEnv: 'test',
    nowIso: '2026-12-02T10:06:00.000Z',
  });
  assert.equal(restoreRes.replayedSoftDeletedPosts, 3);

  restoredDb = createBoardDb({ dbPath: env.dbPath });
  const detail = restoredDb.getThreadDetail(1);
  assert.equal(detail.posts.find((p) => p.id === item1.post.id).is_deleted, 1);
  assert.equal(detail.posts.find((p) => p.id === item2.post.id).is_deleted, 1);
  assert.equal(detail.posts.find((p) => p.id === item3.post.id).is_deleted, 1);
  assert.equal(restoredDb.getDeliverableMediaVariant({ assetId: item1.assetId, variant: 'sm' }), null);
  assert.equal(restoredDb.getDeliverableMediaVariant({ assetId: item2.assetId, variant: 'sm' }), null);
  assert.equal(restoredDb.getDeliverableMediaVariant({ assetId: item3.assetId, variant: 'sm' }), null);
});

test('Phase 3-4 Codex4 P2: ポインタ置換途中の厳密な孤立一時ファイルを所有確認後に自動回収し、未知ファイル・所有不明・異環境の拒否は維持すること', async (t) => {
  const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-c4p2-'));
  let envTest = null;
  let envProd = null;
  t.after(async () => {
    if (envTest) await envTest.stop({ cleanupDir: false });
    if (envProd) await envProd.stop({ cleanupDir: false });
    fs.rmSync(sharedRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  envTest = await createIsolatedEnvironment({
    rootDir: path.join(sharedRoot, 'test_env'),
    mediaEnv: 'test',
    initialNowMs: Date.parse('2026-12-02T11:00:00.000Z'),
  });
  const alice = envTest.createSession({ username: 'c4p2_test', role: 'user' });
  await envTest.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'C4P2_テスト基準投稿',
    rgb: { r: 30, g: 140, b: 200 },
  });

  const gen1 = runIntegratedBackup({
    srcPath: envTest.dbPath,
    bundleBaseDir: envTest.bundleBaseDir,
    assetsDir: envTest.assetsDir,
    mediaEnv: 'test',
    journalPath: envTest.journalPath,
    nowIso: '2026-12-02T11:01:00.000Z',
  });

  // 1. writeFileAtomicSecure と同一命名の孤立一時ファイル (current.json / .backup-env.json 由来) を残置
  const orphanPtrTmp = path.join(
    envTest.bundleBaseDir,
    `.current.json.tmp-99999-${Date.now()}-a1b2c3d4`
  );
  const orphanEnvTmp = path.join(
    envTest.bundleBaseDir,
    `..backup-env.json.tmp-99999-${Date.now() + 1}-deadbeef`
  );
  fs.writeFileSync(orphanPtrTmp, '{"partial":true');
  fs.writeFileSync(orphanEnvTmp, '{"partial":true');

  // 同一環境 test で次回の統合バックアップを実行すると、孤立一時ファイルを回収して成功すること
  await envTest.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'C4P2_テスト追加投稿',
    rgb: { r: 200, g: 140, b: 30 },
  });
  const gen2 = runIntegratedBackup({
    srcPath: envTest.dbPath,
    bundleBaseDir: envTest.bundleBaseDir,
    assetsDir: envTest.assetsDir,
    mediaEnv: 'test',
    journalPath: envTest.journalPath,
    nowIso: '2026-12-02T11:02:00.000Z',
  });
  assert.equal(gen2.success, true);
  assert.notEqual(gen2.generationId, gen1.generationId);
  assert.equal(fs.existsSync(orphanPtrTmp), false);
  assert.equal(fs.existsSync(orphanEnvTmp), false);
  assert.deepEqual(
    fs.readdirSync(envTest.bundleBaseDir).sort(),
    [BACKUP_ENV_FILENAME, 'current.json', 'generations']
  );
  assert.equal(resolveLatestBackupBundleDir(envTest.bundleBaseDir, { expectedMediaEnv: 'test' }), gen2.bundleDir);
  assert.equal(verifyIntegratedBackupBundle(envTest.bundleBaseDir, { expectedMediaEnv: 'test' }).valid, true);

  // 2. 厳密命名に合わない一時風ファイルや未知ファイルは引き続き拒否し、Gen2 を保持すること
  const invalidTmpName = path.join(envTest.bundleBaseDir, '.current.json.tmp-bad');
  fs.writeFileSync(invalidTmpName, 'stray');
  assert.throws(
    () =>
      runIntegratedBackup({
        srcPath: envTest.dbPath,
        bundleBaseDir: envTest.bundleBaseDir,
        assetsDir: envTest.assetsDir,
        mediaEnv: 'test',
        journalPath: envTest.journalPath,
        nowIso: '2026-12-02T11:03:00.000Z',
      }),
    /用途不明/
  );
  assert.equal(resolveLatestBackupBundleDir(envTest.bundleBaseDir, { expectedMediaEnv: 'test' }), gen2.bundleDir);
  fs.rmSync(invalidTmpName, { force: true });

  const unknownFile = path.join(envTest.bundleBaseDir, 'stray.txt');
  fs.writeFileSync(unknownFile, 'stray');
  assert.throws(
    () =>
      runIntegratedBackup({
        srcPath: envTest.dbPath,
        bundleBaseDir: envTest.bundleBaseDir,
        assetsDir: envTest.assetsDir,
        mediaEnv: 'test',
        journalPath: envTest.journalPath,
        nowIso: '2026-12-02T11:04:00.000Z',
      }),
    /用途不明/
  );
  fs.rmSync(unknownFile, { force: true });

  // 3. 孤立一時ファイルのみが存在し所有環境を判別できないディレクトリは引き続き拒否＋無削除であること
  const ambiguousDir = path.join(sharedRoot, 'ambiguous_only_tmp');
  fs.mkdirSync(ambiguousDir, { recursive: true });
  const ambiguousTmp = path.join(ambiguousDir, `.current.json.tmp-88888-${Date.now()}-1234abcd`);
  fs.writeFileSync(ambiguousTmp, 'partial');
  assert.throws(
    () =>
      runIntegratedBackup({
        srcPath: envTest.dbPath,
        bundleBaseDir: ambiguousDir,
        assetsDir: envTest.assetsDir,
        mediaEnv: 'test',
        journalPath: envTest.journalPath,
        nowIso: '2026-12-02T11:05:00.000Z',
      }),
    /所有環境を判別できない/
  );
  assert.equal(fs.existsSync(ambiguousTmp), true);

  // 4. prod 出力先に孤立一時ファイルがある状態で test が指定されても拒否＋prod 側無変更であること
  envProd = await createIsolatedEnvironment({
    rootDir: path.join(sharedRoot, 'prod_env'),
    mediaEnv: 'prod',
    initialNowMs: Date.parse('2026-12-02T11:00:00.000Z'),
  });
  const prodUser = envProd.createSession({ username: 'c4p2_prod', role: 'user' });
  await envProd.uploadAndPost(prodUser.cookie, {
    threadId: 1,
    content: 'C4P2_本番保護投稿',
    rgb: { r: 220, g: 40, b: 40 },
  });
  const prodGen1 = runIntegratedBackup({
    srcPath: envProd.dbPath,
    bundleBaseDir: envProd.bundleBaseDir,
    assetsDir: envProd.assetsDir,
    mediaEnv: 'prod',
    journalPath: envProd.journalPath,
    nowIso: '2026-12-02T11:06:00.000Z',
  });
  const prodOrphanTmp = path.join(
    envProd.bundleBaseDir,
    `.current.json.tmp-77777-${Date.now()}-cafebabe`
  );
  fs.writeFileSync(prodOrphanTmp, 'prod-partial');
  assert.throws(
    () =>
      runIntegratedBackup({
        srcPath: envTest.dbPath,
        bundleBaseDir: envProd.bundleBaseDir,
        assetsDir: envTest.assetsDir,
        mediaEnv: 'test',
        journalPath: envTest.journalPath,
        nowIso: '2026-12-02T11:07:00.000Z',
      }),
    /専用|一致しない/
  );
  assert.equal(fs.existsSync(prodOrphanTmp), true);
  assert.equal(resolveLatestBackupBundleDir(envProd.bundleBaseDir, { expectedMediaEnv: 'prod' }), prodGen1.bundleDir);
});

test('Phase 3-4 Codex5 P1: 保持者生存中は期限超過後も別処理がロックを奪えず再開後に連番が連続し、クラッシュ終了した保持者からのみ安全に引き継げること', async (t) => {
  const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-c5p1-'));
  const journalPath = path.join(sharedRoot, 'audit', 'media_delete_journal.jsonl');
  const mirrorPath = path.join(sharedRoot, 'mirror_audit', 'media_delete_journal.jsonl');
  const childProcs = [];
  t.after(async () => {
    for (const proc of childProcs) {
      if (proc && proc.exitCode === null && !proc.killed) {
        try {
          proc.kill('SIGKILL');
        } catch {
          // ignore cleanup kill errors
        }
      }
    }
    fs.rmSync(sharedRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  function waitForChildMarker(child, marker, getStderr) {
    return new Promise((resolve, reject) => {
      let stdout = '';
      const timer = setTimeout(
        () => reject(new Error(`marker "${marker}" timeout stderr=${getStderr()}`)),
        5000
      );
      child.stdout.on('data', (chunk) => {
        stdout += chunk.toString('utf8');
        if (stdout.includes(marker)) {
          clearTimeout(timer);
          resolve();
        }
      });
      child.on('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
      child.on('close', (code) => {
        if (!stdout.includes(marker)) {
          clearTimeout(timer);
          reject(new Error(`child exited before "${marker}" code=${code} stderr=${getStderr()}`));
        }
      });
    });
  }

  // 1. 保持者 A が seq=1 を採番した後、旧期限(lockStaleMs=40ms)を大きく超えて 240ms 停止しても
  //    B がロックを奪えないこと、A 再開後に seq=1 が書かれ、その後の B で seq=2 が連続すること
  const stalledWriterScript = `
    const crypto = require('node:crypto');
    const { createMediaDeleteJournal } = require('./src/media_journal');
    const [jPath, mPath] = process.argv.slice(1);
    const waitArr = new Int32Array(new SharedArrayBuffer(4));
    const journal = createMediaDeleteJournal({
      journalPath: jPath,
      mediaEnv: 'test',
      mirrorPath: mPath,
      lockStaleMs: 40,
      onBeforeAppendForTesting: ({ nextSeq }) => {
        process.stdout.write('STALLED_SEQ_' + nextSeq + '\\n');
        Atomics.wait(waitArr, 0, 0, 240);
      },
    });
    const row = journal.appendEntry({
      action: 'admin_delete_post',
      deletedAt: '2026-12-02T12:00:00.000Z',
      threadId: 1,
      postIds: [101],
      postRefs: [{ id: 101, thread_id: 1, created_at: '2026-12-02T11:50:00Z' }],
      assets: [],
      outboxId: 101,
      eventId: crypto.randomUUID(),
    });
    process.stdout.write('COMMITTED_SEQ_' + row.seq + '\\n');
  `;

  const procA = spawn(process.execPath, ['-e', stalledWriterScript, journalPath, mirrorPath], {
    cwd: PROJECT_ROOT,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  childProcs.push(procA);
  let stderrA = '';
  procA.stderr.on('data', (chunk) => {
    stderrA += chunk.toString('utf8');
  });

  await waitForChildMarker(procA, 'STALLED_SEQ_1', () => stderrA);
  // 意図的に 90ms (> lockStaleMs=40ms) 経過させ、期限超過後も生存中の A がロックを維持していることを確認
  await new Promise((r) => setTimeout(r, 90));

  const contenderB = createMediaDeleteJournal({
    journalPath,
    mediaEnv: 'test',
    mirrorPath,
    lockStaleMs: 40,
    lockWaitTimeoutMs: 50,
  });
  assert.throws(
    () =>
      contenderB.appendEntry({
        action: 'admin_delete_post',
        deletedAt: '2026-12-02T12:00:05.000Z',
        threadId: 1,
        postIds: [102],
        postRefs: [{ id: 102, thread_id: 1, created_at: '2026-12-02T11:51:00Z' }],
        assets: [],
        outboxId: 102,
        eventId: crypto.randomUUID(),
      }),
    (err) => err instanceof MediaJournalLockBusyError && err.code === 'MEDIA_JOURNAL_LOCK_BUSY'
  );

  const exitA = await new Promise((resolve, reject) => {
    procA.on('error', reject);
    procA.on('close', (code) => resolve(code));
  });
  assert.equal(exitA, 0, `procA failed stderr=${stderrA}`);

  const rowB = contenderB.appendEntry({
    action: 'admin_delete_post',
    deletedAt: '2026-12-02T12:00:10.000Z',
    threadId: 1,
    postIds: [102],
    postRefs: [{ id: 102, thread_id: 1, created_at: '2026-12-02T11:51:00Z' }],
    assets: [],
    outboxId: 102,
    eventId: crypto.randomUUID(),
  });
  assert.equal(rowB.seq, 2);

  const afterLiveStall = parseAndInspectJournalFile(journalPath, { expectedMediaEnv: 'test' });
  const mirrorAfterLiveStall = parseAndInspectJournalFile(mirrorPath, { expectedMediaEnv: 'test' });
  assert.equal(afterLiveStall.entriesCount, 2);
  assert.equal(afterLiveStall.lastSeq, 2);
  assert.equal(mirrorAfterLiveStall.lastEntrySha256, afterLiveStall.lastEntrySha256);

  // 2. ロック保持中に強制終了 (SIGKILL) されたプロセス C からは OS が排他を解放し、D が安全に seq=3 を引き継げること
  const crashHolderScript = `
    const crypto = require('node:crypto');
    const { createMediaDeleteJournal } = require('./src/media_journal');
    const [jPath, mPath] = process.argv.slice(1);
    const waitArr = new Int32Array(new SharedArrayBuffer(4));
    const journal = createMediaDeleteJournal({
      journalPath: jPath,
      mediaEnv: 'test',
      mirrorPath: mPath,
      onBeforeAppendForTesting: () => {
        process.stdout.write('HOLDING_FOR_CRASH\\n');
        Atomics.wait(waitArr, 0, 0, 30000);
      },
    });
    journal.appendEntry({
      action: 'admin_delete_post',
      deletedAt: '2026-12-02T12:01:00.000Z',
      threadId: 1,
      postIds: [999],
      postRefs: [{ id: 999, thread_id: 1, created_at: '2026-12-02T11:55:00Z' }],
      assets: [],
      outboxId: 999,
      eventId: crypto.randomUUID(),
    });
  `;
  const procC = spawn(process.execPath, ['-e', crashHolderScript, journalPath, mirrorPath], {
    cwd: PROJECT_ROOT,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  childProcs.push(procC);
  let stderrC = '';
  procC.stderr.on('data', (chunk) => {
    stderrC += chunk.toString('utf8');
  });
  await waitForChildMarker(procC, 'HOLDING_FOR_CRASH', () => stderrC);

  // C が生存している間は lockStaleMs を超えても奪えないこと
  await new Promise((r) => setTimeout(r, 80));
  const contenderD = createMediaDeleteJournal({
    journalPath,
    mediaEnv: 'test',
    mirrorPath,
    lockStaleMs: 30,
    lockWaitTimeoutMs: 50,
  });
  assert.throws(
    () =>
      contenderD.appendEntry({
        action: 'admin_delete_post',
        deletedAt: '2026-12-02T12:01:05.000Z',
        threadId: 1,
        postIds: [103],
        postRefs: [{ id: 103, thread_id: 1, created_at: '2026-12-02T11:52:00Z' }],
        assets: [],
        outboxId: 103,
        eventId: crypto.randomUUID(),
      }),
    MediaJournalLockBusyError
  );

  // C を SIGKILL で強制終了した後、OS 解放により D が即座に引き継いで seq=3 を追記できること
  procC.kill('SIGKILL');
  await new Promise((resolve) => procC.on('close', resolve));

  const rowD = contenderD.appendEntry({
    action: 'admin_delete_post',
    deletedAt: '2026-12-02T12:01:10.000Z',
    threadId: 1,
    postIds: [103],
    postRefs: [{ id: 103, thread_id: 1, created_at: '2026-12-02T11:52:00Z' }],
    assets: [],
    outboxId: 103,
    eventId: crypto.randomUUID(),
  });
  assert.equal(rowD.seq, 3);

  const finalInfo = parseAndInspectJournalFile(journalPath, { expectedMediaEnv: 'test' });
  const finalMirror = parseAndInspectJournalFile(mirrorPath, { expectedMediaEnv: 'test' });
  assert.equal(finalInfo.entriesCount, 3);
  assert.equal(finalInfo.lastSeq, 3);
  assert.deepEqual(
    finalInfo.entries.map((e) => e.seq),
    [1, 2, 3]
  );
  assert.equal(finalMirror.lastEntrySha256, finalInfo.lastEntrySha256);
});

test('Phase 3-4 Codex5 P2: ロック競合中のWeb管理削除・定期転記がイベントループを止めず即座に応答し、非公開化とOutbox維持・競合解除後の再試行が完了すること', async (t) => {
  const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-c5p2-'));
  const mirrorPath = path.join(sharedRoot, 'mirror_audit', 'media_delete_journal.jsonl');
  let env = null;
  let holderProc = null;
  t.after(async () => {
    if (holderProc && holderProc.exitCode === null && !holderProc.killed) {
      try {
        holderProc.kill('SIGKILL');
      } catch {
        // ignore cleanup kill errors
      }
    }
    if (env) await env.stop({ cleanupDir: false });
    fs.rmSync(sharedRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  // 既定値 (lockWaitTimeoutMs=5000) で生成された journal であっても、Web 側の転記が 0ms 非ブロッキングで動くことを検証
  env = await createIsolatedEnvironment({
    rootDir: sharedRoot,
    mirrorJournalPath: mirrorPath,
    initialNowMs: Date.parse('2026-12-02T13:00:00.000Z'),
  });
  const alice = env.createSession({ username: 'c5p2_alice', role: 'user' });
  const admin = env.createSession({ username: 'c5p2_admin', role: 'admin' });

  const item1 = await env.uploadAndPost(alice.cookie, {
    threadId: 1,
    content: 'C5P2_競合中削除対象投稿_HideImmediately',
    rgb: { r: 210, g: 50, b: 90 },
  });
  const thRes = await fetch(`${env.baseUrl}/api/admin/threads`, {
    method: 'POST',
    headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ categoryId: 1, title: 'C5P2物理削除スレッド' }),
  });
  assert.equal(thRes.status, 201);
  const th2 = (await thRes.json()).thread;
  const item2 = await env.uploadAndPost(alice.cookie, {
    threadId: th2.id,
    content: 'C5P2_競合中スレッド削除対象',
    rgb: { r: 50, g: 160, b: 220 },
  });

  // 別 OS 子プロセスで削除ジャーナルの排他ロックを持続的に保持させる
  const lockHoldScript = `
    const { createMediaDeleteJournal } = require('./src/media_journal');
    const [jPath, mPath] = process.argv.slice(1);
    const waitArr = new Int32Array(new SharedArrayBuffer(4));
    const journal = createMediaDeleteJournal({
      journalPath: jPath,
      mediaEnv: 'test',
      mirrorPath: mPath,
      onBeforeAppendForTesting: () => {
        process.stdout.write('LOCK_ACTIVE\\n');
        Atomics.wait(waitArr, 0, 0, 30000);
      },
    });
    journal.appendEntry({
      action: 'admin_delete_post',
      deletedAt: '2026-12-02T12:59:00.000Z',
      threadId: 1,
      postIds: [888],
      postRefs: [{ id: 888, thread_id: 1, created_at: '2026-12-02T12:50:00Z' }],
      assets: [],
      outboxId: 888,
      eventId: require('node:crypto').randomUUID(),
    });
  `;
  holderProc = spawn(process.execPath, ['-e', lockHoldScript, env.journalPath, mirrorPath], {
    cwd: PROJECT_ROOT,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let holderErr = '';
  holderProc.stderr.on('data', (c) => {
    holderErr += c.toString('utf8');
  });
  await new Promise((resolve, reject) => {
    let out = '';
    const tmo = setTimeout(() => reject(new Error(`lockHold timeout stderr=${holderErr}`)), 5000);
    holderProc.stdout.on('data', (c) => {
      out += c.toString('utf8');
      if (out.includes('LOCK_ACTIVE')) {
        clearTimeout(tmo);
        resolve();
      }
    });
    holderProc.on('close', (code) => {
      if (!out.includes('LOCK_ACTIVE')) {
        clearTimeout(tmo);
        reject(new Error(`lockHold closed early code=${code} stderr=${holderErr}`));
      }
    });
  });

  // ロック競合を維持したまま、10ms タイマー + 通常閲覧 + 管理投稿削除 + 管理スレッド削除 + 定期転記を同時実行
  const timerStart = performance.now();
  let timerActualMs = -1;
  const timerDone = new Promise((resolve) => {
    setTimeout(() => {
      timerActualMs = performance.now() - timerStart;
      resolve();
    }, 10);
  });

  const opStart = performance.now();
  const [bootRes, threadViewRes, delPostRes, delThreadRes] = await Promise.all([
    fetch(`${env.baseUrl}/api/bootstrap`),
    fetch(`${env.baseUrl}/api/threads/1`),
    fetch(`${env.baseUrl}/api/admin/posts/${item1.post.id}/delete`, {
      method: 'POST',
      headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
      body: '{}',
    }),
    fetch(`${env.baseUrl}/api/admin/threads/${th2.id}`, {
      method: 'DELETE',
      headers: { Origin: env.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ confirmTitle: 'C5P2物理削除スレッド', expectedPostCount: 1 }),
    }),
  ]);
  const periodicTickRes = env.server.flushDeleteJournalOutbox('2026-12-02T13:02:00.000Z', {
    action: 'periodic_flush',
  });
  const totalElapsedMs = performance.now() - opStart;
  await timerDone;

  // イベントループが 5,000ms 等で停止せず即座に応答していること
  assert.equal(timerActualMs >= 0 && timerActualMs < 300, true, `timer stalled: ${timerActualMs}ms`);
  assert.equal(totalElapsedMs < 1000, true, `requests stalled: ${totalElapsedMs}ms`);
  assert.equal(bootRes.status, 200);
  assert.equal(threadViewRes.status, 200);
  assert.equal(delPostRes.status, 200);
  assert.equal(delThreadRes.status, 200);

  // DB 非公開化＆配信遮断は即時に完了し、Outbox は削除されず転記保留となること
  assert.equal((await fetch(`${env.baseUrl}/api/media/${item1.assetId}/sm`)).status, 404);
  assert.equal((await fetch(`${env.baseUrl}/api/media/${item2.assetId}/sm`)).status, 404);
  const th1Detail = env.db.getThreadDetail(1);
  assert.equal(th1Detail.posts.find((p) => p.id === item1.post.id).is_deleted, 1);
  assert.equal(env.db.getThreadDetail(th2.id), null);

  assert.equal(periodicTickRes.deferredByLock, true);
  assert.equal(periodicTickRes.failedCount, 0);
  const midMetrics = env.server.getMediaMetrics();
  assert.equal(midMetrics.pendingDeleteJournalOutbox, 2);
  assert.equal(midMetrics.journalWriteErrors, 0);
  assert.equal(midMetrics.journalDeferredByLock >= 3, true);

  // ロック保持プロセス終了後、定期転記の再試行で2件が連番・ハッシュ連鎖付きで完全に転記されること
  holderProc.kill('SIGKILL');
  await new Promise((resolve) => holderProc.on('close', resolve));
  holderProc = null;

  const recoverFlush = env.server.flushDeleteJournalOutbox('2026-12-02T13:05:00.000Z', {
    action: 'periodic_flush',
  });
  assert.equal(recoverFlush.deferredByLock, false);
  assert.equal(recoverFlush.failedCount, 0);
  assert.equal(recoverFlush.flushedCount, 2);
  assert.equal(recoverFlush.remainingPending, 0);

  const mainInfo = parseAndInspectJournalFile(env.journalPath, { expectedMediaEnv: 'test' });
  const mirrorInfo = parseAndInspectJournalFile(mirrorPath, { expectedMediaEnv: 'test' });
  assert.equal(mainInfo.entriesCount, 2);
  assert.equal(mainInfo.lastSeq, 2);
  assert.equal(mirrorInfo.lastEntrySha256, mainInfo.lastEntrySha256);
});

test('v1.4.0前方互換(案A): admin_update_site_assets を含む削除ジャーナルを読取り・追記連鎖できること', (t) => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-journal-v14-compat-'));
  t.after(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  const journalPath = path.join(tmpRoot, 'audit', 'media-deletes.jsonl');
  const seedJournal = createMediaDeleteJournal({ journalPath, mediaEnv: 'test' });
  const initInfo = seedJournal.ensureInitialized({ nowIso: '2026-12-09T12:00:00.000Z' });
  assert.equal(initInfo.lastSeq, 0);

  // v1.4.0 が書く削除行を模した 'admin_update_site_assets' 行 (seq=1) を直接追記
  const mockV14RowBase = {
    v: JOURNAL_SCHEMA_VERSION,
    type: 'delete',
    seq: 1,
    outbox_id: 1,
    event_id: crypto.randomUUID(),
    media_env: 'test',
    deleted_at: '2026-12-09T12:01:00.000Z',
    action: 'admin_update_site_assets',
    thread_id: null,
    thread_created_at: null,
    post_ids: [],
    post_refs: [],
    assets: ['a'.repeat(24)],
    prev_sha256: initInfo.lastEntrySha256,
  };
  const mockV14Row = {
    ...mockV14RowBase,
    entry_sha256: computeEntrySha256(mockV14RowBase),
  };
  fs.appendFileSync(journalPath, `${JSON.stringify(mockV14Row)}\n`, 'utf8');

  // 新しく生成したインスタンスで ensureInitialized() / inspect() が例外を出さないこと
  const readerJournal = createMediaDeleteJournal({ journalPath, mediaEnv: 'test' });
  const afterInit = readerJournal.ensureInitialized();
  assert.equal(afterInit.entriesCount, 1);
  assert.equal(afterInit.lastSeq, 1);

  const inspected = readerJournal.inspect({ expectedMediaEnv: 'test' });
  assert.equal(inspected.entriesCount, 1);
  assert.equal(inspected.entries[0].action, 'admin_update_site_assets');

  // 続けて v1.3.1 既存アクション 'admin_delete_post' を追記し、ハッシュ連鎖が正しいこと
  const appended = readerJournal.appendEntry({
    action: 'admin_delete_post',
    deletedAt: '2026-12-09T12:05:00.000Z',
    threadId: 1,
    postIds: [1],
    postRefs: [{ id: 1, thread_id: 1, created_at: '2026-12-09T11:00:00.000Z' }],
    assets: ['b'.repeat(24)],
    outboxId: 2,
    eventId: crypto.randomUUID(),
  });
  assert.equal(appended.seq, 2);
  assert.equal(appended.prev_sha256, mockV14Row.entry_sha256);

  const finalInfo = parseAndInspectJournalFile(journalPath, { expectedMediaEnv: 'test' });
  assert.equal(finalInfo.entriesCount, 2);
  assert.equal(finalInfo.lastSeq, 2);
  assert.equal(finalInfo.lastEntrySha256, appended.entry_sha256);
});
