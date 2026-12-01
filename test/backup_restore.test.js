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
const { execFileSync } = require('node:child_process');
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
const { createMediaDeleteJournal, flushDeleteJournalOutbox } = require('../src/media_journal');
const {
  hashFileSha256,
  resolveLatestBackupBundleDir,
  recoverLatestValidGeneration,
  runBackup,
  runIntegratedBackup,
  verifyIntegratedBackupBundle,
  restoreIntegratedBackup,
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

  // ロック・一時ステージングが残存せず、current.json + generations/ 構成で解決できること
  assert.equal(env.mediaStorage.isBackupLockActive(), false);
  const bundleSiblings = fs.readdirSync(env.bundleBaseDir).sort();
  assert.deepEqual(bundleSiblings, ['current.json', 'generations']);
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
  assert.deepEqual(fs.readdirSync(env.bundleBaseDir).sort(), ['current.json', 'generations']);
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

  // 重複排除確認: 同一 outboxId を再度渡しても行が増えないこと
  const entriesAfterFlush1 = env.mediaJournal.readEntries();
  assert.equal(entriesAfterFlush1.length, 3);
  env.mediaJournal.appendEntry({
    action: entriesAfterFlush1[0].action,
    deletedAt: entriesAfterFlush1[0].deleted_at,
    threadId: entriesAfterFlush1[0].thread_id,
    postIds: entriesAfterFlush1[0].post_ids,
    postRefs: entriesAfterFlush1[0].post_refs,
    assets: entriesAfterFlush1[0].assets,
    outboxId: entriesAfterFlush1[0].outbox_id,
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

  // 5. 同一環境 (test + testBak + 最新ジャーナルあり) なら正常復元 + 人手照合メッセージ出力
  const sameEnvOk = runBackupCli(['restore', testBak.bundleDir, '--force'], {
    MEDIA_ENV: 'test',
    DB_PATH: path.join(sharedRoot, 'restored_test', 'board.db'),
    ASSETS_DIR: path.join(sharedRoot, 'restored_test', 'assets'),
    MEDIA_DELETE_JOURNAL_PATH: envTest.journalPath,
  });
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
