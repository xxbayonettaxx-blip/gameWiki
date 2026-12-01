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
const { createMediaDeleteJournal } = require('../src/media_journal');
const {
  hashFileSha256,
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

  const db = createBoardDb({ dbPath });
  if (options.seed !== false) {
    runSeed(db);
  }
  const mediaStorage = createLocalStorageAdapter({ rootDir: assetsDir, envName: 'test' });
  const mediaJournal = createMediaDeleteJournal({ journalPath });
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

  // ロック・一時ステージングが残存しないこと
  assert.equal(env.mediaStorage.isBackupLockActive(), false);
  const bundleSiblings = fs.readdirSync(env.bundleBaseDir);
  assert.deepEqual(bundleSiblings, ['latest']);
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
  assert.deepEqual(fs.readdirSync(env.bundleBaseDir), ['latest']);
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
  assert.throws(() => verifyIntegratedBackupBundle(tamperedImgDir), /SHA-256/);
  assert.throws(
    () =>
      restoreIntegratedBackup({
        bundleDir: tamperedImgDir,
        destDbPath: guardDbPath,
        destAssetsDir: guardAssetsDir,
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

  // 改ざん4: included=false にもかかわらず不正ジャーナル配置
  const strayJournalDir = path.join(env.rootDir, 'tamper_journal');
  copyDirRecursiveSync(gen1.bundleDir, strayJournalDir);
  fs.mkdirSync(path.join(strayJournalDir, 'audit'), { recursive: true });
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
    mediaEnv: 'test',
    nowIso: '2026-12-01T10:10:00.000Z',
  });

  assert.equal(restoreRes.success, true);
  assert.equal(restoreRes.journalEntriesReplayed, 1);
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

  // スレッド一覧上の添付参照も破損ゼロ
  const threadRes = await fetch(`${baseUrl2}/api/threads/1`);
  assert.equal(threadRes.status, 200);
  const threadJson = await threadRes.json();
  const postA = threadJson.posts.find((p) => p.id === keepItem.post.id);
  const postB = threadJson.posts.find((p) => p.id === deleteAfterGen1Item.post.id);
  assert.equal(postA.attachments.length, 1);
  assert.equal(postA.attachments[0].assetId, keepItem.assetId);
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
