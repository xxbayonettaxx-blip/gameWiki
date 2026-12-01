'use strict';

/**
 * =====================================================================
 * test/media.test.js
 * 役割：Step 3 画像投稿MVP（validators / storage / media / createImageQueue / GC）の自動テスト
 * 方針：
 *   - 実ストレージ・実DBには一切触れず、os.tmpdir() 以下の隔離一時ディレクトリと :memory:/一時DBのみを使用する。
 *   - EXIF残存0・アニメーション拒否(pages>1)・画素爆弾・タイムアウト後実行枠保持(F2)・バックアップロック尊重を検証する。
 * =====================================================================
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const sharp = require('sharp');

const {
  ValidationError,
  validateMediaAssetId,
  validateMediaVariant,
  validateMediaAltText,
  validatePostAttachments,
  hashUploaderIp,
} = require('../src/validators');
const { createBoardDb } = require('../src/db');
const {
  BackupLockBusyError,
  buildKeyPrefix,
  buildObjectKey,
  buildDeterministicCandidateKeys,
  createLocalStorageAdapter,
} = require('../src/storage');
const {
  MediaValidationError,
  MediaQueueFullError,
  MediaTimeoutError,
  detectImageMagic,
  verifyNoMetadataLeaked,
  inspectAndConvertImage,
  createImageQueue,
  runMediaGc,
} = require('../src/media');

function makeTwoFrameGifBuffer() {
  return Buffer.from([
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61,
    0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00,
    0xff, 0x00, 0x00, 0x00, 0xff, 0x00,
    0x21, 0xff, 0x0b,
    0x4e, 0x45, 0x54, 0x53, 0x43, 0x41, 0x50, 0x45, 0x32, 0x2e, 0x30,
    0x03, 0x01, 0x00, 0x00, 0x00,
    0x21, 0xf9, 0x04, 0x00, 0x0a, 0x00, 0x00, 0x00,
    0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
    0x02, 0x02, 0x44, 0x01, 0x00,
    0x21, 0xf9, 0x04, 0x00, 0x0a, 0x00, 0x00, 0x00,
    0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
    0x02, 0x02, 0x4c, 0x01, 0x00,
    0x3b,
  ]);
}

test('validators: メディアID・バリアント・alt_text・attachments(1枚固定)・IPハッシュ検証', () => {
  const validId = '0123456789abcdef01234567';
  assert.equal(validateMediaAssetId(validId), validId);
  assert.throws(
    () => validateMediaAssetId('0123456789ABCDEF01234567'),
    (e) => e instanceof ValidationError && e.code === 'INVALID_MEDIA_ID'
  );
  assert.throws(
    () => validateMediaAssetId('../etc/passwd'),
    (e) => e instanceof ValidationError && e.code === 'INVALID_MEDIA_ID'
  );

  assert.equal(validateMediaVariant('sm'), 'sm');
  assert.equal(validateMediaVariant('md'), 'md');
  assert.throws(
    () => validateMediaVariant('original'),
    (e) => e instanceof ValidationError && e.code === 'INVALID_MEDIA_VARIANT'
  );

  assert.equal(validateMediaAltText(null), '');
  assert.equal(validateMediaAltText(undefined), '');
  assert.equal(validateMediaAltText('　前後の空白を整える　'), '前後の空白を整える');
  assert.equal(validateMediaAltText('あ'.repeat(200)), 'あ'.repeat(200));
  assert.throws(() => validateMediaAltText('あ'.repeat(201)), ValidationError);
  assert.throws(() => validateMediaAltText('改行\n禁止'), ValidationError);
  assert.throws(() => validateMediaAltText('不可視\u200B文字'), ValidationError);

  assert.deepEqual(validatePostAttachments(undefined), []);
  assert.deepEqual(validatePostAttachments([]), []);
  assert.deepEqual(
    validatePostAttachments([{ asset_id: validId, alt_text: ' 攻略編成スクショ ' }]),
    [{ assetId: validId, slot: 'desktop', displayOrder: 0, altText: '攻略編成スクショ' }]
  );
  // 2枚以上は Step 3 では拒否
  assert.throws(
    () => validatePostAttachments([{ asset_id: validId }, { asset_id: 'fedcba9876543210fedcba98' }]),
    (e) => e instanceof ValidationError && e.code === 'TOO_MANY_ATTACHMENTS'
  );
  // Step 3 では desktop 以外のスロットも拒否
  assert.throws(
    () => validatePostAttachments([{ asset_id: validId, slot: 'mobile' }]),
    (e) => e instanceof ValidationError && e.code === 'INVALID_MEDIA_SLOT'
  );

  // hashUploaderIp は 24h 窓で日替わりせず安定する 32桁小文字hex を返すこと
  const secret = 'test-media-secret-key-0123456789';
  const h1 = hashUploaderIp({ ip: '::ffff:203.0.113.5', secret });
  const h2 = hashUploaderIp({ ip: '203.0.113.5', secret });
  assert.equal(h1, h2);
  assert.match(h1, /^[0-9a-f]{32}$/);
});

test('storage.js: 決定的キー生成・パストラバーサル/シンボリックリンク脱出拒否・原子的書込・バックアップロック', (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-storage-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  const assetsRoot = path.join(tmpDir, 'assets');
  const outsideDir = path.join(tmpDir, 'outside');
  fs.mkdirSync(outsideDir, { recursive: true });
  fs.writeFileSync(path.join(outsideDir, 'secret.txt'), 'TOP_SECRET');

  const storage = createLocalStorageAdapter({ rootDir: assetsRoot, envName: 'test' });
  const assetId = 'aabbccddeeff001122334455';
  const keyPrefix = buildKeyPrefix({ envName: 'test', kind: 'post', now: '2026-12-01T12:00:00Z' });
  assert.equal(keyPrefix, 'test/post/202612');

  const smKey = buildObjectKey({ keyPrefix, assetId, variant: 'sm' });
  const mdKey = buildObjectKey({ keyPrefix, assetId, variant: 'md' });
  assert.equal(smKey, `test/post/202612/${assetId}/sm.webp`);
  assert.deepEqual(buildDeterministicCandidateKeys({ keyPrefix, assetId }), [
    `test/post/202612/${assetId}/sm.webp`,
    `test/post/202612/${assetId}/sm.tmp`,
    `test/post/202612/${assetId}/md.webp`,
    `test/post/202612/${assetId}/md.tmp`,
  ]);

  // 原子的書込と読取・SHA-256検証
  const payload = Buffer.from('WEBP_SAMPLE_BYTES_1234567890');
  const putRes = storage.putBuffer(smKey, payload);
  assert.equal(putRes.bytes, payload.length);
  assert.equal(putRes.sha256.length, 64);
  assert.deepEqual(storage.readBuffer(smKey), payload);
  assert.equal(storage.statObject(smKey).bytes, payload.length);

  // パストラバーサル・隠しファイル拒否
  assert.throws(() => storage.resolveSafeAssetPath('../outside/secret.txt'), /禁止|不正|文字/);
  assert.throws(() => storage.resolveSafeAssetPath('.backup.lock'), /不正/);
  assert.throws(() => storage.readBuffer('test\\post\\sm.webp'), /文字/);

  // ジャンクション / シンボリックリンクによるルート脱出遮断
  const escapeLink = path.join(assetsRoot, 'test', 'post', '202612', 'escape_link');
  fs.symlinkSync(outsideDir, escapeLink, process.platform === 'win32' ? 'junction' : 'dir');
  assert.throws(
    () => storage.readBuffer('test/post/202612/escape_link/secret.txt'),
    /シンボリックリンク|ジャンクション/
  );

  // バックアップロック中の削除抑止と二重ロック拒否
  storage.acquireBackupLock({ holder: 'test-backup', nowMs: 1_000_000 });
  assert.equal(storage.isBackupLockActive({ nowMs: 1_000_500 }), true);
  assert.throws(
    () => storage.acquireBackupLock({ holder: 'other', nowMs: 1_000_500 }),
    BackupLockBusyError
  );

  const lockDel = storage.deleteAssetFiles({
    keyPrefix,
    assetId,
    knownKeys: [smKey, mdKey],
    respectBackupLock: true,
    nowMs: 1_000_500,
  });
  assert.equal(lockDel.deleted, false);
  assert.equal(lockDel.deferredByBackupLock, true);
  assert.deepEqual(storage.readBuffer(smKey), payload, 'ロック中は実ファイルが削除されないこと');

  // ロック解除後は残存 .tmp-* を含めて削除でき、ディレクトリも片付くこと
  assert.equal(storage.releaseBackupLock(), true);
  const crashTmpKey = `test/post/202612/${assetId}/sm.tmp`;
  storage.putBuffer(crashTmpKey, Buffer.from('partial-tmp'));
  fs.writeFileSync(path.join(assetsRoot, keyPrefix, assetId, '.tmp-crash-999'), 'crash');

  const realDel = storage.deleteAssetFiles({
    keyPrefix,
    assetId,
    knownKeys: [smKey, mdKey],
    respectBackupLock: true,
  });
  assert.equal(realDel.deleted, true);
  assert.equal(realDel.deferredByBackupLock, false);
  assert.ok(realDel.removedKeys.includes(smKey));
  assert.ok(realDel.removedKeys.includes(crashTmpKey));
  assert.equal(fs.existsSync(path.join(assetsRoot, keyPrefix, assetId)), false);

  const health = storage.measureDiskHealth();
  assert.equal(typeof health.freeBytes, 'number');
  assert.equal(health.assetsDirBytes, 0);
});

test('media.js: EXIF向き焼き付け＆完全除去・透過PNG維持・SVG/アニメ/画素爆弾/出力上限の拒否', async () => {
  // 1. EXIF Orientation=6 JPEG (2000x1000) -> 向き反転 (640x1280) + メタ残存 0
  const jpegExif = await sharp({
    create: { width: 2000, height: 1000, channels: 3, background: { r: 190, g: 110, b: 40 } },
  })
    .withMetadata({
      orientation: 6,
      exif: { IFD0: { Make: 'SecretCam', Model: 'Unit-01', Software: 'GPS-EXIF-TEST' } },
    })
    .jpeg({ quality: 85 })
    .toBuffer();

  const jpegRes = await inspectAndConvertImage(jpegExif);
  assert.equal(jpegRes.inputFormat, 'jpeg');
  assert.equal(jpegRes.variants.md.width, 640);
  assert.equal(jpegRes.variants.md.height, 1280);
  assert.equal(jpegRes.variants.sm.width, 240);
  assert.equal(jpegRes.variants.sm.height, 480);
  const mdClean = await verifyNoMetadataLeaked(jpegRes.variants.md.buffer);
  const smClean = await verifyNoMetadataLeaked(jpegRes.variants.sm.buffer);
  assert.equal(mdClean.clean, true);
  assert.equal(smClean.clean, true);

  // 2. 透過PNG (300x200) -> 拡大なし (300x200) + hasAlpha維持
  const smallAlphaPng = await sharp({
    create: { width: 300, height: 200, channels: 4, background: { r: 20, g: 160, b: 220, alpha: 0.4 } },
  })
    .png()
    .toBuffer();
  const pngRes = await inspectAndConvertImage(smallAlphaPng);
  assert.equal(pngRes.variants.sm.width, 300);
  assert.equal(pngRes.variants.sm.height, 200);
  assert.equal(pngRes.variants.md.width, 300);
  assert.equal(pngRes.variants.md.height, 200);
  const pngMetaCheck = await verifyNoMetadataLeaked(pngRes.variants.md.buffer);
  assert.equal(pngMetaCheck.hasAlpha, true);

  // 3. SVG / HTML 偽装・破損画像・GIF拒否
  assert.throws(
    () => detectImageMagic(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>')),
    (e) => e instanceof MediaValidationError && e.code === 'DISALLOWED_IMAGE_TYPE'
  );
  assert.throws(
    () => detectImageMagic(Buffer.from('<!doctype html><html><body>xss</body></html>')),
    (e) => e instanceof MediaValidationError && e.code === 'DISALLOWED_IMAGE_TYPE'
  );
  const gifBuf = makeTwoFrameGifBuffer();
  await assert.rejects(
    () => inspectAndConvertImage(gifBuf),
    (e) => e instanceof MediaValidationError && e.code === 'INVALID_IMAGE_FORMAT'
  );
  // JPEGヘッダ偽装＋中身破損
  await assert.rejects(
    () => inspectAndConvertImage(Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.from('BROKEN_BODY_0000')])),
    (e) => e instanceof MediaValidationError && e.code === 'INVALID_IMAGE_DATA'
  );

  // 4. アニメーション WebP (pages=2) -> metadata().pages > 1 で即 400 拒否
  const animWebp = await sharp(gifBuf, { animated: true }).webp().toBuffer();
  await assert.rejects(
    () => inspectAndConvertImage(animWebp),
    (e) => e instanceof MediaValidationError && e.code === 'ANIMATED_IMAGE_NOT_ALLOWED'
  );

  // 5. 画素爆弾 (limitInputPixels 超過) の拒否
  const bigPng = await sharp({
    create: { width: 1200, height: 1200, channels: 3, background: { r: 10, g: 30, b: 50 } },
  })
    .png({ compressionLevel: 9 })
    .toBuffer();
  await assert.rejects(
    () => inspectAndConvertImage(bigPng, { limitInputPixels: 1_000_000 }),
    (e) => e instanceof MediaValidationError && e.code === 'IMAGE_PIXEL_LIMIT_EXCEEDED'
  );

  // 6. 変換後出力合計 <= reservedStoredBytes を超える場合は品質調整後も 413 拒否
  await assert.rejects(
    () => inspectAndConvertImage(smallAlphaPng, { maxStoredBytesPerAsset: 64 }),
    (e) => e instanceof MediaValidationError && e.statusCode === 413 && e.code === 'OUTPUT_SIZE_EXCEEDED'
  );
});

test('createImageQueue: 同時1・待機2超過503、およびタイムアウト後も実完了まで実行枠を解放しないこと(F2)', async () => {
  const queue = createImageQueue({ maxConcurrency: 1, maxQueue: 2, configureOnInit: false });

  let firstFinished = false;
  let secondStarted = false;
  let resolveFirst;
  const firstPromise = new Promise((r) => {
    resolveFirst = r;
  });

  // ジョブ1: timeoutMs=30ms で呼び出し元は先にタイムアウトするが、実処理自体は firstFinished=true まで走り続ける
  const j1 = queue.enqueue(
    async () => {
      await firstPromise;
      firstFinished = true;
      return 'done-1';
    },
    { timeoutMs: 30 }
  );

  // ジョブ2・3 は待機枠(2件)へ入る、ジョブ4は待機超過で即 503 拒否
  const j2 = queue.enqueue(async () => {
    assert.equal(firstFinished, true, 'タイムアウト後もジョブ1の実完了前にジョブ2が開始されてはいけない');
    secondStarted = true;
    return 'done-2';
  });
  const j3 = queue.enqueue(async () => 'done-3');
  const j4 = queue.enqueue(async () => 'done-4');

  await assert.rejects(j4, (err) => err instanceof MediaQueueFullError && err.statusCode === 503);
  await assert.rejects(j1, (err) => err instanceof MediaTimeoutError && err.statusCode === 504);

  // タイムアウト直後も active=1 のまま保持され、ジョブ2はまだ起動していないこと
  assert.equal(secondStarted, false);
  assert.equal(queue.getStats().active, 1);
  assert.equal(queue.getStats().waiting, 2);

  // ジョブ1の実完了を許すと、直列でジョブ2・3が順番に完了する
  resolveFirst();
  assert.equal(await j2, 'done-2');
  assert.equal(await j3, 'done-3');
  assert.equal(queue.getStats().active, 0);
  assert.equal(queue.getStats().waiting, 0);
  assert.equal(queue.getStats().totalTimedOut, 1);
  assert.equal(queue.getStats().totalRejectedFull, 1);
});

test('runMediaGc: 期限切れ回収・クラッシュ残存.tmp掃除・バックアップロック繰延・削除失敗再試行と成功遷移', (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-gc-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  const db = createBoardDb({ dbPath: ':memory:' });
  t.after(() => db.close());

  const user = db.createUserWithSession({
    username: 'gc_tester',
    passwordHash: 'scrypt-dummy',
    role: 'user',
    tokenHash: 'a'.repeat(64),
    expiresAt: '2026-12-10T00:00:00.000Z',
    nowIso: '2026-12-01T00:00:00.000Z',
  });
  const storage = createLocalStorageAdapter({ rootDir: path.join(tmpDir, 'assets'), envName: 'test' });
  const keyPrefix = 'test/post/202612';

  // 1. クラッシュした想定の processing (expires_at 超過＋variants未登録＋実ディスクに .tmp 残存)
  const crashedId = '111111111111111111111111';
  db.reserveMediaUpload({
    assetId: crashedId,
    keyPrefix,
    uploaderUserId: user.id,
    uploaderIpHash: 'b'.repeat(32),
    reservedSourceBytes: 1024,
    reservedStoredBytes: 2048,
    nowIso: '2026-12-01T01:00:00.000Z',
  });
  storage.putBuffer(`${keyPrefix}/${crashedId}/sm.tmp`, Buffer.from('orphan-tmp'));
  fs.writeFileSync(path.join(storage.rootDir, keyPrefix, crashedId, '.tmp-crash-1'), 'orphan');

  // 2. バックアップロック中は期限切れ遷移(DB)のみ進み、物理 unlink は抑止されること
  storage.acquireBackupLock({ holder: 'gc-test-backup', nowMs: Date.parse('2026-12-01T01:05:00.000Z') });
  const lockedGc = runMediaGc({
    db,
    storage,
    nowIso: '2026-12-01T01:05:00.000Z',
  });
  assert.equal(lockedGc.expiredCount, 1);
  assert.equal(lockedGc.deferredByBackupLock, true);
  assert.equal(lockedGc.deletedCount, 0);
  assert.equal(db.getMediaAssetById(crashedId).status, 'deleting');
  assert.equal(fs.existsSync(path.join(storage.rootDir, keyPrefix, crashedId, 'sm.tmp')), true);

  // 3. ロック解除後は実ファイル削除成功 -> deleted 遷移（クォータ窓用 row は保持）
  storage.releaseBackupLock();
  const cleanGc = runMediaGc({
    db,
    storage,
    nowIso: '2026-12-01T01:06:00.000Z',
  });
  assert.equal(cleanGc.deferredByBackupLock, false);
  assert.equal(cleanGc.deletedCount, 1);
  assert.equal(db.getMediaAssetById(crashedId).status, 'deleted');
  assert.equal(fs.existsSync(path.join(storage.rootDir, keyPrefix, crashedId)), false);

  // 4. ファイル削除失敗時のバックオフ再試行と復旧
  const retryId = '222222222222222222222222';
  db.reserveMediaUpload({
    assetId: retryId,
    keyPrefix,
    uploaderUserId: user.id,
    uploaderIpHash: 'b'.repeat(32),
    reservedSourceBytes: 1000,
    reservedStoredBytes: 2000,
    nowIso: '2026-12-01T01:10:00.000Z',
  });
  db.failMediaUploadToDeleting({
    assetId: retryId,
    sourceBytes: 1000,
    errorCode: 'TEST_FAIL',
    nowIso: '2026-12-01T01:10:00.000Z',
  });

  let shouldFailDelete = true;
  const flakyStorage = {
    isBackupLockActive: () => false,
    deleteAssetFiles: (args) => {
      if (shouldFailDelete) {
        const err = new Error('Simulated EIO');
        err.code = 'EIO';
        throw err;
      }
      return storage.deleteAssetFiles(args);
    },
  };

  const failRun = runMediaGc({
    db,
    storage: flakyStorage,
    nowIso: '2026-12-01T01:11:00.000Z',
    baseRetrySeconds: 60,
  });
  assert.equal(failRun.failedCount, 1);
  assert.equal(failRun.deletedCount, 0);
  const failedRow = db.getMediaAssetById(retryId);
  assert.equal(failedRow.status, 'deleting');
  assert.equal(failedRow.delete_attempts, 1);
  assert.equal(failedRow.next_retry_at, '2026-12-01T01:12:00.000Z');

  // バックオフ時刻前は何も処理しない
  const beforeRetry = runMediaGc({
    db,
    storage: flakyStorage,
    nowIso: '2026-12-01T01:11:30.000Z',
  });
  assert.equal(beforeRetry.processed, 0);

  // バックオフ到達＋復旧で deleted へ完了すること
  shouldFailDelete = false;
  const recoveryRun = runMediaGc({
    db,
    storage: flakyStorage,
    nowIso: '2026-12-01T01:12:00.000Z',
  });
  assert.equal(recoveryRun.deletedCount, 1);
  assert.equal(db.getMediaAssetById(retryId).status, 'deleted');
});
