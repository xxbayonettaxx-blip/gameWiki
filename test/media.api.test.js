'use strict';

/**
 * =====================================================================
 * test/media.api.test.js
 * 役割：Step 3 Phase 3-2a（画像アップロード・同一オリジン認可配信・添付投稿・キルスイッチ）API統合テスト
 * 方針：
 *   - 空きポート(0)＋:memory: DB＋os.tmpdir() 隔離ディレクトリのみを使用する。
 *   - CSRF・415/413(chunked早期切断)・アニメ拒否・3時点権限(部分OFF)・キルスイッチ・IDOR・1枚制限・削除遮断を網羅する。
 * =====================================================================
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const sharp = require('sharp');

const { createBoardDb } = require('../src/db');
const { runSeed } = require('../src/seed');
const { createApp } = require('../src/app');
const {
  createScryptQueue,
  generateSessionToken,
  hashSessionToken,
  HTTPS_SESSION_COOKIE_NAME,
  DEV_SESSION_COOKIE_NAME,
} = require('../src/auth');
const { createLocalStorageAdapter } = require('../src/storage');
const { createImageQueue, verifyNoMetadataLeaked, runMediaGc } = require('../src/media');

const TEST_ID_SECRET = 'test_secret_key_for_media_api_32chars!';

function makeFastScryptFn() {
  const crypto = require('node:crypto');
  return async (password, salt, keylen) => {
    const h = crypto.createHmac('sha256', salt).update(String(password)).digest();
    if (h.length >= keylen) return h.subarray(0, keylen);
    return Buffer.concat([
      h,
      crypto.createHmac('sha256', salt).update(`ext:${password}`).digest(),
    ]).subarray(0, keylen);
  };
}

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

async function makeOrientation6ExifJpeg() {
  return sharp({
    create: { width: 2000, height: 1000, channels: 3, background: { r: 210, g: 130, b: 50 } },
  })
    .withMetadata({
      orientation: 6,
      exif: { IFD0: { Make: 'SecretCam', Model: 'Model-GFL', Software: 'GPS-HIDDEN-EXIF' } },
    })
    .jpeg({ quality: 85 })
    .toBuffer();
}

async function makeTinyPng() {
  return sharp({
    create: { width: 240, height: 160, channels: 4, background: { r: 40, g: 180, b: 220, alpha: 0.7 } },
  })
    .png()
    .toBuffer();
}

function listFilesRecursive(dirPath) {
  if (!fs.existsSync(dirPath)) return [];
  const results = [];
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      results.push(...listFilesRecursive(full));
    } else if (entry.isFile() && entry.name !== '.backup.lock') {
      results.push(full);
    }
  }
  return results;
}

async function startMediaTestServer(options = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-media-api-'));
  const assetsDir = path.join(tmpDir, 'assets');
  const db = createBoardDb({ dbPath: ':memory:' });
  runSeed(db);

  const mediaStorage =
    options.mediaStorage !== undefined
      ? options.mediaStorage
      : options.omitMediaStorage === true
        ? null
        : createLocalStorageAdapter({ rootDir: assetsDir, envName: 'test' });
  const imageQueue =
    options.imageQueue !== undefined
      ? options.imageQueue
      : mediaStorage
        ? createImageQueue({ configureOnInit: false })
        : null;
  const devInsecureCookie = options.devInsecureCookie ?? true;

  const server = createApp({
    db,
    idSecret: TEST_ID_SECRET,
    devInsecureCookie,
    trustProxy: options.trustProxy ?? false,
    allowedOrigin: options.allowedOrigin ?? null,
    scryptQueue: createScryptQueue({ scryptFn: makeFastScryptFn() }),
    mediaStorage,
    mediaJournal: options.mediaJournal ?? null,
    imageQueue,
    enableImageUpload: options.enableImageUpload ?? true,
    mediaConfig: options.mediaConfig ?? {},
    mediaQuotas: options.mediaQuotas ?? {},
    maxConcurrentMediaReceives: options.maxConcurrentMediaReceives ?? 2,
    mediaReadTimeoutMs: options.mediaReadTimeoutMs ?? 15_000,
    nowFn: options.nowFn ?? (() => new Date()),
    quiet: true,
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const cookieName = devInsecureCookie ? DEV_SESSION_COOKIE_NAME : HTTPS_SESSION_COOKIE_NAME;

  function createSessionForUser({ username, role = 'user', mustChangePassword = false, nowIso = new Date().toISOString() }) {
    const rawToken = generateSessionToken();
    const tokenHash = hashSessionToken(rawToken);
    const expiresAt = new Date(Date.parse(nowIso) + 7 * 24 * 60 * 60 * 1000).toISOString();
    const user = db.createUserWithSession({
      username,
      passwordHash: 'scrypt-dummy-hash',
      role,
      tokenHash,
      expiresAt,
      nowIso,
      mustChangePassword,
    });
    return { user, tokenHash, cookie: `${cookieName}=${rawToken}` };
  }

  async function stop() {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  return { db, server, tmpDir, baseUrl, assetsDir, mediaStorage, imageQueue, cookieName, createSessionForUser, stop };
}

test('Step 3-2a API (1/3): 認証・CSRF・Content-Type・メソッド・CSP・正常一気通貫(/ と /board/)・no-store・論理削除即時遮断', async (t) => {
  let fakeNowMs = Date.parse('2026-12-01T12:00:00.000Z');
  const ctx = await startMediaTestServer({
    nowFn: () => new Date(fakeNowMs),
  });
  t.after(() => ctx.stop());

  const alice = ctx.createSessionForUser({ username: 'alice_m1', role: 'user', nowIso: new Date(fakeNowMs).toISOString() });
  const tempUser = ctx.createSessionForUser({
    username: 'temp_m1',
    role: 'user',
    mustChangePassword: true,
    nowIso: new Date(fakeNowMs).toISOString(),
  });
  const admin = ctx.createSessionForUser({ username: 'admin_m1', role: 'admin', nowIso: new Date(fakeNowMs).toISOString() });
  const tinyPng = await makeTinyPng();
  const exifJpeg = await makeOrientation6ExifJpeg();

  // 1. CSP 最小変更 (img-src 'self' data: blob: のみ、https: なし)
  const indexRes = await fetch(`${ctx.baseUrl}/`);
  assert.equal(indexRes.status, 200);
  const csp = indexRes.headers.get('content-security-policy') || '';
  assert.ok(csp.includes("img-src 'self' data: blob:"), `unexpected CSP: ${csp}`);
  assert.equal(csp.includes('https:'), false);

  // 2. メソッド・CSRF・Content-Type・未認証・仮パスワード境界
  const getUploadRes = await fetch(`${ctx.baseUrl}/api/media/upload`);
  assert.equal(getUploadRes.status, 405);
  assert.equal(getUploadRes.headers.get('allow'), 'POST');

  const unauthRes = await fetch(`${ctx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  assert.equal(unauthRes.status, 401);

  const crossSiteRes = await fetch(`${ctx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: {
      Origin: ctx.baseUrl,
      'Sec-Fetch-Site': 'cross-site',
      Cookie: alice.cookie,
      'Content-Type': 'image/png',
    },
    body: tinyPng,
  });
  assert.equal(crossSiteRes.status, 403);

  const badOriginRes = await fetch(`${ctx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: 'https://evil.example', Cookie: alice.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  assert.equal(badOriginRes.status, 403);

  for (const badCt of ['application/json', 'image/svg+xml', 'multipart/form-data']) {
    const badCtRes = await fetch(`${ctx.baseUrl}/api/media/upload`, {
      method: 'POST',
      headers: { Origin: ctx.baseUrl, Cookie: alice.cookie, 'Content-Type': badCt },
      body: tinyPng,
    });
    assert.equal(badCtRes.status, 415);
  }

  const tempRes = await fetch(`${ctx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: tempUser.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  assert.equal(tempRes.status, 403);
  assert.equal((await tempRes.json()).code, 'PASSWORD_CHANGE_REQUIRED');

  // 3. 正常アップロード (EXIF Orientation=6 JPEG) -> pending中はGET 404 -> 投稿添付確定 -> GET/HEAD 200 (/ と /board/ 両方)
  const upRes = await fetch(`${ctx.baseUrl}/board/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: alice.cookie, 'Content-Type': 'image/jpeg' },
    body: exifJpeg,
  });
  assert.equal(upRes.status, 201);
  const upBody = await upRes.json();
  assert.match(upBody.asset_id, /^[0-9a-f]{24}$/);
  assert.equal(upBody.status, 'pending');
  assert.equal(upBody.variants.md.width, 640);
  assert.equal(upBody.variants.md.height, 1280);
  assert.equal(upBody.variants.sm.width, 240);
  assert.equal(upBody.variants.sm.height, 480);
  const serializedUp = JSON.stringify(upBody);
  assert.equal(serializedUp.includes('object_key'), false);
  assert.equal(serializedUp.includes(ctx.assetsDir), false);

  // pending 中は配信不可 (404 + no-store)
  const pendingGet = await fetch(`${ctx.baseUrl}/api/media/${upBody.asset_id}/md`);
  assert.equal(pendingGet.status, 404);
  assert.equal(pendingGet.headers.get('cache-control'), 'no-store');

  // 投稿へ 1 枚添付確定
  const postRes = await fetch(`${ctx.baseUrl}/api/posts`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: alice.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      thread_id: 1,
      content: '攻略スクショを添付しました',
      attachments: [{ asset_id: upBody.asset_id, alt_text: 'ボス戦編成スクショ' }],
    }),
  });
  assert.equal(postRes.status, 201);
  const createdPost = (await postRes.json()).post;
  assert.equal(createdPost.attachments.length, 1);
  assert.equal(createdPost.attachments[0].altText, 'ボス戦編成スクショ');
  assert.equal(createdPost.attachments[0].variants.md.width, 640);

  // 未ログイン閲覧者（Basic通過後の閉域ブラウザ想定）が /api/media/... と /board/api/media/... で取得できること
  const mdGet = await fetch(`${ctx.baseUrl}/api/media/${upBody.asset_id}/md`);
  assert.equal(mdGet.status, 200);
  assert.equal(mdGet.headers.get('content-type'), 'image/webp');
  assert.equal(mdGet.headers.get('cache-control'), 'no-store');
  assert.equal(mdGet.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(mdGet.headers.get('content-security-policy'), "default-src 'none'; frame-ancestors 'none'");
  const mdBuf = Buffer.from(await mdGet.arrayBuffer());
  assert.equal(mdBuf.length, upBody.variants.md.bytes);
  const leakCheck = await verifyNoMetadataLeaked(mdBuf);
  assert.equal(leakCheck.clean, true);
  assert.equal(leakCheck.width, 640);

  const smBoardGet = await fetch(`${ctx.baseUrl}/board/api/media/${upBody.asset_id}/sm`);
  assert.equal(smBoardGet.status, 200);
  assert.equal(smBoardGet.headers.get('content-type'), 'image/webp');

  const headRes = await fetch(`${ctx.baseUrl}/api/media/${upBody.asset_id}/md`, { method: 'HEAD' });
  assert.equal(headRes.status, 200);
  assert.equal((await headRes.arrayBuffer()).byteLength, 0);

  // bootstrap & threads で実出力メタデータ・features が返ること
  const bootRes = await fetch(`${ctx.baseUrl}/api/bootstrap?threadId=1`);
  const bootJson = await bootRes.json();
  assert.deepEqual(bootJson.features, { imageUploadEnabled: true });
  const shownPost = bootJson.initialThread.posts.find((p) => p.id === createdPost.id);
  assert.equal(shownPost.attachments[0].assetId, upBody.asset_id);

  // 4. 管理者による論理削除 -> 即時配信遮断 (404) & 一覧マスク
  const delRes = await fetch(`${ctx.baseUrl}/api/admin/posts/${createdPost.id}/delete`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  });
  assert.equal(delRes.status, 200);

  const afterDelGet = await fetch(`${ctx.baseUrl}/api/media/${upBody.asset_id}/md`);
  assert.equal(afterDelGet.status, 404);
  const afterDelThread = await (await fetch(`${ctx.baseUrl}/api/threads/1`)).json();
  assert.deepEqual(afterDelThread.posts.find((p) => p.id === createdPost.id).attachments, []);

  // 5. スレッド物理削除 (画像付き投稿ありでも ON DELETE RESTRICT にならず 200 + 即時配信遮断)
  fakeNowMs += 20_000;
  const th = ctx.db.createThread({
    categoryId: 1,
    title: '画像入り物理削除スレッド',
    audit: { actorType: 'cli', actorUserId: admin.user.id, actorUsername: 'cli' },
  });
  const up2Res = await fetch(`${ctx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: alice.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  assert.equal(up2Res.status, 201);
  const up2 = await up2Res.json();
  const p2Res = await fetch(`${ctx.baseUrl}/api/posts`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: alice.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ thread_id: th.id, content: '削除スレ画像投稿', attachments: [{ asset_id: up2.asset_id }] }),
  });
  assert.equal(p2Res.status, 201);

  const purgeThRes = await fetch(`${ctx.baseUrl}/api/admin/threads/${th.id}`, {
    method: 'DELETE',
    headers: { Origin: ctx.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ confirmTitle: '画像入り削除スレッド'.replace('削除', '物理削除'), expectedPostCount: 1 }),
  });
  assert.equal(purgeThRes.status, 200);
  assert.equal((await fetch(`${ctx.baseUrl}/api/media/${up2.asset_id}/sm`)).status, 404);
});

test('Step 3-2a API (2/3): SVG/アニメ拒否・chunked 5MiB超過早期413切断・3時点権限・部分OFF・IDOR・1枚制限', async (t) => {
  let fakeNowMs = Date.parse('2026-12-01T13:00:00.000Z');
  let hookDuringConvert = null;

  const realQueue = createImageQueue({ configureOnInit: false });
  const hookedQueue = {
    processImage: async (buf, opts) => {
      const result = await realQueue.processImage(buf, opts);
      if (typeof hookDuringConvert === 'function') {
        await hookDuringConvert();
      }
      return result;
    },
    getStats: () => realQueue.getStats(),
  };

  const ctx = await startMediaTestServer({
    nowFn: () => new Date(fakeNowMs),
    imageQueue: hookedQueue,
  });
  t.after(() => ctx.stop());

  const alice = ctx.createSessionForUser({ username: 'alice_m2', role: 'user', nowIso: new Date(fakeNowMs).toISOString() });
  const bob = ctx.createSessionForUser({ username: 'bob_m2', role: 'user', nowIso: new Date(fakeNowMs).toISOString() });
  const tinyPng = await makeTinyPng();

  // 1. SVG偽装・アニメWebP拒否 (残骸ファイル0件)
  const svgSpoof = await fetch(`${ctx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: alice.cookie, 'Content-Type': 'image/png' },
    body: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><circle r="10"/></svg>'),
  });
  assert.equal(svgSpoof.status, 400);
  assert.equal((await svgSpoof.json()).code, 'DISALLOWED_IMAGE_TYPE');
  assert.equal(listFilesRecursive(ctx.assetsDir).length, 0);

  fakeNowMs += 20_000;
  const animWebp = await sharp(makeTwoFrameGifBuffer(), { animated: true }).webp().toBuffer();
  const animRes = await fetch(`${ctx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: alice.cookie, 'Content-Type': 'image/webp' },
    body: animWebp,
  });
  assert.equal(animRes.status, 400);
  assert.equal((await animRes.json()).code, 'ANIMATED_IMAGE_NOT_ALLOWED');
  assert.equal(listFilesRecursive(ctx.assetsDir).length, 0);

  // 2. Transfer-Encoding: chunked (Content-Length なし) による 5 MiB + 1 byte 実受信超過 -> 完了前即 413 切断＆残骸0
  fakeNowMs += 20_000;
  const early413 = await new Promise((resolve, reject) => {
    let requestEnded = false;
    let responseBeforeEnd = false;
    let timer = null;
    const req = http.request(
      `${ctx.baseUrl}/api/media/upload`,
      {
        method: 'POST',
        headers: {
          Origin: ctx.baseUrl,
          Cookie: alice.cookie,
          'Content-Type': 'image/jpeg',
          'Transfer-Encoding': 'chunked',
        },
      },
      (res) => {
        responseBeforeEnd = !requestEnded;
        let text = '';
        res.on('data', (d) => {
          text += d.toString('utf8');
        });
        res.on('end', () => {
          clearTimeout(timer);
          req.destroy();
          resolve({
            responseBeforeEnd,
            status: res.statusCode,
            connectionHeader: res.headers.connection,
            body: JSON.parse(text),
          });
        });
      }
    );
    req.on('error', (err) => {
      if (!responseBeforeEnd && err.code !== 'ECONNRESET') reject(err);
    });
    // 5 MiB ちょうどまで送り、続けて 1024 B 追加して上限超過させる（end() 前に 413 受信）
    const firstChunk = Buffer.alloc(5 * 1024 * 1024, 0xaa);
    firstChunk[0] = 0xff;
    firstChunk[1] = 0xd8;
    firstChunk[2] = 0xff;
    req.write(firstChunk);
    setTimeout(() => {
      req.write(Buffer.alloc(1024, 0xbb));
    }, 30);
    timer = setTimeout(() => {
      requestEnded = true;
      req.end();
    }, 500);
  });
  assert.equal(early413.status, 413);
  assert.equal(early413.body.code, 'SOURCE_SIZE_EXCEEDED');
  assert.equal(early413.responseBeforeEnd, true);
  assert.equal(listFilesRecursive(ctx.assetsDir).length, 0);

  // 3. 時点① (upload_image OFF 開始時拒否)
  fakeNowMs += 20_000;
  ctx.db.updateRolePermissions({
    role: 'user',
    permissions: { upload_image: false },
    audit: { actorType: 'cli', actorUserId: 1, actorUsername: 'cli' },
  });
  const step1Denied = await fetch(`${ctx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: alice.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  assert.equal(step1Denied.status, 403);
  assert.equal((await step1Denied.json()).code, 'PERMISSION_DENIED');

  // 4. 時点②a: 変換処理中に upload_image 剥奪 -> 403 & 物理ファイル即削除
  ctx.db.updateRolePermissions({
    role: 'user',
    permissions: { upload_image: true },
    audit: { actorType: 'cli', actorUserId: 1, actorUsername: 'cli' },
  });
  hookDuringConvert = () => {
    ctx.db.updateRolePermissions({
      role: 'user',
      permissions: { upload_image: false },
      audit: { actorType: 'cli', actorUserId: 1, actorUsername: 'cli' },
    });
  };
  const step2PermRevoked = await fetch(`${ctx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: alice.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  hookDuringConvert = null;
  assert.equal(step2PermRevoked.status, 403);
  assert.equal((await step2PermRevoked.json()).code, 'PERMISSION_DENIED');
  assert.equal(listFilesRecursive(ctx.assetsDir).length, 0);

  // 5. 時点②b: 変換処理中にセッション強制失効 -> 401 SESSION_EXPIRED (Set-Cookieクリア付き) & 物理ファイル即削除
  fakeNowMs += 20_000;
  ctx.db.updateRolePermissions({
    role: 'user',
    permissions: { upload_image: true },
    audit: { actorType: 'cli', actorUserId: 1, actorUsername: 'cli' },
  });
  hookDuringConvert = () => {
    ctx.db.revokeAllSessionsByUserId(bob.user.id, {
      audit: { actorType: 'cli', actorUserId: 1, actorUsername: 'cli' },
    });
  };
  const step2SessRevoked = await fetch(`${ctx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: bob.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  hookDuringConvert = null;
  assert.equal(step2SessRevoked.status, 401);
  assert.equal((await step2SessRevoked.json()).code, 'SESSION_EXPIRED');
  assert.ok((step2SessRevoked.headers.get('set-cookie') || '').includes('Max-Age=0'));
  assert.equal(listFilesRecursive(ctx.assetsDir).length, 0);

  // 6. 時点③ (部分OFF境界) & IDOR & 2枚同時制限
  fakeNowMs += 20_000;
  const upOk = await (
    await fetch(`${ctx.baseUrl}/api/media/upload`, {
      method: 'POST',
      headers: { Origin: ctx.baseUrl, Cookie: alice.cookie, 'Content-Type': 'image/png' },
      body: tinyPng,
    })
  ).json();

  // upload_image だけ OFF にしても、文字投稿は成功(201)、画像添付投稿だけ 403 PERMISSION_DENIED
  ctx.db.updateRolePermissions({
    role: 'user',
    permissions: { upload_image: false },
    audit: { actorType: 'cli', actorUserId: 1, actorUsername: 'cli' },
  });
  const textWhileUploadOff = await fetch(`${ctx.baseUrl}/api/posts`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: alice.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ thread_id: 1, content: '部分OFF中の文字投稿は通る' }),
  });
  assert.equal(textWhileUploadOff.status, 201);

  const imgWhileUploadOff = await fetch(`${ctx.baseUrl}/api/posts`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: alice.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      thread_id: 1,
      content: '部分OFF中の画像添付は拒否',
      attachments: [{ asset_id: upOk.asset_id }],
    }),
  });
  assert.equal(imgWhileUploadOff.status, 403);
  assert.equal((await imgWhileUploadOff.json()).code, 'PERMISSION_DENIED');

  // upload_image 復旧後: 別ユーザーでのIDOR添付と2枚添付を拒否
  ctx.db.updateRolePermissions({
    role: 'user',
    permissions: { upload_image: true },
    audit: { actorType: 'cli', actorUserId: 1, actorUsername: 'cli' },
  });
  const bob2 = ctx.createSessionForUser({ username: 'bob2_m2', role: 'user', nowIso: new Date(fakeNowMs).toISOString() });
  const idorPost = await fetch(`${ctx.baseUrl}/api/posts`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: bob2.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      thread_id: 1,
      content: '他人のpending乗っ取り試行',
      attachments: [{ asset_id: upOk.asset_id }],
    }),
  });
  assert.equal(idorPost.status, 400);
  assert.equal((await idorPost.json()).code, 'INVALID_MEDIA_ATTACHMENT');

  const twoImgPost = await fetch(`${ctx.baseUrl}/api/posts`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: alice.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      thread_id: 1,
      content: '2枚同時添付試行',
      attachments: [{ asset_id: upOk.asset_id }, { asset_id: 'ffffffffffffffffffffffff' }],
    }),
  });
  assert.equal(twoImgPost.status, 400);
  assert.equal((await twoImgPost.json()).code, 'TOO_MANY_ATTACHMENTS');
});

test('Step 3-2a API (3/3): キルスイッチ ENABLE_IMAGE_UPLOAD=false・429クールダウン・503キュー満杯＋/api/health 200', async (t) => {
  const tinyPng = await makeTinyPng();

  // A. キルスイッチ無効時 (P1-3): 文字投稿は継続し、アップロードと画像添付投稿のみ 503 IMAGE_UPLOAD_DISABLED
  const disabledCtx = await startMediaTestServer({
    enableImageUpload: false,
  });
  t.after(() => disabledCtx.stop());

  const userD = disabledCtx.createSessionForUser({ username: 'killswitch_u', role: 'user' });
  const bootDisabled = await (await fetch(`${disabledCtx.baseUrl}/api/bootstrap`)).json();
  assert.deepEqual(bootDisabled.features, { imageUploadEnabled: false });

  const upDisabled = await fetch(`${disabledCtx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: disabledCtx.baseUrl, Cookie: userD.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  assert.equal(upDisabled.status, 503);
  assert.equal((await upDisabled.json()).code, 'IMAGE_UPLOAD_DISABLED');

  const attachDisabled = await fetch(`${disabledCtx.baseUrl}/api/posts`, {
    method: 'POST',
    headers: { Origin: disabledCtx.baseUrl, Cookie: userD.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      thread_id: 1,
      content: 'キルスイッチ中の画像添付投稿',
      attachments: [{ asset_id: '0123456789abcdef01234567' }],
    }),
  });
  assert.equal(attachDisabled.status, 503);
  assert.equal((await attachDisabled.json()).code, 'IMAGE_UPLOAD_DISABLED');

  const textContinue = await fetch(`${disabledCtx.baseUrl}/api/posts`, {
    method: 'POST',
    headers: { Origin: disabledCtx.baseUrl, Cookie: userD.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ thread_id: 1, content: 'キルスイッチ中も文字投稿は正常継続' }),
  });
  assert.equal(textContinue.status, 201);

  // B. クールダウン 429 Retry-After & 変換キュー満杯 503 Retry-After
  let fakeNowMs = Date.parse('2026-12-01T14:00:00.000Z');
  const blockedQueue = createImageQueue({ maxConcurrency: 1, maxQueue: 2, configureOnInit: false });
  const busyCtx = await startMediaTestServer({
    nowFn: () => new Date(fakeNowMs),
    imageQueue: blockedQueue,
    mediaQuotas: { cooldownSeconds: 15 },
    maxConcurrentMediaReceives: 5,
  });
  t.after(() => busyCtx.stop());

  const u1 = busyCtx.createSessionForUser({ username: 'rate_u1', role: 'user', nowIso: new Date(fakeNowMs).toISOString() });
  const u2 = busyCtx.createSessionForUser({ username: 'rate_u2', role: 'user', nowIso: new Date(fakeNowMs).toISOString() });

  const okFirst = await fetch(`${busyCtx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: busyCtx.baseUrl, Cookie: u1.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  assert.equal(okFirst.status, 201);

  fakeNowMs += 5_000;
  const cdRes = await fetch(`${busyCtx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: busyCtx.baseUrl, Cookie: u1.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  assert.equal(cdRes.status, 429);
  assert.equal((await cdRes.json()).code, 'MEDIA_COOLDOWN');
  assert.ok(Number(cdRes.headers.get('retry-after')) >= 10);

  // キューを active=1 + waiting=2 で満杯にした状態で u2 が HTTP 送信 -> 503 MEDIA_QUEUE_FULL + Retry-After
  let releaseBlocker;
  const blockerPromise = new Promise((r) => {
    releaseBlocker = r;
  });
  const q1 = blockedQueue.enqueue(() => blockerPromise);
  const q2 = blockedQueue.enqueue(async () => 'w1');
  const q3 = blockedQueue.enqueue(async () => 'w2');
  assert.equal(blockedQueue.getStats().active, 1);
  assert.equal(blockedQueue.getStats().waiting, 2);

  fakeNowMs += 20_000;
  const fullRes = await fetch(`${busyCtx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: busyCtx.baseUrl, Cookie: u2.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  assert.equal(fullRes.status, 503);
  assert.equal((await fullRes.json()).code, 'MEDIA_QUEUE_FULL');
  assert.ok(Number(fullRes.headers.get('retry-after')) >= 1);

  // キュー詰まり中でも /api/health は 200 で健全応答すること
  const healthRes = await fetch(`${busyCtx.baseUrl}/api/health`);
  assert.equal(healthRes.status, 200);
  assert.deepEqual(await healthRes.json(), { ok: true });

  releaseBlocker();
  await Promise.all([q1, q2, q3]);
});

test('Step 3-4 回帰 (1/4): createPost TX内でセッション失効(401)と実ロール降格(403)を厳格拒否すること', async (t) => {
  let fakeNowMs = Date.parse('2026-12-01T15:00:00.000Z');
  const ctx = await startMediaTestServer({
    nowFn: () => new Date(fakeNowMs),
    mediaQuotas: { cooldownSeconds: 0 },
  });
  t.after(() => ctx.stop());

  const tinyPng = await makeTinyPng();
  const nowIso = new Date(fakeNowMs).toISOString();
  const adminA = ctx.createSessionForUser({ username: 'tx_admin_a', role: 'admin', nowIso });
  const adminB = ctx.createSessionForUser({ username: 'tx_admin_b', role: 'admin', nowIso });

  const upA = await fetch(`${ctx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: adminA.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  assert.equal(upA.status, 201);
  const mediaA = await upA.json();

  const upB = await fetch(`${ctx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: adminB.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  assert.equal(upB.status, 201);
  const mediaB = await upB.json();

  const postsBefore = ctx.db.getThreadDetail(1).posts.length;
  const authVersionA = ctx.db.getSessionAuthByTokenHash(adminA.tokenHash, nowIso).authVersion;
  const authVersionB = ctx.db.getSessionAuthByTokenHash(adminB.tokenHash, nowIso).authVersion;

  // 1. セッションは入口を通過済み想定でも、TX実行前に auth_version が進められていれば 401 SESSION_EXPIRED
  ctx.db.execRawForTesting('UPDATE users SET auth_version = auth_version + 1 WHERE id = ?', [
    adminA.user.id,
  ]);
  assert.throws(
    () =>
      ctx.db.createPost({
        threadId: 1,
        authorName: adminA.user.username,
        visitorId: 'tx_revoked1',
        content: '失効セッションの画像付き投稿試行',
        createdBy: adminA.user.id,
        enforceRole: 'admin',
        sessionTokenHash: adminA.tokenHash,
        expectedAuthVersion: authVersionA,
        attachments: [{ asset_id: mediaA.asset_id, alt_text: 'テスト' }],
        nowIso,
      }),
    (e) => e.statusCode === 401 && e.code === 'SESSION_EXPIRED'
  );
  assert.equal(ctx.db.getMediaAssetById(mediaA.asset_id).status, 'pending');
  assert.equal(ctx.db.getThreadDetail(1).posts.length, postsBefore);

  // 2. 入口で enforceRole='admin' と渡されても、TX内でDB上の実ロールが 'user' に降格＆upload_image=false なら 403 PERMISSION_DENIED
  ctx.db.updateRolePermissions({
    role: 'user',
    permissions: { create_post: true, upload_image: false },
    audit: { actorType: 'cli', actorUserId: 1, actorUsername: 'cli' },
  });
  ctx.db.execRawForTesting("UPDATE users SET role = 'user' WHERE id = ?", [adminB.user.id]);

  assert.throws(
    () =>
      ctx.db.createPost({
        threadId: 1,
        authorName: adminB.user.username,
        visitorId: 'tx_demoted1',
        content: '降格ユーザーの画像付き投稿試行',
        createdBy: adminB.user.id,
        enforceRole: 'admin',
        sessionTokenHash: adminB.tokenHash,
        expectedAuthVersion: authVersionB,
        attachments: [{ asset_id: mediaB.asset_id, alt_text: '降格テスト' }],
        nowIso,
      }),
    (e) => e.statusCode === 403 && e.code === 'PERMISSION_DENIED'
  );
  assert.equal(ctx.db.getMediaAssetById(mediaB.asset_id).status, 'pending');

  // テキストのみであれば user.create_post=true に従い成功し、セッション行削除後はテキストのみでも 401
  const okText = ctx.db.createPost({
    threadId: 1,
    authorName: adminB.user.username,
    visitorId: 'tx_demoted_txt',
    content: '降格後のテキスト投稿のみ',
    createdBy: adminB.user.id,
    enforceRole: 'admin',
    sessionTokenHash: adminB.tokenHash,
    expectedAuthVersion: authVersionB,
    nowIso,
  });
  assert.ok(okText.id > 0);

  ctx.db.execRawForTesting('DELETE FROM sessions WHERE token_hash = ?', [adminB.tokenHash]);
  assert.throws(
    () =>
      ctx.db.createPost({
        threadId: 1,
        authorName: adminB.user.username,
        visitorId: 'tx_deleted_sess',
        content: 'セッション行消滅後の投稿',
        createdBy: adminB.user.id,
        enforceRole: 'user',
        sessionTokenHash: adminB.tokenHash,
        expectedAuthVersion: authVersionB,
        nowIso,
      }),
    (e) => e.statusCode === 401 && e.code === 'SESSION_EXPIRED'
  );
});

test('Step 3-4 回帰 (2/4): 遅延アップロードの事前遮断と .backup.lock 中の再キュー後 GC 完全回収', async (t) => {
  const tinyPng = await makeTinyPng();

  // A. 変換中に予約期限切れ→ディスク書き込み前に408遮断されファイル0件
  let nowAMs = Date.parse('2026-12-01T16:00:00.000Z');
  const rawQueueA = createImageQueue({ configureOnInit: false });
  let ctxA;
  const delayedPreWriteQueue = {
    enqueue: rawQueueA.enqueue,
    getStats: rawQueueA.getStats,
    async processImage(buf, opts) {
      const converted = await rawQueueA.processImage(buf, opts);
      nowAMs += 180_000;
      runMediaGc({ db: ctxA.db, storage: ctxA.mediaStorage, nowIso: new Date(nowAMs).toISOString() });
      return converted;
    },
  };
  ctxA = await startMediaTestServer({
    nowFn: () => new Date(nowAMs),
    imageQueue: delayedPreWriteQueue,
    mediaQuotas: { processingTtlSeconds: 60, cooldownSeconds: 0 },
  });
  t.after(() => ctxA.stop());

  const userA = ctxA.createSessionForUser({
    username: 'late_pre_u',
    role: 'user',
    nowIso: new Date(nowAMs).toISOString(),
  });
  const resA = await fetch(`${ctxA.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctxA.baseUrl, Cookie: userA.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  assert.equal(resA.status, 408);
  assert.equal((await resA.json()).code, 'UPLOAD_RESERVATION_EXPIRED');
  assert.deepEqual(listFilesRecursive(ctxA.assetsDir), []);

  // B. ストレージ書き込み直後〜finalize前に対象が GC で deleted になり、かつ .backup.lock が有効なケース
  let nowBMs = Date.parse('2026-12-01T17:00:00.000Z');
  const tmpDirB = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-late-lock-'));
  const assetsDirB = path.join(tmpDirB, 'assets');
  const baseStorageB = createLocalStorageAdapter({ rootDir: assetsDirB, envName: 'test' });
  let ctxB;
  let capturedAssetId = null;
  let putCount = 0;

  const interceptingStorage = {
    ...baseStorageB,
    putBuffer(objectKey, buffer) {
      const putRes = baseStorageB.putBuffer(objectKey, buffer);
      putCount += 1;
      if (putCount === 2) {
        // キー規則 test/post/YYYYMM/<assetId>/<variant>.webp から assetId を抽出し、レース状態を強制再現
        capturedAssetId = objectKey.split('/')[3];
        nowBMs += 180_000;
        const raceIso = new Date(nowBMs).toISOString();
        ctxB.db.expireStaleMediaAssets(raceIso, 50);
        ctxB.db.markMediaAssetDeleted(capturedAssetId, raceIso);
        baseStorageB.acquireBackupLock({ holder: 'test-late-backup-lock', nowMs: nowBMs });
      }
      return putRes;
    },
  };

  ctxB = await startMediaTestServer({
    nowFn: () => new Date(nowBMs),
    mediaStorage: interceptingStorage,
    mediaQuotas: { processingTtlSeconds: 60, cooldownSeconds: 0 },
  });
  t.after(async () => {
    await ctxB.stop();
    fs.rmSync(tmpDirB, { recursive: true, force: true });
  });

  const userB = ctxB.createSessionForUser({
    username: 'late_lock_u',
    role: 'user',
    nowIso: new Date(nowBMs).toISOString(),
  });
  const resB = await fetch(`${ctxB.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctxB.baseUrl, Cookie: userB.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  assert.equal(resB.status, 408);
  assert.equal((await resB.json()).code, 'UPLOAD_RESERVATION_EXPIRED');
  assert.ok(capturedAssetId, 'assetId must be captured on second variant write');

  // ロック中はファイルが保留されているが、DB は deleted ではなく deleting に再キューされている
  assert.equal(listFilesRecursive(assetsDirB).length, 2);
  const requeued = ctxB.db.getMediaAssetById(capturedAssetId);
  assert.equal(requeued.status, 'deleting');
  assert.equal(requeued.error_code, 'DEFERRED_LATE_CLEANUP');

  // ロック中は GC も物理削除を見送る
  const gcLocked = runMediaGc({
    db: ctxB.db,
    storage: baseStorageB,
    nowIso: new Date(nowBMs + 1000).toISOString(),
  });
  assert.equal(gcLocked.deferredByBackupLock, true);
  assert.equal(listFilesRecursive(assetsDirB).length, 2);

  // ロック解放後の GC で決定的キーを使って完全回収され孤児 0 件となる
  baseStorageB.releaseBackupLock();
  const gcUnlocked = runMediaGc({
    db: ctxB.db,
    storage: baseStorageB,
    nowIso: new Date(nowBMs + 2000).toISOString(),
  });
  assert.equal(gcUnlocked.deferredByBackupLock, false);
  assert.equal(gcUnlocked.deletedCount, 1);
  assert.deepEqual(listFilesRecursive(assetsDirB), []);
  assert.equal(ctxB.db.getMediaAssetById(capturedAssetId).status, 'deleted');
});

test('Step 3-4 回帰 (3/4): openReadStreamWithStat の単体動作と配信ファイル欠損時の clean 404 応答', async (t) => {
  const ctx = await startMediaTestServer();
  t.after(() => ctx.stop());

  const tinyPng = await makeTinyPng();
  const user = ctx.createSessionForUser({ username: 'toctou_u', role: 'user' });

  const upRes = await fetch(`${ctx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: user.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  assert.equal(upRes.status, 201);
  const upData = await upRes.json();

  const postRes = await fetch(`${ctx.baseUrl}/api/posts`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: user.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      thread_id: 1,
      content: '配信TOCTOUテスト用投稿',
      attachments: [{ asset_id: upData.asset_id }],
    }),
  });
  assert.equal(postRes.status, 201);

  const assetDetail = ctx.db.getMediaAssetById(upData.asset_id);
  const smVariant = assetDetail.variants.find((v) => v.variant === 'sm');
  assert.ok(smVariant);

  // openReadStreamWithStat 直接検証
  const { stream, bytes } = ctx.mediaStorage.openReadStreamWithStat(smVariant.object_key);
  const chunks = [];
  for await (const chunk of stream) {
    chunks.push(chunk);
  }
  const streamedBuf = Buffer.concat(chunks);
  assert.equal(bytes, Number(smVariant.bytes));
  assert.equal(streamedBuf.length, Number(smVariant.bytes));
  assert.throws(
    () => ctx.mediaStorage.openReadStreamWithStat('test/post/1999/01/ffffffffffffffffffffffff/sm.webp'),
    (err) => err && err.code === 'ENOENT'
  );

  // 配信前に物理ファイルだけ欠損しても 500/ヘッダ破損にならず clean 404 MEDIA_NOT_FOUND
  fs.unlinkSync(ctx.mediaStorage.resolveSafeAssetPath(smVariant.object_key));
  const missingGet = await fetch(`${ctx.baseUrl}/api/media/${upData.asset_id}/sm`);
  assert.equal(missingGet.status, 404);
  assert.equal((await missingGet.json()).code, 'MEDIA_NOT_FOUND');

  const missingHead = await fetch(`${ctx.baseUrl}/api/media/${upData.asset_id}/sm`, { method: 'HEAD' });
  assert.equal(missingHead.status, 404);

  // 残存 md は引き続き 200 で配信できること
  const mdGet = await fetch(`${ctx.baseUrl}/api/media/${upData.asset_id}/md`);
  assert.equal(mdGet.status, 200);
  await mdGet.arrayBuffer();
});

test('Step 3-4 回帰 (4/4): 削除ジャーナル書込失敗時に journalWriteErrors が加算され管理削除と配信遮断は完了すること', async (t) => {
  const failingJournal = {
    appendEntry() {
      throw new Error('simulated EACCES on delete journal');
    },
  };
  const ctx = await startMediaTestServer({
    mediaJournal: failingJournal,
    mediaQuotas: { cooldownSeconds: 0 },
  });
  t.after(() => ctx.stop());

  const tinyPng = await makeTinyPng();
  const member = ctx.createSessionForUser({ username: 'jfail_member', role: 'user' });
  const admin = ctx.createSessionForUser({ username: 'jfail_admin', role: 'admin' });

  // 投稿1 (スレッド1): 管理削除で journalWriteErrors +1
  const up1 = await fetch(`${ctx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: member.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  const a1 = await up1.json();
  const p1Res = await fetch(`${ctx.baseUrl}/api/posts`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: member.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      thread_id: 1,
      content: 'ジャーナル失敗時の投稿削除テスト',
      attachments: [{ asset_id: a1.asset_id }],
    }),
  });
  assert.equal(p1Res.status, 201);
  const { post: p1 } = await p1Res.json();

  // 投稿2 (専用スレッド): スレッド物理削除で journalWriteErrors +1
  const thTitle = '削除ジャーナル計測テストスレ';
  const thRes = await fetch(`${ctx.baseUrl}/api/admin/threads`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ category_id: 1, title: thTitle }),
  });
  assert.equal(thRes.status, 201);
  const { thread: th2 } = await thRes.json();

  const up2 = await fetch(`${ctx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: member.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  const a2 = await up2.json();
  const p2Res = await fetch(`${ctx.baseUrl}/api/posts`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: member.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      thread_id: th2.id,
      content: 'ジャーナル失敗時のスレッド削除テスト',
      attachments: [{ asset_id: a2.asset_id }],
    }),
  });
  assert.equal(p2Res.status, 201);

  assert.equal(ctx.server.getMediaMetrics().journalWriteErrors, 0);

  const delPostRes = await fetch(`${ctx.baseUrl}/api/admin/posts/${p1.id}/delete`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
    body: '{}',
  });
  assert.equal(delPostRes.status, 200);
  assert.equal((await fetch(`${ctx.baseUrl}/api/media/${a1.asset_id}/sm`)).status, 404);
  assert.equal(ctx.server.getMediaMetrics().journalWriteErrors, 1);

  const delThreadRes = await fetch(`${ctx.baseUrl}/api/admin/threads/${th2.id}`, {
    method: 'DELETE',
    headers: { Origin: ctx.baseUrl, Cookie: admin.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ confirmTitle: thTitle, expectedPostCount: 1 }),
  });
  assert.equal(delThreadRes.status, 200);
  assert.equal((await fetch(`${ctx.baseUrl}/api/media/${a2.asset_id}/sm`)).status, 404);
  assert.equal(ctx.server.getMediaMetrics().journalWriteErrors, 2);
  assert.equal(ctx.server.getMediaMetrics().pendingDeleteJournalOutbox, 2);
});

test('Step 3-4 回帰 (5/5 P2-3): 受付時の全件走査ゼロ・deleting容量予算計上・600ファイル環境での通常閲覧p95確認', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'basic-board-p23-perf-'));
  const assetsDir = path.join(tmpDir, 'assets');
  const baseStorage = createLocalStorageAdapter({ rootDir: assetsDir, envName: 'test' });

  // 600個の合成画像ファイルをストレージ配下へ事前配置
  for (let i = 0; i < 600; i += 1) {
    const dir = path.join(assetsDir, 'test', 'post', '202611', `00000000000000000000${String(i).padStart(4, '0')}`);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'sm.webp'), Buffer.alloc(128, 1));
  }

  let diskHealthCalls = 0;
  const spiedStorage = {
    ...baseStorage,
    measureDiskHealth() {
      diskHealthCalls += 1;
      return baseStorage.measureDiskHealth();
    },
  };

  let fakeNowMs = Date.parse('2026-12-01T18:00:00.000Z');
  const ctx = await startMediaTestServer({
    nowFn: () => new Date(fakeNowMs),
    mediaStorage: spiedStorage,
    mediaQuotas: {
      cooldownSeconds: 15,
      maxTotalStorageBytes: 2_500_000,
    },
  });
  t.after(async () => {
    await ctx.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // 起動・定期キャッシュ更新は非受付経路で measureDiskHealth を使う
  ctx.server.refreshDiskUsageCache();
  assert.equal(diskHealthCalls, 1);
  diskHealthCalls = 0;

  // 600ファイル存在下での通常閲覧 p95 測定
  const latencies = [];
  for (let i = 0; i < 30; i += 1) {
    const t0 = performance.now();
    const res = await fetch(`${ctx.baseUrl}/api/bootstrap`);
    assert.equal(res.status, 200);
    await res.arrayBuffer();
    latencies.push(performance.now() - t0);
  }
  latencies.sort((a, b) => a - b);
  const p95 = latencies[Math.floor(latencies.length * 0.95) - 1];
  assert.ok(p95 < 100, `Expected bootstrap p95 < 100ms with 600 files, got ${p95.toFixed(2)}ms`);

  // 受付経路でのアップロード成功・429クールダウン拒否のいずれも measureDiskHealth を呼ばないこと
  const tinyPng = await makeTinyPng();
  const u1 = ctx.createSessionForUser({ username: 'p23_u1', role: 'user', nowIso: new Date(fakeNowMs).toISOString() });
  const u2 = ctx.createSessionForUser({ username: 'p23_u2', role: 'user', nowIso: new Date(fakeNowMs).toISOString() });

  const upOk = await fetch(`${ctx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: u1.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  assert.equal(upOk.status, 201);
  assert.equal(diskHealthCalls, 0);

  const upCd = await fetch(`${ctx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: u1.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  assert.equal(upCd.status, 429);
  assert.equal(diskHealthCalls, 0);

  // deleting 状態アセットの stored_bytes も全体予算に含まれて 503 拒否されること
  const deletingAssetId = 'deadbeef0000000000000001';
  const nowIso = new Date(fakeNowMs).toISOString();
  ctx.db.execRawForTesting(
    `INSERT INTO media_assets (id, kind, storage, status, uploader_user_id, uploader_ip_hash, stored_bytes, key_prefix, created_at, updated_at)
     VALUES (?, 'post', 'local', 'deleting', ?, '0123456789abcdef0123456789abcdef', ?, 'test/post/202612', ?, ?)`,
    [deletingAssetId, u2.user.id, 1_000_000, nowIso, nowIso]
  );
  const upCapExceeded = await fetch(`${ctx.baseUrl}/api/media/upload`, {
    method: 'POST',
    headers: { Origin: ctx.baseUrl, Cookie: u2.cookie, 'Content-Type': 'image/png' },
    body: tinyPng,
  });
  assert.equal(upCapExceeded.status, 503);
  assert.equal((await upCapExceeded.json()).code, 'MEDIA_STORAGE_LIMIT_EXCEEDED');
  assert.equal(diskHealthCalls, 0);
});
