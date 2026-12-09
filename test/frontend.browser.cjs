'use strict';

// 実際のフロントを専用Chromeプロファイルで動かす。DBはメモリ内、通信先はループバックだけ。
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');
const sharp = require('sharp');
const { createBoardDb } = require('../src/db');
const { runSeed } = require('../src/seed');
const { createApp } = require('../src/app');
const { createScryptQueue } = require('../src/auth');
const { createLocalStorageAdapter } = require('../src/storage');
const { createImageQueue } = require('../src/media');
const { createMediaDeleteJournal } = require('../src/media_journal');

test('実ブラウザで下書き・遅延応答・入力シートを検証する', { timeout: 90000 }, async (t) => {
  const browserPath = process.env.CHROME_PATH || [
    'C:/Program Files/Google/Chrome/Application/chrome.exe',
    'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
  ].find((candidate) => fs.existsSync(candidate));
  assert.ok(browserPath, 'Chrome/Edgeが必要です。CHROME_PATHに実行ファイルを指定してください。');
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'board-browser-test-'));
  const assetsDir = path.join(profile, 'assets');
  const journalPath = path.join(profile, 'media_delete_journal.jsonl');
  const db = createBoardDb({ dbPath: ':memory:' });
  runSeed(db);
  const mediaStorage = createLocalStorageAdapter({ rootDir: assetsDir, envName: 'test' });
  const mediaJournal = createMediaDeleteJournal({ journalPath });
  const imageQueue = createImageQueue({ configureOnInit: false });
  const server = createApp({
    db,
    idSecret: 'frontend_browser_test_secret_32chars',
    devInsecureCookie: true,
    authRateLimitMaxPerIp: 100,
    mediaStorage,
    mediaJournal,
    imageQueue,
    mediaQuotas: { cooldownSeconds: 0 },
    quiet: true,
  });
  let holdPostResponse = false;
  let finishPost = null;
  let failThread = null;
  let failMediaGetStatus = 0;
  const seenMediaRequests = [];
  let bootstrapDelayMs = 0;
  let holdBootstrap = false;
  let finishBootstrap = null;
  let failBootstrapStatus = 0;
  let seenBootApiCalls = [];
  let holdAdminPostsThreadId = null;
  let finishHeldAdminPosts = null;
  const seenBoardUrlsBeforeAdmin = [];
  let stopRecordingBoardUrls = false;
  server.prependListener('request', (req, res) => {
    if (!stopRecordingBoardUrls) {
      seenBoardUrlsBeforeAdmin.push(req.url);
    }
    if (
      holdAdminPostsThreadId !== null &&
      req.url === `/board/api/admin/threads/${holdAdminPostsThreadId}/posts`
    ) {
      const originalEnd = res.end;
      res.end = function (...args) {
        finishHeldAdminPosts = () => originalEnd.apply(res, args);
        return res;
      };
    }
    if (
      req.url.startsWith('/board/api/bootstrap') ||
      req.url.startsWith('/board/api/categories') ||
      req.url.startsWith('/board/api/threads/') ||
      req.url.startsWith('/board/api/auth/me')
    ) {
      seenBootApiCalls.push(req.url);
    }
    if (req.url.startsWith('/board/api/bootstrap')) {
      if (holdBootstrap) {
        const savedEnd = res.end;
        res.end = function (...args) {
          finishBootstrap = () => savedEnd.apply(res, args);
          return res;
        };
      }
      if (failBootstrapStatus) {
        const statusToSend = failBootstrapStatus;
        const origWriteHead = res.writeHead;
        res.writeHead = function (status, ...args) {
          return origWriteHead.call(res, statusToSend, ...args);
        };
      }
      if (bootstrapDelayMs > 0) {
        const delayMs = bootstrapDelayMs;
        const origEnd = res.end;
        res.end = function (...args) {
          setTimeout(() => origEnd.apply(res, args), delayMs);
          return res;
        };
      }
    }
    if (req.url === '/board/api/posts' && holdPostResponse) {
      const originalEnd = res.end;
      res.end = function (...args) {
        finishPost = () => originalEnd.apply(res, args);
        return res;
      };
    }
    if (req.url === '/board/api/threads/' + failThread) {
      const originalWriteHead = res.writeHead;
      res.writeHead = function (status, ...args) {
        return originalWriteHead.call(res, 503, ...args);
      };
    }
    if (req.url.includes('/api/media/')) {
      seenMediaRequests.push({ method: req.method, url: req.url });
      if (failMediaGetStatus && req.method === 'GET') {
        const faultStatus = failMediaGetStatus;
        const origWriteHead = res.writeHead;
        const origEnd = res.end;
        res.writeHead = function (status, ...args) {
          return origWriteHead.call(res, faultStatus, {
            'Content-Type': 'text/plain',
            'Cache-Control': 'no-store',
          });
        };
        res.write = function () {
          return true;
        };
        res.end = function () {
          return origEnd.call(res, 'injected fault');
        };
      }
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = 'http://127.0.0.1:' + server.address().port + '/board/';
  const browser = spawn(browserPath, [
    '--headless=new', '--remote-debugging-port=0', '--remote-debugging-address=127.0.0.1',
    '--no-first-run', '--no-default-browser-check', '--disable-background-networking',
    '--user-data-dir=' + profile, 'about:blank',
  ], { windowsHide: true, stdio: 'ignore' });
  let socket;
  t.after(async () => {
    finishBootstrap?.();
    finishPost?.();
    finishHeldAdminPosts?.();
    socket?.close();
    if (browser.exitCode === null) {
      const exited = once(browser, 'exit');
      browser.kill();
      await Promise.race([exited, delay(2000)]);
    }
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    db.close();
    // mkdtempで作った対象だけを削除する。実ユーザーのブラウザプロファイルには接続しない。
    if (path.resolve(profile).startsWith(path.resolve(os.tmpdir()) + path.sep)) {
      try { fs.rmSync(profile, { recursive: true, force: true, maxRetries: 3 }); } catch {}
    }
  });

  const portFile = path.join(profile, 'DevToolsActivePort');
  for (let attempt = 0; !fs.existsSync(portFile) && attempt < 100; attempt += 1) {
    await delay(100);
  }
  assert.ok(fs.existsSync(portFile), 'ブラウザの起動に失敗しました。');
  const port = fs.readFileSync(portFile, 'utf8').split('\n')[0].trim();
  const targets = await (await fetch('http://127.0.0.1:' + port + '/json/list')).json();
  socket = new WebSocket(targets.find((target) => target.type === 'page').webSocketDebuggerUrl);
  await once(socket, 'open');
  let commandId = 0;
  const pending = new Map();
  const errors = [];
  socket.addEventListener('message', (event) => {
    const message = JSON.parse(event.data);
    if (message.method === 'Runtime.exceptionThrown') errors.push(message.params.exceptionDetails);
    const command = pending.get(message.id);
    if (!command) return;
    pending.delete(message.id);
    clearTimeout(command.timer);
    if (message.error) command.reject(new Error(JSON.stringify(message.error)));
    else command.resolve(message.result);
  });
  function send(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = ++commandId;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error('CDP timeout: ' + method));
      }, 5000);
      pending.set(id, { resolve, reject, timer });
      socket.send(JSON.stringify({ id, method, params }));
    });
  }
  async function evaluate(expression) {
    const result = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    assert.equal(result.exceptionDetails, undefined, JSON.stringify(result.exceptionDetails));
    return result.result.value;
  }
  async function waitFor(expression) {
    for (let attempt = 0; attempt < 100; attempt += 1) {
      if (await evaluate(expression)) return;
      await delay(30);
    }
    assert.fail('条件が成立しません: ' + expression);
  }
  const click = (selector) => evaluate('document.querySelector(' + JSON.stringify(selector) + ').click()');
  async function write(value) {
    await evaluate("document.querySelector('#comment-body').value = " + JSON.stringify(value) +
      "; document.querySelector('#comment-body').dispatchEvent(new Event('input', { bubbles: true }))");
  }
  async function switchThread(id, title) {
    await click('button[data-thread-id="' + id + '"]');
    await waitFor("document.querySelector('#thread-title').textContent === " + JSON.stringify(title));
  }
  await send('Runtime.enable');
  await send('Page.enable');
  await send('DOM.enable');
  await send('Page.addScriptToEvaluateOnNewDocument', {
    source: `
      window.__cspViolations = [];
      window.addEventListener('securitypolicyviolation', (ev) => {
        window.__cspViolations.push({
          directive: ev.violatedDirective,
          blockedURI: ev.blockedURI,
        });
      });
    `,
  });
  await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
  await send('Page.navigate', { url });
  await waitFor("document.querySelector('#thread-title')?.textContent === '雑談'");
  await evaluate("document.documentElement.style.scrollBehavior = 'auto'");

  await t.test('別スレッドの下書きと返信先を保持し、再開する', async () => {
    await click('button[data-reply-id="1"]');
    await write('Aの返信下書き');
    await switchThread(2, '質問、初心者質問');
    assert.equal(await evaluate("document.querySelector('#comment-body').value"), '');
    await write('Bの下書き');
    await switchThread(1, '雑談');
    assert.equal(await evaluate("document.querySelector('#comment-body').value"), 'Aの返信下書き');
    assert.match(await evaluate("document.querySelector('#composer-mode-badge').textContent"), /#1/);
    await click('#composer-close');
    await click('#write-comment');
    assert.match(await evaluate("document.querySelector('#composer-mode-badge').textContent"), /#1/);
    await switchThread(2, '質問、初心者質問');
    assert.equal(await evaluate("document.querySelector('#comment-body').value"), 'Bの下書き');
  });

  await t.test('取得失敗で下書きを失わず送信停止し、再取得で別の下書きへ切り替わる', async () => {
    failThread = 3;
    await click('button[data-thread-id="3"]');
    await waitFor("document.querySelector('#submit-button').disabled");
    await waitFor("document.querySelector('#composer-thread-target').textContent.includes('取得失敗')");
    assert.equal(await evaluate("document.querySelector('#comment-body').value"), 'Bの下書き');
    failThread = null;
    await click('#reload-thread');
    await waitFor("document.querySelector('#thread-title').textContent === 'あいさつ・自己紹介'");
    assert.equal(await evaluate("document.querySelector('#comment-body').value"), '');
  });

  await t.test('送信完了が遅れても移動先の同一本文を消さず、送信元の保存済み下書きだけ消す', async () => {
    await switchThread(1, '雑談');
    await write('同じ本文でも別の下書き');
    holdPostResponse = true;
    await evaluate("document.querySelector('#comment-form').requestSubmit()");
    for (let i = 0; !finishPost && i < 100; i += 1) await delay(30);
    assert.ok(finishPost);
    await switchThread(2, '質問、初心者質問');
    await write('同じ本文でも別の下書き');
    finishPost();
    finishPost = null;
    holdPostResponse = false;
    await waitFor("!document.querySelector('#submit-button').disabled");
    assert.equal(await evaluate("document.querySelector('#comment-body').value"), '同じ本文でも別の下書き');
    await switchThread(1, '雑談');
    assert.equal(await evaluate("document.querySelector('#comment-body').value"), '');
    assert.ok(db.getThreadDetail(1).posts.some((post) => post.content === '同じ本文でも別の下書き' && post.parent_id === 1));
    assert.equal(db.getThreadDetail(2).posts.some((post) => post.content === '同じ本文でも別の下書き'), false);
  });

  await t.test('同じ本文でも送信中に返信先を変えた下書きを保持し、削除された返信先は通知する', async () => {
    await click('button[data-reply-id="1"]');
    await write('返信先を変える下書き');
    holdPostResponse = true;
    await evaluate("document.querySelector('#comment-form').requestSubmit()");
    for (let i = 0; !finishPost && i < 100; i += 1) await delay(30);
    assert.ok(finishPost);
    await click('button[data-reply-id="2"]');
    finishPost();
    finishPost = null;
    holdPostResponse = false;
    await waitFor("!document.querySelector('#submit-button').disabled");
    assert.equal(await evaluate("document.querySelector('#comment-body').value"), '返信先を変える下書き');
    assert.match(await evaluate("document.querySelector('#composer-mode-badge').textContent"), /#2/);
    await switchThread(2, '質問、初心者質問');
    db.softDeletePost(2);
    await switchThread(1, '雑談');
    assert.equal(await evaluate("document.querySelector('#comment-body').value"), '返信先を変える下書き');
    assert.match(await evaluate("document.querySelector('#form-error').textContent"), /返信先が見つからない/);
    assert.match(await evaluate("document.querySelector('#composer-mode-badge').textContent"), /新規投稿/);
  });

  await t.test('320pxでも横にはみ出さず、入力シートをスクロールしても送信ボタンが残る', async () => {
    await send('Emulation.setDeviceMetricsOverride', { width: 320, height: 240, deviceScaleFactor: 1, mobile: true });
    await click('#write-comment');
    await delay(350);
    const metrics = await evaluate(`(() => {
      const drawer = document.querySelector('#composer-drawer');
      drawer.scrollTop = drawer.scrollHeight;
      const bounds = drawer.getBoundingClientRect();
      const button = document.querySelector('#submit-button').getBoundingClientRect();
      const closeLabel = document.querySelector('.composer-close-label');
      return {
        width: drawer.clientWidth,
        scrollWidth: drawer.scrollWidth,
        height: drawer.clientHeight,
        scrollHeight: drawer.scrollHeight,
        top: button.top,
        bottom: button.bottom,
        drawerTop: bounds.top,
        drawerBottom: bounds.bottom,
        closeLabelDisplay: closeLabel ? getComputedStyle(closeLabel).display : null,
      };
    })()`);
    assert.ok(metrics.scrollWidth <= metrics.width, JSON.stringify(metrics));
    assert.ok(metrics.scrollHeight > metrics.height, JSON.stringify(metrics));
    assert.ok(metrics.top >= metrics.drawerTop && metrics.bottom <= metrics.drawerBottom, JSON.stringify(metrics));
    assert.equal(metrics.closeLabelDisplay, 'none', JSON.stringify(metrics));
    await click('#composer-close');
    await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open')");
    await switchThread(2, '質問、初心者質問');
    await click('#write-comment');
    assert.equal(await evaluate("document.querySelector('#comment-body').value"), '同じ本文でも別の下書き');
    await click('#composer-close');
    await send('Emulation.setDeviceMetricsOverride', { width: 320, height: 480, deviceScaleFactor: 1, mobile: true });
  });

  await t.test('URLハッシュ(#thread-X)およびリロードで選択中スレッドが復元されること', async () => {
    await send('Emulation.setDeviceMetricsOverride', { width: 1024, height: 768, deviceScaleFactor: 1, mobile: false });
    await send('Page.navigate', { url: url + '#thread-2' });
    await waitFor("document.querySelector('#thread-title')?.textContent === '質問、初心者質問'");
    assert.equal(await evaluate("document.querySelector('#thread-title')?.textContent"), '質問、初心者質問');
    assert.equal(await evaluate("location.hash"), '#thread-2');

    // サイドバーの独立スクロール設定 (max-height, overflow-y: auto) が反映されていること
    const sidebarStyle = await evaluate(`(() => {
      const sb = document.querySelector('.sidebar');
      const cs = window.getComputedStyle(sb);
      return { overflowY: cs.overflowY, position: cs.position };
    })()`);
    assert.equal(sidebarStyle.overflowY, 'auto');
    assert.equal(sidebarStyle.position, 'sticky');
  });

  await t.test('✕ボタンおよび外側（バックドロップ）・Escキーで入力欄が隠れること', async () => {
    // 1. PC幅（1024px）では非モーダル（aria-modal="false"・バックドロップ非表示・背景操作可）で開く
    await click('#write-comment');
    await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
    assert.equal(await evaluate("document.querySelector('#composer-drawer').getAttribute('aria-modal')"), 'false');
    assert.equal(await evaluate("document.querySelector('#composer-backdrop').hidden"), true);
    assert.equal(await evaluate("Boolean(document.querySelector('.site-shell').inert)"), false);

    // 2. ✕ボタン（#composer-close）を押すと閉じ、元のボタンへフォーカスが戻る
    await click('#composer-close');
    await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open')");
    assert.equal(await evaluate("document.activeElement?.id"), 'write-comment');

    // 3. PC幅では Esc キーでも閉じられること
    await click('#write-comment');
    await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
    await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open')");

    // 4. モバイル幅（390px）ではモーダル（aria-modal="true"・背景inert）になり、外側クリックで閉じる
    await send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await click('#write-comment');
    await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
    assert.equal(await evaluate("document.querySelector('#composer-drawer').getAttribute('aria-modal')"), 'true');
    assert.equal(await evaluate("document.querySelector('#composer-backdrop').hidden"), false);
    assert.equal(await evaluate("Boolean(document.querySelector('.site-shell').inert)"), true);

    await click('#composer-backdrop');
    await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open')");
    assert.equal(await evaluate("document.querySelector('#composer-backdrop').hidden"), true);
    assert.equal(await evaluate("Boolean(document.querySelector('.site-shell').inert)"), false);
    await send('Emulation.setDeviceMetricsOverride', { width: 1024, height: 768, deviceScaleFactor: 1, mobile: false });
  });

  await t.test('24時間以内の新着スレッドにNEWバッジが表示され、サイドバーに説明があること', async () => {
    // 1. スレッド一覧に .new-badge が存在すること（テスト用seedデータは直近生成）
    const badgeCount = await evaluate("document.querySelectorAll('.thread-card .new-badge').length");
    assert.ok(badgeCount > 0);

    // 2. サイドバーの「はじめての方へ」にNEWの説明があり、3層ツリーの文言が消えていること
    const noteText = await evaluate("document.querySelector('.sidebar-note')?.textContent || ''");
    assert.ok(noteText.includes('NEW'));
    assert.ok(!noteText.includes('3層'));

    // 3. フッターに著作権表記が表示されていること
    const footerText = await evaluate("document.querySelector('.page-footer')?.textContent || ''");
    assert.ok(footerText.includes('© 2026 KoohiQK'));
  });

  await t.test('古いスレッドへの投稿直後・更新ボタン押下直後にF5なしでNEWバッジが即時点灯すること', async () => {
    // 全スレッド・全投稿を2020年に戻してNEWがない状態を作る
    db.execRawForTesting("UPDATE posts SET created_at = '2020-01-01T00:00:00.000Z'");
    db.execRawForTesting("UPDATE threads SET created_at = '2020-01-01T00:00:00.000Z'");
    await send('Page.navigate', { url: url + '?testNewSync=1#thread-1' });
    await waitFor("document.querySelector('#thread-title')?.textContent === '雑談' && document.querySelectorAll('.thread-card .new-badge').length === 0");
    assert.equal(await evaluate("document.querySelectorAll('.category-button .new-dot').length"), 0);

    // 1. 投稿直後にF5なしでNEWバッジとカテゴリドットが即時表示されること
    await click('#write-comment');
    await write('NEW_IMMEDIATE_TEST');
    await evaluate("document.querySelector('#comment-form').requestSubmit()");
    await waitFor("!document.querySelector('#submit-button').disabled && document.querySelector('#comment-body').value === ''");
    assert.equal(await evaluate("!!document.querySelector('.thread-card[data-thread-id=\"1\"] .new-badge')"), true);
    assert.equal(await evaluate("!!document.querySelector('.category-button[aria-current=\"true\"] .new-dot')"), true);

    // 2. 別スレッドに切り替えた状態でDBに直接別ユーザーの投稿を追加し、更新ボタン(#reload-thread)でNEWが点灯すること
    const otherThreadId = await evaluate("Number(document.querySelectorAll('.thread-card')[1]?.dataset.threadId)");
    assert.ok(otherThreadId > 1);
    await click(`.thread-card[data-thread-id="${otherThreadId}"]`);
    await waitFor(`document.querySelector('.thread-card[data-thread-id="${otherThreadId}"]')?.getAttribute('aria-pressed') === 'true'`);
    assert.equal(await evaluate(`!!document.querySelector('.thread-card[data-thread-id="${otherThreadId}"] .new-badge')`), false);

    db.createPost({ threadId: otherThreadId, authorName: '他ユーザー', visitorId: 'OTHERUSER1', content: 'OTHER_USER_POST' });
    await click('#reload-thread');
    await waitFor(`!!document.querySelector('.thread-card[data-thread-id="${otherThreadId}"] .new-badge')`);
    assert.equal(await evaluate(`!!document.querySelector('.thread-card[data-thread-id="${otherThreadId}"] .new-badge')`), true);
  });

  await t.test('会員登録・会員投稿・リロード維持・セッション切れ下書き保護・仮パスワード変更・ログアウトを実ブラウザで検証する', async () => {
    const setField = async (selector, value) => {
      await evaluate(
        `document.querySelector(${JSON.stringify(selector)}).value = ${JSON.stringify(value)};` +
          `document.querySelector(${JSON.stringify(selector)}).dispatchEvent(new Event('input', { bubbles: true }));`
      );
    };

    await send('Page.navigate', { url: url + '?authTest=1#thread-1' });
    await waitFor("document.querySelector('#thread-title')?.textContent === '雑談'");

    // 1. 新規登録してログイン状態になり、パスワード欄がクリアされること
    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#auth-tab-register');
    await setField('#register-username', 'ブラウザ会員');
    await setField('#register-password', 'browser-pass-1234');
    await setField('#register-password-confirm', 'browser-pass-1234');
    await evaluate("document.querySelector('#register-form').requestSubmit()");
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'ブラウザ会員' && !document.querySelector('#auth-sheet').classList.contains('is-open')");
    assert.equal(await evaluate("document.querySelector('#register-password').value"), '');
    assert.equal(await evaluate("document.querySelector('#register-password-confirm').value"), '');

    // 2. 会員として投稿すると名前欄が固定され、会員バッジ付きで表示され、リロード後も維持されること
    await click('#write-comment');
    await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
    assert.equal(await evaluate("document.querySelector('#author-name').value"), 'ブラウザ会員');
    assert.equal(await evaluate("document.querySelector('#author-name').readOnly"), true);

    await write('会員投稿テスト本文');
    await evaluate("document.querySelector('#comment-form').requestSubmit()");
    await waitFor("!document.querySelector('#submit-button').disabled && document.querySelector('#comment-body').value === ''");
    assert.ok(await evaluate("document.querySelectorAll('.member-badge').length >= 1"));
    assert.ok(await evaluate("document.body.textContent.includes('会員投稿テスト本文')"));

    await send('Page.navigate', { url: url + '?authReload=1#thread-1' });
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'ブラウザ会員' && document.querySelectorAll('.member-badge').length >= 1");

    // 3. 投稿前にセッションが切れた場合：401 SESSION_EXPIRED で下書きを保持し、選択後に匿名投稿できること
    await click('#write-comment');
    await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
    await write('セッション切れでも消えない下書き');
    db.revokeAllSessionsByUsername('ブラウザ会員');
    await evaluate("document.querySelector('#comment-form').requestSubmit()");

    await waitFor("!document.querySelector('#session-expired-box').hidden");
    assert.equal(await evaluate("document.querySelector('#comment-body').value"), 'セッション切れでも消えない下書き');
    assert.equal(await evaluate("document.querySelector('#auth-open-label').textContent"), 'ログイン');
    assert.equal(db.getThreadDetail(1).posts.some((p) => p.content === 'セッション切れでも消えない下書き'), false);

    await click('#expired-anon-btn');
    await waitFor("document.querySelector('#session-expired-box').hidden && document.querySelector('#comment-body').value === ''");
    const anonRecovered = db.getThreadDetail(1).posts.find((p) => p.content === 'セッション切れでも消えない下書き');
    assert.ok(anonRecovered);
    assert.equal(anonRecovered.is_member, false);

    // 4. 管理者仮パスワード設定後の強制変更UI・投稿ブロック・変更完了後の再ログイン＆ログアウト
    const tempHash = await createScryptQueue().hashPassword('temp-browser-1234');
    db.resetPasswordByUsername({ username: 'ブラウザ会員', newPasswordHash: tempHash });

    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#auth-tab-login');
    await setField('#login-username', 'ブラウザ会員');
    await setField('#login-password', 'temp-browser-1234');
    await evaluate("document.querySelector('#login-form').requestSubmit()");

    await waitFor("!document.querySelector('#auth-member-panel').hidden && !document.querySelector('#must-change-banner').hidden");
    assert.equal(await evaluate("document.querySelector('#logout-button').disabled"), false);

    await click('#auth-close');
    await waitFor("!document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#write-comment');
    await waitFor("!document.querySelector('#composer-must-change-box').hidden");
    assert.equal(await evaluate("document.querySelector('#submit-button').disabled"), true);

    await click('#composer-open-password-btn');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await setField('#current-password', 'temp-browser-1234');
    await setField('#new-password', 'final-browser-5678');
    await setField('#new-password-confirm', 'final-browser-5678');
    await evaluate("document.querySelector('#password-form').requestSubmit()");

    await waitFor("!document.querySelector('#auth-guest-panel').hidden && document.querySelector('#auth-open-label').textContent === 'ログイン'");
    assert.equal(await evaluate("document.querySelector('#current-password').value"), '');
    assert.equal(await evaluate("document.querySelector('#new-password').value"), '');
    assert.equal(await evaluate("document.querySelector('#new-password-confirm').value"), '');

    await setField('#login-username', 'ブラウザ会員');
    await setField('#login-password', 'final-browser-5678');
    await evaluate("document.querySelector('#login-form').requestSubmit()");
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'ブラウザ会員' && !document.querySelector('#auth-sheet').classList.contains('is-open')");

    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#logout-button');
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'ログイン' && !document.querySelector('#auth-sheet').classList.contains('is-open')");
  });

  await t.test('レビュー回帰(F1/F3): ログアウト失敗時に成功誤表示しないこと・非BMP会員名での登録と投稿', async () => {
    const setField = async (selector, value) => {
      await evaluate(
        `document.querySelector(${JSON.stringify(selector)}).value = ${JSON.stringify(value)};` +
          `document.querySelector(${JSON.stringify(selector)}).dispatchEvent(new Event('input', { bubbles: true }));`
      );
    };

    await send('Page.navigate', { url: url + '?reviewRegression=1#thread-1' });
    await waitFor("document.querySelector('#thread-title')?.textContent === '雑談'");

    // F1-1: ログアウト用アカウント登録 -> 503失敗時に「ログアウトしました。」にならずログイン維持されること
    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#auth-tab-register');
    await setField('#register-username', 'f1_logout_user');
    await setField('#register-password', 'logout-pass-1234');
    await setField('#register-password-confirm', 'logout-pass-1234');
    await evaluate("document.querySelector('#register-form').requestSubmit()");
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'f1_logout_user' && !document.querySelector('#auth-sheet').classList.contains('is-open')");

    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await setField('#current-password', 'unsent-secret-pass');
    await evaluate(`
      window.__origFetch = window.fetch.bind(window);
      window.fetch = (input, options) =>
        String(input).includes('api/auth/logout')
          ? Promise.resolve(new Response(JSON.stringify({ error: '一時的な過負荷です' }), {
              status: 503,
              headers: { 'Content-Type': 'application/json' },
            }))
          : window.__origFetch(input, options);
    `);
    await click('#logout-button');
    await waitFor("document.querySelector('#logout-error').textContent.length > 0 && !document.querySelector('#logout-button').disabled");

    const f1State503 = await evaluate(`(async () => ({
      label: document.querySelector('#auth-open-label').textContent,
      toast: document.querySelector('#toast').textContent,
      logoutError: document.querySelector('#logout-error').textContent,
      sheetOpen: document.querySelector('#auth-sheet').classList.contains('is-open'),
      currentPw: document.querySelector('#current-password').value,
      meUser: (await (await window.__origFetch('api/auth/me')).json()).user?.username || null,
    }))()`);
    assert.notEqual(f1State503.toast, 'ログアウトしました。');
    assert.equal(f1State503.label, 'f1_logout_user');
    assert.equal(f1State503.meUser, 'f1_logout_user');
    assert.equal(f1State503.sheetOpen, true);
    assert.equal(f1State503.currentPw, '');
    assert.ok(f1State503.logoutError.includes('過負荷'));

    // F1-2: 通信全断（logoutもmeも通信エラー）で状態不明のときは匿名状態へ降格させないこと
    await evaluate(`
      window.fetch = (input) =>
        (String(input).includes('api/auth/logout') || String(input).includes('api/auth/me'))
          ? Promise.reject(new TypeError('Failed to fetch'))
          : window.__origFetch(input);
    `);
    await click('#logout-button');
    await waitFor("document.querySelector('#logout-error').textContent.includes('通信エラー') && !document.querySelector('#logout-button').disabled");
    assert.equal(await evaluate("document.querySelector('#auth-open-label').textContent"), 'f1_logout_user');
    assert.equal(await evaluate("document.querySelector('#auth-sheet').classList.contains('is-open')"), true);
    assert.notEqual(await evaluate("document.querySelector('#toast').textContent"), 'ログアウトしました。');

    // F1-3: サーバー側ではセッション失効済み＋logout応答だけロストした場合は me 再照会で正しく未ログインへ同期すること
    db.revokeAllSessionsByUsername('f1_logout_user');
    await evaluate(`
      window.fetch = (input, options) =>
        String(input).includes('api/auth/logout')
          ? Promise.reject(new TypeError('Failed to fetch'))
          : window.__origFetch(input, options);
    `);
    await click('#logout-button');
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'ログイン' && !document.querySelector('#auth-sheet').classList.contains('is-open')");
    await evaluate('window.fetch = window.__origFetch');

    // F3: 非BMP Unicode（絵文字16個 = UTF-16 32単位）で画面登録 -> 投稿 -> リロード維持できること
    const emojiUser = '😀'.repeat(16);
    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#auth-tab-register');
    await setField('#register-username', emojiUser);
    await setField('#register-password', 'emoji-pass-1234');
    await setField('#register-password-confirm', 'emoji-pass-1234');
    assert.equal(await evaluate("document.querySelector('#register-username').value"), emojiUser);
    await evaluate("document.querySelector('#register-form').requestSubmit()");
    await waitFor(`document.querySelector('#auth-open-label')?.textContent === ${JSON.stringify(emojiUser)} && !document.querySelector('#auth-sheet').classList.contains('is-open')`);

    await click('#write-comment');
    await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
    assert.equal(await evaluate("document.querySelector('#author-name').value"), emojiUser);
    await write('絵文字名での会員投稿本文');
    await evaluate("document.querySelector('#comment-form').requestSubmit()");
    await waitFor("!document.querySelector('#submit-button').disabled && document.querySelector('#comment-body').value === ''");

    await send('Page.navigate', { url: url + '?reviewEmojiReload=1#thread-1' });
    await waitFor(`document.querySelector('#auth-open-label')?.textContent === ${JSON.stringify(emojiUser)} && document.body.textContent.includes('絵文字名での会員投稿本文')`);
    assert.ok(await evaluate("document.querySelectorAll('.member-badge').length >= 1"));
  });

  await t.test('Phase 1(T1/T2): bootstrap 1往復・遅延ローディング・503復旧・privacy.html導線と狭幅表示', async () => {
    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });

    // 1. 通常速度の初回表示では api/bootstrap のみ1往復で完了し、#initial-loading-status は出ない
    seenBootApiCalls = [];
    bootstrapDelayMs = 0;
    failBootstrapStatus = 0;
    await send('Page.navigate', { url: url + '?phase1Fast=1#thread-1' });
    await waitFor("document.querySelector('#thread-title')?.textContent === '雑談'");
    assert.deepEqual(seenBootApiCalls, ['/board/api/bootstrap?threadId=1']);
    assert.equal(await evaluate("document.querySelector('#initial-loading-status')?.hidden"), true);

    // 2. フッター・登録フォーム・投稿フォームにプライバシーポリシー導線が存在すること
    const linkState = await evaluate(`({
      footer: document.querySelector('.page-footer a[href="privacy.html"]')?.getAttribute('href') || null,
      register: document.querySelector('#register-form a[href="privacy.html"]')?.getAttribute('href') || null,
      composer: document.querySelector('#comment-form a[href="privacy.html"]')?.getAttribute('href') || null,
    })`);
    assert.deepEqual(linkState, {
      footer: 'privacy.html',
      register: 'privacy.html',
      composer: 'privacy.html',
    });

    // 3. 180ms超の遅延発生時のみ #initial-loading-status が表示され、完了後に非表示へ戻ること
    bootstrapDelayMs = 450;
    await send('Page.navigate', { url: url + '?phase1Slow=1#thread-1' });
    await waitFor("document.querySelector('#initial-loading-status') && document.querySelector('#initial-loading-status').hidden === false");
    bootstrapDelayMs = 0;
    await waitFor("document.querySelector('#thread-title')?.textContent === '雑談' && document.querySelector('#initial-loading-status').hidden === true");

    // 4. 初回 503 失敗時に「読み込み中」のまま残らず、更新ボタンで正常復旧すること
    failBootstrapStatus = 503;
    await send('Page.navigate', { url: url + '?phase1Fail=1#thread-1' });
    await waitFor("document.querySelector('#error-banner')?.hidden === false");
    const errState = await evaluate(`({
      cat: document.querySelector('#category-title')?.textContent,
      thread: document.querySelector('#thread-title')?.textContent,
      loadingHidden: document.querySelector('#initial-loading-status')?.hidden,
    })`);
    assert.equal(errState.cat, '掲示板を読み込めませんでした');
    assert.equal(errState.loadingHidden, true);
    assert.ok(!String(errState.thread || '').includes('読み込み中'));

    failBootstrapStatus = 0;
    await click('#reload-thread');
    await waitFor("document.querySelector('#thread-title')?.textContent === '雑談' && document.querySelector('#error-banner')?.hidden === true");

    // 5. dark テーマ保存状態で privacy.html を開き、テーマ継承と 1280px/320px で横はみ出しゼロを確認
    await evaluate(`localStorage.setItem('community-board-prefs-v1', JSON.stringify({ theme: 'dark', font: 18, background: true }))`);
    await send('Page.navigate', { url: url + 'privacy.html' });
    await waitFor("document.readyState === 'complete' && document.querySelector('h1')?.textContent.includes('プライバシーポリシー')");
    const desktopPrivacy = await evaluate(`({
      theme: document.documentElement.dataset.theme,
      font: document.documentElement.dataset.font,
      clientW: document.documentElement.clientWidth,
      scrollW: document.documentElement.scrollWidth,
    })`);
    assert.equal(desktopPrivacy.theme, 'dark');
    assert.equal(desktopPrivacy.font, '18');
    assert.ok(desktopPrivacy.scrollW <= desktopPrivacy.clientW, JSON.stringify(desktopPrivacy));

    await send('Emulation.setDeviceMetricsOverride', { width: 320, height: 480, deviceScaleFactor: 1, mobile: true });
    const mobilePrivacy = await evaluate(`({
      clientW: document.documentElement.clientWidth,
      scrollW: document.documentElement.scrollWidth,
    })`);
    assert.ok(mobilePrivacy.scrollW <= mobilePrivacy.clientW, JSON.stringify(mobilePrivacy));
  });

  await t.test('Phase 2(R1〜R7): 320/390pxヘッダー・5テーマコントラスト・認証タブ矢印・モーダル/非モーダル・減モーション', async () => {
    const setField = async (selector, value) => {
      await evaluate(
        `document.querySelector(${JSON.stringify(selector)}).value = ${JSON.stringify(value)};` +
          `document.querySelector(${JSON.stringify(selector)}).dispatchEvent(new Event('input', { bubbles: true }));`
      );
    };

    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await send('Page.navigate', { url: url + '?phase2Init=1#thread-1' });
    await waitFor("document.querySelector('#thread-title')?.textContent === '雑談'");
    await evaluate(`localStorage.removeItem('community-board-prefs-v1'); document.documentElement.dataset.theme = 'light';`);

    // R1: 320px / 390px とも匿名・長い会員名・要変更表示で横はみ出しゼロ＆両ボタンが画面内に収まること
    async function assertHeaderFits(label) {
      for (const vp of [
        { width: 320, height: 480, deviceScaleFactor: 1, mobile: true },
        { width: 390, height: 844, deviceScaleFactor: 1, mobile: true },
      ]) {
        await send('Emulation.setDeviceMetricsOverride', vp);
        const m = await evaluate(`(() => {
          const auth = document.querySelector('#auth-open').getBoundingClientRect();
          const settings = document.querySelector('#settings-open').getBoundingClientRect();
          return {
            clientW: document.documentElement.clientWidth,
            scrollW: document.documentElement.scrollWidth,
            authLeft: auth.left,
            authRight: auth.right,
            authWidth: auth.width,
            settingsLeft: settings.left,
            settingsRight: settings.right,
            settingsWidth: settings.width,
          };
        })()`);
        assert.ok(m.scrollW <= m.clientW, `${label} ${vp.width}px scroll: ${JSON.stringify(m)}`);
        assert.ok(m.authLeft >= 0 && m.authRight <= m.clientW, `${label} ${vp.width}px auth bounds: ${JSON.stringify(m)}`);
        assert.ok(m.settingsRight <= m.clientW && m.settingsWidth >= 40, `${label} ${vp.width}px settings hidden: ${JSON.stringify(m)}`);
        assert.ok(m.authRight <= m.settingsLeft + 0.5, `${label} ${vp.width}px overlap: ${JSON.stringify(m)}`);
      }
    }

    await assertHeaderFits('guest');

    // 長い20文字会員名を登録して 320px/390px を計測
    const longMember = '長い表示テスト用会員名です1234567';
    assert.equal(Array.from(longMember).length, 20);
    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#auth-tab-register');
    await setField('#register-username', longMember);
    await setField('#register-password', 'long-member-pass-1234');
    await setField('#register-password-confirm', 'long-member-pass-1234');
    await evaluate("document.querySelector('#register-form').requestSubmit()");
    await waitFor(`document.querySelector('#auth-open-label')?.textContent === ${JSON.stringify(longMember)} && !document.querySelector('#auth-sheet').classList.contains('is-open')`);
    await assertHeaderFits('longMember');

    // 仮パスワード(要変更)表示で 320px/390px を計測
    const tempHash = await createScryptQueue().hashPassword('temp-phase2-1234');
    db.resetPasswordByUsername({ username: longMember, newPasswordHash: tempHash });
    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#logout-button');
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'ログイン' && !document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await setField('#login-username', longMember);
    await setField('#login-password', 'temp-phase2-1234');
    await evaluate("document.querySelector('#login-form').requestSubmit()");
    await waitFor(`document.querySelector('#auth-open-label')?.textContent.includes('(要変更)')`);
    await click('#auth-close');
    await waitFor("!document.querySelector('#auth-sheet').classList.contains('is-open')");
    await assertHeaderFits('mustChange');

    // テスト終了後の未ログイン状態を復元
    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#logout-button');
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'ログイン' && !document.querySelector('#auth-sheet').classList.contains('is-open')");

    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });

    // R4 & R5: 認証モーダルの役割・背景inert・タブ矢印キー・Esc復帰
    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    const authModalState = await evaluate(`({
      role: document.querySelector('#auth-sheet').getAttribute('role'),
      modal: document.querySelector('#auth-sheet').getAttribute('aria-modal'),
      shellInert: Boolean(document.querySelector('.site-shell').inert),
      headerInert: Boolean(document.querySelector('header.masthead').inert),
      loginTabIdx: document.querySelector('#auth-tab-login').tabIndex,
      regTabIdx: document.querySelector('#auth-tab-register').tabIndex,
    })`);
    assert.deepEqual(authModalState, {
      role: 'dialog',
      modal: 'true',
      shellInert: true,
      headerInert: true,
      loginTabIdx: 0,
      regTabIdx: -1,
    });

    await evaluate("document.querySelector('#auth-tab-login').focus()");
    await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'ArrowRight', code: 'ArrowRight', windowsVirtualKeyCode: 39 });
    await waitFor("document.querySelector('#auth-tab-register').getAttribute('aria-selected') === 'true'");
    const arrowRightState = await evaluate(`({
      activeId: document.activeElement?.id,
      loginIdx: document.querySelector('#auth-tab-login').tabIndex,
      regIdx: document.querySelector('#auth-tab-register').tabIndex,
      regFormHidden: document.querySelector('#register-form').hidden,
    })`);
    assert.deepEqual(arrowRightState, {
      activeId: 'auth-tab-register',
      loginIdx: -1,
      regIdx: 0,
      regFormHidden: false,
    });

    await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'ArrowLeft', code: 'ArrowLeft', windowsVirtualKeyCode: 37 });
    await waitFor("document.querySelector('#auth-tab-login').getAttribute('aria-selected') === 'true'");
    assert.equal(await evaluate("document.activeElement?.id"), 'auth-tab-login');

    await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    await waitFor("!document.querySelector('#auth-sheet').classList.contains('is-open')");
    assert.equal(await evaluate("Boolean(document.querySelector('.site-shell').inert)"), false);
    assert.equal(await evaluate("document.activeElement?.id"), 'auth-open');

    // R5: 表示設定モーダルの役割・背景inert・Esc復帰
    await click('#settings-open');
    await waitFor("document.querySelector('#settings-sheet').classList.contains('is-open')");
    assert.equal(await evaluate("document.querySelector('#settings-sheet').getAttribute('role')"), 'dialog');
    assert.equal(await evaluate("document.querySelector('#settings-sheet').getAttribute('aria-modal')"), 'true');
    assert.equal(await evaluate("Boolean(document.querySelector('.site-shell').inert)"), true);
    await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    await waitFor("!document.querySelector('#settings-sheet').classList.contains('is-open')");
    assert.equal(await evaluate("document.activeElement?.id"), 'settings-open');

    // R5: 投稿パネルはPC非モーダル <-> モバイルモーダルへ画面幅追従すること
    await click('#write-comment');
    await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
    assert.equal(await evaluate("document.querySelector('#composer-drawer').getAttribute('aria-modal')"), 'false');
    assert.equal(await evaluate("Boolean(document.querySelector('.site-shell').inert)"), false);

    await send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await waitFor("document.querySelector('#composer-drawer').getAttribute('aria-modal') === 'true'");
    assert.equal(await evaluate("Boolean(document.querySelector('.site-shell').inert)"), true);
    assert.equal(await evaluate("document.querySelector('#composer-backdrop').hidden"), false);

    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await waitFor("document.querySelector('#composer-drawer').getAttribute('aria-modal') === 'false'");
    assert.equal(await evaluate("Boolean(document.querySelector('.site-shell').inert)"), false);

    // R2/R3/R6: 全5テーマで計算済みコントラスト・入力枠・ヘッダーテーマ追従を実測検証
    // トランジション途中の色を拾わないよう reduced-motion で即時確定させる
    await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
    const themeReport = await evaluate(`(() => {
      function parseColor(raw) {
        const s = String(raw || '').trim();
        if (s.startsWith('#')) {
          const h = s.slice(1);
          return [parseInt(h.slice(0, 2), 16), parseInt(h.slice(2, 4), 16), parseInt(h.slice(4, 6), 16)];
        }
        const m = s.match(/rgba?\\(\\s*(\\d+),\\s*(\\d+),\\s*(\\d+)/);
        if (!m) throw new Error('Unparseable color: ' + s);
        return [Number(m[1]), Number(m[2]), Number(m[3])];
      }
      function relLum([r, g, b]) {
        const f = (c) => {
          const v = c / 255;
          return v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
        };
        return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
      }
      function ratio(c1, c2) {
        const l1 = relLum(parseColor(c1));
        const l2 = relLum(parseColor(c2));
        return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
      }

      const out = {};
      for (const theme of ['light', 'dark', 'paper', 'ud-light', 'ud-dark']) {
        document.documentElement.dataset.theme = theme;
        const rootCs = getComputedStyle(document.documentElement);
        const newBadge = document.querySelector('.thread-card .new-badge');
        const activeThread = document.querySelector('.thread-card[aria-pressed="true"]');
        const activeSmall = activeThread?.querySelector('small');
        const pinLabel = document.querySelector('.pin-label');
        const bodyInput = document.querySelector('#comment-body');
        const drawer = document.querySelector('#composer-drawer');
        const drawerHeader = document.querySelector('.drawer-header');
        const closeBtn = document.querySelector('#composer-close');
        const closeLabel = document.querySelector('.composer-close-label');
        const header = document.querySelector('.masthead');

        const newCs = getComputedStyle(newBadge);
        const activeCs = getComputedStyle(activeThread);
        const smallCs = getComputedStyle(activeSmall);
        const bodyCs = getComputedStyle(bodyInput);
        const phCs = getComputedStyle(bodyInput, '::placeholder');
        const drawerCs = getComputedStyle(drawer);
        const closeCs = getComputedStyle(closeBtn);
        const headerCs = getComputedStyle(header);

        out[theme] = {
          newRatio: ratio(newCs.color, newCs.backgroundColor),
          smallRatio: ratio(smallCs.color, activeCs.backgroundColor),
          pinOpacity: pinLabel ? getComputedStyle(pinLabel).opacity : 'missing',
          placeholderRatio: ratio(phCs.color, bodyCs.backgroundColor),
          borderRatio: ratio(bodyCs.borderTopColor, drawerCs.backgroundColor),
          closeTextRatio: ratio(closeCs.color, closeCs.backgroundColor),
          closeBorderRatio: ratio(closeCs.borderTopColor, drawerCs.backgroundColor),
          closeBgDistinct: closeCs.backgroundColor !== bodyCs.backgroundColor,
          closeLabelDisplay: closeLabel ? getComputedStyle(closeLabel).display : null,
          drawerHeaderFits: Boolean(drawerHeader && drawerHeader.scrollWidth <= drawerHeader.clientWidth),
          btnHoverRatio: ratio(rootCs.getPropertyValue('--accent-fg'), rootCs.getPropertyValue('--accent-hover')),
          headerBorderTop: headerCs.borderTopColor,
        };
      }
      document.documentElement.dataset.theme = 'light';
      return out;
    })()`);
    await send('Emulation.setEmulatedMedia', { features: [] });

    for (const [theme, metrics] of Object.entries(themeReport)) {
      assert.ok(metrics.newRatio >= 4.5, `${theme} newRatio=${metrics.newRatio}`);
      assert.ok(metrics.smallRatio >= 4.5, `${theme} smallRatio=${metrics.smallRatio}`);
      assert.equal(metrics.pinOpacity, '1', `${theme} pinOpacity=${metrics.pinOpacity}`);
      assert.ok(metrics.placeholderRatio >= 4.5, `${theme} placeholderRatio=${metrics.placeholderRatio}`);
      assert.ok(metrics.borderRatio >= 3.0, `${theme} borderRatio=${metrics.borderRatio}`);
      assert.ok(metrics.closeTextRatio >= 7.0, `${theme} closeTextRatio=${metrics.closeTextRatio}`);
      assert.ok(metrics.closeBorderRatio >= 4.5, `${theme} closeBorderRatio=${metrics.closeBorderRatio}`);
      assert.equal(metrics.closeBgDistinct, true, `${theme} closeBgDistinct`);
      assert.notEqual(metrics.closeLabelDisplay, 'none', `${theme} closeLabelDisplay=${metrics.closeLabelDisplay}`);
      assert.equal(metrics.drawerHeaderFits, true, `${theme} drawerHeaderFits`);
      assert.ok(metrics.btnHoverRatio >= 4.5, `${theme} btnHoverRatio=${metrics.btnHoverRatio}`);
    }
    // R6: paper と ud-light のヘッダー上線が light 固定紫と異なりテーマへ追従していること
    assert.notEqual(themeReport.paper.headerBorderTop, themeReport.light.headerBorderTop);
    assert.notEqual(themeReport['ud-light'].headerBorderTop, themeReport.light.headerBorderTop);

    await click('#composer-close');
    await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open')");

    // R7: 通常時は .new-dot アニメーションが有効で、prefers-reduced-motion: reduce 時に停止すること
    const normalDot = await evaluate(`(() => {
      const dot = document.querySelector('.new-dot');
      return dot ? getComputedStyle(dot).animationName : null;
    })()`);
    assert.equal(normalDot, 'pulse-dot');
    await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
    const reducedDot = await evaluate(`(() => {
      const dot = document.querySelector('.new-dot');
      return dot ? getComputedStyle(dot).animationName : null;
    })()`);
    assert.equal(reducedDot, 'none');
    await send('Emulation.setEmulatedMedia', { features: [] });
  });

  await t.test('Phase 3(T4-1/認証UI改善3点): 3段階ソート永続化・パスワード変更折りたたみ・仮PW認知補助・再ログイン引継ぎ', async () => {
    const setField = async (selector, value) => {
      await evaluate(
        `document.querySelector(${JSON.stringify(selector)}).value = ${JSON.stringify(value)};` +
          `document.querySelector(${JSON.stringify(selector)}).dispatchEvent(new Event('input', { bubbles: true }));`
      );
    };
    const selectSort = async (value) => {
      await evaluate(
        `(() => { const el = document.querySelector('#sort'); el.value = ${JSON.stringify(value)}; el.dispatchEvent(new Event('change', { bubbles: true })); })()`
      );
    };

    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await evaluate(`localStorage.removeItem('community-board-prefs-v1')`);

    // 1. #thread-3 に親投稿2件(P1, P2)と P1 への返信2件(R1, R2)を明示日時付きで作成
    const p1 = db.createPost({ threadId: 3, authorName: '順序親P1', visitorId: 'SORTP1AAAA', content: 'Phase3ソート親P1' });
    const p2 = db.createPost({ threadId: 3, authorName: '順序親P2', visitorId: 'SORTP2BBBB', content: 'Phase3ソート親P2' });
    const r1 = db.createPost({ threadId: 3, parentId: p1.id, authorName: '順序子R1', visitorId: 'SORTR1CCCC', content: 'Phase3ソート返信R1' });
    const r2 = db.createPost({ threadId: 3, parentId: p1.id, authorName: '順序子R2', visitorId: 'SORTR2DDDD', content: 'Phase3ソート返信R2' });
    db.execRawForTesting('UPDATE posts SET created_at = ? WHERE id = ?', ['2026-11-24T01:00:00.000Z', p1.id]);
    db.execRawForTesting('UPDATE posts SET created_at = ? WHERE id = ?', ['2026-11-24T02:00:00.000Z', p2.id]);
    db.execRawForTesting('UPDATE posts SET created_at = ? WHERE id = ?', ['2026-11-24T03:00:00.000Z', r1.id]);
    db.execRawForTesting('UPDATE posts SET created_at = ? WHERE id = ?', ['2026-11-24T04:00:00.000Z', r2.id]);

    await send('Page.navigate', { url: url + '?phase3Sort=1#thread-3' });
    await waitFor("document.querySelector('#thread-title')?.textContent === 'あいさつ・自己紹介'");

    const getRootOrder = () => evaluate(`[...document.querySelectorAll('#comments > article.comment-root')].map((el) => el.id)`);
    const getP1ReplyOrder = () => evaluate(`[...document.querySelectorAll('#post-${p1.id} .reply-entry')].map((el) => el.id)`);

    // 既定は 'new'（P2 が P1 より先、P1 の返信は時系列 R1 -> R2）
    assert.equal(await evaluate("document.querySelector('#sort').value"), 'new');
    let order = await getRootOrder();
    assert.ok(order.indexOf(`post-${p2.id}`) < order.indexOf(`post-${p1.id}`), JSON.stringify(order));
    assert.deepEqual(await getP1ReplyOrder(), [`post-${r1.id}`, `post-${r2.id}`]);

    // 'activity' へ変更（最新返信 R2 を持つ P1 が先頭側へ移動）＆ 320px 幅で横はみ出しゼロ
    await selectSort('activity');
    order = await getRootOrder();
    assert.ok(order.indexOf(`post-${p1.id}`) < order.indexOf(`post-${p2.id}`), JSON.stringify(order));
    assert.deepEqual(await getP1ReplyOrder(), [`post-${r1.id}`, `post-${r2.id}`]);

    await send('Emulation.setDeviceMetricsOverride', { width: 320, height: 480, deviceScaleFactor: 1, mobile: true });
    const mobileSortBox = await evaluate('({ w: document.documentElement.clientWidth, s: document.documentElement.scrollWidth })');
    assert.ok(mobileSortBox.s <= mobileSortBox.w, JSON.stringify(mobileSortBox));
    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });

    // 'old' へ変更・localStorage 保存・リロード維持確認
    await selectSort('old');
    order = await getRootOrder();
    assert.ok(order.indexOf(`post-${p1.id}`) < order.indexOf(`post-${p2.id}`), JSON.stringify(order));
    assert.equal(await evaluate("JSON.parse(localStorage.getItem('community-board-prefs-v1')).sort"), 'old');

    await send('Page.navigate', { url: url + '?phase3SortOldReload=1#thread-3' });
    await waitFor("document.querySelector('#thread-title')?.textContent === 'あいさつ・自己紹介'");
    assert.equal(await evaluate("document.querySelector('#sort').value"), 'old');
    order = await getRootOrder();
    assert.ok(order.indexOf(`post-${p1.id}`) < order.indexOf(`post-${p2.id}`), JSON.stringify(order));

    // 'activity' のリロード永続化も確認後、既定へ戻す
    await selectSort('activity');
    await send('Page.navigate', { url: url + '?phase3SortActivityReload=1#thread-3' });
    await waitFor("document.querySelector('#thread-title')?.textContent === 'あいさつ・自己紹介'");
    assert.equal(await evaluate("document.querySelector('#sort').value"), 'activity');
    order = await getRootOrder();
    assert.ok(order.indexOf(`post-${p1.id}`) < order.indexOf(`post-${p2.id}`), JSON.stringify(order));
    await evaluate(`localStorage.removeItem('community-board-prefs-v1')`);

    // 2. 通常会員登録 -> #auth-open を開くとパスワード変更は折りたたみ＆#auth-close フォーカス
    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#auth-tab-register');
    await setField('#register-username', 'phase3_member');
    await setField('#register-password', 'phase3-pass-1234');
    await setField('#register-password-confirm', 'phase3-pass-1234');
    await evaluate("document.querySelector('#register-form').requestSubmit()");
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'phase3_member' && !document.querySelector('#auth-sheet').classList.contains('is-open')");

    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    assert.equal(await evaluate("document.querySelector('#password-section').open"), false);
    assert.equal(await evaluate("document.activeElement?.id"), 'auth-close');
    assert.equal(await evaluate("document.querySelector('#current-password-label').textContent"), '現在のパスワード');
    assert.equal(await evaluate("document.querySelector('#current-password-hint').hidden"), true);

    // 閉じた <details> 内が Tab 循環に混入せず、summary クリックで開閉できること
    await evaluate("document.querySelector('#logout-button').focus()");
    await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 });
    const afterLogoutFocusId = await evaluate("document.activeElement?.id");
    assert.equal(afterLogoutFocusId, 'password-section-summary');
    await click('#password-section-summary');
    assert.equal(await evaluate("document.querySelector('#password-section').open"), true);
    await click('#password-section-summary');
    assert.equal(await evaluate("document.querySelector('#password-section').open"), false);

    // 3. 仮パスワードでログイン -> 自動展開・閉じロック・仮パスワード認知補助ラベル/ヒント表示
    const tempHash = await createScryptQueue().hashPassword('temp-phase3-1234');
    db.resetPasswordByUsername({ username: 'phase3_member', newPasswordHash: tempHash });
    await click('#logout-button');
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'ログイン' && !document.querySelector('#auth-sheet').classList.contains('is-open')");

    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await setField('#login-username', 'phase3_member');
    await setField('#login-password', 'temp-phase3-1234');
    await evaluate("document.querySelector('#login-form').requestSubmit()");
    await waitFor("!document.querySelector('#auth-member-panel').hidden && !document.querySelector('#must-change-banner').hidden");

    const mustUi = await evaluate(`({
      open: document.querySelector('#password-section').open,
      requiredClass: document.querySelector('#password-section').classList.contains('is-required'),
      curLabel: document.querySelector('#current-password-label').textContent,
      curHintHidden: document.querySelector('#current-password-hint').hidden,
      bannerText: document.querySelector('#must-change-banner').textContent,
      activeId: document.activeElement?.id,
    })`);
    assert.equal(mustUi.open, true);
    assert.equal(mustUi.requiredClass, true);
    assert.ok(mustUi.curLabel.includes('仮パスワード'), mustUi.curLabel);
    assert.equal(mustUi.curHintHidden, false);
    assert.ok(mustUi.bannerText.includes('再ログイン'), mustUi.bannerText);
    assert.equal(mustUi.activeId, 'current-password');

    await click('#password-section-summary');
    assert.equal(await evaluate("document.querySelector('#password-section').open"), true);

    // 4. 新パスワードへ変更 -> ログイン画面切替・完了バナー・ユーザー名引継ぎ・パスワード欄フォーカス・そのまま再ログイン成功
    await setField('#current-password', 'temp-phase3-1234');
    await setField('#new-password', 'new-phase3-5678');
    await setField('#new-password-confirm', 'new-phase3-5678');
    await evaluate("document.querySelector('#password-form').requestSubmit()");
    await waitFor("!document.querySelector('#auth-guest-panel').hidden && document.querySelector('#auth-open-label').textContent === 'ログイン'");

    const postChangeUi = await evaluate(`({
      noticeHidden: document.querySelector('#login-notice').hidden,
      noticeText: document.querySelector('#login-notice').textContent,
      usernameVal: document.querySelector('#login-username').value,
      activeId: document.activeElement?.id,
    })`);
    assert.equal(postChangeUi.noticeHidden, false);
    assert.ok(postChangeUi.noticeText.includes('パスワードを変更しました'), postChangeUi.noticeText);
    assert.equal(postChangeUi.usernameVal, 'phase3_member');
    assert.equal(postChangeUi.activeId, 'login-password');

    // 5. 全5テーマで .password-disclosure-summary と .auth-info-banner の文字コントラスト >= 4.5:1 を検証
    await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
    const phase3ThemeRatios = await evaluate(`(() => {
      function parseColor(raw) {
        const m = String(raw || '').match(/rgba?\\(\\s*(\\d+),\\s*(\\d+),\\s*(\\d+)/);
        if (!m) throw new Error('Unparseable color: ' + raw);
        return [Number(m[1]), Number(m[2]), Number(m[3])];
      }
      function relLum([r, g, b]) {
        const f = (c) => {
          const v = c / 255;
          return v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
        };
        return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
      }
      function ratio(c1, c2) {
        const l1 = relLum(parseColor(c1));
        const l2 = relLum(parseColor(c2));
        return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
      }
      const out = {};
      for (const theme of ['light', 'dark', 'paper', 'ud-light', 'ud-dark']) {
        document.documentElement.dataset.theme = theme;
        const notice = document.querySelector('#login-notice');
        const disclosure = document.querySelector('#password-section');
        const summary = document.querySelector('#password-section-summary');
        const nCs = getComputedStyle(notice);
        const dCs = getComputedStyle(disclosure);
        const sCs = getComputedStyle(summary);
        out[theme] = {
          noticeRatio: ratio(nCs.color, nCs.backgroundColor),
          summaryRatio: ratio(sCs.color, dCs.backgroundColor),
        };
      }
      document.documentElement.dataset.theme = 'light';
      return out;
    })()`);
    await send('Emulation.setEmulatedMedia', { features: [] });
    for (const [theme, ratios] of Object.entries(phase3ThemeRatios)) {
      assert.ok(ratios.noticeRatio >= 4.5, `${theme} noticeRatio=${ratios.noticeRatio}`);
      assert.ok(ratios.summaryRatio >= 4.5, `${theme} summaryRatio=${ratios.summaryRatio}`);
    }

    // 引き継がれたユーザー名に触らずパスワードだけ入力して再ログイン成功
    await setField('#login-password', 'new-phase3-5678');
    await evaluate("document.querySelector('#login-form').requestSubmit()");
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'phase3_member' && !document.querySelector('#auth-sheet').classList.contains('is-open')");

    // ログアウト後は完了案内バナーが消えていること
    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#logout-button');
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'ログイン' && !document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    assert.equal(await evaluate("document.querySelector('#login-notice').hidden"), true);
    await click('#auth-close');
    await waitFor("!document.querySelector('#auth-sheet').classList.contains('is-open')");
  });

  await t.test('レビュー回帰(R1): 古いbootstrap応答が登録・ログアウト後の認証表示を上書きしないこと・版表示v1.3.1確認', async () => {
    const setField = async (selector, value) => {
      await evaluate(
        `document.querySelector(${JSON.stringify(selector)}).value = ${JSON.stringify(value)};` +
          `document.querySelector(${JSON.stringify(selector)}).dispatchEvent(new Event('input', { bubbles: true }));`
      );
    };

    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });

    // 1. 順方向: 未ログイン状態の bootstrap 応答を遅延させ、その間に会員登録を完了しても「ログイン」へ戻らないこと
    finishBootstrap = null;
    holdBootstrap = true;
    await send('Page.navigate', { url: url + '?bootstrapRaceRegister=1#thread-1' });
    for (let attempt = 0; !finishBootstrap && attempt < 100; attempt += 1) await delay(30);
    assert.ok(finishBootstrap);

    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#auth-tab-register');
    await setField('#register-username', 'race_reg_user');
    await setField('#register-password', 'race-reg-pass-1234');
    await setField('#register-password-confirm', 'race-reg-pass-1234');
    await evaluate("document.querySelector('#register-form').requestSubmit()");
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'race_reg_user' && !document.querySelector('#auth-sheet').classList.contains('is-open')");

    holdBootstrap = false;
    finishBootstrap();
    finishBootstrap = null;
    await waitFor("document.querySelector('#thread-title')?.textContent === '雑談'");

    assert.equal(await evaluate("document.querySelector('#auth-open-label').textContent"), 'race_reg_user');
    assert.equal(await evaluate("fetch('api/auth/me').then((r) => r.json()).then((d) => d.user?.username || null)"), 'race_reg_user');
    await click('#write-comment');
    await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
    assert.equal(await evaluate("document.querySelector('#author-name').value"), 'race_reg_user');
    assert.equal(await evaluate("document.querySelector('#author-name').readOnly"), true);
    await click('#composer-close');
    await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open')");

    // 2. 逆方向: ログイン済み状態の bootstrap 応答を遅延させ、その間にログアウト完了しても会員表示へ巻き戻らないこと
    holdBootstrap = true;
    await send('Page.navigate', { url: url + '?bootstrapRaceLogout=1#thread-1' });
    for (let attempt = 0; !finishBootstrap && attempt < 100; attempt += 1) await delay(30);
    assert.ok(finishBootstrap);

    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await setField('#login-username', 'race_reg_user');
    await setField('#login-password', 'race-reg-pass-1234');
    await evaluate("document.querySelector('#login-form').requestSubmit()");
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'race_reg_user' && !document.querySelector('#auth-sheet').classList.contains('is-open')");

    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#logout-button');
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'ログイン' && !document.querySelector('#auth-sheet').classList.contains('is-open')");

    holdBootstrap = false;
    finishBootstrap();
    finishBootstrap = null;
    await waitFor("document.querySelector('#thread-title')?.textContent === '雑談'");

    assert.equal(await evaluate("document.querySelector('#auth-open-label').textContent"), 'ログイン');
    assert.equal(await evaluate("fetch('api/auth/me').then((r) => r.json()).then((d) => d.user)"), null);

    // 3. 版表示が v1.3.1 に統一され旧版文字列が残っていないこと
    const versionText = await evaluate(`({
      sidebar: document.querySelector('.sidebar-bottom')?.textContent || '',
      footer: document.querySelector('.page-footer')?.textContent || '',
      badge: document.querySelector('.footer-version')?.textContent || '',
    })`);
    assert.ok(versionText.sidebar.includes('v1.3.1') && !versionText.sidebar.includes('v1.3.0') && !versionText.sidebar.includes('v1.2.0') && !versionText.sidebar.includes('v1.1.0') && !versionText.sidebar.includes('v1.0.1') && !versionText.sidebar.includes('v0.5'), JSON.stringify(versionText));
    assert.ok(versionText.footer.includes('v1.3.1') && !versionText.footer.includes('v1.3.0') && !versionText.footer.includes('v1.2.0') && !versionText.footer.includes('v1.1.0') && !versionText.footer.includes('v1.0.1') && !versionText.footer.includes('v0.5'), JSON.stringify(versionText));
    assert.ok(versionText.badge.includes('v1.3.1') && !versionText.badge.includes('v1.3.0') && !versionText.badge.includes('v1.2.0') && !versionText.badge.includes('v1.1.0') && !versionText.badge.includes('v1.0.1') && !versionText.badge.includes('v0.5'), JSON.stringify(versionText));
  });

  await t.test('実機回帰(ID14): 別タブログアウトでCookie消失後の送信が暗黙匿名化されず下書き保持→再ログイン継続できること', async () => {
    const setField = async (selector, value) => {
      await evaluate(
        `document.querySelector(${JSON.stringify(selector)}).value = ${JSON.stringify(value)};` +
          `document.querySelector(${JSON.stringify(selector)}).dispatchEvent(new Event('input', { bubbles: true }));`
      );
    };

    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await setField('#login-username', 'race_reg_user');
    await setField('#login-password', 'race-reg-pass-1234');
    await evaluate("document.querySelector('#login-form').requestSubmit()");
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'race_reg_user' && !document.querySelector('#auth-sheet').classList.contains('is-open')");

    await click('#write-comment');
    await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
    await write('別タブログアウト後も消えない下書き');

    // 別タブからのログアウトを模擬：このタブのUI状態は変えずCookieのみ消滅させる
    const bgLogoutStatus = await evaluate(
      "fetch('api/auth/logout', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: '{}' }).then((r) => r.status)"
    );
    assert.equal(bgLogoutStatus, 200);

    await evaluate("document.querySelector('#comment-form').requestSubmit()");
    await waitFor("!document.querySelector('#session-expired-box').hidden");
    assert.equal(await evaluate("document.querySelector('#comment-body').value"), '別タブログアウト後も消えない下書き');
    assert.equal(await evaluate("document.querySelector('#auth-open-label').textContent"), 'ログイン');
    assert.equal(db.getThreadDetail(1).posts.some((p) => p.content === '別タブログアウト後も消えない下書き'), false);

    // 再ログインして下書きを会員としてそのまま送信完了できること
    await click('#expired-relogin-btn');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await setField('#login-username', 'race_reg_user');
    await setField('#login-password', 'race-reg-pass-1234');
    await evaluate("document.querySelector('#login-form').requestSubmit()");
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'race_reg_user' && document.querySelector('#composer-drawer').classList.contains('is-open')");
    assert.equal(await evaluate("document.querySelector('#comment-body').value"), '別タブログアウト後も消えない下書き');
    assert.equal(await evaluate("document.querySelector('#author-name').value"), 'race_reg_user');
    assert.equal(await evaluate("document.querySelector('#author-name').readOnly"), true);

    await evaluate("document.querySelector('#comment-form').requestSubmit()");
    await waitFor("!document.querySelector('#submit-button').disabled && document.querySelector('#comment-body').value === ''");
    const saved = db.getThreadDetail(1).posts.find((p) => p.content === '別タブログアウト後も消えない下書き');
    assert.ok(saved);
    assert.equal(saved.is_member, true);
    assert.equal(saved.author_name, 'race_reg_user');

    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#logout-button');
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'ログイン' && !document.querySelector('#auth-sheet').classList.contains('is-open')");
  });

  await t.test('昇格前レビュー回帰(R1): 別タブアカウント切替(会員A→B／匿名→会員A)で意図せぬ投稿を防ぎ下書き保持で切替・ログアウト継続できること', async () => {
    const setField = async (selector, value) => {
      await evaluate(
        `document.querySelector(${JSON.stringify(selector)}).value = ${JSON.stringify(value)};` +
          `document.querySelector(${JSON.stringify(selector)}).dispatchEvent(new Event('input', { bubbles: true }));`
      );
    };

    // 経路1 (PC幅): 会員Aで下書き作成 → 別タブで会員Bへ切替 → 409阻止＆表示更新 → 会員Bで継続送信
    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await setField('#login-username', 'race_reg_user');
    await setField('#login-password', 'race-reg-pass-1234');
    await evaluate("document.querySelector('#login-form').requestSubmit()");
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'race_reg_user' && !document.querySelector('#auth-sheet').classList.contains('is-open')");

    await click('#write-comment');
    await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
    await setField('#comment-body', '会員A→B切替テスト本文');

    // 別タブでの新規登録（別アカウントBへのセッション上書き）を模擬
    const regBStatus = await evaluate(
      "fetch('api/auth/register', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ username: 'r1_tab2_user', password: 'r1-tab2-pass-1234' }) }).then((r) => r.status)"
    );
    assert.equal(regBStatus, 201);

    await evaluate("document.querySelector('#comment-form').requestSubmit()");
    await waitFor("!document.querySelector('#auth-changed-box').hidden");
    assert.equal(db.getThreadDetail(1).posts.some((p) => p.content === '会員A→B切替テスト本文'), false);
    assert.equal(await evaluate("document.querySelector('#auth-open-label').textContent"), 'r1_tab2_user');
    assert.equal(await evaluate("document.querySelector('#author-name').value"), 'r1_tab2_user');
    assert.equal(await evaluate("document.querySelector('#author-name').readOnly"), true);
    assert.equal(await evaluate("document.querySelector('#comment-body').value"), '会員A→B切替テスト本文');
    assert.equal(await evaluate("document.activeElement?.id"), 'auth-changed-open-account-btn');

    // 切替後アカウント(r1_tab2_user)を確認した上で再送信すると保存され警告が閉じること
    await evaluate("document.querySelector('#comment-form').requestSubmit()");
    await waitFor("!document.querySelector('#submit-button').disabled && document.querySelector('#comment-body').value === ''");
    assert.equal(await evaluate("document.querySelector('#auth-changed-box').hidden"), true);
    assert.equal(await evaluate("document.querySelector('#form-error').textContent"), '');
    const postAsB = db.getThreadDetail(1).posts.find((p) => p.content === '会員A→B切替テスト本文');
    assert.ok(postAsB);
    assert.equal(postAsB.is_member, true);
    assert.equal(postAsB.author_name, 'r1_tab2_user');

    await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open')");
    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#logout-button');
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'ログイン' && !document.querySelector('#auth-sheet').classList.contains('is-open')");

    // 経路2 (モバイル幅): 匿名＋ペンネーム下書き → 別タブで会員Aログイン → 409阻止＆匿名名退避 → 案内ボタンからログアウトしドロワー再オープン＆匿名再送完了
    await send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await click('#write-comment');
    await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
    await setField('#author-name', '匿名ペンネームR1');
    await setField('#comment-body', '匿名→会員切替テスト本文');

    const bgLoginAStatus = await evaluate(
      "fetch('api/auth/login', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ username: 'race_reg_user', password: 'race-reg-pass-1234' }) }).then((r) => r.status)"
    );
    assert.equal(bgLoginAStatus, 200);

    await evaluate("document.querySelector('#comment-form').requestSubmit()");
    await waitFor("!document.querySelector('#auth-changed-box').hidden");
    assert.equal(db.getThreadDetail(1).posts.some((p) => p.content === '匿名→会員切替テスト本文'), false);
    assert.equal(await evaluate("document.querySelector('#auth-open-label').textContent"), 'race_reg_user');
    assert.equal(await evaluate("document.querySelector('#author-name').value"), 'race_reg_user');
    assert.equal(await evaluate("document.querySelector('#author-name').readOnly"), true);
    assert.equal(await evaluate("document.querySelector('#comment-body').value"), '匿名→会員切替テスト本文');
    assert.equal(await evaluate("document.activeElement?.id"), 'auth-changed-open-account-btn');

    await click('#auth-changed-open-account-btn');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#logout-button');
    await waitFor(
      "document.querySelector('#auth-open-label')?.textContent === 'ログイン' && " +
        "!document.querySelector('#auth-sheet').classList.contains('is-open') && " +
        "document.querySelector('#composer-drawer').classList.contains('is-open')"
    );
    assert.equal(await evaluate("document.querySelector('#auth-changed-box').hidden"), true);
    assert.equal(await evaluate("document.querySelector('#form-error').textContent"), '');
    assert.equal(await evaluate("document.querySelector('#author-name').readOnly"), false);
    assert.equal(await evaluate("document.querySelector('#author-name').value"), '匿名ペンネームR1');
    assert.equal(await evaluate("document.querySelector('#comment-body').value"), '匿名→会員切替テスト本文');

    await evaluate("document.querySelector('#comment-form').requestSubmit()");
    await waitFor("!document.querySelector('#submit-button').disabled && document.querySelector('#comment-body').value === ''");
    const postAsAnon = db.getThreadDetail(1).posts.find((p) => p.content === '匿名→会員切替テスト本文');
    assert.ok(postAsAnon);
    assert.equal(postAsAnon.is_member, false);
    assert.equal(postAsAnon.author_name, '匿名ペンネームR1');

    await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open')");
    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
  });

  await t.test('v1.1管理MVP(Browser E2E): 一般画面でadmin.js未読込・非管理者遮断・管理CRUD/削除競合409/Esc復帰/監査閲覧', async () => {
    const setField = async (selector, value) => {
      await evaluate(
        `document.querySelector(${JSON.stringify(selector)}).value = ${JSON.stringify(value)};` +
          `document.querySelector(${JSON.stringify(selector)}).dispatchEvent(new Event('input', { bubbles: true }));`
      );
    };
    const pressKey = async (key, code, keyCode) => {
      const keyParams = {
        key,
        code,
        windowsVirtualKeyCode: keyCode,
        nativeVirtualKeyCode: keyCode,
      };
      if (key === 'Enter') {
        keyParams.text = '\r';
        keyParams.unmodifiedText = '\r';
      }
      await send('Input.dispatchKeyEvent', {
        type: 'keyDown',
        ...keyParams,
      });
      await send('Input.dispatchKeyEvent', {
        type: 'keyUp',
        ...keyParams,
      });
    };

    // 1. これまでの一般画面操作で admin.js / admin.css が 1度も読み込まれていないこと (KPI: 0回)
    stopRecordingBoardUrls = true;
    const leakedAdminAssets = seenBoardUrlsBeforeAdmin.filter(
      (u) => u.includes('admin.js') || u.includes('admin.css') || u.includes('admin.html')
    );
    assert.deepEqual(leakedAdminAssets, []);

    // 一般ゲストで #admin-page-link は非表示、直リンク admin.html もゲート止まり
    assert.equal(await evaluate("document.querySelector('#admin-page-link').hidden"), true);
    await send('Page.navigate', { url: url + 'admin.html' });
    await waitFor("document.querySelector('#admin-gate-message')?.textContent && !document.querySelector('#admin-gate-message').textContent.includes('確認しています')");
    assert.equal(await evaluate("document.querySelector('#admin-workspace').hidden"), true);
    assert.equal(await evaluate("document.querySelector('#admin-auth-gate').hidden"), false);

    // 2. 一般会員(user)でログイン → #admin-page-link 非表示・admin.html でも 403 ゲート止まり
    await send('Page.navigate', { url });
    await waitFor("document.querySelector('#thread-title')?.textContent === '雑談'");
    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await setField('#login-username', 'race_reg_user');
    await setField('#login-password', 'race-reg-pass-1234');
    await evaluate("document.querySelector('#login-form').requestSubmit()");
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'race_reg_user' && !document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    assert.equal(await evaluate("document.querySelector('#admin-page-link').hidden"), true);

    await send('Page.navigate', { url: url + 'admin.html' });
    await waitFor("document.querySelector('#admin-gate-message')?.textContent.includes('管理者権限')");
    assert.equal(await evaluate("document.querySelector('#admin-workspace').hidden"), true);

    // 3. admin へ昇格して一般画面から再ログイン → #admin-page-link 表示 → 管理画面へ遷移
    await send('Page.navigate', { url });
    await waitFor("document.querySelector('#thread-title')?.textContent === '雑談'");
    db.setUserRoleByUsername({ username: 'race_reg_user', role: 'admin' });
    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await setField('#login-username', 'race_reg_user');
    await setField('#login-password', 'race-reg-pass-1234');
    await evaluate("document.querySelector('#login-form').requestSubmit()");
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'race_reg_user' && !document.querySelector('#auth-sheet').classList.contains('is-open')");

    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    assert.equal(await evaluate("document.querySelector('#auth-open').classList.contains('is-admin')"), true);
    assert.equal(await evaluate("document.querySelector('#admin-page-link').hidden"), false);

    // 3a. 管理者ヘッダーボタン(#auth-open.is-admin)とアカウント内「管理画面を開く」(#admin-page-link)の5テーマ高コントラスト・狭幅収まり検証
    await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
    const adminContrast = await evaluate(`(() => {
      function parseColor(raw) {
        const s = String(raw || '').trim();
        const m = s.match(/rgba?\\(\\s*(\\d+),\\s*(\\d+),\\s*(\\d+)/);
        if (!m) throw new Error('Unparseable color: ' + s);
        return [Number(m[1]), Number(m[2]), Number(m[3])];
      }
      function relLum([r, g, b]) {
        const f = (c) => {
          const v = c / 255;
          return v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
        };
        return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
      }
      function ratio(c1, c2) {
        const l1 = relLum(parseColor(c1));
        const l2 = relLum(parseColor(c2));
        return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
      }
      const out = {};
      for (const theme of ['light', 'dark', 'paper', 'ud-light', 'ud-dark']) {
        document.documentElement.dataset.theme = theme;
        const authCs = getComputedStyle(document.querySelector('#auth-open'));
        const setCs = getComputedStyle(document.querySelector('#settings-open'));
        const adminLinkCs = getComputedStyle(document.querySelector('#admin-page-link'));
        const logoutCs = getComputedStyle(document.querySelector('#logout-button'));
        out[theme] = {
          headerBtnRatio: ratio(authCs.color, authCs.backgroundColor),
          headerDistinct: authCs.backgroundColor !== setCs.backgroundColor,
          entryLinkRatio: ratio(adminLinkCs.color, adminLinkCs.backgroundColor),
          entryDistinct: adminLinkCs.backgroundColor !== logoutCs.backgroundColor,
        };
      }
      document.documentElement.dataset.theme = 'light';
      return out;
    })()`);
    await send('Emulation.setEmulatedMedia', { features: [] });
    for (const [theme, m] of Object.entries(adminContrast)) {
      assert.ok(m.headerBtnRatio >= 7.0, `${theme} headerBtnRatio=${m.headerBtnRatio}`);
      assert.equal(m.headerDistinct, true, `${theme} headerDistinct`);
      assert.ok(m.entryLinkRatio >= 4.5, `${theme} entryLinkRatio=${m.entryLinkRatio}`);
      assert.equal(m.entryDistinct, true, `${theme} entryDistinct`);
    }

    await click('#auth-close');
    await waitFor("!document.querySelector('#auth-sheet').classList.contains('is-open')");
    for (const vp of [
      { width: 320, height: 480, deviceScaleFactor: 1, mobile: true },
      { width: 390, height: 844, deviceScaleFactor: 1, mobile: true },
    ]) {
      await send('Emulation.setDeviceMetricsOverride', vp);
      const headerFit = await evaluate(`(() => {
        const auth = document.querySelector('#auth-open').getBoundingClientRect();
        const settings = document.querySelector('#settings-open').getBoundingClientRect();
        return {
          clientW: document.documentElement.clientWidth,
          scrollW: document.documentElement.scrollWidth,
          authLeft: auth.left,
          authRight: auth.right,
          settingsLeft: settings.left,
          settingsRight: settings.right,
        };
      })()`);
      assert.ok(headerFit.scrollW <= headerFit.clientW, JSON.stringify(headerFit));
      assert.ok(headerFit.authLeft >= 0 && headerFit.authRight <= headerFit.settingsLeft + 0.5, JSON.stringify(headerFit));
      assert.ok(headerFit.settingsRight <= headerFit.clientW, JSON.stringify(headerFit));
    }
    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });

    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#admin-page-link');
    await waitFor("!document.querySelector('#admin-workspace')?.hidden");
    assert.ok((await evaluate("document.querySelector('#admin-operator-badge').textContent")).includes('race_reg_user'));

    // 3b. 新管理画面レイアウト（KPI4カード・検索フィルタ・最近の操作・UI改善3項目・5テーマ高コントラスト・1280/320px非はみ出し・表示設定同期）
    const layoutMetrics = await evaluate(`(() => ({
      statsCount: document.querySelectorAll('.stats .stat').length,
      navCount: document.querySelectorAll('#navigation .nav-btn').length,
      catBtnCount: document.querySelectorAll('#open-new-category-btn').length,
      recentExists: Boolean(document.querySelector('#recent-audit-list')),
      clientW: document.documentElement.clientWidth,
      scrollW: document.documentElement.scrollWidth,
    }))()`);
    assert.equal(layoutMetrics.statsCount, 4);
    assert.equal(layoutMetrics.navCount, 5);
    assert.equal(layoutMetrics.catBtnCount, 1);
    assert.equal(layoutMetrics.recentExists, true);
    assert.ok(layoutMetrics.scrollW <= layoutMetrics.clientW, JSON.stringify(layoutMetrics));

    // UI改善項目 (デスクトップ 1280px 概要・カテゴリ管理の両ページでボタン配置位置・階層インデントを確認)
    for (const pageKey of ['overview', 'structure']) {
      await click(`#nav-btn-${pageKey}`);
      await waitFor(`document.querySelector('#nav-btn-${pageKey}')?.getAttribute('aria-current') === 'page'`);
      const uiMetrics = await evaluate(`(() => {
        const catBtnEl = document.querySelector('#open-new-category-btn');
        const thBtnEl = document.querySelector('#open-new-thread-btn');
        const structurePanel = document.querySelector('section[aria-labelledby="structure-title"]');
        const structureActions = structurePanel?.querySelector('.panel-head .panel-head-actions');
        const pageHeadingActions = document.querySelector('.page-heading .page-heading-actions');
        const catBtn = catBtnEl.getBoundingClientRect();
        const thBtn = thBtnEl.getBoundingClientRect();
        const titleRect = document.querySelector('#structure-title').getBoundingClientRect();
        const panelRect = structurePanel.getBoundingClientRect();
        const openBody = [...document.querySelectorAll('#structure-list .category-body')]
          .find((b) => !b.hidden && b.querySelector('.thread-row .thread-name'));
        const catIcon = openBody?.closest('.category')?.querySelector('.category-head .icon')?.getBoundingClientRect();
        const thName = openBody?.querySelector('.thread-row .thread-name')?.getBoundingClientRect();
        return {
          catBtnCount: document.querySelectorAll('#open-new-category-btn').length,
          inStructureHead: Boolean(structureActions && structureActions.contains(catBtnEl) && structureActions.contains(thBtnEl)),
          inPageHeading: Boolean(pageHeadingActions && pageHeadingActions.contains(catBtnEl) && pageHeadingActions.contains(thBtnEl)),
          catLeft: catBtn.left,
          catTop: catBtn.top,
          catRight: catBtn.right,
          thLeft: thBtn.left,
          thTop: thBtn.top,
          thRight: thBtn.right,
          titleTop: titleRect.top,
          titleRight: titleRect.right,
          panelRight: panelRect.right,
          sameRowDiff: Math.abs(catBtn.top - thBtn.top),
          indentPx: thName && catIcon ? thName.left - catIcon.left : -1,
        };
      })()`);
      assert.equal(uiMetrics.catBtnCount, 1);
      if (pageKey === 'overview') {
        assert.equal(uiMetrics.inStructureHead, true, JSON.stringify(uiMetrics));
        assert.equal(uiMetrics.inPageHeading, false, JSON.stringify(uiMetrics));
        assert.ok(uiMetrics.catLeft >= uiMetrics.titleRight - 0.5, JSON.stringify(uiMetrics));
        assert.ok(Math.abs(uiMetrics.catTop - uiMetrics.titleTop) < 20, JSON.stringify(uiMetrics));
        assert.ok(uiMetrics.thRight <= uiMetrics.panelRight + 0.5, JSON.stringify(uiMetrics));
      } else {
        assert.equal(uiMetrics.inPageHeading, true, JSON.stringify(uiMetrics));
        assert.equal(uiMetrics.inStructureHead, false, JSON.stringify(uiMetrics));
      }
      assert.ok(uiMetrics.catRight <= uiMetrics.thLeft + 0.5, `${pageKey}: ${JSON.stringify(uiMetrics)}`);
      assert.ok(uiMetrics.sameRowDiff < 8, `${pageKey}: ${JSON.stringify(uiMetrics)}`);
      assert.ok(uiMetrics.indentPx >= 16, `${pageKey}: ${JSON.stringify(uiMetrics)}`);
    }
    await click('#nav-btn-overview');
    await waitFor("document.querySelector('#nav-btn-overview')?.getAttribute('aria-current') === 'page'");

    // UI改善3項目 (5テーマ高コントラスト・赤み判定・別色区別)
    await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
    const adminThemeMetrics = await evaluate(`(() => {
      function parseColor(raw) {
        const m = String(raw || '').trim().match(/rgba?\\(\\s*(\\d+),\\s*(\\d+),\\s*(\\d+)/);
        if (!m) throw new Error('Unparseable color: ' + raw);
        return [Number(m[1]), Number(m[2]), Number(m[3])];
      }
      function relLum([r, g, b]) {
        const f = (c) => {
          const v = c / 255;
          return v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
        };
        return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
      }
      function ratio(c1, c2) {
        const l1 = relLum(parseColor(c1));
        const l2 = relLum(parseColor(c2));
        return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
      }
      function isReddish(raw) {
        const [r, g, b] = parseColor(raw);
        return r > g && r > b;
      }
      const out = {};
      for (const theme of ['light', 'dark', 'paper', 'ud-light', 'ud-dark']) {
        document.documentElement.dataset.theme = theme;
        const backCs = getComputedStyle(document.querySelector('.back-board-link'));
        const prefsCs = getComputedStyle(document.querySelector('.sidebar-bottom [data-action="preferences"]'));
        const catBtnCs = getComputedStyle(document.querySelector('#open-new-category-btn'));
        const thBtnCs = getComputedStyle(document.querySelector('#open-new-thread-btn'));
        out[theme] = {
          backRatio: ratio(backCs.color, backCs.backgroundColor),
          backRedBg: isReddish(backCs.backgroundColor),
          backRedFg: isReddish(backCs.color),
          backDistinctFromPrefs: backCs.backgroundColor !== prefsCs.backgroundColor,
          catBtnRatio: ratio(catBtnCs.color, catBtnCs.backgroundColor),
          catDistinctFromThread: catBtnCs.backgroundColor !== thBtnCs.backgroundColor,
          catDistinctFromBack: catBtnCs.backgroundColor !== backCs.backgroundColor,
        };
      }
      document.documentElement.dataset.theme = 'light';
      return out;
    })()`);
    await send('Emulation.setEmulatedMedia', { features: [] });
    for (const [theme, m] of Object.entries(adminThemeMetrics)) {
      assert.ok(m.backRatio >= 7.0, `${theme} backRatio=${m.backRatio}`);
      assert.equal(m.backRedBg, true, `${theme} backRedBg`);
      assert.equal(m.backRedFg, true, `${theme} backRedFg`);
      assert.equal(m.backDistinctFromPrefs, true, `${theme} backDistinctFromPrefs`);
      assert.ok(m.catBtnRatio >= 4.5, `${theme} catBtnRatio=${m.catBtnRatio}`);
      assert.equal(m.catDistinctFromThread, true, `${theme} catDistinctFromThread`);
      assert.equal(m.catDistinctFromBack, true, `${theme} catDistinctFromBack`);
    }

    await setField('#structure-search', '雑談');
    await waitFor("document.querySelector('#structure-count')?.textContent.includes('検索結果')");
    await setField('#structure-search', '');
    await waitFor("document.querySelector('#structure-count')?.textContent.includes('全 ')");

    // 中間 2 カラム狭幅 (1060px) でのパネル内収まり確認
    await send('Emulation.setDeviceMetricsOverride', { width: 1060, height: 800, deviceScaleFactor: 1, mobile: false });
    const midMetrics = await evaluate(`(() => {
      const panelRect = document.querySelector('section[aria-labelledby="structure-title"]').getBoundingClientRect();
      const catBtn = document.querySelector('#open-new-category-btn').getBoundingClientRect();
      const thBtn = document.querySelector('#open-new-thread-btn').getBoundingClientRect();
      return {
        clientW: document.documentElement.clientWidth,
        scrollW: document.documentElement.scrollWidth,
        catRight: catBtn.right,
        thRight: thBtn.right,
        panelRight: panelRect.right,
      };
    })()`);
    assert.ok(midMetrics.scrollW <= midMetrics.clientW, JSON.stringify(midMetrics));
    assert.ok(midMetrics.catRight <= midMetrics.panelRight + 0.5, JSON.stringify(midMetrics));
    assert.ok(midMetrics.thRight <= midMetrics.panelRight + 0.5, JSON.stringify(midMetrics));

    // 320px 狭幅（標準文字16 / 大文字18）での非はみ出し・モバイル戻るリンク赤み・子スレッドインデント検証
    await send('Emulation.setDeviceMetricsOverride', { width: 320, height: 640, deviceScaleFactor: 1, mobile: true });
    for (const fontVal of ['16', '18']) {
      await evaluate(`document.documentElement.dataset.font = ${JSON.stringify(fontVal)}`);
      const adminMobile = await evaluate(`(() => {
        function parseColor(raw) {
          const m = String(raw || '').trim().match(/rgba?\\(\\s*(\\d+),\\s*(\\d+),\\s*(\\d+)/);
          if (!m) throw new Error('Unparseable color: ' + raw);
          return [Number(m[1]), Number(m[2]), Number(m[3])];
        }
        function relLum([r, g, b]) {
          const f = (c) => {
            const v = c / 255;
            return v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
          };
          return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
        }
        const mBackCs = getComputedStyle(document.querySelector('.mobile-back-link'));
        const [r1, g1, b1] = parseColor(mBackCs.backgroundColor);
        const [r2, g2, b2] = parseColor(mBackCs.color);
        const l1 = relLum([r1, g1, b1]);
        const l2 = relLum([r2, g2, b2]);
        const catBtn = document.querySelector('#open-new-category-btn').getBoundingClientRect();
        const thBtn = document.querySelector('#open-new-thread-btn').getBoundingClientRect();
        const openBody = [...document.querySelectorAll('#structure-list .category-body')]
          .find((b) => !b.hidden && b.querySelector('.thread-row .thread-name'));
        const catIcon = openBody?.closest('.category')?.querySelector('.category-head .icon')?.getBoundingClientRect();
        const thName = openBody?.querySelector('.thread-row .thread-name')?.getBoundingClientRect();
        return {
          font: document.documentElement.dataset.font,
          clientW: document.documentElement.clientWidth,
          scrollW: document.documentElement.scrollWidth,
          catRight: catBtn.right,
          thRight: thBtn.right,
          mobileBackVisible: mBackCs.display !== 'none',
          mobileBackRedBg: r1 > g1 && r1 > b1,
          mobileBackRedFg: r2 > g2 && r2 > b2,
          mobileBackRatio: (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05),
          indentPx: thName && catIcon ? thName.left - catIcon.left : -1,
        };
      })()`);
      assert.ok(adminMobile.scrollW <= adminMobile.clientW, `font=${fontVal}: ${JSON.stringify(adminMobile)}`);
      assert.ok(adminMobile.catRight <= adminMobile.clientW + 0.5, `font=${fontVal}: ${JSON.stringify(adminMobile)}`);
      assert.ok(adminMobile.thRight <= adminMobile.clientW + 0.5, `font=${fontVal}: ${JSON.stringify(adminMobile)}`);
      assert.equal(adminMobile.mobileBackVisible, true);
      assert.equal(adminMobile.mobileBackRedBg, true);
      assert.equal(adminMobile.mobileBackRedFg, true);
      assert.ok(adminMobile.mobileBackRatio >= 7.0, `font=${fontVal}: ${JSON.stringify(adminMobile)}`);
      assert.ok(adminMobile.indentPx >= 12, `font=${fontVal}: ${JSON.stringify(adminMobile)}`);
    }
    await evaluate("document.documentElement.dataset.theme = 'light'; document.documentElement.dataset.font = '16';");
    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });

    // 表示設定ダイアログ：他キー(sort)を壊さずテーマ・文字サイズを保存できること
    await evaluate(`localStorage.setItem('community-board-prefs-v1', JSON.stringify({ theme: 'light', font: 16, background: true, sort: 'activity' }))`);
    await click('.sidebar-bottom [data-action="preferences"]');
    await waitFor("document.querySelector('#editor').open === true && Boolean(document.querySelector('#pref-theme-select'))");
    await evaluate(`
      document.querySelector('#pref-theme-select').value = 'ud-dark';
      document.querySelector('#pref-font-select').value = '18';
    `);
    await evaluate("document.querySelector('#editor-form').requestSubmit()");
    await waitFor("document.querySelector('#editor').open === false");
    const savedPrefAfterAdmin = await evaluate(`JSON.parse(localStorage.getItem('community-board-prefs-v1'))`);
    assert.equal(savedPrefAfterAdmin.theme, 'ud-dark');
    assert.equal(savedPrefAfterAdmin.font, 18);
    assert.equal(savedPrefAfterAdmin.sort, 'activity');
    await click('#admin-theme-toggle');
    assert.equal(await evaluate("document.documentElement.dataset.theme"), 'ud-light');
    await evaluate(`
      localStorage.setItem('community-board-prefs-v1', JSON.stringify({ theme: 'light', font: 16, background: true, sort: 'new' }));
      document.documentElement.dataset.theme = 'light';
      document.documentElement.dataset.font = '16';
    `);

    const ensureCatExpanded = async (catId) => {
      const hidden = await evaluate(`Boolean(document.querySelector('#cat-${catId}')?.hidden)`);
      if (hidden) {
        await click(`[data-action="expand"][data-category-id="${catId}"]`);
        await waitFor(`document.querySelector('#cat-${catId}')?.hidden === false`);
      }
    };

    // 4. モーダル経由でカテゴリ追加/編集・スレッド追加/編集(pinnedText/isPinned)＋P2-2一般画面単一ソース案内表示
    await click('#open-new-category-btn');
    await waitFor("document.querySelector('#editor').open === true && Boolean(document.querySelector('#dialog-category-name'))");
    await setField('#dialog-category-name', 'E2E管理カテゴリ');
    await evaluate("document.querySelector('#editor-form').requestSubmit()");
    await waitFor("document.querySelector('#editor').open === false && document.querySelector('#structure-list')?.textContent.includes('E2E管理カテゴリ')");

    const createdCat = db.listCategoriesWithThreads().find((c) => c.name === 'E2E管理カテゴリ');
    assert.ok(createdCat);

    await click(`[data-action="edit-category"][data-category-id="${createdCat.id}"]`);
    await waitFor("document.querySelector('#editor').open === true && Boolean(document.querySelector('#dialog-category-name'))");
    await setField('#dialog-category-name', 'E2E管理カテゴリ改');
    await evaluate("document.querySelector('#editor-form').requestSubmit()");
    await waitFor("document.querySelector('#editor').open === false && document.querySelector('#structure-list')?.textContent.includes('E2E管理カテゴリ改')");

    await click('#open-new-thread-btn');
    await waitFor("document.querySelector('#editor').open === true && Boolean(document.querySelector('#dialog-thread-title'))");
    await evaluate(`document.querySelector('#dialog-thread-cat').value = ${JSON.stringify(String(createdCat.id))}`);
    await setField('#dialog-thread-title', 'E2E新規スレ');
    await setField('#dialog-thread-pinned-text', 'E2E初期案内文');
    await evaluate(`document.querySelector('#dialog-thread-pinned').value = 'yes'`);
    await evaluate("document.querySelector('#editor-form').requestSubmit()");
    await waitFor("document.querySelector('#editor').open === false && document.querySelector('#structure-list')?.textContent.includes('E2E新規スレ')");

    const createdTh = db.listCategoriesWithThreads().find((c) => c.id === createdCat.id).threads[0];
    assert.ok(createdTh);
    assert.equal(createdTh.is_pinned, 1);
    const guideNormalPin = db.createPost({
      threadId: createdTh.id,
      authorName: '常連ガイド',
      visitorId: 'e2e_pin',
      content: '通常ピン投稿は案内文変更後も維持されること',
    });
    db.setPostPinned(guideNormalPin.id, true);
    assert.equal(db.getThreadDetail(createdTh.id).posts.length, 1);

    // 4a. 一般画面で #thread-guide に新規スレッドの案内文が表示され、320px幅でも横はみ出しゼロであること
    await send('Emulation.setDeviceMetricsOverride', { width: 320, height: 640, deviceScaleFactor: 1, mobile: true });
    await send('Page.navigate', { url: `${url}#thread-${createdTh.id}` });
    await waitFor("document.querySelector('#thread-title')?.textContent === 'E2E新規スレ'");
    const initialGuideState = await evaluate(`({
      hidden: document.querySelector('#thread-guide').hidden,
      text: document.querySelector('#thread-guide-text').textContent,
      pinnedText: document.querySelector('#pinned-comments').textContent,
      clientW: document.documentElement.clientWidth,
      scrollW: document.documentElement.scrollWidth,
    })`);
    assert.equal(initialGuideState.hidden, false);
    assert.equal(initialGuideState.text, 'E2E初期案内文');
    assert.ok(initialGuideState.pinnedText.includes('通常ピン投稿は案内文変更後も維持されること'));
    assert.equal(initialGuideState.pinnedText.includes('E2E初期案内文'), false);
    assert.ok(initialGuideState.scrollW <= initialGuideState.clientW, JSON.stringify(initialGuideState));

    // 4b. 管理画面でタイトルと案内文を更新 -> 一般画面の案内枠に即反映（通常ピン投稿は無傷）
    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await send('Page.navigate', { url: url + 'admin.html' });
    await waitFor("!document.querySelector('#admin-workspace')?.hidden");
    await ensureCatExpanded(createdCat.id);
    await click(`[data-action="edit-thread"][data-thread-id="${createdTh.id}"]`);
    await waitFor("document.querySelector('#editor').open === true && Boolean(document.querySelector('#dialog-thread-title'))");
    await setField('#dialog-thread-title', 'E2E改訂スレ');
    await setField('#dialog-thread-pinned-text', 'E2E改訂案内文');
    await evaluate(`document.querySelector('#dialog-thread-pinned').value = 'no'`);
    await evaluate("document.querySelector('#editor-form').requestSubmit()");
    await waitFor("document.querySelector('#editor').open === false && document.querySelector('#structure-list')?.textContent.includes('E2E改訂スレ')");

    const savedTh = db.getAdminOverview().categories.find((c) => c.id === createdCat.id).threads[0];
    assert.equal(savedTh.title, 'E2E改訂スレ');
    assert.equal(savedTh.pinned_text, 'E2E改訂案内文');
    assert.equal(savedTh.is_pinned, 0);

    await send('Page.navigate', { url: `${url}#thread-${createdTh.id}` });
    await waitFor("document.querySelector('#thread-title')?.textContent === 'E2E改訂スレ'");
    assert.equal(await evaluate("document.querySelector('#thread-guide').hidden"), false);
    assert.equal(await evaluate("document.querySelector('#thread-guide-text').textContent"), 'E2E改訂案内文');
    assert.ok((await evaluate("document.querySelector('#pinned-comments').textContent")).includes('通常ピン投稿は案内文変更後も維持されること'));

    // 4c. 管理画面で案内文を消去 -> 一般画面の案内枠は非表示になり、通常ピン投稿のみ維持されること
    await send('Page.navigate', { url: url + 'admin.html' });
    await waitFor("!document.querySelector('#admin-workspace')?.hidden");
    await ensureCatExpanded(createdCat.id);
    await click(`[data-action="edit-thread"][data-thread-id="${createdTh.id}"]`);
    await waitFor("document.querySelector('#editor').open === true && Boolean(document.querySelector('#dialog-thread-pinned-text'))");
    await setField('#dialog-thread-pinned-text', '');
    await evaluate("document.querySelector('#editor-form').requestSubmit()");
    await waitFor("document.querySelector('#editor').open === false && document.querySelector('#toast')?.textContent.includes('保存しました')");
    assert.equal(db.getThreadDetail(createdTh.id).thread.pinned_text, null);

    await send('Page.navigate', { url: `${url}#thread-${createdTh.id}` });
    await waitFor("document.querySelector('#thread-title')?.textContent === 'E2E改訂スレ'");
    assert.equal(await evaluate("document.querySelector('#thread-guide').hidden"), true);
    assert.equal(await evaluate("document.querySelector('#thread-guide-text').textContent"), '');
    assert.ok((await evaluate("document.querySelector('#pinned-comments').textContent")).includes('通常ピン投稿は案内文変更後も維持されること'));

    await send('Page.navigate', { url: url + 'admin.html' });
    await waitFor("!document.querySelector('#admin-workspace')?.hidden");
    await ensureCatExpanded(createdCat.id);

    // 5. スレッド削除ダイアログ: Esc閉じる＆トリガーへフォーカス復帰 + 直前投稿増加(409)再確認→削除
    await click(`[data-action="purge-thread"][data-thread-id="${createdTh.id}"]`);
    await waitFor("document.querySelector('#purge-thread-dialog').open === true");
    await pressKey('Escape', 'Escape', 27);
    await waitFor("document.querySelector('#purge-thread-dialog').open === false");
    assert.equal(
      await evaluate(`document.activeElement?.getAttribute('data-action') + ':' + document.activeElement?.getAttribute('data-thread-id')`),
      `purge-thread:${createdTh.id}`
    );

    await click(`[data-action="purge-thread"][data-thread-id="${createdTh.id}"]`);
    await waitFor("document.querySelector('#purge-thread-dialog').open === true && document.querySelector('#purge-target-count')?.textContent.includes('1 件')");
    db.createPost({
      threadId: createdTh.id,
      authorName: '割り込み投稿者',
      visitorId: 'e2e_race',
      content: '確認中に追加された投稿',
    });
    await setField('#purge-confirm-input', 'E2E改訂スレ');
    await evaluate("document.querySelector('#purge-thread-form').requestSubmit()");
    await waitFor("document.querySelector('#purge-dialog-error')?.textContent.includes('投稿数が変化')");
    assert.ok((await evaluate("document.querySelector('#purge-target-count').textContent")).includes('2 件'));

    await evaluate("document.querySelector('#purge-thread-form').requestSubmit()");
    await waitFor("document.querySelector('#purge-thread-dialog').open === false && !document.querySelector('#structure-list')?.textContent.includes('E2E改訂スレ')");

    // 空カテゴリ削除も確認ダイアログから実行
    await click(`[data-action="delete-category"][data-category-id="${createdCat.id}"]`);
    await waitFor("document.querySelector('#delete-category-dialog').open === true");
    await evaluate("document.querySelector('#delete-category-form').requestSubmit()");
    await waitFor("document.querySelector('#delete-category-dialog').open === false && !document.querySelector('#structure-list')?.textContent.includes('E2E管理カテゴリ改')");

    // 6a. P2-1回帰: スレッド切替中の旧一覧操作遮断 ＋ 応答順逆転(A遅延・B先行完了→A遅延完了)でもBのみ表示・操作されること
    const racePostA = db.createPost({
      threadId: 1,
      authorName: 'レース検証A',
      visitorId: 'race_a',
      content: 'スレッド1固有のレース確認投稿A',
    });
    const racePostB = db.createPost({
      threadId: 2,
      authorName: 'レース検証B',
      visitorId: 'race_b',
      content: 'スレッド2固有のレース確認投稿B',
    });
    const selectModThread = (tid) =>
      evaluate(
        `(() => { const s = document.querySelector('#mod-thread-select'); s.value = ${JSON.stringify(String(tid))}; s.dispatchEvent(new Event('change', { bubbles: true })); })()`
      );
    await click('#nav-btn-posts');
    await selectModThread(2);
    await waitFor("document.querySelector('#mod-posts-list')?.textContent.includes('スレッド2固有のレース確認投稿B')");

    // サーバー側で Thread 1 を保留し、Thread 1 切替中は旧一覧(Thread 2)のボタンが即消えることを確認
    holdAdminPostsThreadId = 1;
    finishHeldAdminPosts = null;
    await selectModThread(1);
    await waitFor("document.querySelector('#mod-posts-list')?.textContent.includes('読み込み中')");
    assert.equal(await evaluate("document.querySelectorAll('#mod-posts-list button').length"), 0);

    // 保留中に Thread 2 へ切り替え → Thread 2 の投稿が表示されたあと Thread 1 サーバー応答を開放
    await selectModThread(2);
    await waitFor("document.querySelector('#mod-posts-list')?.textContent.includes('スレッド2固有のレース確認投稿B')");
    holdAdminPostsThreadId = null;
    finishHeldAdminPosts?.();
    finishHeldAdminPosts = null;
    await delay(80);
    assert.equal(await evaluate("document.querySelector('#mod-posts-list').textContent.includes('スレッド1固有のレース確認投稿A')"), false);

    // さらに Abort を無視する遅延応答でも reqSeq + selectedModThreadId 検査により B だけが残ること（逆転応答）
    await evaluate(`(() => {
      window.__adminRaceOrigFetch = window.fetch;
      let releaseA = null;
      const racePromise = new Promise((resolve) => { releaseA = resolve; });
      window.__releaseAdminRaceA = () => releaseA();
      window.fetch = (input, init) => {
        const u = String(input);
        if (u.includes('/api/admin/threads/1/posts')) {
          return window.__adminRaceOrigFetch(input, { ...init, signal: undefined }).then(async (resp) => {
            await racePromise;
            return resp;
          });
        }
        return window.__adminRaceOrigFetch(input, init);
      };
    })()`);
    try {
      await selectModThread(1);
      await waitFor("document.querySelector('#mod-posts-list')?.textContent.includes('読み込み中')");
      await selectModThread(2);
      await waitFor("document.querySelector('#mod-posts-list')?.textContent.includes('スレッド2固有のレース確認投稿B')");
      await evaluate("window.__releaseAdminRaceA()");
      await delay(80);
    } finally {
      await evaluate("if (window.__adminRaceOrigFetch) { window.fetch = window.__adminRaceOrigFetch; delete window.__adminRaceOrigFetch; delete window.__releaseAdminRaceA; }");
    }

    assert.equal(await evaluate("document.querySelector('#mod-thread-select').value"), '2');
    const raceFinalText = await evaluate("document.querySelector('#mod-posts-list').textContent");
    assert.equal(raceFinalText.includes('スレッド2固有のレース確認投稿B'), true);
    assert.equal(raceFinalText.includes('スレッド1固有のレース確認投稿A'), false);
    assert.equal(await evaluate(`Boolean(document.querySelector('[data-action="hide-post"][data-post-id="${racePostA.id}"]'))`), false);

    // 確認モーダル(#editor hide-post)経由で racePostB を非表示化 ＋ 表示状態フィルタ確認
    await click(`[data-action="hide-post"][data-post-id="${racePostB.id}"]`);
    await waitFor("document.querySelector('#editor').open === true && document.querySelector('#dialog-title')?.textContent.includes('非表示')");
    await evaluate("document.querySelector('#editor-form').requestSubmit()");
    await waitFor(`document.querySelector('#editor').open === false && document.querySelector('[data-action="hide-post"][data-post-id="${racePostB.id}"]')?.disabled === true`);
    assert.equal(db.getThreadDetail(2).posts.find((p) => p.id === racePostB.id).is_deleted, 1);
    assert.equal(db.getThreadDetail(1).posts.find((p) => p.id === racePostA.id).is_deleted, 0);

    await evaluate(`(() => { const f = document.querySelector('#post-filter'); f.value = 'visible'; f.dispatchEvent(new Event('change', { bubbles: true })); })()`);
    await waitFor("document.querySelector('#mod-posts-list').textContent.includes('スレッド2固有のレース確認投稿B') === false");
    await evaluate(`(() => { const f = document.querySelector('#post-filter'); f.value = 'hidden'; f.dispatchEvent(new Event('change', { bubbles: true })); })()`);
    await waitFor("document.querySelector('#mod-posts-list').textContent.includes('この投稿は削除されました')");
    await evaluate(`(() => { const f = document.querySelector('#post-filter'); f.value = 'all'; f.dispatchEvent(new Event('change', { bubbles: true })); })()`);

    // 6b. Thread 1 を対象に戻しカテゴリタブへ移動後、キーボード ArrowRight で投稿管理へ切替 → 投稿ピン＆論理削除
    await selectModThread(1);
    await waitFor("document.querySelector('#mod-posts-list')?.textContent.includes('スレッド1固有のレース確認投稿A')");
    await click('#nav-btn-structure');
    const disposablePost = db.createPost({
      threadId: 1,
      authorName: 'モデ確認用',
      visitorId: 'e2e_mod',
      content: '管理画面から非表示にする投稿E2E',
    });
    await evaluate("document.querySelector('#nav-btn-structure').focus()");
    await pressKey('ArrowRight', 'ArrowRight', 39);
    await waitFor("document.querySelector('#nav-btn-posts').getAttribute('aria-selected') === 'true' && document.querySelector('#mod-posts-list')?.textContent.includes('管理画面から非表示にする投稿E2E')");

    await click(`[data-action="toggle-pin-post"][data-post-id="${disposablePost.id}"]`);
    await waitFor(`document.querySelector('[data-action="toggle-pin-post"][data-post-id="${disposablePost.id}"]')?.textContent.includes('解除')`);
    assert.equal(db.getThreadDetail(1).posts.find((p) => p.id === disposablePost.id).is_pinned, 1);

    await click(`[data-action="hide-post"][data-post-id="${disposablePost.id}"]`);
    await waitFor("document.querySelector('#editor').open === true");
    await evaluate("document.querySelector('#editor-form').requestSubmit()");
    await waitFor(`document.querySelector('#editor').open === false && document.querySelector('[data-action="hide-post"][data-post-id="${disposablePost.id}"]')?.disabled === true`);
    assert.equal(db.getThreadDetail(1).posts.find((p) => p.id === disposablePost.id).is_deleted, 1);

    // 7. キーボード矢印で会員一覧＆監査ログページへ移動（フォーカス維持・秘密非表示・操作履歴反映）
    await evaluate("document.querySelector('#nav-btn-posts').focus()");
    await pressKey('ArrowRight', 'ArrowRight', 39);
    await waitFor("document.querySelector('#nav-btn-members').getAttribute('aria-selected') === 'true' && document.querySelector('#users-table-body')?.textContent.includes('race_reg_user')");
    assert.equal(await evaluate("document.activeElement?.id"), 'nav-btn-members');
    assert.equal(await evaluate("document.body.textContent.includes('scrypt$')"), false);

    await pressKey('ArrowRight', 'ArrowRight', 39);
    await waitFor("document.querySelector('#nav-btn-audit').getAttribute('aria-selected') === 'true' && document.querySelector('#audit-list')?.textContent.includes('thread_purge')");
    assert.equal(await evaluate("document.activeElement?.id"), 'nav-btn-audit');
    const auditBodyText = await evaluate("document.querySelector('#audit-list').textContent");
    assert.ok(auditBodyText.includes('category_create'));
    assert.ok(auditBodyText.includes('post_soft_delete'));
  });

  await t.test('昇格前レビュー回帰(F1/F2): 物理削除の世代識別・プレビュー順序保護・フォーム二重送信抑止とエラー後再送', async () => {
    const setField = async (selector, value) => {
      await evaluate(
        `document.querySelector(${JSON.stringify(selector)}).value = ${JSON.stringify(value)};` +
          `document.querySelector(${JSON.stringify(selector)}).dispatchEvent(new Event('input', { bubbles: true }));`
      );
    };
    const pressKey = async (key, code, keyCode) => {
      const keyParams = {
        key,
        code,
        windowsVirtualKeyCode: keyCode,
        nativeVirtualKeyCode: keyCode,
      };
      if (key === 'Enter') {
        keyParams.text = '\r';
        keyParams.unmodifiedText = '\r';
      }
      await send('Input.dispatchKeyEvent', {
        type: 'keyDown',
        ...keyParams,
      });
      await send('Input.dispatchKeyEvent', {
        type: 'keyUp',
        ...keyParams,
      });
    };

    const catF = db.createCategory({ name: 'F1F2回帰カテゴリ' });
    const thA = db.createThread({ categoryId: catF.id, title: '削除対象A' });
    const thB = db.createThread({ categoryId: catF.id, title: '削除対象B' });
    db.createPost({
      threadId: thA.id,
      authorName: 'F1確認者',
      visitorId: 'f1_check',
      content: '削除対象Aの1件目投稿',
    });

    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await send('Page.navigate', { url: url + 'admin.html' });
    await waitFor("!document.querySelector('#admin-workspace')?.hidden");
    const catExpanded = await evaluate(`document.querySelector('#cat-${catF.id}')?.hidden === false`);
    if (!catExpanded) {
      await click(`[data-action="expand"][data-category-id="${catF.id}"]`);
      await waitFor(`document.querySelector('#cat-${catF.id}')?.hidden === false`);
    }

    try {
      // F1-a: プレビュー取得の逆転（Aを保留しAbort無視 → Bを開いて表示 → A遅延完了してもBが壊れないこと）
      await evaluate(`(() => {
        window.__f1OrigFetch = window.fetch;
        let releasePreviewA = null;
        const previewAPromise = new Promise((resolve) => { releasePreviewA = resolve; });
        window.__releasePreviewA = () => releasePreviewA();
        window.fetch = (input, init) => {
          const u = String(input);
          if (u.includes('/api/admin/threads/${thA.id}/delete-preview')) {
            return window.__f1OrigFetch(input, { ...init, signal: undefined }).then(async (resp) => {
              await previewAPromise;
              return resp;
            });
          }
          return window.__f1OrigFetch(input, init);
        };
      })()`);
      await click(`[data-action="purge-thread"][data-thread-id="${thA.id}"]`);
      await delay(20);
      await click(`[data-action="purge-thread"][data-thread-id="${thB.id}"]`);
      await waitFor("document.querySelector('#purge-thread-dialog').open === true && document.querySelector('#purge-target-title')?.textContent.includes('削除対象B')");
      assert.ok((await evaluate("document.querySelector('#purge-target-count').textContent")).includes('0 件'));
      await evaluate('window.__releasePreviewA()');
      await delay(80);
      assert.equal(await evaluate("document.querySelector('#purge-thread-dialog').open"), true);
      assert.ok((await evaluate("document.querySelector('#purge-target-title').textContent")).includes('削除対象B'));
      assert.ok((await evaluate("document.querySelector('#purge-target-count').textContent")).includes('0 件'));
      await pressKey('Escape', 'Escape', 27);
      await waitFor("document.querySelector('#purge-thread-dialog').open === false");
      await evaluate('window.fetch = window.__f1OrigFetch; delete window.__releasePreviewA;');

      // F1-d: 削除プレビュー取得中に編集ダイアログ(#editor)を開いて入力した後にプレビューが遅延到着しても、#purge-thread-dialogが開かず編集画面・フォーカスが維持されること
      await evaluate(`(() => {
        let releasePreviewOverlap = null;
        const overlapPromise = new Promise((resolve) => { releasePreviewOverlap = resolve; });
        window.__releasePreviewOverlap = () => releasePreviewOverlap();
        window.fetch = (input, init) => {
          const u = String(input);
          if (u.includes('/api/admin/threads/${thA.id}/delete-preview')) {
            return window.__f1OrigFetch(input, { ...init, signal: undefined }).then(async (resp) => {
              await overlapPromise;
              return resp;
            });
          }
          return window.__f1OrigFetch(input, init);
        };
      })()`);
      await click(`[data-action="purge-thread"][data-thread-id="${thA.id}"]`);
      await delay(20);
      await click('#open-new-thread-btn');
      await waitFor("document.querySelector('#editor').open === true && Boolean(document.querySelector('#dialog-thread-title'))");
      await evaluate("document.querySelector('#dialog-thread-title').focus()");
      await setField('#dialog-thread-title', '編集中タイトル維持確認');
      await evaluate('window.__releasePreviewOverlap()');
      await delay(80);
      const editorAfterDelayedPreview = await evaluate(`({
        purgeOpen: document.querySelector('#purge-thread-dialog').open,
        editorOpen: document.querySelector('#editor').open,
        titleVal: document.querySelector('#dialog-thread-title').value,
        activeId: document.activeElement?.id,
      })`);
      assert.equal(editorAfterDelayedPreview.purgeOpen, false);
      assert.equal(editorAfterDelayedPreview.editorOpen, true);
      assert.equal(editorAfterDelayedPreview.titleVal, '編集中タイトル維持確認');
      assert.equal(editorAfterDelayedPreview.activeId, 'dialog-thread-title');
      await pressKey('Escape', 'Escape', 27);
      await waitFor("document.querySelector('#editor').open === false");
      await evaluate('window.fetch = window.__f1OrigFetch; delete window.__releasePreviewOverlap;');

      // F1-b: Aの削除送信中 → Escで閉じてB(0件)を開く → Aへ409応答が返ってもBの対象/件数/入力/エラー欄が一切汚染されないこと
      await evaluate(`(() => {
        let releaseA409 = null;
        window.__releaseA409 = () => releaseA409?.();
        window.fetch = (input, init) => {
          const u = String(input);
          const m = (init?.method || 'GET').toUpperCase();
          if (m === 'DELETE' && u.endsWith('/api/admin/threads/${thA.id}')) {
            return new Promise((resolve) => {
              releaseA409 = () => resolve(new Response(JSON.stringify({
                error: '削除前確認以降に投稿数が変化しました (1 -> 7 件)。',
                code: 'THREAD_POST_COUNT_CHANGED',
                details: { actualPostsCount: 7 },
              }), { status: 409, headers: { 'Content-Type': 'application/json' } }));
            });
          }
          return window.__f1OrigFetch(input, init);
        };
      })()`);
      await click(`[data-action="purge-thread"][data-thread-id="${thA.id}"]`);
      await waitFor("document.querySelector('#purge-thread-dialog').open === true && document.querySelector('#purge-target-title')?.textContent.includes('削除対象A')");
      await setField('#purge-confirm-input', '削除対象A');
      await evaluate("document.querySelector('#purge-thread-form').requestSubmit()");
      assert.equal(await evaluate("document.querySelector('#purge-confirm-btn').disabled"), true);
      await pressKey('Escape', 'Escape', 27);
      await waitFor("document.querySelector('#purge-thread-dialog').open === false");
      await click(`[data-action="purge-thread"][data-thread-id="${thB.id}"]`);
      await waitFor("document.querySelector('#purge-thread-dialog').open === true && document.querySelector('#purge-target-title')?.textContent.includes('削除対象B')");
      await setField('#purge-confirm-input', 'B確認入力中');
      await evaluate('window.__releaseA409()');
      await delay(80);
      const bAfter409 = await evaluate(`({
        open: document.querySelector('#purge-thread-dialog').open,
        title: document.querySelector('#purge-target-title').textContent,
        count: document.querySelector('#purge-target-count').textContent,
        inputVal: document.querySelector('#purge-confirm-input').value,
        errText: document.querySelector('#purge-dialog-error').textContent,
        btnDisabled: document.querySelector('#purge-confirm-btn').disabled,
      })`);
      assert.equal(bAfter409.open, true);
      assert.ok(bAfter409.title.includes('削除対象B'), JSON.stringify(bAfter409));
      assert.ok(bAfter409.count.includes('0 件'), JSON.stringify(bAfter409));
      assert.equal(bAfter409.inputVal, 'B確認入力中');
      assert.equal(bAfter409.errText, '');
      assert.equal(bAfter409.btnDisabled, false);
      await pressKey('Escape', 'Escape', 27);
      await waitFor("document.querySelector('#purge-thread-dialog').open === false");
      await evaluate('window.fetch = window.__f1OrigFetch; delete window.__releaseA409;');

      // F1-c: Aの削除送信中 → Escで閉じてBを開く → Aへ実200削除成功が返ってもBを閉じず保持したままB自体の削除は通常どおり完了すること
      await evaluate(`(() => {
        let releaseA200 = null;
        const a200Promise = new Promise((resolve) => { releaseA200 = resolve; });
        window.__releaseA200 = () => releaseA200();
        window.fetch = (input, init) => {
          const u = String(input);
          const m = (init?.method || 'GET').toUpperCase();
          if (m === 'DELETE' && u.endsWith('/api/admin/threads/${thA.id}')) {
            return window.__f1OrigFetch(input, init).then(async (resp) => {
              await a200Promise;
              return resp;
            });
          }
          return window.__f1OrigFetch(input, init);
        };
      })()`);
      await click(`[data-action="purge-thread"][data-thread-id="${thA.id}"]`);
      await waitFor("document.querySelector('#purge-thread-dialog').open === true && document.querySelector('#purge-target-title')?.textContent.includes('削除対象A')");
      await setField('#purge-confirm-input', '削除対象A');
      await evaluate("document.querySelector('#purge-thread-form').requestSubmit()");
      assert.equal(await evaluate("document.querySelector('#purge-confirm-btn').disabled"), true);
      await pressKey('Escape', 'Escape', 27);
      await waitFor("document.querySelector('#purge-thread-dialog').open === false");
      await click(`[data-action="purge-thread"][data-thread-id="${thB.id}"]`);
      await waitFor("document.querySelector('#purge-thread-dialog').open === true && document.querySelector('#purge-target-title')?.textContent.includes('削除対象B')");
      await setField('#purge-confirm-input', '削除対象B');
      await evaluate('window.__releaseA200()');
      await delay(120);
      const bAfter200 = await evaluate(`({
        open: document.querySelector('#purge-thread-dialog').open,
        title: document.querySelector('#purge-target-title').textContent,
        count: document.querySelector('#purge-target-count').textContent,
        inputVal: document.querySelector('#purge-confirm-input').value,
        btnDisabled: document.querySelector('#purge-confirm-btn').disabled,
      })`);
      assert.equal(bAfter200.open, true);
      assert.ok(bAfter200.title.includes('削除対象B'));
      assert.ok(bAfter200.count.includes('0 件'));
      assert.equal(bAfter200.inputVal, '削除対象B');
      assert.equal(bAfter200.btnDisabled, false);
      assert.equal(db.getThreadDetail(thA.id), null);
      assert.ok(db.getThreadDetail(thB.id));
      // 開いたままのBをそのまま正常削除できること
      await evaluate("document.querySelector('#purge-thread-form').requestSubmit()");
      await waitFor("document.querySelector('#purge-thread-dialog').open === false");
      assert.equal(db.getThreadDetail(thB.id), null);
      await evaluate('window.fetch = window.__f1OrigFetch; delete window.__releaseA200;');

      // F2-a: スレッド作成フォーム保存ボタン連打・連続requestSubmitでもHTTP送信・DB行・監査行が各1件だけ作成されること
      await evaluate(`(() => {
        window.__f2PostCount = 0;
        let curGate = null;
        const resetGate = () => {
          let r = null;
          const p = new Promise((resolve) => { r = resolve; });
          curGate = { p, r };
        };
        resetGate();
        window.__resetCreateGate = resetGate;
        window.__releaseCreateThread = () => curGate.r();
        window.fetch = (input, init) => {
          const u = String(input);
          const m = (init?.method || 'GET').toUpperCase();
          if (m === 'POST' && u.endsWith('/api/admin/threads')) {
            window.__f2PostCount += 1;
            const g = curGate;
            return window.__f1OrigFetch(input, init).then(async (resp) => {
              await g.p;
              return resp;
            });
          }
          return window.__f1OrigFetch(input, init);
        };
      })()`);
      await click('#open-new-thread-btn');
      await waitFor("document.querySelector('#editor').open === true && Boolean(document.querySelector('#dialog-thread-title'))");
      await evaluate(`document.querySelector('#dialog-thread-cat').value = ${JSON.stringify(String(catF.id))}`);
      await setField('#dialog-thread-title', 'F2連打検証スレ');
      const flightClickState = await evaluate(`(() => {
        const btn = document.querySelector('#dialog-submit');
        const form = document.querySelector('#editor-form');
        btn.click();
        btn.click();
        form.requestSubmit();
        return { disabled: btn.disabled, postCount: window.__f2PostCount };
      })()`);
      assert.equal(flightClickState.disabled, true);
      assert.equal(flightClickState.postCount, 1);
      await evaluate('window.__releaseCreateThread()');
      await waitFor("document.querySelector('#editor').open === false");
      assert.equal(await evaluate('window.__f2PostCount'), 1);
      assert.equal(
        db.listCategoriesWithThreads().find((c) => c.id === catF.id).threads.filter((th) => th.title === 'F2連打検証スレ').length,
        1
      );
      assert.equal(
        db.listAdminAuditLogs({ limit: 50 }).logs.filter((l) => l.action === 'thread_create' && l.detail?.title === 'F2連打検証スレ').length,
        1
      );

      // F2-b: タイトル入力欄でのEnter連続送信でも1件のみ作成されること
      await evaluate('window.__f2PostCount = 0; window.__resetCreateGate();');
      await click('#open-new-thread-btn');
      await waitFor("document.querySelector('#editor').open === true && Boolean(document.querySelector('#dialog-thread-title'))");
      await evaluate(`document.querySelector('#dialog-thread-cat').value = ${JSON.stringify(String(catF.id))}`);
      await setField('#dialog-thread-title', 'F2Enter連打スレ');
      await evaluate("document.querySelector('#dialog-thread-title').focus()");
      await pressKey('Enter', 'Enter', 13);
      await pressKey('Enter', 'Enter', 13);
      assert.equal(await evaluate("document.querySelector('#dialog-submit').disabled"), true);
      assert.equal(await evaluate('window.__f2PostCount'), 1);
      await evaluate('window.__releaseCreateThread()');
      await waitFor("document.querySelector('#editor').open === false");
      assert.equal(await evaluate('window.__f2PostCount'), 1);
      assert.equal(
        db.listCategoriesWithThreads().find((c) => c.id === catF.id).threads.filter((th) => th.title === 'F2Enter連打スレ').length,
        1
      );
      assert.equal(
        db.listAdminAuditLogs({ limit: 50 }).logs.filter((l) => l.action === 'thread_create' && l.detail?.title === 'F2Enter連打スレ').length,
        1
      );

      // F2-c: サーバー側バリデーションエラー時はボタンが再有効化され、修正後に再送・保存できること
      await evaluate('window.fetch = window.__f1OrigFetch;');
      await click('#open-new-thread-btn');
      await waitFor("document.querySelector('#editor').open === true && Boolean(document.querySelector('#dialog-thread-title'))");
      await evaluate(`document.querySelector('#dialog-thread-cat').value = ${JSON.stringify(String(catF.id))}`);
      await setField('#dialog-thread-title', '   ');
      await evaluate("document.querySelector('#editor-form').requestSubmit()");
      await waitFor("document.querySelector('#dialog-error')?.textContent.trim().length > 0");
      assert.equal(await evaluate("document.querySelector('#editor').open"), true);
      assert.equal(await evaluate("document.querySelector('#dialog-submit').disabled"), false);
      assert.equal(await evaluate("document.querySelector('#dialog-submit').textContent"), '保存');

      await setField('#dialog-thread-title', 'F2エラー復帰スレ');
      await evaluate("document.querySelector('#editor-form').requestSubmit()");
      await waitFor("document.querySelector('#editor').open === false");
      assert.equal(
        db.listCategoriesWithThreads().find((c) => c.id === catF.id).threads.filter((th) => th.title === 'F2エラー復帰スレ').length,
        1
      );
      assert.equal(
        db.listAdminAuditLogs({ limit: 50 }).logs.filter((l) => l.action === 'thread_create' && l.detail?.title === 'F2エラー復帰スレ').length,
        1
      );

      // F2-d: 保存応答待ちに Esc で閉じ → 開き直して再送しても二重作成されないこと（成功後に開き直した画面は維持＋再入力可能）
      await evaluate(`(() => {
        window.__f2PostCount = 0;
        let releaseCreateReopen = null;
        const reopenPromise = new Promise((resolve) => { releaseCreateReopen = resolve; });
        window.__releaseCreateReopen = () => releaseCreateReopen();
        window.fetch = (input, init) => {
          const u = String(input);
          const m = (init?.method || 'GET').toUpperCase();
          if (m === 'POST' && u.endsWith('/api/admin/threads')) {
            window.__f2PostCount += 1;
            return window.__f1OrigFetch(input, init).then(async (resp) => {
              await reopenPromise;
              return resp;
            });
          }
          return window.__f1OrigFetch(input, init);
        };
      })()`);
      await click('#open-new-thread-btn');
      await waitFor("document.querySelector('#editor').open === true && Boolean(document.querySelector('#dialog-thread-title'))");
      await evaluate(`document.querySelector('#dialog-thread-cat').value = ${JSON.stringify(String(catF.id))}`);
      await setField('#dialog-thread-title', 'F2開き直し重複検証スレ');
      await click('#dialog-submit');
      assert.equal(await evaluate('window.__f2PostCount'), 1);
      await pressKey('Escape', 'Escape', 27);
      await waitFor("document.querySelector('#editor').open === false");

      await click('#open-new-thread-btn');
      await waitFor("document.querySelector('#editor').open === true && Boolean(document.querySelector('#dialog-thread-title'))");
      assert.equal(await evaluate("document.querySelector('#dialog-submit').disabled"), true);
      assert.ok((await evaluate("document.querySelector('#dialog-error').textContent")).includes('処理中'));
      await evaluate(`document.querySelector('#dialog-thread-cat').value = ${JSON.stringify(String(catF.id))}`);
      await setField('#dialog-thread-title', 'F2開き直し重複検証スレ');
      await evaluate(`(() => {
        const btn = document.querySelector('#dialog-submit');
        const form = document.querySelector('#editor-form');
        btn.click();
        form.requestSubmit();
      })()`);
      await evaluate("document.querySelector('#dialog-thread-title').focus()");
      await pressKey('Enter', 'Enter', 13);
      assert.equal(await evaluate('window.__f2PostCount'), 1);

      await evaluate('window.__releaseCreateReopen()');
      await waitFor("document.querySelector('#dialog-submit').disabled === false");
      await delay(80);
      assert.equal(await evaluate("document.querySelector('#editor').open"), true);
      assert.equal(await evaluate("document.querySelector('#dialog-error').textContent"), '');
      assert.equal(await evaluate('window.__f2PostCount'), 1);
      assert.equal(
        db.listCategoriesWithThreads().find((c) => c.id === catF.id).threads.filter((th) => th.title === 'F2開き直し重複検証スレ').length,
        1
      );
      assert.equal(
        db.listAdminAuditLogs({ limit: 50 }).logs.filter((l) => l.action === 'thread_create' && l.detail?.title === 'F2開き直し重複検証スレ').length,
        1
      );
      await pressKey('Escape', 'Escape', 27);
      await waitFor("document.querySelector('#editor').open === false");

      // F2-e: 保存応答待ちに Esc で閉じ → 開き直したあと1件目が失敗 → ロック解除されエラー表示後に再送成功できること
      await evaluate(`(() => {
        window.__f2PostCount = 0;
        let releaseFail500 = null;
        window.__releaseCreateFail500 = () => releaseFail500?.();
        window.fetch = (input, init) => {
          const u = String(input);
          const m = (init?.method || 'GET').toUpperCase();
          if (m === 'POST' && u.endsWith('/api/admin/threads')) {
            window.__f2PostCount += 1;
            if (window.__f2PostCount === 1) {
              return new Promise((resolve) => {
                releaseFail500 = () => resolve(new Response(JSON.stringify({ error: '一時障害テスト' }), {
                  status: 500,
                  headers: { 'Content-Type': 'application/json' },
                }));
              });
            }
          }
          return window.__f1OrigFetch(input, init);
        };
      })()`);
      await click('#open-new-thread-btn');
      await waitFor("document.querySelector('#editor').open === true && Boolean(document.querySelector('#dialog-thread-title'))");
      await evaluate(`document.querySelector('#dialog-thread-cat').value = ${JSON.stringify(String(catF.id))}`);
      await setField('#dialog-thread-title', 'F2開き直し失敗後再送スレ');
      await click('#dialog-submit');
      await pressKey('Escape', 'Escape', 27);
      await waitFor("document.querySelector('#editor').open === false");

      await click('#open-new-thread-btn');
      await waitFor("document.querySelector('#editor').open === true && Boolean(document.querySelector('#dialog-thread-title'))");
      assert.equal(await evaluate("document.querySelector('#dialog-submit').disabled"), true);
      await evaluate(`document.querySelector('#dialog-thread-cat').value = ${JSON.stringify(String(catF.id))}`);
      await setField('#dialog-thread-title', 'F2開き直し失敗後再送スレ');
      await evaluate('window.__releaseCreateFail500()');
      await waitFor("document.querySelector('#dialog-submit').disabled === false && document.querySelector('#dialog-error')?.textContent.includes('一時障害テスト')");

      await evaluate("document.querySelector('#editor-form').requestSubmit()");
      await waitFor("document.querySelector('#editor').open === false");
      assert.equal(await evaluate('window.__f2PostCount'), 2);
      assert.equal(
        db.listCategoriesWithThreads().find((c) => c.id === catF.id).threads.filter((th) => th.title === 'F2開き直し失敗後再送スレ').length,
        1
      );
      assert.equal(
        db.listAdminAuditLogs({ limit: 50 }).logs.filter((l) => l.action === 'thread_create' && l.detail?.title === 'F2開き直し失敗後再送スレ').length,
        1
      );

      // F2-f: Codex再現経路 — 保存A成功後の一覧更新を保留 → 保存B送信→Esc→開き直し → Aの一覧更新失敗が起きてもBのロック/文言を壊さず重複作成を阻止すること
      await evaluate(`(() => {
        window.__f2PostACount = 0;
        window.__f2PostBCount = 0;
        window.__overviewHeld = false;
        let failOverviewA = null;
        const overviewGatePromise = new Promise((_, reject) => {
          failOverviewA = () => reject(new Error('ネットワーク一時断テスト'));
        });
        overviewGatePromise.catch(() => {});
        let releaseCreateB = null;
        const createBPromise = new Promise((resolve) => { releaseCreateB = resolve; });
        window.__failOverviewA = () => failOverviewA();
        window.__releaseCreateB = () => releaseCreateB();
        window.__allowOverviewNormal = false;
        window.fetch = (input, init) => {
          const u = String(input);
          const m = (init?.method || 'GET').toUpperCase();
          if (m === 'POST' && u.endsWith('/api/admin/threads')) {
            if (window.__f2PostACount === 0) {
              window.__f2PostACount += 1;
              return window.__f1OrigFetch(input, init);
            }
            window.__f2PostBCount += 1;
            return window.__f1OrigFetch(input, init).then(async (resp) => {
              await createBPromise;
              return resp;
            });
          }
          if (m === 'GET' && u.endsWith('/api/admin/overview') && !window.__allowOverviewNormal && window.__f2PostACount >= 1 && !window.__overviewHeld) {
            window.__overviewHeld = true;
            return overviewGatePromise;
          }
          return window.__f1OrigFetch(input, init);
        };
      })()`);
      await click('#open-new-thread-btn');
      await waitFor("document.querySelector('#editor').open === true && Boolean(document.querySelector('#dialog-thread-title'))");
      await evaluate(`document.querySelector('#dialog-thread-cat').value = ${JSON.stringify(String(catF.id))}`);
      await setField('#dialog-thread-title', 'F2一覧更新失敗検証A');
      await click('#dialog-submit');
      await waitFor("document.querySelector('#editor').open === false && window.__overviewHeld === true");

      await click('#open-new-thread-btn');
      await waitFor("document.querySelector('#editor').open === true && Boolean(document.querySelector('#dialog-thread-title'))");
      await evaluate(`document.querySelector('#dialog-thread-cat').value = ${JSON.stringify(String(catF.id))}`);
      await setField('#dialog-thread-title', 'F2一覧更新失敗検証B');
      await click('#dialog-submit');
      assert.equal(await evaluate('window.__f2PostBCount'), 1);
      await pressKey('Escape', 'Escape', 27);
      await waitFor("document.querySelector('#editor').open === false");

      await click('#open-new-thread-btn');
      await waitFor("document.querySelector('#editor').open === true && Boolean(document.querySelector('#dialog-thread-title'))");
      assert.equal(await evaluate("document.querySelector('#dialog-submit').disabled"), true);
      await evaluate(`document.querySelector('#dialog-thread-cat').value = ${JSON.stringify(String(catF.id))}`);
      await setField('#dialog-thread-title', 'F2一覧更新失敗検証B');

      // Aの一覧更新失敗を発生させる → Bのロックと処理中表示が維持され、再送できないこと
      await evaluate('window.__failOverviewA()');
      await waitFor("document.querySelector('#admin-error-banner')?.hidden === false");
      const bAfterAError = await evaluate(`({
        editorOpen: document.querySelector('#editor').open,
        submitDisabled: document.querySelector('#dialog-submit').disabled,
        dialogErr: document.querySelector('#dialog-error').textContent,
        bannerText: document.querySelector('#admin-error-banner').textContent,
      })`);
      assert.equal(bAfterAError.editorOpen, true);
      assert.equal(bAfterAError.submitDisabled, true);
      assert.ok(bAfterAError.dialogErr.includes('前回の送信を処理中です'), JSON.stringify(bAfterAError));
      assert.ok(bAfterAError.bannerText.includes('再読込'), JSON.stringify(bAfterAError));

      await evaluate(`(() => {
        document.querySelector('#dialog-submit').click();
        document.querySelector('#editor-form').requestSubmit();
      })()`);
      await evaluate("document.querySelector('#dialog-thread-title').focus()");
      await pressKey('Enter', 'Enter', 13);
      assert.equal(await evaluate('window.__f2PostBCount'), 1);

      await evaluate('window.__allowOverviewNormal = true; window.__releaseCreateB();');
      await waitFor("document.querySelector('#dialog-submit').disabled === false");
      await delay(80);
      assert.equal(await evaluate('window.__f2PostBCount'), 1);
      assert.equal(
        db.listCategoriesWithThreads().find((c) => c.id === catF.id).threads.filter((th) => th.title === 'F2一覧更新失敗検証A').length,
        1
      );
      assert.equal(
        db.listCategoriesWithThreads().find((c) => c.id === catF.id).threads.filter((th) => th.title === 'F2一覧更新失敗検証B').length,
        1
      );
      assert.equal(
        db.listAdminAuditLogs({ limit: 50 }).logs.filter((l) => l.action === 'thread_create' && l.detail?.title === 'F2一覧更新失敗検証B').length,
        1
      );
      await pressKey('Escape', 'Escape', 27);
      await waitFor("document.querySelector('#editor').open === false");

      // F2-g: 単体保存後に一覧更新だけ失敗したとき、保存完了と再読込案内が出て「再読込」ボタンで復帰できること
      await evaluate(`(() => {
        let failedOnce = false;
        window.fetch = (input, init) => {
          const u = String(input);
          const m = (init?.method || 'GET').toUpperCase();
          if (m === 'GET' && u.endsWith('/api/admin/overview') && !failedOnce) {
            failedOnce = true;
            return Promise.resolve(new Response(JSON.stringify({ error: '一覧一時障害テスト' }), {
              status: 503,
              headers: { 'Content-Type': 'application/json' },
            }));
          }
          return window.__f1OrigFetch(input, init);
        };
      })()`);
      await click('#open-new-thread-btn');
      await waitFor("document.querySelector('#editor').open === true && Boolean(document.querySelector('#dialog-thread-title'))");
      await evaluate(`document.querySelector('#dialog-thread-cat').value = ${JSON.stringify(String(catF.id))}`);
      await setField('#dialog-thread-title', 'F2再読込案内検証スレ');
      await click('#dialog-submit');
      await waitFor("document.querySelector('#editor').open === false && document.querySelector('#admin-error-banner')?.hidden === false");
      const reloadNotice = await evaluate("document.querySelector('#admin-error-banner').textContent");
      assert.ok(reloadNotice.includes('再読込') && reloadNotice.includes('一覧一時障害テスト'), reloadNotice);
      assert.equal(
        db.listCategoriesWithThreads().find((c) => c.id === catF.id).threads.filter((th) => th.title === 'F2再読込案内検証スレ').length,
        1
      );
      await evaluate('window.fetch = window.__f1OrigFetch;');
      await click('#admin-reload-all');
      await waitFor("document.querySelector('#admin-error-banner').hidden === true && document.querySelector('#structure-list')?.textContent.includes('F2再読込案内検証スレ')");
    } finally {
      await evaluate(`
        if (window.__f1OrigFetch) { window.fetch = window.__f1OrigFetch; }
        delete window.__f1OrigFetch;
        delete window.__releasePreviewA;
        delete window.__releasePreviewOverlap;
        delete window.__releaseA409;
        delete window.__releaseA200;
        delete window.__resetCreateGate;
        delete window.__releaseCreateThread;
        delete window.__releaseCreateReopen;
        delete window.__releaseCreateFail500;
        delete window.__failOverviewA;
        delete window.__releaseCreateB;
        delete window.__allowOverviewNormal;
        delete window.__overviewHeld;
        delete window.__f2PostCount;
        delete window.__f2PostACount;
        delete window.__f2PostBCount;
      `).catch(() => {});
      const cleanupCat = db.listCategoriesWithThreads().find((c) => c.id === catF.id);
      if (cleanupCat) {
        for (const th of cleanupCat.threads) {
          db.purgeThread(th.id, {
            confirmTitle: th.title,
            expectedPostCount: th.post_count ?? 0,
            audit: { actorType: 'cli', actorUsername: 'test-cleanup' },
          });
        }
        db.deleteCategory(catF.id, {
          audit: { actorType: 'cli', actorUsername: 'test-cleanup' },
        });
      }
    }
  });

  await t.test('v1.2 ロール・権限管理(Browser E2E): ロール変更・最後の管理者409・強制ログアウト・権限設定・一般画面投稿制限・320px', async () => {
    const setField = async (selector, value) => {
      await evaluate(
        `document.querySelector(${JSON.stringify(selector)}).value = ${JSON.stringify(value)};` +
          `document.querySelector(${JSON.stringify(selector)}).dispatchEvent(new Event('input', { bubbles: true }));`
      );
    };
    const originUrl = url.replace(/\/board\/$/, '');

    // 一般会員テストユーザーを作成（登録時セッション1件あり）
    const regMemberRes = await fetch(`${originUrl}/board/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: originUrl },
      body: JSON.stringify({ username: 'v12_e2e_member', password: 'v12-member-pass-123' }),
    });
    assert.equal(regMemberRes.status, 201);
    const v12Member = (await regMemberRes.json()).user;
    const soleAdmin = db.getUserForAuthByUsername('race_reg_user');
    assert.ok(soleAdmin);

    try {
      await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
      await send('Page.navigate', { url: url + 'admin.html' });
      await waitFor("!document.querySelector('#admin-workspace')?.hidden");
      assert.equal(await evaluate("document.querySelectorAll('#navigation .nav-btn').length"), 5);

      await click('#nav-btn-members');
      await waitFor(
        "document.querySelector('#nav-btn-members')?.getAttribute('aria-selected') === 'true' && Boolean(document.querySelector('#save-perms-guest-btn')) && document.querySelector('#users-table-body')?.textContent.includes('v12_e2e_member')"
      );

      // 320px 狭幅でも会員タブ（ユーザー一覧・ロール別権限の両サブタブ）が横はみ出ししないこと
      await send('Emulation.setDeviceMetricsOverride', { width: 320, height: 800, deviceScaleFactor: 1, mobile: true });
      const membersNarrow = await evaluate('({ clientW: document.documentElement.clientWidth, scrollW: document.documentElement.scrollWidth })');
      assert.ok(membersNarrow.scrollW <= membersNarrow.clientW, JSON.stringify(membersNarrow));

      // v1.3.1 サブタブ構造・非色インジケータ・全5テーマコントラスト・キーボード移動（Arrow/Home/End）・未保存編集保持を検証
      const subtabMeta = await evaluate(`(() => {
        const list = document.querySelector('.members-subtabs');
        const tabUsers = document.querySelector('#members-tab-users');
        const tabPerms = document.querySelector('#members-tab-permissions');
        const panelUsers = document.querySelector('#members-panel-users');
        const panelPerms = document.querySelector('#permissions-panel');
        return {
          listRole: list?.getAttribute('role'),
          uRole: tabUsers?.getAttribute('role'),
          pRole: tabPerms?.getAttribute('role'),
          uSelected: tabUsers?.getAttribute('aria-selected'),
          pSelected: tabPerms?.getAttribute('aria-selected'),
          uControls: tabUsers?.getAttribute('aria-controls'),
          pControls: tabPerms?.getAttribute('aria-controls'),
          uPanelRole: panelUsers?.getAttribute('role'),
          pPanelRole: panelPerms?.getAttribute('role'),
          uHidden: panelUsers?.hidden,
          pHidden: panelPerms?.hidden,
          selectedBorderBottom: getComputedStyle(tabUsers).borderBottomWidth,
        };
      })()`);
      assert.deepEqual(subtabMeta, {
        listRole: 'tablist',
        uRole: 'tab',
        pRole: 'tab',
        uSelected: 'true',
        pSelected: 'false',
        uControls: 'members-panel-users',
        pControls: 'permissions-panel',
        uPanelRole: 'tabpanel',
        pPanelRole: 'tabpanel',
        uHidden: false,
        pHidden: true,
        selectedBorderBottom: '3px',
      });

      const subtabContrast = await evaluate(`(() => {
        const parseRgb = (s) => {
          const m = String(s).match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)(?:,\\s*([\\d.]+))?\\)/i);
          return m ? [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : Number(m[4])] : [0, 0, 0, 1];
        };
        const relLum = ([r, g, b]) => {
          const f = (v) => { const x = v / 255; return x <= 0.04045 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4); };
          return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
        };
        const ratio = (c1, c2) => {
          const l1 = relLum(c1);
          const l2 = relLum(c2);
          return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
        };
        const effectiveBg = (el) => {
          let cur = el;
          while (cur) {
            const c = parseRgb(getComputedStyle(cur).backgroundColor);
            if (c[3] > 0.1) return c;
            cur = cur.parentElement;
          }
          return parseRgb(getComputedStyle(document.body).backgroundColor);
        };
        const out = {};
        for (const theme of ['light', 'dark', 'paper', 'ud-light', 'ud-dark']) {
          document.documentElement.dataset.theme = theme;
          const activeBtn = document.querySelector('#members-tab-users');
          const inactiveBtn = document.querySelector('#members-tab-permissions');
          const activeCs = getComputedStyle(activeBtn);
          const inactiveCs = getComputedStyle(inactiveBtn);
          out[theme] = {
            activeRatio: ratio(parseRgb(activeCs.color), effectiveBg(activeBtn)),
            inactiveRatio: ratio(parseRgb(inactiveCs.color), effectiveBg(inactiveBtn)),
            borderBottomColor: activeCs.borderBottomColor,
          };
        }
        document.documentElement.dataset.theme = 'light';
        return out;
      })()`);
      for (const [theme, m] of Object.entries(subtabContrast)) {
        assert.ok(m.activeRatio >= 4.5, `${theme} active subtab contrast=${m.activeRatio}`);
        assert.ok(m.inactiveRatio >= 4.5, `${theme} inactive subtab contrast=${m.inactiveRatio}`);
      }

      const dispatchSubtabKey = async (key, code, keyCode) => {
        await send('Input.dispatchKeyEvent', { type: 'keyDown', key, code, windowsVirtualKeyCode: keyCode });
        await send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, windowsVirtualKeyCode: keyCode });
      };
      await evaluate("document.querySelector('#members-tab-users').focus()");
      await dispatchSubtabKey('ArrowRight', 'ArrowRight', 39);
      assert.equal(await evaluate("document.activeElement?.id"), 'members-tab-permissions');
      assert.equal(await evaluate("document.querySelector('#permissions-panel').hidden"), false);
      assert.equal(await evaluate("document.querySelector('#members-panel-users').hidden"), true);

      // ロール別権限サブタブでも 320px で横はみ出ししないこと
      const permsNarrow = await evaluate('({ clientW: document.documentElement.clientWidth, scrollW: document.documentElement.scrollWidth })');
      assert.ok(permsNarrow.scrollW <= permsNarrow.clientW, JSON.stringify(permsNarrow));

      await dispatchSubtabKey('ArrowLeft', 'ArrowLeft', 37);
      assert.equal(await evaluate("document.activeElement?.id"), 'members-tab-users');
      assert.equal(await evaluate("document.querySelector('#members-panel-users').hidden"), false);

      await dispatchSubtabKey('End', 'End', 35);
      assert.equal(await evaluate("document.activeElement?.id"), 'members-tab-permissions');
      assert.equal(await evaluate("document.querySelector('#permissions-panel').hidden"), false);

      await dispatchSubtabKey('Home', 'Home', 36);
      assert.equal(await evaluate("document.activeElement?.id"), 'members-tab-users');
      assert.equal(await evaluate("document.querySelector('#members-panel-users').hidden"), false);

      // 未保存編集保持：権限チェックを編集 → 登録ユーザーへ切替 → 権限に戻ると未保存の編集とバッジが残ること
      await click('#members-tab-permissions');
      await waitFor("!document.querySelector('#permissions-panel').hidden");
      const origUserCreate = await evaluate("document.querySelector('input[data-perm-role=\"user\"][data-perm-key=\"create_post\"]').checked");
      await click('input[data-perm-role="user"][data-perm-key="create_post"]');
      await waitFor("document.querySelector('#perm-card-status-user')?.textContent === '未保存の変更あり'");
      await click('#members-tab-users');
      await waitFor("!document.querySelector('#members-panel-users').hidden && document.querySelector('#permissions-panel').hidden");
      await click('#members-tab-permissions');
      await waitFor("!document.querySelector('#permissions-panel').hidden");
      assert.equal(
        await evaluate("document.querySelector('input[data-perm-role=\"user\"][data-perm-key=\"create_post\"]').checked"),
        !origUserCreate
      );
      assert.equal(await evaluate("document.querySelector('#perm-card-status-user').textContent"), '未保存の変更あり');
      // 元のチェック状態へ戻してから登録ユーザータブで後続テストを進める
      await click('input[data-perm-role="user"][data-perm-key="create_post"]');
      await waitFor("document.querySelector('#perm-card-status-user')?.textContent === '編集可'");
      await click('#members-tab-users');
      await waitFor("!document.querySelector('#members-panel-users').hidden");

      await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });

      // 最後の管理者降格 → 409 ダイアログ内エラー表示
      await click(`[data-action="change-user-role"][data-user-id="${soleAdmin.id}"]`);
      await waitFor("document.querySelector('#editor').open === true && document.querySelector('#editor').textContent.includes('最後の管理者')");
      await click('#dialog-submit');
      await waitFor("document.querySelector('#dialog-error')?.textContent.includes('最後の管理者')");
      assert.equal(await evaluate("document.querySelector('#editor').open"), true);
      await click('#dialog-cancel-btn');
      await waitFor("document.querySelector('#editor').open === false");

      // v12_e2e_member を admin へ昇格（セッション 1 -> 0 件）→ 再度 user へ降格
      await click(`[data-action="change-user-role"][data-user-id="${v12Member.id}"]`);
      await waitFor("document.querySelector('#editor').open === true");
      await click('#dialog-submit');
      await waitFor(
        `document.querySelector('#editor').open === false && (() => { const row = document.querySelector('[data-action="change-user-role"][data-user-id="${v12Member.id}"]')?.closest('tr'); return row && row.textContent.includes('管理者 (admin)') && row.textContent.includes('0 件'); })()`
      );

      await click(`[data-action="change-user-role"][data-user-id="${v12Member.id}"]`);
      await waitFor("document.querySelector('#editor').open === true");
      await click('#dialog-submit');
      await waitFor(
        `document.querySelector('#editor').open === false && (() => { const row = document.querySelector('[data-action="change-user-role"][data-user-id="${v12Member.id}"]')?.closest('tr'); return row && row.textContent.includes('一般会員 (user)'); })()`
      );

      // v12_e2e_member を再ログインさせてアクティブセッションを作り、管理画面から強制ログアウト
      const loginMemberRes = await fetch(`${originUrl}/board/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: originUrl },
        body: JSON.stringify({ username: 'v12_e2e_member', password: 'v12-member-pass-123' }),
      });
      assert.equal(loginMemberRes.status, 200);
      await click('#admin-reload-all');
      await waitFor(
        `(() => { const row = document.querySelector('[data-action="revoke-user-sessions"][data-user-id="${v12Member.id}"]')?.closest('tr'); return Boolean(row && row.textContent.includes('1 件')); })()`
      );
      await click(`[data-action="revoke-user-sessions"][data-user-id="${v12Member.id}"]`);
      await waitFor("document.querySelector('#editor').open === true");
      await click('#dialog-submit');
      await waitFor(
        `document.querySelector('#editor').open === false && (() => { const row = document.querySelector('[data-action="revoke-user-sessions"][data-user-id="${v12Member.id}"]')?.closest('tr'); return Boolean(row && row.textContent.includes('0 件')); })()`
      );

      // guest の create_post を OFF 保存 → ページリロード後も保持されること
      await click('#members-tab-permissions');
      await waitFor("!document.querySelector('#permissions-panel').hidden");
      await evaluate(`(() => {
        const cb = document.querySelector('input[data-perm-role="guest"][data-perm-key="create_post"]');
        cb.checked = false;
      })()`);
      await click('#save-perms-guest-btn');
      await waitFor("document.querySelector('#toast')?.textContent.includes('保存しました')");

      await send('Page.navigate', { url: url + 'admin.html' });
      await waitFor("!document.querySelector('#admin-workspace')?.hidden");
      await click('#nav-btn-members');
      await waitFor("Boolean(document.querySelector('#members-tab-permissions'))");
      await click('#members-tab-permissions');
      await waitFor("!document.querySelector('#permissions-panel').hidden && Boolean(document.querySelector('input[data-perm-role=\"guest\"][data-perm-key=\"create_post\"]'))");
      assert.equal(
        await evaluate("document.querySelector('input[data-perm-role=\"guest\"][data-perm-key=\"create_post\"]').checked"),
        false
      );

      // P2 #2 回帰: 両カードを編集し、左右どちらを先に保存しても他方の未保存状態が消えないこと
      await click('input[data-perm-role="user"][data-perm-key="create_post"]');
      await click('input[data-perm-role="guest"][data-perm-key="create_post"]');
      await waitFor(
        "document.querySelector('#perm-card-status-user')?.textContent === '未保存の変更あり' && document.querySelector('#perm-card-status-guest')?.textContent === '未保存の変更あり'"
      );
      await click('#save-perms-guest-btn');
      await waitFor(
        "document.querySelector('#toast')?.textContent.includes('保存しました') && document.querySelector('#perm-card-status-guest')?.textContent === '編集可'"
      );
      assert.equal(
        await evaluate("document.querySelector('input[data-perm-role=\"guest\"][data-perm-key=\"create_post\"]').checked"),
        true
      );
      assert.equal(
        await evaluate("document.querySelector('input[data-perm-role=\"user\"][data-perm-key=\"create_post\"]').checked"),
        false
      );
      assert.equal(await evaluate("document.querySelector('#perm-card-status-user').textContent"), '未保存の変更あり');

      await click('#save-perms-user-btn');
      await waitFor("document.querySelector('#perm-card-status-user')?.textContent === '編集可'");
      assert.deepEqual(db.getAllRolePermissions().user.create_post, false);
      assert.deepEqual(db.getAllRolePermissions().guest.create_post, true);

      // 逆順（user を先、guest を後）でも未保存が保持されること（終了時状態: user=true, guest=false）
      await click('input[data-perm-role="user"][data-perm-key="create_post"]');
      await click('input[data-perm-role="guest"][data-perm-key="create_post"]');
      await waitFor(
        "document.querySelector('#perm-card-status-user')?.textContent === '未保存の変更あり' && document.querySelector('#perm-card-status-guest')?.textContent === '未保存の変更あり'"
      );
      await click('#save-perms-user-btn');
      await waitFor("document.querySelector('#perm-card-status-user')?.textContent === '編集可'");
      assert.equal(
        await evaluate("document.querySelector('input[data-perm-role=\"user\"][data-perm-key=\"create_post\"]').checked"),
        true
      );
      assert.equal(
        await evaluate("document.querySelector('input[data-perm-role=\"guest\"][data-perm-key=\"create_post\"]').checked"),
        false
      );
      assert.equal(await evaluate("document.querySelector('#perm-card-status-guest').textContent"), '未保存の変更あり');
      await click('#save-perms-guest-btn');
      await waitFor("document.querySelector('#perm-card-status-guest')?.textContent === '編集可'");
      assert.equal(db.getAllRolePermissions().user.create_post, true);
      assert.equal(db.getAllRolePermissions().guest.create_post, false);

      // 監査ログに3種類の Step 2 操作が記録されていること
      await click('#nav-btn-audit');
      await waitFor("document.querySelector('#audit-list')?.textContent.includes('role_permissions_update')");
      const v12AuditText = await evaluate("document.querySelector('#audit-list').textContent");
      assert.ok(v12AuditText.includes('会員ロールを変更'), v12AuditText);
      assert.ok(v12AuditText.includes('セッションを強制失効'), v12AuditText);
      assert.ok(v12AuditText.includes('ロール権限を更新'), v12AuditText);

      // 一般画面へ未ログイン(guest)として移動 → 管理資産 0 件・#composer-perm-box 表示・送信無効 → 会員ログインで即解除＆投稿成功
      await send('Network.clearBrowserCookies');
      await send('Page.navigate', { url: url + '#thread-1' });
      await waitFor("document.querySelector('#thread-title')?.textContent === '雑談' && document.querySelector('#auth-open-label')?.textContent === 'ログイン'");

      const leakedAdminAssets = await evaluate(
        "performance.getEntriesByType('resource').map((e) => e.name).filter((n) => n.includes('admin.'))"
      );
      assert.deepEqual(leakedAdminAssets, []);

      await click('#write-comment');
      await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
      const guestComposerState = await evaluate(`({
        permHidden: document.querySelector('#composer-perm-box').hidden,
        recheckHidden: document.querySelector('#composer-recheck-perm-btn').hidden,
        permMsg: document.querySelector('#composer-perm-message').textContent,
        submitDisabled: document.querySelector('#submit-button').disabled,
      })`);
      assert.equal(guestComposerState.permHidden, false);
      assert.equal(guestComposerState.recheckHidden, false);
      assert.ok(guestComposerState.permMsg.includes('未ログイン'), JSON.stringify(guestComposerState));
      assert.equal(guestComposerState.submitDisabled, true);

      await click('#composer-close');
      await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open')");

      // P3 #3 回帰: 制限中に返信下書き・名前を入力した状態で制限解除 →「↻ 更新」および「権限を再確認」で下書き・返信先を保ったまま送信可に復帰すること
      await click('#comments .reply-button');
      await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open') && document.querySelector('#composer-mode-badge')?.textContent.includes('返信モード')");
      await setField('#author-name', 'P3保持テスト名');
      await setField('#comment-body', '制限中に入力した大切な下書き');
      assert.equal(await evaluate("document.querySelector('#composer-perm-box').hidden"), false);
      assert.equal(await evaluate("document.querySelector('#submit-button').disabled"), true);

      db.updateRolePermissions({
        role: 'guest',
        permissions: { create_post: true },
        audit: { actorType: 'admin_web', actorUsername: 'race_reg_user' },
      });
      await click('#reload-thread');
      await waitFor(
        "document.querySelector('#composer-perm-box')?.hidden === true && document.querySelector('#submit-button')?.disabled === false"
      );
      const afterReloadDraft = await evaluate(`({
        body: document.querySelector('#comment-body').value,
        author: document.querySelector('#author-name').value,
        badge: document.querySelector('#composer-mode-badge').textContent,
      })`);
      assert.equal(afterReloadDraft.body, '制限中に入力した大切な下書き');
      assert.equal(afterReloadDraft.author, 'P3保持テスト名');
      assert.ok(afterReloadDraft.badge.includes('返信モード'), afterReloadDraft.badge);

      // 再度ゲスト投稿を停止し、「↻ 更新」で再び制限 → DBで再許可後、シート内「権限を再確認」で復帰できることも確認
      db.updateRolePermissions({
        role: 'guest',
        permissions: { create_post: false },
        audit: { actorType: 'admin_web', actorUsername: 'race_reg_user' },
      });
      await click('#reload-thread');
      await waitFor(
        "document.querySelector('#composer-perm-box')?.hidden === false && document.querySelector('#submit-button')?.disabled === true"
      );
      db.updateRolePermissions({
        role: 'guest',
        permissions: { create_post: true },
        audit: { actorType: 'admin_web', actorUsername: 'race_reg_user' },
      });
      await click('#composer-recheck-perm-btn');
      await waitFor(
        "document.querySelector('#composer-perm-box')?.hidden === true && document.querySelector('#submit-button')?.disabled === false && document.querySelector('#toast')?.textContent.includes('投稿権限を確認しました')"
      );
      const afterRecheckDraft = await evaluate(`({
        body: document.querySelector('#comment-body').value,
        author: document.querySelector('#author-name').value,
        badge: document.querySelector('#composer-mode-badge').textContent,
      })`);
      assert.equal(afterRecheckDraft.body, '制限中に入力した大切な下書き');
      assert.equal(afterRecheckDraft.author, 'P3保持テスト名');
      assert.ok(afterRecheckDraft.badge.includes('返信モード'), afterRecheckDraft.badge);

      // 後続テスト（guest停止 -> ログインで即解除）のため下書きクリア＆再度 guest 停止状態へ戻す
      await click('#reply-switch-new');
      await setField('#comment-body', '');
      db.updateRolePermissions({
        role: 'guest',
        permissions: { create_post: false },
        audit: { actorType: 'admin_web', actorUsername: 'race_reg_user' },
      });
      await click('#reload-thread');
      await waitFor(
        "document.querySelector('#composer-perm-box')?.hidden === false && document.querySelector('#submit-button')?.disabled === true"
      );
      await click('#composer-close');
      await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open')");

      // リロードなしで user ログイン → composer 権限解除＆投稿成功
      await click('#auth-open');
      await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
      await setField('#login-username', 'v12_e2e_member');
      await setField('#login-password', 'v12-member-pass-123');
      await evaluate("document.querySelector('#login-form').requestSubmit()");
      await waitFor("document.querySelector('#auth-open-label')?.textContent === 'v12_e2e_member' && !document.querySelector('#auth-sheet').classList.contains('is-open')");

      await click('#write-comment');
      await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
      assert.equal(await evaluate("document.querySelector('#composer-perm-box').hidden"), true);
      assert.equal(await evaluate("document.querySelector('#submit-button').disabled"), false);
      await setField('#comment-body', 'v12一般画面権限解放後のE2E投稿');
      await evaluate("document.querySelector('#comment-form').requestSubmit()");
      await waitFor(
        "!document.querySelector('#composer-drawer').classList.contains('is-open') && document.querySelector('#comments')?.textContent.includes('v12一般画面権限解放後のE2E投稿')"
      );
    } finally {
      db.updateRolePermissions({
        role: 'guest',
        permissions: { create_post: true },
        audit: { actorType: 'cli', actorUsername: 'test-cleanup' },
      });
      db.updateRolePermissions({
        role: 'user',
        permissions: { create_post: true },
        audit: { actorType: 'cli', actorUsername: 'test-cleanup' },
      });
    }
  });

  await t.test('v1.2 レビュー回帰(P2): 権限再確認・更新時の別タブアカウント切替（匿名→会員／会員A→B／会員→ログアウト）で警告表示・下書き/返信先保持・確認後送信ができること', async () => {
    const setField = async (selector, value) => {
      await evaluate(
        `document.querySelector(${JSON.stringify(selector)}).value = ${JSON.stringify(value)};` +
          `document.querySelector(${JSON.stringify(selector)}).dispatchEvent(new Event('input', { bubbles: true }));`
      );
    };

    try {
      await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });

      // 1. 匿名（guest投稿停止中）で返信下書き＋ペンネーム入力 → 別タブで会員ログイン → 「権限を再確認」で警告＋フォーカス保護 → ログアウトでペンネーム維持し匿名送信
      await send('Network.clearBrowserCookies');
      db.updateRolePermissions({
        role: 'guest',
        permissions: { create_post: false },
        audit: { actorType: 'cli', actorUsername: 'p2-e2e-setup' },
      });
      db.updateRolePermissions({
        role: 'user',
        permissions: { create_post: true },
        audit: { actorType: 'cli', actorUsername: 'p2-e2e-setup' },
      });

      await send('Page.navigate', { url: url + '?v12p2=2#thread-1' });
      await waitFor("document.querySelector('#thread-title')?.textContent === '雑談' && document.querySelector('#auth-open-label')?.textContent === 'ログイン'");

      await click('#comments .reply-button');
      await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open') && document.querySelector('#composer-mode-badge')?.textContent.includes('返信モード')");
      await setField('#author-name', '匿名ペンネームP2');
      await setField('#comment-body', '匿名→会員の権限再確認下書き');
      assert.equal(await evaluate("document.querySelector('#composer-perm-box').hidden"), false);
      assert.equal(await evaluate("document.querySelector('#submit-button').disabled"), true);

      const bgUserLogin = await evaluate(
        "fetch('api/auth/login', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ username: 'v12_e2e_member', password: 'v12-member-pass-123' }) }).then((r) => r.status)"
      );
      assert.equal(bgUserLogin, 200);

      await click('#composer-recheck-perm-btn');
      await waitFor("!document.querySelector('#auth-changed-box').hidden");
      assert.ok((await evaluate("document.querySelector('#auth-changed-message').textContent")).includes('v12_e2e_member'));
      assert.equal(await evaluate("document.activeElement?.id"), 'auth-changed-open-account-btn');
      assert.equal(await evaluate("document.querySelector('#author-name').value"), 'v12_e2e_member');
      assert.equal(await evaluate("document.querySelector('#author-name').readOnly"), true);
      assert.equal(await evaluate("document.querySelector('#comment-body').value"), '匿名→会員の権限再確認下書き');
      assert.ok((await evaluate("document.querySelector('#composer-mode-badge').textContent")).includes('返信モード'));

      // 意図しない会員投稿をやめてログアウトすると元の匿名ペンネーム・本文・返信先へ戻ること
      await click('#auth-changed-open-account-btn');
      await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
      await click('#logout-button');
      await waitFor(
        "document.querySelector('#auth-open-label')?.textContent === 'ログイン' && !document.querySelector('#auth-sheet').classList.contains('is-open') && document.querySelector('#composer-drawer').classList.contains('is-open')"
      );
      assert.equal(await evaluate("document.querySelector('#auth-changed-box').hidden"), true);
      assert.equal(await evaluate("document.querySelector('#author-name').readOnly"), false);
      assert.equal(await evaluate("document.querySelector('#author-name').value"), '匿名ペンネームP2');
      assert.equal(await evaluate("document.querySelector('#comment-body').value"), '匿名→会員の権限再確認下書き');
      assert.ok((await evaluate("document.querySelector('#composer-mode-badge').textContent")).includes('返信モード'));

      // ゲスト投稿を許可し、同一ユーザー状態のまま「権限を再確認」→ 送信ボタンへフォーカスし匿名返信完了
      db.updateRolePermissions({
        role: 'guest',
        permissions: { create_post: true },
        audit: { actorType: 'cli', actorUsername: 'p2-e2e-setup' },
      });
      await click('#composer-recheck-perm-btn');
      await waitFor("document.querySelector('#composer-perm-box')?.hidden === true && document.querySelector('#submit-button')?.disabled === false");
      assert.equal(await evaluate("document.activeElement?.id"), 'submit-button');
      await evaluate("document.querySelector('#comment-form').requestSubmit()");
      await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open') && document.querySelector('#comments')?.textContent.includes('匿名→会員の権限再確認下書き')");
      const savedDir1 = db.getThreadDetail(1).posts.find((p) => p.content === '匿名→会員の権限再確認下書き');
      assert.ok(savedDir1);
      assert.equal(savedDir1.is_member, false);
      assert.equal(savedDir1.author_name, '匿名ペンネームP2');
      assert.ok(savedDir1.parent_id !== null);

      // 2. 会員Aで返信下書き → 別タブで会員Bログイン → 「↻ 更新」で警告＋フォーカス保護 → 確認後に会員Bで返信完了
      await click('#auth-open');
      await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
      await setField('#login-username', 'v12_e2e_member');
      await setField('#login-password', 'v12-member-pass-123');
      await evaluate("document.querySelector('#login-form').requestSubmit()");
      await waitFor("document.querySelector('#auth-open-label')?.textContent === 'v12_e2e_member' && !document.querySelector('#auth-sheet').classList.contains('is-open')");

      await click('#comments .reply-button');
      await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open') && document.querySelector('#composer-mode-badge')?.textContent.includes('返信モード')");
      await setField('#comment-body', '会員A→Bの更新切替下書き');

      const bgSwitchB = await evaluate(
        "fetch('api/auth/login', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ username: 'race_reg_user', password: 'race-reg-pass-1234' }) }).then((r) => r.status)"
      );
      assert.equal(bgSwitchB, 200);

      await click('#reload-thread');
      await waitFor("!document.querySelector('#auth-changed-box').hidden");
      assert.ok((await evaluate("document.querySelector('#auth-changed-message').textContent")).includes('race_reg_user'));
      assert.equal(await evaluate("document.activeElement?.id"), 'auth-changed-open-account-btn');
      assert.equal(await evaluate("document.querySelector('#author-name').value"), 'race_reg_user');
      assert.equal(await evaluate("document.querySelector('#author-name').readOnly"), true);
      assert.equal(await evaluate("document.querySelector('#comment-body').value"), '会員A→Bの更新切替下書き');
      assert.ok((await evaluate("document.querySelector('#composer-mode-badge').textContent")).includes('返信モード'));

      await evaluate("document.querySelector('#comment-form').requestSubmit()");
      await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open') && document.querySelector('#comments')?.textContent.includes('会員A→Bの更新切替下書き')");
      assert.equal(await evaluate("document.querySelector('#auth-changed-box').hidden"), true);
      const savedDir2 = db.getThreadDetail(1).posts.find((p) => p.content === '会員A→Bの更新切替下書き');
      assert.ok(savedDir2);
      assert.equal(savedDir2.is_member, true);
      assert.equal(savedDir2.author_name, 'race_reg_user');
      assert.ok(savedDir2.parent_id !== null);

      // 3. 会員(race_reg_user)で返信下書き → 別タブでログアウト → 「↻ 更新」で失効警告＆送信無効 → 再ログインで会員返信完了
      await click('#comments .reply-button');
      await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open') && document.querySelector('#composer-mode-badge')?.textContent.includes('返信モード')");
      await setField('#comment-body', '会員→ログアウトの更新検知下書き');

      const bgLogout = await evaluate(
        "fetch('api/auth/logout', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: '{}' }).then((r) => r.status)"
      );
      assert.equal(bgLogout, 200);

      await click('#reload-thread');
      await waitFor("!document.querySelector('#session-expired-box').hidden");
      assert.equal(await evaluate("document.querySelector('#auth-open-label').textContent"), 'ログイン');
      assert.equal(await evaluate("document.querySelector('#submit-button').disabled"), true);
      assert.equal(await evaluate("document.activeElement?.id"), 'expired-relogin-btn');
      assert.equal(await evaluate("document.querySelector('#comment-body').value"), '会員→ログアウトの更新検知下書き');
      assert.ok((await evaluate("document.querySelector('#composer-mode-badge').textContent")).includes('返信モード'));

      await click('#expired-relogin-btn');
      await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
      await setField('#login-username', 'race_reg_user');
      await setField('#login-password', 'race-reg-pass-1234');
      await evaluate("document.querySelector('#login-form').requestSubmit()");
      await waitFor(
        "document.querySelector('#auth-open-label')?.textContent === 'race_reg_user' && !document.querySelector('#auth-sheet').classList.contains('is-open') && document.querySelector('#composer-drawer').classList.contains('is-open')"
      );
      assert.equal(await evaluate("document.querySelector('#session-expired-box').hidden"), true);
      assert.equal(await evaluate("document.querySelector('#submit-button').disabled"), false);
      assert.equal(await evaluate("document.querySelector('#comment-body').value"), '会員→ログアウトの更新検知下書き');
      assert.ok((await evaluate("document.querySelector('#composer-mode-badge').textContent")).includes('返信モード'));

      await evaluate("document.querySelector('#comment-form').requestSubmit()");
      await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open') && document.querySelector('#comments')?.textContent.includes('会員→ログアウトの更新検知下書き')");
      const savedDir3 = db.getThreadDetail(1).posts.find((p) => p.content === '会員→ログアウトの更新検知下書き');
      assert.ok(savedDir3);
      assert.equal(savedDir3.is_member, true);
      assert.equal(savedDir3.author_name, 'race_reg_user');
      assert.ok(savedDir3.parent_id !== null);
    } finally {
      db.updateRolePermissions({
        role: 'guest',
        permissions: { create_post: true },
        audit: { actorType: 'cli', actorUsername: 'test-cleanup' },
      });
      db.updateRolePermissions({
        role: 'user',
        permissions: { create_post: true },
        audit: { actorType: 'cli', actorUsername: 'test-cleanup' },
      });
    }
  });

  await t.test('Step 3 Phase 3-3 (Browser E2E): 画像添付・blobプレビュー・3モード省データ(partial=0回/all/none)・実幅srcset・Lightbox・再試行・権限・privacy v1.1・キルスイッチUI', async () => {
    const setField = async (selector, value) => {
      await evaluate(
        `document.querySelector(${JSON.stringify(selector)}).value = ${JSON.stringify(value)};` +
          `document.querySelector(${JSON.stringify(selector)}).dispatchEvent(new Event('input', { bubbles: true }));`
      );
    };
    const attachInputFile = async (filePath) => {
      const doc = await send('DOM.getDocument', { depth: -1 });
      const node = await send('DOM.querySelector', {
        nodeId: doc.root.nodeId,
        selector: '#media-file-input',
      });
      assert.ok(node.nodeId > 0, '#media-file-input ノードが必要です');
      await send('DOM.setFileInputFiles', {
        nodeId: node.nodeId,
        files: [filePath],
      });
    };

    // 回転Orientation=6 JPEG (2000x1000 -> 回転後 640x1280 md / 240x480 sm) をテスト専用プロファイル内へ生成
    const sampleJpegPath = path.join(profile, 'sample_portrait_exif6.jpg');
    const sampleJpegBuf = await sharp({
      create: { width: 2000, height: 1000, channels: 3, background: { r: 70, g: 135, b: 215 } },
    })
      .withMetadata({ orientation: 6, exif: { IFD0: { Make: 'E2ECam' } } })
      .jpeg({ quality: 82 })
      .toBuffer();
    fs.writeFileSync(sampleJpegPath, sampleJpegBuf);

    // 1. ゲスト時は画像添付ボタン無効・案内表示を確認してから、一般会員として新規登録
    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await evaluate(`
      (async () => {
        await fetch('api/auth/logout', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: '{}' });
        localStorage.removeItem('community-board-prefs-v1');
      })()
    `);
    await send('Page.navigate', { url: url + '?p33Start=1#thread-1' });
    await waitFor("document.querySelector('#thread-title')?.textContent === '雑談' && document.querySelector('#auth-open-label')?.textContent === 'ログイン'");
    assert.equal(await evaluate("document.documentElement.dataset.imageMode"), 'partial');

    await click('#write-comment');
    await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
    assert.equal(await evaluate("document.querySelector('#composer-media-notice').hidden"), false);
    assert.equal(await evaluate("document.querySelector('#media-pick-btn').disabled"), true);
    await click('#composer-close');
    await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open')");

    await click('#auth-open');
    await waitFor("document.querySelector('#auth-sheet').classList.contains('is-open')");
    await click('#auth-tab-register');
    await setField('#register-username', 'media_e2e_user');
    await setField('#register-password', 'media-e2e-pass-1234');
    await setField('#register-password-confirm', 'media-e2e-pass-1234');
    await evaluate("document.querySelector('#register-form').requestSubmit()");
    await waitFor("document.querySelector('#auth-open-label')?.textContent === 'media_e2e_user' && !document.querySelector('#auth-sheet').classList.contains('is-open')");

    // 2. 会員でファイル選択 -> blob:プレビュー(事前通信0回) -> 取消とフォーカス復帰 -> 再選択+alt_text+送信
    seenMediaRequests.length = 0;
    await click('#write-comment');
    await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
    assert.equal(await evaluate("document.querySelector('#composer-media-notice').hidden"), true);
    assert.equal(await evaluate("document.querySelector('#media-pick-btn').disabled"), false);

    await attachInputFile(sampleJpegPath);
    await waitFor("!document.querySelector('#composer-media-preview').hidden");
    assert.equal(await evaluate("document.querySelector('#composer-media-thumb').getAttribute('src')?.startsWith('blob:')"), true);
    assert.equal(seenMediaRequests.length, 0, '送信前は api/media/upload を呼ばないこと');

    await click('#media-remove-btn');
    await waitFor("document.querySelector('#composer-media-preview').hidden");
    assert.equal(await evaluate("document.activeElement?.id"), 'media-pick-btn');

    await attachInputFile(sampleJpegPath);
    await waitFor("!document.querySelector('#composer-media-preview').hidden");
    await write('Phase3-3 画像UI結合検証');
    await setField('#media-alt-input', 'テスト編成スクショ');
    await evaluate("document.querySelector('#comment-form').requestSubmit()");
    await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open') && document.querySelector('#comments')?.textContent.includes('Phase3-3 画像UI結合検証')");

    // 3. Cold Cache (既定 partial) リロード: /api/media 要求 0 回＆<img>未生成＆ボタンクリックで実幅 srcset (240w, 640w) 読込
    seenMediaRequests.length = 0;
    await evaluate("localStorage.removeItem('community-board-prefs-v1')");
    await send('Page.navigate', { url: url + '?p33ColdPartial=1#thread-1' });
    await waitFor("document.querySelector('#comments')?.textContent.includes('Phase3-3 画像UI結合検証')");
    assert.equal(seenMediaRequests.length, 0, 'partial 既定時は初回画像通信 0 回であること');
    const partialDom = await evaluate(`({
      imgCount: document.querySelectorAll('#comments img').length,
      btnText: document.querySelector('#comments .post-media-reveal-btn')?.textContent || '',
      hasRatioSvg: Boolean(document.querySelector('#comments .post-media-ratio-guide')),
      cspCount: (window.__cspViolations || []).length
    })`);
    assert.equal(partialDom.imgCount, 0);
    assert.ok(partialDom.btnText.includes('画像を表示') && partialDom.btnText.includes('640 × 1280') && partialDom.btnText.includes('テスト編成スクショ'), JSON.stringify(partialDom));
    assert.equal(partialDom.hasRatioSvg, true);
    assert.equal(partialDom.cspCount, 0);

    await click('#comments .post-media-reveal-btn');
    await waitFor("document.querySelector('#comments .post-media-figure:not(.is-loading) img.post-media-img')?.naturalWidth > 0");
    const revealedInfo = await evaluate(`({
      srcset: document.querySelector('#comments img.post-media-img')?.getAttribute('srcset') || '',
      alt: document.querySelector('#comments img.post-media-img')?.getAttribute('alt') || '',
      widthAttr: document.querySelector('#comments img.post-media-img')?.getAttribute('width'),
      heightAttr: document.querySelector('#comments img.post-media-img')?.getAttribute('height'),
      activeClass: document.activeElement?.className || '',
      cspCount: (window.__cspViolations || []).length
    })`);
    assert.ok(revealedInfo.srcset.includes('240w') && revealedInfo.srcset.includes('640w'), revealedInfo.srcset);
    assert.equal(revealedInfo.alt, 'テスト編成スクショ');
    assert.equal(revealedInfo.widthAttr, '640');
    assert.equal(revealedInfo.heightAttr, '1280');
    assert.ok(revealedInfo.activeClass.includes('post-media-zoom-btn'));
    assert.equal(revealedInfo.cspCount, 0);

    // 4. Lightbox 拡大・Escape クローズで src 除去とフォーカス復帰
    await click('#comments .post-media-zoom-btn');
    await waitFor("document.querySelector('#image-lightbox').open && document.querySelector('#lightbox-img').naturalWidth > 0");
    assert.equal(await evaluate("document.querySelector('#lightbox-caption').textContent"), 'テスト編成スクショ');
    await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    await send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    await waitFor("!document.querySelector('#image-lightbox').open && !document.querySelector('#lightbox-img').hasAttribute('src')");
    assert.equal(await evaluate("document.querySelector('#lightbox-img').hasAttribute('src')"), false);
    assert.equal(await evaluate("document.querySelector('#lightbox-img').hasAttribute('srcset')"), false);
    assert.ok((await evaluate("document.activeElement?.className || ''")).includes('post-media-zoom-btn'));

    // 5. all モード自動読込 -> none モードリロード時 0 回通信
    await click('#settings-open');
    await waitFor("document.querySelector('#settings-sheet').classList.contains('is-open')");
    await click('button[data-set-image-mode="all"]');
    await click('#settings-close');
    await waitFor("!document.querySelector('#settings-sheet').classList.contains('is-open')");

    await send('Page.navigate', { url: url + '?p33ModeAll=1#thread-1' });
    await waitFor("document.querySelector('#comments .post-media-figure:not(.is-loading) img.post-media-img')?.naturalWidth > 0");
    assert.equal(await evaluate("document.documentElement.dataset.imageMode"), 'all');

    await click('#settings-open');
    await waitFor("document.querySelector('#settings-sheet').classList.contains('is-open')");
    await click('button[data-set-image-mode="none"]');
    await click('#settings-close');
    await waitFor("!document.querySelector('#settings-sheet').classList.contains('is-open')");

    seenMediaRequests.length = 0;
    await send('Page.navigate', { url: url + '?p33ModeNone=1#thread-1' });
    await waitFor("document.querySelector('#comments')?.textContent.includes('Phase3-3 画像UI結合検証')");
    assert.equal(seenMediaRequests.length, 0, 'none モードでは画像通信 0 回であること');
    assert.equal(await evaluate("document.querySelectorAll('#comments img').length"), 0);
    assert.ok((await evaluate("document.querySelector('#comments .post-media-hidden-note')?.textContent || ''")).includes('非表示モード'));

    // 6. 読込失敗時のエラー表示と「再試行」復旧
    await click('#settings-open');
    await waitFor("document.querySelector('#settings-sheet').classList.contains('is-open')");
    await click('button[data-set-image-mode="all"]');
    await click('#settings-close');
    await waitFor("!document.querySelector('#settings-sheet').classList.contains('is-open')");
    failMediaGetStatus = 503;
    try {
      await send('Page.navigate', { url: url + '?p33Retry=1#thread-1' });
      await waitFor("document.querySelector('#comments .post-media-error')?.hidden === false");
    } finally {
      failMediaGetStatus = 0;
    }
    await click('#comments .post-media-retry-btn');
    await waitFor("document.querySelector('#comments .post-media-figure:not(.is-error) img.post-media-img')?.naturalWidth > 0");

    // 7. user.upload_image = false 時は案内表示のみ無効化し文字投稿は継続できること
    db.updateRolePermissions({
      role: 'user',
      permissions: { create_post: true, upload_image: false },
      audit: { actorType: 'cli', actorUsername: 'test-p33' },
    });
    try {
      await click('#reload-thread');
      await waitFor("document.querySelector('#write-comment')");
      await click('#write-comment');
      await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
      await waitFor("!document.querySelector('#composer-media-notice').hidden && document.querySelector('#media-pick-btn').disabled");
      await write('upload_image OFF 時でも文字投稿可能');
      await evaluate("document.querySelector('#comment-form').requestSubmit()");
      await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open') && document.querySelector('#comments')?.textContent.includes('upload_image OFF 時でも文字投稿可能')");
    } finally {
      db.updateRolePermissions({
        role: 'user',
        permissions: { create_post: true, upload_image: true },
        audit: { actorType: 'cli', actorUsername: 'test-p33' },
      });
    }

    // 8. キルスイッチ (ENABLE_IMAGE_UPLOAD=false) UI 表示と文字投稿継続
    const ksServer = createApp({
      db,
      idSecret: 'frontend_browser_ks_secret_32chars!',
      devInsecureCookie: true,
      enableImageUpload: false,
      quiet: true,
    });
    await new Promise((resolve) => ksServer.listen(0, '127.0.0.1', resolve));
    try {
      const ksUrl = 'http://127.0.0.1:' + ksServer.address().port + '/board/';
      await send('Page.navigate', { url: ksUrl + '#thread-1' });
      await waitFor("document.querySelector('#thread-title')?.textContent === '雑談'");
      await click('#write-comment');
      await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
      assert.equal(await evaluate("document.querySelector('#composer-media-controls').hidden"), true);
      assert.ok((await evaluate("document.querySelector('#composer-media-notice').textContent")).includes('一時停止'));
      assert.equal(await evaluate("(window.__cspViolations || []).length"), 0);
    } finally {
      if (typeof ksServer.closeAllConnections === 'function') ksServer.closeAllConnections();
      await new Promise((resolve) => ksServer.close(resolve));
    }

    // 9. 管理画面の「画像1枚添付」表示・v1.3.1 表記・privacy.html v1.1（320px/1280px はみ出しゼロ）
    await send('Page.navigate', { url: url + 'privacy.html' });
    await waitFor("document.querySelector('.footer-version')?.textContent === 'PRIVACY POLICY v1.1'");
    assert.ok((await evaluate("document.querySelector('.privacy-meta')?.textContent || ''")).includes('2026-12-05'));
    assert.equal(await evaluate("document.documentElement.scrollWidth <= window.innerWidth"), true);
    await send('Emulation.setDeviceMetricsOverride', { width: 320, height: 640, deviceScaleFactor: 2, mobile: true });
    assert.equal(await evaluate("document.documentElement.scrollWidth <= window.innerWidth"), true);
    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });

    await send('Page.navigate', { url: url + '#thread-1' });
    await waitFor("document.querySelector('#thread-title')?.textContent === '雑談'");
    await evaluate(`
      (async () => {
        await fetch('api/auth/login', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify({ username: 'race_reg_user', password: 'race-reg-pass-1234' }),
        });
      })()
    `);
    await send('Page.navigate', { url: url + 'admin.html' });
    await waitFor("!document.querySelector('#admin-workspace')?.hidden");
    assert.ok((await evaluate("document.querySelector('.demo-note')?.textContent || ''")).includes('v1.3.1'));
    assert.ok((await evaluate("document.querySelector('.admin-gate-card')?.textContent || ''")).includes('v1.3.1'));
    await click('button[data-page="posts"]');
    await waitFor("document.querySelector('#mod-posts-list')?.textContent.includes('画像1枚添付')");
    assert.equal(await evaluate("(window.__cspViolations || []).length"), 0);
  });

  await t.test('Phase 3-5a 回帰 (P2): 非同期画像読込み中の送信抑止・取消後文字投稿・スレッド切替時の別スレ非混入を検証する', async () => {
    const p2PngPath = path.join(profile, 'sample_p2_delay.png');
    const p2PngBuf = await sharp({
      create: { width: 120, height: 120, channels: 3, background: { r: 30, g: 160, b: 140 } },
    })
      .png()
      .toBuffer();
    fs.writeFileSync(p2PngPath, p2PngBuf);

    const setField = async (selector, value) => {
      await evaluate(
        `document.querySelector(${JSON.stringify(selector)}).value = ${JSON.stringify(value)};` +
          `document.querySelector(${JSON.stringify(selector)}).dispatchEvent(new Event('input', { bubbles: true }));`
      );
    };
    const attachInputFile = async (filePath) => {
      const doc = await send('DOM.getDocument', { depth: -1 });
      const node = await send('DOM.querySelector', {
        nodeId: doc.root.nodeId,
        selector: '#media-file-input',
      });
      assert.ok(node.nodeId > 0, '#media-file-input ノードが必要です');
      await send('DOM.setFileInputFiles', {
        nodeId: node.nodeId,
        files: [filePath],
      });
    };

    await send('Page.navigate', { url: url + '?p2Delay=1#thread-1' });
    await waitFor("document.querySelector('#thread-title')?.textContent === '雑談' && document.querySelector('#auth-open-label')?.textContent === 'race_reg_user'");

    await evaluate(`
      (() => {
        const origArrayBuffer = File.prototype.arrayBuffer;
        window.__origFileArrayBuffer = origArrayBuffer;
        window.__readStarted = 0;
        window.__pendingReadResolvers = [];
        window.__resolveAllPendingReads = () => {
          const list = window.__pendingReadResolvers.splice(0);
          for (const fn of list) fn();
        };
        File.prototype.arrayBuffer = function delayedArrayBuffer() {
          window.__readStarted += 1;
          const p = origArrayBuffer.apply(this, arguments);
          return new Promise((resolve, reject) => {
            window.__pendingReadResolvers.push(() => {
              p.then(resolve, reject);
            });
          });
        };
      })()
    `);

    try {
      // 1. スレッド1で画像選択 → 読込み完了前は送信抑止・取消後に文字のみ送信できること
      const initialTh1Count = db.getThreadDetail(1).posts.length;
      await click('#write-comment');
      await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
      await setField('#comment-body', 'P2読込み取消後の文字のみ投稿');
      await attachInputFile(p2PngPath);

      await waitFor("window.__readStarted === 1 && !document.querySelector('#composer-media-preview').hidden");
      assert.ok(
        (await evaluate("document.querySelector('#composer-media-meta').textContent")).includes('画像を読み込み中')
      );
      assert.equal(await evaluate("document.querySelector('#submit-button').disabled"), true);

      // disabled 状態のため click() / requestSubmit() いずれでも投稿されないこと
      await evaluate("document.querySelector('#comment-form').dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }))");
      assert.equal(db.getThreadDetail(1).posts.length, initialTh1Count);

      // 「添付を取り消す」で読込みを中止し、遅延完了させても添付されず文字投稿できること
      await click('#media-remove-btn');
      await waitFor("document.querySelector('#composer-media-preview').hidden && document.querySelector('#submit-button').disabled === false");
      await evaluate("window.__resolveAllPendingReads()");
      await waitFor("window.__pendingReadResolvers.length === 0");
      assert.equal(await evaluate("document.querySelector('#composer-media-preview').hidden"), true);

      await evaluate("document.querySelector('#comment-form').requestSubmit()");
      await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open') && document.querySelector('#comments')?.textContent.includes('P2読込み取消後の文字のみ投稿')");
      const savedTextOnly = db.getThreadDetail(1).posts.find((p) => p.content === 'P2読込み取消後の文字のみ投稿');
      assert.ok(savedTextOnly);
      assert.equal(savedTextOnly.attachments.length, 0);

      // 2. スレッド1で画像選択し、読込み完了前にスレッド2へ切替 → 切替先へは移らず元スレッド1の下書きに保持されること
      await click('#write-comment');
      await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
      await setField('#comment-body', 'スレッド1の元下書き');
      await attachInputFile(p2PngPath);
      await waitFor("window.__readStarted === 2 && document.querySelector('#submit-button').disabled === true");

      await switchThread(2, '質問、初心者質問');
      assert.equal(await evaluate("document.querySelector('#composer-media-preview').hidden"), true);
      assert.equal(await evaluate("document.querySelector('#submit-button').disabled"), false);

      // 別スレッド表示中に読込みを完了させても、別スレッドの下書き・プレビューに一切混入しないこと
      await evaluate("window.__resolveAllPendingReads()");
      await new Promise((r) => setTimeout(r, 120));
      assert.equal(await evaluate("document.querySelector('#thread-title')?.textContent"), '質問、初心者質問');
      assert.equal(await evaluate("document.querySelector('#composer-media-preview').hidden"), true);
      assert.equal(await evaluate("document.querySelector('#composer-media-thumb').hasAttribute('src')"), false);

      // 元のスレッド1へ戻すと、選択していた画像のプレビューが正しく復元されること
      await switchThread(1, '雑談');
      await waitFor("!document.querySelector('#composer-media-preview').hidden");
      assert.equal(await evaluate("document.querySelector('#comment-body').value"), 'スレッド1の元下書き');
      assert.ok(
        (await evaluate("document.querySelector('#composer-media-thumb').getAttribute('src') || ''")).startsWith('blob:')
      );
      assert.equal(await evaluate("document.querySelector('#submit-button').disabled"), false);
      assert.equal(await evaluate("(window.__cspViolations || []).length"), 0);
    } finally {
      await evaluate(`
        if (window.__origFileArrayBuffer) {
          File.prototype.arrayBuffer = window.__origFileArrayBuffer;
          delete window.__origFileArrayBuffer;
        }
      `);
    }
  });

  await t.test('Phase 3-5b 前 UI/UX (3項目): 赤系取消ボタン・スマホ余白非重なり・Lightbox全画面/原寸大/横画面自動全画面', async () => {
    const uiPngPath = path.join(profile, 'sample_uiux_3items.png');
    const uiPngBuf = await sharp({
      create: { width: 160, height: 120, channels: 3, background: { r: 80, g: 120, b: 200 } },
    })
      .png()
      .toBuffer();
    fs.writeFileSync(uiPngPath, uiPngBuf);

    const attachInputFile = async (filePath) => {
      const doc = await send('DOM.getDocument', { depth: -1 });
      const node = await send('DOM.querySelector', {
        nodeId: doc.root.nodeId,
        selector: '#media-file-input',
      });
      assert.ok(node.nodeId > 0, '#media-file-input ノードが必要です');
      await send('DOM.setFileInputFiles', {
        nodeId: node.nodeId,
        files: [filePath],
      });
    };

    try {
      // 1. スマホ縦 & ソフトキーボード想定の短高画面で、本文欄と画像添付枠が重ならず隙間が保たれ、取消ボタンが赤系であること
      await send('Emulation.setDeviceMetricsOverride', { width: 375, height: 667, deviceScaleFactor: 2, mobile: true });
      await send('Page.navigate', { url: url + '?uiuxMedia=1#thread-1' });
      await waitFor("document.querySelector('#thread-title')?.textContent === '雑談' && document.querySelectorAll('#comments .post-media-reveal-btn, #comments .post-media-zoom-btn').length > 0");

      await click('#write-comment');
      await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
      await attachInputFile(uiPngPath);
      await waitFor("!document.querySelector('#composer-media-preview').hidden && ['none', 'matrix(1, 0, 0, 1, 0, 0)'].includes(getComputedStyle(document.querySelector('#composer-drawer')).transform)");

      const removeBtnStyle = await evaluate(`(() => {
        const btn = document.querySelector('#media-remove-btn');
        const cs = getComputedStyle(btn);
        return {
          hasDanger: btn.classList.contains('button-danger'),
          color: cs.color,
          borderTopColor: cs.borderTopColor,
        };
      })()`);
      assert.equal(removeBtnStyle.hasDanger, true);
      const parseRgb = (s) => (s.match(/\d+/g) || []).slice(0, 3).map(Number);
      const [cr, cg, cb] = parseRgb(removeBtnStyle.color);
      assert.ok(cr > cg && cr > cb, `取消ボタン文字色が赤系であること: ${removeBtnStyle.color}`);

      const gapPortrait = await evaluate(`(() => {
        const bodyRect = document.querySelector('#comment-body').getBoundingClientRect();
        const mediaRect = document.querySelector('#composer-media-section').getBoundingClientRect();
        return Math.round((mediaRect.top - bodyRect.bottom) * 100) / 100;
      })()`);
      assert.ok(gapPortrait >= 8, `スマホ縦で本文欄と画像枠の間に >=8px の隙間があること (実測 ${gapPortrait}px)`);

      await send('Emulation.setDeviceMetricsOverride', { width: 375, height: 420, deviceScaleFactor: 2, mobile: true });
      await new Promise((r) => setTimeout(r, 80));
      const gapShort = await evaluate(`(() => {
        const bodyRect = document.querySelector('#comment-body').getBoundingClientRect();
        const mediaRect = document.querySelector('#composer-media-section').getBoundingClientRect();
        return Math.round((mediaRect.top - bodyRect.bottom) * 100) / 100;
      })()`);
      assert.ok(gapShort >= 8, `短高(ソフトキーボード想定)でも本文欄と画像枠が重ならないこと (実測 ${gapShort}px)`);

      await click('#media-remove-btn');
      await waitFor("document.querySelector('#composer-media-preview').hidden");
      await click('#composer-close');
      await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open')");

      // 1b. 全 5 テーマで「添付を取り消す」(.button-danger) の通常時・実ポインター hover 時 WCAG コントラスト比 >= 4.5 を検証
      await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
      await click('#write-comment');
      await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
      await attachInputFile(uiPngPath);
      await waitFor("!document.querySelector('#composer-media-preview').hidden && ['none', 'matrix(1, 0, 0, 1, 0, 0)'].includes(getComputedStyle(document.querySelector('#composer-drawer')).transform)");

      const calcContrastRatio = (fgStr, bgStr) => {
        const [r1, g1, b1] = parseRgb(fgStr);
        const [r2, g2, b2] = parseRgb(bgStr);
        const lum = (c) => {
          const v = c / 255;
          return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
        };
        const l1 = 0.2126 * lum(r1) + 0.7152 * lum(g1) + 0.0722 * lum(b1);
        const l2 = 0.2126 * lum(r2) + 0.7152 * lum(g2) + 0.0722 * lum(b2);
        return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
      };

      for (const themeName of ['light', 'dark', 'paper', 'ud-light', 'ud-dark']) {
        await evaluate(`document.documentElement.dataset.theme = ${JSON.stringify(themeName)}`);
        await send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: 0, y: 0 });
        await new Promise((r) => setTimeout(r, 20));
        const normalInfo = await evaluate(`(() => {
          const btn = document.querySelector('#media-remove-btn');
          btn.scrollIntoView({ block: 'center' });
          const cs = getComputedStyle(btn);
          const r = btn.getBoundingClientRect();
          return { fg: cs.color, bg: cs.backgroundColor, cx: r.left + r.width / 2, cy: r.top + r.height / 2 };
        })()`);
        const normalRatio = calcContrastRatio(normalInfo.fg, normalInfo.bg);
        assert.ok(normalRatio >= 4.5, `${themeName} 通常時コントラスト不足: ${normalRatio.toFixed(2)} (${normalInfo.fg} on ${normalInfo.bg})`);

        await send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: normalInfo.cx, y: normalInfo.cy });
        await new Promise((r) => setTimeout(r, 30));
        const hoverInfo = await evaluate(`(() => {
          const cs = getComputedStyle(document.querySelector('#media-remove-btn'));
          return { fg: cs.color, bg: cs.backgroundColor };
        })()`);
        const hoverRatio = calcContrastRatio(hoverInfo.fg, hoverInfo.bg);
        assert.notEqual(hoverInfo.bg, normalInfo.bg, `${themeName} で hover 背景色が変化すること`);
        assert.ok(hoverRatio >= 4.5, `${themeName} hover時コントラスト不足: ${hoverRatio.toFixed(2)} (${hoverInfo.fg} on ${hoverInfo.bg})`);
      }
      await send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: 0, y: 0 });
      await evaluate("document.documentElement.dataset.theme = 'light'");
      await click('#media-remove-btn');
      await waitFor("document.querySelector('#composer-media-preview').hidden");
      await click('#composer-close');
      await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open')");

      // 2. PC では通常表示で開き、「全画面」「等倍(1:1)」の切替・解除・Esc 復帰ができること
      await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
      const hasReveal = await evaluate("Boolean(document.querySelector('#comments .post-media-reveal-btn'))");
      if (hasReveal) {
        await click('#comments .post-media-reveal-btn');
      }
      await waitFor("document.querySelector('#comments .post-media-zoom-btn') && document.querySelector('#comments img.post-media-img')?.naturalWidth > 0");
      await click('#comments .post-media-zoom-btn');
      await waitFor("document.querySelector('#image-lightbox').open && document.querySelector('#lightbox-img').naturalWidth > 0");

      const initialLb = await evaluate(`(() => {
        const fsBtn = document.querySelector('#lightbox-fullscreen-btn');
        const actualBtn = document.querySelector('#lightbox-actual-btn');
        return {
          fs: document.querySelector('#image-lightbox').classList.contains('is-fullscreen'),
          actual: document.querySelector('#image-lightbox').classList.contains('is-actual-size'),
          fsText: fsBtn.textContent,
          actualText: actualBtn.textContent,
          fsHasPressed: fsBtn.hasAttribute('aria-pressed'),
          actualHasPressed: actualBtn.hasAttribute('aria-pressed'),
          fsHasLabel: fsBtn.hasAttribute('aria-label'),
          actualHasLabel: actualBtn.hasAttribute('aria-label'),
        };
      })()`);
      assert.deepEqual(initialLb, {
        fs: false,
        actual: false,
        fsText: '全画面',
        actualText: '等倍',
        fsHasPressed: false,
        actualHasPressed: false,
        fsHasLabel: false,
        actualHasLabel: false,
      });

      await click('#lightbox-fullscreen-btn');
      const afterFs = await evaluate(`(() => {
        const dlg = document.querySelector('#image-lightbox');
        const stage = document.querySelector('#lightbox-stage');
        const img = document.querySelector('#lightbox-img');
        const fsBtn = document.querySelector('#lightbox-fullscreen-btn');
        const closeBtn = document.querySelector('#lightbox-close');
        const dlgRect = dlg.getBoundingClientRect();
        const sRect = stage.getBoundingClientRect();
        const iRect = img.getBoundingClientRect();
        const closeRect = closeBtn.getBoundingClientRect();
        const clientW = document.documentElement.clientWidth;
        return {
          fs: dlg.classList.contains('is-fullscreen'),
          fsText: fsBtn.textContent,
          fsHasPressed: fsBtn.hasAttribute('aria-pressed'),
          fsHasLabel: fsBtn.hasAttribute('aria-label'),
          dlgWidth: dlgRect.width,
          dlgRight: dlgRect.right,
          clientW,
          dlgOverflow: getComputedStyle(dlg).overflow,
          dlgScrollHeight: dlg.scrollHeight,
          dlgClientHeight: dlg.clientHeight,
          closeRightMargin: clientW - closeRect.right,
          objectFit: getComputedStyle(img).objectFit,
          wDiff: Math.abs(iRect.width - sRect.width),
          hDiff: Math.abs(iRect.height - sRect.height),
          overflowX: stage.scrollWidth - stage.clientWidth,
          overflowY: stage.scrollHeight - stage.clientHeight,
        };
      })()`);
      assert.equal(afterFs.fs, true);
      assert.equal(afterFs.fsText, '通常表示');
      assert.equal(afterFs.fsHasPressed, false);
      assert.equal(afterFs.fsHasLabel, false);
      assert.ok(Math.abs(afterFs.dlgWidth - afterFs.clientW) <= 1, `全画面時は clientWidth 一致であること (dlg=${afterFs.dlgWidth}, clientW=${afterFs.clientW})`);
      assert.ok(afterFs.dlgRight <= afterFs.clientW + 0.5, `ルートスクロールバー領域へはみ出さないこと (right=${afterFs.dlgRight}, clientW=${afterFs.clientW})`);
      assert.equal(afterFs.dlgOverflow, 'hidden');
      assert.ok(afterFs.dlgScrollHeight <= afterFs.dlgClientHeight, `dialog 自体にスクロールバーが出ないこと (scroll=${afterFs.dlgScrollHeight}, client=${afterFs.dlgClientHeight})`);
      assert.ok(afterFs.closeRightMargin >= 16, `×ボタンと右端の間に十分な余白があること (${afterFs.closeRightMargin}px)`);
      assert.equal(afterFs.objectFit, 'contain');
      assert.ok(afterFs.wDiff <= 1 && afterFs.hDiff <= 1, `全画面時は画像ボックスがステージ全体に広がること (${afterFs.wDiff}, ${afterFs.hDiff})`);
      assert.ok(afterFs.overflowX <= 1 && afterFs.overflowY <= 1, `全画面 contain 時に不要なスクロールが出ないこと (${afterFs.overflowX}, ${afterFs.overflowY})`);

      // 全画面ONのまま等倍を併用しても position:relative + overflow:auto に切り替わり、解除で全画面 contain へ戻ること
      await click('#lightbox-actual-btn');
      const fsAndActual = await evaluate(`(() => {
        const stage = document.querySelector('#lightbox-stage');
        const img = document.querySelector('#lightbox-img');
        const actualBtn = document.querySelector('#lightbox-actual-btn');
        return {
          actual: document.querySelector('#image-lightbox').classList.contains('is-actual-size'),
          actualText: actualBtn.textContent,
          actualHasPressed: actualBtn.hasAttribute('aria-pressed'),
          actualHasLabel: actualBtn.hasAttribute('aria-label'),
          imgPos: getComputedStyle(img).position,
          stageOverflow: getComputedStyle(stage).overflow,
        };
      })()`);
      assert.deepEqual(fsAndActual, {
        actual: true,
        actualText: '画面に合わせる',
        actualHasPressed: false,
        actualHasLabel: false,
        imgPos: 'relative',
        stageOverflow: 'auto',
      });

      await click('#lightbox-actual-btn');
      const backToFsContain = await evaluate(`(() => {
        const stage = document.querySelector('#lightbox-stage');
        const img = document.querySelector('#lightbox-img');
        const sRect = stage.getBoundingClientRect();
        const iRect = img.getBoundingClientRect();
        return {
          actual: document.querySelector('#image-lightbox').classList.contains('is-actual-size'),
          actualText: document.querySelector('#lightbox-actual-btn').textContent,
          objectFit: getComputedStyle(img).objectFit,
          wDiff: Math.abs(iRect.width - sRect.width),
          hDiff: Math.abs(iRect.height - sRect.height),
        };
      })()`);
      assert.equal(backToFsContain.actual, false);
      assert.equal(backToFsContain.actualText, '等倍');
      assert.equal(backToFsContain.objectFit, 'contain');
      assert.ok(backToFsContain.wDiff <= 1 && backToFsContain.hDiff <= 1);

      // キーボード（Enter）でも全画面／等倍を切り替えられること
      const pressEnter = async () => {
        await send('Input.dispatchKeyEvent', {
          type: 'keyDown',
          key: 'Enter',
          code: 'Enter',
          windowsVirtualKeyCode: 13,
          text: '\r',
          unmodifiedText: '\r',
        });
        await send('Input.dispatchKeyEvent', {
          type: 'keyUp',
          key: 'Enter',
          code: 'Enter',
          windowsVirtualKeyCode: 13,
          text: '\r',
          unmodifiedText: '\r',
        });
      };

      await evaluate("document.querySelector('#lightbox-fullscreen-btn').focus()");
      await pressEnter();
      assert.equal(await evaluate("document.querySelector('#image-lightbox').classList.contains('is-fullscreen')"), false);
      assert.equal(await evaluate("document.querySelector('#lightbox-fullscreen-btn').textContent"), '全画面');

      await evaluate("document.querySelector('#lightbox-actual-btn').focus()");
      await pressEnter();
      const afterActual = await evaluate(`(() => {
        const actualBtn = document.querySelector('#lightbox-actual-btn');
        return {
          actual: document.querySelector('#image-lightbox').classList.contains('is-actual-size'),
          actualText: actualBtn.textContent,
          actualHasPressed: actualBtn.hasAttribute('aria-pressed'),
          actualHasLabel: actualBtn.hasAttribute('aria-label'),
          imgMaxWidth: getComputedStyle(document.querySelector('#lightbox-img')).maxWidth,
        };
      })()`);
      assert.deepEqual(afterActual, {
        actual: true,
        actualText: '画面に合わせる',
        actualHasPressed: false,
        actualHasLabel: false,
        imgMaxWidth: 'none',
      });

      await pressEnter();
      assert.equal(await evaluate("document.querySelector('#image-lightbox').classList.contains('is-actual-size')"), false);
      assert.equal(await evaluate("document.querySelector('#lightbox-actual-btn').textContent"), '等倍');

      await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
      await send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
      await waitFor("!document.querySelector('#image-lightbox').open && !document.querySelector('#lightbox-img').hasAttribute('src')");
      assert.ok((await evaluate("document.activeElement?.className || ''")).includes('post-media-zoom-btn'));

      // 3. スマホ横画面では Lightbox を開いた瞬間から CSS (100dvh) の疑似全画面 contain 表示になり、右上に赤系×・右下に通常表示のみ配置＆requestFullscreen API が呼ばれないこと (F-017)
      await send('Emulation.setDeviceMetricsOverride', { width: 667, height: 375, deviceScaleFactor: 2, mobile: true });
      await evaluate(`(() => {
        window.__fsSpyOrig = Element.prototype.requestFullscreen;
        window.__fsSpyCalls = [];
        Element.prototype.requestFullscreen = function spiedRequestFullscreen(opts) {
          window.__fsSpyCalls.push({ className: this.className || '', navigationUI: opts?.navigationUI || null });
          if (typeof window.__fsSpyOrig === 'function') {
            return window.__fsSpyOrig.apply(this, arguments);
          }
          return Promise.resolve();
        };
      })()`);
      try {
        await click('#comments .post-media-zoom-btn');
        await waitFor("document.querySelector('#image-lightbox').open && document.querySelector('#lightbox-img').naturalWidth > 0");
        assert.deepEqual(await evaluate('window.__fsSpyCalls'), []);
        const landscapeLb = await evaluate(`(() => {
          const dlg = document.querySelector('#image-lightbox');
          const stage = document.querySelector('#lightbox-stage');
          const img = document.querySelector('#lightbox-img');
          const caption = document.querySelector('#lightbox-caption');
          const meta = document.querySelector('#lightbox-meta');
          const actualBtn = document.querySelector('#lightbox-actual-btn');
          const fsBtn = document.querySelector('#lightbox-fullscreen-btn');
          const closeBtn = document.querySelector('#lightbox-close');
          const sRect = stage.getBoundingClientRect();
          const iRect = img.getBoundingClientRect();
          const cRect = caption.getBoundingClientRect();
          const fsRect = fsBtn.getBoundingClientRect();
          const closeRect = closeBtn.getBoundingClientRect();
          const closeCs = getComputedStyle(closeBtn);
          return {
            fs: dlg.classList.contains('is-fullscreen'),
            fsText: fsBtn.textContent,
            fsHasPressed: fsBtn.hasAttribute('aria-pressed'),
            width: Math.round(dlg.getBoundingClientRect().width),
            stageTop: Math.round(sRect.top),
            stageHeight: Math.round(sRect.height),
            metaDisplay: getComputedStyle(meta).display,
            captionHeight: Math.round(cRect.height),
            actualDisplay: getComputedStyle(actualBtn).display,
            closeTop: Math.round(closeRect.top),
            closeRight: Math.round(closeRect.right),
            closeColor: closeCs.color,
            fsRight: Math.round(fsRect.right),
            fsBottom: Math.round(fsRect.bottom),
            objectFit: getComputedStyle(img).objectFit,
            wDiff: Math.abs(iRect.width - sRect.width),
            hDiff: Math.abs(iRect.height - sRect.height),
            overflowX: stage.scrollWidth - stage.clientWidth,
            overflowY: stage.scrollHeight - stage.clientHeight,
          };
        })()`);
        assert.equal(landscapeLb.fs, true);
        assert.equal(landscapeLb.fsText, '通常表示');
        assert.equal(landscapeLb.fsHasPressed, false);
        assert.ok(landscapeLb.width >= 665, `スマホ横画面は最初から全画面表示になること (実測 ${landscapeLb.width})`);
        assert.ok(landscapeLb.stageTop <= 1 && landscapeLb.stageHeight >= 374, `上下バーを消して縦全面を使うこと (top=${landscapeLb.stageTop}, h=${landscapeLb.stageHeight})`);
        assert.equal(landscapeLb.metaDisplay, 'none');
        assert.ok(landscapeLb.captionHeight <= 1);
        assert.equal(landscapeLb.actualDisplay, 'none');
        assert.ok(landscapeLb.closeTop >= 8 && landscapeLb.closeTop <= 24, `閉じる×が右上上端配置されること (top=${landscapeLb.closeTop})`);
        assert.ok(landscapeLb.closeRight >= 645 && landscapeLb.closeRight <= 667, `閉じる×が右端配置されること (right=${landscapeLb.closeRight})`);
        const [clrR, clrG, clrB] = parseRgb(landscapeLb.closeColor);
        assert.ok(clrR > clrG && clrR > clrB, `閉じる×が赤系配色であること: ${landscapeLb.closeColor}`);
        assert.ok(landscapeLb.fsRight >= 645 && landscapeLb.fsRight <= 667, `通常表示ボタンが右端配置されること (right=${landscapeLb.fsRight})`);
        assert.ok(landscapeLb.fsBottom >= 345 && landscapeLb.fsBottom <= 375, `通常表示ボタンが下端配置されること (bottom=${landscapeLb.fsBottom})`);
        assert.equal(landscapeLb.objectFit, 'contain');
        assert.ok(landscapeLb.wDiff <= 1 && landscapeLb.hDiff <= 1, `スマホ横画面でもステージ全体に contain 表示されること (${landscapeLb.wDiff}, ${landscapeLb.hDiff})`);
        assert.ok(landscapeLb.overflowX <= 1 && landscapeLb.overflowY <= 1);

        // 右下の「通常表示」ボタンで通常ダイアログへ戻り、「等倍」を押した後に再び全画面へ戻すと 1:1 が自動解除され、全画面切替時も requestFullscreen が呼ばれないこと
        await click('#lightbox-fullscreen-btn');
        const landscapeNormal = await evaluate(`({
          fs: document.querySelector('#image-lightbox').classList.contains('is-fullscreen'),
          metaDisplay: getComputedStyle(document.querySelector('#lightbox-meta')).display,
        })`);
        assert.equal(landscapeNormal.fs, false);
        assert.notEqual(landscapeNormal.metaDisplay, 'none');

        await click('#lightbox-actual-btn');
        assert.equal(await evaluate("document.querySelector('#image-lightbox').classList.contains('is-actual-size')"), true);

        await click('#lightbox-fullscreen-btn');
        assert.deepEqual(await evaluate('window.__fsSpyCalls'), []);
        const landscapeBackFs = await evaluate(`({
          fs: document.querySelector('#image-lightbox').classList.contains('is-fullscreen'),
          actual: document.querySelector('#image-lightbox').classList.contains('is-actual-size'),
          stageHeight: Math.round(document.querySelector('#lightbox-stage').getBoundingClientRect().height),
          metaDisplay: getComputedStyle(document.querySelector('#lightbox-meta')).display,
        })`);
        assert.equal(landscapeBackFs.fs, true);
        assert.equal(landscapeBackFs.actual, false);
        assert.ok(landscapeBackFs.stageHeight >= 374);
        assert.equal(landscapeBackFs.metaDisplay, 'none');

        await click('#lightbox-close');
        await waitFor("!document.querySelector('#image-lightbox').open && !document.querySelector('#image-lightbox').classList.contains('is-fullscreen')");
        assert.equal(await evaluate("document.querySelector('#image-lightbox').classList.contains('is-fullscreen')"), false);
        assert.ok((await evaluate("document.activeElement?.className || ''")).includes('post-media-zoom-btn'));

        // スマホ横向き全画面でも Esc キーで閉じ、元のボタンへフォーカスが戻ること
        await click('#comments .post-media-zoom-btn');
        await waitFor("document.querySelector('#image-lightbox').open && document.querySelector('#image-lightbox').classList.contains('is-fullscreen')");
        assert.deepEqual(await evaluate('window.__fsSpyCalls'), []);
        await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
        await send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
        await waitFor("!document.querySelector('#image-lightbox').open && !document.querySelector('#image-lightbox').classList.contains('is-fullscreen')");
        assert.ok((await evaluate("document.activeElement?.className || ''")).includes('post-media-zoom-btn'));

        // P2回帰: 縦向きで開いて「等倍」にフォーカスした状態で横向きへ回転してもフォーカスが迷子(BODY)にならず #lightbox-close へ移り、閉鎖後は元画像ボタンへ戻ること
        await send('Emulation.setDeviceMetricsOverride', { width: 375, height: 667, deviceScaleFactor: 2, mobile: true });
        await click('#comments .post-media-zoom-btn');
        await waitFor("document.querySelector('#image-lightbox').open && !document.querySelector('#image-lightbox').classList.contains('is-fullscreen')");
        await evaluate("document.querySelector('#lightbox-actual-btn').focus()");
        assert.equal(await evaluate("document.activeElement?.id"), 'lightbox-actual-btn');
        await send('Emulation.setDeviceMetricsOverride', { width: 667, height: 375, deviceScaleFactor: 2, mobile: true });
        await waitFor("document.querySelector('#image-lightbox').classList.contains('is-fullscreen')");
        assert.equal(await evaluate("document.activeElement?.id"), 'lightbox-close');
        await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
        await send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
        await waitFor("!document.querySelector('#image-lightbox').open");
        assert.ok((await evaluate("document.activeElement?.className || ''")).includes('post-media-zoom-btn'));

        assert.equal(await evaluate("(window.__cspViolations || []).length"), 0);
      } finally {
        await evaluate(`if (window.__fsSpyOrig) { Element.prototype.requestFullscreen = window.__fsSpyOrig; delete window.__fsSpyOrig; }`);
      }
    } finally {
      await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    }
  });

  await t.test('v1.3.1 一般UI(範囲2〜4): ナビバー・トップに戻る・スマホ狭幅/深ツリー/5テーマコントラスト', async () => {
    try {
      // 未ログイン時は「管理画面」入口が非表示で、カテゴリ/スレッド一覧/使い方の3項目だけ表示されること
      await send('Network.clearBrowserCookies');
      await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
      await send('Page.navigate', { url: url + '?scope2=guest#thread-1' });
      await waitFor("document.querySelector('#thread-title')?.textContent === '雑談' && document.querySelector('#auth-open-label')?.textContent === 'ログイン'");

      const guestNav = await evaluate(`({
        hasCat: !document.querySelector('#nav-categories')?.hidden,
        hasThr: !document.querySelector('#nav-threads')?.hidden,
        hasGuide: !document.querySelector('#guide-open')?.hidden,
        adminHidden: Boolean(document.querySelector('#masthead-admin-link')?.hidden),
        catCurrent: document.querySelector('#nav-categories')?.getAttribute('aria-current'),
        catBorderBottom: getComputedStyle(document.querySelector('#nav-categories')).borderBottomWidth,
      })`);
      assert.deepEqual(guestNav, {
        hasCat: true,
        hasThr: true,
        hasGuide: true,
        adminHidden: true,
        catCurrent: 'location',
        catBorderBottom: '3px',
      });

      await click('#guide-open');
      await waitFor("document.querySelector('#guide-dialog')?.open === true");
      await click('#guide-close');
      await waitFor("document.querySelector('#guide-dialog')?.open === false");

      // 管理者ログイン後は #masthead-admin-link が表示されること + 深い返信ツリー(5階層)を生成
      await evaluate(`
        (async () => {
          const res = await fetch('api/auth/login', {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body: JSON.stringify({ username: 'race_reg_user', password: 'race-reg-pass-1234' }),
          });
          if (!res.ok) throw new Error('admin login failed: ' + res.status);
        })()
      `);
      const d0 = db.createPost({ threadId: 1, authorName: '階層0', visitorId: 'DEPTH00001', content: '深いツリー検証テキスト_長文折返し確認ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789' });
      const d1 = db.createPost({ threadId: 1, parentId: d0.id, authorName: '階層1', visitorId: 'DEPTH00002', content: '返信1段目_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' });
      const d2 = db.createPost({ threadId: 1, parentId: d1.id, authorName: '階層2', visitorId: 'DEPTH00003', content: '返信2段目_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB' });
      const d3 = db.createPost({ threadId: 1, parentId: d2.id, authorName: '階層3', visitorId: 'DEPTH00004', content: '返信3段目_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC' });
      db.createPost({ threadId: 1, parentId: d3.id, authorName: '階層4', visitorId: 'DEPTH00005', content: '返信4段目フラット表示_DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD' });

      await send('Page.navigate', { url: url + '?scope2=admin#thread-1' });
      await waitFor("document.querySelector('#masthead-admin-link')?.hidden === false && document.querySelector('#comments')?.textContent.includes('階層4')");
      assert.match(await evaluate("document.querySelector('#masthead-admin-link').getAttribute('href')"), /admin\.html$/);

      // 320px 狭幅でナビバー(管理者4項目)・深い返信ツリーとも横スクロールが出ないこと
      await send('Emulation.setDeviceMetricsOverride', { width: 320, height: 640, deviceScaleFactor: 1, mobile: true });
      const narrowMetrics = await evaluate(`({
        clientW: document.documentElement.clientWidth,
        scrollW: document.documentElement.scrollWidth,
        scrollH: document.documentElement.scrollHeight,
        commentTextW: document.querySelector('#comments .comment-text')?.getBoundingClientRect().width || 0,
        fabTopInitialHidden: document.querySelector('#fab-top')?.hidden,
      })`);
      assert.ok(narrowMetrics.scrollW <= narrowMetrics.clientW, `320px横はみ出し: ${JSON.stringify(narrowMetrics)}`);
      assert.ok(narrowMetrics.scrollH > 1000, `ページ高が不足: ${narrowMetrics.scrollH}`);
      assert.ok(narrowMetrics.commentTextW >= 180, `本文幅が狭い: ${narrowMetrics.commentTextW}`);
      assert.equal(narrowMetrics.fabTopInitialHidden, true);

      // #nav-threads 押下で aria-current が切り替わり、スレッド一覧へ移動すること
      await click('#nav-threads');
      assert.equal(await evaluate("document.querySelector('#nav-threads').getAttribute('aria-current')"), 'location');
      assert.equal(await evaluate("document.querySelector('#nav-categories').hasAttribute('aria-current')"), false);

      // scrollY > 320 で #fab-top が #fab-write のすぐ上に 44×44px 以上で表示され、視覚ラベルと読み上げ名が一致すること (WCAG 2.5.3 Label in Name)
      await evaluate("window.scrollTo(0, 520)");
      await waitFor("document.querySelector('#fab-top')?.hidden === false");
      const fabBox = await evaluate(`(() => {
        const topBtn = document.querySelector('#fab-top');
        const topRect = topBtn.getBoundingClientRect();
        const writeRect = document.querySelector('#fab-write').getBoundingClientRect();
        const visibleText = (topBtn.textContent || '').trim();
        const ariaLabel = (topBtn.getAttribute('aria-label') || '').trim();
        return {
          w: topRect.width,
          h: topRect.height,
          aboveWrite: topRect.bottom <= writeRect.top + 1,
          rightAligned: Math.abs(topRect.right - writeRect.right) <= 2,
          visibleText,
          accName: ariaLabel || visibleText,
        };
      })()`);
      assert.ok(fabBox.w >= 44 && fabBox.h >= 44, JSON.stringify(fabBox));
      assert.equal(fabBox.aboveWrite, true, JSON.stringify(fabBox));
      assert.equal(fabBox.rightAligned, true, JSON.stringify(fabBox));
      assert.ok(
        fabBox.visibleText && fabBox.accName.includes(fabBox.visibleText),
        `Label in Name 不一致: visible=${fabBox.visibleText}, accName=${fabBox.accName}`
      );

      // 表示設定シート展開中は .fab-stack も inert になること
      await click('#settings-open');
      await waitFor("document.querySelector('#settings-sheet').classList.contains('is-open')");
      assert.equal(await evaluate("Boolean(document.querySelector('.fab-stack').inert)"), true);
      await click('#settings-close');
      await waitFor("!document.querySelector('#settings-sheet').classList.contains('is-open')");
      assert.equal(await evaluate("Boolean(document.querySelector('.fab-stack').inert)"), false);

      // prefers-reduced-motion: reduce 時は即座に scrollY=0 へ戻り、#fab-top 非表示 & 先頭見出しか #main へフォーカス移動すること
      await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
      await click('#fab-top');
      assert.equal(await evaluate("Math.round(window.scrollY)"), 0);
      assert.equal(await evaluate("document.querySelector('#fab-top').hidden"), true);
      assert.ok(['category-title', 'main'].includes(await evaluate("document.activeElement?.id")));
      assert.equal(await evaluate("document.querySelector('#nav-categories').getAttribute('aria-current')"), 'location');

      // 320×420（ソフトキーボード表示中想定）で入力ドロワーを開いても横スクロールが出ないこと
      await send('Emulation.setDeviceMetricsOverride', { width: 320, height: 420, deviceScaleFactor: 1, mobile: true });
      await click('#write-comment');
      await waitFor("document.querySelector('#composer-drawer').classList.contains('is-open')");
      const keyboardNarrow = await evaluate(`({
        clientW: document.documentElement.clientWidth,
        scrollW: document.documentElement.scrollWidth,
        drawerW: document.querySelector('#composer-drawer').clientWidth,
        drawerScrollW: document.querySelector('#composer-drawer').scrollWidth,
      })`);
      assert.ok(keyboardNarrow.scrollW <= keyboardNarrow.clientW, JSON.stringify(keyboardNarrow));
      assert.ok(keyboardNarrow.drawerScrollW <= keyboardNarrow.drawerW, JSON.stringify(keyboardNarrow));
      await click('#composer-close');
      await waitFor("!document.querySelector('#composer-drawer').classList.contains('is-open')");

      // 全5テーマでナビバー項目と #fab-top のコントラスト比 >= 4.5 を検証
      await evaluate("window.scrollTo(0, 520)");
      await waitFor("document.querySelector('#fab-top')?.hidden === false");
      const navThemeContrast = await evaluate(`(() => {
        const parseRgba = (s) => {
          const m = String(s).match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)(?:,\\s*([\\d.]+))?\\)/i);
          return m ? [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : Number(m[4])] : [0, 0, 0, 0];
        };
        const blendOver = (fg, bg) => {
          const a = fg[3];
          return [
            fg[0] * a + bg[0] * (1 - a),
            fg[1] * a + bg[1] * (1 - a),
            fg[2] * a + bg[2] * (1 - a),
            1,
          ];
        };
        const effectiveBg = (el) => {
          const chain = [];
          for (let cur = el; cur; cur = cur.parentElement) {
            chain.push(parseRgba(getComputedStyle(cur).backgroundColor));
          }
          let acc = parseRgba(getComputedStyle(document.body).backgroundColor);
          if (acc[3] === 0) acc = [255, 255, 255, 1];
          for (let i = chain.length - 1; i >= 0; i -= 1) {
            if (chain[i][3] > 0) acc = blendOver(chain[i], acc);
          }
          return acc;
        };
        const relLum = ([r, g, b]) => {
          const f = (c) => { const v = c / 255; return v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
          return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
        };
        const ratio = (c1, c2) => {
          const l1 = relLum(c1);
          const l2 = relLum(c2);
          return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
        };
        const out = {};
        for (const theme of ['light', 'dark', 'paper', 'ud-light', 'ud-dark']) {
          document.documentElement.dataset.theme = theme;
          const catEl = document.querySelector('#nav-categories');
          const thrEl = document.querySelector('#nav-threads');
          const admEl = document.querySelector('#masthead-admin-link');
          const topEl = document.querySelector('#fab-top');
          out[theme] = {
            cat: ratio(parseRgba(getComputedStyle(catEl).color), effectiveBg(catEl)),
            thr: ratio(parseRgba(getComputedStyle(thrEl).color), effectiveBg(thrEl)),
            adm: ratio(parseRgba(getComputedStyle(admEl).color), effectiveBg(admEl)),
            top: ratio(parseRgba(getComputedStyle(topEl).color), effectiveBg(topEl)),
          };
        }
        document.documentElement.dataset.theme = 'light';
        return out;
      })()`);
      for (const [theme, r] of Object.entries(navThemeContrast)) {
        assert.ok(r.cat >= 4.5, `${theme} nav cat=${r.cat}`);
        assert.ok(r.thr >= 4.5, `${theme} nav thr=${r.thr}`);
        assert.ok(r.adm >= 4.5, `${theme} nav adm=${r.adm}`);
        assert.ok(r.top >= 4.5, `${theme} fab top=${r.top}`);
      }

      assert.equal(await evaluate("(window.__cspViolations || []).length"), 0);
    } finally {
      await send('Emulation.setEmulatedMedia', { features: [] });
      await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
      await send('Network.clearBrowserCookies');
    }
  });

  if (process.env.FRONTEND_ARTIFACT_DIR) {
    fs.mkdirSync(process.env.FRONTEND_ARTIFACT_DIR, { recursive: true });
    const screenshot = await send('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(path.join(process.env.FRONTEND_ARTIFACT_DIR, 'mobile-composer.png'), Buffer.from(screenshot.data, 'base64'));
  }
  assert.deepEqual(errors, []);
});
