'use strict';

/**
 * =====================================================================
 * server.js
 * 役割：【起動入口】環境変数の検査・実DB接続・HTTPサーバー待受(listen)・終了処理
 * 方針：
 *   - テストコードからはこのファイルを読み込まず src/app.js を使用する。
 *   - ローカルおよびリバースプロキシ配下では既定で 127.0.0.1（ループバック）のみ待ち受ける。
 *   - 起動ログに実際のDBパス・PRAGMA値（foreign_keys / journal_mode）・待受先を出力し観測性を確保する。
 * =====================================================================
 */

const fs = require('node:fs');
const path = require('node:path');
const { PROJECT_ROOT, createBoardDb, resolveProjectDbPath } = require('./src/db');
const { DEFAULT_PUBLIC_DIR, createApp } = require('./src/app');
const { resolveAssetsDir, createLocalStorageAdapter } = require('./src/storage');
const { DEFAULT_MEDIA_CONFIG, createImageQueue, runMediaGc } = require('./src/media');
const {
  createMediaDeleteJournal,
  flushDeleteJournalOutbox,
  resolveDeleteJournalPath,
} = require('./src/media_journal');
const { validateIdSecret } = require('./src/validators');
const { version: APP_VERSION } = require('./package.json');

function resolvePublicDir(rawPublicDir) {
  if (!rawPublicDir || rawPublicDir.trim() === '') {
    return DEFAULT_PUBLIC_DIR;
  }
  const resolved = path.isAbsolute(rawPublicDir)
    ? path.normalize(rawPublicDir)
    : path.resolve(PROJECT_ROOT, rawPublicDir.trim());

  let stat;
  try {
    stat = fs.statSync(resolved);
  } catch {
    throw new Error(`指定された公開フォルダ PUBLIC_DIR が存在しません: ${resolved}`);
  }
  if (!stat.isDirectory()) {
    throw new Error(`指定された PUBLIC_DIR はディレクトリではありません: ${resolved}`);
  }
  return resolved;
}

function startServer() {
  // 1. 環境変数の検証（秘密鍵不足時は勝手に自動生成せず、明確なエラーを出して即停止する）
  const idSecret = validateIdSecret(process.env.ID_SECRET);
  const host = (process.env.HOST || '127.0.0.1').trim();
  const rawPort = process.env.PORT || '3001';
  const port = Number(rawPort);

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`環境変数 PORT の値が不正です: ${rawPort}`);
  }

  const trustProxy = String(process.env.TRUST_PROXY || 'false').toLowerCase() === 'true';
  const allowedOrigin = process.env.ALLOWED_ORIGIN || null;
  const allowSignup = String(process.env.ALLOW_SIGNUP || 'true').toLowerCase() !== 'false';
  const devInsecureCookie =
    String(process.env.DEV_INSECURE_COOKIE || 'false').toLowerCase() === 'true';
  const dbPath = resolveProjectDbPath(process.env.DB_PATH || './data/board.db');
  const publicDir = resolvePublicDir(process.env.PUBLIC_DIR);
  const assetsDir = resolveAssetsDir(process.env.ASSETS_DIR || './data/assets');
  const mediaEnv = (process.env.MEDIA_ENV || 'dev').trim();
  const mediaDeleteJournalPath = resolveDeleteJournalPath(
    process.env.MEDIA_DELETE_JOURNAL_PATH || './data/audit/media_delete_journal.jsonl'
  );
  const rawMirrorJournalPath = process.env.MEDIA_DELETE_JOURNAL_MIRROR_PATH;
  const mediaDeleteJournalMirrorPath =
    typeof rawMirrorJournalPath === 'string' && rawMirrorJournalPath.trim()
      ? resolveDeleteJournalPath(rawMirrorJournalPath)
      : null;
  const enableImageUpload = String(process.env.ENABLE_IMAGE_UPLOAD || 'true').toLowerCase() !== 'false';
  const rawGcInterval = process.env.MEDIA_GC_INTERVAL_MS ?? '300000';
  const gcIntervalMs = Number(rawGcInterval);
  if (!Number.isInteger(gcIntervalMs) || gcIntervalMs < 0) {
    throw new Error(`環境変数 MEDIA_GC_INTERVAL_MS の値が不正です: ${rawGcInterval}`);
  }

  // 2. 実データベース・画像ストレージ・削除ジャーナル・変換キューの初期化と PRAGMA 状態の検証
  const db = createBoardDb({ dbPath });
  const dbStatus = db.getStatus();
  const mediaStorage = createLocalStorageAdapter({ rootDir: assetsDir, envName: mediaEnv });
  const mediaJournal = createMediaDeleteJournal({
    journalPath: mediaDeleteJournalPath,
    mediaEnv,
    mirrorPath: mediaDeleteJournalMirrorPath,
    lockWaitTimeoutMs: 0,
  });
  const imageQueue = createImageQueue();

  // 2b. 削除ジャーナル初期化 ＋ v1.2 ロールバック等孤立補正 ＋ 未転記Outbox再送 ＋ 起動時 GC
  const startupNowIso = new Date().toISOString();
  try {
    mediaJournal.ensureInitialized({ mediaEnv, nowIso: startupNowIso, lockWaitTimeoutMs: 1000 });
  } catch (journalInitErr) {
    if (journalInitErr?.code === 'MEDIA_JOURNAL_LOCK_BUSY') {
      console.warn(
        `[WARN] [MEDIA_JOURNAL_DEFERRED] action=startup_init err=${journalInitErr?.message || 'locked'}`
      );
    } else {
      console.error(
        `[CRITICAL] [MEDIA_JOURNAL_FAIL] action=startup_init err=${journalInitErr?.message || 'unknown error'}`
      );
    }
  }
  const reconcileResult = db.reconcileOrphanedDeletedPostMedia(startupNowIso, {
    journalAction: 'startup_reconcile',
  });
  if (reconcileResult.reconciledPosts > 0 || reconcileResult.detachedMedia.length > 0) {
    console.log(
      `[STARTUP] ロールバック復帰後の孤立画像参照を補正しました: posts=${reconcileResult.reconciledPosts} assets=${reconcileResult.detachedMedia.length}`
    );
  }
  const startupFlush = flushDeleteJournalOutbox({
    db,
    journal: mediaJournal,
    nowIso: startupNowIso,
    lockWaitTimeoutMs: 1000,
    throwOnError: false,
  });
  if (startupFlush.deferredByLock) {
    console.warn(
      `[WARN] [MEDIA_JOURNAL_DEFERRED] action=startup_flush flushed=${startupFlush.flushedCount} pendingOutbox=${startupFlush.remainingPending}`
    );
  }
  if (startupFlush.failedCount > 0 || (!startupFlush.deferredByLock && startupFlush.remainingPending > 0)) {
    console.error(
      `[CRITICAL] [MEDIA_JOURNAL_FAIL] action=startup_flush flushed=${startupFlush.flushedCount} pendingOutbox=${startupFlush.remainingPending} err=${startupFlush.lastError || 'unknown error'}`
    );
  } else if (startupFlush.flushedCount > 0) {
    console.log(`[STARTUP] 未転記削除ジャーナル Outbox を再送しました: flushed=${startupFlush.flushedCount}`);
  }
  try {
    const startupGc = runMediaGc({ db, storage: mediaStorage, nowIso: startupNowIso });
    if (startupGc.deletedCount > 0 || startupGc.expiredCount > 0 || startupGc.deferredByBackupLock) {
      console.log(
        `[STARTUP] 初期メディアGC完了: expired=${startupGc.expiredCount} deleted=${startupGc.deletedCount} failed=${startupGc.failedCount} deferredByLock=${startupGc.deferredByBackupLock}`
      );
    }
  } catch (startupGcErr) {
    console.warn('[WARN] 起動時画像GCでエラーが発生しました:', startupGcErr?.message || 'unknown error');
  }

  // 3. アプリケーションの組立て
  const server = createApp({
    db,
    idSecret,
    trustProxy,
    allowedOrigin,
    allowSignup,
    devInsecureCookie,
    publicDir,
    mediaStorage,
    mediaJournal,
    imageQueue,
    enableImageUpload,
  });

  try {
    server.refreshDiskUsageCache();
  } catch (diskCacheErr) {
    console.warn('[WARN] 起動時ストレージ容量キャッシュ更新エラー:', diskCacheErr?.message || 'unknown error');
  }

  // 3b. 未転記Outbox再送・期限切れ画像回収(GC)・容量キャッシュ定期更新ワーカー
  let gcTimer = null;
  if (gcIntervalMs > 0) {
    gcTimer = setInterval(() => {
      const tickIso = new Date().toISOString();
      try {
        server.flushDeleteJournalOutbox(tickIso, { action: 'periodic_flush' });
      } catch (flushErr) {
        console.error(`[CRITICAL] [MEDIA_JOURNAL_FAIL] action=periodic_flush err=${flushErr?.message || 'unknown error'}`);
      }
      try {
        runMediaGc({ db, storage: mediaStorage, nowIso: tickIso });
      } catch (gcErr) {
        console.warn('[WARN] 画像GC実行中にエラーが発生しました:', gcErr?.message || 'unknown error');
      }
      try {
        server.refreshDiskUsageCache();
      } catch (cacheErr) {
        console.warn('[WARN] ストレージ容量キャッシュ更新エラー:', cacheErr?.message || 'unknown error');
      }
    }, gcIntervalMs);
    if (typeof gcTimer.unref === 'function') {
      gcTimer.unref();
    }
  }

  // 4. ポート待受の開始と観測ログ出力
  server.listen(port, host, () => {
    const addr = server.address();
    console.log('==========================================================');
    console.log(`[STARTUP] basic_board v${APP_VERSION} が起動しました`);
    console.log(`[STARTUP] 待受アドレス : http://${addr.address}:${addr.port}`);
    console.log(`[STARTUP] 公開フォルダ : ${publicDir}`);
    console.log(`[STARTUP] DBファイル   : ${dbStatus.dbPath}`);
    console.log(
      `[STARTUP] SQLite設定   : foreign_keys=${dbStatus.foreignKeys}, journal_mode=${dbStatus.journalMode}, schemaVersion=${dbStatus.schemaVersion}`
    );
    if (Array.isArray(dbStatus.missingRolePermissions) && dbStatus.missingRolePermissions.length > 0) {
      console.warn(
        `[WARN] role_permissions 欠損行を検出（安全のため拒否扱い）: ${dbStatus.missingRolePermissions
          .map((m) => `${m.role}.${m.permissionKey}`)
          .join(', ')}`
      );
    }
    console.log(
      `[STARTUP] 画像投稿     : enabled=${enableImageUpload}, env=${mediaStorage.envName}, assetsDir=${mediaStorage.rootDir}, limitInputPixels=${DEFAULT_MEDIA_CONFIG.limitInputPixels}, sharpCache=${DEFAULT_MEDIA_CONFIG.sharpCache === false ? 'off' : 'on'}`
    );
    console.log(`[STARTUP] プロキシ信頼 : trustProxy=${trustProxy}`);
    console.log(
      `[STARTUP] 認証構成     : allowSignup=${allowSignup}, cookieMode=${devInsecureCookie ? 'DEV HTTP' : 'HTTPS __Host-'}, allowedOrigin=${allowedOrigin ? allowedOrigin.trim() : '(Host自動)'}`
    );
    console.log('==========================================================');
  });

  // 5. 安全な終了処理（Ctrl+C や systemd 停止時にWALを綺麗に閉じてDB破損を防ぐ）
  let shuttingDown = false;
  function shutdown(signal) {
    if (shuttingDown) return;
    shuttingDown = true;
    if (gcTimer) {
      clearInterval(gcTimer);
      gcTimer = null;
    }
    console.log(`\n[SHUTDOWN] ${signal} を受信しました。サーバーを安全に停止します...`);
    server.close(() => {
      try {
        db.close();
        console.log('[SHUTDOWN] SQLite接続を閉じました。終了します。');
      } finally {
        process.exit(0);
      }
    });
    // 万が一通信が残り続けた場合の強制終了タイマー
    setTimeout(() => {
      try {
        db.close();
      } catch {
        // ignore
      }
      process.exit(1);
    }, 5000).unref();
  }

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));

  return { server, db };
}

if (require.main === module) {
  try {
    startServer();
  } catch (err) {
    console.error('[FATAL] 起動に失敗しました:', err.message);
    process.exit(1);
  }
}

module.exports = { startServer };
