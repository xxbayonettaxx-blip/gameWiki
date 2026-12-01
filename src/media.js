'use strict';

/**
 * =====================================================================
 * src/media.js
 * 役割：【画像工場】sharp による静止画検証・WebP 再エンコード・変換キュー・GC ワーカー
 * 方針：
 *   - 外部入力はマジックバイト＋sharp metadata で形式検証し、SVG・アニメ(pages > 1)・画素爆弾を拒否する。
 *   - .rotate() で EXIF 向きを焼き付けた後、メタデータ保持なしで sm/md WebP へ再変換して EXIF/GPS を除去する。
 *   - 954 MiB RAM 保護のため sharp.concurrency(1) ＋ アプリ同時変換 1 ＋ 待機上限 2 を強制する。
 *   - タイムアウト時も実処理完了まで実行枠を解放せず、次ジョブとの重複起動を防止する（F2 契約）。
 * =====================================================================
 */

const crypto = require('node:crypto');
const sharp = require('sharp');
const { ValidationError } = require('./validators');

const DEFAULT_MEDIA_CONFIG = Object.freeze({
  maxSourceBytes: 5 * 1024 * 1024, // 5 MiB
  maxStoredBytesPerAsset: 2 * 1024 * 1024, // 2 MiB (sm + md 合計上限)
  limitInputPixels: 16_777_216, // 4096x4096 相当（12/01 Linux早期実測P2-3に基づく保守上限）
  allowedInputFormats: Object.freeze(['jpeg', 'png', 'webp']),
  variants: Object.freeze({
    sm: Object.freeze({ maxEdge: 480, quality: 80 }),
    md: Object.freeze({ maxEdge: 1280, quality: 82 }),
  }),
  qualityFallbackSteps: Object.freeze([70, 55]),
  maxConcurrency: 1,
  maxQueue: 2,
  sharpConcurrency: 1,
  sharpCache: false, // 12/01 Linux実測でcache=falseが最小ピークメモリ(VmHWM 155.45MiB)かつ速度劣化なしのため採用
  convertTimeoutMs: 15_000,
  minFreeDiskBytes: 5 * 1024 * 1024 * 1024, // 5 GiB
});

class MediaValidationError extends ValidationError {
  constructor(message, statusCode = 400, code = 'INVALID_IMAGE', details = null) {
    super(message, statusCode, code, details);
    this.name = 'MediaValidationError';
  }
}

class MediaQueueFullError extends Error {
  constructor(
    message = '現在画像の変換処理が混み合っています。少し待ってから再試行してください。',
    retryAfterSeconds = 5
  ) {
    super(message);
    this.name = 'MediaQueueFullError';
    this.statusCode = 503;
    this.code = 'MEDIA_QUEUE_FULL';
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

class MediaTimeoutError extends Error {
  constructor(message = '画像変換処理がタイムアウトしました。') {
    super(message);
    this.name = 'MediaTimeoutError';
    this.statusCode = 504;
    this.code = 'MEDIA_CONVERSION_TIMEOUT';
  }
}

// ---------------------------------------------------------------------
// 1. sharp グローバル制御とフォーマット・メタデータ検査
// ---------------------------------------------------------------------
function configureSharpGlobal({
  concurrency = DEFAULT_MEDIA_CONFIG.sharpConcurrency,
  cache = DEFAULT_MEDIA_CONFIG.sharpCache,
} = {}) {
  sharp.concurrency(concurrency);
  sharp.cache(cache === false ? false : cache);
  return {
    concurrency: sharp.concurrency(),
    cache: sharp.cache(),
  };
}

function detectImageMagic(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 12) {
    throw new MediaValidationError(
      '画像データが空または破損しているため処理できません。',
      400,
      'INVALID_IMAGE_FORMAT'
    );
  }

  const headText = buffer.subarray(0, Math.min(256, buffer.length)).toString('utf8').trimStart().toLowerCase();
  if (
    headText.startsWith('<svg') ||
    headText.startsWith('<?xml') ||
    headText.startsWith('<!doctype') ||
    headText.startsWith('<html')
  ) {
    throw new MediaValidationError(
      'SVG・HTML・XML 形式のファイルはアップロードできません（JPEG / PNG / WebP 静止画のみ対応）。',
      400,
      'DISALLOWED_IMAGE_TYPE'
    );
  }

  // JPEG: FF D8 FF
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return 'jpeg';
  }

  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return 'png';
  }

  // WebP: "RIFF" + 4 bytes + "WEBP"
  if (
    buffer[0] === 0x52 &&
    buffer[1] === 0x49 &&
    buffer[2] === 0x46 &&
    buffer[3] === 0x46 &&
    buffer[8] === 0x57 &&
    buffer[9] === 0x45 &&
    buffer[10] === 0x42 &&
    buffer[11] === 0x50
  ) {
    return 'webp';
  }

  throw new MediaValidationError(
    '対応していない画像形式です（静止画 JPEG / PNG / WebP のみアップロード可能です）。',
    400,
    'INVALID_IMAGE_FORMAT'
  );
}

async function verifyNoMetadataLeaked(webpBuffer) {
  const meta = await sharp(webpBuffer).metadata();
  if (meta.format !== 'webp') {
    throw new Error(`出力形式が WebP ではありません: ${meta.format}`);
  }
  const leaked = [];
  if (meta.exif !== undefined) leaked.push('exif');
  if (meta.xmp !== undefined) leaked.push('xmp');
  if (meta.icc !== undefined) leaked.push('icc');
  if (meta.iptc !== undefined) leaked.push('iptc');
  if (leaked.length > 0) {
    throw new Error(`出力 WebP にメタデータが残存しています: ${leaked.join(', ')}`);
  }
  return {
    format: meta.format,
    width: Number(meta.width),
    height: Number(meta.height),
    hasAlpha: Boolean(meta.hasAlpha),
    clean: true,
  };
}

// ---------------------------------------------------------------------
// 2. 入力検証 → EXIF 焼き付け＆除去 → sm / md WebP 再エンコード
// ---------------------------------------------------------------------
async function encodeWebpVariant(inputBuffer, { maxEdge, quality, limitInputPixels }) {
  const { data, info } = await sharp(inputBuffer, { limitInputPixels, pages: 1 })
    .rotate()
    .resize({
      width: maxEdge,
      height: maxEdge,
      fit: 'inside',
      withoutEnlargement: true,
    })
    .webp({ quality })
    .toBuffer({ resolveWithObject: true });

  return {
    buffer: data,
    bytes: data.length,
    width: Number(info.width),
    height: Number(info.height),
    mimeType: 'image/webp',
    sha256: crypto.createHash('sha256').update(data).digest('hex'),
  };
}

async function inspectAndConvertImage(inputBuffer, options = {}) {
  const maxSourceBytes = options.maxSourceBytes ?? DEFAULT_MEDIA_CONFIG.maxSourceBytes;
  const maxStoredBytesPerAsset =
    options.maxStoredBytesPerAsset ?? DEFAULT_MEDIA_CONFIG.maxStoredBytesPerAsset;
  const limitInputPixels = options.limitInputPixels ?? DEFAULT_MEDIA_CONFIG.limitInputPixels;
  const variantSpecs = options.variants ?? DEFAULT_MEDIA_CONFIG.variants;
  const fallbackSteps = options.qualityFallbackSteps ?? DEFAULT_MEDIA_CONFIG.qualityFallbackSteps;

  const detectedMagic = detectImageMagic(inputBuffer);
  if (inputBuffer.length > maxSourceBytes) {
    throw new MediaValidationError(
      `画像ファイルサイズが上限（${Math.floor(maxSourceBytes / (1024 * 1024))} MiB）を超えています。`,
      413,
      'SOURCE_SIZE_EXCEEDED'
    );
  }

  let inputMeta;
  try {
    inputMeta = await sharp(inputBuffer, { limitInputPixels }).metadata();
  } catch (err) {
    if (/exceeds pixel limit/i.test(String(err?.message || ''))) {
      throw new MediaValidationError(
        '画像の画素数が上限を超えているため処理できません。解像度を下げて再試行してください。',
        400,
        'IMAGE_PIXEL_LIMIT_EXCEEDED'
      );
    }
    throw new MediaValidationError(
      '画像データが破損しているか読み取れない形式です。',
      400,
      'INVALID_IMAGE_DATA'
    );
  }

  if (
    !inputMeta ||
    !DEFAULT_MEDIA_CONFIG.allowedInputFormats.includes(inputMeta.format) ||
    inputMeta.format !== detectedMagic
  ) {
    throw new MediaValidationError(
      '画像ヘッダと実際の中身の形式が一致しないか、許可されない形式です。',
      400,
      'INVALID_IMAGE_FORMAT'
    );
  }

  // F3: pages: 1 デコードだけでは複数フレームを拒否できないため、先に metadata().pages > 1 を 400 拒否
  if (Number(inputMeta.pages || 1) > 1) {
    throw new MediaValidationError(
      'アニメーション画像はアップロードできません。静止画（JPEG / PNG / WebP）を選択してください。',
      400,
      'ANIMATED_IMAGE_NOT_ALLOWED'
    );
  }

  async function renderPair(smQuality, mdQuality) {
    const sm = await encodeWebpVariant(inputBuffer, {
      maxEdge: variantSpecs.sm.maxEdge,
      quality: smQuality,
      limitInputPixels,
    });
    const md = await encodeWebpVariant(inputBuffer, {
      maxEdge: variantSpecs.md.maxEdge,
      quality: mdQuality,
      limitInputPixels,
    });
    return { sm, md, totalBytes: sm.bytes + md.bytes };
  }

  let rendered;
  try {
    rendered = await renderPair(variantSpecs.sm.quality, variantSpecs.md.quality);
    if (rendered.totalBytes > maxStoredBytesPerAsset) {
      for (const q of fallbackSteps) {
        rendered = await renderPair(Math.min(variantSpecs.sm.quality, q), Math.min(variantSpecs.md.quality, q));
        if (rendered.totalBytes <= maxStoredBytesPerAsset) {
          break;
        }
      }
    }
  } catch (err) {
    if (/exceeds pixel limit/i.test(String(err?.message || ''))) {
      throw new MediaValidationError(
        '画像の画素数が上限を超えているため処理できません。',
        400,
        'IMAGE_PIXEL_LIMIT_EXCEEDED'
      );
    }
    throw new MediaValidationError(
      '画像の変換処理に失敗しました。別の画像でお試しください。',
      400,
      'IMAGE_DECODE_FAILED'
    );
  }

  if (rendered.totalBytes > maxStoredBytesPerAsset) {
    throw new MediaValidationError(
      '変換後の画像合計サイズが上限（2 MiB）を超えたため保存できません。サイズや解像度を下げて再試行してください。',
      413,
      'OUTPUT_SIZE_EXCEEDED'
    );
  }

  return {
    inputFormat: inputMeta.format,
    inputWidth: Number(inputMeta.width || 0),
    inputHeight: Number(inputMeta.height || 0),
    sourceBytes: inputBuffer.length,
    totalStoredBytes: rendered.totalBytes,
    variants: {
      sm: { variant: 'sm', ...rendered.sm },
      md: { variant: 'md', ...rendered.md },
    },
  };
}

// ---------------------------------------------------------------------
// 3. バルクヘッド変換キュー（同時 1・待機 2・実終了まで枠保持）
// ---------------------------------------------------------------------
function createImageQueue(options = {}) {
  const {
    maxConcurrency = DEFAULT_MEDIA_CONFIG.maxConcurrency,
    maxQueue = DEFAULT_MEDIA_CONFIG.maxQueue,
    defaultTimeoutMs = DEFAULT_MEDIA_CONFIG.convertTimeoutMs,
    sharpConcurrency = DEFAULT_MEDIA_CONFIG.sharpConcurrency,
    sharpCache = DEFAULT_MEDIA_CONFIG.sharpCache,
    configureOnInit = true,
  } = options;

  if (!Number.isSafeInteger(maxConcurrency) || maxConcurrency < 1) {
    throw new Error('maxConcurrency は 1 以上の整数で指定してください。');
  }
  if (!Number.isSafeInteger(maxQueue) || maxQueue < 0) {
    throw new Error('maxQueue は 0 以上の整数で指定してください。');
  }

  if (configureOnInit) {
    configureSharpGlobal({ concurrency: sharpConcurrency, cache: sharpCache });
  }

  let active = 0;
  const waiting = [];
  let totalExecuted = 0;
  let totalRejectedFull = 0;
  let totalTimedOut = 0;

  function pump() {
    while (active < maxConcurrency && waiting.length > 0) {
      const next = waiting.shift();
      runJob(next);
    }
  }

  function runJob(entry) {
    active += 1;
    let callerSettled = false;
    let timer = null;

    const releaseSlot = () => {
      active -= 1;
      pump();
    };

    if (entry.timeoutMs > 0) {
      timer = setTimeout(() => {
        if (!callerSettled) {
          callerSettled = true;
          totalTimedOut += 1;
          entry.reject(new MediaTimeoutError());
        }
        // F2必須契約: タイムアウトしても taskFn 自体が完了・失敗するまで実行枠を開放しない
      }, entry.timeoutMs);
      if (typeof timer.unref === 'function') {
        timer.unref();
      }
    }

    Promise.resolve()
      .then(() => entry.taskFn())
      .then(
        (res) => {
          if (timer) clearTimeout(timer);
          totalExecuted += 1;
          releaseSlot();
          if (!callerSettled) {
            callerSettled = true;
            entry.resolve(res);
          }
        },
        (err) => {
          if (timer) clearTimeout(timer);
          totalExecuted += 1;
          releaseSlot();
          if (!callerSettled) {
            callerSettled = true;
            entry.reject(err);
          }
        }
      );
  }

  function enqueue(taskFn, { timeoutMs = defaultTimeoutMs } = {}) {
    if (typeof taskFn !== 'function') {
      return Promise.reject(new Error('taskFn に関数を指定してください。'));
    }
    if (active < maxConcurrency) {
      return new Promise((resolve, reject) => {
        runJob({ taskFn, timeoutMs, resolve, reject });
      });
    }
    if (waiting.length >= maxQueue) {
      totalRejectedFull += 1;
      return Promise.reject(new MediaQueueFullError());
    }
    return new Promise((resolve, reject) => {
      waiting.push({ taskFn, timeoutMs, resolve, reject });
    });
  }

  function processImage(inputBuffer, convertOptions = {}, queueOptions = {}) {
    return enqueue(() => inspectAndConvertImage(inputBuffer, convertOptions), queueOptions);
  }

  function getStats() {
    return {
      active,
      waiting: waiting.length,
      maxConcurrency,
      maxQueue,
      totalExecuted,
      totalRejectedFull,
      totalTimedOut,
    };
  }

  return {
    enqueue,
    processImage,
    getStats,
  };
}

// ---------------------------------------------------------------------
// 4. 孤児・削除回収ワーカー（GC：期限切れ掃除＋バックアップロック尊重＋再試行バックオフ）
// ---------------------------------------------------------------------
function runMediaGc({
  db,
  storage,
  nowIso = new Date().toISOString(),
  batchLimit = 50,
  baseRetrySeconds = 60,
  maxRetrySeconds = 3600,
}) {
  const utcNowIso = new Date(nowIso).toISOString();
  const nowMs = Date.parse(utcNowIso);

  const expiredCount = db.expireStaleMediaAssets(utcNowIso, batchLimit * 2);

  if (storage.isBackupLockActive({ nowMs })) {
    return {
      expiredCount,
      processed: 0,
      deletedCount: 0,
      failedCount: 0,
      deferredByBackupLock: true,
    };
  }

  const batch = db.listDeletingMediaBatch(utcNowIso, batchLimit);
  let processed = 0;
  let deletedCount = 0;
  let failedCount = 0;
  let deferredByBackupLock = false;

  for (const item of batch) {
    if (item.storage !== 'local') {
      continue;
    }
    processed += 1;
    try {
      const delRes = storage.deleteAssetFiles({
        keyPrefix: item.keyPrefix,
        assetId: item.assetId,
        knownKeys: item.variantKeys,
        respectBackupLock: true,
        nowMs,
      });
      if (delRes.deferredByBackupLock) {
        deferredByBackupLock = true;
        break;
      }
      db.markMediaAssetDeleted(item.assetId, utcNowIso);
      deletedCount += 1;
    } catch (err) {
      const backoffSeconds = Math.min(
        maxRetrySeconds,
        baseRetrySeconds * Math.pow(2, Math.min(10, item.deleteAttempts || 0))
      );
      const nextRetryIso = new Date(nowMs + backoffSeconds * 1000).toISOString();
      db.recordMediaDeleteFailure(
        item.assetId,
        err?.code || 'FS_DELETE_ERROR',
        nextRetryIso,
        utcNowIso
      );
      failedCount += 1;
    }
  }

  return {
    expiredCount,
    processed,
    deletedCount,
    failedCount,
    deferredByBackupLock,
  };
}

module.exports = {
  DEFAULT_MEDIA_CONFIG,
  MediaValidationError,
  MediaQueueFullError,
  MediaTimeoutError,
  configureSharpGlobal,
  detectImageMagic,
  verifyNoMetadataLeaked,
  inspectAndConvertImage,
  createImageQueue,
  runMediaGc,
};
