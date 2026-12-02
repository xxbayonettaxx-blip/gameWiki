-- =====================================================================
-- basic_board v1.3 データベーススキーマ正本 (src/schema.sql)
-- 設計書 画像投稿・配信・表示設定 設計書・実装ロードマップ（第2.2版）PRAGMA user_version = 5 準拠
-- ※ 本ファイルは単一トランザクションで原子適用できるよう純粋なDDLのみを定義する。
-- ※ 接続時PRAGMA（busy_timeout / journal_mode = WAL / foreign_keys = ON）は
--    src/db.js 側でトランザクション外にて設定・検証する。
-- =====================================================================

-- 1. ユーザーテーブル（外部キー参照元のため先に定義。v1.0認証対応）
-- ※ char(12288)=全角空白(U+3000), char(9)=タブ, char(10)=LF, char(13)=CR を除去して空欄を拒否
-- ※ auth_version: パスワード変更/強制リセット/ロール変更時に加算し、進行中ログイン/変更の競合発行を防ぐ
-- ※ must_change_password: 管理者リセット時の仮パスワード強制変更フラグ（1のあいだ通常投稿等を制限）
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE
        CHECK(length(trim(username, ' ' || char(12288) || char(9) || char(10) || char(13))) >= 3 AND length(username) <= 30),
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('admin', 'user')),
    auth_version INTEGER NOT NULL DEFAULT 0,
    must_change_password INTEGER NOT NULL DEFAULT 0 CHECK(must_change_password IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- 2. カテゴリテーブル（左サイドバーの項目）
CREATE TABLE IF NOT EXISTS categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE
        CHECK(length(trim(name, ' ' || char(12288) || char(9) || char(10) || char(13))) >= 1 AND length(name) <= 30),
    display_order INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- 3. スレッドテーブル（上部タブ切替 ＞ タイトル ＞ スレッド別ピン留め案内文）
CREATE TABLE IF NOT EXISTS threads (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category_id INTEGER NOT NULL,
    title TEXT NOT NULL
        CHECK(length(trim(title, ' ' || char(12288) || char(9) || char(10) || char(13))) >= 1 AND length(title) <= 100),
    pinned_text TEXT
        CHECK(pinned_text IS NULL OR length(pinned_text) <= 500),
    is_pinned INTEGER NOT NULL DEFAULT 0 CHECK(is_pinned IN (0, 1)),
    display_order INTEGER NOT NULL DEFAULT 0,
    created_by INTEGER,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    FOREIGN KEY (category_id) REFERENCES categories(id) ON DELETE RESTRICT,
    FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
);

-- 4. 通常投稿・返信ツリーテーブル
-- ・is_pinned = 1 の投稿（＋その返信ツリー）をスレッド上部にピン留め固定する
-- ・UNIQUE(id, thread_id) と複合外部キーにより「同一スレッド内の実在する投稿」への返信のみ許可
-- ・ON DELETE RESTRICT により返信がある親の誤った物理削除を阻止（通常運用は is_deleted = 1 の論理削除）
CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    thread_id INTEGER NOT NULL,
    parent_id INTEGER,
    author_name TEXT NOT NULL DEFAULT '名無しさん'
        CHECK(length(trim(author_name, ' ' || char(12288) || char(9) || char(10) || char(13))) >= 1 AND length(author_name) <= 30),
    visitor_id TEXT NOT NULL CHECK(length(trim(visitor_id)) >= 1),
    content TEXT NOT NULL
        CHECK(length(trim(content, ' ' || char(12288) || char(9) || char(10) || char(13))) >= 1 AND length(content) <= 2000),
    is_pinned INTEGER NOT NULL DEFAULT 0 CHECK(is_pinned IN (0, 1)),
    is_deleted INTEGER NOT NULL DEFAULT 0 CHECK(is_deleted IN (0, 1)),
    created_by INTEGER,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    CHECK (parent_id IS NULL OR parent_id != id),
    UNIQUE (id, thread_id),
    FOREIGN KEY (thread_id) REFERENCES threads(id) ON DELETE RESTRICT,
    FOREIGN KEY (parent_id, thread_id) REFERENCES posts(id, thread_id) ON DELETE RESTRICT,
    FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
);

-- 5. 検索・一覧取得用インデックス
CREATE INDEX IF NOT EXISTS idx_threads_category ON threads(category_id, is_pinned DESC, display_order ASC, id);
CREATE INDEX IF NOT EXISTS idx_posts_thread_parent ON posts(thread_id, parent_id, id);

-- 6. ログインセッションテーブル（v1.0認証用）
-- ・ブラウザCookieには高エントロピーな生トークンを渡し、DBにはSHA-256ハッシュ(64桁hex)のみを保存する
-- ・ユーザー削除時は ON DELETE CASCADE によりセッションも自動消去する
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash) = 64),
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

-- 7. 管理操作監査ログテーブル（v1.1 Step 1追加）
-- ・Web管理操作とCLI操作の両方を状態変更と同一トランザクションで記録する
-- ・detail_json は許可キー要約のみ最大 2048 bytes に制限し、秘密情報を含めない
CREATE TABLE IF NOT EXISTS admin_audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_type TEXT NOT NULL CHECK(actor_type IN ('admin_web', 'cli')),
    actor_user_id INTEGER,
    actor_username TEXT NOT NULL CHECK(length(actor_username) BETWEEN 1 AND 64),
    action TEXT NOT NULL CHECK(length(action) BETWEEN 1 AND 64),
    target_type TEXT NOT NULL CHECK(length(target_type) BETWEEN 1 AND 32),
    target_id TEXT NOT NULL CHECK(length(target_id) BETWEEN 1 AND 128),
    detail_json TEXT NOT NULL CHECK(json_valid(detail_json) AND length(CAST(detail_json AS BLOB)) <= 2048),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    FOREIGN KEY (actor_user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_admin_audit_created_at ON admin_audit_logs(created_at DESC, id DESC);

-- 8. ロール別権限テーブル（v1.2 Step 2追加）
-- ・一般会員（user）と未ログイン（guest）の権限を管理する（admin は常時全権限固定）
-- ・冪等初期シードは src/db.js 側マイグレーションで INSERT OR IGNORE により投入する
CREATE TABLE IF NOT EXISTS role_permissions (
    role TEXT NOT NULL CHECK(role IN ('user', 'guest')),
    permission_key TEXT NOT NULL CHECK(permission_key IN ('create_post', 'create_thread', 'pin_post', 'upload_image')),
    allowed INTEGER NOT NULL CHECK(allowed IN (0, 1)),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    PRIMARY KEY (role, permission_key)
);

-- 9. 画像アセット状態管理テーブル（v1.3 Step 3追加）
-- ・処理開始前に 'processing' + reserved_*_bytes を登録し、並行送信による残量突破と孤児ファイル残留を防ぐ
-- ・削除済み('deleted')後も 24 時間スライディング窓クォータ判定のため source_bytes/stored_bytes/created_at を保持する
CREATE TABLE IF NOT EXISTS media_assets (
    id TEXT PRIMARY KEY CHECK(length(id) = 24),
    kind TEXT NOT NULL CHECK(kind IN ('post', 'avatar', 'fv', 'stamp', 'icon')),
    storage TEXT NOT NULL CHECK(storage IN ('local', 'r2')),
    status TEXT NOT NULL CHECK(status IN ('processing', 'pending', 'attached', 'deleting', 'deleted')),
    uploader_user_id INTEGER,
    uploader_ip_hash TEXT NOT NULL CHECK(length(uploader_ip_hash) BETWEEN 16 AND 64),
    reserved_source_bytes INTEGER NOT NULL DEFAULT 0 CHECK(reserved_source_bytes >= 0),
    reserved_stored_bytes INTEGER NOT NULL DEFAULT 0 CHECK(reserved_stored_bytes >= 0),
    source_bytes INTEGER NOT NULL DEFAULT 0 CHECK(source_bytes >= 0),
    stored_bytes INTEGER NOT NULL DEFAULT 0 CHECK(stored_bytes >= 0),
    key_prefix TEXT NOT NULL CHECK(length(key_prefix) BETWEEN 6 AND 64),
    error_code TEXT,
    delete_attempts INTEGER NOT NULL DEFAULT 0,
    next_retry_at TEXT,
    expires_at TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    FOREIGN KEY (uploader_user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_media_quota_user ON media_assets(uploader_user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_media_quota_ip ON media_assets(uploader_ip_hash, created_at);
CREATE INDEX IF NOT EXISTS idx_media_status_gc ON media_assets(status, expires_at, next_retry_at);

-- 10. 画像バリアント（sm / md 等）実出力メタデータテーブル（v1.3 Step 3追加）
-- ・HTML srcset の w 記述子および aspect-ratio 枠描画に使う実出力 width / height / bytes / sha256 を記録する
CREATE TABLE IF NOT EXISTS media_variants (
    asset_id TEXT NOT NULL,
    variant TEXT NOT NULL CHECK(variant IN ('sm', 'md', 'av', 'stamp', 'fv_pc', 'fv_sp')),
    object_key TEXT NOT NULL UNIQUE,
    mime_type TEXT NOT NULL CHECK(mime_type IN ('image/webp', 'image/png', 'image/x-icon')),
    bytes INTEGER NOT NULL CHECK(bytes > 0),
    width INTEGER NOT NULL CHECK(width BETWEEN 1 AND 8192),
    height INTEGER NOT NULL CHECK(height BETWEEN 1 AND 8192),
    sha256 TEXT NOT NULL CHECK(length(sha256) = 64),
    PRIMARY KEY (asset_id, variant),
    FOREIGN KEY (asset_id) REFERENCES media_assets(id) ON DELETE CASCADE
);

-- 11. 投稿への画像添付中間テーブル（v1.3 Step 3追加）
-- ・asset_id UNIQUE により別投稿・別列を跨いだ同一画像の二重添付を DDL レベルで禁止する
-- ・ON DELETE RESTRICT により投稿/アセットの無断物理削除を防ぎ、必ず明示TXで post_media 解除→deleting 遷移を通す
CREATE TABLE IF NOT EXISTS post_media (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER NOT NULL,
    display_order INTEGER NOT NULL DEFAULT 0,
    slot TEXT NOT NULL DEFAULT 'desktop' CHECK(slot IN ('desktop', 'mobile')),
    asset_id TEXT NOT NULL UNIQUE,
    alt_text TEXT NOT NULL DEFAULT '' CHECK(length(alt_text) <= 200),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE (post_id, display_order, slot),
    FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE RESTRICT,
    FOREIGN KEY (asset_id) REFERENCES media_assets(id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_post_media_post ON post_media(post_id, display_order, slot, id);

-- 12. DB外削除ジャーナル用 Transactional Outbox テーブル（v1.3 P1-1 / P1-3 追加）
-- ・画像あり／なしを問わず全削除操作と同一TX内に記録し、外部JSONL書込失敗時も再起動・定期処理で再送可能にする
-- ・投稿本文・ユーザー名・IP・秘密値は一切記録せず、非PIIの識別子と作成・削除日時のみ保持する
CREATE TABLE IF NOT EXISTS delete_journal_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    action TEXT NOT NULL CHECK(action IN (
        'admin_delete_post',
        'admin_purge_thread',
        'cli_delete',
        'cli_purge_tree',
        'cli_purge_thread',
        'cli_reconcile',
        'startup_reconcile'
    )),
    thread_id INTEGER,
    thread_created_at TEXT,
    post_ids_json TEXT NOT NULL CHECK(json_valid(post_ids_json)),
    post_refs_json TEXT NOT NULL CHECK(json_valid(post_refs_json)),
    assets_json TEXT NOT NULL CHECK(json_valid(assets_json)),
    deleted_at TEXT NOT NULL,
    flushed_at TEXT,
    flush_attempts INTEGER NOT NULL DEFAULT 0 CHECK(flush_attempts >= 0),
    last_error TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_delete_journal_outbox_pending
    ON delete_journal_outbox(flushed_at, id);
