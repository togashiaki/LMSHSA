from fastapi import FastAPI, HTTPException, Query, Response, Request, Depends
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
from typing import List, Optional, Dict, Any, Tuple
from contextlib import contextmanager
import psycopg2
from psycopg2.extras import RealDictCursor
import bcrypt
import jwt
import secrets
import string
import time
import os
import json
import re
import math
import statistics as stats_lib
from datetime import datetime, timezone, timedelta, date

# Múi giờ Hà Nội (Việt Nam không có giờ mùa hè)
VN_TZ = timezone(timedelta(hours=7))

def now_vn() -> datetime:
    return datetime.now(VN_TZ)

def parse_vn_local(s: Optional[str]) -> Optional[datetime]:
    """Đổi chuỗi YYYY-MM-DDTHH:MM (hoặc YYYY-MM-DD) do giáo viên nhập thành datetime có múi giờ +07:00."""
    if not s:
        return None
    raw = str(s).strip()
    if not raw:
        return None
    try:
        # Nếu đã có timezone offset
        if re.search(r'(Z|[+-]\d{2}:?\d{2})$', raw, re.IGNORECASE):
            return datetime.fromisoformat(raw.replace('Z', '+00:00')).astimezone(VN_TZ)
        if re.fullmatch(r'\d{4}-\d{2}-\d{2}', raw):
            return datetime.strptime(raw, "%Y-%m-%d").replace(tzinfo=VN_TZ)
        if re.fullmatch(r'\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}', raw):
            raw_norm = raw.replace(' ', 'T')
            return datetime.strptime(raw_norm, "%Y-%m-%dT%H:%M").replace(tzinfo=VN_TZ)
        if re.fullmatch(r'\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}', raw):
            raw_norm = raw.replace(' ', 'T')
            return datetime.strptime(raw_norm, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=VN_TZ)
        dt = datetime.fromisoformat(raw.replace(' ', 'T'))
        return dt.replace(tzinfo=VN_TZ) if dt.tzinfo is None else dt.astimezone(VN_TZ)
    except Exception:
        return None

from fastapi.middleware.gzip import GZipMiddleware

app = FastAPI(title="Hệ thống Quản lý Lớp học - LMS")
app.add_middleware(GZipMiddleware, minimum_size=1000)

@app.api_route("/ping", methods=["GET", "HEAD"])
async def ping():
    return Response(content="OK", media_type="text/plain", status_code=200)

DATABASE_URL = os.getenv("DATABASE_URL")

# Khóa bí mật JWT; nếu thiếu sẽ sinh tạm và cảnh báo rõ ràng
SECRET_KEY = os.getenv("SECRET_KEY")
if not SECRET_KEY:
    SECRET_KEY = secrets.token_urlsafe(32)
    print(
        "[CẢNH BÁO] Chưa đặt biến môi trường SECRET_KEY! "
        "Đang dùng khóa ngẫu nhiên tạm thời — mọi phiên đăng nhập sẽ mất khi khởi động lại server."
    )

JWT_ALGORITHM = "HS256"
SESSION_COOKIE_NAME = "lms_session"
SESSION_TTL_SECONDS = 7 * 24 * 60 * 60  # 7 ngày

# Giới hạn chống dò mật khẩu: lưu trong bộ nhớ (chỉ đúng khi chạy 1 worker)
_LOGIN_FAILS: Dict[Tuple[str, str], List[float]] = {}
MAX_LOGIN_FAILS = 5
LOGIN_WINDOW_SECONDS = 10 * 60  # 10 phút

WEAK_PASSWORDS = {"123456", "12345678", "password", "matkhau", "111111", "000000"}
USERNAME_RE = re.compile(r"^[a-z0-9._-]{3,30}$")

def get_db():
    if not DATABASE_URL:
        raise Exception("Chưa cấu hình DATABASE_URL trong biến môi trường!")
    conn = psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor)
    return conn

@contextmanager
def db():
    """Mở kết nối PostgreSQL và luôn đóng trong finally để tránh rò rỉ kết nối."""
    conn = get_db()
    cursor = conn.cursor()
    try:
        yield conn, cursor
    finally:
        try:
            cursor.close()
        finally:
            conn.close()

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

def verify_password(plain: str, hashed: str) -> bool:
    if not hashed or not plain:
        return False
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except (ValueError, TypeError):
        return False

def normalize_username(username: str) -> str:
    return (username or "").strip().lower()

def validate_username(username: str) -> str:
    norm = normalize_username(username)
    if not USERNAME_RE.match(norm):
        raise HTTPException(
            status_code=400,
            detail="Tên đăng nhập dài 3–30 ký tự, chỉ gồm chữ thường a-z, số 0-9, dấu chấm (.), gạch dưới (_), gạch ngang (-)"
        )
    return norm

def validate_new_password(password: str, username: str = ""):
    if not password or len(password) < 6:
        raise HTTPException(status_code=400, detail="Mật khẩu mới phải có tối thiểu 6 ký tự")
    pw_lower = password.strip().lower()
    if pw_lower in WEAK_PASSWORDS:
        raise HTTPException(status_code=400, detail="Mật khẩu quá yếu, vui lòng chọn mật khẩu khác")
    if username and pw_lower == normalize_username(username):
        raise HTTPException(status_code=400, detail="Mật khẩu không được trùng với tên đăng nhập")

def generate_temp_password(length: int = 8) -> str:
    """Sinh mật khẩu tạm dễ đọc, loại bỏ ký tự dễ nhầm: 0, O, 1, l, I."""
    alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(length))

def is_https_request(request: Request) -> bool:
    # Kiểm tra x-forwarded-proto vì ứng dụng chạy sau reverse proxy của Render
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    if proto:
        return proto == "https"
    return request.url.scheme == "https"

def set_session_cookie(response: Response, request: Request, user_id: int, token_version: int):
    payload = {
        "sub": str(user_id),
        "tv": int(token_version or 0),
        "exp": int(time.time()) + SESSION_TTL_SECONDS,
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm=JWT_ALGORITHM)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=is_https_request(request),
        path="/",
    )

def clear_session_cookie(response: Response):
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")

def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"

def check_login_rate_limit(username_norm: str, client_ip: str):
    key = (username_norm, client_ip)
    now = time.time()
    recent = [t for t in _LOGIN_FAILS.get(key, []) if now - t < LOGIN_WINDOW_SECONDS]
    if recent:
        _LOGIN_FAILS[key] = recent
    elif key in _LOGIN_FAILS:
        del _LOGIN_FAILS[key]
    if len(recent) >= MAX_LOGIN_FAILS:
        oldest = min(recent)
        wait_minutes = max(1, math.ceil((LOGIN_WINDOW_SECONDS - (now - oldest)) / 60))
        raise HTTPException(
            status_code=429,
            detail=f"Bạn nhập sai quá nhiều lần, thử lại sau {wait_minutes} phút"
        )

def record_login_failure(username_norm: str, client_ip: str):
    key = (username_norm, client_ip)
    now = time.time()
    recent = [t for t in _LOGIN_FAILS.get(key, []) if now - t < LOGIN_WINDOW_SECONDS]
    recent.append(now)
    _LOGIN_FAILS[key] = recent

def clear_login_failures(username_norm: str, client_ip: str):
    _LOGIN_FAILS.pop((username_norm, client_ip), None)

def serialize_user_session(user: dict) -> dict:
    return {
        "id": user["id"],
        "username": user["username"],
        "full_name": user["full_name"],
        "role": user["role"],
        "student_id": user.get("student_id"),
        "must_change_password": bool(user.get("must_change_password")),
        "visit_count": int(user.get("visit_count") or 0),
    }

def get_current_user(request: Request) -> dict:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        raise HTTPException(status_code=401, detail="Bạn chưa đăng nhập")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[JWT_ALGORITHM])
        user_id = int(payload.get("sub"))
        token_tv = int(payload.get("tv", 0))
    except Exception:
        raise HTTPException(status_code=401, detail="Phiên đăng nhập không hợp lệ hoặc đã hết hạn")

    with db() as (conn, cursor):
        cursor.execute("""
            SELECT id, username, full_name, role, status, student_id,
                   COALESCE(must_change_password, FALSE) AS must_change_password,
                   COALESCE(token_version, 0) AS token_version,
                   COALESCE(visit_count, 0) AS visit_count
            FROM users
            WHERE id = %s
        """, (user_id,))
        user = cursor.fetchone()

    if not user or user.get("status") != "active" or int(user.get("token_version") or 0) != token_tv:
        raise HTTPException(status_code=401, detail="Phiên đăng nhập đã hết hiệu lực, vui lòng đăng nhập lại")
    return dict(user)

def require_teacher(user: dict = Depends(get_current_user)) -> dict:
    if user.get("role") != "teacher":
        raise HTTPException(status_code=403, detail="Chỉ giáo viên mới có quyền thực hiện thao tác này")
    return user

def init_db():
    if not DATABASE_URL:
        return
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        username VARCHAR(255) UNIQUE NOT NULL,
        password TEXT NOT NULL,
        full_name TEXT NOT NULL,
        role VARCHAR(50) NOT NULL DEFAULT 'student',
        visit_count INTEGER DEFAULT 1
    );
    CREATE TABLE IF NOT EXISTS students (
        id SERIAL PRIMARY KEY,
        student_code VARCHAR(100) UNIQUE NOT NULL,
        full_name TEXT NOT NULL,
        dob TEXT,
        status VARCHAR(50) DEFAULT 'Active'
    );
    CREATE TABLE IF NOT EXISTS attendance (
        id SERIAL PRIMARY KEY,
        student_id INTEGER NOT NULL,
        date TEXT NOT NULL,
        status VARCHAR(50) NOT NULL,
        UNIQUE(student_id, date)
    );
    CREATE TABLE IF NOT EXISTS videos (
        id SERIAL PRIMARY KEY,
        title TEXT NOT NULL,
        youtube_id TEXT NOT NULL,
        description TEXT,
        order_index INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS documents (
        id SERIAL PRIMARY KEY,
        title TEXT NOT NULL,
        drive_url TEXT NOT NULL,
        chapter VARCHAR(100) DEFAULT 'Chương 1',
        category VARCHAR(100) DEFAULT 'Bài 1',
        doc_date TEXT DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS assignments (
        id SERIAL PRIMARY KEY,
        title TEXT NOT NULL,
        content TEXT NOT NULL,
        pdf_url TEXT DEFAULT '',
        due_date TEXT,
        mc_count INTEGER DEFAULT 0,
        tf_count INTEGER DEFAULT 0,
        sa_count INTEGER DEFAULT 0,
        answer_key TEXT DEFAULT '{}',
        mc_score_per_q NUMERIC(4, 2) DEFAULT 0.25,
        tf_score_1 NUMERIC(4, 2) DEFAULT 0.10,
        tf_score_2 NUMERIC(4, 2) DEFAULT 0.25,
        tf_score_3 NUMERIC(4, 2) DEFAULT 0.50,
        tf_score_4 NUMERIC(4, 2) DEFAULT 1.00,
        sa_score_per_q NUMERIC(4, 2) DEFAULT 0.50,
        question_titles TEXT DEFAULT '{}'
    );
    CREATE TABLE IF NOT EXISTS submissions (
        id SERIAL PRIMARY KEY,
        assignment_id INTEGER NOT NULL,
        student_name TEXT NOT NULL,
        answer_text TEXT NOT NULL,
        raw_score NUMERIC(5, 2) DEFAULT 0,
        max_score NUMERIC(5, 2) DEFAULT 0,
        score NUMERIC(5, 2) DEFAULT 0,
        created_at TIMESTAMPTZ DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS exams (
        id SERIAL PRIMARY KEY,
        title TEXT NOT NULL,
        pdf_url TEXT DEFAULT '',
        content TEXT DEFAULT '',
        question_mathml TEXT DEFAULT '',
        due_date TEXT DEFAULT '',
        duration_minutes INTEGER DEFAULT 60,
        mc_count INTEGER DEFAULT 0,
        tf_count INTEGER DEFAULT 0,
        sa_count INTEGER DEFAULT 0,
        answer_key TEXT DEFAULT '{}',
        mc_score_per_q NUMERIC(4, 2) DEFAULT 0.25,
        tf_score_1 NUMERIC(4, 2) DEFAULT 0.10,
        tf_score_2 NUMERIC(4, 2) DEFAULT 0.25,
        tf_score_3 NUMERIC(4, 2) DEFAULT 0.50,
        tf_score_4 NUMERIC(4, 2) DEFAULT 1.00,
        sa_score_per_q NUMERIC(4, 2) DEFAULT 0.50,
        question_titles TEXT DEFAULT '{}'
    );
    CREATE TABLE IF NOT EXISTS exam_submissions (
        id SERIAL PRIMARY KEY,
        exam_id INTEGER NOT NULL,
        student_name TEXT NOT NULL,
        answer_text TEXT NOT NULL,
        raw_score NUMERIC(5, 2) DEFAULT 0,
        max_score NUMERIC(5, 2) DEFAULT 0,
        score NUMERIC(5, 2) DEFAULT 0,
        time_taken INTEGER DEFAULT 0,
        created_at TIMESTAMPTZ DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS lessons (
        id SERIAL PRIMARY KEY,
        title TEXT NOT NULL,
        lesson_date TEXT DEFAULT '',
        chapter VARCHAR(100) DEFAULT 'Chương 1',
        order_index INTEGER DEFAULT 0,
        video_url TEXT DEFAULT '',
        video_id TEXT DEFAULT '',
        document_url TEXT DEFAULT '',
        description TEXT DEFAULT '',
        created_at TIMESTAMPTZ DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS formulas (
        id SERIAL PRIMARY KEY,
        title TEXT NOT NULL,
        chapter VARCHAR(100) DEFAULT 'Chương 1',
        lesson_id INTEGER REFERENCES lessons(id) ON DELETE SET NULL,
        content TEXT NOT NULL,
        note TEXT DEFAULT '',
        order_index INTEGER DEFAULT 0,
        created_at TIMESTAMPTZ DEFAULT now()
    );
    """)
    
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS app_flags (
        key VARCHAR(100) PRIMARY KEY,
        applied_at TIMESTAMPTZ DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS app_settings (
        key TEXT PRIMARY KEY,
        value TEXT
    );
    CREATE TABLE IF NOT EXISTS tuition_payments (
        id SERIAL PRIMARY KEY,
        student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
        month CHAR(7) NOT NULL,
        amount INTEGER NOT NULL,
        paid_at TIMESTAMPTZ DEFAULT now(),
        method TEXT DEFAULT 'Chuyển khoản',
        note TEXT DEFAULT '',
        created_by INTEGER
    );
    CREATE TABLE IF NOT EXISTS tuition_months (
        student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
        month CHAR(7) NOT NULL,
        sessions INTEGER NOT NULL DEFAULT 0,
        fee_per_session INTEGER NOT NULL DEFAULT 0,
        amount_due INTEGER NOT NULL DEFAULT 0,
        frozen BOOLEAN DEFAULT FALSE,
        PRIMARY KEY(student_id, month)
    );
    CREATE TABLE IF NOT EXISTS tuition_reminders (
        id SERIAL PRIMARY KEY,
        student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
        month CHAR(7) NOT NULL,
        sent_at TIMESTAMPTZ DEFAULT now(),
        message TEXT DEFAULT ''
    );
    """)
    default_settings = {
        "default_fee_per_session": "0",
        "bank_id": "TPB",
        "bank_bin": "970423",
        "account_no": "88805092006",
        "account_name": "NGUYEN QUANG HUNG",
        "memo_template": "CK HP HSA T{thang}",
        "reminder_template": "Kính gửi phụ huynh em {ten}, học phí tháng {thang}: {so_buoi} buổi x {don_gia} = {tong}. Đã đóng: {da_dong}. Còn lại: {con_no}. Nội dung CK: {noi_dung_ck} (STK {stk}). Em cảm ơn ạ.",
        "show_tuition_to_students": "true",
    }
    for k, v in default_settings.items():
        cursor.execute("INSERT INTO app_settings (key, value) VALUES (%s, %s) ON CONFLICT (key) DO NOTHING", (k, v))

    cursor.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS visit_count INTEGER DEFAULT 1;")
    cursor.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS status VARCHAR(20) DEFAULT 'active';")
    cursor.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS student_id INTEGER REFERENCES students(id) ON DELETE SET NULL;")
    cursor.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN DEFAULT FALSE;")
    cursor.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS token_version INTEGER DEFAULT 0;")
    cursor.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login TIMESTAMPTZ;")
    cursor.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT now();")
    cursor.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_users_student_id_unique
        ON users(student_id) WHERE student_id IS NOT NULL;
    """)
    cursor.execute("UPDATE users SET status = 'active' WHERE status IS NULL;")

    cursor.execute("ALTER TABLE students ADD COLUMN IF NOT EXISTS note TEXT DEFAULT '';")
    cursor.execute("ALTER TABLE students ADD COLUMN IF NOT EXISTS fee_per_session INTEGER;")

    cursor.execute("ALTER TABLE assignments ADD COLUMN IF NOT EXISTS pdf_url TEXT DEFAULT '';")
    cursor.execute("ALTER TABLE assignments ADD COLUMN IF NOT EXISTS question_titles TEXT DEFAULT '{}';")
    cursor.execute("ALTER TABLE assignments ADD COLUMN IF NOT EXISTS reveal_policy VARCHAR(30) DEFAULT 'after_submit';")
    cursor.execute("ALTER TABLE submissions ADD COLUMN IF NOT EXISTS raw_score NUMERIC(5, 2) DEFAULT 0;")
    cursor.execute("ALTER TABLE submissions ADD COLUMN IF NOT EXISTS max_score NUMERIC(5, 2) DEFAULT 0;")
    cursor.execute("ALTER TABLE submissions ADD COLUMN IF NOT EXISTS user_id INTEGER;")
    cursor.execute("ALTER TABLE submissions ADD COLUMN IF NOT EXISTS student_id INTEGER REFERENCES students(id) ON DELETE SET NULL;")
    cursor.execute("ALTER TABLE submissions ADD COLUMN IF NOT EXISTS student_code TEXT;")
    cursor.execute("ALTER TABLE submissions ADD COLUMN IF NOT EXISTS correct_count INTEGER;")
    cursor.execute("ALTER TABLE submissions ADD COLUMN IF NOT EXISTS total_questions INTEGER;")
    cursor.execute("ALTER TABLE submissions ADD COLUMN IF NOT EXISTS answered_count INTEGER;")
    cursor.execute("ALTER TABLE submissions ADD COLUMN IF NOT EXISTS wrong_questions TEXT DEFAULT '[]';")
    cursor.execute("ALTER TABLE submissions ADD COLUMN IF NOT EXISTS is_late BOOLEAN DEFAULT FALSE;")
    cursor.execute("ALTER TABLE submissions ADD COLUMN IF NOT EXISTS attempts INTEGER DEFAULT 1;")
    cursor.execute("ALTER TABLE submissions ADD COLUMN IF NOT EXISTS time_taken INTEGER DEFAULT 0;")
    
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS pdf_url TEXT DEFAULT '';")
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS content TEXT DEFAULT '';")
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS due_date TEXT DEFAULT '';")
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS open_time TEXT DEFAULT '';")
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS duration_minutes INTEGER DEFAULT 60;")
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS mc_count INTEGER DEFAULT 0;")
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS tf_count INTEGER DEFAULT 0;")
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS sa_count INTEGER DEFAULT 0;")
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS answer_key TEXT DEFAULT '{}';")
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS question_titles TEXT DEFAULT '{}';")
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS mc_score_per_q NUMERIC(4, 2) DEFAULT 0.25;")
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS tf_score_1 NUMERIC(4, 2) DEFAULT 0.10;")
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS tf_score_2 NUMERIC(4, 2) DEFAULT 0.25;")
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS tf_score_3 NUMERIC(4, 2) DEFAULT 0.50;")
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS tf_score_4 NUMERIC(4, 2) DEFAULT 1.00;")
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS sa_score_per_q NUMERIC(4, 2) DEFAULT 0.50;")
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS exam_mode VARCHAR(20) DEFAULT 'standard';")
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS hsa_config TEXT DEFAULT '{}';")
    cursor.execute("ALTER TABLE exams ADD COLUMN IF NOT EXISTS exam_category VARCHAR(30) DEFAULT 'tong_hop';")

    cursor.execute("ALTER TABLE exam_submissions ADD COLUMN IF NOT EXISTS time_taken INTEGER DEFAULT 0;")
    cursor.execute("ALTER TABLE exam_submissions ADD COLUMN IF NOT EXISTS user_id INTEGER;")
    cursor.execute("ALTER TABLE exam_submissions ADD COLUMN IF NOT EXISTS student_id INTEGER REFERENCES students(id) ON DELETE SET NULL;")
    cursor.execute("ALTER TABLE exam_submissions ADD COLUMN IF NOT EXISTS student_code TEXT;")
    cursor.execute("ALTER TABLE exam_submissions ADD COLUMN IF NOT EXISTS correct_count INTEGER;")
    cursor.execute("ALTER TABLE exam_submissions ADD COLUMN IF NOT EXISTS total_questions INTEGER;")
    cursor.execute("ALTER TABLE exam_submissions ADD COLUMN IF NOT EXISTS answered_count INTEGER;")
    cursor.execute("ALTER TABLE exam_submissions ADD COLUMN IF NOT EXISTS wrong_questions TEXT DEFAULT '[]';")
    cursor.execute("ALTER TABLE exam_submissions ADD COLUMN IF NOT EXISTS is_late BOOLEAN DEFAULT FALSE;")
    cursor.execute("ALTER TABLE exam_submissions ADD COLUMN IF NOT EXISTS attempts INTEGER DEFAULT 1;")
    cursor.execute("ALTER TABLE exam_submissions ADD COLUMN IF NOT EXISTS exam_mode VARCHAR(20) DEFAULT 'standard';")
    cursor.execute("ALTER TABLE exam_submissions ADD COLUMN IF NOT EXISTS hsa_mode VARCHAR(20) DEFAULT '';")
    cursor.execute("ALTER TABLE exam_submissions ADD COLUMN IF NOT EXISTS selected_sciences TEXT DEFAULT '[]';")
    cursor.execute("ALTER TABLE exam_submissions ADD COLUMN IF NOT EXISTS section_scores TEXT DEFAULT '{}';")

    cursor.execute("ALTER TABLE lessons ADD COLUMN IF NOT EXISTS chapter VARCHAR(100) DEFAULT 'Chương 1';")
    cursor.execute("ALTER TABLE lessons ADD COLUMN IF NOT EXISTS order_index INTEGER DEFAULT 0;")
    cursor.execute("ALTER TABLE lessons ADD COLUMN IF NOT EXISTS video_url TEXT DEFAULT '';")
    cursor.execute("ALTER TABLE lessons ADD COLUMN IF NOT EXISTS video_id TEXT DEFAULT '';")
    cursor.execute("ALTER TABLE lessons ADD COLUMN IF NOT EXISTS document_url TEXT DEFAULT '';")
    cursor.execute("ALTER TABLE lessons ADD COLUMN IF NOT EXISTS description TEXT DEFAULT '';")
    cursor.execute("ALTER TABLE lessons ADD COLUMN IF NOT EXISTS lesson_video_url TEXT DEFAULT '';")
    cursor.execute("ALTER TABLE lessons ADD COLUMN IF NOT EXISTS lesson_video_id TEXT DEFAULT '';")
    cursor.execute("ALTER TABLE lessons ADD COLUMN IF NOT EXISTS exercise_video_url TEXT DEFAULT '';")
    cursor.execute("ALTER TABLE lessons ADD COLUMN IF NOT EXISTS exercise_video_id TEXT DEFAULT '';")
    cursor.execute("ALTER TABLE lessons ADD COLUMN IF NOT EXISTS documents_json TEXT DEFAULT '[]';")
    cursor.execute("ALTER TABLE lessons ADD COLUMN IF NOT EXISTS reveal_policy VARCHAR(30) DEFAULT 'after_submit';")
    cursor.execute("ALTER TABLE lessons ADD COLUMN IF NOT EXISTS mc_count INTEGER DEFAULT 0;")
    cursor.execute("ALTER TABLE lessons ADD COLUMN IF NOT EXISTS sa_count INTEGER DEFAULT 0;")

    # --- BẢNG MỚI CHO HSA, ĐÁP ÁN & GIẢI THÍCH CHUNG, BÀI HỌC ---
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS question_items (
        id SERIAL PRIMARY KEY,
        owner_type VARCHAR(20) NOT NULL,
        owner_id INTEGER NOT NULL,
        subject VARCHAR(20) NOT NULL DEFAULT 'GENERAL',
        q_number INTEGER NOT NULL,
        q_type VARCHAR(10) NOT NULL DEFAULT 'mc',
        cluster_label VARCHAR(120) DEFAULT '',
        correct_answer TEXT DEFAULT '',
        explanation TEXT DEFAULT '',
        updated_at TIMESTAMPTZ DEFAULT now(),
        UNIQUE(owner_type, owner_id, subject, q_number, q_type)
    );
    CREATE INDEX IF NOT EXISTS idx_question_items_owner
        ON question_items(owner_type, owner_id, subject, q_number);

    CREATE TABLE IF NOT EXISTS exam_sessions (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL,
        exam_id INTEGER NOT NULL REFERENCES exams(id) ON DELETE CASCADE,
        hsa_mode VARCHAR(20) NOT NULL DEFAULT 'full',
        selected_sciences TEXT DEFAULT '[]',
        sections_order TEXT DEFAULT '[]',
        current_section_idx INTEGER DEFAULT 0,
        section_started_at TEXT DEFAULT '{}',
        section_submitted TEXT DEFAULT '{}',
        answers_json TEXT DEFAULT '{}',
        flags_json TEXT DEFAULT '{}',
        status VARCHAR(20) DEFAULT 'in_progress',
        updated_at TIMESTAMPTZ DEFAULT now(),
        UNIQUE(user_id, exam_id)
    );

    CREATE TABLE IF NOT EXISTS lesson_submissions (
        id SERIAL PRIMARY KEY,
        lesson_id INTEGER NOT NULL REFERENCES lessons(id) ON DELETE CASCADE,
        user_id INTEGER NOT NULL,
        student_name TEXT NOT NULL,
        answers_json TEXT DEFAULT '{}',
        correct_count INTEGER DEFAULT 0,
        total_questions INTEGER DEFAULT 0,
        score NUMERIC(5, 2) DEFAULT 0,
        submitted_at TIMESTAMPTZ DEFAULT now(),
        UNIQUE(lesson_id, user_id)
    );
    """)

    # Chỉ chạy dọn dẹp video bài học đúng 1 lần, tránh xóa dữ liệu thật ở lần khởi động sau
    cursor.execute("SELECT 1 FROM app_flags WHERE key = %s", ("lessons_video_cleanup_v1",))
    if not cursor.fetchone():
        cursor.execute("""
            UPDATE lessons
            SET exercise_video_url = '', exercise_video_id = '', video_url = '', video_id = ''
            WHERE (exercise_video_url = lesson_video_url OR video_url = lesson_video_url
                   OR video_id = lesson_video_id OR exercise_video_id = lesson_video_id)
              AND lesson_video_url IS NOT NULL AND lesson_video_url != '';
        """)
        cursor.execute("""
            UPDATE lessons
            SET exercise_video_url = video_url, exercise_video_id = video_id
            WHERE COALESCE(lesson_video_url, '') = '' AND COALESCE(lesson_video_id, '') = ''
              AND COALESCE(exercise_video_url, '') = '' AND COALESCE(exercise_video_id, '') = ''
              AND (COALESCE(video_url, '') != '' OR COALESCE(video_id, '') != '');
        """)
        cursor.execute("INSERT INTO app_flags (key) VALUES (%s) ON CONFLICT (key) DO NOTHING", ("lessons_video_cleanup_v1",))

    # Migration băm lại mật khẩu cũ còn lưu plaintext (idempotent)
    cursor.execute("SELECT id, password FROM users WHERE password IS NOT NULL AND password NOT LIKE '$2%'")
    plaintext_users = cursor.fetchall()
    for pu in plaintext_users:
        cursor.execute("UPDATE users SET password = %s WHERE id = %s", (hash_password(pu["password"]), pu["id"]))

    # Backfill user_id cho submissions & exam_submissions khi chỉ có duy nhất 1 user trùng họ tên
    cursor.execute("""
        UPDATE submissions s
        SET user_id = m.uid
        FROM (
            SELECT lower(trim(full_name)) AS norm_name, MIN(id) AS uid
            FROM users
            GROUP BY lower(trim(full_name))
            HAVING COUNT(*) = 1
        ) m
        WHERE s.user_id IS NULL
          AND lower(trim(s.student_name)) = m.norm_name;
    """)
    cursor.execute("""
        UPDATE exam_submissions s
        SET user_id = m.uid
        FROM (
            SELECT lower(trim(full_name)) AS norm_name, MIN(id) AS uid
            FROM users
            GROUP BY lower(trim(full_name))
            HAVING COUNT(*) = 1
        ) m
        WHERE s.user_id IS NULL
          AND lower(trim(s.student_name)) = m.norm_name;
    """)

    cursor.execute("SELECT COUNT(*) FROM users")
    res = cursor.fetchone()
    user_count = res['count'] if res else 0
    if user_count == 0:
        admin_username = normalize_username(os.getenv("ADMIN_USERNAME", "admin")) or "admin"
        admin_password = os.getenv("ADMIN_PASSWORD")
        must_change = False
        if not admin_password:
            admin_password = generate_temp_password(12)
            must_change = True
            print(
                f"[KHỞI TẠO ADMIN] Chưa đặt ADMIN_PASSWORD. "
                f"Đã tạo tài khoản '{admin_username}' với mật khẩu tạm: {admin_password} "
                f"(bắt buộc đổi khi đăng nhập lần đầu)."
            )
        cursor.execute("""
            INSERT INTO users (username, password, full_name, role, status, must_change_password, visit_count)
            VALUES (%s, %s, %s, 'teacher', 'active', %s, 0)
        """, (admin_username, hash_password(admin_password), "Giáo viên Admin", must_change))

    conn.commit()
    migrate_timestamps(conn, cursor)
    backfill_submissions_meta(conn, cursor)
    cursor.close()
    conn.close()

def backfill_submissions_meta(conn, cursor):
    """Backfill một lần student_id/student_code và các cột thống kê bài nộp cũ."""
    cursor.execute("SELECT 1 FROM app_flags WHERE key = %s", ("submissions_meta_backfill_v1",))
    if cursor.fetchone():
        return
    # Gán student_id/student_code từ user đã liên kết
    for tbl in ("submissions", "exam_submissions"):
        cursor.execute(f"""
            UPDATE {tbl} s
            SET student_id = u.student_id,
                student_code = st.student_code
            FROM users u
            JOIN students st ON st.id = u.student_id
            WHERE s.student_id IS NULL
              AND s.user_id = u.id
              AND u.student_id IS NOT NULL
        """)
    # Tính lại correct_count, total_questions, answered_count, wrong_questions cho bài cũ chưa có
    for sub_tbl, item_tbl, fk_col in (
        ("submissions", "assignments", "assignment_id"),
        ("exam_submissions", "exams", "exam_id"),
    ):
        cursor.execute(f"""
            SELECT s.id, s.answer_text,
                   i.answer_key, i.question_titles, i.mc_count, i.tf_count, i.sa_count,
                   i.mc_score_per_q, i.tf_score_1, i.tf_score_2, i.tf_score_3, i.tf_score_4, i.sa_score_per_q
            FROM {sub_tbl} s
            JOIN {item_tbl} i ON s.{fk_col} = i.id
            WHERE s.correct_count IS NULL OR s.total_questions IS NULL
        """)
        rows = cursor.fetchall()
        for r in rows:
            meta = compute_submission_meta(r, r.get("answer_text") or "{}")
            cursor.execute(f"""
                UPDATE {sub_tbl}
                SET correct_count = %s, total_questions = %s, answered_count = %s, wrong_questions = %s
                WHERE id = %s
            """, (meta["correct_count"], meta["total_questions"], meta["answered_count"], json.dumps(meta["wrong_questions"], ensure_ascii=False), r["id"]))
    cursor.execute("INSERT INTO app_flags (key) VALUES (%s) ON CONFLICT (key) DO NOTHING", ("submissions_meta_backfill_v1",))
    conn.commit()

def migrate_timestamps(conn, cursor):
    """Chuyển đổi một lần các cột timestamp without time zone sang TIMESTAMPTZ dựa trên SHOW timezone."""
    cursor.execute("SHOW timezone")
    tz_row = cursor.fetchone()
    db_tz = (list(tz_row.values())[0] if isinstance(tz_row, dict) else tz_row[0]) if tz_row else "UTC"
    if not re.fullmatch(r'[A-Za-z0-9_/\+\-]+', str(db_tz)):
        db_tz = "UTC"

    targets = [
        ("users", "created_at", True),
        ("users", "last_login", False),
        ("submissions", "created_at", True),
        ("exam_submissions", "created_at", True),
        ("lessons", "created_at", True),
        ("formulas", "created_at", True),
        ("app_flags", "applied_at", True),
    ]
    converted_any = False
    for table_name, col_name, has_default_now in targets:
        cursor.execute("""
            SELECT data_type FROM information_schema.columns
            WHERE table_schema = current_schema() AND table_name = %s AND column_name = %s
        """, (table_name, col_name))
        col_info = cursor.fetchone()
        if col_info and col_info.get("data_type") == "timestamp without time zone":
            cursor.execute(f"SELECT COUNT(*) AS cnt FROM {table_name} WHERE {col_name} IS NOT NULL")
            row_cnt = cursor.fetchone()["cnt"]
            cursor.execute(f"""
                ALTER TABLE {table_name}
                ALTER COLUMN {col_name} TYPE TIMESTAMPTZ
                USING {col_name} AT TIME ZONE %s
            """, (db_tz,))
            if has_default_now:
                cursor.execute(f"ALTER TABLE {table_name} ALTER COLUMN {col_name} SET DEFAULT now()")
            print(f"[MIGRATION] Đã chuyển {table_name}.{col_name} sang TIMESTAMPTZ (tz gốc: {db_tz}, {row_cnt} dòng)")
            converted_any = True
    if converted_any:
        conn.commit()

try:
    init_db()
except Exception as e:
    print("Lỗi khởi tạo DB:", e)

def sanitize_and_clean_answer_key(answer_key_raw: str, mc_count: int, tf_count: int, sa_count: int) -> str:
    try:
        key = json.loads(answer_key_raw or "{}")
    except Exception:
        key = {}

    clean_mc = {}
    mc_key = key.get("mc", {})
    for i in range(1, mc_count + 1):
        clean_mc[str(i)] = mc_key.get(str(i), "")

    clean_tf = {}
    tf_key = key.get("tf", {})
    for i in range(1, tf_count + 1):
        for sub in ['a', 'b', 'c', 'd']:
            sub_q = f"{i}{sub}"
            clean_tf[sub_q] = tf_key.get(sub_q, "")

    clean_sa = {}
    sa_key = key.get("sa", {})
    for i in range(1, sa_count + 1):
        clean_sa[str(i)] = sa_key.get(str(i), "")

    return json.dumps({"mc": clean_mc, "tf": clean_tf, "sa": clean_sa})

def sanitize_question_titles(titles_raw: str, mc_count: int, tf_count: int, sa_count: int) -> str:
    try:
        titles = json.loads(titles_raw or "{}")
    except Exception:
        titles = {}

    clean_mc = {}
    mc_t = titles.get("mc", {}) if isinstance(titles.get("mc"), dict) else {}
    for i in range(1, mc_count + 1):
        val = str(mc_t.get(str(i), "")).strip()
        if val:
            clean_mc[str(i)] = val

    clean_tf = {}
    tf_t = titles.get("tf", {}) if isinstance(titles.get("tf"), dict) else {}
    for i in range(1, tf_count + 1):
        for sub in ['a', 'b', 'c', 'd']:
            sub_q = f"{i}{sub}"
            val = str(tf_t.get(sub_q, "")).strip()
            if val:
                clean_tf[sub_q] = val

    clean_sa = {}
    sa_t = titles.get("sa", {}) if isinstance(titles.get("sa"), dict) else {}
    for i in range(1, sa_count + 1):
        val = str(sa_t.get(str(i), "")).strip()
        if val:
            clean_sa[str(i)] = val

    return json.dumps({"mc": clean_mc, "tf": clean_tf, "sa": clean_sa}, ensure_ascii=False)

def _parse_sa_number(val: str) -> Optional[float]:
    """Chuyển chuỗi số hoặc phân số a/b sang float."""
    if not val:
        return None
    try:
        if "/" in val:
            parts = val.split("/")
            if len(parts) == 2 and parts[0] and parts[1]:
                denom = float(parts[1])
                if denom == 0:
                    return None
                return float(parts[0]) / denom
            return None
        return float(val)
    except Exception:
        return None

def _normalize_sa_token(raw: Any) -> str:
    s = str(raw if raw is not None else "").strip()
    s = s.replace("−", "-").replace("–", "-").replace(",", ".")
    s = re.sub(r"\s+", "", s)
    return s

def sa_equal(correct_raw: Any, student_raw: Any) -> bool:
    """So sánh câu trả lời ngắn: chấp nhận nhiều đáp án ngăn bởi ';', số thập phân/phân số, dấu phẩy/chấm, dấu trừ Unicode."""
    s_norm = _normalize_sa_token(student_raw)
    c_raw = str(correct_raw if correct_raw is not None else "")
    if not c_raw.strip() or not s_norm:
        return False
    s_num = _parse_sa_number(s_norm)
    for part in c_raw.split(";"):
        k_norm = _normalize_sa_token(part)
        if not k_norm:
            continue
        k_num = _parse_sa_number(k_norm)
        if k_num is not None and s_num is not None:
            if math.isclose(k_num, s_num, rel_tol=1e-9, abs_tol=1e-9):
                return True
        elif k_norm.lower() == s_norm.lower():
            return True
    return False

def calculate_submission_score_details(
    answer_key_raw: str,
    student_answers_raw: str,
    mc_count: int,
    tf_count: int,
    sa_count: int,
    mc_score_per_q: float = 0.25,
    tf_score_1: float = 0.10,
    tf_score_2: float = 0.25,
    tf_score_3: float = 0.50,
    tf_score_4: float = 1.00,
    sa_score_per_q: float = 0.50
):
    try:
        key = json.loads(answer_key_raw or "{}")
    except Exception:
        key = {}
    try:
        ans = json.loads(student_answers_raw or "{}")
    except Exception:
        ans = {}

    max_mc = float(mc_count or 0) * float(mc_score_per_q or 0.25)
    max_tf = float(tf_count or 0) * float(tf_score_4 or 1.0)
    max_sa = float(sa_count or 0) * float(sa_score_per_q or 0.5)
    max_score = round(max_mc + max_tf + max_sa, 2)

    raw_score = 0.0

    mc_key = key.get("mc", {})
    mc_ans = ans.get("mc", {})
    for i in range(1, mc_count + 1):
        q_num = str(i)
        correct_opt = mc_key.get(q_num)
        if not correct_opt:
            continue
        student_opt = mc_ans.get(q_num, "")
        if str(student_opt).strip().upper() == str(correct_opt).strip().upper():
            raw_score += float(mc_score_per_q)

    tf_key = key.get("tf", {})
    tf_ans = ans.get("tf", {})
    for i in range(1, tf_count + 1):
        correct_in_this_q = 0
        has_key = False
        for sub in ['a', 'b', 'c', 'd']:
            sub_q = f"{i}{sub}"
            correct_tf = tf_key.get(sub_q)
            if correct_tf:
                has_key = True
                student_tf = tf_ans.get(sub_q, "")
                if str(student_tf).strip() == str(correct_tf).strip():
                    correct_in_this_q += 1
        if has_key:
            if correct_in_this_q == 1:
                raw_score += float(tf_score_1)
            elif correct_in_this_q == 2:
                raw_score += float(tf_score_2)
            elif correct_in_this_q == 3:
                raw_score += float(tf_score_3)
            elif correct_in_this_q == 4:
                raw_score += float(tf_score_4)

    sa_key = key.get("sa", {})
    sa_ans = ans.get("sa", {})
    for i in range(1, sa_count + 1):
        q_num = str(i)
        correct_val = sa_key.get(q_num)
        if not correct_val:
            continue
        student_val = sa_ans.get(q_num, "")
        if sa_equal(correct_val, student_val):
            raw_score += float(sa_score_per_q)

    raw_score = round(raw_score, 2)
    score_10 = round((raw_score / max_score) * 10, 2) if max_score > 0 else round(raw_score, 2)

    return raw_score, max_score, score_10

def build_detailed_breakdown(
    answer_key_raw: str,
    student_answers_raw: str,
    mc_count: int,
    tf_count: int,
    sa_count: int,
    mc_score_per_q: float = 0.25,
    tf_score_1: float = 0.10,
    tf_score_2: float = 0.25,
    tf_score_3: float = 0.50,
    tf_score_4: float = 1.00,
    sa_score_per_q: float = 0.50,
    question_titles_raw: str = "{}"
) -> Dict[str, Any]:
    try:
        key = json.loads(answer_key_raw or "{}")
    except Exception:
        key = {}
    try:
        ans = json.loads(student_answers_raw or "{}")
    except Exception:
        ans = {}
    try:
        q_titles = json.loads(question_titles_raw or "{}")
    except Exception:
        q_titles = {}

    mc_titles = q_titles.get("mc", {}) if isinstance(q_titles.get("mc"), dict) else {}
    tf_titles = q_titles.get("tf", {}) if isinstance(q_titles.get("tf"), dict) else {}
    sa_titles = q_titles.get("sa", {}) if isinstance(q_titles.get("sa"), dict) else {}

    mc_detail = []
    mc_key = key.get("mc", {})
    mc_ans = ans.get("mc", {})
    for i in range(1, mc_count + 1):
        q_str = str(i)
        c_ans = mc_key.get(q_str, "")
        s_ans = mc_ans.get(q_str, "")
        is_corr = bool(c_ans and str(s_ans).strip().upper() == str(c_ans).strip().upper())
        q_label = str(mc_titles.get(q_str, "")).strip() or f"Câu {i}"
        mc_detail.append({
            "question": q_label,
            "student_answer": s_ans,
            "correct_answer": c_ans,
            "is_correct": is_corr,
            "score": float(mc_score_per_q) if is_corr else 0.0
        })

    tf_detail = []
    tf_key = key.get("tf", {})
    tf_ans = ans.get("tf", {})
    for i in range(1, tf_count + 1):
        sub_list = []
        correct_in_this_q = 0
        has_key = False
        for sub in ['a', 'b', 'c', 'd']:
            sub_q = f"{i}{sub}"
            c_ans = tf_key.get(sub_q, "")
            s_ans = tf_ans.get(sub_q, "")
            if c_ans:
                has_key = True
            is_corr = bool(c_ans and str(s_ans).strip() == str(c_ans).strip())
            if is_corr:
                correct_in_this_q += 1
            sub_list.append({
                "sub_question": str(tf_titles.get(sub_q, "")).strip() or f"Ý {sub}",
                "student_answer": s_ans,
                "correct_answer": c_ans,
                "is_correct": is_corr
            })
        pts = 0.0
        if has_key:
            if correct_in_this_q == 1:
                pts = float(tf_score_1)
            elif correct_in_this_q == 2:
                pts = float(tf_score_2)
            elif correct_in_this_q == 3:
                pts = float(tf_score_3)
            elif correct_in_this_q == 4:
                pts = float(tf_score_4)
        tf_detail.append({
            "question": f"Câu {i}",
            "subs": sub_list,
            "correct_subs_count": correct_in_this_q,
            "score": pts
        })

    sa_detail = []
    sa_key = key.get("sa", {})
    sa_ans = ans.get("sa", {})
    for i in range(1, sa_count + 1):
        q_str = str(i)
        c_ans = sa_key.get(q_str, "")
        s_ans = sa_ans.get(q_str, "")
        is_corr = sa_equal(c_ans, s_ans)
        q_label = str(sa_titles.get(q_str, "")).strip() or f"Câu {i}"
        sa_detail.append({
            "question": q_label,
            "student_answer": s_ans,
            "correct_answer": c_ans,
            "is_correct": is_corr,
            "score": float(sa_score_per_q) if is_corr else 0.0
        })

    return {"mc": mc_detail, "tf": tf_detail, "sa": sa_detail}

def compute_item_statistics(item: dict, submissions: list) -> dict:
    total_submissions = len(submissions)
    max_possible_raw = float((item.get("mc_count") or 0) * float(item.get("mc_score_per_q") or 0.25) +
                             (item.get("tf_count") or 0) * float(item.get("tf_score_4") or 1.0) +
                             (item.get("sa_count") or 0) * float(item.get("sa_score_per_q") or 0.5))
    if max_possible_raw <= 0:
        max_possible_raw = 10.0

    if total_submissions == 0:
        return {
            "total_submissions": 0,
            "avg_raw_score": 0.0,
            "avg_score": 0.0,
            "median_raw_score": 0.0,
            "median_score": 0.0,
            "min_raw_score": 0.0,
            "max_raw_score": 0.0,
            "min_score": 0.0,
            "max_score": 0.0,
            "max_possible_raw": round(max_possible_raw, 2),
            "score_distribution": [],
            "frequently_missed": [],
            "high_correct": [],
            "all_questions": []
        }

    raw_scores = [float(s.get("raw_score") or 0.0) for s in submissions]
    scores_10 = [float(s.get("score") or 0.0) for s in submissions]

    sub_max_raw = float(submissions[0].get("max_score") or 0.0)
    if sub_max_raw > 0:
        max_possible_raw = sub_max_raw

    avg_raw = round(sum(raw_scores) / total_submissions, 2)
    avg_10 = round(sum(scores_10) / total_submissions, 2)

    try:
        med_raw = round(float(stats_lib.median(raw_scores)), 2)
        med_10 = round(float(stats_lib.median(scores_10)), 2)
    except Exception:
        med_raw = avg_raw
        med_10 = avg_10

    min_raw = min(raw_scores)
    max_raw = max(raw_scores)
    min_10 = min(scores_10)
    max_10 = max(scores_10)

    # Bảng tần số điểm (Tần số theo điểm số đạt được - Points scored)
    raw_counts = {}
    for r in raw_scores:
        key = int(r) if r.is_integer() else r
        raw_counts[key] = raw_counts.get(key, 0) + 1

    # Nếu khoảng điểm nằm trong phạm vi vừa phải (<= 30 đơn vị), tạo dải điểm liên tục để biểu đồ hiển thị giống Ảnh 1
    distribution = []
    min_int = int(math.floor(min_raw))
    max_int = int(math.ceil(max_raw))
    # Hiển thị từ min_int đến max_int hoặc max_possible_raw nếu khoảng hợp lý
    range_span = max_int - min_int
    if 0 <= range_span <= 30 and all(r.is_integer() for r in raw_scores):
        target_max = min(max_int + 2, int(math.ceil(max_possible_raw))) if max_possible_raw >= max_int else max_int
        target_min = max(0, min_int - 1)
        for val in range(target_min, target_max + 1):
            cnt = raw_counts.get(val, 0)
            distribution.append({
                "score": val,
                "count": cnt,
                "percentage": round((cnt / total_submissions) * 100, 1)
            })
    else:
        for k in sorted(raw_counts.keys()):
            distribution.append({
                "score": k,
                "count": raw_counts[k],
                "percentage": round((raw_counts[k] / total_submissions) * 100, 1)
            })

    # Phân tích câu hỏi: Đúng / Sai
    try:
        key_obj = json.loads(item.get("answer_key") or "{}")
    except Exception:
        key_obj = {}

    mc_key = key_obj.get("mc", {})
    tf_key = key_obj.get("tf", {})
    sa_key = key_obj.get("sa", {})

    parsed_subs = []
    for s in submissions:
        try:
            ans_obj = json.loads(s.get("answer_text") or "{}")
        except Exception:
            ans_obj = {}
        parsed_subs.append(ans_obj)

    mc_count = int(item.get("mc_count") or 0)
    tf_count = int(item.get("tf_count") or 0)
    sa_count = int(item.get("sa_count") or 0)

    questions_stat = []
    try:
        q_titles = json.loads(item.get("question_titles") or "{}")
    except Exception:
        q_titles = {}
    mc_titles = q_titles.get("mc", {}) if isinstance(q_titles.get("mc"), dict) else {}
    tf_titles = q_titles.get("tf", {}) if isinstance(q_titles.get("tf"), dict) else {}
    sa_titles = q_titles.get("sa", {}) if isinstance(q_titles.get("sa"), dict) else {}

    # 1. Trắc nghiệm (Câu 1 .. N)
    for i in range(1, mc_count + 1):
        q_str = str(i)
        c_ans = str(mc_key.get(q_str, "")).strip().upper()
        corr_cnt = 0
        for p in parsed_subs:
            s_ans = str(p.get("mc", {}).get(q_str, "")).strip().upper()
            if c_ans and s_ans == c_ans:
                corr_cnt += 1
        pct = round(corr_cnt / total_submissions * 100, 1)
        q_label = str(mc_titles.get(q_str, "")).strip() or f"Câu {i}"
        questions_stat.append({
            "id": f"mc_{i}",
            "section": "Trắc nghiệm",
            "question_label": f"Phần trắc nghiệm ({q_label})",
            "correct_count": corr_cnt,
            "total_count": total_submissions,
            "percentage": pct,
            "correct_answer": c_ans
        })

    # 2. Đúng / Sai (Câu i ý a, b, c, d)
    for i in range(1, tf_count + 1):
        for sub in ['a', 'b', 'c', 'd']:
            sub_q = f"{i}{sub}"
            c_ans = str(tf_key.get(sub_q, "")).strip()
            corr_cnt = 0
            for p in parsed_subs:
                s_ans = str(p.get("tf", {}).get(sub_q, "")).strip()
                if c_ans and s_ans == c_ans:
                    corr_cnt += 1
            pct = round(corr_cnt / total_submissions * 100, 1)
            q_label = str(tf_titles.get(sub_q, "")).strip() or f"Câu {i}{sub}"
            questions_stat.append({
                "id": f"tf_{sub_q}",
                "section": "Đúng/Sai",
                "question_label": f"Phần Đúng/Sai ({q_label})",
                "correct_count": corr_cnt,
                "total_count": total_submissions,
                "percentage": pct,
                "correct_answer": c_ans
            })

    # 3. Trả lời ngắn / Điền số (Câu 1 .. N)
    for i in range(1, sa_count + 1):
        q_str = str(i)
        c_ans = sa_key.get(q_str, "")
        corr_cnt = 0
        for p in parsed_subs:
            s_ans = p.get("sa", {}).get(q_str, "")
            if sa_equal(c_ans, s_ans):
                corr_cnt += 1
        pct = round(corr_cnt / total_submissions * 100, 1)
        q_label = str(sa_titles.get(q_str, "")).strip() or f"Câu {i}"
        questions_stat.append({
            "id": f"sa_{i}",
            "section": "Trả lời ngắn",
            "question_label": f"Phần Trả lời ngắn ({q_label})",
            "correct_count": corr_cnt,
            "total_count": total_submissions,
            "percentage": pct,
            "correct_answer": sa_key.get(q_str, "")
        })

    # Các câu hay bị sai (Frequently missed questions):
    # Sắp xếp tăng dần theo tỷ lệ đúng (ít người làm đúng nhất lên đầu)
    missed_candidates = [q for q in questions_stat if q["correct_count"] < total_submissions]
    missed_candidates.sort(key=lambda x: (x["correct_count"], x["percentage"]))

    # Các câu làm đúng nhiều (High mastery questions):
    # Sắp xếp giảm dần theo tỷ lệ đúng (nhiều người làm đúng nhất lên đầu)
    high_candidates = [q for q in questions_stat if q["correct_count"] > 0]
    high_candidates.sort(key=lambda x: (-x["correct_count"], -x["percentage"]))

    return {
        "total_submissions": total_submissions,
        "avg_raw_score": avg_raw,
        "avg_score": avg_10,
        "median_raw_score": med_raw,
        "median_score": med_10,
        "min_raw_score": min_raw,
        "max_raw_score": max_raw,
        "min_score": min_10,
        "max_score": max_10,
        "max_possible_raw": round(max_possible_raw, 2),
        "score_distribution": distribution,
        "frequently_missed": missed_candidates[:15],
        "high_correct": high_candidates[:15],
        "all_questions": questions_stat
    }

def compute_submission_meta(item: dict, student_answers_raw: str) -> dict:
    """Tính số câu đúng, tổng đơn vị câu/ý, số đã trả lời, danh sách nhãn câu sai."""
    breakdown = build_detailed_breakdown(
        item.get("answer_key") or "{}",
        student_answers_raw or "{}",
        int(item.get("mc_count") or 0),
        int(item.get("tf_count") or 0),
        int(item.get("sa_count") or 0),
        mc_score_per_q=float(item.get("mc_score_per_q") or 0.25),
        tf_score_1=float(item.get("tf_score_1") or 0.10),
        tf_score_2=float(item.get("tf_score_2") or 0.25),
        tf_score_3=float(item.get("tf_score_3") or 0.50),
        tf_score_4=float(item.get("tf_score_4") or 1.00),
        sa_score_per_q=float(item.get("sa_score_per_q") or 0.50),
        question_titles_raw=item.get("question_titles") or "{}"
    )
    correct_count = 0
    total_questions = 0
    answered_count = 0
    wrong_questions = []

    for q in breakdown.get("mc", []):
        total_questions += 1
        if str(q.get("student_answer") or "").strip():
            answered_count += 1
        if q.get("is_correct"):
            correct_count += 1
        else:
            wrong_questions.append(q.get("question") or "")

    for q in breakdown.get("tf", []):
        q_label = q.get("question") or ""
        for sub in q.get("subs", []):
            total_questions += 1
            if str(sub.get("student_answer") or "").strip():
                answered_count += 1
            if sub.get("is_correct"):
                correct_count += 1
            else:
                wrong_questions.append(f"{q_label} ({sub.get('sub_question') or ''})")

    for q in breakdown.get("sa", []):
        total_questions += 1
        if str(q.get("student_answer") or "").strip():
            answered_count += 1
        if q.get("is_correct"):
            correct_count += 1
        else:
            wrong_questions.append(q.get("question") or "")

    return {
        "correct_count": correct_count,
        "total_questions": total_questions,
        "answered_count": answered_count,
        "wrong_questions": wrong_questions,
    }

def is_late_submission(due_date_str: Optional[str], submitted_at: Optional[datetime] = None) -> bool:
    due_dt = parse_vn_local(due_date_str)
    if not due_dt:
        return False
    ref = submitted_at or now_vn()
    return ref > due_dt

def _get_student_code(cursor, student_id: Optional[int]) -> Optional[str]:
    if not student_id:
        return None
    cursor.execute("SELECT student_code FROM students WHERE id = %s", (student_id,))
    row = cursor.fetchone()
    return row["student_code"] if row else None

app.mount("/static", StaticFiles(directory="static"), name="static")

@app.get("/")
def read_root():
    return FileResponse("static/index.html")

# --- XÁC THỰC & QUẢN LÝ TÀI KHOẢN ---
class UserRegister(BaseModel):
    username: str
    password: str
    full_name: str
    student_code: str
    role: Optional[str] = None  # Bị bỏ qua, đăng ký công khai luôn là student

class UserLogin(BaseModel):
    username: str
    password: str

class ChangePassword(BaseModel):
    old_password: str
    new_password: str

class UserCreateByTeacher(BaseModel):
    username: str
    password: str
    full_name: str
    role: str = "student"
    student_id: Optional[int] = None

class UserUpdate(BaseModel):
    full_name: Optional[str] = None
    role: Optional[str] = None
    status: Optional[str] = None
    student_id: Optional[int] = None
    update_student_id: Optional[bool] = False  # True khi client chủ đích gửi/xóa liên kết student_id

def _count_active_teachers(cursor) -> int:
    cursor.execute("SELECT COUNT(*) AS cnt FROM users WHERE role = 'teacher' AND COALESCE(status, 'active') = 'active'")
    row = cursor.fetchone()
    return int(row["cnt"]) if row else 0

@app.post("/api/register")
def register(u: UserRegister):
    username_norm = validate_username(u.username)
    full_name = (u.full_name or "").strip()
    if not full_name:
        raise HTTPException(status_code=400, detail="Vui lòng nhập họ và tên")
    student_code = (u.student_code or "").strip()
    if not student_code:
        raise HTTPException(status_code=400, detail="Vui lòng nhập mã học sinh")
    validate_new_password(u.password, username_norm)

    with db() as (conn, cursor):
        cursor.execute("SELECT id FROM students WHERE lower(trim(student_code)) = lower(trim(%s))", (student_code,))
        st = cursor.fetchone()
        if not st:
            raise HTTPException(status_code=400, detail="Mã học sinh không tồn tại hoặc đã có tài khoản")

        cursor.execute("SELECT id FROM users WHERE student_id = %s", (st["id"],))
        if cursor.fetchone():
            raise HTTPException(status_code=400, detail="Mã học sinh không tồn tại hoặc đã có tài khoản")

        try:
            cursor.execute("""
                INSERT INTO users (username, password, full_name, role, status, student_id, visit_count)
                VALUES (%s, %s, %s, 'student', 'pending', %s, 0)
            """, (username_norm, hash_password(u.password), full_name, st["id"]))
            conn.commit()
        except psycopg2.errors.UniqueViolation:
            conn.rollback()
            raise HTTPException(status_code=400, detail="Tên đăng nhập đã tồn tại!")

    return {"message": "Đã gửi đăng ký, chờ giáo viên duyệt"}

@app.post("/api/login")
def login(u: UserLogin, request: Request, response: Response):
    username_norm = normalize_username(u.username)
    client_ip = get_client_ip(request)
    check_login_rate_limit(username_norm, client_ip)

    with db() as (conn, cursor):
        cursor.execute("""
            SELECT id, username, password, full_name, role, status, student_id,
                   COALESCE(must_change_password, FALSE) AS must_change_password,
                   COALESCE(token_version, 0) AS token_version,
                   COALESCE(visit_count, 0) AS visit_count
            FROM users
            WHERE lower(username) = %s
        """, (username_norm,))
        user = cursor.fetchone()

        if not user or not verify_password(u.password, user.get("password")):
            record_login_failure(username_norm, client_ip)
            raise HTTPException(status_code=401, detail="Tên đăng nhập hoặc mật khẩu không đúng")

        # Chỉ kiểm tra trạng thái sau khi mật khẩu đúng để tránh lộ tài khoản
        status = user.get("status") or "active"
        if status == "pending":
            raise HTTPException(status_code=403, detail="Tài khoản đang chờ giáo viên duyệt")
        if status == "locked":
            raise HTTPException(status_code=403, detail="Tài khoản đã bị khóa")

        clear_login_failures(username_norm, client_ip)
        cursor.execute("""
            UPDATE users
            SET visit_count = COALESCE(visit_count, 0) + 1,
                last_login = now()
            WHERE id = %s
            RETURNING visit_count
        """, (user["id"],))
        updated = cursor.fetchone()
        conn.commit()

    user_dict = dict(user)
    user_dict["visit_count"] = int(updated["visit_count"]) if updated else (int(user.get("visit_count") or 0) + 1)
    set_session_cookie(response, request, user_dict["id"], int(user_dict.get("token_version") or 0))
    return serialize_user_session(user_dict)

@app.post("/api/logout")
def logout(response: Response):
    clear_session_cookie(response)
    return {"message": "Đã đăng xuất"}

@app.get("/api/me")
def get_me(user: dict = Depends(get_current_user)):
    data = serialize_user_session(user)
    data["server_time"] = now_vn().isoformat()
    return data

@app.post("/api/users/change-password")
def change_password(
    data: ChangePassword,
    request: Request,
    response: Response,
    current_user: dict = Depends(get_current_user),
):
    with db() as (conn, cursor):
        cursor.execute("SELECT id, username, password, COALESCE(token_version, 0) AS token_version FROM users WHERE id = %s", (current_user["id"],))
        u = cursor.fetchone()
        if not u or not verify_password(data.old_password, u.get("password")):
            raise HTTPException(status_code=400, detail="Mật khẩu cũ không chính xác!")

        validate_new_password(data.new_password, u["username"])
        if data.old_password == data.new_password:
            raise HTTPException(status_code=400, detail="Mật khẩu mới phải khác mật khẩu cũ")

        new_tv = int(u["token_version"] or 0) + 1
        cursor.execute("""
            UPDATE users
            SET password = %s,
                must_change_password = FALSE,
                token_version = %s
            WHERE id = %s
        """, (hash_password(data.new_password), new_tv, current_user["id"]))
        conn.commit()

    # Cấp lại cookie mới để phiên hiện tại không bị đăng xuất
    set_session_cookie(response, request, current_user["id"], new_tv)
    return {"message": "Đổi mật khẩu thành công!"}

@app.get("/api/users")
def get_users(teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("""
            SELECT u.id, u.username, u.full_name, u.role,
                   COALESCE(u.status, 'active') AS status,
                   u.student_id,
                   s.student_code,
                   s.full_name AS student_name,
                   COALESCE(u.must_change_password, FALSE) AS must_change_password,
                   COALESCE(u.visit_count, 0) AS visit_count,
                   u.last_login,
                   u.created_at
            FROM users u
            LEFT JOIN students s ON u.student_id = s.id
            ORDER BY CASE WHEN COALESCE(u.status, 'active') = 'pending' THEN 0 ELSE 1 END,
                     u.created_at DESC NULLS LAST,
                     u.id DESC
        """)
        rows = cursor.fetchall()
    return [dict(r) for r in rows]

@app.post("/api/users")
def create_user_by_teacher(u: UserCreateByTeacher, teacher: dict = Depends(require_teacher)):
    username_norm = validate_username(u.username)
    full_name = (u.full_name or "").strip()
    if not full_name:
        raise HTTPException(status_code=400, detail="Vui lòng nhập họ và tên")
    if u.role not in ("student", "teacher"):
        raise HTTPException(status_code=400, detail="Vai trò không hợp lệ")
    validate_new_password(u.password, username_norm)

    with db() as (conn, cursor):
        if u.student_id is not None:
            cursor.execute("SELECT id FROM students WHERE id = %s", (u.student_id,))
            if not cursor.fetchone():
                raise HTTPException(status_code=400, detail="Học sinh liên kết không tồn tại")
        try:
            cursor.execute("""
                INSERT INTO users (username, password, full_name, role, status, student_id, visit_count)
                VALUES (%s, %s, %s, %s, 'active', %s, 0)
                RETURNING id
            """, (username_norm, hash_password(u.password), full_name, u.role, u.student_id))
            new_id = cursor.fetchone()["id"]
            conn.commit()
        except psycopg2.errors.UniqueViolation as e:
            conn.rollback()
            if "student_id" in str(e):
                raise HTTPException(status_code=400, detail="Học sinh này đã được liên kết với tài khoản khác")
            raise HTTPException(status_code=400, detail="Tên đăng nhập đã tồn tại!")

    return {"message": "Đã tạo tài khoản thành công", "id": new_id}

@app.put("/api/users/{user_id}")
def update_user(user_id: int, u: UserUpdate, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("""
            SELECT id, full_name, role, COALESCE(status, 'active') AS status, student_id,
                   COALESCE(token_version, 0) AS token_version
            FROM users
            WHERE id = %s
        """, (user_id,))
        target = cursor.fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="Không tìm thấy tài khoản")

        new_full_name = (u.full_name.strip() if u.full_name is not None else target["full_name"])
        if not new_full_name:
            raise HTTPException(status_code=400, detail="Họ tên không được để trống")

        new_role = u.role if u.role is not None else target["role"]
        if new_role not in ("student", "teacher"):
            raise HTTPException(status_code=400, detail="Vai trò không hợp lệ")

        new_status = u.status if u.status is not None else target["status"]
        if new_status not in ("pending", "active", "locked"):
            raise HTTPException(status_code=400, detail="Trạng thái không hợp lệ")

        new_student_id = u.student_id if u.update_student_id else target["student_id"]

        # Rào chắn tự hạ role hoặc tự khóa chính mình
        if user_id == teacher["id"]:
            if new_role != "teacher":
                raise HTTPException(status_code=400, detail="Không thể tự hạ quyền của chính mình")
            if new_status == "locked":
                raise HTTPException(status_code=400, detail="Không thể tự khóa tài khoản của chính mình")

        # Rào chắn giáo viên active cuối cùng
        was_active_teacher = (target["role"] == "teacher" and target["status"] == "active")
        will_be_active_teacher = (new_role == "teacher" and new_status == "active")
        if was_active_teacher and not will_be_active_teacher and _count_active_teachers(cursor) <= 1:
            raise HTTPException(status_code=400, detail="Không thể khóa hoặc hạ quyền giáo viên đang hoạt động cuối cùng")

        bump_tv = (new_role != target["role"]) or (new_status == "locked" and target["status"] != "locked")
        new_tv = int(target["token_version"] or 0) + (1 if bump_tv else 0)

        try:
            cursor.execute("""
                UPDATE users
                SET full_name = %s, role = %s, status = %s, student_id = %s, token_version = %s
                WHERE id = %s
            """, (new_full_name, new_role, new_status, new_student_id, new_tv, user_id))
            assigned_count = 0
            # Khi liên kết tài khoản với học sinh, tự gán các bài nộp cũ của user đó (student_id đang NULL)
            if new_student_id and new_student_id != target["student_id"]:
                st_code = _get_student_code(cursor, new_student_id)
                cursor.execute("""
                    UPDATE submissions
                    SET student_id = %s, student_code = %s
                    WHERE user_id = %s AND student_id IS NULL
                """, (new_student_id, st_code, user_id))
                assigned_count += cursor.rowcount
                cursor.execute("""
                    UPDATE exam_submissions
                    SET student_id = %s, student_code = %s
                    WHERE user_id = %s AND student_id IS NULL
                """, (new_student_id, st_code, user_id))
                assigned_count += cursor.rowcount
            conn.commit()
        except psycopg2.errors.UniqueViolation:
            conn.rollback()
            raise HTTPException(status_code=400, detail="Học sinh này đã được liên kết với tài khoản khác")

    return {"message": "Đã cập nhật thông tin tài khoản", "assigned_submissions": assigned_count}

@app.post("/api/users/{user_id}/approve")
def approve_user(user_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("SELECT id, status FROM users WHERE id = %s", (user_id,))
        target = cursor.fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="Không tìm thấy tài khoản")
        cursor.execute("UPDATE users SET status = 'active' WHERE id = %s", (user_id,))
        conn.commit()
    return {"message": "Đã duyệt tài khoản"}

@app.post("/api/users/{user_id}/reset-password")
def reset_user_password(user_id: int, teacher: dict = Depends(require_teacher)):
    temp_pw = generate_temp_password(8)
    with db() as (conn, cursor):
        cursor.execute("SELECT id, COALESCE(token_version, 0) AS token_version FROM users WHERE id = %s", (user_id,))
        target = cursor.fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="Không tìm thấy tài khoản")
        new_tv = int(target["token_version"] or 0) + 1
        cursor.execute("""
            UPDATE users
            SET password = %s,
                must_change_password = TRUE,
                token_version = %s
            WHERE id = %s
        """, (hash_password(temp_pw), new_tv, user_id))
        conn.commit()
    return {"message": "Đã đặt lại mật khẩu tạm thời", "temp_password": temp_pw}

@app.delete("/api/users/{user_id}")
def delete_user(user_id: int, teacher: dict = Depends(require_teacher)):
    if user_id == teacher["id"]:
        raise HTTPException(status_code=400, detail="Không thể tự xóa tài khoản của chính mình")
    with db() as (conn, cursor):
        cursor.execute("SELECT id, role, COALESCE(status, 'active') AS status FROM users WHERE id = %s", (user_id,))
        target = cursor.fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="Không tìm thấy tài khoản")
        if target["role"] == "teacher" and target["status"] == "active" and _count_active_teachers(cursor) <= 1:
            raise HTTPException(status_code=400, detail="Không thể xóa giáo viên đang hoạt động cuối cùng")
        cursor.execute("DELETE FROM users WHERE id = %s", (user_id,))
        conn.commit()
    return {"message": "Đã xóa tài khoản"}

# --- QUẢN LÝ HỌC SINH ---
@app.get("/api/students")
def get_students(user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        if user["role"] == "teacher":
            cursor.execute("SELECT * FROM students ORDER BY student_code ASC")
            students = cursor.fetchall()
        else:
            if not user.get("student_id"):
                return []
            cursor.execute("SELECT * FROM students WHERE id = %s", (user["student_id"],))
            students = cursor.fetchall()
    return [dict(s) for s in students]

class StudentCreate(BaseModel):
    student_code: str
    full_name: str
    dob: Optional[str] = ""
    status: Optional[str] = "Active"
    note: Optional[str] = ""
    fee_per_session: Optional[int] = None

@app.post("/api/students")
def create_student(s: StudentCreate, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        try:
            cursor.execute("""
                INSERT INTO students (student_code, full_name, dob, status, note, fee_per_session)
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (s.student_code.strip(), s.full_name.strip(), s.dob or "", s.status or "Active", s.note or "", s.fee_per_session))
            conn.commit()
        except psycopg2.errors.UniqueViolation:
            conn.rollback()
            raise HTTPException(status_code=400, detail="Mã học sinh đã tồn tại")
    return {"message": "Đã thêm học sinh"}

@app.put("/api/students/{student_id}")
def update_student(student_id: int, s: StudentCreate, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        try:
            cursor.execute("""
                UPDATE students
                SET student_code = %s, full_name = %s, dob = %s, status = %s, note = %s, fee_per_session = %s
                WHERE id = %s
            """, (s.student_code.strip(), s.full_name.strip(), s.dob or "", s.status or "Active", s.note or "", s.fee_per_session, student_id))
            if cursor.rowcount == 0:
                raise HTTPException(status_code=404, detail="Không tìm thấy học sinh")
            conn.commit()
        except psycopg2.errors.UniqueViolation:
            conn.rollback()
            raise HTTPException(status_code=400, detail="Mã học sinh đã tồn tại")
    return {"message": "Đã cập nhật thông tin học sinh"}

@app.delete("/api/students/{student_id}")
def delete_student(student_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("SELECT COUNT(*) AS cnt FROM attendance WHERE student_id = %s", (student_id,))
        att_cnt = int(cursor.fetchone()["cnt"])
        cursor.execute("SELECT COUNT(*) AS cnt FROM submissions WHERE student_id = %s", (student_id,))
        sub_cnt = int(cursor.fetchone()["cnt"])
        cursor.execute("SELECT COUNT(*) AS cnt FROM exam_submissions WHERE student_id = %s", (student_id,))
        ex_cnt = int(cursor.fetchone()["cnt"])
        pay_cnt = 0
        cursor.execute("SELECT to_regclass('public.tuition_payments') AS tbl")
        if cursor.fetchone().get("tbl"):
            cursor.execute("SELECT COUNT(*) AS cnt FROM tuition_payments WHERE student_id = %s", (student_id,))
            pay_cnt = int(cursor.fetchone()["cnt"])
        if att_cnt > 0 or sub_cnt > 0 or ex_cnt > 0 or pay_cnt > 0:
            raise HTTPException(
                status_code=409,
                detail={
                    "message": "Học sinh đã có dữ liệu lịch sử, không thể xóa hẳn. Nên chuyển sang trạng thái Nghỉ học.",
                    "attendance_count": att_cnt,
                    "submission_count": sub_cnt + ex_cnt,
                    "payment_count": pay_cnt,
                }
            )
        cursor.execute("DELETE FROM students WHERE id = %s", (student_id,))
        conn.commit()
    return {"message": "Đã xóa học sinh"}

def _build_student_profile(cursor, student_id: int, include_note: bool = True) -> dict:
    cursor.execute("SELECT * FROM students WHERE id = %s", (student_id,))
    st = cursor.fetchone()
    if not st:
        raise HTTPException(status_code=404, detail="Không tìm thấy học sinh")
    st_dict = dict(st)
    if not include_note:
        st_dict.pop("note", None)

    cursor.execute("""
        SELECT id, username, full_name, status, last_login, visit_count
        FROM users WHERE student_id = %s LIMIT 1
    """, (student_id,))
    acc_row = cursor.fetchone()
    account = dict(acc_row) if acc_row else None

    # Bài tập về nhà
    cursor.execute("SELECT id, title, due_date, mc_count, tf_count, sa_count FROM assignments ORDER BY id DESC")
    assignments = cursor.fetchall()
    cursor.execute("""
        SELECT id, assignment_id, raw_score, max_score, score, time_taken, created_at,
               correct_count, total_questions, answered_count, wrong_questions, is_late, attempts
        FROM submissions WHERE student_id = %s
    """, (student_id,))
    hw_sub_map = {r["assignment_id"]: dict(r) for r in cursor.fetchall()}

    hw_items = []
    hw_scores = []
    missing_count = 0
    series = []
    for a in assignments:
        sub = hw_sub_map.get(a["id"])
        if sub:
            sc = float(sub["score"] or 0)
            hw_scores.append(sc)
            created_iso = sub["created_at"].isoformat() if hasattr(sub.get("created_at"), "isoformat") else str(sub.get("created_at") or "")
            series.append({
                "type": "hw",
                "title": a["title"],
                "score": sc,
                "date": created_iso,
                "is_late": bool(sub.get("is_late")),
            })
            hw_items.append({
                "assignment_id": a["id"],
                "title": a["title"],
                "due_date": a.get("due_date") or "",
                "status": "Nộp trễ" if sub.get("is_late") else "Đã nộp",
                "is_late": bool(sub.get("is_late")),
                "raw_score": float(sub["raw_score"] or 0),
                "max_score": float(sub["max_score"] or 0),
                "score": sc,
                "time_taken": int(sub.get("time_taken") or 0),
                "correct_count": sub.get("correct_count"),
                "total_questions": sub.get("total_questions"),
                "attempts": int(sub.get("attempts") or 1),
                "submitted_at": created_iso,
                "submission_id": sub["id"],
            })
        else:
            missing_count += 1
            hw_items.append({
                "assignment_id": a["id"],
                "title": a["title"],
                "due_date": a.get("due_date") or "",
                "status": "Chưa nộp",
                "is_late": False,
                "raw_score": None,
                "max_score": None,
                "score": None,
                "time_taken": 0,
                "correct_count": None,
                "total_questions": None,
                "attempts": 0,
                "submitted_at": None,
                "submission_id": None,
            })

    # Đề kiểm tra
    cursor.execute("SELECT id, title, due_date, duration_minutes FROM exams ORDER BY id DESC")
    exams = cursor.fetchall()
    cursor.execute("""
        SELECT id, exam_id, raw_score, max_score, score, time_taken, created_at,
               correct_count, total_questions, answered_count, wrong_questions, is_late, attempts
        FROM exam_submissions WHERE student_id = %s
    """, (student_id,))
    ex_sub_map = {r["exam_id"]: dict(r) for r in cursor.fetchall()}

    exam_items = []
    exam_scores = []
    for e in exams:
        sub = ex_sub_map.get(e["id"])
        if sub:
            sc = float(sub["score"] or 0)
            exam_scores.append(sc)
            created_iso = sub["created_at"].isoformat() if hasattr(sub.get("created_at"), "isoformat") else str(sub.get("created_at") or "")
            series.append({
                "type": "exam",
                "title": e["title"],
                "score": sc,
                "date": created_iso,
                "is_late": bool(sub.get("is_late")),
            })
            exam_items.append({
                "exam_id": e["id"],
                "title": e["title"],
                "due_date": e.get("due_date") or "",
                "status": "Nộp trễ" if sub.get("is_late") else "Đã nộp",
                "is_late": bool(sub.get("is_late")),
                "raw_score": float(sub["raw_score"] or 0),
                "max_score": float(sub["max_score"] or 0),
                "score": sc,
                "time_taken": int(sub.get("time_taken") or 0),
                "correct_count": sub.get("correct_count"),
                "total_questions": sub.get("total_questions"),
                "attempts": int(sub.get("attempts") or 1),
                "submitted_at": created_iso,
                "submission_id": sub["id"],
            })
        else:
            missing_count += 1
            exam_items.append({
                "exam_id": e["id"],
                "title": e["title"],
                "due_date": e.get("due_date") or "",
                "status": "Chưa nộp",
                "is_late": False,
                "raw_score": None,
                "max_score": None,
                "score": None,
                "time_taken": 0,
                "correct_count": None,
                "total_questions": None,
                "attempts": 0,
                "submitted_at": None,
                "submission_id": None,
            })

    series.sort(key=lambda x: x.get("date") or "")

    # Điểm danh theo tháng
    cursor.execute("SELECT date, status FROM attendance WHERE student_id = %s ORDER BY date DESC", (student_id,))
    att_rows = cursor.fetchall()
    att_by_month: Dict[str, dict] = {}
    present_count = 0
    absent_dates = []
    for r in att_rows:
        d_str = r["date"]
        m_key = d_str[:7] if d_str and len(d_str) >= 7 else "Khác"
        if m_key not in att_by_month:
            att_by_month[m_key] = {"month": m_key, "present": 0, "excused": 0, "unexcused": 0, "total": 0, "records": []}
        att_by_month[m_key]["total"] += 1
        att_by_month[m_key]["records"].append({"date": d_str, "status": r["status"]})
        if r["status"] == "Có mặt":
            att_by_month[m_key]["present"] += 1
            present_count += 1
        elif r["status"] == "Vắng phép":
            att_by_month[m_key]["excused"] += 1
            absent_dates.append({"date": d_str, "status": r["status"]})
        elif r["status"] == "Vắng không phép":
            att_by_month[m_key]["unexcused"] += 1
            absent_dates.append({"date": d_str, "status": r["status"]})
    total_sessions = len(att_rows)
    att_rate = round((present_count / total_sessions) * 100) if total_sessions > 0 else 100

    # Học phí (sẽ được tính đầy đủ nếu có bảng tuition_payments ở phần D)
    tuition_info = {"months": [], "payments": [], "total_debt": 0}
    if "_compute_student_tuition" in globals():
        tuition_info = globals()["_compute_student_tuition"](cursor, student_id)

    avg_hw = round(sum(hw_scores) / len(hw_scores), 2) if hw_scores else None
    avg_exam = round(sum(exam_scores) / len(exam_scores), 2) if exam_scores else None

    return {
        "student": st_dict,
        "account": account,
        "stats": {
            "avg_hw_score": avg_hw,
            "avg_exam_score": avg_exam,
            "attendance_rate": att_rate,
            "present_count": present_count,
            "total_sessions": total_sessions,
            "missing_count": missing_count,
            "total_debt": tuition_info.get("total_debt", 0),
        },
        "hw_items": hw_items,
        "exam_items": exam_items,
        "attendance": sorted(att_by_month.values(), key=lambda x: x["month"], reverse=True),
        "absent_dates": absent_dates,
        "series": series,
        "tuition": tuition_info,
    }

@app.get("/api/students/{student_id}/profile")
def get_student_profile(student_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        return _build_student_profile(cursor, student_id, include_note=True)

@app.get("/api/students/summary")
def get_students_summary(teacher: dict = Depends(require_teacher)):
    """Tóm tắt cho bảng Danh sách học sinh (tài khoản, điểm TB, chuyên cần, nợ học phí)."""
    with db() as (conn, cursor):
        cursor.execute("SELECT * FROM students ORDER BY student_code ASC")
        students = [dict(r) for r in cursor.fetchall()]

        cursor.execute("SELECT id, student_id, username, status, last_login FROM users WHERE student_id IS NOT NULL")
        user_by_st = {r["student_id"]: dict(r) for r in cursor.fetchall()}

        cursor.execute("""
            SELECT student_id, ROUND(AVG(score)::numeric, 2) AS avg_hw, COUNT(*) AS cnt
            FROM submissions WHERE student_id IS NOT NULL GROUP BY student_id
        """)
        hw_by_st = {r["student_id"]: (float(r["avg_hw"]), int(r["cnt"])) for r in cursor.fetchall()}

        cursor.execute("""
            SELECT student_id, ROUND(AVG(score)::numeric, 2) AS avg_ex, COUNT(*) AS cnt
            FROM exam_submissions WHERE student_id IS NOT NULL GROUP BY student_id
        """)
        ex_by_st = {r["student_id"]: (float(r["avg_ex"]), int(r["cnt"])) for r in cursor.fetchall()}

        cursor.execute("""
            SELECT student_id,
                   COUNT(*) AS total,
                   SUM(CASE WHEN status = 'Có mặt' THEN 1 ELSE 0 END) AS present
            FROM attendance GROUP BY student_id
        """)
        att_by_st = {r["student_id"]: (int(r["present"]), int(r["total"])) for r in cursor.fetchall()}

        result = []
        for s in students:
            sid = s["id"]
            acc = user_by_st.get(sid)
            hw_avg, hw_cnt = hw_by_st.get(sid, (None, 0))
            ex_avg, ex_cnt = ex_by_st.get(sid, (None, 0))
            pres, tot = att_by_st.get(sid, (0, 0))
            att_rate = round((pres / tot) * 100) if tot > 0 else None
            total_debt = 0
            if "_compute_student_tuition" in globals():
                total_debt = globals()["_compute_student_tuition"](cursor, sid).get("total_debt", 0)
            result.append({
                **s,
                "account_linked": bool(acc),
                "account_username": acc["username"] if acc else None,
                "avg_hw_score": hw_avg,
                "hw_count": hw_cnt,
                "avg_exam_score": ex_avg,
                "exam_count": ex_cnt,
                "attendance_rate": att_rate,
                "present_count": pres,
                "total_sessions": tot,
                "total_debt": total_debt,
            })
    return result

@app.get("/api/me/profile")
def get_my_profile(user: dict = Depends(get_current_user)):
    if not user.get("student_id"):
        return {
            "linked": False,
            "student": None,
            "account": serialize_user_session(user),
            "stats": {"avg_hw_score": None, "avg_exam_score": None, "attendance_rate": None, "present_count": 0, "total_sessions": 0, "missing_count": 0, "total_debt": 0},
            "hw_items": [], "exam_items": [], "attendance": [], "absent_dates": [], "series": [], "tuition": {"months": [], "payments": [], "total_debt": 0},
        }
    with db() as (conn, cursor):
        prof = _build_student_profile(cursor, user["student_id"], include_note=False)
        prof["linked"] = True
        return prof

class AssignStudentBody(BaseModel):
    student_id: int

@app.get("/api/unassigned-submissions")
def get_unassigned_submissions(teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("""
            SELECT s.id, 'assignment' AS type, s.assignment_id AS item_id, a.title AS item_title,
                   s.student_name, s.score, s.created_at, s.user_id
            FROM submissions s
            LEFT JOIN assignments a ON a.id = s.assignment_id
            WHERE s.student_id IS NULL
            ORDER BY s.created_at DESC
        """)
        hw = [dict(r) for r in cursor.fetchall()]
        cursor.execute("""
            SELECT s.id, 'exam' AS type, s.exam_id AS item_id, e.title AS item_title,
                   s.student_name, s.score, s.created_at, s.user_id
            FROM exam_submissions s
            LEFT JOIN exams e ON e.id = s.exam_id
            WHERE s.student_id IS NULL
            ORDER BY s.created_at DESC
        """)
        ex = [dict(r) for r in cursor.fetchall()]
        items = hw + ex
        for it in items:
            it["score"] = float(it["score"] or 0)
        return items

@app.put("/api/submissions/{submission_id}/student")
def assign_hw_submission_student(submission_id: int, body: AssignStudentBody, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        st_code = _get_student_code(cursor, body.student_id)
        if not st_code:
            raise HTTPException(status_code=404, detail="Không tìm thấy học sinh")
        cursor.execute("UPDATE submissions SET student_id = %s, student_code = %s WHERE id = %s", (body.student_id, st_code, submission_id))
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Không tìm thấy bài nộp")
        conn.commit()
    return {"message": "Đã gắn học sinh cho bài nộp"}

@app.put("/api/exam_submissions/{submission_id}/student")
def assign_exam_submission_student(submission_id: int, body: AssignStudentBody, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        st_code = _get_student_code(cursor, body.student_id)
        if not st_code:
            raise HTTPException(status_code=404, detail="Không tìm thấy học sinh")
        cursor.execute("UPDATE exam_submissions SET student_id = %s, student_code = %s WHERE id = %s", (body.student_id, st_code, submission_id))
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Không tìm thấy bài nộp")
        conn.commit()
    return {"message": "Đã gắn học sinh cho bài kiểm tra"}

# --- ĐIỂM DANH ---
@app.get("/api/attendance")
def get_attendance(user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        if user["role"] == "teacher":
            cursor.execute("SELECT * FROM attendance")
            rows = cursor.fetchall()
        else:
            if not user.get("student_id"):
                return []
            cursor.execute("SELECT * FROM attendance WHERE student_id = %s", (user["student_id"],))
            rows = cursor.fetchall()
    return [dict(r) for r in rows]

@app.get("/api/attendance/dates")
def get_attendance_dates(user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        cursor.execute("SELECT DISTINCT date FROM attendance ORDER BY date ASC")
        rows = cursor.fetchall()
    return [r["date"] for r in rows]

class AttendanceUpdate(BaseModel):
    student_id: int
    date: str
    status: str

@app.post("/api/attendance")
def save_attendance(data: AttendanceUpdate, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("""
            INSERT INTO attendance (student_id, date, status)
            VALUES (%s, %s, %s)
            ON CONFLICT(student_id, date) DO UPDATE SET status = EXCLUDED.status
        """, (data.student_id, data.date, data.status))
        conn.commit()
    return {"message": "Đã ghi nhận điểm danh"}

@app.post("/api/attendance/bulk")
def save_bulk_attendance(items: List[AttendanceUpdate], teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        for item in items:
            cursor.execute("""
                INSERT INTO attendance (student_id, date, status)
                VALUES (%s, %s, %s)
                ON CONFLICT(student_id, date) DO UPDATE SET status = EXCLUDED.status
            """, (item.student_id, item.date, item.status))
        conn.commit()
    return {"message": f"Đã ghi nhận điểm danh hàng loạt cho {len(items)} lượt"}

@app.delete("/api/attendance/dates/{date_str}")
def delete_attendance_date(date_str: str, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("DELETE FROM attendance WHERE date = %s", (date_str,))
        conn.commit()
    return {"message": f"Đã xóa ngày điểm danh {date_str}"}

# --- VIDEO BÀI GIẢNG ---
@app.get("/api/videos")
def get_videos(user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        cursor.execute("SELECT * FROM videos ORDER BY order_index ASC, id DESC")
        rows = cursor.fetchall()
    return [dict(r) for r in rows]

class VideoCreate(BaseModel):
    title: str
    youtube_id: str
    description: Optional[str] = ""
    order_index: Optional[int] = 0

@app.post("/api/videos")
def create_video(v: VideoCreate, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("INSERT INTO videos (title, youtube_id, description, order_index) VALUES (%s, %s, %s, %s)",
                       (v.title, v.youtube_id, v.description, v.order_index))
        conn.commit()
    return {"message": "Đã thêm video"}

@app.put("/api/videos/{video_id}")
def update_video(video_id: int, v: VideoCreate, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("""
            UPDATE videos
            SET title = %s, youtube_id = %s, description = %s, order_index = %s
            WHERE id = %s
        """, (v.title, v.youtube_id, v.description, v.order_index, video_id))
        conn.commit()
    return {"message": "Đã cập nhật video"}

@app.delete("/api/videos/{video_id}")
def delete_video(video_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("DELETE FROM videos WHERE id = %s", (video_id,))
        conn.commit()
    return {"message": "Đã xóa video"}

# --- BÀI HỌC (GỒM VIDEO CHỮA BÀI & TÀI LIỆU) ---
def extract_youtube_id(url_or_id: str) -> str:
    if not url_or_id:
        return ""
    text = url_or_id.strip()
    match = re.search(r'(?:v=|\/embed\/|\/watch\?v=|youtu\.be\/|\/v\/|shorts\/|^)([A-Za-z0-9_-]{11})', text)
    if match:
        return match.group(1)
    return text

class LessonCreate(BaseModel):
    title: str
    lesson_date: Optional[str] = ""
    chapter: Optional[str] = "Chương 1"
    order_index: Optional[int] = 0
    lesson_video_url: Optional[str] = ""
    lesson_video_id: Optional[str] = ""
    exercise_video_url: Optional[str] = ""
    exercise_video_id: Optional[str] = ""
    video_url: Optional[str] = ""
    video_id: Optional[str] = ""
    document_url: Optional[str] = ""
    documents_json: Optional[str] = "[]"
    description: Optional[str] = ""
    reveal_policy: Optional[str] = "after_submit"
    mc_count: Optional[int] = 0
    sa_count: Optional[int] = 0

@app.get("/api/lessons")
def get_lessons(user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        cursor.execute("SELECT * FROM lessons ORDER BY order_index ASC, id ASC")
        rows = cursor.fetchall()
        cursor.execute("""
            SELECT owner_id, COUNT(*) AS total_q,
                   SUM(CASE WHEN COALESCE(TRIM(explanation), '') != '' THEN 1 ELSE 0 END) AS exp_cnt
            FROM question_items WHERE owner_type = 'lesson' GROUP BY owner_id
        """)
        q_meta = {r["owner_id"]: r for r in cursor.fetchall()}
    out = []
    for r in rows:
        item = dict(r)
        item["reveal_policy"] = item.get("reveal_policy") or "after_submit"
        item["mc_count"] = int(item.get("mc_count") or 0)
        item["sa_count"] = int(item.get("sa_count") or 0)
        qm = q_meta.get(item["id"])
        item["question_items_count"] = int(qm["total_q"]) if qm else 0
        item["explanations_count"] = int(qm["exp_cnt"] or 0) if qm else 0
        out.append(item)
    return out

@app.post("/api/lessons")
def create_lesson(l: LessonCreate, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        l_v_id = extract_youtube_id(l.lesson_video_id or l.lesson_video_url or "")
        ex_v_id = extract_youtube_id(l.exercise_video_id or l.exercise_video_url or "")
        v_url = l.exercise_video_url or ""
        v_id = ex_v_id or ""
        rev_pol = l.reveal_policy if l.reveal_policy in ("per_question", "after_submit") else "after_submit"
        mc_c = max(0, int(l.mc_count or 0))
        sa_c = max(0, int(l.sa_count or 0))

        cursor.execute("""
            INSERT INTO lessons (title, lesson_date, chapter, order_index,
                                 lesson_video_url, lesson_video_id,
                                 exercise_video_url, exercise_video_id,
                                 video_url, video_id, document_url, documents_json, description,
                                 reveal_policy, mc_count, sa_count)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id
        """, (
            l.title.strip(),
            l.lesson_date or "",
            l.chapter or "Chương 1",
            l.order_index or 0,
            l.lesson_video_url or "",
            l_v_id,
            l.exercise_video_url or "",
            ex_v_id,
            v_url,
            v_id,
            l.document_url or "",
            l.documents_json or "[]",
            l.description or "",
            rev_pol, mc_c, sa_c
        ))
        new_id = cursor.fetchone()["id"]
        sync_lesson_question_slots(cursor, new_id, mc_c, sa_c)
        conn.commit()
    return {"message": "Đã tạo bài học thành công", "id": new_id}

@app.put("/api/lessons/{lesson_id}")
def update_lesson(lesson_id: int, l: LessonCreate, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        l_v_id = extract_youtube_id(l.lesson_video_id or l.lesson_video_url or "")
        ex_v_id = extract_youtube_id(l.exercise_video_id or l.exercise_video_url or "")
        v_url = l.exercise_video_url or ""
        v_id = ex_v_id or ""
        rev_pol = l.reveal_policy if l.reveal_policy in ("per_question", "after_submit") else "after_submit"
        mc_c = max(0, int(l.mc_count or 0))
        sa_c = max(0, int(l.sa_count or 0))

        cursor.execute("""
            UPDATE lessons
            SET title = %s, lesson_date = %s, chapter = %s, order_index = %s,
                lesson_video_url = %s, lesson_video_id = %s,
                exercise_video_url = %s, exercise_video_id = %s,
                video_url = %s, video_id = %s, document_url = %s, documents_json = %s, description = %s,
                reveal_policy = %s, mc_count = %s, sa_count = %s
            WHERE id = %s
        """, (
            l.title.strip(),
            l.lesson_date or "",
            l.chapter or "Chương 1",
            l.order_index or 0,
            l.lesson_video_url or "",
            l_v_id,
            l.exercise_video_url or "",
            ex_v_id,
            v_url,
            v_id,
            l.document_url or "",
            l.documents_json or "[]",
            l.description or "",
            rev_pol, mc_c, sa_c,
            lesson_id
        ))
        sync_lesson_question_slots(cursor, lesson_id, mc_c, sa_c)
        conn.commit()
    return {"message": "Đã cập nhật bài học"}

@app.delete("/api/lessons/{lesson_id}")
def delete_lesson(lesson_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("DELETE FROM question_items WHERE owner_type = 'lesson' AND owner_id = %s", (lesson_id,))
        cursor.execute("DELETE FROM lessons WHERE id = %s", (lesson_id,))
        conn.commit()
    return {"message": "Đã xóa bài học"}

# --- CÔNG THỨC TOÁN / TÀI LIỆU TRA CỨU ---
class FormulaCreate(BaseModel):
    title: str
    chapter: Optional[str] = "Chương 1"
    lesson_id: Optional[int] = None
    content: str
    note: Optional[str] = ""
    order_index: Optional[int] = 0

@app.get("/api/formulas")
def get_formulas(user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        cursor.execute("""
            SELECT f.*, l.title AS lesson_title
            FROM formulas f
            LEFT JOIN lessons l ON f.lesson_id = l.id
            ORDER BY f.chapter ASC, f.order_index ASC, f.id ASC
        """)
        rows = cursor.fetchall()
    return [dict(r) for r in rows]

@app.post("/api/formulas")
def create_formula(f: FormulaCreate, teacher: dict = Depends(require_teacher)):
    title = (f.title or "").strip()
    content = (f.content or "").strip()
    if not title or not content:
        raise HTTPException(status_code=400, detail="Vui lòng nhập tên và nội dung công thức")
    with db() as (conn, cursor):
        if f.lesson_id is not None:
            cursor.execute("SELECT id FROM lessons WHERE id = %s", (f.lesson_id,))
            if not cursor.fetchone():
                raise HTTPException(status_code=400, detail="Bài học liên kết không tồn tại")
        cursor.execute("""
            INSERT INTO formulas (title, chapter, lesson_id, content, note, order_index)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (title, (f.chapter or "Chương 1").strip(), f.lesson_id, content, (f.note or "").strip(), f.order_index or 0))
        conn.commit()
    return {"message": "Đã thêm công thức"}

@app.put("/api/formulas/{formula_id}")
def update_formula(formula_id: int, f: FormulaCreate, teacher: dict = Depends(require_teacher)):
    title = (f.title or "").strip()
    content = (f.content or "").strip()
    if not title or not content:
        raise HTTPException(status_code=400, detail="Vui lòng nhập tên và nội dung công thức")
    with db() as (conn, cursor):
        if f.lesson_id is not None:
            cursor.execute("SELECT id FROM lessons WHERE id = %s", (f.lesson_id,))
            if not cursor.fetchone():
                raise HTTPException(status_code=400, detail="Bài học liên kết không tồn tại")
        cursor.execute("""
            UPDATE formulas
            SET title = %s, chapter = %s, lesson_id = %s, content = %s, note = %s, order_index = %s
            WHERE id = %s
        """, (title, (f.chapter or "Chương 1").strip(), f.lesson_id, content, (f.note or "").strip(), f.order_index or 0, formula_id))
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Không tìm thấy công thức")
        conn.commit()
    return {"message": "Đã cập nhật công thức"}

@app.delete("/api/formulas/{formula_id}")
def delete_formula(formula_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("DELETE FROM formulas WHERE id = %s", (formula_id,))
        conn.commit()
    return {"message": "Đã xóa công thức"}

# --- TÀI LIỆU GOOGLE DRIVE ---
@app.get("/api/documents")
def get_documents(user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        cursor.execute("SELECT * FROM documents ORDER BY chapter ASC, category ASC, doc_date ASC, id DESC")
        rows = cursor.fetchall()
    return [dict(r) for r in rows]

class DocumentCreate(BaseModel):
    title: str
    drive_url: str
    chapter: Optional[str] = "Chương 1"
    category: Optional[str] = "Bài 1"
    doc_date: Optional[str] = ""

@app.post("/api/documents")
def create_document(d: DocumentCreate, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("INSERT INTO documents (title, drive_url, chapter, category, doc_date) VALUES (%s, %s, %s, %s, %s)",
                       (d.title, d.drive_url, d.chapter or "Chương 1", d.category or "Bài 1", d.doc_date or ""))
        conn.commit()
    return {"message": "Đã thêm tài liệu"}

@app.put("/api/documents/{doc_id}")
def update_document(doc_id: int, d: DocumentCreate, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("""
            UPDATE documents
            SET title = %s, drive_url = %s, chapter = %s, category = %s, doc_date = %s
            WHERE id = %s
        """, (d.title, d.drive_url, d.chapter or "Chương 1", d.category or "Bài 1", d.doc_date or "", doc_id))
        conn.commit()
    return {"message": "Đã cập nhật thông tin tài liệu"}

@app.delete("/api/documents/{doc_id}")
def delete_document(doc_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("DELETE FROM documents WHERE id = %s", (doc_id,))
        conn.commit()
    return {"message": "Đã xóa tài liệu"}

# --- BÀI TẬP VỀ NHÀ & CHẤM ĐIỂM ---
@app.get("/api/assignments")
def get_assignments(user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        cursor.execute("SELECT * FROM assignments ORDER BY id DESC")
        rows = cursor.fetchall()
        cursor.execute("""
            SELECT owner_id,
                   SUM(CASE WHEN COALESCE(TRIM(explanation), '') != '' THEN 1 ELSE 0 END) AS exp_cnt
            FROM question_items WHERE owner_type = 'assignment' GROUP BY owner_id
        """)
        exp_meta = {r["owner_id"]: int(r["exp_cnt"] or 0) for r in cursor.fetchall()}
    
    res = []
    for r in rows:
        item = dict(r)
        item["mc_score_per_q"] = float(item["mc_score_per_q"]) if item.get("mc_score_per_q") is not None else 0.25
        item["tf_score_1"] = float(item["tf_score_1"]) if item.get("tf_score_1") is not None else 0.10
        item["tf_score_2"] = float(item["tf_score_2"]) if item.get("tf_score_2") is not None else 0.25
        item["tf_score_3"] = float(item["tf_score_3"]) if item.get("tf_score_3") is not None else 0.50
        item["tf_score_4"] = float(item["tf_score_4"]) if item.get("tf_score_4") is not None else 1.00
        item["sa_score_per_q"] = float(item["sa_score_per_q"]) if item.get("sa_score_per_q") is not None else 0.50
        item["reveal_policy"] = item.get("reveal_policy") or "after_submit"
        item["explanations_count"] = exp_meta.get(item["id"], 0)
        if user["role"] != "teacher":
            item.pop("answer_key", None)
        res.append(item)
    return res

class AssignmentCreate(BaseModel):
    title: str
    content: str
    pdf_url: Optional[str] = ""
    due_date: Optional[str] = ""
    mc_count: Optional[int] = 0
    tf_count: Optional[int] = 0
    sa_count: Optional[int] = 0
    answer_key: Optional[str] = "{}"
    mc_score_per_q: Optional[float] = 0.25
    tf_score_1: Optional[float] = 0.10
    tf_score_2: Optional[float] = 0.25
    tf_score_3: Optional[float] = 0.50
    tf_score_4: Optional[float] = 1.00
    sa_score_per_q: Optional[float] = 0.50
    question_titles: Optional[str] = "{}"
    reveal_policy: Optional[str] = "after_submit"

@app.post("/api/assignments")
def create_assignment(a: AssignmentCreate, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        mc_c = a.mc_count or 0
        tf_c = a.tf_count or 0
        sa_c = a.sa_count or 0
        cleaned_key = sanitize_and_clean_answer_key(a.answer_key or "{}", mc_c, tf_c, sa_c)
        cleaned_titles = sanitize_question_titles(a.question_titles or "{}", mc_c, tf_c, sa_c)
        rev_pol = a.reveal_policy if a.reveal_policy in ("after_submit", "after_due") else "after_submit"

        cursor.execute("""
            INSERT INTO assignments (title, content, pdf_url, due_date, mc_count, tf_count, sa_count, answer_key,
                                     mc_score_per_q, tf_score_1, tf_score_2, tf_score_3, tf_score_4, sa_score_per_q, question_titles, reveal_policy)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id
        """, (
            a.title, a.content, a.pdf_url or "", a.due_date, mc_c, tf_c, sa_c, cleaned_key,
            a.mc_score_per_q or 0.25, a.tf_score_1 or 0.10, a.tf_score_2 or 0.25,
            a.tf_score_3 or 0.50, a.tf_score_4 or 1.00, a.sa_score_per_q or 0.50, cleaned_titles, rev_pol
        ))
        new_id = cursor.fetchone()["id"]
        sync_standard_question_items(cursor, "assignment", new_id, cleaned_key, mc_c, tf_c, sa_c)
        conn.commit()
    return {"message": "Đã tạo bài tập", "id": new_id}

@app.put("/api/assignments/{assignment_id}")
def update_assignment(assignment_id: int, a: AssignmentCreate, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        mc_c = a.mc_count or 0
        tf_c = a.tf_count or 0
        sa_c = a.sa_count or 0
        cleaned_key = sanitize_and_clean_answer_key(a.answer_key or "{}", mc_c, tf_c, sa_c)
        cleaned_titles = sanitize_question_titles(a.question_titles or "{}", mc_c, tf_c, sa_c)
        rev_pol = a.reveal_policy if a.reveal_policy in ("after_submit", "after_due") else "after_submit"

        cursor.execute("""
            UPDATE assignments
            SET title = %s, content = %s, pdf_url = %s, due_date = %s, mc_count = %s, tf_count = %s, sa_count = %s, answer_key = %s,
                mc_score_per_q = %s, tf_score_1 = %s, tf_score_2 = %s, tf_score_3 = %s, tf_score_4 = %s, sa_score_per_q = %s, question_titles = %s, reveal_policy = %s
            WHERE id = %s
        """, (
            a.title, a.content, a.pdf_url or "", a.due_date, mc_c, tf_c, sa_c, cleaned_key,
            a.mc_score_per_q or 0.25, a.tf_score_1 or 0.10, a.tf_score_2 or 0.25,
            a.tf_score_3 or 0.50, a.tf_score_4 or 1.00, a.sa_score_per_q or 0.50, cleaned_titles, rev_pol,
            assignment_id
        ))
        sync_standard_question_items(cursor, "assignment", assignment_id, cleaned_key, mc_c, tf_c, sa_c)
        
        cursor.execute("SELECT id, answer_text FROM submissions WHERE assignment_id = %s", (assignment_id,))
        subs = cursor.fetchall()
        for sub in subs:
            raw_score, max_score, score_10 = calculate_submission_score_details(
                cleaned_key, sub["answer_text"],
                mc_count=mc_c, tf_count=tf_c, sa_count=sa_c,
                mc_score_per_q=a.mc_score_per_q or 0.25,
                tf_score_1=a.tf_score_1 or 0.10,
                tf_score_2=a.tf_score_2 or 0.25,
                tf_score_3=a.tf_score_3 or 0.50,
                tf_score_4=a.tf_score_4 or 1.00,
                sa_score_per_q=a.sa_score_per_q or 0.50
            )
            cursor.execute("UPDATE submissions SET raw_score = %s, max_score = %s, score = %s WHERE id = %s",
                           (raw_score, max_score, score_10, sub["id"]))

        conn.commit()
    return {"message": "Đã cập nhật bài tập và tự động chấm lại toàn bộ bài nộp!"}

@app.delete("/api/assignments/{assignment_id}")
def delete_assignment(assignment_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("DELETE FROM question_items WHERE owner_type = 'assignment' AND owner_id = %s", (assignment_id,))
        cursor.execute("DELETE FROM submissions WHERE assignment_id = %s", (assignment_id,))
        cursor.execute("DELETE FROM assignments WHERE id = %s", (assignment_id,))
        conn.commit()
    return {"message": "Đã xóa bài tập"}

@app.get("/api/submissions")
def get_submissions(assignment_id: Optional[int] = None, user: dict = Depends(get_current_user)):
    cols = "id, assignment_id, user_id, student_id, student_code, student_name, raw_score, max_score, score, correct_count, total_questions, answered_count, wrong_questions, is_late, attempts, time_taken, created_at"
    with db() as (conn, cursor):
        if user["role"] == "teacher":
            if assignment_id:
                cursor.execute(f"SELECT {cols} FROM submissions WHERE assignment_id = %s ORDER BY score DESC, id DESC", (assignment_id,))
            else:
                cursor.execute(f"SELECT {cols} FROM submissions ORDER BY id DESC")
        else:
            if assignment_id:
                cursor.execute(f"SELECT {cols} FROM submissions WHERE assignment_id = %s AND user_id = %s ORDER BY score DESC, id DESC", (assignment_id, user["id"]))
            else:
                cursor.execute(f"SELECT {cols} FROM submissions WHERE user_id = %s ORDER BY id DESC", (user["id"],))
        rows = cursor.fetchall()
    
    res = []
    for r in rows:
        item = dict(r)
        item["raw_score"] = float(item["raw_score"]) if item.get("raw_score") is not None else 0.0
        item["max_score"] = float(item["max_score"]) if item.get("max_score") is not None else 0.0
        item["score"] = float(item["score"]) if item.get("score") is not None else 0.0
        item["time_taken"] = int(item["time_taken"]) if item.get("time_taken") is not None else 0
        item["is_late"] = bool(item.get("is_late"))
        item["attempts"] = int(item["attempts"] or 1)
        res.append(item)
    return res

@app.get("/api/assignments/{assignment_id}/statistics")
def get_assignment_statistics(assignment_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("SELECT * FROM assignments WHERE id = %s", (assignment_id,))
        item = cursor.fetchone()
        if not item:
            raise HTTPException(status_code=404, detail="Bài tập không tồn tại!")
        cursor.execute("SELECT * FROM submissions WHERE assignment_id = %s ORDER BY id DESC", (assignment_id,))
        subs = cursor.fetchall()
    return compute_item_statistics(dict(item), [dict(s) for s in subs])

@app.get("/api/submissions/{submission_id}/detail")
def get_submission_detail(submission_id: int, user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        cursor.execute("""
            SELECT s.*, a.answer_key, a.question_titles, a.mc_count, a.tf_count, a.sa_count, a.title as assignment_title,
                   a.due_date, a.reveal_policy,
                   a.mc_score_per_q, a.tf_score_1, a.tf_score_2, a.tf_score_3, a.tf_score_4, a.sa_score_per_q
            FROM submissions s
            JOIN assignments a ON s.assignment_id = a.id
            WHERE s.id = %s
        """, (submission_id,))
        sub = cursor.fetchone()
        q_items = []
        if sub:
            cursor.execute("""
                SELECT subject, q_number, q_type, correct_answer, explanation, updated_at
                FROM question_items WHERE owner_type = 'assignment' AND owner_id = %s
            """, (sub["assignment_id"],))
            q_items = cursor.fetchall()
    if not sub:
        raise HTTPException(status_code=404, detail="Bài nộp không tồn tại!")
    if user["role"] != "teacher" and sub.get("user_id") != user["id"]:
        raise HTTPException(status_code=403, detail="Bạn không có quyền xem bài làm này")

    rev_pol = sub.get("reveal_policy") or "after_submit"
    can_view = True
    reveal_message = ""
    if user["role"] != "teacher" and rev_pol == "after_due":
        due_dt = parse_vn_local(sub.get("due_date"))
        if due_dt is None or now_vn() < due_dt:
            can_view = False
            reveal_message = (
                f"Đáp án và giải thích sẽ mở sau hạn nộp ({sub.get('due_date')})."
                if due_dt is not None else "Giáo viên đặt chế độ xem đáp án sau hạn nộp, nhưng bài chưa có hạn nộp."
            )
    
    breakdown = build_detailed_breakdown(
        sub["answer_key"],
        sub["answer_text"],
        sub["mc_count"] or 0,
        sub["tf_count"] or 0,
        sub["sa_count"] or 0,
        mc_score_per_q=float(sub.get("mc_score_per_q") or 0.25),
        tf_score_1=float(sub.get("tf_score_1") or 0.10),
        tf_score_2=float(sub.get("tf_score_2") or 0.25),
        tf_score_3=float(sub.get("tf_score_3") or 0.50),
        tf_score_4=float(sub.get("tf_score_4") or 1.00),
        sa_score_per_q=float(sub.get("sa_score_per_q") or 0.50),
        question_titles_raw=sub.get("question_titles") or "{}"
    )

    exp_map = {(qi["q_type"], int(qi["q_number"])): (qi.get("explanation") or "") for qi in q_items}
    for idx, q in enumerate(breakdown["mc"], start=1):
        q["q_number"] = idx
        q["explanation"] = exp_map.get(("mc", idx), "") if can_view else ""
        if not can_view:
            q["correct_answer"] = ""
    for idx, q in enumerate(breakdown["sa"], start=1):
        q["q_number"] = idx
        q["explanation"] = exp_map.get(("sa", idx), "") if can_view else ""
        if not can_view:
            q["correct_answer"] = ""
    if not can_view:
        for q in breakdown["tf"]:
            for s in q["subs"]:
                s["correct_answer"] = ""

    result = dict(sub)
    result["raw_score"] = float(result["raw_score"]) if result.get("raw_score") is not None else 0.0
    result["max_score"] = float(result["max_score"]) if result.get("max_score") is not None else 0.0
    result["score"] = float(result["score"]) if result.get("score") is not None else 0.0
    result["can_view_answers"] = can_view
    result["reveal_policy"] = rev_pol
    result["reveal_message"] = reveal_message
    if not can_view:
        result.pop("answer_key", None)
    result["breakdown"] = breakdown
    return result

@app.delete("/api/submissions/{submission_id}")
def delete_submission(submission_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("DELETE FROM submissions WHERE id = %s", (submission_id,))
        conn.commit()
    return {"message": "Đã xóa bài nộp"}

class SubmissionCreate(BaseModel):
    assignment_id: int
    student_name: Optional[str] = ""  # Bỏ qua, luôn lấy từ user hiện tại
    answer_text: str
    time_taken: Optional[int] = 0

@app.post("/api/submissions")
def create_submission(s: SubmissionCreate, user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        cursor.execute("SELECT * FROM assignments WHERE id = %s", (s.assignment_id,))
        assign = cursor.fetchone()
        if not assign:
            raise HTTPException(status_code=404, detail="Bài tập không tồn tại!")

        raw_score, max_score, score_10 = calculate_submission_score_details(
            assign.get("answer_key", "{}"),
            s.answer_text,
            mc_count=assign.get("mc_count", 0),
            tf_count=assign.get("tf_count", 0),
            sa_count=assign.get("sa_count", 0),
            mc_score_per_q=assign.get("mc_score_per_q", 0.25),
            tf_score_1=assign.get("tf_score_1", 0.10),
            tf_score_2=assign.get("tf_score_2", 0.25),
            tf_score_3=assign.get("tf_score_3", 0.50),
            tf_score_4=assign.get("tf_score_4", 1.00),
            sa_score_per_q=assign.get("sa_score_per_q", 0.50)
        )
        meta = compute_submission_meta(dict(assign), s.answer_text)
        wrong_json = json.dumps(meta["wrong_questions"], ensure_ascii=False)
        st_id = user.get("student_id")
        st_code = _get_student_code(cursor, st_id)
        late = is_late_submission(assign.get("due_date"))
        time_taken = max(0, int(s.time_taken or 0))

        # Upsert theo (assignment_id, user_id); nếu bài cũ chưa có user_id thì fallback theo tên
        cursor.execute("SELECT id, COALESCE(attempts, 1) AS attempts FROM submissions WHERE assignment_id = %s AND user_id = %s",
                       (s.assignment_id, user["id"]))
        existing = cursor.fetchone()
        if not existing:
            cursor.execute("""
                SELECT id, COALESCE(attempts, 1) AS attempts FROM submissions
                WHERE assignment_id = %s AND user_id IS NULL AND lower(trim(student_name)) = lower(trim(%s))
            """, (s.assignment_id, user["full_name"]))
            existing = cursor.fetchone()

        if existing:
            attempts = int(existing["attempts"] or 1) + 1
            sub_id = existing["id"]
            cursor.execute("""
                UPDATE submissions
                SET user_id=%s, student_id=%s, student_code=%s, student_name=%s, answer_text=%s,
                    raw_score=%s, max_score=%s, score=%s,
                    correct_count=%s, total_questions=%s, answered_count=%s, wrong_questions=%s,
                    is_late=%s, attempts=%s, time_taken=%s, created_at=now()
                WHERE id=%s
            """, (user["id"], st_id, st_code, user["full_name"], s.answer_text,
                  raw_score, max_score, score_10,
                  meta["correct_count"], meta["total_questions"], meta["answered_count"], wrong_json,
                  late, attempts, time_taken, sub_id))
        else:
            attempts = 1
            cursor.execute("""
                INSERT INTO submissions (assignment_id, user_id, student_id, student_code, student_name, answer_text,
                                         raw_score, max_score, score, correct_count, total_questions, answered_count,
                                         wrong_questions, is_late, attempts, time_taken, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, now())
                RETURNING id
            """, (s.assignment_id, user["id"], st_id, st_code, user["full_name"], s.answer_text,
                  raw_score, max_score, score_10,
                  meta["correct_count"], meta["total_questions"], meta["answered_count"],
                  wrong_json, late, attempts, time_taken))
            sub_id = cursor.fetchone()["id"]

        conn.commit()
    return {
        "message": "Nộp bài thành công!",
        "submission_id": sub_id,
        "raw_score": raw_score,
        "max_score": max_score,
        "score": score_10,
        "correct_count": meta["correct_count"],
        "total_questions": meta["total_questions"],
        "answered_count": meta["answered_count"],
        "wrong_questions": meta["wrong_questions"],
        "is_late": late,
        "attempts": attempts,
        "time_taken": time_taken,
        "student_id": st_id,
        "student_code": st_code,
    }

# --- ĐỀ KIỂM TRA & BÀI NỘP BÀI KIỂM TRA ---
EXAM_CATEGORIES = ("dinh_luong", "dinh_tinh", "khoa_hoc_anh", "tong_hop")

def normalize_exam_category(val: Optional[str]) -> str:
    v = str(val or "").strip().lower()
    return v if v in EXAM_CATEGORIES else "tong_hop"

def _compute_hsa_exam_duration(hsa_cfg: dict, exam_category: str, fallback: int = 60) -> int:
    durs = hsa_cfg.get("durations") or {}
    if exam_category == "dinh_luong":
        return int(durs.get("quant", 75) or 75)
    if exam_category == "dinh_tinh":
        return int(durs.get("qual", 60) or 60)
    if exam_category == "khoa_hoc_anh":
        return int(max(int(durs.get("science", 60) or 60), int(durs.get("english", 60) or 60)))
    total = int(durs.get("quant", 75) or 75) + int(durs.get("qual", 60) or 60) + int(max(int(durs.get("science", 60) or 60), int(durs.get("english", 60) or 60)))
    return total if total > 0 else fallback

@app.get("/api/exams")
def get_exams(user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        cursor.execute("SELECT * FROM exams ORDER BY id DESC")
        rows = cursor.fetchall()
        cursor.execute("""
            SELECT owner_id, COUNT(*) AS total_q,
                   SUM(CASE WHEN COALESCE(TRIM(explanation), '') != '' THEN 1 ELSE 0 END) AS exp_cnt
            FROM question_items WHERE owner_type = 'exam' GROUP BY owner_id
        """)
        q_meta = {r["owner_id"]: r for r in cursor.fetchall()}
    
    res = []
    for r in rows:
        item = dict(r)
        item["duration_minutes"] = int(item["duration_minutes"]) if item.get("duration_minutes") is not None else 60
        item["mc_score_per_q"] = float(item["mc_score_per_q"]) if item.get("mc_score_per_q") is not None else 0.25
        item["tf_score_1"] = float(item["tf_score_1"]) if item.get("tf_score_1") is not None else 0.10
        item["tf_score_2"] = float(item["tf_score_2"]) if item.get("tf_score_2") is not None else 0.25
        item["tf_score_3"] = float(item["tf_score_3"]) if item.get("tf_score_3") is not None else 0.50
        item["tf_score_4"] = float(item["tf_score_4"]) if item.get("tf_score_4") is not None else 1.00
        item["sa_score_per_q"] = float(item["sa_score_per_q"]) if item.get("sa_score_per_q") is not None else 0.50
        item["exam_mode"] = item.get("exam_mode") or "standard"
        item["exam_category"] = normalize_exam_category(item.get("exam_category"))
        item["hsa_config"] = item.get("hsa_config") or "{}"
        qm = q_meta.get(item["id"])
        item["question_items_count"] = int(qm["total_q"]) if qm else 0
        item["explanations_count"] = int(qm["exp_cnt"] or 0) if qm else 0
        if user["role"] != "teacher":
            item.pop("answer_key", None)
        res.append(item)
    return res

class ExamCreate(BaseModel):
    title: str
    pdf_url: Optional[str] = ""
    content: Optional[str] = ""
    question_mathml: Optional[str] = ""
    open_time: Optional[str] = ""
    due_date: Optional[str] = ""
    duration_minutes: Optional[int] = 60
    mc_count: Optional[int] = 0
    tf_count: Optional[int] = 0
    sa_count: Optional[int] = 0
    answer_key: Optional[str] = "{}"
    mc_score_per_q: Optional[float] = 0.25
    tf_score_1: Optional[float] = 0.10
    tf_score_2: Optional[float] = 0.25
    tf_score_3: Optional[float] = 0.50
    tf_score_4: Optional[float] = 1.00
    sa_score_per_q: Optional[float] = 0.50
    question_titles: Optional[str] = "{}"
    exam_mode: Optional[str] = "standard"
    exam_category: Optional[str] = "tong_hop"
    hsa_config: Optional[str] = "{}"

@app.post("/api/exams")
def create_exam(e: ExamCreate, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        exam_mode = "hsa" if e.exam_mode == "hsa" else "standard"
        exam_category = normalize_exam_category(e.exam_category)
        mc_c = e.mc_count or 0
        tf_c = e.tf_count or 0
        sa_c = e.sa_count or 0
        cleaned_key = sanitize_and_clean_answer_key(e.answer_key or "{}", mc_c, tf_c, sa_c)
        cleaned_titles = sanitize_question_titles(e.question_titles or "{}", mc_c, tf_c, sa_c)
        hsa_cfg_raw = e.hsa_config or "{}"
        if exam_mode == "hsa":
            hsa_cfg = normalize_hsa_config(hsa_cfg_raw)
            hsa_cfg_raw = json.dumps(hsa_cfg, ensure_ascii=False)
            duration_min = _compute_hsa_exam_duration(hsa_cfg, exam_category, 195)
        else:
            duration_min = e.duration_minutes or 60

        cursor.execute("""
            INSERT INTO exams (title, pdf_url, content, question_mathml, open_time, due_date, duration_minutes, mc_count, tf_count, sa_count, answer_key,
                               mc_score_per_q, tf_score_1, tf_score_2, tf_score_3, tf_score_4, sa_score_per_q, question_titles, exam_mode, exam_category, hsa_config)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id
        """, (
            e.title, e.pdf_url or "", e.content or "", e.question_mathml or "", e.open_time or "", e.due_date or "", duration_min, mc_c, tf_c, sa_c, cleaned_key,
            e.mc_score_per_q or 0.25, e.tf_score_1 or 0.10, e.tf_score_2 or 0.25,
            e.tf_score_3 or 0.50, e.tf_score_4 or 1.00, e.sa_score_per_q or 0.50, cleaned_titles, exam_mode, exam_category, hsa_cfg_raw
        ))
        new_id = cursor.fetchone()["id"]
        if exam_mode == "hsa":
            sync_hsa_question_slots(cursor, new_id, hsa_cfg)
        else:
            sync_standard_question_items(cursor, "exam", new_id, cleaned_key, mc_c, tf_c, sa_c)
        conn.commit()
    return {"message": "Đã tạo đề kiểm tra thành công", "id": new_id}

@app.put("/api/exams/{exam_id}")
def update_exam(exam_id: int, e: ExamCreate, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        exam_mode = "hsa" if e.exam_mode == "hsa" else "standard"
        exam_category = normalize_exam_category(e.exam_category)
        mc_c = e.mc_count or 0
        tf_c = e.tf_count or 0
        sa_c = e.sa_count or 0
        cleaned_key = sanitize_and_clean_answer_key(e.answer_key or "{}", mc_c, tf_c, sa_c)
        cleaned_titles = sanitize_question_titles(e.question_titles or "{}", mc_c, tf_c, sa_c)
        hsa_cfg_raw = e.hsa_config or "{}"
        if exam_mode == "hsa":
            hsa_cfg = normalize_hsa_config(hsa_cfg_raw)
            hsa_cfg_raw = json.dumps(hsa_cfg, ensure_ascii=False)
            duration_min = _compute_hsa_exam_duration(hsa_cfg, exam_category, 195)
        else:
            duration_min = e.duration_minutes or 60

        cursor.execute("""
            UPDATE exams
            SET title = %s, pdf_url = %s, content = %s, question_mathml = %s, open_time = %s, due_date = %s, duration_minutes = %s,
                mc_count = %s, tf_count = %s, sa_count = %s, answer_key = %s,
                mc_score_per_q = %s, tf_score_1 = %s, tf_score_2 = %s, tf_score_3 = %s, tf_score_4 = %s, sa_score_per_q = %s, question_titles = %s,
                exam_mode = %s, exam_category = %s, hsa_config = %s
            WHERE id = %s
        """, (
            e.title, e.pdf_url or "", e.content or "", e.question_mathml or "", e.open_time or "", e.due_date or "", duration_min, mc_c, tf_c, sa_c, cleaned_key,
            e.mc_score_per_q or 0.25, e.tf_score_1 or 0.10, e.tf_score_2 or 0.25,
            e.tf_score_3 or 0.50, e.tf_score_4 or 1.00, e.sa_score_per_q or 0.50, cleaned_titles,
            exam_mode, exam_category, hsa_cfg_raw,
            exam_id
        ))

        if exam_mode == "hsa":
            sync_hsa_question_slots(cursor, exam_id, hsa_cfg)
        else:
            sync_standard_question_items(cursor, "exam", exam_id, cleaned_key, mc_c, tf_c, sa_c)
            cursor.execute("SELECT id, answer_text FROM exam_submissions WHERE exam_id = %s AND COALESCE(exam_mode, 'standard') = 'standard'", (exam_id,))
            subs = cursor.fetchall()
            for sub in subs:
                raw_score, max_score, score_10 = calculate_submission_score_details(
                    cleaned_key, sub["answer_text"],
                    mc_count=mc_c, tf_count=tf_c, sa_count=sa_c,
                    mc_score_per_q=e.mc_score_per_q or 0.25,
                    tf_score_1=e.tf_score_1 or 0.10,
                    tf_score_2=e.tf_score_2 or 0.25,
                    tf_score_3=e.tf_score_3 or 0.50,
                    tf_score_4=e.tf_score_4 or 1.00,
                    sa_score_per_q=e.sa_score_per_q or 0.50
                )
                cursor.execute("UPDATE exam_submissions SET raw_score = %s, max_score = %s, score = %s WHERE id = %s",
                               (raw_score, max_score, score_10, sub["id"]))

        conn.commit()
    return {"message": "Đã cập nhật đề thi và chấm lại điểm!"}

@app.delete("/api/exams/{exam_id}")
def delete_exam(exam_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("DELETE FROM question_items WHERE owner_type = 'exam' AND owner_id = %s", (exam_id,))
        cursor.execute("DELETE FROM exam_sessions WHERE exam_id = %s", (exam_id,))
        cursor.execute("DELETE FROM exam_submissions WHERE exam_id = %s", (exam_id,))
        cursor.execute("DELETE FROM exams WHERE id = %s", (exam_id,))
        conn.commit()
    return {"message": "Đã xóa đề thi"}

@app.get("/api/exam_submissions")
def get_exam_submissions(exam_id: Optional[int] = None, user: dict = Depends(get_current_user)):
    cols = "id, exam_id, user_id, student_id, student_code, student_name, raw_score, max_score, score, correct_count, total_questions, answered_count, wrong_questions, is_late, attempts, time_taken, exam_mode, hsa_mode, selected_sciences, section_scores, created_at"
    with db() as (conn, cursor):
        if user["role"] == "teacher":
            if exam_id:
                cursor.execute(f"SELECT {cols} FROM exam_submissions WHERE exam_id = %s ORDER BY score DESC, id DESC", (exam_id,))
            else:
                cursor.execute(f"SELECT {cols} FROM exam_submissions ORDER BY id DESC")
        else:
            if exam_id:
                cursor.execute(f"SELECT {cols} FROM exam_submissions WHERE exam_id = %s AND user_id = %s ORDER BY score DESC, id DESC", (exam_id, user["id"]))
            else:
                cursor.execute(f"SELECT {cols} FROM exam_submissions WHERE user_id = %s ORDER BY id DESC", (user["id"],))
        rows = cursor.fetchall()
    
    res = []
    for r in rows:
        item = dict(r)
        item["raw_score"] = float(item["raw_score"]) if item.get("raw_score") is not None else 0.0
        item["max_score"] = float(item["max_score"]) if item.get("max_score") is not None else 0.0
        item["score"] = float(item["score"]) if item.get("score") is not None else 0.0
        item["time_taken"] = int(item["time_taken"]) if item.get("time_taken") is not None else 0
        item["is_late"] = bool(item.get("is_late"))
        item["attempts"] = int(item["attempts"] or 1)
        res.append(item)
    return res

@app.get("/api/exam_submissions/{submission_id}/detail")
def get_exam_submission_detail(submission_id: int, user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        cursor.execute("""
            SELECT s.*, e.answer_key, e.question_titles, e.mc_count, e.tf_count, e.sa_count, e.title as exam_title,
                   e.exam_mode as ex_mode, e.hsa_config,
                   e.mc_score_per_q, e.tf_score_1, e.tf_score_2, e.tf_score_3, e.tf_score_4, e.sa_score_per_q
            FROM exam_submissions s
            JOIN exams e ON s.exam_id = e.id
            WHERE s.id = %s
        """, (submission_id,))
        sub = cursor.fetchone()
        q_items = []
        if sub:
            cursor.execute("""
                SELECT subject, q_number, q_type, cluster_label, correct_answer, explanation, updated_at
                FROM question_items WHERE owner_type = 'exam' AND owner_id = %s
                ORDER BY subject, q_number
            """, (sub["exam_id"],))
            q_items = [dict(x) for x in cursor.fetchall()]
    if not sub:
        raise HTTPException(status_code=404, detail="Bài nộp không tồn tại!")
    if user["role"] != "teacher" and sub.get("user_id") != user["id"]:
        raise HTTPException(status_code=403, detail="Bạn không có quyền xem bài làm này")

    result = dict(sub)
    result["raw_score"] = float(result["raw_score"]) if result.get("raw_score") is not None else 0.0
    result["max_score"] = float(result["max_score"]) if result.get("max_score") is not None else 0.0
    result["score"] = float(result["score"]) if result.get("score") is not None else 0.0
    for k in ["mc_score_per_q", "tf_score_1", "tf_score_2", "tf_score_3", "tf_score_4", "sa_score_per_q"]:
        if result.get(k) is not None:
            result[k] = float(result[k])

    is_hsa = (result.get("ex_mode") == "hsa") or (result.get("exam_mode") == "hsa")
    result["exam_mode"] = "hsa" if is_hsa else "standard"
    result["can_view_answers"] = True

    if is_hsa:
        hsa_cfg = normalize_hsa_config(result.get("hsa_config") or "{}")
        selected_sci = []
        try:
            selected_sci = json.loads(result.get("selected_sciences") or "[]")
        except Exception:
            selected_sci = []
        sec_scores = {}
        try:
            sec_scores = json.loads(result.get("section_scores") or "{}")
        except Exception:
            sec_scores = {}
        ans_map = {}
        try:
            ans_map = json.loads(result.get("answer_text") or "{}")
        except Exception:
            ans_map = {}
        hsa_mode = result.get("hsa_mode") or "full"
        hsa_breakdown = build_hsa_breakdown(hsa_cfg, q_items, ans_map, hsa_mode, selected_sci)
        result["hsa_mode"] = hsa_mode
        result["selected_sciences"] = selected_sci
        result["section_scores"] = sec_scores
        result["hsa_breakdown"] = hsa_breakdown
        result["breakdown"] = {"mc": [], "tf": [], "sa": []}
        return result

    breakdown = build_detailed_breakdown(
        sub["answer_key"],
        sub["answer_text"],
        sub["mc_count"] or 0,
        sub["tf_count"] or 0,
        sub["sa_count"] or 0,
        mc_score_per_q=float(sub.get("mc_score_per_q") or 0.25),
        tf_score_1=float(sub.get("tf_score_1") or 0.10),
        tf_score_2=float(sub.get("tf_score_2") or 0.25),
        tf_score_3=float(sub.get("tf_score_3") or 0.50),
        tf_score_4=float(sub.get("tf_score_4") or 1.00),
        sa_score_per_q=float(sub.get("sa_score_per_q") or 0.50),
        question_titles_raw=sub.get("question_titles") or "{}"
    )
    exp_map = {(qi["q_type"], int(qi["q_number"])): (qi.get("explanation") or "") for qi in q_items}
    for idx, q in enumerate(breakdown["mc"], start=1):
        q["q_number"] = idx
        q["explanation"] = exp_map.get(("mc", idx), "")
    for idx, q in enumerate(breakdown["sa"], start=1):
        q["q_number"] = idx
        q["explanation"] = exp_map.get(("sa", idx), "")
    result["breakdown"] = breakdown
    return result

@app.get("/api/exams/{exam_id}/statistics")
def get_exam_statistics(exam_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("SELECT * FROM exams WHERE id = %s", (exam_id,))
        item = cursor.fetchone()
        if not item:
            raise HTTPException(status_code=404, detail="Đề thi không tồn tại!")
        cursor.execute("SELECT * FROM exam_submissions WHERE exam_id = %s ORDER BY id DESC", (exam_id,))
        subs = cursor.fetchall()
    return compute_item_statistics(dict(item), [dict(s) for s in subs])

@app.delete("/api/exam_submissions/{submission_id}")
def delete_exam_submission(submission_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("DELETE FROM exam_submissions WHERE id = %s", (submission_id,))
        conn.commit()
    return {"message": "Đã xóa bài nộp đề kiểm tra"}

class ExamSubmissionCreate(BaseModel):
    exam_id: int
    student_name: Optional[str] = ""  # Bỏ qua, luôn lấy từ user hiện tại
    answer_text: str
    time_taken: Optional[int] = 0

@app.post("/api/exam_submissions")
def create_exam_submission(s: ExamSubmissionCreate, user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        cursor.execute("SELECT * FROM exams WHERE id = %s", (s.exam_id,))
        ex = cursor.fetchone()
        if not ex:
            raise HTTPException(status_code=404, detail="Đề thi không tồn tại!")

        # Chặn nộp trước giờ mở đề (phần C)
        open_dt = parse_vn_local(ex.get("open_time"))
        if open_dt and now_vn() < open_dt:
            raise HTTPException(status_code=403, detail="Đề chưa mở")

        raw_score, max_score, score_10 = calculate_submission_score_details(
            ex.get("answer_key", "{}"),
            s.answer_text,
            mc_count=ex.get("mc_count", 0),
            tf_count=ex.get("tf_count", 0),
            sa_count=ex.get("sa_count", 0),
            mc_score_per_q=ex.get("mc_score_per_q", 0.25),
            tf_score_1=ex.get("tf_score_1", 0.10),
            tf_score_2=ex.get("tf_score_2", 0.25),
            tf_score_3=ex.get("tf_score_3", 0.50),
            tf_score_4=ex.get("tf_score_4", 1.00),
            sa_score_per_q=ex.get("sa_score_per_q", 0.50)
        )
        meta = compute_submission_meta(dict(ex), s.answer_text)
        wrong_json = json.dumps(meta["wrong_questions"], ensure_ascii=False)
        st_id = user.get("student_id")
        st_code = _get_student_code(cursor, st_id)
        late = is_late_submission(ex.get("due_date"))
        time_taken = max(0, int(s.time_taken or 0))

        # Upsert theo (exam_id, user_id); nếu bài cũ chưa có user_id thì fallback theo tên
        cursor.execute("SELECT id, COALESCE(attempts, 1) AS attempts FROM exam_submissions WHERE exam_id = %s AND user_id = %s",
                       (s.exam_id, user["id"]))
        existing = cursor.fetchone()
        if not existing:
            cursor.execute("""
                SELECT id, COALESCE(attempts, 1) AS attempts FROM exam_submissions
                WHERE exam_id = %s AND user_id IS NULL AND lower(trim(student_name)) = lower(trim(%s))
            """, (s.exam_id, user["full_name"]))
            existing = cursor.fetchone()

        if existing:
            attempts = int(existing["attempts"] or 1) + 1
            sub_id = existing["id"]
            cursor.execute("""
                UPDATE exam_submissions
                SET user_id=%s, student_id=%s, student_code=%s, student_name=%s, answer_text=%s,
                    raw_score=%s, max_score=%s, score=%s,
                    correct_count=%s, total_questions=%s, answered_count=%s, wrong_questions=%s,
                    is_late=%s, attempts=%s, time_taken=%s, created_at=now()
                WHERE id=%s
            """, (user["id"], st_id, st_code, user["full_name"], s.answer_text,
                  raw_score, max_score, score_10,
                  meta["correct_count"], meta["total_questions"], meta["answered_count"], wrong_json,
                  late, attempts, time_taken, sub_id))
        else:
            attempts = 1
            cursor.execute("""
                INSERT INTO exam_submissions (exam_id, user_id, student_id, student_code, student_name, answer_text,
                                              raw_score, max_score, score, correct_count, total_questions, answered_count,
                                              wrong_questions, is_late, attempts, time_taken, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, now())
                RETURNING id
            """, (s.exam_id, user["id"], st_id, st_code, user["full_name"], s.answer_text,
                  raw_score, max_score, score_10,
                  meta["correct_count"], meta["total_questions"], meta["answered_count"],
                  wrong_json, late, attempts, time_taken))
            sub_id = cursor.fetchone()["id"]

        conn.commit()
    return {
        "message": "Nộp bài kiểm tra thành công!",
        "submission_id": sub_id,
        "raw_score": raw_score,
        "max_score": max_score,
        "score": score_10,
        "correct_count": meta["correct_count"],
        "total_questions": meta["total_questions"],
        "answered_count": meta["answered_count"],
        "wrong_questions": meta["wrong_questions"],
        "is_late": late,
        "attempts": attempts,
        "time_taken": time_taken,
        "student_id": st_id,
        "student_code": st_code,
    }

def regrade_item(cursor, item_type: str, item_id: int) -> int:
    """Chấm lại toàn bộ bài nộp của một bài tập hoặc đề kiểm tra."""
    item_tbl = "exams" if item_type == "exam" else "assignments"
    sub_tbl = "exam_submissions" if item_type == "exam" else "submissions"
    fk_col = "exam_id" if item_type == "exam" else "assignment_id"
    cursor.execute(f"SELECT * FROM {item_tbl} WHERE id = %s", (item_id,))
    item = cursor.fetchone()
    if not item:
        raise HTTPException(status_code=404, detail="Không tìm thấy bài tập/đề kiểm tra")
    item_dict = dict(item)
    if item_type == "exam" and item_dict.get("exam_mode") == "hsa":
        return regrade_hsa_exam(cursor, item_id, item_dict)
    cursor.execute(f"SELECT id, answer_text FROM {sub_tbl} WHERE {fk_col} = %s", (item_id,))
    subs = cursor.fetchall()
    for sub in subs:
        raw_score, max_score, score_10 = calculate_submission_score_details(
            item_dict.get("answer_key", "{}"),
            sub["answer_text"],
            mc_count=item_dict.get("mc_count", 0),
            tf_count=item_dict.get("tf_count", 0),
            sa_count=item_dict.get("sa_count", 0),
            mc_score_per_q=float(item_dict.get("mc_score_per_q") or 0.25),
            tf_score_1=float(item_dict.get("tf_score_1") or 0.10),
            tf_score_2=float(item_dict.get("tf_score_2") or 0.25),
            tf_score_3=float(item_dict.get("tf_score_3") or 0.50),
            tf_score_4=float(item_dict.get("tf_score_4") or 1.00),
            sa_score_per_q=float(item_dict.get("sa_score_per_q") or 0.50),
        )
        meta = compute_submission_meta(item_dict, sub["answer_text"])
        cursor.execute(f"""
            UPDATE {sub_tbl}
            SET raw_score = %s, max_score = %s, score = %s,
                correct_count = %s, total_questions = %s, answered_count = %s, wrong_questions = %s
            WHERE id = %s
        """, (raw_score, max_score, score_10, meta["correct_count"], meta["total_questions"], meta["answered_count"], json.dumps(meta["wrong_questions"], ensure_ascii=False), sub["id"]))
    return len(subs)

@app.post("/api/assignments/{assignment_id}/regrade")
def regrade_assignment_endpoint(assignment_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        count = regrade_item(cursor, "assignment", assignment_id)
        conn.commit()
    return {"message": f"Đã chấm lại {count} bài nộp", "count": count}

@app.post("/api/exams/{exam_id}/regrade")
def regrade_exam_endpoint(exam_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        count = regrade_item(cursor, "exam", exam_id)
        conn.commit()
    return {"message": f"Đã chấm lại {count} bài kiểm tra", "count": count}

# --- CÀI ĐẶT & HỌC PHÍ ---
def _get_settings_dict(cursor) -> Dict[str, str]:
    cursor.execute("SELECT key, value FROM app_settings")
    return {r["key"]: (r["value"] if r["value"] is not None else "") for r in cursor.fetchall()}

def _month_status(sessions: int, amount_due: int, paid: int) -> str:
    if sessions == 0 and amount_due == 0 and paid == 0:
        return "Không phát sinh"
    if paid >= amount_due:
        return "Đã đóng"
    if paid > 0:
        return "Đóng một phần"
    return "Chưa đóng"

def _compute_student_tuition(cursor, student_id: int, target_month: Optional[str] = None) -> dict:
    settings = _get_settings_dict(cursor)
    default_fee = int(settings.get("default_fee_per_session") or 0)
    cursor.execute("SELECT fee_per_session FROM students WHERE id = %s", (student_id,))
    st_row = cursor.fetchone()
    st_fee = int(st_row["fee_per_session"]) if st_row and st_row.get("fee_per_session") is not None else default_fee

    cursor.execute("""
        SELECT SUBSTRING(date, 1, 7) AS m, COUNT(*) AS sessions
        FROM attendance
        WHERE student_id = %s AND status = 'Có mặt' AND LENGTH(date) >= 7
        GROUP BY SUBSTRING(date, 1, 7)
    """, (student_id,))
    sessions_by_m = {r["m"]: int(r["sessions"]) for r in cursor.fetchall()}

    cursor.execute("SELECT month, sessions, fee_per_session, amount_due, frozen FROM tuition_months WHERE student_id = %s", (student_id,))
    frozen_map = {r["month"]: dict(r) for r in cursor.fetchall()}

    cursor.execute("SELECT id, month, amount, paid_at, method, note, created_by FROM tuition_payments WHERE student_id = %s ORDER BY paid_at DESC, id DESC", (student_id,))
    payments = [dict(r) for r in cursor.fetchall()]
    paid_by_m: Dict[str, int] = {}
    for p in payments:
        m = str(p["month"]).strip()
        paid_by_m[m] = paid_by_m.get(m, 0) + int(p["amount"] or 0)

    cursor.execute("SELECT id, month, sent_at, message FROM tuition_reminders WHERE student_id = %s ORDER BY sent_at DESC, id DESC", (student_id,))
    reminders = [dict(r) for r in cursor.fetchall()]

    all_months = set(sessions_by_m.keys()) | set(frozen_map.keys()) | set(paid_by_m.keys())
    if target_month:
        all_months.add(target_month)
    cur_month = now_vn().strftime("%Y-%m")
    months_out = []
    total_debt = 0
    for m in sorted(all_months):
        fm = frozen_map.get(m)
        paid = paid_by_m.get(m, 0)
        if fm and fm.get("frozen"):
            sessions = int(fm["sessions"])
            fee = int(fm["fee_per_session"])
            amount_due = int(fm["amount_due"])
            is_frozen = True
        else:
            sessions = sessions_by_m.get(m, 0)
            fee = st_fee
            amount_due = sessions * fee
            is_frozen = False
        remaining = amount_due - paid
        total_debt += remaining
        months_out.append({
            "month": m,
            "sessions": sessions,
            "fee_per_session": fee,
            "amount_due": amount_due,
            "paid": paid,
            "remaining": remaining,
            "status": _month_status(sessions, amount_due, paid),
            "frozen": is_frozen,
            "is_estimated": (not is_frozen and m == cur_month and paid < amount_due),
        })
    months_out.sort(key=lambda x: x["month"], reverse=True)
    return {
        "months": months_out,
        "payments": payments,
        "reminders": reminders,
        "total_debt": max(0, total_debt),
        "balance": total_debt,
    }

@app.get("/api/settings")
def get_settings(user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        data = _get_settings_dict(cursor)
    if user["role"] != "teacher":
        return {
            "bank_id": data.get("bank_id", "TPB"),
            "bank_bin": data.get("bank_bin", "970423"),
            "account_no": data.get("account_no", ""),
            "account_name": data.get("account_name", ""),
            "memo_template": data.get("memo_template", "CK HP HSA T{thang}"),
            "show_tuition_to_students": data.get("show_tuition_to_students", "true"),
        }
    return data

@app.put("/api/settings")
def update_settings(payload: Dict[str, Any], teacher: dict = Depends(require_teacher)):
    allowed = {
        "default_fee_per_session", "bank_id", "bank_bin", "account_no",
        "account_name", "memo_template", "reminder_template", "show_tuition_to_students"
    }
    with db() as (conn, cursor):
        for k, v in payload.items():
            if k in allowed:
                cursor.execute("""
                    INSERT INTO app_settings (key, value) VALUES (%s, %s)
                    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
                """, (k, str(v) if v is not None else ""))
        conn.commit()
    return {"message": "Đã lưu cài đặt học phí"}

@app.get("/api/tuition")
def get_tuition_by_month(month: Optional[str] = None, teacher: dict = Depends(require_teacher)):
    m_key = (month or now_vn().strftime("%Y-%m")).strip()
    with db() as (conn, cursor):
        cursor.execute("SELECT * FROM students WHERE COALESCE(status, 'Active') = 'Active' ORDER BY student_code ASC")
        students = [dict(r) for r in cursor.fetchall()]
        settings = _get_settings_dict(cursor)
        default_fee = int(settings.get("default_fee_per_session") or 0)
        rows = []
        tot_due = 0
        tot_paid = 0
        tot_debt = 0
        unpaid_cnt = 0
        for s in students:
            info = _compute_student_tuition(cursor, s["id"], target_month=m_key)
            cur = next((x for x in info["months"] if x["month"] == m_key), {
                "month": m_key, "sessions": 0, "fee_per_session": s.get("fee_per_session") if s.get("fee_per_session") is not None else default_fee,
                "amount_due": 0, "paid": 0, "remaining": 0, "status": "Không phát sinh", "frozen": False, "is_estimated": False
            })
            old_debt = sum(x["remaining"] for x in info["months"] if x["month"] < m_key)
            m_reminders = [r for r in info["reminders"] if str(r["month"]).strip() == m_key]
            last_rem = m_reminders[0]["sent_at"].isoformat() if (m_reminders and hasattr(m_reminders[0]["sent_at"], "isoformat")) else (str(m_reminders[0]["sent_at"]) if m_reminders else None)
            tot_due += cur["amount_due"]
            tot_paid += cur["paid"]
            if cur["remaining"] > 0:
                tot_debt += cur["remaining"]
                unpaid_cnt += 1
            rows.append({
                "student_id": s["id"],
                "student_code": s["student_code"],
                "full_name": s["full_name"],
                "custom_fee_per_session": s.get("fee_per_session"),
                **cur,
                "old_debt": max(0, old_debt),
                "reminder_count": len(m_reminders),
                "last_reminder_at": last_rem,
            })
    return {
        "month": m_key,
        "summary": {"total_due": tot_due, "total_paid": tot_paid, "total_remaining": tot_debt, "unpaid_count": unpaid_cnt},
        "rows": rows,
    }

class TuitionPaymentCreate(BaseModel):
    student_id: int
    month: str
    amount: int
    paid_at: Optional[str] = None
    method: Optional[str] = "Chuyển khoản"
    note: Optional[str] = ""

@app.post("/api/tuition/payments")
def create_tuition_payment(p: TuitionPaymentCreate, teacher: dict = Depends(require_teacher)):
    if p.amount <= 0:
        raise HTTPException(status_code=400, detail="Số tiền đóng phải lớn hơn 0")
    m_key = p.month.strip()[:7]
    paid_dt = parse_vn_local(p.paid_at) if p.paid_at else now_vn()
    with db() as (conn, cursor):
        cursor.execute("""
            INSERT INTO tuition_payments (student_id, month, amount, paid_at, method, note, created_by)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """, (p.student_id, m_key, int(p.amount), paid_dt, p.method or "Chuyển khoản", p.note or "", teacher["id"]))
        # Kiểm tra nếu đã đóng đủ thì chốt tuition_months (frozen = TRUE)
        info = _compute_student_tuition(cursor, p.student_id, target_month=m_key)
        cur = next((x for x in info["months"] if x["month"] == m_key), None)
        if cur and cur["amount_due"] > 0 and cur["paid"] >= cur["amount_due"]:
            cursor.execute("""
                INSERT INTO tuition_months (student_id, month, sessions, fee_per_session, amount_due, frozen)
                VALUES (%s, %s, %s, %s, %s, TRUE)
                ON CONFLICT (student_id, month) DO UPDATE
                SET sessions = EXCLUDED.sessions, fee_per_session = EXCLUDED.fee_per_session, amount_due = EXCLUDED.amount_due, frozen = TRUE
            """, (p.student_id, m_key, cur["sessions"], cur["fee_per_session"], cur["amount_due"]))
        conn.commit()
    return {"message": "Đã ghi nhận đóng học phí"}

@app.delete("/api/tuition/payments/{payment_id}")
def delete_tuition_payment(payment_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("SELECT student_id, month FROM tuition_payments WHERE id = %s", (payment_id,))
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Không tìm thấy khoản đóng")
        cursor.execute("DELETE FROM tuition_payments WHERE id = %s", (payment_id,))
        conn.commit()
    return {"message": "Đã xóa khoản đóng học phí"}

class TuitionRecalcBody(BaseModel):
    student_id: int
    month: str

@app.post("/api/tuition/recalculate")
def recalculate_tuition_month(body: TuitionRecalcBody, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("DELETE FROM tuition_months WHERE student_id = %s AND month = %s", (body.student_id, body.month.strip()[:7]))
        conn.commit()
    return {"message": "Đã mở khóa và tính lại học phí tháng này"}

@app.get("/api/students/{student_id}/tuition")
def get_student_tuition(student_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        return _compute_student_tuition(cursor, student_id)

class TuitionReminderCreate(BaseModel):
    student_id: int
    month: str
    message: str

@app.post("/api/tuition/reminders")
def create_tuition_reminder(r: TuitionReminderCreate, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("INSERT INTO tuition_reminders (student_id, month, message) VALUES (%s, %s, %s)",
                       (r.student_id, r.month.strip()[:7], r.message or ""))
        conn.commit()
    return {"message": "Đã ghi nhận nhắc nợ"}

@app.get("/api/me/tuition")
def get_my_tuition(user: dict = Depends(get_current_user)):
    if not user.get("student_id"):
        return {"months": [], "payments": [], "reminders": [], "total_debt": 0}
    with db() as (conn, cursor):
        settings = _get_settings_dict(cursor)
        if str(settings.get("show_tuition_to_students", "true")).lower() not in ("true", "1", "yes"):
            raise HTTPException(status_code=403, detail="Giáo viên đang tạm ẩn mục học phí")
        return _compute_student_tuition(cursor, user["student_id"])

# --- VIỆC CẦN LÀM (/api/todo) ---
@app.get("/api/todo")
def get_todo(user: dict = Depends(get_current_user)):
    now = now_vn()
    today_iso = now.date().isoformat()
    with db() as (conn, cursor):
        if user["role"] == "student":
            st_id = user.get("student_id")
            uid = user["id"]

            # Bài tập đã nộp của học sinh
            cursor.execute("SELECT assignment_id FROM submissions WHERE user_id = %s OR (%s IS NOT NULL AND student_id = %s)", (uid, st_id, st_id))
            done_hw = {r["assignment_id"] for r in cursor.fetchall()}
            cursor.execute("SELECT * FROM assignments ORDER BY id DESC")
            due_soon = []
            for a in cursor.fetchall():
                if a["id"] in done_hw:
                    continue
                due_dt = parse_vn_local(a.get("due_date"))
                if not due_dt:
                    continue
                diff_h = (due_dt - now).total_seconds() / 3600.0
                if -168 <= diff_h <= 72:
                    due_soon.append({
                        "id": a["id"],
                        "title": a["title"],
                        "due_date": a.get("due_date") or "",
                        "is_overdue": diff_h < 0,
                        "hours_left": round(diff_h, 1),
                    })
            due_soon.sort(key=lambda x: x["hours_left"])

            # Đề kiểm tra sắp mở (7 ngày) và đang mở chưa làm
            cursor.execute("SELECT exam_id FROM exam_submissions WHERE user_id = %s OR (%s IS NOT NULL AND student_id = %s)", (uid, st_id, st_id))
            done_ex = {r["exam_id"] for r in cursor.fetchall()}
            cursor.execute("SELECT * FROM exams ORDER BY id DESC")
            todo_exams = []
            for ex in cursor.fetchall():
                if ex["id"] in done_ex:
                    continue
                open_dt = parse_vn_local(ex.get("open_time"))
                due_dt = parse_vn_local(ex.get("due_date"))
                if open_dt and open_dt > now:
                    if (open_dt - now).total_seconds() <= 7 * 86400:
                        todo_exams.append({
                            "id": ex["id"],
                            "title": ex["title"],
                            "status": "upcoming",
                            "open_time": ex.get("open_time") or "",
                            "due_date": ex.get("due_date") or "",
                        })
                else:
                    if not due_dt or (due_dt - now).total_seconds() >= -7 * 86400:
                        todo_exams.append({
                            "id": ex["id"],
                            "title": ex["title"],
                            "status": "open",
                            "open_time": ex.get("open_time") or "",
                            "due_date": ex.get("due_date") or "",
                        })

            # Buổi học gần nhất
            cursor.execute("SELECT * FROM lessons ORDER BY id DESC")
            lessons = [dict(r) for r in cursor.fetchall()]
            dated = [l for l in lessons if (l.get("lesson_date") or "") and l.get("lesson_date") <= today_iso]
            last_l = max(dated, key=lambda x: (x.get("lesson_date") or "", x["id"])) if dated else (lessons[0] if lessons else None)
            last_lesson = None
            if last_l:
                docs = []
                try:
                    docs = json.loads(last_l.get("documents_json") or "[]")
                except Exception:
                    docs = []
                last_lesson = {
                    "id": last_l["id"],
                    "title": last_l["title"],
                    "lesson_date": last_l.get("lesson_date") or "",
                    "has_lesson_video": bool(last_l.get("lesson_video_id") or last_l.get("lesson_video_url")),
                    "has_exercise_video": bool(last_l.get("exercise_video_id") or last_l.get("exercise_video_url")),
                    "has_docs": bool((isinstance(docs, list) and any(d.get("url") for d in docs if isinstance(d, dict))) or last_l.get("document_url")),
                }

            # Kết quả gần nhất
            last_result = None
            cursor.execute("""
                SELECT s.id, 'assignment' AS type, a.title, s.raw_score, s.max_score, s.score, s.created_at
                FROM submissions s JOIN assignments a ON a.id = s.assignment_id
                WHERE s.user_id = %s OR (%s IS NOT NULL AND s.student_id = %s)
                ORDER BY s.created_at DESC LIMIT 1
            """, (uid, st_id, st_id))
            r_hw = cursor.fetchone()
            cursor.execute("""
                SELECT s.id, 'exam' AS type, e.title, s.raw_score, s.max_score, s.score, s.created_at
                FROM exam_submissions s JOIN exams e ON e.id = s.exam_id
                WHERE s.user_id = %s OR (%s IS NOT NULL AND s.student_id = %s)
                ORDER BY s.created_at DESC LIMIT 1
            """, (uid, st_id, st_id))
            r_ex = cursor.fetchone()
            candidates = [dict(r) for r in (r_hw, r_ex) if r]
            if candidates:
                candidates.sort(key=lambda x: str(x.get("created_at") or ""), reverse=True)
                best = candidates[0]
                last_result = {
                    "submission_id": best["id"],
                    "type": best["type"],
                    "title": best["title"],
                    "raw_score": float(best["raw_score"] or 0),
                    "max_score": float(best["max_score"] or 0),
                    "score": float(best["score"] or 0),
                    "submitted_at": best["created_at"].isoformat() if hasattr(best.get("created_at"), "isoformat") else str(best.get("created_at") or ""),
                }

            # Tóm tắt học phí (nếu giáo viên cho xem)
            tuition = None
            if st_id and "_compute_student_tuition" in globals() and "_get_settings_dict" in globals():
                st_cfg = globals()["_get_settings_dict"](cursor)
                if str(st_cfg.get("show_tuition_to_students", "true")).lower() in ("true", "1", "yes"):
                    t_info = globals()["_compute_student_tuition"](cursor, st_id)
                    if t_info.get("total_debt", 0) > 0:
                        tuition = {"total_debt": t_info["total_debt"]}

            return {
                "role": "student",
                "due_soon": due_soon,
                "exams": todo_exams,
                "last_lesson": last_lesson,
                "last_result": last_result,
                "tuition": tuition,
                "server_time": now.isoformat(),
            }

        # --- GIÁO VIÊN ---
        cursor.execute("SELECT id, student_code, full_name FROM students WHERE COALESCE(status, 'Active') = 'Active' ORDER BY student_code ASC")
        active_students = [dict(r) for r in cursor.fetchall()]
        cursor.execute("SELECT student_id FROM users WHERE student_id IS NOT NULL AND COALESCE(status, 'active') = 'active'")
        linked_st_ids = {r["student_id"] for r in cursor.fetchall()}

        not_submitted = []
        top_wrong = []
        week_ago = now - timedelta(days=7)

        for item_type, item_tbl, sub_tbl, fk_col in (
            ("assignment", "assignments", "submissions", "assignment_id"),
            ("exam", "exams", "exam_submissions", "exam_id"),
        ):
            cursor.execute(f"SELECT * FROM {item_tbl} ORDER BY id DESC")
            all_items = [dict(r) for r in cursor.fetchall()]
            no_due_taken = 0
            selected_items = []
            for it in all_items:
                due_dt = parse_vn_local(it.get("due_date"))
                if due_dt:
                    diff_days = (due_dt - now).total_seconds() / 86400.0
                    if -7 <= diff_days <= 7:
                        selected_items.append(it)
                elif no_due_taken < 3:
                    selected_items.append(it)
                    no_due_taken += 1

            for it in selected_items:
                cursor.execute(f"SELECT student_id FROM {sub_tbl} WHERE {fk_col} = %s AND student_id IS NOT NULL", (it["id"],))
                submitted_ids = {r["student_id"] for r in cursor.fetchall()}
                missing_with_acc = []
                missing_no_acc = []
                for st in active_students:
                    if st["id"] in submitted_ids:
                        continue
                    if st["id"] in linked_st_ids:
                        missing_with_acc.append(st)
                    else:
                        missing_no_acc.append(st)
                if missing_with_acc or missing_no_acc or len(active_students) > 0:
                    not_submitted.append({
                        "type": item_type,
                        "item_id": it["id"],
                        "title": it["title"],
                        "due_date": it.get("due_date") or "",
                        "submitted_count": len([st for st in active_students if st["id"] in submitted_ids]),
                        "total_active": len(active_students),
                        "missing_with_account": missing_with_acc,
                        "missing_no_account": missing_no_acc,
                    })

            # Top câu sai 7 ngày gần nhất
            for it in all_items:
                cursor.execute(f"SELECT * FROM {sub_tbl} WHERE {fk_col} = %s AND created_at >= %s", (it["id"], week_ago))
                recent_subs = [dict(r) for r in cursor.fetchall()]
                if len(recent_subs) >= 3:
                    st_data = compute_item_statistics(it, recent_subs)
                    for q in st_data.get("frequently_missed", []):
                        top_wrong.append({
                            "type": item_type,
                            "item_id": it["id"],
                            "item_title": it["title"],
                            "label": q.get("question_label") or "",
                            "percentage": float(q.get("percentage") or 0),
                            "correct_answer": q.get("correct_answer") or "",
                        })

        top_wrong.sort(key=lambda x: x["percentage"])
        top_wrong = top_wrong[:5]

        cursor.execute("SELECT COUNT(*) AS cnt FROM users WHERE status = 'pending'")
        pending_accounts = int(cursor.fetchone()["cnt"])
        cursor.execute("SELECT COUNT(*) AS cnt FROM users WHERE role = 'student' AND status = 'active' AND student_id IS NULL")
        unlinked_accounts = int(cursor.fetchone()["cnt"])
        cursor.execute("SELECT COUNT(*) AS cnt FROM submissions WHERE student_id IS NULL")
        un_hw = int(cursor.fetchone()["cnt"])
        cursor.execute("SELECT COUNT(*) AS cnt FROM exam_submissions WHERE student_id IS NULL")
        un_ex = int(cursor.fetchone()["cnt"])

        tuition_summary = {"debt_count": 0, "total_debt": 0}
        if "_compute_student_tuition" in globals():
            d_cnt = 0
            t_debt = 0
            for st in active_students:
                d_val = globals()["_compute_student_tuition"](cursor, st["id"]).get("total_debt", 0)
                if d_val > 0:
                    d_cnt += 1
                    t_debt += d_val
            tuition_summary = {"debt_count": d_cnt, "total_debt": t_debt}

        return {
            "role": "teacher",
            "not_submitted": not_submitted,
            "top_wrong": top_wrong,
            "pending_accounts": pending_accounts,
            "unlinked_accounts": unlinked_accounts,
            "unassigned_submissions": un_hw + un_ex,
            "tuition_summary": tuition_summary,
            "server_time": now.isoformat(),
        }

# --- THỐNG KÊ TỔNG QUAN HỆ THỐNG ---
@app.get("/api/dashboard/rankings")
def get_dashboard_rankings(user: dict = Depends(get_current_user)):
    """Top 5 BTVN, bài kiểm tra, và lượt truy cập (loại bỏ tài khoản giáo viên)."""
    with db() as (conn, cursor):
        cursor.execute("""
            SELECT COALESCE(u.full_name, s.student_name) AS name,
                   ROUND(AVG(s.score)::numeric, 2) AS avg
            FROM submissions s
            LEFT JOIN users u ON s.user_id = u.id
            WHERE (u.role IS NULL OR u.role != 'teacher')
            GROUP BY COALESCE(u.id, -1), COALESCE(u.full_name, s.student_name)
            ORDER BY avg DESC
            LIMIT 5
        """)
        hw = [{"name": r["name"], "avg": float(r["avg"])} for r in cursor.fetchall()]

        cursor.execute("""
            SELECT COALESCE(u.full_name, s.student_name) AS name,
                   ROUND(AVG(s.score)::numeric, 2) AS avg
            FROM exam_submissions s
            LEFT JOIN users u ON s.user_id = u.id
            WHERE (u.role IS NULL OR u.role != 'teacher')
            GROUP BY COALESCE(u.id, -1), COALESCE(u.full_name, s.student_name)
            ORDER BY avg DESC
            LIMIT 5
        """)
        exam = [{"name": r["name"], "avg": float(r["avg"])} for r in cursor.fetchall()]

        cursor.execute("""
            SELECT full_name, COALESCE(visit_count, 0) AS visit_count
            FROM users
            WHERE role != 'teacher' AND COALESCE(status, 'active') = 'active'
            ORDER BY visit_count DESC
            LIMIT 5
        """)
        visits = [{"full_name": r["full_name"], "visit_count": int(r["visit_count"])} for r in cursor.fetchall()]

    return {"hw": hw, "exam": exam, "visits": visits}

@app.get("/api/dashboard/stats")
def get_dashboard_stats(teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        cursor.execute("SELECT COUNT(*) as cnt FROM students")
        total_students = cursor.fetchone()["cnt"]
        
        cursor.execute("SELECT COUNT(*) as cnt FROM videos")
        total_videos = cursor.fetchone()["cnt"]
        
        cursor.execute("SELECT COUNT(*) as cnt FROM documents")
        total_documents = cursor.fetchone()["cnt"]
        
        cursor.execute("SELECT COUNT(*) as cnt FROM assignments")
        total_assignments = cursor.fetchone()["cnt"]
        
        cursor.execute("SELECT COUNT(*) as cnt FROM exams")
        total_exams = cursor.fetchone()["cnt"]
        
        cursor.execute("SELECT COALESCE(AVG(score), 0) as avg_score, COUNT(*) as total_sub FROM submissions")
        sub_stat = cursor.fetchone()
        avg_hw_score = round(float(sub_stat["avg_score"]), 2)
        total_hw_subs = sub_stat["total_sub"]
        
        cursor.execute("SELECT COALESCE(AVG(score), 0) as avg_score, COUNT(*) as total_sub FROM exam_submissions")
        ex_stat = cursor.fetchone()
        avg_ex_score = round(float(ex_stat["avg_score"]), 2)
        total_ex_subs = ex_stat["total_sub"]
        
        cursor.execute("SELECT COUNT(*) as total, SUM(CASE WHEN status = 'Có mặt' THEN 1 ELSE 0 END) as present FROM attendance")
        att_stat = cursor.fetchone()
        tot_att = att_stat["total"] or 0
        pres_att = att_stat["present"] or 0
        attendance_rate = round((pres_att / tot_att) * 100) if tot_att > 0 else 100
    
    return {
        "total_students": total_students,
        "total_videos": total_videos,
        "total_documents": total_documents,
        "total_assignments": total_assignments,
        "total_exams": total_exams,
        "avg_hw_score": avg_hw_score,
        "total_hw_submissions": total_hw_subs,
        "avg_exam_score": avg_ex_score,
        "total_exam_submissions": total_ex_subs,
        "attendance_rate": attendance_rate
    }


# ═══════════════════════════════════════════════════════════════════════════════
# PHÒNG LUYỆN THI HSA, ĐÁP ÁN & GIẢI THÍCH (.TXT/.TEX), BÀI HỌC LUYỆN TẬP
# ═══════════════════════════════════════════════════════════════════════════════

HSA_SUBJECTS = ("TOAN", "VAN", "LI", "HOA", "SINH", "SU", "DIA", "ANH")
HSA_SCIENCE_SUBJECTS = ("LI", "HOA", "SINH", "SU", "DIA")
HSA_NATURAL_SCIENCE = ("LI", "HOA", "SINH")
HSA_SOCIAL_SCIENCE = ("SU", "DIA")

HSA_SUBJECT_LABELS = {
    "TOAN": "Toán học & xử lí số liệu",
    "VAN": "Văn học - Ngôn ngữ",
    "LI": "Vật lí",
    "HOA": "Hóa học",
    "SINH": "Sinh học",
    "SU": "Lịch sử",
    "DIA": "Địa lí",
    "ANH": "Tiếng Anh",
    "GENERAL": "Chung",
}

HSA_PART_META = {
    "quant": {"label": "Định lượng", "full_label": "Toán học và xử lí số liệu", "duration_minutes": 75, "subjects": ["TOAN"]},
    "qual": {"label": "Định tính", "full_label": "Văn học - Ngôn ngữ", "duration_minutes": 60, "subjects": ["VAN"]},
    "science": {"label": "Khoa học", "full_label": "Khoa học (3 môn tự chọn)", "duration_minutes": 60, "subjects": []},
    "english": {"label": "Tiếng Anh", "full_label": "Tiếng Anh", "duration_minutes": 60, "subjects": ["ANH"]},
}

HSA_SAMPLE_FILE = """// Mỗi câu: @@CAU, @@DAPAN, @@GIAITHICH
@@MON TOAN

@@CAU 1
@@DAPAN B
@@GIAITHICH
Hàm số $y = x^3 - 3x$ có $y' = 3x^2 - 3 = 0 \\Leftrightarrow x = \\pm 1$.
Giá trị cực đại là $y(-1) = 2$.

@@CAU 2
@@DAPAN -3/2
@@GIAITHICH
$$2x + 3 = 0 \\Leftrightarrow x = -\\frac{3}{2}$$

@@MON VAN

@@CAU 1
@@DAPAN A
@@GIAITHICH
Từ viết đúng chính tả là "chẩn đoán"; "chuẩn đoán" là lỗi thường gặp.

@@MON LI

@@CAU 1
@@DAPAN 6
@@GIAITHICH
Định luật II Newton: $F = ma = 2 \\cdot 3 = 6$ (N).

@@MON HOA

@@CAU 1
@@DAPAN C
@@GIAITHICH
$$\\ce{Fe + 2HCl -> FeCl2 + H2 ^}$$
$n_{\\ce{H2}} = n_{\\ce{Fe}} = 0{,}1$ mol, nên $V = 0{,}1 \\cdot 24{,}79 = 2{,}479$ (L) ở đkc."""


def default_hsa_config() -> dict:
    return {
        "allowed_parts": ["quant", "qual", "science", "english"],
        "allow_full_mock": True,
        "science_17_order": ["LI", "HOA", "SINH", "SU", "DIA"],
        "pdf_urls": {"quant": "", "qual": "", "science": "", "english": ""},
        "subjects": {
            "TOAN": {"mc_count": 35, "sa_count": 15, "sa_numbers": list(range(36, 51)), "clusters": []},
            "VAN": {
                "mc_count": 50, "sa_count": 0, "sa_numbers": [],
                "clusters": [
                    {"label": "Chùm 1", "start": 26, "end": 30},
                    {"label": "Chùm 2", "start": 31, "end": 35},
                    {"label": "Chùm 3", "start": 36, "end": 40},
                    {"label": "Chùm 4", "start": 41, "end": 45},
                    {"label": "Chùm 5", "start": 46, "end": 50},
                ],
            },
            "ANH": {
                "mc_count": 50, "sa_count": 0, "sa_numbers": [],
                "clusters": [
                    {"label": "Chùm 1", "start": 36, "end": 40},
                    {"label": "Chùm 2", "start": 41, "end": 45},
                    {"label": "Chùm 3", "start": 46, "end": 50},
                ],
            },
            "LI": {"mc_count": 16, "sa_count": 1, "sa_numbers": [17], "clusters": [{"label": "Chùm 1", "start": 12, "end": 14}]},
            "HOA": {"mc_count": 16, "sa_count": 1, "sa_numbers": [17], "clusters": [{"label": "Chùm 1", "start": 12, "end": 14}]},
            "SINH": {"mc_count": 16, "sa_count": 1, "sa_numbers": [17], "clusters": [{"label": "Chùm 1", "start": 12, "end": 14}]},
            "SU": {"mc_count": 17, "sa_count": 0, "sa_numbers": [], "clusters": [{"label": "Chùm 1", "start": 12, "end": 14}]},
            "DIA": {"mc_count": 17, "sa_count": 0, "sa_numbers": [], "clusters": [{"label": "Chùm 1", "start": 12, "end": 14}]},
        },
        "durations": {"quant": 75, "qual": 60, "science": 60, "english": 60},
    }


def normalize_hsa_config(raw: Any) -> dict:
    base = default_hsa_config()
    if isinstance(raw, str):
        try:
            data = json.loads(raw or "{}")
        except Exception:
            data = {}
    elif isinstance(raw, dict):
        data = raw
    else:
        data = {}

    if isinstance(data.get("allowed_parts"), list):
        parts = [p for p in data["allowed_parts"] if p in HSA_PART_META]
        if parts:
            base["allowed_parts"] = parts
    if "allow_full_mock" in data:
        base["allow_full_mock"] = bool(data["allow_full_mock"])
    if isinstance(data.get("pdf_urls"), dict):
        for p in ("quant", "qual", "science", "english"):
            base["pdf_urls"][p] = str(data["pdf_urls"].get(p) or "").strip()
    if isinstance(data.get("durations"), dict):
        for p in ("quant", "qual", "science", "english"):
            try:
                v = int(data["durations"].get(p, base["durations"][p]))
                base["durations"][p] = max(1, v)
            except Exception:
                pass
    if isinstance(data.get("science_17_order"), list):
        order = [s for s in data["science_17_order"] if s in HSA_SCIENCE_SUBJECTS]
        for s in HSA_SCIENCE_SUBJECTS:
            if s not in order:
                order.append(s)
        base["science_17_order"] = order

    if isinstance(data.get("subjects"), dict):
        for subj in HSA_SUBJECTS:
            sc = data["subjects"].get(subj)
            if not isinstance(sc, dict):
                continue
            mc_c = max(0, int(sc.get("mc_count", 0) or 0))
            sa_c = max(0, int(sc.get("sa_count", 0) or 0))
            if subj in ("VAN", "ANH"):
                sa_c = 0
            total = mc_c + sa_c
            # Danh sách số câu điền đáp án (mặc định nằm cuối dãy, giáo viên có thể chỉ định)
            raw_sa_nums = sc.get("sa_numbers")
            sa_nums = []
            if isinstance(raw_sa_nums, list):
                for n in raw_sa_nums:
                    try:
                        ni = int(n)
                        if 1 <= ni <= total and ni not in sa_nums:
                            sa_nums.append(ni)
                    except Exception:
                        pass
            if len(sa_nums) != sa_c:
                sa_nums = list(range(mc_c + 1, total + 1)) if sa_c > 0 else []
            sa_nums.sort()

            clusters = []
            if isinstance(sc.get("clusters"), list):
                for c in sc["clusters"]:
                    if not isinstance(c, dict):
                        continue
                    try:
                        st = int(c.get("start", 0))
                        en = int(c.get("end", 0))
                    except Exception:
                        continue
                    if 1 <= st <= en <= max(1, total) and total > 0:
                        clusters.append({
                            "label": str(c.get("label") or f"Chùm {len(clusters) + 1}").strip(),
                            "start": st,
                            "end": en,
                        })
            base["subjects"][subj] = {
                "mc_count": mc_c,
                "sa_count": sa_c,
                "sa_numbers": sa_nums,
                "clusters": clusters,
            }
    return base


def compute_science_counts(selected: List[str], hsa_cfg: dict) -> Dict[str, int]:
    """Quy tắc 17 + 17 + 16: hai môn cùng lĩnh vực được 17 câu, môn còn lại 16 câu.
    Nếu đề thử nhỏ hơn 50 câu, giữ đúng tổng số câu thực tế cấu hình của từng môn."""
    subj_cfg = hsa_cfg.get("subjects", {})
    # Kiểm tra xem có phải đề đầy đủ (các môn >= 16 câu) hay đề thử nhỏ
    configured_totals = {s: int(subj_cfg.get(s, {}).get("mc_count", 0)) + int(subj_cfg.get(s, {}).get("sa_count", 0)) for s in selected}
    if any(t < 16 for t in configured_totals.values()):
        return configured_totals

    nat = [s for s in selected if s in HSA_NATURAL_SCIENCE]
    soc = [s for s in selected if s in HSA_SOCIAL_SCIENCE]
    counts: Dict[str, int] = {}
    if len(nat) == 2 and len(soc) == 1:
        for s in nat:
            counts[s] = 17
        counts[soc[0]] = 16
    elif len(soc) == 2 and len(nat) == 1:
        for s in soc:
            counts[s] = 17
        counts[nat[0]] = 16
    else:
        # Cả 3 môn đều là Khoa học Tự nhiên: 2 môn đầu theo ưu tiên được 17, môn còn lại 16
        order = hsa_cfg.get("science_17_order") or ["LI", "HOA", "SINH", "SU", "DIA"]
        ordered = sorted(selected, key=lambda x: order.index(x) if x in order else 99)
        counts[ordered[0]] = 17
        counts[ordered[1]] = 17
        counts[ordered[2]] = 16
    return counts


def get_hsa_question_map(hsa_cfg: dict, subject: str, limit_count: Optional[int] = None) -> List[dict]:
    """Trả về danh sách cấu trúc câu hỏi (q_number, q_type, cluster_label) cho một môn HSA."""
    sc = (hsa_cfg.get("subjects") or {}).get(subject, {})
    mc_c = int(sc.get("mc_count", 0) or 0)
    sa_c = int(sc.get("sa_count", 0) or 0)
    total = mc_c + sa_c
    if limit_count is not None:
        total = min(total, max(0, int(limit_count)))
    sa_set = set(int(x) for x in (sc.get("sa_numbers") or []))
    clusters = sc.get("clusters") or []

    out = []
    for q_num in range(1, total + 1):
        q_type = "sa" if q_num in sa_set else "mc"
        c_label = ""
        for cl in clusters:
            if cl["start"] <= q_num <= cl["end"]:
                c_label = cl["label"]
                break
        out.append({"subject": subject, "q_number": q_num, "q_type": q_type, "cluster_label": c_label})
    return out


def sync_hsa_question_slots(cursor, exam_id: int, hsa_cfg: dict):
    """Đồng bộ khung question_items cho đề HSA mà KHÔNG làm mất đáp án/giải thích đã nạp."""
    valid_keys = set()
    for subj in HSA_SUBJECTS:
        q_list = get_hsa_question_map(hsa_cfg, subj)
        for q in q_list:
            key = (subj, q["q_number"], q["q_type"])
            valid_keys.add(key)
            cursor.execute("""
                INSERT INTO question_items (owner_type, owner_id, subject, q_number, q_type, cluster_label)
                VALUES ('exam', %s, %s, %s, %s, %s)
                ON CONFLICT (owner_type, owner_id, subject, q_number, q_type)
                DO UPDATE SET cluster_label = EXCLUDED.cluster_label
            """, (exam_id, subj, q["q_number"], q["q_type"], q["cluster_label"]))
    cursor.execute("""
        SELECT id, subject, q_number, q_type FROM question_items
        WHERE owner_type = 'exam' AND owner_id = %s
    """, (exam_id,))
    for row in cursor.fetchall():
        if (row["subject"], int(row["q_number"]), row["q_type"]) not in valid_keys:
            cursor.execute("DELETE FROM question_items WHERE id = %s", (row["id"],))


def sync_standard_question_items(cursor, owner_type: str, owner_id: int, answer_key_raw: str, mc_count: int, tf_count: int, sa_count: int):
    """Đồng bộ bảng question_items từ answer_key của đề thường / BTVN (giữ nguyên explanation cũ)."""
    try:
        key = json.loads(answer_key_raw or "{}")
    except Exception:
        key = {}
    valid_keys = set()
    mc_key = key.get("mc", {}) if isinstance(key.get("mc"), dict) else {}
    for i in range(1, max(0, mc_count) + 1):
        valid_keys.add(("GENERAL", i, "mc"))
        ans = str(mc_key.get(str(i), "") or "").strip().upper()
        cursor.execute("""
            INSERT INTO question_items (owner_type, owner_id, subject, q_number, q_type, correct_answer)
            VALUES (%s, %s, 'GENERAL', %s, 'mc', %s)
            ON CONFLICT (owner_type, owner_id, subject, q_number, q_type)
            DO UPDATE SET correct_answer = EXCLUDED.correct_answer, updated_at = now()
        """, (owner_type, owner_id, i, ans))
    sa_key = key.get("sa", {}) if isinstance(key.get("sa"), dict) else {}
    for i in range(1, max(0, sa_count) + 1):
        valid_keys.add(("GENERAL", i, "sa"))
        ans = str(sa_key.get(str(i), "") or "").strip()
        cursor.execute("""
            INSERT INTO question_items (owner_type, owner_id, subject, q_number, q_type, correct_answer)
            VALUES (%s, %s, 'GENERAL', %s, 'sa', %s)
            ON CONFLICT (owner_type, owner_id, subject, q_number, q_type)
            DO UPDATE SET correct_answer = EXCLUDED.correct_answer, updated_at = now()
        """, (owner_type, owner_id, i, ans))

    cursor.execute("""
        SELECT id, subject, q_number, q_type FROM question_items
        WHERE owner_type = %s AND owner_id = %s AND q_type IN ('mc', 'sa')
    """, (owner_type, owner_id))
    for row in cursor.fetchall():
        if (row["subject"], int(row["q_number"]), row["q_type"]) not in valid_keys:
            cursor.execute("DELETE FROM question_items WHERE id = %s", (row["id"],))


def sync_lesson_question_slots(cursor, lesson_id: int, mc_count: int, sa_count: int):
    """Đồng bộ khung câu hỏi luyện tập cho Bài học (MC: 1..mc_count, SA: mc_count+1..mc_count+sa_count)."""
    valid_keys = set()
    for i in range(1, max(0, mc_count) + 1):
        valid_keys.add(("GENERAL", i, "mc"))
        cursor.execute("""
            INSERT INTO question_items (owner_type, owner_id, subject, q_number, q_type)
            VALUES ('lesson', %s, 'GENERAL', %s, 'mc')
            ON CONFLICT (owner_type, owner_id, subject, q_number, q_type) DO NOTHING
        """, (lesson_id, i))
    for j in range(1, max(0, sa_count) + 1):
        q_num = mc_count + j
        valid_keys.add(("GENERAL", q_num, "sa"))
        cursor.execute("""
            INSERT INTO question_items (owner_type, owner_id, subject, q_number, q_type)
            VALUES ('lesson', %s, 'GENERAL', %s, 'sa')
            ON CONFLICT (owner_type, owner_id, subject, q_number, q_type) DO NOTHING
        """, (lesson_id, q_num))
    cursor.execute("""
        SELECT id, subject, q_number, q_type FROM question_items
        WHERE owner_type = 'lesson' AND owner_id = %s
    """, (lesson_id,))
    for row in cursor.fetchall():
        if (row["subject"], int(row["q_number"]), row["q_type"]) not in valid_keys:
            cursor.execute("DELETE FROM question_items WHERE id = %s", (row["id"],))


def validate_hsa_sa_value(raw: str) -> Tuple[bool, str]:
    """Kiểm tra nghiêm ngặt đáp án điền số HSA: số nguyên (-1) hoặc phân số tối giản (-3/4), không đơn vị."""
    s = str(raw if raw is not None else "").strip()
    if not s:
        return False, "Đáp án đang trống. Nhập số nguyên (vd: -1) hoặc phân số tối giản (vd: -3/4)."
    if re.search(r"\s", s):
        return False, f"Không được chứa khoảng trắng hoặc đơn vị ('{s}'). Chỉ nhập số nguyên hoặc phân số tối giản."
    if "," in s or "." in s:
        return False, f"Không dùng số thập phân ('{s}'). Hãy đổi sang phân số tối giản (vd: 1/2, -3/4)."
    if s.startswith("+"):
        return False, f"Không viết dấu '+' ở đầu ('{s}')."
    if s == "-0":
        return False, "Không viết '-0', hãy viết '0'."
    if re.fullmatch(r"-?\d+", s):
        return True, ""
    m = re.fullmatch(r"(-?\d+)/(-?\d+)", s)
    if m:
        num = int(m.group(1))
        den = int(m.group(2))
        if den == 0:
            return False, f"Mẫu số không được bằng 0 ('{s}')."
        if den < 0:
            fixed = f"{-num}/{-den}" if -den != 1 else f"{-num}"
            return False, f"Đưa dấu trừ lên tử số (sửa '{s}' thành '{fixed}')."
        if num == 0:
            return False, f"Phân số '{s}' phải viết gọn thành '0'."
        if den == 1:
            return False, f"Phân số '{s}' phải viết gọn thành số nguyên '{num}'."
        g = math.gcd(abs(num), den)
        if g != 1:
            rn, rd = num // g, den // g
            fixed = f"{rn}" if rd == 1 else f"{rn}/{rd}"
            return False, f"Phân số '{s}' chưa tối giản (sửa thành '{fixed}')."
        return True, ""
    return False, f"Đáp án '{s}' sai định dạng. Chỉ chấp nhận số nguyên (vd: -1) hoặc phân số tối giản (vd: -3/4), không nhập đơn vị."


def hsa_sa_equal(correct_raw: Any, student_raw: Any) -> bool:
    """Chấm điểm câu điền đáp án HSA: bắt buộc khớp đúng số nguyên hoặc phân số tối giản (chặn 2/4)."""
    c = str(correct_raw if correct_raw is not None else "").strip()
    s = str(student_raw if student_raw is not None else "").strip().replace("−", "-")
    if not c or not s:
        return False
    ok_s, _ = validate_hsa_sa_value(s)
    if not ok_s:
        return False
    return c == s


def check_latex_delimiters(text: str, start_line: int) -> List[dict]:
    """Kiểm tra dấu $ và $$ cân bằng (bỏ qua \\$), trả về lỗi kèm số dòng chính xác."""
    errors = []
    if not text:
        return errors
    in_display = False
    in_inline = False
    open_line = start_line
    cur_line = start_line
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\n":
            cur_line += 1
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            if text[i + 1] == "$":
                i += 2
                continue
            if text[i + 1] == "\\":
                i += 2
                continue
        if ch == "$":
            is_double = (i + 1 < n and text[i + 1] == "$")
            if is_double:
                if in_inline:
                    errors.append({
                        "line": cur_line,
                        "message": "Gặp '$$' khi công thức trong dòng '$...$' chưa đóng.",
                        "hint": f"Kiểm tra và đóng dấu '$' mở từ dòng {open_line}."
                    })
                    return errors
                if in_display:
                    in_display = False
                else:
                    in_display = True
                    open_line = cur_line
                i += 2
                continue
            else:
                if in_display:
                    errors.append({
                        "line": cur_line,
                        "message": "Gặp dấu '$' lẻ bên trong khối công thức '$$...$$'.",
                        "hint": "Dùng '\\$' nếu muốn viết ký hiệu đô la thường, hoặc đóng '$$' trước."
                    })
                    return errors
                if in_inline:
                    in_inline = False
                else:
                    in_inline = True
                    open_line = cur_line
                i += 1
                continue
        i += 1

    if in_display:
        errors.append({
            "line": open_line,
            "message": "Thiếu dấu đóng '$$' cho công thức riêng dòng.",
            "hint": "Thêm '$$' vào cuối công thức."
        })
    elif in_inline:
        errors.append({
            "line": open_line,
            "message": "Thiếu dấu đóng '$' cho công thức trong dòng.",
            "hint": "Thêm '$' vào cuối công thức hoặc dùng '\\$' nếu là ký hiệu đô la thường."
        })
    return errors


def check_explanation_image_urls(text: str, start_line: int) -> List[dict]:
    """Kiểm tra cú pháp ảnh ![alt](url) — chỉ cho phép http:// hoặc https://."""
    errors = []
    if not text:
        return errors
    for offset, line in enumerate(text.split("\n")):
        for m in re.finditer(r"!\[[^\]]*\]\(([^)]*)\)", line):
            url = m.group(1).strip()
            if not (url.startswith("http://") or url.startswith("https://")):
                errors.append({
                    "line": start_line + offset,
                    "message": f"URL ảnh không hợp lệ: '{url}'.",
                    "hint": "URL ảnh phải bắt đầu bằng https:// hoặc http://."
                })
    return errors


def _get_owner_context(cursor, owner_type: str, owner_id: int) -> Tuple[dict, List[dict], int]:
    """Lấy thông tin đề/BTVN/bài học, danh sách câu hiện có, và số bài đã nộp."""
    if owner_type == "exam":
        cursor.execute("SELECT * FROM exams WHERE id = %s", (owner_id,))
        item = cursor.fetchone()
        if not item:
            raise HTTPException(status_code=404, detail="Không tìm thấy đề thi")
        item = dict(item)
        cursor.execute("SELECT COUNT(*) AS cnt FROM exam_submissions WHERE exam_id = %s", (owner_id,))
        sub_cnt = int(cursor.fetchone()["cnt"] or 0)
        if item.get("exam_mode") == "hsa":
            hsa_cfg = normalize_hsa_config(item.get("hsa_config") or "{}")
            sync_hsa_question_slots(cursor, owner_id, hsa_cfg)
        else:
            sync_standard_question_items(cursor, "exam", owner_id, item.get("answer_key") or "{}",
                                         int(item.get("mc_count") or 0), int(item.get("tf_count") or 0), int(item.get("sa_count") or 0))
    elif owner_type == "assignment":
        cursor.execute("SELECT * FROM assignments WHERE id = %s", (owner_id,))
        item = cursor.fetchone()
        if not item:
            raise HTTPException(status_code=404, detail="Không tìm thấy bài tập về nhà")
        item = dict(item)
        cursor.execute("SELECT COUNT(*) AS cnt FROM submissions WHERE assignment_id = %s", (owner_id,))
        sub_cnt = int(cursor.fetchone()["cnt"] or 0)
        sync_standard_question_items(cursor, "assignment", owner_id, item.get("answer_key") or "{}",
                                     int(item.get("mc_count") or 0), int(item.get("tf_count") or 0), int(item.get("sa_count") or 0))
    elif owner_type == "lesson":
        cursor.execute("SELECT * FROM lessons WHERE id = %s", (owner_id,))
        item = cursor.fetchone()
        if not item:
            raise HTTPException(status_code=404, detail="Không tìm thấy bài học")
        item = dict(item)
        cursor.execute("SELECT COUNT(*) AS cnt FROM lesson_submissions WHERE lesson_id = %s", (owner_id,))
        sub_cnt = int(cursor.fetchone()["cnt"] or 0)
        sync_lesson_question_slots(cursor, owner_id, int(item.get("mc_count") or 0), int(item.get("sa_count") or 0))
    else:
        raise HTTPException(status_code=400, detail="Loại nội dung không hợp lệ")

    cursor.execute("""
        SELECT id, subject, q_number, q_type, cluster_label, correct_answer, explanation, updated_at
        FROM question_items
        WHERE owner_type = %s AND owner_id = %s
        ORDER BY subject ASC, q_number ASC, q_type ASC
    """, (owner_type, owner_id))
    q_rows = [dict(r) for r in cursor.fetchall()]
    for r in q_rows:
        if r.get("updated_at") is not None:
            r["updated_at"] = r["updated_at"].isoformat()
    return item, q_rows, sub_cnt


def parse_answer_file_content(
    owner_type: str,
    owner_row: dict,
    existing_questions: List[dict],
    content: str
) -> dict:
    """Phân tích và kiểm tra lỗi nghiêm ngặt cho file đáp án .txt / .tex (UTF-8)."""
    is_hsa = (owner_type == "exam" and owner_row.get("exam_mode") == "hsa")
    raw = (content or "").lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = raw.split("\n")

    errors: List[dict] = []
    warnings: List[dict] = []
    parsed_blocks: List[dict] = []

    current_subject: Optional[str] = None if is_hsa else "GENERAL"
    current_q: Optional[dict] = None
    in_explanation = False

    def finalize_q():
        nonlocal current_q, in_explanation
        if current_q is not None:
            # Trim blank lines ở đầu và cuối giải thích
            exp_lines = current_q["exp_lines"]
            start_offset = 0
            while exp_lines and not exp_lines[0].strip():
                exp_lines.pop(0)
                start_offset += 1
            while exp_lines and not exp_lines[-1].strip():
                exp_lines.pop()
            current_q["explanation"] = "\n".join(exp_lines)
            current_q["exp_start_line"] = (current_q["exp_line"] + 1 + start_offset) if current_q["exp_line"] else current_q["line"]
            parsed_blocks.append(current_q)
            current_q = None
        in_explanation = False

    def add_err(line_no: int, subject: Optional[str], q_num: Optional[int], message: str, hint: str):
        errors.append({
            "line": line_no,
            "subject": subject or "—",
            "q_number": q_num,
            "message": message,
            "hint": hint,
        })

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("@@"):
            in_explanation = False
            parts = stripped.split(None, 1)
            cmd = parts[0].upper()
            arg = parts[1].strip() if len(parts) > 1 else ""

            if cmd == "@@MON":
                finalize_q()
                subj = arg.upper()
                if subj not in HSA_SUBJECTS:
                    add_err(
                        idx, subj or "—", None,
                        f"Mã môn '{arg}' không hợp lệ.",
                        "Chỉ dùng một trong các mã: TOAN, VAN, LI, HOA, SINH, SU, DIA, ANH."
                    )
                    current_subject = None
                else:
                    current_subject = subj
            elif cmd == "@@CAU":
                finalize_q()
                if is_hsa and not current_subject:
                    add_err(
                        idx, None, None,
                        "Thiếu lệnh @@MON trước @@CAU với đề HSA.",
                        "Thêm dòng '@@MON TOAN' (hoặc VAN, LI, HOA, SINH, SU, DIA, ANH) phía trên."
                    )
                if not re.fullmatch(r"\d+", arg) or int(arg) <= 0:
                    add_err(
                        idx, current_subject, None,
                        f"Số câu '{arg}' không hợp lệ.",
                        "Gõ số nguyên dương, ví dụ: @@CAU 12"
                    )
                    current_q = None
                else:
                    current_q = {
                        "line": idx,
                        "subject": current_subject or "GENERAL",
                        "q_number": int(arg),
                        "answer": None,
                        "answer_line": None,
                        "has_explanation_cmd": False,
                        "exp_line": None,
                        "exp_lines": [],
                    }
            elif cmd == "@@DAPAN":
                if current_q is None:
                    add_err(
                        idx, current_subject, None,
                        "Lệnh @@DAPAN không nằm dưới câu @@CAU nào.",
                        "Đặt dòng '@@CAU <số>' phía trên trước khi khai báo '@@DAPAN'."
                    )
                elif not arg:
                    add_err(
                        idx, current_q["subject"], current_q["q_number"],
                        "Lệnh @@DAPAN đang để trống.",
                        "Điền đáp án sau @@DAPAN, ví dụ: '@@DAPAN B' hoặc '@@DAPAN -3/2'."
                    )
                else:
                    current_q["answer"] = arg
                    current_q["answer_line"] = idx
            elif cmd == "@@GIAITHICH":
                if current_q is None:
                    add_err(
                        idx, current_subject, None,
                        "Lệnh @@GIAITHICH không nằm dưới câu @@CAU nào.",
                        "Đặt dòng '@@CAU <số>' phía trên trước khi viết '@@GIAITHICH'."
                    )
                else:
                    current_q["has_explanation_cmd"] = True
                    current_q["exp_line"] = idx
                    in_explanation = True
                    if arg:
                        current_q["exp_lines"].append(arg)
            else:
                add_err(
                    idx,
                    current_q["subject"] if current_q else current_subject,
                    current_q["q_number"] if current_q else None,
                    f"Không nhận ra lệnh '{parts[0]}'.",
                    "Chỉ hỗ trợ các lệnh: @@MON, @@CAU, @@DAPAN, @@GIAITHICH."
                )
        else:
            if in_explanation and current_q is not None:
                current_q["exp_lines"].append(line)
            else:
                if not stripped or stripped.startswith("//"):
                    continue
                add_err(
                    idx,
                    current_q["subject"] if current_q else current_subject,
                    current_q["q_number"] if current_q else None,
                    f"Dòng nội dung nằm ngoài vùng @@GIAITHICH: '{stripped[:60]}'.",
                    "Thêm lệnh '@@GIAITHICH' phía trên, hoặc thêm '//' ở đầu nếu là dòng ghi chú."
                )

    finalize_q()

    # Xây dựng bảng tra câu hỏi hiện có
    by_subj_num: Dict[Tuple[str, int], List[dict]] = {}
    for q in existing_questions:
        by_subj_num.setdefault((q["subject"], int(q["q_number"])), []).append(q)

    seen_keys = set()
    matched_existing_keys = set()
    preview_items: List[dict] = []
    answer_changed_count = 0

    for blk in parsed_blocks:
        subj = blk["subject"]
        q_num = blk["q_number"]
        ans = blk["answer"]
        exp = blk["explanation"]
        q_key = (subj, q_num)

        if is_hsa and subj not in HSA_SUBJECTS:
            continue

        if q_key in seen_keys:
            add_err(
                blk["line"], subj, q_num,
                f"Trùng số câu {q_num} trong môn {subj}.",
                "Xóa hoặc sửa số câu bị lặp trong file."
            )
            continue
        seen_keys.add(q_key)

        if ans is None:
            add_err(
                blk["line"], subj, q_num,
                f"Câu {q_num} (môn {subj}) thiếu lệnh @@DAPAN.",
                "Thêm dòng '@@DAPAN <đáp án>' ngay dưới dòng @@CAU."
            )
            continue

        # Khớp với câu hỏi trong đề/BTVN/bài học
        candidates = by_subj_num.get(q_key, [])
        if not candidates:
            add_err(
                blk["line"], subj, q_num,
                f"Câu {q_num} (môn {subj}) không tồn tại trong mục này.",
                "Kiểm tra lại mã môn/số câu, hoặc cập nhật cấu trúc câu hỏi trước khi nạp."
            )
            continue

        target_q = None
        if len(candidates) == 1:
            target_q = candidates[0]
        else:
            # Trường hợp đề thường / BTVN có cả TN Câu 1 và TLN Câu 1: phân loại theo dạng đáp án
            if ans.strip().upper() in ("A", "B", "C", "D"):
                target_q = next((c for c in candidates if c["q_type"] == "mc"), candidates[0])
            else:
                target_q = next((c for c in candidates if c["q_type"] == "sa"), candidates[0])

        q_type = target_q["q_type"]
        ans_valid = True
        ans_clean = ans.strip()

        if q_type == "mc":
            if ans_clean.upper() not in ("A", "B", "C", "D"):
                add_err(
                    blk["answer_line"] or blk["line"], subj, q_num,
                    f"Đáp án trắc nghiệm '{ans_clean}' không hợp lệ.",
                    "Câu trắc nghiệm chỉ nhận A, B, C hoặc D."
                )
                ans_valid = False
            else:
                ans_clean = ans_clean.upper()
        elif q_type == "sa":
            if is_hsa:
                ok_sa, err_msg = validate_hsa_sa_value(ans_clean)
                if not ok_sa:
                    add_err(
                        blk["answer_line"] or blk["line"], subj, q_num,
                        err_msg,
                        "Nhập số nguyên (vd: -1) hoặc phân số tối giản (vd: -3/4), không kèm đơn vị."
                    )
                    ans_valid = False
            else:
                if not ans_clean:
                    add_err(
                        blk["answer_line"] or blk["line"], subj, q_num,
                        "Đáp án câu trả lời ngắn đang trống.",
                        "Nhập đáp án hợp lệ (vd: 1,5 hoặc 3/2)."
                    )
                    ans_valid = False

        # Kiểm tra cú pháp $ / $$ và URL ảnh trong lời giải (luôn chạy để báo đủ lỗi trong 1 lần)
        if exp:
            for le in check_latex_delimiters(exp, blk["exp_start_line"]):
                add_err(le["line"], subj, q_num, le["message"], le["hint"])
            for ie in check_explanation_image_urls(exp, blk["exp_start_line"]):
                add_err(ie["line"], subj, q_num, ie["message"], ie["hint"])
        else:
            warnings.append({
                "line": blk["line"],
                "subject": subj,
                "q_number": q_num,
                "message": f"Câu {q_num} ({subj}) thiếu @@GIAITHICH.",
                "hint": "Vẫn lưu được; học sinh sẽ thấy 'Chưa có giải thích'."
            })

        if not ans_valid:
            continue

        matched_existing_keys.add((target_q["subject"], int(target_q["q_number"]), target_q["q_type"]))

        old_ans = (target_q.get("correct_answer") or "").strip()
        old_exp = (target_q.get("explanation") or "").strip()
        new_exp = exp.strip()

        if not old_ans and not old_exp:
            status = "new"
        elif old_ans != ans_clean:
            status = "changed_answer"
            answer_changed_count += 1
        elif old_exp != new_exp:
            status = "changed_explanation"
        else:
            status = "unchanged"

        preview_items.append({
            "subject": subj,
            "subject_label": HSA_SUBJECT_LABELS.get(subj, subj),
            "q_number": q_num,
            "q_type": q_type,
            "cluster_label": target_q.get("cluster_label") or "",
            "old_answer": old_ans,
            "new_answer": ans_clean,
            "old_explanation": old_exp,
            "new_explanation": exp,
            "exp_start_line": blk["exp_start_line"],
            "status": status,
        })

    # Cảnh báo câu có trong đề nhưng không có trong file
    missing_count = 0
    for q in existing_questions:
        mk = (q["subject"], int(q["q_number"]), q["q_type"])
        if mk not in matched_existing_keys:
            missing_count += 1
            if missing_count <= 30:
                warnings.append({
                    "line": None,
                    "subject": q["subject"],
                    "q_number": int(q["q_number"]),
                    "message": f"Câu {q['q_number']} ({q['subject']}, {q['q_type'].upper()}) chưa có trong file — giữ nguyên dữ liệu cũ.",
                    "hint": "Không cần sửa nếu bạn chỉ muốn cập nhật một phần."
                })
    if missing_count > 30:
        warnings.append({
            "line": None,
            "subject": "—",
            "q_number": None,
            "message": f"Và {missing_count - 30} câu khác không có trong file — giữ nguyên dữ liệu cũ.",
            "hint": ""
        })

    return {
        "is_hsa": is_hsa,
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "items": preview_items,
        "summary": {
            "parsed_count": len(preview_items),
            "new_count": sum(1 for x in preview_items if x["status"] == "new"),
            "changed_answer_count": answer_changed_count,
            "changed_explanation_count": sum(1 for x in preview_items if x["status"] == "changed_explanation"),
            "unchanged_count": sum(1 for x in preview_items if x["status"] == "unchanged"),
            "missing_in_file_count": missing_count,
            "error_count": len(errors),
            "warning_count": len(warnings),
        },
    }


def _sync_standard_answer_key_from_items(cursor, owner_type: str, owner_id: int):
    """Đồng bộ ngược đáp án mc/sa từ question_items về JSON answer_key của assignment/exam thường."""
    if owner_type not in ("assignment", "exam"):
        return
    tbl = "assignments" if owner_type == "assignment" else "exams"
    cursor.execute(f"SELECT answer_key, mc_count, tf_count, sa_count FROM {tbl} WHERE id = %s", (owner_id,))
    row = cursor.fetchone()
    if not row:
        return
    try:
        key = json.loads(row["answer_key"] or "{}")
    except Exception:
        key = {"mc": {}, "tf": {}, "sa": {}}
    key.setdefault("mc", {})
    key.setdefault("tf", {})
    key.setdefault("sa", {})

    cursor.execute("""
        SELECT q_number, q_type, correct_answer FROM question_items
        WHERE owner_type = %s AND owner_id = %s
    """, (owner_type, owner_id))
    for qi in cursor.fetchall():
        if qi["q_type"] == "mc":
            key["mc"][str(qi["q_number"])] = qi["correct_answer"] or ""
        elif qi["q_type"] == "sa":
            key["sa"][str(qi["q_number"])] = qi["correct_answer"] or ""
    cleaned = sanitize_and_clean_answer_key(json.dumps(key), int(row["mc_count"] or 0), int(row["tf_count"] or 0), int(row["sa_count"] or 0))
    cursor.execute(f"UPDATE {tbl} SET answer_key = %s WHERE id = %s", (cleaned, owner_id))


def score_hsa_answers(hsa_cfg: dict, q_items: List[dict], answers_map: dict, hsa_mode: str, selected_sciences: List[str]) -> Tuple[int, int, dict, List[str]]:
    """Chấm điểm HSA: mỗi câu đúng = 1 điểm, sai/bỏ trống = 0 điểm."""
    q_by_subj: Dict[str, Dict[int, dict]] = {}
    for qi in q_items:
        q_by_subj.setdefault(qi["subject"], {})[int(qi["q_number"])] = qi

    if hsa_mode == "quant":
        sections = ["quant"]
    elif hsa_mode == "qual":
        sections = ["qual"]
    elif hsa_mode == "science":
        sections = ["science"]
    elif hsa_mode == "english":
        sections = ["english"]
    else:
        sections = ["quant", "qual", "science" if len(selected_sciences) == 3 else "english"]

    section_scores = {}
    total_correct = 0
    total_q = 0
    wrong_list: List[str] = []

    for sec in sections:
        if sec == "quant":
            subj_counts = {"TOAN": len(get_hsa_question_map(hsa_cfg, "TOAN"))}
        elif sec == "qual":
            subj_counts = {"VAN": len(get_hsa_question_map(hsa_cfg, "VAN"))}
        elif sec == "english":
            subj_counts = {"ANH": len(get_hsa_question_map(hsa_cfg, "ANH"))}
        else:
            subj_counts = compute_science_counts(selected_sciences, hsa_cfg)

        sec_correct = 0
        sec_total = 0
        sec_answered = 0
        subjects_detail = {}

        for subj, cnt in subj_counts.items():
            q_slots = get_hsa_question_map(hsa_cfg, subj, limit_count=cnt)
            subj_ans = answers_map.get(subj, {}) if isinstance(answers_map.get(subj), dict) else {}
            s_correct = 0
            s_total = len(q_slots)
            s_answered = 0
            for slot in q_slots:
                qn = slot["q_number"]
                qi = q_by_subj.get(subj, {}).get(qn, {})
                c_ans = str(qi.get("correct_answer") or "").strip()
                st_ans = str(subj_ans.get(str(qn)) or "").strip()
                if st_ans:
                    s_answered += 1
                is_corr = False
                if c_ans and st_ans:
                    if slot["q_type"] == "mc":
                        is_corr = st_ans.upper() == c_ans.upper()
                    else:
                        is_corr = hsa_sa_equal(c_ans, st_ans)
                if is_corr:
                    s_correct += 1
                elif c_ans:
                    wrong_list.append(f"{subj} Câu {qn}")
            sec_correct += s_correct
            sec_total += s_total
            sec_answered += s_answered
            subjects_detail[subj] = {
                "label": HSA_SUBJECT_LABELS.get(subj, subj),
                "correct": s_correct,
                "score": s_correct,
                "total": s_total,
                "answered": s_answered,
            }

        section_scores[sec] = {
            "label": HSA_PART_META[sec]["label"],
            "correct": sec_correct,
            "score": sec_correct,
            "total": sec_total,
            "answered": sec_answered,
            "subjects": subjects_detail,
        }
        total_correct += sec_correct
        total_q += sec_total

    return total_correct, total_q, section_scores, wrong_list


def build_hsa_breakdown(hsa_cfg: dict, q_items: List[dict], answers_map: dict, hsa_mode: str, selected_sciences: List[str]) -> List[dict]:
    """Tạo bảng kết quả chi tiết từng phần, từng môn, đáp án đúng & lời giải LaTeX cho HSA."""
    q_by_subj: Dict[str, Dict[int, dict]] = {}
    for qi in q_items:
        q_by_subj.setdefault(qi["subject"], {})[int(qi["q_number"])] = qi

    if hsa_mode in ("quant", "qual", "science", "english"):
        sections = [hsa_mode]
    else:
        sections = ["quant", "qual", "science" if len(selected_sciences) == 3 else "english"]

    out = []
    for sec in sections:
        if sec == "quant":
            subj_counts = {"TOAN": len(get_hsa_question_map(hsa_cfg, "TOAN"))}
        elif sec == "qual":
            subj_counts = {"VAN": len(get_hsa_question_map(hsa_cfg, "VAN"))}
        elif sec == "english":
            subj_counts = {"ANH": len(get_hsa_question_map(hsa_cfg, "ANH"))}
        else:
            subj_counts = compute_science_counts(selected_sciences, hsa_cfg)

        subj_blocks = []
        sec_correct = 0
        sec_total = 0
        for subj, cnt in subj_counts.items():
            q_slots = get_hsa_question_map(hsa_cfg, subj, limit_count=cnt)
            subj_ans = answers_map.get(subj, {}) if isinstance(answers_map.get(subj), dict) else {}
            questions_out = []
            s_correct = 0
            for slot in q_slots:
                qn = slot["q_number"]
                qi = q_by_subj.get(subj, {}).get(qn, {})
                c_ans = str(qi.get("correct_answer") or "").strip()
                st_ans = str(subj_ans.get(str(qn)) or "").strip()
                is_corr = False
                if c_ans and st_ans:
                    if slot["q_type"] == "mc":
                        is_corr = st_ans.upper() == c_ans.upper()
                    else:
                        is_corr = hsa_sa_equal(c_ans, st_ans)
                if is_corr:
                    s_correct += 1
                questions_out.append({
                    "q_number": qn,
                    "q_type": slot["q_type"],
                    "cluster_label": slot["cluster_label"],
                    "student_answer": st_ans,
                    "correct_answer": c_ans,
                    "is_correct": is_corr,
                    "explanation": qi.get("explanation") or "",
                })
            sec_correct += s_correct
            sec_total += len(q_slots)
            subj_blocks.append({
                "subject": subj,
                "label": HSA_SUBJECT_LABELS.get(subj, subj),
                "score": s_correct,
                "total": len(q_slots),
                "questions": questions_out,
            })

        out.append({
            "section": sec,
            "label": HSA_PART_META[sec]["label"],
            "score": sec_correct,
            "total": sec_total,
            "subjects": subj_blocks,
        })
    return out


def regrade_hsa_exam(cursor, exam_id: int, exam_dict: dict) -> int:
    hsa_cfg = normalize_hsa_config(exam_dict.get("hsa_config") or "{}")
    cursor.execute("""
        SELECT subject, q_number, q_type, correct_answer, explanation
        FROM question_items WHERE owner_type = 'exam' AND owner_id = %s
    """, (exam_id,))
    q_items = [dict(r) for r in cursor.fetchall()]

    cursor.execute("SELECT * FROM exam_submissions WHERE exam_id = %s AND COALESCE(exam_mode, 'standard') = 'hsa'", (exam_id,))
    subs = cursor.fetchall()
    for sub in subs:
        try:
            ans_map = json.loads(sub["answer_text"] or "{}")
        except Exception:
            ans_map = {}
        try:
            sel_sci = json.loads(sub.get("selected_sciences") or "[]")
        except Exception:
            sel_sci = []
        hsa_mode = sub.get("hsa_mode") or "full"
        tot_corr, tot_q, sec_scores, wrong_list = score_hsa_answers(hsa_cfg, q_items, ans_map, hsa_mode, sel_sci)
        answered = sum(v["answered"] for v in sec_scores.values())
        score_10 = round((tot_corr / tot_q) * 10, 2) if tot_q > 0 else 0.0
        cursor.execute("""
            UPDATE exam_submissions
            SET raw_score = %s, max_score = %s, score = %s,
                correct_count = %s, total_questions = %s, answered_count = %s,
                wrong_questions = %s, section_scores = %s
            WHERE id = %s
        """, (tot_corr, tot_q, score_10, tot_corr, tot_q, answered,
              json.dumps(wrong_list, ensure_ascii=False), json.dumps(sec_scores, ensure_ascii=False), sub["id"]))
    return len(subs)


# --- API UPLOAD FILE ĐÁP ÁN & SỬA TỪNG CÂU (DÙNG CHUNG: exam | assignment | lesson) ---

class AnswerFilePayload(BaseModel):
    content: str
    filename: Optional[str] = ""
    regrade: Optional[bool] = False
    client_latex_errors: Optional[List[dict]] = []

class SingleQuestionUpdate(BaseModel):
    correct_answer: Optional[str] = ""
    explanation: Optional[str] = ""
    q_type: Optional[str] = None
    regrade: Optional[bool] = False

@app.get("/api/hsa/sample-file")
def get_hsa_sample_file(user: dict = Depends(get_current_user)):
    return {"filename": "mau_dap_an_hsa.txt", "content": HSA_SAMPLE_FILE}

@app.get("/api/{owner_type}/{owner_id}/answers/template")
def get_owner_answer_template(owner_type: str, owner_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        owner_row, q_rows, _ = _get_owner_context(cursor, owner_type, owner_id)
    if owner_type == "exam" and owner_row.get("exam_mode") == "hsa":
        return {"filename": f"dap_an_hsa_{owner_id}.txt", "content": HSA_SAMPLE_FILE, "is_hsa": True}
    lines = ["// Mỗi câu: @@CAU, @@DAPAN, @@GIAITHICH", "// (Không cần @@MON với đề thường, BTVN và Bài học)"]
    for q in q_rows[:5]:
        sample_ans = (q.get("correct_answer") or ("A" if q["q_type"] == "mc" else "-3/2"))
        sample_exp = q.get("explanation") or ("Giải thích với công thức $y = x^2$ hoặc hóa học $\\ce{H2O}$.")
        lines.extend(["", f"@@CAU {q['q_number']}", f"@@DAPAN {sample_ans}", "@@GIAITHICH", sample_exp])
    return {"filename": f"dap_an_{owner_type}_{owner_id}.txt", "content": "\n".join(lines), "is_hsa": False}

@app.post("/api/{owner_type}/{owner_id}/answers/preview")
def preview_answer_file(owner_type: str, owner_id: int, body: AnswerFilePayload, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        owner_row, q_rows, sub_cnt = _get_owner_context(cursor, owner_type, owner_id)
        result = parse_answer_file_content(owner_type, owner_row, q_rows, body.content)
        result["existing_submissions_count"] = sub_cnt
        result["owner_title"] = owner_row.get("title") or ""
        return result

@app.post("/api/{owner_type}/{owner_id}/answers/commit")
def commit_answer_file(owner_type: str, owner_id: int, body: AnswerFilePayload, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        owner_row, q_rows, sub_cnt = _get_owner_context(cursor, owner_type, owner_id)
        result = parse_answer_file_content(owner_type, owner_row, q_rows, body.content)
        if body.client_latex_errors:
            result["errors"].extend(body.client_latex_errors)
            result["valid"] = False
        if not result["valid"]:
            raise HTTPException(status_code=400, detail={
                "message": "File có lỗi, chưa lưu bất kỳ dữ liệu nào.",
                "errors": result["errors"],
            })

        for item in result["items"]:
            cursor.execute("""
                UPDATE question_items
                SET correct_answer = %s, explanation = %s, updated_at = now()
                WHERE owner_type = %s AND owner_id = %s AND subject = %s AND q_number = %s AND q_type = %s
            """, (
                item["new_answer"], item["new_explanation"],
                owner_type, owner_id, item["subject"], item["q_number"], item["q_type"]
            ))

        if owner_type in ("assignment", "exam") and owner_row.get("exam_mode") != "hsa":
            _sync_standard_answer_key_from_items(cursor, owner_type, owner_id)

        regraded_count = 0
        if body.regrade and sub_cnt > 0:
            if owner_type == "exam":
                regraded_count = regrade_item(cursor, "exam", owner_id)
            elif owner_type == "assignment":
                regraded_count = regrade_item(cursor, "assignment", owner_id)
            elif owner_type == "lesson":
                regraded_count = regrade_lesson_submissions(cursor, owner_id)

        conn.commit()
    return {
        "message": f"Đã lưu {len(result['items'])} câu hỏi thành công" + (f" và chấm lại {regraded_count} bài nộp." if regraded_count else "."),
        "saved_count": len(result["items"]),
        "regraded_count": regraded_count,
    }

@app.get("/api/{owner_type}/{owner_id}/questions")
def get_owner_questions(owner_type: str, owner_id: int, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        owner_row, q_rows, sub_cnt = _get_owner_context(cursor, owner_type, owner_id)
    return {
        "owner_type": owner_type,
        "owner_id": owner_id,
        "title": owner_row.get("title") or "",
        "is_hsa": (owner_type == "exam" and owner_row.get("exam_mode") == "hsa"),
        "existing_submissions_count": sub_cnt,
        "questions": q_rows,
    }

@app.put("/api/{owner_type}/{owner_id}/questions/{subject}/{q_number}")
def update_single_question(owner_type: str, owner_id: int, subject: str, q_number: int, body: SingleQuestionUpdate, teacher: dict = Depends(require_teacher)):
    with db() as (conn, cursor):
        owner_row, q_rows, _ = _get_owner_context(cursor, owner_type, owner_id)
        is_hsa = (owner_type == "exam" and owner_row.get("exam_mode") == "hsa")
        subj = subject.upper()
        candidates = [q for q in q_rows if q["subject"] == subj and int(q["q_number"]) == q_number]
        if body.q_type:
            candidates = [q for q in candidates if q["q_type"] == body.q_type]
        if not candidates:
            raise HTTPException(status_code=404, detail="Không tìm thấy câu hỏi cần sửa")
        target = candidates[0]

        ans = (body.correct_answer or "").strip()
        exp = body.explanation or ""
        if ans:
            if target["q_type"] == "mc":
                ans = ans.upper()
                if ans not in ("A", "B", "C", "D"):
                    raise HTTPException(status_code=400, detail="Đáp án trắc nghiệm phải là A, B, C hoặc D")
            elif target["q_type"] == "sa" and is_hsa:
                ok_sa, err_msg = validate_hsa_sa_value(ans)
                if not ok_sa:
                    raise HTTPException(status_code=400, detail=err_msg)

        if exp:
            latex_errs = check_latex_delimiters(exp, 1)
            if latex_errs:
                raise HTTPException(status_code=400, detail=latex_errs[0]["message"] + " " + latex_errs[0]["hint"])
            img_errs = check_explanation_image_urls(exp, 1)
            if img_errs:
                raise HTTPException(status_code=400, detail=img_errs[0]["message"] + " " + img_errs[0]["hint"])

        cursor.execute("""
            UPDATE question_items
            SET correct_answer = %s, explanation = %s, updated_at = now()
            WHERE id = %s
        """, (ans, exp, target["id"]))

        if owner_type in ("assignment", "exam") and not is_hsa:
            _sync_standard_answer_key_from_items(cursor, owner_type, owner_id)

        regraded_count = 0
        if body.regrade:
            if owner_type in ("exam", "assignment"):
                regraded_count = regrade_item(cursor, owner_type, owner_id)
            else:
                regraded_count = regrade_lesson_submissions(cursor, owner_id)

        conn.commit()
    return {"message": "Đã lưu câu hỏi", "regraded_count": regraded_count}


# --- API BÀI HỌC: CÂU HỎI LUYỆN TẬP & CHẾ ĐỘ HIỆN GIẢI THÍCH ---

def regrade_lesson_submissions(cursor, lesson_id: int) -> int:
    cursor.execute("SELECT q_number, q_type, correct_answer FROM question_items WHERE owner_type = 'lesson' AND owner_id = %s", (lesson_id,))
    qs = cursor.fetchall()
    cursor.execute("SELECT id, answers_json FROM lesson_submissions WHERE lesson_id = %s", (lesson_id,))
    subs = cursor.fetchall()
    for sub in subs:
        try:
            ans_map = json.loads(sub["answers_json"] or "{}")
        except Exception:
            ans_map = {}
        correct = 0
        total = len(qs)
        for q in qs:
            qn = str(q["q_number"])
            c_ans = str(q["correct_answer"] or "").strip()
            s_ans = str(ans_map.get(qn) or "").strip()
            if c_ans and s_ans:
                if q["q_type"] == "mc" and s_ans.upper() == c_ans.upper():
                    correct += 1
                elif q["q_type"] == "sa" and sa_equal(c_ans, s_ans):
                    correct += 1
        sc = round((correct / total) * 10, 2) if total > 0 else 0.0
        cursor.execute("UPDATE lesson_submissions SET correct_count = %s, total_questions = %s, score = %s WHERE id = %s",
                       (correct, total, sc, sub["id"]))
    return len(subs)

@app.get("/api/lessons/{lesson_id}/quiz")
def get_lesson_quiz(lesson_id: int, user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        lesson, q_rows, _ = _get_owner_context(cursor, "lesson", lesson_id)
        cursor.execute("SELECT * FROM lesson_submissions WHERE lesson_id = %s AND user_id = %s", (lesson_id, user["id"]))
        sub = cursor.fetchone()
    rev_pol = lesson.get("reveal_policy") or "after_submit"
    is_teacher = (user["role"] == "teacher")
    has_sub = sub is not None
    can_reveal_all = is_teacher or has_sub

    questions_out = []
    for q in q_rows:
        item = {
            "q_number": int(q["q_number"]),
            "q_type": q["q_type"],
            "has_explanation": bool((q.get("explanation") or "").strip()),
        }
        if can_reveal_all:
            item["correct_answer"] = q.get("correct_answer") or ""
            item["explanation"] = q.get("explanation") or ""
        questions_out.append(item)

    sub_out = None
    if sub:
        sub_out = dict(sub)
        sub_out["score"] = float(sub_out["score"] or 0)
        try:
            sub_out["answers"] = json.loads(sub_out.get("answers_json") or "{}")
        except Exception:
            sub_out["answers"] = {}
        if sub_out.get("submitted_at"):
            sub_out["submitted_at"] = sub_out["submitted_at"].isoformat()

    return {
        "lesson_id": lesson_id,
        "title": lesson.get("title") or "",
        "reveal_policy": rev_pol,
        "can_reveal_all": can_reveal_all,
        "questions": questions_out,
        "submission": sub_out,
    }

class LessonCheckBody(BaseModel):
    q_number: int
    answer: str

@app.post("/api/lessons/{lesson_id}/quiz/check_question")
def check_lesson_question(lesson_id: int, body: LessonCheckBody, user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        cursor.execute("SELECT reveal_policy FROM lessons WHERE id = %s", (lesson_id,))
        lesson = cursor.fetchone()
        if not lesson:
            raise HTTPException(status_code=404, detail="Không tìm thấy bài học")
        if user["role"] != "teacher" and (lesson["reveal_policy"] or "after_submit") != "per_question":
            raise HTTPException(status_code=403, detail="Bài học này chỉ hiện đáp án sau khi nộp cả bài.")
        cursor.execute("""
            SELECT q_number, q_type, correct_answer, explanation FROM question_items
            WHERE owner_type = 'lesson' AND owner_id = %s AND q_number = %s
        """, (lesson_id, body.q_number))
        q = cursor.fetchone()
    if not q:
        raise HTTPException(status_code=404, detail="Không tìm thấy câu hỏi")
    c_ans = str(q["correct_answer"] or "").strip()
    s_ans = str(body.answer or "").strip()
    if not s_ans:
        raise HTTPException(status_code=400, detail="Vui lòng chọn hoặc nhập đáp án trước khi kiểm tra")
    is_corr = False
    if c_ans:
        if q["q_type"] == "mc":
            is_corr = s_ans.upper() == c_ans.upper()
        else:
            is_corr = sa_equal(c_ans, s_ans)
    return {
        "q_number": int(q["q_number"]),
        "is_correct": is_corr,
        "correct_answer": c_ans,
        "explanation": q["explanation"] or "",
    }

class LessonQuizSubmit(BaseModel):
    answers: Dict[str, str]

@app.post("/api/lessons/{lesson_id}/quiz/submit")
def submit_lesson_quiz(lesson_id: int, body: LessonQuizSubmit, user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        lesson, q_rows, _ = _get_owner_context(cursor, "lesson", lesson_id)
        correct = 0
        total = len(q_rows)
        details = []
        for q in q_rows:
            qn = str(q["q_number"])
            c_ans = str(q.get("correct_answer") or "").strip()
            s_ans = str((body.answers or {}).get(qn) or "").strip()
            is_corr = False
            if c_ans and s_ans:
                if q["q_type"] == "mc":
                    is_corr = s_ans.upper() == c_ans.upper()
                else:
                    is_corr = sa_equal(c_ans, s_ans)
            if is_corr:
                correct += 1
            details.append({
                "q_number": int(q["q_number"]),
                "q_type": q["q_type"],
                "student_answer": s_ans,
                "correct_answer": c_ans,
                "is_correct": is_corr,
                "explanation": q.get("explanation") or "",
            })
        score_10 = round((correct / total) * 10, 2) if total > 0 else 0.0
        ans_json = json.dumps(body.answers or {}, ensure_ascii=False)
        cursor.execute("""
            INSERT INTO lesson_submissions (lesson_id, user_id, student_name, answers_json, correct_count, total_questions, score, submitted_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, now())
            ON CONFLICT (lesson_id, user_id)
            DO UPDATE SET student_name = EXCLUDED.student_name, answers_json = EXCLUDED.answers_json,
                          correct_count = EXCLUDED.correct_count, total_questions = EXCLUDED.total_questions,
                          score = EXCLUDED.score, submitted_at = now()
        """, (lesson_id, user["id"], user["full_name"], ans_json, correct, total, score_10))
        conn.commit()
    return {
        "message": "Đã nộp bài luyện tập",
        "correct_count": correct,
        "total_questions": total,
        "score": score_10,
        "questions": details,
    }


# --- API PHÒNG THI HSA (BẮT ĐẦU, KHÓA 3 MÔN, ĐỒNG HỒ THEO PHẦN, TỰ LƯU, NỘP PHẦN) ---

class HsaStartBody(BaseModel):
    hsa_mode: str = "full"  # full | quant | qual | science | english
    third_part: Optional[str] = "science"  # science | english (khi hsa_mode == 'full')
    selected_sciences: Optional[List[str]] = []

class HsaSaveBody(BaseModel):
    answers: Dict[str, Any] = {}
    flags: Dict[str, bool] = {}

class HsaSectionSubmitBody(BaseModel):
    section: str
    answers: Dict[str, Any] = {}
    flags: Dict[str, bool] = {}
    is_auto: Optional[bool] = False

def _serialize_hsa_session(sess_row: dict, hsa_cfg: dict, main_pdf: str) -> dict:
    sel_sci = json.loads(sess_row.get("selected_sciences") or "[]")
    sec_order = json.loads(sess_row.get("sections_order") or "[]")
    sec_started = json.loads(sess_row.get("section_started_at") or "{}")
    sec_submitted = json.loads(sess_row.get("section_submitted") or "{}")
    answers = json.loads(sess_row.get("answers_json") or "{}")
    flags = json.loads(sess_row.get("flags_json") or "{}")
    cur_idx = int(sess_row.get("current_section_idx") or 0)

    # Xây dựng cấu trúc câu hỏi cho TỪNG phần (KHÔNG bao gồm đáp án hay giải thích!)
    sections_meta = []
    for sec in sec_order:
        if sec == "quant":
            subj_counts = {"TOAN": len(get_hsa_question_map(hsa_cfg, "TOAN"))}
        elif sec == "qual":
            subj_counts = {"VAN": len(get_hsa_question_map(hsa_cfg, "VAN"))}
        elif sec == "english":
            subj_counts = {"ANH": len(get_hsa_question_map(hsa_cfg, "ANH"))}
        else:
            subj_counts = compute_science_counts(sel_sci, hsa_cfg)

        subjects_out = []
        for subj, cnt in subj_counts.items():
            q_slots = get_hsa_question_map(hsa_cfg, subj, limit_count=cnt)
            subjects_out.append({
                "subject": subj,
                "label": HSA_SUBJECT_LABELS.get(subj, subj),
                "total": len(q_slots),
                "questions": q_slots,
            })

        dur_min = int((hsa_cfg.get("durations") or {}).get(sec, HSA_PART_META[sec]["duration_minutes"]))
        started_ms = sec_started.get(sec)
        pdf_url = ((hsa_cfg.get("pdf_urls") or {}).get(sec) or "").strip() or (main_pdf or "")
        sections_meta.append({
            "section": sec,
            "label": HSA_PART_META[sec]["label"],
            "full_label": HSA_PART_META[sec]["full_label"],
            "duration_minutes": dur_min,
            "started_at_ms": int(started_ms) if started_ms else None,
            "submitted": bool(sec_submitted.get(sec)),
            "pdf_url": pdf_url,
            "subjects": subjects_out,
        })

    return {
        "session_id": sess_row["id"],
        "exam_id": sess_row["exam_id"],
        "hsa_mode": sess_row["hsa_mode"],
        "selected_sciences": sel_sci,
        "sections_order": sec_order,
        "current_section_idx": cur_idx,
        "sections": sections_meta,
        "answers": answers,
        "flags": flags,
        "status": sess_row["status"],
        "server_time_ms": int(time.time() * 1000),
    }

@app.get("/api/exams/{exam_id}/hsa/session")
def get_hsa_session(exam_id: int, user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        cursor.execute("SELECT * FROM exams WHERE id = %s", (exam_id,))
        ex = cursor.fetchone()
        if not ex:
            raise HTTPException(status_code=404, detail="Đề thi không tồn tại")
        cursor.execute("SELECT * FROM exam_sessions WHERE user_id = %s AND exam_id = %s AND status = 'in_progress'",
                       (user["id"], exam_id))
        sess = cursor.fetchone()
    if not sess:
        return {"session": None, "server_time_ms": int(time.time() * 1000)}
    hsa_cfg = normalize_hsa_config(ex.get("hsa_config") or "{}")
    return {"session": _serialize_hsa_session(dict(sess), hsa_cfg, ex.get("pdf_url") or ""), "server_time_ms": int(time.time() * 1000)}

@app.post("/api/exams/{exam_id}/hsa/start")
def start_hsa_session(exam_id: int, body: HsaStartBody, user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        cursor.execute("SELECT * FROM exams WHERE id = %s", (exam_id,))
        ex = cursor.fetchone()
        if not ex:
            raise HTTPException(status_code=404, detail="Đề thi không tồn tại")
        if ex.get("exam_mode") != "hsa":
            raise HTTPException(status_code=400, detail="Đề thi này không phải đề HSA")

        open_dt = parse_vn_local(ex.get("open_time"))
        if user["role"] != "teacher" and open_dt and now_vn() < open_dt:
            raise HTTPException(status_code=403, detail="Đề chưa mở")

        # Nếu đã có phiên đang làm dở -> trả về phiên cũ, KHÔNG cho đổi môn hay reset đồng hồ!
        cursor.execute("SELECT * FROM exam_sessions WHERE user_id = %s AND exam_id = %s AND status = 'in_progress'",
                       (user["id"], exam_id))
        existing = cursor.fetchone()
        hsa_cfg = normalize_hsa_config(ex.get("hsa_config") or "{}")
        if existing:
            return {"session": _serialize_hsa_session(dict(existing), hsa_cfg, ex.get("pdf_url") or ""), "resumed": True}

        mode = body.hsa_mode if body.hsa_mode in ("full", "quant", "qual", "science", "english") else "full"
        third = body.third_part if body.third_part in ("science", "english") else "science"
        if mode == "full":
            sections_order = ["quant", "qual", third]
        else:
            sections_order = [mode]

        sel_sci: List[str] = []
        if "science" in sections_order:
            raw_sci = [str(s).upper().strip() for s in (body.selected_sciences or [])]
            # Khử trùng giữ thứ tự
            for s in raw_sci:
                if s in HSA_SCIENCE_SUBJECTS and s not in sel_sci:
                    sel_sci.append(s)
            if len(sel_sci) != 3:
                raise HTTPException(status_code=400, detail="Vui lòng chọn đúng 3 trong 5 môn Khoa học (Vật lí, Hóa học, Sinh học, Lịch sử, Địa lí).")

        now_ms = int(time.time() * 1000)
        started_map = {sections_order[0]: now_ms}
        cursor.execute("""
            INSERT INTO exam_sessions (user_id, exam_id, hsa_mode, selected_sciences, sections_order,
                                       current_section_idx, section_started_at, section_submitted,
                                       answers_json, flags_json, status, updated_at)
            VALUES (%s, %s, %s, %s, %s, 0, %s, '{}', '{}', '{}', 'in_progress', now())
            ON CONFLICT (user_id, exam_id)
            DO UPDATE SET hsa_mode = EXCLUDED.hsa_mode,
                          selected_sciences = EXCLUDED.selected_sciences,
                          sections_order = EXCLUDED.sections_order,
                          current_section_idx = 0,
                          section_started_at = EXCLUDED.section_started_at,
                          section_submitted = '{}',
                          answers_json = '{}',
                          flags_json = '{}',
                          status = 'in_progress',
                          updated_at = now()
            RETURNING *
        """, (
            user["id"], exam_id, mode,
            json.dumps(sel_sci), json.dumps(sections_order), json.dumps(started_map)
        ))
        sess = cursor.fetchone()
        conn.commit()
    return {"session": _serialize_hsa_session(dict(sess), hsa_cfg, ex.get("pdf_url") or ""), "resumed": False}

@app.put("/api/exams/{exam_id}/hsa/session")
def autosave_hsa_session(exam_id: int, body: HsaSaveBody, user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        cursor.execute("SELECT id FROM exam_sessions WHERE user_id = %s AND exam_id = %s AND status = 'in_progress'",
                       (user["id"], exam_id))
        sess = cursor.fetchone()
        if not sess:
            raise HTTPException(status_code=404, detail="Không có phiên thi đang diễn ra")
        cursor.execute("""
            UPDATE exam_sessions
            SET answers_json = %s, flags_json = %s, updated_at = now()
            WHERE id = %s
        """, (json.dumps(body.answers or {}, ensure_ascii=False), json.dumps(body.flags or {}), sess["id"]))
        conn.commit()
    return {"ok": True, "server_time_ms": int(time.time() * 1000)}

@app.post("/api/exams/{exam_id}/hsa/section_submit")
def submit_hsa_section(exam_id: int, body: HsaSectionSubmitBody, user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        cursor.execute("SELECT * FROM exams WHERE id = %s", (exam_id,))
        ex = cursor.fetchone()
        if not ex:
            raise HTTPException(status_code=404, detail="Đề thi không tồn tại")
        cursor.execute("SELECT * FROM exam_sessions WHERE user_id = %s AND exam_id = %s AND status = 'in_progress'",
                       (user["id"], exam_id))
        sess = cursor.fetchone()
        if not sess:
            raise HTTPException(status_code=404, detail="Không có phiên thi đang diễn ra")

        hsa_cfg = normalize_hsa_config(ex.get("hsa_config") or "{}")
        sec_order = json.loads(sess["sections_order"] or "[]")
        sel_sci = json.loads(sess["selected_sciences"] or "[]")
        sec_started = json.loads(sess["section_started_at"] or "{}")
        sec_submitted = json.loads(sess["section_submitted"] or "{}")
        merged_answers = json.loads(sess["answers_json"] or "{}")
        # Cập nhật đáp án mới gửi lên (bảo toàn đáp án các phần trước)
        for subj, qmap in (body.answers or {}).items():
            if isinstance(qmap, dict):
                merged_answers.setdefault(subj, {}).update(qmap)
        merged_flags = json.loads(sess["flags_json"] or "{}")
        merged_flags.update(body.flags or {})

        sec_submitted[body.section] = True
        cur_idx = int(sess["current_section_idx"] or 0)
        now_ms = int(time.time() * 1000)

        # Kiểm tra còn phần tiếp theo không
        next_idx = cur_idx + 1
        if next_idx < len(sec_order):
            next_sec = sec_order[next_idx]
            if next_sec not in sec_started:
                sec_started[next_sec] = now_ms
            cursor.execute("""
                UPDATE exam_sessions
                SET current_section_idx = %s, section_started_at = %s, section_submitted = %s,
                    answers_json = %s, flags_json = %s, updated_at = now()
                WHERE id = %s
                RETURNING *
            """, (next_idx, json.dumps(sec_started), json.dumps(sec_submitted),
                  json.dumps(merged_answers, ensure_ascii=False), json.dumps(merged_flags), sess["id"]))
            updated = cursor.fetchone()
            conn.commit()
            return {
                "completed": False,
                "session": _serialize_hsa_session(dict(updated), hsa_cfg, ex.get("pdf_url") or ""),
            }

        # Đã nộp phần cuối -> chấm toàn bài và lưu vào exam_submissions
        cursor.execute("""
            SELECT subject, q_number, q_type, cluster_label, correct_answer, explanation
            FROM question_items WHERE owner_type = 'exam' AND owner_id = %s
        """, (exam_id,))
        q_items = [dict(r) for r in cursor.fetchall()]

        hsa_mode = sess["hsa_mode"]
        tot_corr, tot_q, sec_scores, wrong_list = score_hsa_answers(hsa_cfg, q_items, merged_answers, hsa_mode, sel_sci)
        answered = sum(v["answered"] for v in sec_scores.values())
        score_10 = round((tot_corr / tot_q) * 10, 2) if tot_q > 0 else 0.0
        first_started = sec_started.get(sec_order[0]) if sec_order else now_ms
        time_taken = max(0, int((now_ms - int(first_started or now_ms)) / 1000))
        st_id = user.get("student_id")
        st_code = _get_student_code(cursor, st_id)
        late = is_late_submission(ex.get("due_date"))

        cursor.execute("SELECT id, COALESCE(attempts, 1) AS attempts FROM exam_submissions WHERE exam_id = %s AND user_id = %s",
                       (exam_id, user["id"]))
        existing_sub = cursor.fetchone()
        ans_json = json.dumps(merged_answers, ensure_ascii=False)
        wrong_json = json.dumps(wrong_list, ensure_ascii=False)
        sec_scores_json = json.dumps(sec_scores, ensure_ascii=False)
        sel_sci_json = json.dumps(sel_sci, ensure_ascii=False)

        if existing_sub:
            attempts = int(existing_sub["attempts"] or 1) + 1
            sub_id = existing_sub["id"]
            cursor.execute("""
                UPDATE exam_submissions
                SET student_id=%s, student_code=%s, student_name=%s, answer_text=%s,
                    raw_score=%s, max_score=%s, score=%s,
                    correct_count=%s, total_questions=%s, answered_count=%s, wrong_questions=%s,
                    is_late=%s, attempts=%s, time_taken=%s,
                    exam_mode='hsa', hsa_mode=%s, selected_sciences=%s, section_scores=%s,
                    created_at=now()
                WHERE id=%s
            """, (st_id, st_code, user["full_name"], ans_json,
                  tot_corr, tot_q, score_10,
                  tot_corr, tot_q, answered, wrong_json,
                  late, attempts, time_taken,
                  hsa_mode, sel_sci_json, sec_scores_json, sub_id))
        else:
            cursor.execute("""
                INSERT INTO exam_submissions (exam_id, user_id, student_id, student_code, student_name, answer_text,
                                              raw_score, max_score, score, correct_count, total_questions, answered_count,
                                              wrong_questions, is_late, attempts, time_taken,
                                              exam_mode, hsa_mode, selected_sciences, section_scores, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 1, %s, 'hsa', %s, %s, %s, now())
                RETURNING id
            """, (exam_id, user["id"], st_id, st_code, user["full_name"], ans_json,
                  tot_corr, tot_q, score_10,
                  tot_corr, tot_q, answered, wrong_json,
                  late, time_taken,
                  hsa_mode, sel_sci_json, sec_scores_json))
            sub_id = cursor.fetchone()["id"]

        cursor.execute("""
            UPDATE exam_sessions
            SET status = 'submitted', section_submitted = %s, answers_json = %s, flags_json = %s, updated_at = now()
            WHERE id = %s
        """, (json.dumps(sec_submitted), ans_json, json.dumps(merged_flags), sess["id"]))
        conn.commit()

    return {
        "completed": True,
        "submission_id": sub_id,
        "raw_score": tot_corr,
        "max_score": tot_q,
        "score": score_10,
        "correct_count": tot_corr,
        "total_questions": tot_q,
        "answered_count": answered,
        "wrong_questions": wrong_list,
        "section_scores": sec_scores,
        "selected_sciences": sel_sci,
        "time_taken": time_taken,
        "is_late": late,
    }

@app.post("/api/exams/{exam_id}/hsa/reset")
def reset_hsa_session(exam_id: int, user: dict = Depends(get_current_user)):
    with db() as (conn, cursor):
        cursor.execute("DELETE FROM exam_sessions WHERE user_id = %s AND exam_id = %s AND status = 'in_progress'",
                       (user["id"], exam_id))
        conn.commit()
    return {"ok": True}

