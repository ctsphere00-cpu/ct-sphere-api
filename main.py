import os
import json
import base64
import hashlib
import hmac
from datetime import datetime, timedelta, timezone
import jwt
import psycopg2
from psycopg2.extras import RealDictCursor
from fastapi import FastAPI, HTTPException, Depends, Header, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from google import genai

app = FastAPI(title="CT Sphere API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

DATABASE_URL = os.getenv("DATABASE_URL")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
JWT_SECRET = os.getenv("JWT_SECRET", "ct-sphere-psgcas-2026-secure-jwt-key")
JWT_ALGORITHM = "HS256"
MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB limit

def get_db():
    return psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor)

# --- Password Hashing, HMAC Pass Signing & JWT Helpers ---
def hash_password(password: str) -> str:
    salt = os.urandom(16).hex()
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000).hex()
    return f"{salt}${dk}"

def verify_password(password: str, stored_hash: str) -> bool:
    if not stored_hash or "$" not in stored_hash:
        return False
    salt, dk = stored_hash.split("$", 1)
    check = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000).hex()
    return hmac.compare_digest(dk, check)

def generate_signed_od_code(od_id: int, student_id: int, event_date: str) -> str:
    msg = f"{od_id}:{student_id}:{event_date}".encode("utf-8")
    sig = hmac.new(JWT_SECRET.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:10].upper()
    return f"CTS-OD-{od_id}-{sig}"

def create_access_token(user: dict) -> str:
    payload = {
        "sub": str(user["id"]),
        "name": user["name"],
        "register_number": user["register_number"],
        "role": user["role"],
        "exp": datetime.now(timezone.utc) + timedelta(hours=12),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def get_current_user(authorization: str = Header(None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")
    token = authorization.split(" ", 1)[1]
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return {
            "id": int(payload["sub"]),
            "name": payload["name"],
            "register_number": payload.get("register_number", ""),
            "role": payload["role"],
        }
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Session expired. Please log in again.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid authentication token.")

async def encode_upload(file: UploadFile | None) -> tuple[str, str]:
    if not file or not file.filename:
        return "", ""
    raw = await file.read()
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=400, detail="File exceeds 5 MB limit.")
    mime = file.content_type or "application/octet-stream"
    b64 = base64.b64encode(raw).decode("utf-8")
    return file.filename, f"data:{mime};base64,{b64}"

# --- Role Permissions (Direct Student Placement Training; No Separate Placement Officer Role) ---
ROLE_PERMISSIONS = {
    "student": [
        "ai:query", "od:apply", "portfolio:submit",
        "placement:practice", "placement:generate_questions", "placement:guidance", "placement:apply"
    ],
    "advisor": [
        "ai:query", "ai:upload_doc", "od:approve_stage1",
        "portfolio:verify", "students:view_all", "academics:update"
    ],
    "hod": [
        "ai:query", "ai:upload_doc", "od:approve_stage2", "od:override_attendance",
        "portfolio:verify", "students:view_all", "academics:update",
        "placement:add_question", "placement:create_drive"
    ],
    "admin": [
        "ai:query", "ai:upload_doc", "od:apply", "od:approve_stage1", "od:approve_stage2",
        "od:override_attendance", "portfolio:submit", "portfolio:verify", "students:view_all", "academics:update",
        "placement:practice", "placement:generate_questions", "placement:guidance", "placement:add_question",
        "placement:create_drive", "placement:apply", "users:manage"
    ]
}

STAFF_ROLES = {"advisor", "hod", "admin"}

def require_perm(user: dict, perm: str):
    role = user.get("role", "")
    if perm not in ROLE_PERMISSIONS.get(role, []):
        raise HTTPException(status_code=403, detail=f"Access Denied: Role '{role}' lacks '{perm}'")

# --- Ready-Made PSGCAS OD Templates ---
OD_TEMPLATES = [
    {
        "id": "symposium",
        "title": "Technical Symposium / Hackathon",
        "subject": "Request for On-Duty (OD) Permission – Technical Event Participation",
        "body": (
            "From:\n{student_name}\nDepartment of Computer Technology\nPSG College of Arts & Science (PSGCAS)\n\n"
            "To:\nThe Head of the Department\nDepartment of Computer Technology\nPSG College of Arts & Science (PSGCAS)\n\n"
            "Through: The Class Advisor\n\n"
            "Respected Mam,\n\n"
            "Sub: Request for On-Duty (OD) permission – reg.\n\n"
            "I kindly request you to grant me On-Duty (OD) permission to participate in {event_name} scheduled on {event_date}. "
            "Participating in this technical event will enhance my practical skills and represent the Department of Computer Technology, PSGCAS.\n\n"
            "Thanking you.\n\nYours sincerely,\n{student_name}"
        )
    },
    {
        "id": "placement",
        "title": "Off-Campus Placement / Internship Drive",
        "subject": "Request for On-Duty (OD) Permission – Recruitment Drive",
        "body": (
            "From:\n{student_name}\nDepartment of Computer Technology\nPSG College of Arts & Science (PSGCAS)\n\n"
            "To:\nThe Head of the Department\nDepartment of Computer Technology\nPSG College of Arts & Science (PSGCAS)\n\n"
            "Through: The Class Advisor\n\n"
            "Respected Mam,\n\n"
            "Sub: Request for On-Duty (OD) permission for Placement / Internship Drive – reg.\n\n"
            "I have been shortlisted for the recruitment process of {event_name} on {event_date}. "
            "Kindly grant me On-Duty (OD) permission for the said date to attend the selection rounds.\n\n"
            "Thanking you.\n\nYours sincerely,\n{student_name}"
        )
    },
    {
        "id": "sports_cultural",
        "title": "Inter-College Sports / Cultural Representation",
        "subject": "Request for On-Duty (OD) Permission – Inter-Collegiate Event",
        "body": (
            "From:\n{student_name}\nDepartment of Computer Technology\nPSG College of Arts & Science (PSGCAS)\n\n"
            "To:\nThe Head of the Department\nDepartment of Computer Technology\nPSG College of Arts & Science (PSGCAS)\n\n"
            "Through: The Class Advisor\n\n"
            "Respected Mam,\n\n"
            "Sub: Request for On-Duty (OD) permission for Inter-Collegiate Representation – reg.\n\n"
            "I am representing PSG College of Arts & Science (PSGCAS) in {event_name} held on {event_date}. "
            "I kindly request On-Duty (OD) approval for my absence from regular classes on the event date.\n\n"
            "Thanking you.\n\nYours sincerely,\n{student_name}"
        )
    }
]

# --- Pydantic Schemas ---
class LoginRequest(BaseModel):
    identifier: str
    password: str

class SetPasswordRequest(BaseModel):
    user_id: int
    new_password: str

class UserCreate(BaseModel):
    name: str
    register_number: str
    email: str
    role: str = "student"
    cgpa: float = 0.0
    attendance_percent: float = 100.0
    active_backlogs: int = 0
    initial_password: str = "ctsphere123"

class AcademicMetricsUpdate(BaseModel):
    attendance_percent: float | None = None
    cgpa: float | None = None
    active_backlogs: int | None = None

class ChatQuery(BaseModel):
    question: str

class ODCreate(BaseModel):
    event_name: str
    event_date: str
    attendance_percent: float = 0.0
    template_type: str = "Technical Symposium / Hackathon"
    letter_body: str = ""

class QuestionCreate(BaseModel):
    category: str
    question: str
    option_a: str
    option_b: str
    option_c: str
    option_d: str
    correct_option: str

class QuestionGenerate(BaseModel):
    category: str
    count: int = 5

class CareerGuidanceInput(BaseModel):
    cgpa: float
    skills: str
    interest_area: str
    practice_score_percent: float

class DriveCreate(BaseModel):
    company_name: str
    role_title: str
    package_lpa: str
    min_cgpa: float
    max_backlogs: int

class DriveApply(BaseModel):
    drive_id: int

# --- Health & Auth Endpoints ---
@app.get("/health")
def health():
    return {"status": "online"}

@app.post("/api/auth/login")
def login(payload: LoginRequest):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """SELECT id, name, register_number, email, role, cgpa, attendance_percent, active_backlogs, password_hash 
           FROM users 
           WHERE LOWER(register_number) = LOWER(%s) OR LOWER(email) = LOWER(%s);""",
        (payload.identifier.strip(), payload.identifier.strip())
    )
    user = cur.fetchone()
    cur.close()
    conn.close()

    if not user or user["role"] not in ROLE_PERMISSIONS:
        raise HTTPException(status_code=401, detail="Invalid Register Number / Email or Password")

    if user["password_hash"] is None:
        if payload.password == "ctsphere123":
            conn = get_db()
            cur = conn.cursor()
            cur.execute("UPDATE users SET password_hash = %s WHERE id = %s;", (hash_password("ctsphere123"), user["id"]))
            conn.commit()
            cur.close()
            conn.close()
        else:
            raise HTTPException(status_code=401, detail="Account not initialized. Use default password 'ctsphere123'.")
    elif not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid Register Number / Email or Password")

    token = create_access_token(user)
    safe_user = {k: v for k, v in user.items() if k != "password_hash"}
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": safe_user,
        "permissions": ROLE_PERMISSIONS.get(user["role"], [])
    }

@app.post("/api/auth/set-password")
def set_password(payload: SetPasswordRequest, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin" and current_user["id"] != payload.user_id:
        raise HTTPException(status_code=403, detail="Not authorized to update this password.")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("UPDATE users SET password_hash = %s WHERE id = %s;", (hash_password(payload.new_password), payload.user_id))
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "Password updated successfully"}

# --- Admin Account Management & Staff Academic Metrics Updates ---
@app.post("/api/users")
def create_user(payload: UserCreate, current_user: dict = Depends(get_current_user)):
    require_perm(current_user, "users:manage")
    if payload.role not in ROLE_PERMISSIONS:
        raise HTTPException(status_code=400, detail="Invalid role specified.")
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """INSERT INTO users (name, register_number, email, role, cgpa, attendance_percent, active_backlogs, password_hash)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s);""",
            (
                payload.name.strip(),
                payload.register_number.strip(),
                payload.email.strip(),
                payload.role,
                payload.cgpa,
                payload.attendance_percent,
                payload.active_backlogs,
                hash_password(payload.initial_password),
            ),
        )
        conn.commit()
    except psycopg2.IntegrityError:
        conn.rollback()
        cur.close()
        conn.close()
        raise HTTPException(status_code=400, detail="Register Number or Email already exists.")
    cur.close()
    conn.close()
    return {"message": f"Account created for {payload.name} ({payload.register_number})"}

@app.delete("/api/users/{user_id}")
def delete_user(user_id: int, current_user: dict = Depends(get_current_user)):
    require_perm(current_user, "users:manage")
    if user_id == current_user["id"]:
        raise HTTPException(status_code=400, detail="You cannot delete your own active Admin account.")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("DELETE FROM users WHERE id = %s;", (user_id,))
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "User account removed"}

@app.patch("/api/users/{user_id}/academics")
def update_student_academics(user_id: int, payload: AcademicMetricsUpdate, current_user: dict = Depends(get_current_user)):
    require_perm(current_user, "academics:update")

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT name, attendance_percent, cgpa, active_backlogs FROM users WHERE id = %s AND role = 'student';", (user_id,))
    stu = cur.fetchone()
    if not stu:
        cur.close()
        conn.close()
        raise HTTPException(status_code=404, detail="Student not found.")

    new_att = max(0.0, min(100.0, round(payload.attendance_percent, 2))) if payload.attendance_percent is not None else float(stu["attendance_percent"])
    new_cgpa = max(0.0, min(10.0, round(payload.cgpa, 2))) if payload.cgpa is not None else float(stu["cgpa"])
    new_backlogs = max(0, payload.active_backlogs) if payload.active_backlogs is not None else int(stu["active_backlogs"])

    cur.execute(
        """UPDATE users 
           SET attendance_percent = %s, cgpa = %s, active_backlogs = %s 
           WHERE id = %s 
           RETURNING name, attendance_percent, cgpa, active_backlogs;""",
        (new_att, new_cgpa, new_backlogs, user_id),
    )
    updated = cur.fetchone()
    conn.commit()
    cur.close()
    conn.close()

    return {
        "message": f"Updated {updated['name']}: Att {updated['attendance_percent']}%, CGPA {updated['cgpa']}, Backlogs {updated['active_backlogs']}"
    }

# --- Scoped State Endpoint (Private Student Isolation) ---
@app.get("/api/state")
def get_all_state(current_user: dict = Depends(get_current_user)):
    role = current_user["role"]
    user_id = current_user["id"]
    is_staff = role in STAFF_ROLES

    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT * FROM knowledge_docs ORDER BY id DESC;")
    docs = cur.fetchall()
    cur.execute("SELECT * FROM practice_questions ORDER BY id DESC;")
    questions = cur.fetchall()
    cur.execute("SELECT * FROM placement_drives ORDER BY id DESC;")
    drives = cur.fetchall()

    if is_staff:
        cur.execute("SELECT id, name, register_number, email, role, cgpa, attendance_percent, active_backlogs FROM users WHERE role != 'tpo' ORDER BY id;")
        users = cur.fetchall()
        cur.execute("SELECT * FROM od_requests ORDER BY id DESC;")
        ods = cur.fetchall()
        cur.execute("SELECT * FROM achievements ORDER BY id DESC;")
        achievements = cur.fetchall()
        cur.execute("SELECT * FROM drive_applications;")
        applications = cur.fetchall()
    else:
        cur.execute("SELECT id, name, register_number, email, role, cgpa, attendance_percent, active_backlogs FROM users WHERE id = %s;", (user_id,))
        users = cur.fetchall()
        cur.execute("SELECT * FROM od_requests WHERE student_id = %s ORDER BY id DESC;", (user_id,))
        ods = cur.fetchall()
        cur.execute("SELECT * FROM achievements WHERE student_id = %s ORDER BY id DESC;", (user_id,))
        achievements = cur.fetchall()
        cur.execute("SELECT * FROM drive_applications WHERE student_id = %s;", (user_id,))
        applications = cur.fetchall()

    cur.close()
    conn.close()

    return {
        "current_user": current_user,
        "users": users,
        "docs": docs,
        "ods": ods,
        "achievements": achievements,
        "questions": questions,
        "drives": drives,
        "applications": applications,
        "od_templates": OD_TEMPLATES,
        "permissions": ROLE_PERMISSIONS.get(role, [])
    }

# --- AI Helpdesk & Knowledge Base File Upload/Delete ---
@app.post("/api/ai/ask")
def ask_ai(payload: ChatQuery, current_user: dict = Depends(get_current_user)):
    require_perm(current_user, "ai:query")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT title, category, content FROM knowledge_docs;")
    docs = cur.fetchall()
    cur.close()
    conn.close()

    context = "\n".join([f"[{d['category']} - {d['title']}]: {d['content']}" for d in docs])
    if GEMINI_API_KEY:
        client = genai.Client(api_key=GEMINI_API_KEY)
        prompt = f"You are the CT Sphere Department AI Assistant (PSGCAS). Answer strictly using the records below.\n\nRecords:\n{context}\n\nQuestion: {payload.question}"
        res = client.models.generate_content(model="gemini-3.5-flash-lite", contents=prompt)
        return {"answer": res.text}
    return {"answer": f"Indexed {len(docs)} documents. Set GEMINI_API_KEY on Render for live AI responses."}

@app.post("/api/ai/docs/upload")
async def upload_doc(
    title: str = Form(...),
    category: str = Form(...),
    content: str = Form(""),
    file: UploadFile | None = File(None),
    current_user: dict = Depends(get_current_user),
):
    require_perm(current_user, "ai:upload_doc")
    file_name, file_data = await encode_upload(file)
    final_content = content.strip() or (f"Attached official file: {file_name}" if file_name else "")
    if not final_content:
        raise HTTPException(status_code=400, detail="Provide circular text or attach a file.")

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """INSERT INTO knowledge_docs (title, category, content, uploaded_by, file_name, file_data)
           VALUES (%s, %s, %s, %s, %s, %s);""",
        (title.strip(), category.strip(), final_content, current_user["name"], file_name, file_data),
    )
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "Document & file indexed into Knowledge Base"}

@app.delete("/api/ai/docs/{doc_id}")
def delete_doc(doc_id: int, current_user: dict = Depends(get_current_user)):
    require_perm(current_user, "ai:upload_doc")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("DELETE FROM knowledge_docs WHERE id = %s;", (doc_id,))
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "Document removed from Knowledge Base"}

# --- OD Lifecycle: Templates -> 75% DB Check -> 2-Stage Approval -> Signed QR Pass, Public Verify & Delete ---
@app.get("/api/od/templates")
def get_od_templates(current_user: dict = Depends(get_current_user)):
    return {"templates": OD_TEMPLATES}

@app.post("/api/od")
def create_od(payload: ODCreate, current_user: dict = Depends(get_current_user)):
    require_perm(current_user, "od:apply")
    if not payload.event_name.strip() or not payload.event_date.strip():
        raise HTTPException(status_code=400, detail="Event name and event date are required.")

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT attendance_percent FROM users WHERE id = %s;", (current_user["id"],))
    user_row = cur.fetchone()
    actual_attendance = float(user_row["attendance_percent"]) if user_row else 0.0

    if actual_attendance < 75.0 and "od:override_attendance" not in ROLE_PERMISSIONS.get(current_user["role"], []):
        cur.close()
        conn.close()
        raise HTTPException(
            status_code=400,
            detail=f"Blocked: Your current attendance is {actual_attendance:.1f}%, which is below the 75.0% minimum requirement."
        )

    letter = payload.letter_body.strip()
    if not letter:
        matched = next((t for t in OD_TEMPLATES if t["title"] == payload.template_type), OD_TEMPLATES[0])
        letter = matched["body"].format(
            student_name=current_user["name"],
            event_name=payload.event_name,
            event_date=payload.event_date
        )

    cur.execute(
        """INSERT INTO od_requests 
           (student_id, student_name, event_name, event_date, attendance_at_apply, template_type, letter_body) 
           VALUES (%s, %s, %s, %s, %s, %s, %s);""",
        (current_user["id"], current_user["name"], payload.event_name, payload.event_date, actual_attendance, payload.template_type, letter)
    )
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "OD Submitted using PSGCAS template for Stage-1 Advisor Approval"}

@app.post("/api/od/{od_id}/stage1")
def approve_stage1(od_id: int, current_user: dict = Depends(get_current_user)):
    require_perm(current_user, "od:approve_stage1")
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "UPDATE od_requests SET status = 'PENDING_HOD', advisor_approved_at = NOW() WHERE id = %s;",
        (od_id,)
    )
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "Stage-1 Advisor Approval Granted. Forwarded to HOD."}

@app.post("/api/od/{od_id}/stage2")
def approve_stage2(od_id: int, current_user: dict = Depends(get_current_user)):
    require_perm(current_user, "od:approve_stage2")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, student_id, event_date FROM od_requests WHERE id = %s;", (od_id,))
    od = cur.fetchone()
    if not od:
        cur.close()
        conn.close()
        raise HTTPException(status_code=404, detail="OD record not found.")

    qr_hash = generate_signed_od_code(od["id"], od["student_id"], str(od["event_date"]))
    cur.execute(
        "UPDATE od_requests SET status = 'APPROVED', qr_code_hash = %s, hod_approved_at = NOW() WHERE id = %s;",
        (qr_hash, od_id)
    )
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "Final HOD Approval Granted & Official QR Pass Issued", "qr_hash": qr_hash}

@app.get("/api/od/{od_id}/issue")
def issue_od_pass(od_id: int, current_user: dict = Depends(get_current_user)):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """SELECT o.*, u.register_number 
           FROM od_requests o 
           LEFT JOIN users u ON o.student_id = u.id 
           WHERE o.id = %s;""",
        (od_id,)
    )
    od = cur.fetchone()
    cur.close()
    conn.close()

    if not od:
        raise HTTPException(status_code=404, detail="OD record not found.")
    if current_user["role"] not in STAFF_ROLES and od["student_id"] != current_user["id"]:
        raise HTTPException(status_code=403, detail="Access Denied: You can only view your own OD pass.")
    if od["status"] != "APPROVED":
        raise HTTPException(status_code=400, detail="Official OD Pass cannot be issued until both Advisor and HOD approve.")

    return {
        "pass_number": od["qr_code_hash"],
        "institution": "PSG College of Arts & Science (PSGCAS)",
        "department": "Department of Computer Technology",
        "student_name": od["student_name"],
        "register_number": od.get("register_number", ""),
        "student_id": od["student_id"],
        "template_type": od.get("template_type", "Official OD"),
        "event_name": od["event_name"],
        "event_date": str(od["event_date"]),
        "letter_body": od.get("letter_body", ""),
        "status": "OFFICIALLY ISSUED",
        "advisor_approved_at": str(od.get("advisor_approved_at") or "Verified"),
        "hod_approved_at": str(od.get("hod_approved_at") or "Verified"),
    }

@app.get("/api/od/verify/{pass_number}")
def verify_od_pass_public(pass_number: str):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """SELECT o.id, o.student_id, o.student_name, o.event_name, o.event_date, o.status,
                  o.qr_code_hash, o.advisor_approved_at, o.hod_approved_at, u.register_number
           FROM od_requests o
           LEFT JOIN users u ON o.student_id = u.id
           WHERE UPPER(o.qr_code_hash) = UPPER(%s);""",
        (pass_number.strip(),)
    )
    od = cur.fetchone()
    cur.close()
    conn.close()

    if not od or od["status"] != "APPROVED":
        raise HTTPException(status_code=404, detail="Invalid or unapproved OD Pass code.")

    expected = generate_signed_od_code(od["id"], od["student_id"], str(od["event_date"]))
    authentic = hmac.compare_digest(expected, od["qr_code_hash"])

    return {
        "valid": authentic,
        "pass_number": od["qr_code_hash"],
        "institution": "PSG College of Arts & Science (PSGCAS)",
        "department": "Department of Computer Technology",
        "student_name": od["student_name"],
        "register_number": od.get("register_number", ""),
        "event_name": od["event_name"],
        "event_date": str(od["event_date"]),
        "advisor_approved_at": str(od.get("advisor_approved_at") or "Verified"),
        "hod_approved_at": str(od.get("hod_approved_at") or "Verified"),
    }

@app.delete("/api/od/{od_id}")
def delete_od(od_id: int, current_user: dict = Depends(get_current_user)):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT student_id, status FROM od_requests WHERE id = %s;", (od_id,))
    od = cur.fetchone()
    if not od:
        cur.close()
        conn.close()
        raise HTTPException(status_code=404, detail="OD record not found.")

    if current_user["role"] not in {"hod", "admin"}:
        if od["student_id"] != current_user["id"] or od["status"] == "APPROVED":
            cur.close()
            conn.close()
            raise HTTPException(status_code=403, detail="Access Denied: Only HOD or Admin can delete approved or others' OD records.")

    cur.execute("DELETE FROM od_requests WHERE id = %s;", (od_id,))
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "OD record deleted"}

# --- Student Portfolio File Upload, Delete & Staff Verification ---
@app.post("/api/achievements/upload")
async def upload_achievement(
    title: str = Form(...),
    category: str = Form(...),
    skills: str = Form(...),
    proof_url: str = Form(""),
    file: UploadFile | None = File(None),
    current_user: dict = Depends(get_current_user),
):
    require_perm(current_user, "portfolio:submit")
    file_name, file_data = await encode_upload(file)

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """INSERT INTO achievements (student_id, student_name, title, category, skills, proof_url, file_name, file_data)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s);""",
        (current_user["id"], current_user["name"], title.strip(), category.strip(), skills.strip(), proof_url.strip(), file_name, file_data),
    )
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "Achievement & certificate uploaded to your private portfolio"}

@app.delete("/api/achievements/{ach_id}")
def delete_achievement(ach_id: int, current_user: dict = Depends(get_current_user)):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT student_id FROM achievements WHERE id = %s;", (ach_id,))
    row = cur.fetchone()
    if not row:
        cur.close()
        conn.close()
        raise HTTPException(status_code=404, detail="Portfolio item not found.")
    if current_user["role"] not in {"hod", "admin"} and row["student_id"] != current_user["id"]:
        cur.close()
        conn.close()
        raise HTTPException(status_code=403, detail="Access Denied: You can only delete your own portfolio items.")
    cur.execute("DELETE FROM achievements WHERE id = %s;", (ach_id,))
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "Portfolio item removed"}

@app.post("/api/achievements/{ach_id}/verify")
def verify_achievement(ach_id: int, current_user: dict = Depends(get_current_user)):
    require_perm(current_user, "portfolio:verify")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("UPDATE achievements SET verified = TRUE WHERE id = %s;", (ach_id,))
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "Portfolio Item Verified"}

# --- Direct Student Placement Practice & Career Guidance Hub ---
@app.post("/api/questions")
def add_question(payload: QuestionCreate, current_user: dict = Depends(get_current_user)):
    require_perm(current_user, "placement:add_question")
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO practice_questions (category, question, option_a, option_b, option_c, option_d, correct_option) VALUES (%s, %s, %s, %s, %s, %s, %s);",
        (payload.category, payload.question, payload.option_a, payload.option_b, payload.option_c, payload.option_d, payload.correct_option.upper())
    )
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "Practice Question Added"}

@app.post("/api/questions/generate")
def generate_questions(payload: QuestionGenerate, current_user: dict = Depends(get_current_user)):
    require_perm(current_user, "placement:generate_questions")
    if not GEMINI_API_KEY:
        raise HTTPException(status_code=400, detail="GEMINI_API_KEY not configured on server.")

    client = genai.Client(api_key=GEMINI_API_KEY)
    prompt = (
        f"Generate {payload.count} unique, placement-level multiple-choice questions for the category '{payload.category}' "
        f"(for B.Sc. / M.Sc. Computer Technology campus placements). "
        f"Return ONLY a valid raw JSON array with no markdown formatting or backticks. Each object must have exact keys: "
        f'"question", "option_a", "option_b", "option_c", "option_d", "correct_option" (where correct_option is "A", "B", "C", or "D").'
    )
    res = client.models.generate_content(model="gemini-3.5-flash-lite", contents=prompt)
    raw = res.text.strip().removeprefix("```json").removeprefix("```").removesuffix("```").strip()

    try:
        items = json.loads(raw)
    except Exception:
        raise HTTPException(status_code=500, detail="Failed to parse generated questions. Try again.")

    conn = get_db()
    cur = conn.cursor()
    for item in items:
        cur.execute(
            "INSERT INTO practice_questions (category, question, option_a, option_b, option_c, option_d, correct_option) VALUES (%s, %s, %s, %s, %s, %s, %s);",
            (payload.category, item["question"], item["option_a"], item["option_b"], item["option_c"], item["option_d"], item["correct_option"].upper()[:1])
        )
    conn.commit()
    cur.close()
    conn.close()
    return {"message": f"Generated and saved {len(items)} new {payload.category} questions!"}

@app.post("/api/career-guidance")
def career_guidance(payload: CareerGuidanceInput, current_user: dict = Depends(get_current_user)):
    require_perm(current_user, "placement:guidance")
    skills_lower = payload.skills.lower()
    if "python" in skills_lower or "ai" in skills_lower or "data" in skills_lower:
        role_match = "Data Scientist / AI & Backend Engineer"
        roadmap = "Focus on FastAPI, SQL optimization, System Design, and ML model deployment."
    elif "react" in skills_lower or "javascript" in skills_lower or "ui" in skills_lower:
        role_match = "Full-Stack Web Developer"
        roadmap = "Master React state management, REST API integration, TypeScript, and cloud CI/CD."
    elif "security" in skills_lower or "network" in skills_lower or "linux" in skills_lower:
        role_match = "Cybersecurity Analyst / Cloud Infrastructure Engineer"
        roadmap = "Focus on Linux administration, network protocols, OWASP Top 10, and cloud IAM."
    else:
        role_match = "Software Development Engineer (SDE-1)"
        roadmap = "Strengthen Data Structures & Algorithms, OOPs, DBMS, and core aptitude."

    readiness = "High Tier (Product Companies)" if payload.cgpa >= 8.0 and payload.practice_score_percent >= 70 else "Core Tier (Service & Growth Companies)"
    return {
        "recommended_role": role_match,
        "readiness_tier": readiness,
        "action_plan": roadmap
    }

@app.post("/api/drives")
def create_drive(payload: DriveCreate, current_user: dict = Depends(get_current_user)):
    require_perm(current_user, "placement:create_drive")
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO placement_drives (company_name, role_title, package_lpa, min_cgpa, max_backlogs) VALUES (%s, %s, %s, %s, %s);",
        (payload.company_name, payload.role_title, payload.package_lpa, payload.min_cgpa, payload.max_backlogs)
    )
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "Placement Drive Published"}

@app.post("/api/drives/apply")
def apply_drive(payload: DriveApply, current_user: dict = Depends(get_current_user)):
    require_perm(current_user, "placement:apply")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = %s;", (current_user["id"],))
    student = cur.fetchone()
    cur.execute("SELECT * FROM placement_drives WHERE id = %s;", (payload.drive_id,))
    drive = cur.fetchone()
    if not student or not drive:
        cur.close()
        conn.close()
        raise HTTPException(status_code=404, detail="Student or drive not found.")
    if float(student["cgpa"]) < float(drive["min_cgpa"]) or student["active_backlogs"] > drive["max_backlogs"]:
        cur.close()
        conn.close()
        raise HTTPException(status_code=400, detail="Ineligible: Does not meet CGPA or backlog criteria.")
    cur.execute("INSERT INTO drive_applications (drive_id, student_id) VALUES (%s, %s) ON CONFLICT DO NOTHING;", (payload.drive_id, current_user["id"]))
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "Applied successfully"}