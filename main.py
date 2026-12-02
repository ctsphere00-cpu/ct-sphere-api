import os
import json
import uuid
import psycopg2
from psycopg2.extras import RealDictCursor
from fastapi import FastAPI, HTTPException, Header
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

def get_db():
    return psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor)

ROLE_PERMISSIONS = {
    "student": ["ai:query", "od:apply", "portfolio:submit", "placement:practice", "placement:generate_questions", "placement:guidance", "placement:apply"],
    "advisor": ["ai:query", "ai:upload_doc", "od:approve_stage1", "portfolio:verify"],
    "tpo":     ["ai:query", "placement:add_question", "placement:create_drive", "placement:view_all"],
    "hod":     ["ai:query", "od:approve_stage2", "od:override_attendance"],
    "admin":   ["ai:query", "ai:upload_doc", "od:apply", "od:approve_stage1", "od:approve_stage2",
                "od:override_attendance", "portfolio:submit", "portfolio:verify",
                "placement:practice", "placement:generate_questions", "placement:guidance", "placement:add_question", "placement:create_drive", "placement:apply"]
}

def require_perm(role: str, perm: str):
    if perm not in ROLE_PERMISSIONS.get(role, []):
        raise HTTPException(status_code=403, detail=f"Access Denied: Role '{role}' lacks '{perm}'")

class ChatQuery(BaseModel):
    question: str

class DocCreate(BaseModel):
    title: str
    category: str
    content: str
    uploaded_by: str

class ODCreate(BaseModel):
    student_id: int
    student_name: str
    event_name: str
    event_date: str
    attendance_percent: float

class AchievementCreate(BaseModel):
    student_id: int
    student_name: str
    title: str
    category: str
    skills: str
    proof_url: str = ""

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
    student_id: int

@app.get("/health")
def health():
    return {"status": "online"}

@app.get("/api/state")
def get_all_state():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users ORDER BY id;")
    users = cur.fetchall()
    cur.execute("SELECT * FROM knowledge_docs ORDER BY id DESC;")
    docs = cur.fetchall()
    cur.execute("SELECT * FROM od_requests ORDER BY id DESC;")
    ods = cur.fetchall()
    cur.execute("SELECT * FROM achievements ORDER BY id DESC;")
    achievements = cur.fetchall()
    cur.execute("SELECT * FROM practice_questions ORDER BY id DESC;")
    questions = cur.fetchall()
    cur.execute("SELECT * FROM placement_drives ORDER BY id DESC;")
    drives = cur.fetchall()
    cur.execute("SELECT * FROM drive_applications;")
    applications = cur.fetchall()
    cur.close()
    conn.close()
    return {
        "users": users,
        "docs": docs,
        "ods": ods,
        "achievements": achievements,
        "questions": questions,
        "drives": drives,
        "applications": applications,
        "permissions": ROLE_PERMISSIONS
    }

@app.post("/api/ai/ask")
def ask_ai(payload: ChatQuery, x_role: str = Header("student")):
    require_perm(x_role, "ai:query")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT title, category, content FROM knowledge_docs;")
    docs = cur.fetchall()
    cur.close()
    conn.close()

    context = "\n".join([f"[{d['category']} - {d['title']}]: {d['content']}" for d in docs])
    if GEMINI_API_KEY:
        client = genai.Client(api_key=GEMINI_API_KEY)
        prompt = f"You are the CT Sphere Department AI Assistant. Answer strictly using the records below.\n\nRecords:\n{context}\n\nQuestion: {payload.question}"
        res = client.models.generate_content(model="gemini-3.5-flash-lite", contents=prompt)
        return {"answer": res.text}
    return {"answer": f"Indexed {len(docs)} documents. Set GEMINI_API_KEY on Render for live AI responses."}

@app.post("/api/ai/docs")
def add_doc(payload: DocCreate, x_role: str = Header("advisor")):
    require_perm(x_role, "ai:upload_doc")
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO knowledge_docs (title, category, content, uploaded_by) VALUES (%s, %s, %s, %s);",
        (payload.title, payload.category, payload.content, payload.uploaded_by)
    )
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "Document indexed into AI Helpdesk"}

@app.post("/api/od")
def create_od(payload: ODCreate, x_role: str = Header("student")):
    require_perm(x_role, "od:apply")
    if payload.attendance_percent < 75.0 and "od:override_attendance" not in ROLE_PERMISSIONS.get(x_role, []):
        raise HTTPException(status_code=400, detail="Blocked: Attendance below 75% minimum requirement.")
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO od_requests (student_id, student_name, event_name, event_date, attendance_at_apply) VALUES (%s, %s, %s, %s, %s);",
        (payload.student_id, payload.student_name, payload.event_name, payload.event_date, payload.attendance_percent)
    )
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "OD Submitted for Stage-1 Advisor Approval"}

@app.post("/api/od/{od_id}/stage1")
def approve_stage1(od_id: int, x_role: str = Header("advisor")):
    require_perm(x_role, "od:approve_stage1")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("UPDATE od_requests SET status = 'PENDING_HOD' WHERE id = %s;", (od_id,))
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "Stage-1 Approved. Forwarded to HOD."}

@app.post("/api/od/{od_id}/stage2")
def approve_stage2(od_id: int, x_role: str = Header("hod")):
    require_perm(x_role, "od:approve_stage2")
    qr_hash = f"CTS-OD-{uuid.uuid4().hex[:8].upper()}"
    conn = get_db()
    cur = conn.cursor()
    cur.execute("UPDATE od_requests SET status = 'APPROVED', qr_code_hash = %s WHERE id = %s;", (qr_hash, od_id))
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "Final HOD Approval Granted", "qr_hash": qr_hash}

@app.post("/api/achievements")
def add_achievement(payload: AchievementCreate, x_role: str = Header("student")):
    require_perm(x_role, "portfolio:submit")
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO achievements (student_id, student_name, title, category, skills, proof_url) VALUES (%s, %s, %s, %s, %s, %s);",
        (payload.student_id, payload.student_name, payload.title, payload.category, payload.skills, payload.proof_url)
    )
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "Achievement & proof added to portfolio"}

@app.post("/api/achievements/{ach_id}/verify")
def verify_achievement(ach_id: int, x_role: str = Header("advisor")):
    require_perm(x_role, "portfolio:verify")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("UPDATE achievements SET verified = TRUE WHERE id = %s;", (ach_id,))
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "Portfolio Item Verified"}

@app.post("/api/questions")
def add_question(payload: QuestionCreate, x_role: str = Header("tpo")):
    require_perm(x_role, "placement:add_question")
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
def generate_questions(payload: QuestionGenerate, x_role: str = Header("student")):
    require_perm(x_role, "placement:generate_questions")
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
def career_guidance(payload: CareerGuidanceInput, x_role: str = Header("student")):
    require_perm(x_role, "placement:guidance")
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
def create_drive(payload: DriveCreate, x_role: str = Header("tpo")):
    require_perm(x_role, "placement:create_drive")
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
def apply_drive(payload: DriveApply, x_role: str = Header("student")):
    require_perm(x_role, "placement:apply")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = %s;", (payload.student_id,))
    student = cur.fetchone()
    cur.execute("SELECT * FROM placement_drives WHERE id = %s;", (payload.drive_id,))
    drive = cur.fetchone()
    if float(student["cgpa"]) < float(drive["min_cgpa"]) or student["active_backlogs"] > drive["max_backlogs"]:
        raise HTTPException(status_code=400, detail="Ineligible: Does not meet CGPA or backlog criteria.")
    cur.execute("INSERT INTO drive_applications (drive_id, student_id) VALUES (%s, %s) ON CONFLICT DO NOTHING;", (payload.drive_id, payload.student_id))
    conn.commit()
    cur.close()
    conn.close()
    return {"message": "Applied successfully"}