import os, sqlite3, secrets, time
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, jsonify, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

APP_SECRET = os.environ.get("SECRET_KEY")
if not APP_SECRET:
    APP_SECRET = "dev-" + secrets.token_hex(32)
app = Flask(__name__)
app.secret_key = APP_SECRET
app.config.update(MAX_CONTENT_LENGTH=20*1024*1024, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE","0")=="1")
DB = os.environ.get("DATABASE_PATH", "infogram.db")
UPLOAD = os.environ.get("UPLOAD_FOLDER", "uploads")
os.makedirs(UPLOAD, exist_ok=True)
ALLOWED = {"pdf"}

def db():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL, display_name TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS surveys(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, title TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'draft', total_seconds INTEGER, public_token TEXT UNIQUE NOT NULL, created REAL NOT NULL, FOREIGN KEY(user_id) REFERENCES users(id));
        CREATE TABLE IF NOT EXISTS questions(id INTEGER PRIMARY KEY, survey_id INTEGER NOT NULL, body TEXT NOT NULL, pdf_file TEXT, seconds INTEGER, position INTEGER NOT NULL, FOREIGN KEY(survey_id) REFERENCES surveys(id) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS options(id INTEGER PRIMARY KEY, question_id INTEGER NOT NULL, label TEXT NOT NULL, position INTEGER NOT NULL, FOREIGN KEY(question_id) REFERENCES questions(id) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS responses(id INTEGER PRIMARY KEY, survey_id INTEGER NOT NULL, student_name TEXT NOT NULL, started REAL NOT NULL, finished REAL NOT NULL, FOREIGN KEY(survey_id) REFERENCES surveys(id));
        CREATE TABLE IF NOT EXISTS answers(id INTEGER PRIMARY KEY, response_id INTEGER NOT NULL, question_id INTEGER NOT NULL, option_id INTEGER NOT NULL, FOREIGN KEY(response_id) REFERENCES responses(id) ON DELETE CASCADE, FOREIGN KEY(question_id) REFERENCES questions(id), FOREIGN KEY(option_id) REFERENCES options(id));
        """)
init_db()

def owner_required(fn):
    @wraps(fn)
    def w(*a,**kw):
        if "user_id" not in session: return redirect(url_for("login"))
        return fn(*a,**kw)
    return w

@app.get("/")
def index():
    return render_template("home.html")

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method=="POST":
        u=request.form.get("username","").strip()
        p=request.form.get("password","")
        n=request.form.get("display_name","").strip()
        if len(u)<3 or len(p)<8 or not n:
            flash("نام نمایشی و نام کاربری (حداقل ۳ نویسه) و رمز (حداقل ۸ نویسه) لازم است.")
        else:
            try:
                with db() as c: c.execute("INSERT INTO users(username,password,display_name) VALUES(?,?,?)",(u,generate_password_hash(p),n))
                flash("حساب ساخته شد؛ اکنون وارد شوید."); return redirect(url_for("login"))
            except sqlite3.IntegrityError: flash("این نام کاربری قبلاً ثبت شده است.")
    return render_template("auth.html", mode="register")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        with db() as c: user=c.execute("SELECT * FROM users WHERE username=?",(request.form.get("username","").strip(),)).fetchone()
        if user and check_password_hash(user["password"],request.form.get("password","")):
            session.clear(); session["user_id"]=user["id"]; session["display_name"]=user["display_name"]
            return redirect(url_for("dashboard"))
        flash("نام کاربری یا رمز عبور نادرست است.")
    return render_template("auth.html", mode="login")

@app.get("/logout")
def logout():
    session.clear(); return redirect(url_for("index"))

@app.get("/dashboard")
@owner_required
def dashboard():
    with db() as c: surveys=c.execute("SELECT * FROM surveys WHERE user_id=? ORDER BY created DESC",(session["user_id"],)).fetchall()
    return render_template("dashboard.html", surveys=surveys)

@app.route("/survey/new", methods=["GET","POST"])
@owner_required
def new_survey():
    if request.method=="POST":
        title=request.form.get("title","").strip()
        total=request.form.get("total_seconds") or None
        try: total=int(total) if total else None
        except: total=None
        if not title: flash("عنوان پرسشنامه الزامی است.")
        else:
            token=secrets.token_urlsafe(9)
            with db() as c:
                cur=c.execute("INSERT INTO surveys(user_id,title,total_seconds,public_token,created) VALUES(?,?,?,?,?)",(session["user_id"],title,total,token,time.time()))
                sid=cur.lastrowid
            return redirect(url_for("edit_survey",sid=sid))
    return render_template("new_survey.html")

@app.route("/survey/<int:sid>/edit", methods=["GET","POST"])
@owner_required
def edit_survey(sid):
    with db() as c:
        s=c.execute("SELECT * FROM surveys WHERE id=? AND user_id=?",(sid,session["user_id"])).fetchone()
        if not s: abort(404)
        if request.method=="POST":
            body=request.form.get("body","").strip()
            labels=[x.strip() for x in request.form.getlist("option") if x.strip()]
            secs=request.form.get("seconds") or None
            try: secs=int(secs) if secs else None
            except: secs=None
            if not body or len(labels)<2:
                flash("متن سؤال و دست‌کم دو گزینه لازم است.")
            else:
                pdf=None
                f=request.files.get("pdf")
                if f and f.filename:
                    if not f.filename.lower().endswith(".pdf"): flash("فقط فایل PDF مجاز است."); return redirect(request.url)
                    pdf=secrets.token_hex(12)+".pdf"; f.save(os.path.join(UPLOAD,pdf))
                cur=c.execute("INSERT INTO questions(survey_id,body,pdf_file,seconds,position) VALUES(?,?,?,?,?)",(sid,body,pdf,secs,c.execute("SELECT COUNT(*) FROM questions WHERE survey_id=?",(sid,)).fetchone()[0]+1))
                qid=cur.lastrowid
                c.executemany("INSERT INTO options(question_id,label,position) VALUES(?,?,?)",[(qid,x,i+1) for i,x in enumerate(labels)])
                flash("سؤال اضافه شد.")
        qs=c.execute("SELECT * FROM questions WHERE survey_id=? ORDER BY position",(sid,)).fetchall()
        opts={q["id"]:c.execute("SELECT * FROM options WHERE question_id=? ORDER BY position",(q["id"],)).fetchall() for q in qs}
    return render_template("edit_survey.html",survey=s,questions=qs,options=opts)

@app.post("/survey/<int:sid>/status")
@owner_required
def survey_status(sid):
    status=request.form.get("status")
    if status not in ("draft","live","closed"): abort(400)
    with db() as c: c.execute("UPDATE surveys SET status=? WHERE id=? AND user_id=?",(status,sid,session["user_id"]))
    return redirect(url_for("edit_survey",sid=sid))

@app.get("/survey/<int:sid>/results")
@owner_required
def results(sid):
    with db() as c:
        s=c.execute("SELECT * FROM surveys WHERE id=? AND user_id=?",(sid,session["user_id"])).fetchone()
        if not s: abort(404)
        qs=c.execute("SELECT * FROM questions WHERE survey_id=? ORDER BY position",(sid,)).fetchall()
        total=c.execute("SELECT COUNT(*) FROM responses WHERE survey_id=?",(sid,)).fetchone()[0]
        data=[]
        for q in qs:
            rows=c.execute("""SELECT o.id,o.label,COUNT(a.id) n, GROUP_CONCAT(r.student_name, '، ') names
                              FROM options o LEFT JOIN answers a ON a.option_id=o.id
                              LEFT JOIN responses r ON r.id=a.response_id
                              WHERE o.question_id=? GROUP BY o.id ORDER BY o.position""",(q["id"],)).fetchall()
            data.append((q,[(r, round(100*r["n"]/total,1) if total else 0) for r in rows]))
        students=c.execute("SELECT student_name,finished FROM responses WHERE survey_id=? ORDER BY finished DESC",(sid,)).fetchall()
    return render_template("results.html",survey=s,total=total,data=data,students=students)

@app.get("/s/<token>")
def student_entry(token):
    with db() as c: s=c.execute("SELECT * FROM surveys WHERE public_token=?",(token,)).fetchone()
    if not s or s["status"]!="live": return render_template("closed.html")
    return render_template("student_name.html",survey=s)

@app.post("/s/<token>/start")
def student_start(token):
    name=request.form.get("name","").strip()
    with db() as c:
        s=c.execute("SELECT * FROM surveys WHERE public_token=? AND status='live'",(token,)).fetchone()
        if not s: abort(404)
        qs=c.execute("SELECT * FROM questions WHERE survey_id=? ORDER BY position",(s["id"],)).fetchall()
        if not qs: flash("این پرسشنامه هنوز سؤالی ندارد."); return redirect(url_for("student_entry",token=token))
        if not name: flash("نام و نام خانوادگی را وارد کنید."); return redirect(url_for("student_entry",token=token))
        session["exam"]={"survey":s["id"],"name":name,"started":time.time(),"token":token}
    return redirect(url_for("take_survey",token=token))

@app.get("/s/<token>/take")
def take_survey(token):
    ex=session.get("exam")
    if not ex or ex.get("token")!=token: return redirect(url_for("student_entry",token=token))
    with db() as c:
        s=c.execute("SELECT * FROM surveys WHERE public_token=? AND status='live'",(token,)).fetchone()
        if not s: return render_template("closed.html")
        qs=c.execute("SELECT * FROM questions WHERE survey_id=? ORDER BY position",(s["id"],)).fetchall()
        data=[(q,c.execute("SELECT * FROM options WHERE question_id=? ORDER BY position",(q["id"],)).fetchall()) for q in qs]
    return render_template("take.html",survey=s,data=data,started=ex["started"])

@app.post("/s/<token>/submit")
def submit(token):
    ex=session.get("exam")
    if not ex or ex.get("token")!=token: abort(403)
    now=time.time()
    with db() as c:
        s=c.execute("SELECT * FROM surveys WHERE public_token=? AND status='live'",(token,)).fetchone()
        if not s: return render_template("closed.html")
        if s["total_seconds"] and now-ex["started"]>s["total_seconds"]:
            session.pop("exam",None); return render_template("expired.html")
        qs=c.execute("SELECT * FROM questions WHERE survey_id=? ORDER BY position",(s["id"],)).fetchall()
        for q in qs:
            if q["seconds"] and now-ex["started"] > sum((x["seconds"] or 0) for x in qs if x["position"]<q["position"]) + q["seconds"]:
                session.pop("exam",None); return render_template("expired.html")
        cur=c.execute("INSERT INTO responses(survey_id,student_name,started,finished) VALUES(?,?,?,?)",(s["id"],ex["name"],ex["started"],now))
        rid=cur.lastrowid
        for q in qs:
            oid=request.form.get("q_"+str(q["id"]))
            if oid:
                valid=c.execute("SELECT id FROM options WHERE id=? AND question_id=?",(oid,q["id"])).fetchone()
                if valid: c.execute("INSERT INTO answers(response_id,question_id,option_id) VALUES(?,?,?)",(rid,q["id"],oid))
    session.pop("exam",None)
    return render_template("thanks.html")

@app.get("/uploads/<filename>")
@owner_required
def uploaded(filename):
    return send_from_directory(UPLOAD,filename,as_attachment=False)

@app.errorhandler(413)
def too_large(e): return "حجم فایل بیش از حد مجاز است (۲۰ مگابایت).",413

if __name__=="__main__":
    app.run(host="0.0.0.0",port=int(os.environ.get("PORT",5000)),debug=False)
