from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, send_file
)

import sqlite3
import os
import time
import csv
import io

from werkzeug.security import generate_password_hash, check_password_hash


app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "local-development-only-key")

DATABASE = os.path.join(os.path.dirname(__file__), "database.db")


# DATABASE CONNECTION
def get_db_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


# CREATE DATABASE
def create_database():

    conn = get_db_connection()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)

    columns = [
        row["name"]
        for row in conn.execute("PRAGMA table_info(users)").fetchall()
    ]

    if "role" not in columns:
        conn.execute("""
            ALTER TABLE users
            ADD COLUMN role TEXT NOT NULL DEFAULT 'student'
        """)

    if "register_number" not in columns:
        conn.execute("""
            ALTER TABLE users
            ADD COLUMN register_number TEXT
        """)

    conn.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        unique_student_register_number
        ON users(register_number)
        WHERE register_number IS NOT NULL
    """)

    admin = conn.execute("""
        SELECT id FROM users WHERE role = 'admin' LIMIT 1
    """).fetchone()

    # Create the first admin only when ADMIN_PASSWORD is configured.
    # Existing admin accounts and passwords are not changed.
    admin_password = os.environ.get("ADMIN_PASSWORD")

    if not admin and admin_password:
        conn.execute("""
            INSERT INTO users (username, email, password, role)
            VALUES (?, ?, ?, ?)
        """, (
            "QuizNest Admin",
            "admin@quiznest.local",
            generate_password_hash(admin_password),
            "admin"
        ))

    conn.execute("""
        CREATE TABLE IF NOT EXISTS subjects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subject_name TEXT NOT NULL,
            faculty_id INTEGER NOT NULL,
            FOREIGN KEY (faculty_id) REFERENCES users(id),
            UNIQUE(subject_name, faculty_id)
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS quizzes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            faculty_id INTEGER NOT NULL,
            subject_id INTEGER NOT NULL,
            quiz_title TEXT NOT NULL,
            duration INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'draft',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (faculty_id) REFERENCES users(id),
            FOREIGN KEY (subject_id) REFERENCES subjects(id)
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS questions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            quiz_id INTEGER NOT NULL,
            question_text TEXT NOT NULL,
            option_a TEXT NOT NULL,
            option_b TEXT NOT NULL,
            option_c TEXT NOT NULL,
            option_d TEXT NOT NULL,
            correct_option TEXT NOT NULL,
            FOREIGN KEY (quiz_id) REFERENCES quizzes(id)
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            quiz_id INTEGER NOT NULL,
            started_at REAL NOT NULL,
            submitted_at REAL,
            score INTEGER DEFAULT 0,
            total_questions INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'in_progress',
            UNIQUE(student_id, quiz_id),
            FOREIGN KEY (student_id) REFERENCES users(id),
            FOREIGN KEY (quiz_id) REFERENCES quizzes(id)
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS responses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            attempt_id INTEGER NOT NULL,
            question_id INTEGER NOT NULL,
            selected_option TEXT,
            is_correct INTEGER DEFAULT 0,
            FOREIGN KEY (attempt_id) REFERENCES attempts(id),
            FOREIGN KEY (question_id) REFERENCES questions(id),
            UNIQUE(attempt_id, question_id)
        )
    """)

    conn.commit()
    conn.close()


# ROLE CHECKS
def login_required():
    return "user_id" in session


def student_required():
    return (
        "user_id" in session
        and session.get("role") == "student"
    )


def faculty_required():
    return (
        "user_id" in session
        and session.get("role") == "faculty"
    )


def admin_required():
    return (
        "user_id" in session
        and session.get("role") == "admin"
    )


# HOME
@app.route("/")
def home():
    return render_template("index.html")


# PUBLIC INFORMATION PAGES
@app.route("/about")
def about():
    return render_template("about.html")


@app.route("/features")
def features():
    return render_template("features.html")


@app.route("/contact")
def contact():
    return render_template("contact.html")


# STUDENT REGISTRATION
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        register_number = request.form.get("register_number", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not all([username, register_number, email, password]):
            flash("Please fill all required fields.")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Passwords do not match.")
            return redirect(url_for("register"))

        conn = get_db_connection()

        try:
            conn.execute("""
                INSERT INTO users
                (username, register_number, email, password, role)
                VALUES (?, ?, ?, ?, 'student')
            """, (
                username,
                register_number,
                email,
                generate_password_hash(password)
            ))

            conn.commit()
            flash("Registration successful! Please login.")
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            flash("Email or Register Number already exists.")

        finally:
            conn.close()

    return render_template("register.html")


# LOGIN
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db_connection()

        user = conn.execute("""
            SELECT * FROM users WHERE email = ?
        """, (email,)).fetchone()

        conn.close()

        if user and check_password_hash(user["password"], password):

            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            return redirect(url_for("dashboard"))

        flash("Invalid email or password.")

    return render_template("login.html")


# DASHBOARD ROUTING
@app.route("/dashboard")
def dashboard():

    if not login_required():
        return redirect(url_for("login"))

    role = session.get("role")

    if role == "admin":
        return redirect(url_for("admin_dashboard"))

    if role == "faculty":
        return redirect(url_for("faculty_dashboard"))

    return redirect(url_for("student_dashboard"))


# ADMIN DASHBOARD
@app.route("/admin")
def admin_dashboard():

    if not admin_required():
        return redirect(url_for("login"))

    search = request.args.get("search", "").strip()
    conn = get_db_connection()

    faculty_list = conn.execute("""
        SELECT id, username, email
        FROM users
        WHERE role = 'faculty'
        ORDER BY id DESC
    """).fetchall()

    student_count = conn.execute("""
        SELECT COUNT(*) AS total
        FROM users WHERE role = 'student'
    """).fetchone()["total"]

    faculty_count = len(faculty_list)

    if search:
        search_term = f"%{search}%"

        student_list = conn.execute("""
            SELECT id, username, register_number, email
            FROM users
            WHERE role = 'student'
            AND (
                username LIKE ?
                OR register_number LIKE ?
                OR email LIKE ?
            )
            ORDER BY id DESC
        """, (search_term, search_term, search_term)).fetchall()

    else:
        student_list = conn.execute("""
            SELECT id, username, register_number, email
            FROM users
            WHERE role = 'student'
            ORDER BY id DESC
        """).fetchall()

    # Load quizzes whether or not the admin is searching.
    quiz_list = conn.execute("""
        SELECT
            q.id,
            q.quiz_title,
            q.duration,
            q.status,
            q.created_at,
            s.subject_name,
            u.username AS faculty_name
        FROM quizzes q
        LEFT JOIN subjects s ON q.subject_id = s.id
        LEFT JOIN users u ON q.faculty_id = u.id
        ORDER BY q.id DESC
    """).fetchall()

    quiz_count = len(quiz_list)

    conn.close()

    return render_template(
        "admin_dashboard.html",
        username=session["username"],
        faculty_list=faculty_list,
        student_list=student_list,
        quiz_list=quiz_list,
        student_count=student_count,
        faculty_count=faculty_count,
        quiz_count=quiz_count,
        search=search
    )


# CREATE FACULTY
@app.route("/admin/create-faculty", methods=["POST"])
def create_faculty():

    if not admin_required():
        return redirect(url_for("login"))

    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")

    if not username or not email or not password:
        flash("Please fill all faculty details.")
        return redirect(url_for("admin_dashboard"))

    if len(password) < 8:
        flash("Password must contain at least 8 characters.")
        return redirect(url_for("admin_dashboard"))

    if password != confirm_password:
        flash("Passwords do not match.")
        return redirect(url_for("admin_dashboard"))

    conn = get_db_connection()

    try:
        conn.execute("""
            INSERT INTO users (username, email, password, role)
            VALUES (?, ?, ?, 'faculty')
        """, (
            username,
            email,
            generate_password_hash(password)
        ))

        conn.commit()
        flash("Faculty account created successfully!")

    except sqlite3.IntegrityError:
        flash("This email is already registered.")

    finally:
        conn.close()

    return redirect(url_for("admin_dashboard"))


# FACULTY DASHBOARD
@app.route("/faculty")
def faculty_dashboard():

    if not faculty_required():
        return redirect(url_for("login"))

    conn = get_db_connection()

    subjects = conn.execute("""
        SELECT * FROM subjects
        WHERE faculty_id = ?
        ORDER BY subject_name
    """, (session["user_id"],)).fetchall()

    quizzes = conn.execute("""
        SELECT quizzes.*, subjects.subject_name
        FROM quizzes
        JOIN subjects ON quizzes.subject_id = subjects.id
        WHERE quizzes.faculty_id = ?
        ORDER BY quizzes.id DESC
    """, (session["user_id"],)).fetchall()

    conn.close()

    return render_template(
        "faculty_dashboard.html",
        username=session["username"],
        subjects=subjects,
        quizzes=quizzes
    )


# CREATE SUBJECT
@app.route("/faculty/create-subject", methods=["POST"])
def create_subject():

    if not faculty_required():
        return redirect(url_for("login"))

    subject_name = request.form.get("subject_name", "").strip()

    if not subject_name:
        flash("Please enter a subject name.")
        return redirect(url_for("faculty_dashboard"))

    conn = get_db_connection()

    try:
        conn.execute("""
            INSERT INTO subjects (subject_name, faculty_id)
            VALUES (?, ?)
        """, (subject_name, session["user_id"]))

        conn.commit()
        flash("Subject created successfully!")

    except sqlite3.IntegrityError:
        flash("This subject already exists in your account.")

    finally:
        conn.close()

    return redirect(url_for("faculty_dashboard"))


# CREATE QUIZ
@app.route("/faculty/create-quiz", methods=["GET", "POST"])
def create_quiz():

    if not faculty_required():
        return redirect(url_for("login"))

    conn = get_db_connection()

    subjects = conn.execute("""
        SELECT * FROM subjects
        WHERE faculty_id = ?
        ORDER BY subject_name
    """, (session["user_id"],)).fetchall()

    if request.method == "POST":

        subject_id = request.form.get("subject_id")
        quiz_title = request.form.get("quiz_title", "").strip()
        duration = request.form.get("duration", "").strip()
        action = request.form.get("action", "draft")

        question_texts = request.form.getlist("question[]")
        option_as = request.form.getlist("option_a[]")
        option_bs = request.form.getlist("option_b[]")
        option_cs = request.form.getlist("option_c[]")
        option_ds = request.form.getlist("option_d[]")
        correct_options = request.form.getlist("correct_option[]")

        if not subject_id or not quiz_title or not duration:
            flash("Please complete all quiz details.")
            conn.close()
            return redirect(url_for("create_quiz"))

        if not duration.isdigit() or int(duration) < 1:
            flash("Please enter a valid duration.")
            conn.close()
            return redirect(url_for("create_quiz"))

        if not question_texts:
            flash("Please add at least one question.")
            conn.close()
            return redirect(url_for("create_quiz"))

        if not (
            len(question_texts)
            == len(option_as)
            == len(option_bs)
            == len(option_cs)
            == len(option_ds)
            == len(correct_options)
        ):
            flash("Please complete every question and its options.")
            conn.close()
            return redirect(url_for("create_quiz"))

        subject = conn.execute("""
            SELECT id FROM subjects
            WHERE id = ? AND faculty_id = ?
        """, (subject_id, session["user_id"])).fetchone()

        if not subject:
            flash("Invalid subject selection.")
            conn.close()
            return redirect(url_for("create_quiz"))

        questions = []

        for i in range(len(question_texts)):

            values = [
                question_texts[i].strip(),
                option_as[i].strip(),
                option_bs[i].strip(),
                option_cs[i].strip(),
                option_ds[i].strip(),
                correct_options[i].strip().upper()
            ]

            if not all(values):
                flash("Please complete all question fields.")
                conn.close()
                return redirect(url_for("create_quiz"))

            if values[5] not in ["A", "B", "C", "D"]:
                flash("Please select a valid correct answer.")
                conn.close()
                return redirect(url_for("create_quiz"))

            questions.append(values)

        status = "published" if action == "publish" else "draft"

        try:
            cursor = conn.execute("""
                INSERT INTO quizzes
                (faculty_id, subject_id, quiz_title, duration, status)
                VALUES (?, ?, ?, ?, ?)
            """, (
                session["user_id"],
                subject_id,
                quiz_title,
                int(duration),
                status
            ))

            quiz_id = cursor.lastrowid

            for q in questions:
                conn.execute("""
                    INSERT INTO questions
                    (quiz_id, question_text, option_a, option_b,
                     option_c, option_d, correct_option)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (quiz_id, *q))

            conn.commit()
            flash("Quiz saved successfully!")

        except sqlite3.Error:
            conn.rollback()
            flash("Something went wrong while saving the quiz.")

        finally:
            conn.close()

        return redirect(url_for("faculty_dashboard"))

    conn.close()

    return render_template("create_quiz.html", subjects=subjects)


# FACULTY VIEW STUDENT RESULTS
@app.route("/faculty/quiz/<int:quiz_id>/results")
def faculty_quiz_results(quiz_id):

    if not faculty_required():
        return redirect(url_for("login"))

    conn = get_db_connection()

    quiz = conn.execute("""
        SELECT q.id, q.quiz_title, q.duration, q.status,
               s.subject_name
        FROM quizzes q
        JOIN subjects s ON q.subject_id = s.id
        WHERE q.id = ? AND q.faculty_id = ?
    """, (quiz_id, session["user_id"])).fetchone()

    if not quiz:
        conn.close()
        flash("Quiz not found or you don't have permission.")
        return redirect(url_for("faculty_dashboard"))

    results = conn.execute("""
        SELECT
            a.id AS attempt_id,
            u.username,
            u.register_number,
            a.score,
            a.total_questions,
            datetime(a.submitted_at, 'unixepoch', 'localtime')
                AS submitted_at
        FROM attempts a
        JOIN users u ON a.student_id = u.id
        WHERE a.quiz_id = ?
        AND a.status = 'submitted'
        ORDER BY a.submitted_at DESC
    """, (quiz_id,)).fetchall()

    conn.close()

    return render_template(
        "faculty_quiz_results.html",
        quiz=quiz,
        results=results
    )


# DOWNLOAD STUDENT RESULTS AS CSV
@app.route("/faculty/quiz/<int:quiz_id>/download")
def download_quiz_results(quiz_id):

    if not faculty_required():
        return redirect(url_for("login"))

    conn = get_db_connection()

    quiz = conn.execute("""
        SELECT q.quiz_title
        FROM quizzes q
        WHERE q.id = ? AND q.faculty_id = ?
    """, (quiz_id, session["user_id"])).fetchone()

    if not quiz:
        conn.close()
        flash("Quiz not found or permission denied.")
        return redirect(url_for("faculty_dashboard"))

    results = conn.execute("""
        SELECT
            u.username,
            u.register_number,
            a.score,
            a.total_questions,
            datetime(a.submitted_at, 'unixepoch', 'localtime')
                AS submitted_at
        FROM attempts a
        JOIN users u ON a.student_id = u.id
        WHERE a.quiz_id = ?
        AND a.status = 'submitted'
        ORDER BY a.submitted_at DESC
    """, (quiz_id,)).fetchall()

    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "Student Name",
        "Register Number",
        "Marks",
        "Total Questions",
        "Submitted Date"
    ])

    for student in results:

        writer.writerow([
            student["username"],
            student["register_number"] or "N/A",
            student["score"],
            student["total_questions"],
            student["submitted_at"] or "N/A"
        ])

    memory_file = io.BytesIO()
    memory_file.write(output.getvalue().encode("utf-8-sig"))
    memory_file.seek(0)

    output.close()

    return send_file(
        memory_file,
        mimetype="text/csv",
        as_attachment=True,
        download_name="QuizNest_Student_Results.csv"
    )


# STUDENT DASHBOARD
@app.route("/student")
def student_dashboard():

    if not student_required():
        return redirect(url_for("login"))

    conn = get_db_connection()
    student_id = session["user_id"]

    available_quizzes = conn.execute("""
        SELECT q.id, q.quiz_title, q.duration, s.subject_name,
               u.username AS faculty_name
        FROM quizzes q
        JOIN subjects s ON q.subject_id = s.id
        JOIN users u ON q.faculty_id = u.id
        WHERE q.status = 'published'
        AND q.id NOT IN (
            SELECT quiz_id FROM attempts WHERE student_id = ?
        )
        ORDER BY q.id DESC
    """, (student_id,)).fetchall()

    attempts = conn.execute("""
        SELECT a.id, a.score, a.total_questions, a.submitted_at,
               q.quiz_title, s.subject_name
        FROM attempts a
        JOIN quizzes q ON a.quiz_id = q.id
        JOIN subjects s ON q.subject_id = s.id
        WHERE a.student_id = ?
        AND a.status = 'submitted'
        ORDER BY a.id DESC
    """, (student_id,)).fetchall()

    conn.close()

    return render_template(
        "dashboard.html",
        username=session["username"],
        available_quizzes=available_quizzes,
        attempts=attempts
    )


# START OR CONTINUE QUIZ
@app.route("/attend/<int:quiz_id>", methods=["GET", "POST"])
def attend_quiz(quiz_id):

    if not student_required():
        return redirect(url_for("login"))

    conn = get_db_connection()
    student_id = session["user_id"]

    quiz = conn.execute("""
        SELECT q.*, s.subject_name
        FROM quizzes q
        JOIN subjects s ON q.subject_id = s.id
        WHERE q.id = ? AND q.status = 'published'
    """, (quiz_id,)).fetchone()

    if not quiz:
        conn.close()
        flash("Quiz is not available.")
        return redirect(url_for("student_dashboard"))

    attempt = conn.execute("""
        SELECT * FROM attempts
        WHERE student_id = ? AND quiz_id = ?
    """, (student_id, quiz_id)).fetchone()

    if attempt and attempt["status"] == "submitted":
        conn.close()
        return redirect(url_for("view_result", attempt_id=attempt["id"]))

    if not attempt:

        question_count = conn.execute("""
            SELECT COUNT(*) AS total
            FROM questions WHERE quiz_id = ?
        """, (quiz_id,)).fetchone()["total"]

        if question_count == 0:
            conn.close()
            flash("This quiz has no questions yet.")
            return redirect(url_for("student_dashboard"))

        cursor = conn.execute("""
            INSERT INTO attempts
            (student_id, quiz_id, started_at, total_questions, status)
            VALUES (?, ?, ?, ?, 'in_progress')
        """, (
            student_id,
            quiz_id,
            time.time(),
            question_count
        ))

        conn.commit()

        attempt = conn.execute("""
            SELECT * FROM attempts WHERE id = ?
        """, (cursor.lastrowid,)).fetchone()

    elapsed = time.time() - attempt["started_at"]
    remaining = max(0, int(quiz["duration"] * 60 - elapsed))

    if remaining <= 0:
        conn.close()
        return submit_quiz_internal(attempt["id"])

    questions = conn.execute("""
        SELECT id, question_text, option_a, option_b, option_c, option_d
        FROM questions
        WHERE quiz_id = ?
        ORDER BY id
    """, (quiz_id,)).fetchall()

    conn.close()

    return render_template(
        "attend_quiz.html",
        quiz=quiz,
        questions=questions,
        attempt=attempt,
        remaining=remaining
    )


# INTERNAL QUIZ SUBMISSION
def submit_quiz_internal(attempt_id):

    conn = get_db_connection()

    attempt = conn.execute("""
        SELECT * FROM attempts WHERE id = ?
    """, (attempt_id,)).fetchone()

    if not attempt:
        conn.close()
        return redirect(url_for("student_dashboard"))

    if attempt["status"] == "submitted":
        conn.close()
        return redirect(url_for("view_result", attempt_id=attempt_id))

    questions = conn.execute("""
        SELECT id, correct_option
        FROM questions WHERE quiz_id = ?
    """, (attempt["quiz_id"],)).fetchall()

    score = 0

    for question in questions:

        selected = request.form.get(str(question["id"]), "").upper()

        if selected not in ["A", "B", "C", "D"]:
            selected = ""

        is_correct = int(selected == question["correct_option"])

        if is_correct:
            score += 1

        conn.execute("""
            INSERT OR REPLACE INTO responses
            (attempt_id, question_id, selected_option, is_correct)
            VALUES (?, ?, ?, ?)
        """, (
            attempt_id,
            question["id"],
            selected,
            is_correct
        ))

    conn.execute("""
        UPDATE attempts
        SET score = ?, submitted_at = ?, status = 'submitted'
        WHERE id = ?
    """, (score, time.time(), attempt_id))

    conn.commit()
    conn.close()

    return redirect(url_for("view_result", attempt_id=attempt_id))


# SUBMIT QUIZ
@app.route("/submit/<int:attempt_id>", methods=["POST"])
def submit_quiz(attempt_id):

    if not student_required():
        return redirect(url_for("login"))

    conn = get_db_connection()

    attempt = conn.execute("""
        SELECT * FROM attempts
        WHERE id = ? AND student_id = ?
    """, (attempt_id, session["user_id"])).fetchone()

    if not attempt:
        conn.close()
        return redirect(url_for("student_dashboard"))

    if attempt["status"] == "submitted":
        conn.close()
        return redirect(url_for("view_result", attempt_id=attempt_id))

    conn.close()

    return submit_quiz_internal(attempt_id)


# VIEW STUDENT RESULT
@app.route("/result/<int:attempt_id>")
def view_result(attempt_id):

    if not student_required():
        return redirect(url_for("login"))

    conn = get_db_connection()

    attempt = conn.execute("""
        SELECT a.*, q.quiz_title, q.duration, s.subject_name
        FROM attempts a
        JOIN quizzes q ON a.quiz_id = q.id
        JOIN subjects s ON q.subject_id = s.id
        WHERE a.id = ? AND a.student_id = ?
    """, (attempt_id, session["user_id"])).fetchone()

    if not attempt or attempt["status"] != "submitted":
        conn.close()
        return redirect(url_for("student_dashboard"))

    conn.close()

    return render_template("result.html", attempt=attempt)


# LOGOUT
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


# Initialize tables for local runs and production WSGI servers.
create_database()


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=os.environ.get("FLASK_DEBUG", "0") == "1"
    )