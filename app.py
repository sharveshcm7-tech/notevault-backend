import os, sqlite3, hashlib, secrets
from datetime import datetime
from functools import wraps
from werkzeug.utils import secure_filename
from flask import Flask, request, jsonify, send_from_directory, g, session
from flask_cors import CORS

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', secrets.token_hex(32))

# ── Config ────────────────────────────────────────────────────────────────
BASE_DIR     = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
DATABASE      = os.path.join(BASE_DIR, 'notes.db')
ALLOWED_EXT   = {'pdf','ppt','pptx','doc','docx','png','jpg','jpeg'}
MAX_MB        = 50

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = MAX_MB * 1024 * 1024

# Allow requests from the React frontend (set FRONTEND_URL in env on Render)
CORS(app, supports_credentials=True,
     origins=[os.environ.get('FRONTEND_URL', 'http://localhost:3000')])

# ── DB helpers ────────────────────────────────────────────────────────────
def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(e=None):
    db = g.pop('db', None)
    if db: db.close()

def init_db():
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    db.executescript(f"""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            department TEXT NOT NULL,
            semester INTEGER NOT NULL,
            role TEXT DEFAULT 'student',
            created_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            subject TEXT NOT NULL,
            semester INTEGER NOT NULL,
            topic TEXT NOT NULL,
            description TEXT,
            filename TEXT NOT NULL,
            original_name TEXT NOT NULL,
            filetype TEXT NOT NULL,
            filesize INTEGER NOT NULL,
            uploader_id INTEGER NOT NULL,
            status TEXT DEFAULT 'pending',
            download_count INTEGER DEFAULT 0,
            created_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY(uploader_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS ratings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            note_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            stars INTEGER NOT NULL CHECK(stars BETWEEN 1 AND 5),
            comment TEXT,
            created_at TEXT DEFAULT (datetime('now')),
            UNIQUE(note_id, user_id),
            FOREIGN KEY(note_id) REFERENCES notes(id),
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        INSERT OR IGNORE INTO users (name,email,password,department,semester,role)
        VALUES ('Admin','admin@campus.edu','{hash_pw('admin123')}','Administration',0,'admin');
    """)
    db.commit()
    db.close()

def hash_pw(p): return hashlib.sha256(p.encode()).hexdigest()

def row_to_dict(row): return dict(row) if row else None

def allowed(filename):
    return '.' in filename and filename.rsplit('.',1)[1].lower() in ALLOWED_EXT

# ── Auth helpers ──────────────────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def dec(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
        return f(*args, **kwargs)
    return dec

def admin_required(f):
    @wraps(f)
    def dec(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
        if session.get('role') != 'admin':
            return jsonify({'error': 'Admin access required'}), 403
        return f(*args, **kwargs)
    return dec

def note_stats(note_id, db):
    r = db.execute(
        'SELECT COALESCE(AVG(stars),0) as avg, COUNT(*) as cnt FROM ratings WHERE note_id=?',
        (note_id,)
    ).fetchone()
    return float(r['avg']), int(r['cnt'])

# ── Auth routes ───────────────────────────────────────────────────────────
@app.route('/api/auth/register', methods=['POST'])
def register():
    d = request.json
    db = get_db()
    if db.execute('SELECT id FROM users WHERE email=?', (d['email'].lower(),)).fetchone():
        return jsonify({'error': 'Email already registered'}), 400
    db.execute(
        'INSERT INTO users (name,email,password,department,semester) VALUES (?,?,?,?,?)',
        (d['name'], d['email'].lower(), hash_pw(d['password']), d['department'], int(d['semester']))
    )
    db.commit()
    user = row_to_dict(db.execute('SELECT * FROM users WHERE email=?', (d['email'].lower(),)).fetchone())
    session['user_id'] = user['id']
    session['role']    = user['role']
    user.pop('password')
    return jsonify({'user': user}), 201

@app.route('/api/auth/login', methods=['POST'])
def login():
    d = request.json
    db = get_db()
    user = row_to_dict(db.execute(
        'SELECT * FROM users WHERE email=? AND password=?',
        (d['email'].lower(), hash_pw(d['password']))
    ).fetchone())
    if not user:
        return jsonify({'error': 'Invalid email or password'}), 401
    session['user_id'] = user['id']
    session['role']    = user['role']
    user.pop('password')
    return jsonify({'user': user})

@app.route('/api/auth/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({'ok': True})

@app.route('/api/auth/me')
def me():
    if 'user_id' not in session:
        return jsonify({'user': None})
    db = get_db()
    user = row_to_dict(db.execute('SELECT * FROM users WHERE id=?', (session['user_id'],)).fetchone())
    if user: user.pop('password')
    return jsonify({'user': user})

# ── Notes routes ──────────────────────────────────────────────────────────
@app.route('/api/notes')
@login_required
def list_notes():
    db   = get_db()
    q    = request.args.get('q','')
    subj = request.args.get('subject','')
    sem  = request.args.get('semester','')
    sort = request.args.get('sort','newest')

    sql    = """SELECT n.*, u.name as uploader_name FROM notes n
                JOIN users u ON n.uploader_id=u.id WHERE n.status='approved'"""
    params = []
    if q:
        sql += ' AND (n.title LIKE ? OR n.subject LIKE ? OR n.topic LIKE ? OR n.description LIKE ? OR u.name LIKE ?)'
        params.extend([f'%{q}%']*5)
    if subj:
        sql += ' AND n.subject=?'; params.append(subj)
    if sem:
        sql += ' AND n.semester=?'; params.append(int(sem))
    if sort == 'popular': sql += ' ORDER BY n.download_count DESC'
    elif sort == 'rating': sql += ' ORDER BY n.created_at DESC'
    else: sql += ' ORDER BY n.created_at DESC'

    notes = [row_to_dict(r) for r in db.execute(sql, params).fetchall()]
    for n in notes:
        n['avg_rating'], n['rating_count'] = note_stats(n['id'], db)
    return jsonify({'notes': notes})

@app.route('/api/notes/<int:nid>')
@login_required
def get_note(nid):
    db = get_db()
    note = row_to_dict(db.execute(
        """SELECT n.*, u.name as uploader_name, u.department as uploader_dept
           FROM notes n JOIN users u ON n.uploader_id=u.id
           WHERE n.id=? AND n.status='approved'""", (nid,)
    ).fetchone())
    if not note: return jsonify({'error': 'Not found'}), 404
    note['avg_rating'], note['rating_count'] = note_stats(nid, db)
    reviews = [row_to_dict(r) for r in db.execute(
        """SELECT r.*, u.name as reviewer_name FROM ratings r
           JOIN users u ON r.user_id=u.id WHERE r.note_id=? ORDER BY r.created_at DESC""", (nid,)
    ).fetchall()]
    user_rating = row_to_dict(db.execute(
        'SELECT * FROM ratings WHERE note_id=? AND user_id=?', (nid, session['user_id'])
    ).fetchone())
    return jsonify({'note': note, 'reviews': reviews, 'user_rating': user_rating})

@app.route('/api/notes/upload', methods=['POST'])
@login_required
def upload_note():
    if 'file' not in request.files:
        return jsonify({'error': 'No file'}), 400
    file = request.files['file']
    if not file.filename or not allowed(file.filename):
        return jsonify({'error': 'Invalid file type'}), 400
    filename    = secure_filename(file.filename)
    ext         = filename.rsplit('.',1)[1].lower()
    unique_name = f"{secrets.token_hex(8)}_{filename}"
    filepath    = os.path.join(app.config['UPLOAD_FOLDER'], unique_name)
    file.save(filepath)
    filesize = os.path.getsize(filepath)
    db = get_db()
    db.execute(
        """INSERT INTO notes (title,subject,semester,topic,description,filename,
           original_name,filetype,filesize,uploader_id) VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (request.form['title'], request.form['subject'], int(request.form['semester']),
         request.form['topic'], request.form.get('description',''),
         unique_name, filename, ext, filesize, session['user_id'])
    )
    db.commit()
    return jsonify({'ok': True, 'message': 'Uploaded! Pending admin approval.'}), 201

@app.route('/api/notes/<int:nid>/download')
@login_required
def download_note(nid):
    db   = get_db()
    note = row_to_dict(db.execute('SELECT * FROM notes WHERE id=? AND status="approved"', (nid,)).fetchone())
    if not note: return jsonify({'error': 'Not found'}), 404
    db.execute('UPDATE notes SET download_count=download_count+1 WHERE id=?', (nid,))
    db.commit()
    return send_from_directory(app.config['UPLOAD_FOLDER'], note['filename'],
                               as_attachment=True, download_name=note['original_name'])

@app.route('/api/notes/<int:nid>/rate', methods=['POST'])
@login_required
def rate_note(nid):
    d    = request.json
    db   = get_db()
    existing = db.execute('SELECT id FROM ratings WHERE note_id=? AND user_id=?',
                          (nid, session['user_id'])).fetchone()
    if existing:
        db.execute('UPDATE ratings SET stars=?,comment=? WHERE id=?',
                   (d['stars'], d.get('comment',''), existing['id']))
    else:
        db.execute('INSERT INTO ratings (note_id,user_id,stars,comment) VALUES (?,?,?,?)',
                   (nid, session['user_id'], d['stars'], d.get('comment','')))
    db.commit()
    return jsonify({'ok': True})

@app.route('/api/notes/<int:nid>', methods=['DELETE'])
@login_required
def delete_note(nid):
    db   = get_db()
    note = row_to_dict(db.execute('SELECT * FROM notes WHERE id=?', (nid,)).fetchone())
    if not note: return jsonify({'error': 'Not found'}), 404
    if note['uploader_id'] != session['user_id'] and session.get('role') != 'admin':
        return jsonify({'error': 'Unauthorized'}), 403
    fp = os.path.join(app.config['UPLOAD_FOLDER'], note['filename'])
    if os.path.exists(fp): os.remove(fp)
    db.execute('DELETE FROM ratings WHERE note_id=?', (nid,))
    db.execute('DELETE FROM notes WHERE id=?', (nid,))
    db.commit()
    return jsonify({'ok': True})

# ── Dashboard stats ───────────────────────────────────────────────────────
@app.route('/api/dashboard')
@login_required
def dashboard():
    db = get_db()
    stats = row_to_dict(db.execute("""
        SELECT
          (SELECT COUNT(*) FROM notes WHERE status='approved')  as total_notes,
          (SELECT COUNT(*) FROM users WHERE role='student')     as total_users,
          (SELECT COALESCE(SUM(download_count),0) FROM notes)   as total_downloads,
          (SELECT COUNT(DISTINCT subject) FROM notes WHERE status='approved') as total_subjects
    """).fetchone())
    subjects = [r['subject'] for r in db.execute(
        "SELECT DISTINCT subject FROM notes WHERE status='approved' ORDER BY subject"
    ).fetchall()]
    my_uploads = db.execute(
        'SELECT COUNT(*) as c FROM notes WHERE uploader_id=?', (session['user_id'],)
    ).fetchone()['c']
    recent = [row_to_dict(r) for r in db.execute("""
        SELECT n.*, u.name as uploader_name FROM notes n
        JOIN users u ON n.uploader_id=u.id
        WHERE n.status='approved' ORDER BY n.created_at DESC LIMIT 12
    """).fetchall()]
    for n in recent:
        n['avg_rating'], n['rating_count'] = note_stats(n['id'], db)
    return jsonify({'stats': stats, 'subjects': subjects,
                    'recent': recent, 'my_uploads': my_uploads})

# ── Profile ───────────────────────────────────────────────────────────────
@app.route('/api/profile', methods=['GET'])
@login_required
def get_profile():
    db   = get_db()
    user = row_to_dict(db.execute('SELECT * FROM users WHERE id=?', (session['user_id'],)).fetchone())
    user.pop('password')
    uploads  = db.execute('SELECT COUNT(*) as c FROM notes WHERE uploader_id=?', (session['user_id'],)).fetchone()['c']
    received = db.execute('SELECT COALESCE(SUM(download_count),0) as c FROM notes WHERE uploader_id=?', (session['user_id'],)).fetchone()['c']
    return jsonify({'user': user, 'upload_count': uploads, 'downloads_received': received})

@app.route('/api/profile', methods=['PUT'])
@login_required
def update_profile():
    d  = request.json
    db = get_db()
    db.execute('UPDATE users SET name=?,department=?,semester=? WHERE id=?',
               (d['name'], d['department'], int(d['semester']), session['user_id']))
    db.commit()
    return jsonify({'ok': True})

# ── My Notes ──────────────────────────────────────────────────────────────
@app.route('/api/my-notes')
@login_required
def my_notes():
    db = get_db()
    notes = [row_to_dict(r) for r in db.execute(
        'SELECT * FROM notes WHERE uploader_id=? ORDER BY created_at DESC', (session['user_id'],)
    ).fetchall()]
    for n in notes:
        n['avg_rating'], n['rating_count'] = note_stats(n['id'], db)
    return jsonify({'notes': notes})

# ── Admin routes ──────────────────────────────────────────────────────────
@app.route('/api/admin/stats')
@admin_required
def admin_stats():
    db    = get_db()
    stats = row_to_dict(db.execute("""
        SELECT
          (SELECT COUNT(*) FROM notes WHERE status='pending')  as pending,
          (SELECT COUNT(*) FROM notes WHERE status='approved') as approved,
          (SELECT COUNT(*) FROM users WHERE role='student')    as students,
          (SELECT COALESCE(SUM(download_count),0) FROM notes)  as downloads
    """).fetchone())
    pending = [row_to_dict(r) for r in db.execute("""
        SELECT n.*, u.name as uploader_name FROM notes n
        JOIN users u ON n.uploader_id=u.id WHERE n.status='pending'
        ORDER BY n.created_at DESC
    """).fetchall()]
    all_notes = [row_to_dict(r) for r in db.execute("""
        SELECT n.*, u.name as uploader_name FROM notes n
        JOIN users u ON n.uploader_id=u.id ORDER BY n.created_at DESC LIMIT 30
    """).fetchall()]
    users = [row_to_dict(r) for r in db.execute(
        'SELECT id,name,email,department,semester,role,created_at FROM users ORDER BY created_at DESC'
    ).fetchall()]
    return jsonify({'stats': stats, 'pending': pending, 'all_notes': all_notes, 'users': users})

@app.route('/api/admin/notes/<int:nid>/approve', methods=['POST'])
@admin_required
def approve_note(nid):
    db = get_db()
    db.execute('UPDATE notes SET status="approved" WHERE id=?', (nid,))
    db.commit()
    return jsonify({'ok': True})

@app.route('/api/admin/users/<int:uid>', methods=['DELETE'])
@admin_required
def delete_user(uid):
    if uid == session['user_id']:
        return jsonify({'error': "Can't delete yourself"}), 400
    db = get_db()
    db.execute('DELETE FROM users WHERE id=?', (uid,))
    db.commit()
    return jsonify({'ok': True})

# ── Subjects list ─────────────────────────────────────────────────────────
@app.route('/api/subjects')
@login_required
def subjects():
    db   = get_db()
    rows = db.execute(
        "SELECT DISTINCT subject FROM notes WHERE status='approved' ORDER BY subject"
    ).fetchall()
    return jsonify({'subjects': [r['subject'] for r in rows]})

# ── Bootstrap ─────────────────────────────────────────────────────────────
with app.app_context():
    init_db()

if __name__ == '__main__':
    app.run(debug=True, port=5000)
