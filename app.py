"""CreditGuard AI — educational credit-card fraud screening, not a banking decision system."""
import csv
import io
import json
import os
import re
import secrets
import sqlite3
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from flask import Flask, abort, flash, g, redirect, render_template, request, Response, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
from ml.engine import FIELDS, MODEL, METRICS, ROOT, predict as ai_predict, train as ai_train, validate

app=Flask(__name__)
app.config.update(SECRET_KEY=os.getenv('CREDITGUARD_SECRET_KEY',secrets.token_hex(32)),MAX_CONTENT_LENGTH=3*1024*1024,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax')
DB=ROOT/'instance'/'creditguard.db'
DB.parent.mkdir(exist_ok=True)

def db():
    if 'db' not in g:
        g.db=sqlite3.connect(DB,timeout=15)
        g.db.row_factory=sqlite3.Row
        g.db.execute('PRAGMA foreign_keys=ON')
    return g.db

@app.teardown_appcontext
def close_db(_):
    con=g.pop('db',None)
    if con: con.close()

def now(): return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')

def init_db():
    with sqlite3.connect(DB) as con:
        con.executescript('''
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE NOT NULL,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL DEFAULT 'user',created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS predictions(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL,created TEXT NOT NULL,source TEXT NOT NULL,inputs TEXT NOT NULL,score REAL NOT NULL,risk TEXT NOT NULL,reasons TEXT NOT NULL,review_status TEXT NOT NULL DEFAULT 'unreviewed',review_note TEXT NOT NULL DEFAULT '',FOREIGN KEY(user_id) REFERENCES users(id));
        CREATE TABLE IF NOT EXISTS notices(id INTEGER PRIMARY KEY,title TEXT NOT NULL,body TEXT NOT NULL,created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audits(id INTEGER PRIMARY KEY,user_id INTEGER,event TEXT NOT NULL,created TEXT NOT NULL);
        ''')
        if not con.execute('SELECT 1 FROM users WHERE username=?',('admin',)).fetchone():
            con.execute('INSERT INTO users(username,email,password_hash,role,created) VALUES(?,?,?,?,?)',('admin','admin@creditguard.local',generate_password_hash('admin'),'admin',now()))
        if not con.execute('SELECT 1 FROM notices').fetchone():
            con.execute('INSERT INTO notices(title,body,created) VALUES(?,?,?)',('Fraud screening is advisory','Predictions require human investigation. Never use this educational tool to block a genuine payment automatically.',now()))
        con.commit()

init_db()

@app.before_request
def prepare():
    if 'csrf' not in session: session['csrf']=secrets.token_urlsafe(24)
    if request.method=='POST' and request.form.get('_csrf')!=session['csrf']:
        abort(400,description='Form security token missing or invalid. Reload the page.')
    g.user=None
    if session.get('uid'):
        g.user=db().execute('SELECT id,username,email,role FROM users WHERE id=?',(session['uid'],)).fetchone()
        if g.user is None: session.clear()

@app.context_processor
def inject(): return {'fields':FIELDS,'me':g.get('user'),'csrf_token':session.get('csrf'),'now':now()}

def audit(event):
    db().execute('INSERT INTO audits(user_id,event,created) VALUES(?,?,?)',(g.user['id'] if g.user else None,event,now()));db().commit()

def login_required(fn):
    @wraps(fn)
    def inner(*args,**kwargs):
        if not g.user: return redirect(url_for('login'))
        return fn(*args,**kwargs)
    return inner

def admin_only(fn):
    @wraps(fn)
    @login_required
    def inner(*args,**kwargs):
        if g.user['role']!='admin': abort(403)
        return fn(*args,**kwargs)
    return inner

@app.route('/')
def index(): return redirect(url_for('dashboard') if g.user else url_for('login'))

@app.route('/register',methods=['GET','POST'])
def register():
    if request.method=='POST':
        username=request.form.get('username','').strip().lower();email=request.form.get('email','').strip().lower();password=request.form.get('password','')
        if not re.fullmatch(r'[a-z][a-z0-9_]{2,24}',username): flash('Username: 3–25 letters, digits or underscores; start with a letter.','error')
        elif not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',email): flash('Enter a valid email address.','error')
        elif len(password)<8: flash('Password must be at least 8 characters.','error')
        else:
            try:
                db().execute('INSERT INTO users(username,email,password_hash,role,created) VALUES(?,?,?,?,?)',(username,email,generate_password_hash(password),'user',now()));db().commit()
                flash('Account created. Please sign in.','success');return redirect(url_for('login'))
            except sqlite3.IntegrityError: flash('Username or email is already registered.','error')
    return render_template('auth.html',mode='register')

@app.route('/login',methods=['GET','POST'])
def login():
    if request.method=='POST':
        username=request.form.get('username','').strip().lower();password=request.form.get('password','')
        u=db().execute('SELECT * FROM users WHERE username=? OR email=?',(username,username)).fetchone()
        if u and check_password_hash(u['password_hash'],password):
            session.clear();session['uid']=u['id'];session['csrf']=secrets.token_urlsafe(24)
            return redirect(url_for('dashboard'))
        flash('Invalid login credentials.','error')
    return render_template('auth.html',mode='login')

@app.route('/logout',methods=['POST'])
@login_required
def logout():session.clear();return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    admin=g.user['role']=='admin';scope='' if admin else ' WHERE user_id=?';params=() if admin else (g.user['id'],)
    rows=db().execute('SELECT risk,COUNT(*) as n FROM predictions'+scope+' GROUP BY risk',params).fetchall()
    counts={x['risk']:x['n'] for x in rows}
    total=sum(counts.values())
    latest=db().execute('SELECT p.*,u.username FROM predictions p JOIN users u ON u.id=p.user_id '+('' if admin else 'WHERE p.user_id=? ')+'ORDER BY p.id DESC LIMIT 8',params).fetchall()
    notices=db().execute('SELECT * FROM notices ORDER BY id DESC LIMIT 5').fetchall()
    users=db().execute("SELECT COUNT(*) FROM users WHERE role='user'").fetchone()[0] if admin else None
    return render_template('dashboard.html',total=total,counts=counts,latest=latest,notices=notices,users=users)

DEFAULTS={'amount':'8500','hour':'23','distance_home_km':'125','distance_last_km':'95','amount_to_median_ratio':'4.2','online':'1','international':'1','failed_attempts':'2','card_age_days':'120','trusted_device':'0','transactions_last_hour':'6','repeat_merchant':'0'}
LABELS={'amount':'Transaction amount (₹)','hour':'Hour of transaction (0–23)','distance_home_km':'Distance from home (km)','distance_last_km':'Distance from last transaction (km)','amount_to_median_ratio':'Amount / typical spending','online':'Online purchase (0 or 1)','international':'International transaction (0 or 1)','failed_attempts':'Recent failed attempts','card_age_days':'Card age in days','trusted_device':'Trusted device (0 or 1)','transactions_last_hour':'Transactions in last hour','repeat_merchant':'Known merchant (0 or 1)'}

@app.route('/predict',methods=['GET','POST'])
@login_required
def predict_page():
    result=None;vals=dict(DEFAULTS)
    if request.method=='POST':
        vals={k:request.form.get(k,'') for k in FIELDS}
        try:
            data=validate(vals);result=ai_predict(data)
            con=db();con.execute('INSERT INTO predictions(user_id,created,source,inputs,score,risk,reasons) VALUES(?,?,?,?,?,?,?)',(g.user['id'],now(),'manual',json.dumps(data),result['score'],result['risk'],json.dumps(result['reasons'])));con.commit()
            result['id']=con.execute('SELECT last_insert_rowid()').fetchone()[0]
        except (ValueError,RuntimeError) as err: flash(str(err),'error')
    return render_template('predict.html',vals=vals,labels=LABELS,result=result)

@app.route('/batch',methods=['GET','POST'])
@login_required
def batch():
    summary=None;errors=[]
    if request.method=='POST':
        upload=request.files.get('file')
        if not upload or not secure_filename(upload.filename).lower().endswith('.csv'):
            flash('Choose a .csv file.','error')
        else:
            try:
                decoded=upload.read(2*1024*1024+1)
                if len(decoded)>2*1024*1024: raise ValueError('CSV is limited to 2 MB')
                reader=csv.DictReader(io.StringIO(decoded.decode('utf-8-sig')))
                if not reader.fieldnames or any(k not in reader.fieldnames for k in FIELDS): raise ValueError('CSV columns must include all 12 required fields.')
                processed=[]
                for i,row in enumerate(reader,2):
                    if i>501: raise ValueError('Maximum 500 rows per upload')
                    try: processed.append((validate(row),i))
                    except ValueError as e: errors.append(f'Row {i}: {e}')
                if errors: raise ValueError('Fix all invalid rows; no rows saved.')
                if not processed: raise ValueError('CSV contains no data rows')
                results=[(data,ai_predict(data)) for data,_ in processed]
                con=db()
                with con:
                    for data,r in results:
                        con.execute('INSERT INTO predictions(user_id,created,source,inputs,score,risk,reasons) VALUES(?,?,?,?,?,?,?)',(g.user['id'],now(),'batch',json.dumps(data),r['score'],r['risk'],json.dumps(r['reasons'])))
                summary={'count':len(results),'high':sum(r['risk']=='High' for _,r in results),'review':sum(r['risk']=='Review' for _,r in results),'low':sum(r['risk']=='Low' for _,r in results)}
            except (UnicodeDecodeError,ValueError,RuntimeError) as e:flash(str(e),'error')
    return render_template('batch.html',summary=summary,errors=errors)

@app.route('/history')
@login_required
def history():
    admin=g.user['role']=='admin'
    status=request.args.get('risk','')
    if status not in ('','High','Review','Low'):status=''
    sql='SELECT p.*,u.username FROM predictions p JOIN users u ON u.id=p.user_id WHERE 1=1';params=[]
    if not admin:sql+=' AND p.user_id=?';params.append(g.user['id'])
    if status:sql+=' AND p.risk=?';params.append(status)
    items=db().execute(sql+' ORDER BY p.id DESC LIMIT 300',params).fetchall()
    return render_template('history.html',items=items,risk=status)

@app.route('/transaction/<int:pid>')
@login_required
def transaction(pid):
    p=db().execute('SELECT p.*,u.username FROM predictions p JOIN users u ON p.user_id=u.id WHERE p.id=?',(pid,)).fetchone()
    if not p:abort(404)
    if g.user['role']!='admin' and p['user_id']!=g.user['id']:abort(403)
    return render_template('transaction.html',item=p,values=json.loads(p['inputs']),reasons=json.loads(p['reasons']),labels=LABELS)

@app.route('/transaction/<int:pid>/review',methods=['POST'])
@admin_only
def review(pid):
    status=request.form.get('status','');note=request.form.get('note','').strip()[:500]
    if status not in ('unreviewed','under_review','confirmed_fraud','cleared'):abort(400)
    cur=db().execute('UPDATE predictions SET review_status=?,review_note=? WHERE id=?',(status,note,pid))
    db().commit()
    if cur.rowcount==0:abort(404)
    audit(f'Updated transaction #{pid} review to {status}')
    flash('Human review saved.','success');return redirect(url_for('transaction',pid=pid))

@app.route('/admin/train',methods=['GET','POST'])
@admin_only
def train_page():
    if request.method=='POST':
        try:
            up=request.files.get('dataset');path=ROOT/'datasets'/'transactions_synthetic.csv'
            if up and up.filename:
                if not secure_filename(up.filename).lower().endswith('.csv'): raise ValueError('Upload CSV only')
                raw=up.read(2*1024*1024+1)
                if len(raw)>2*1024*1024:raise ValueError('Max dataset size is 2 MB for this demo')
                path=ROOT/'datasets'/'admin_training.csv'
                # Write temporarily, verify training before adopting as current dataset
                tmp=ROOT/'datasets'/'upload_pending.csv';tmp.write_bytes(raw)
                metrics=ai_train(tmp)
                tmp.replace(path)
                # correct metadata in persisted model/metrics
                import joblib
                bundle=joblib.load(MODEL);bundle['data_source']=path.name;joblib.dump(bundle,MODEL)
                metrics['data_source']=path.name;metrics['synthetic_demo']=False;METRICS.write_text(json.dumps(metrics,indent=2))
            else:metrics=ai_train(path)
            audit('Retrained fraud classifier');flash(f"Training finished: test fraud F1 {metrics['f1_fraud']:.2f}",'success')
        except Exception as e:flash('Training failed: '+str(e),'error')
        return redirect(url_for('train_page'))
    metrics=json.loads(METRICS.read_text()) if METRICS.exists() else None
    return render_template('train.html',metrics=metrics)

@app.route('/admin/users')
@admin_only
def users(): return render_template('users.html',items=db().execute('SELECT id,username,email,role,created FROM users ORDER BY id').fetchall())

@app.route('/admin/notices',methods=['GET','POST'])
@admin_only
def notices():
    if request.method=='POST':
        title=request.form.get('title','').strip()[:100];body=request.form.get('body','').strip()[:1200]
        if not title or len(body)<10:flash('Add title and at least 10 characters of notice text.','error')
        else:
            db().execute('INSERT INTO notices(title,body,created) VALUES(?,?,?)',(title,body,now()));db().commit();audit('Published notice')
            flash('Announcement posted.','success');return redirect(url_for('notices'))
    return render_template('notices.html',items=db().execute('SELECT * FROM notices ORDER BY id DESC').fetchall())

@app.route('/admin/audit')
@admin_only
def audit_page():return render_template('audit.html',items=db().execute('SELECT a.*,u.username FROM audits a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 200').fetchall())

@app.route('/export.csv')
@login_required
def export():
    sql='SELECT p.id,u.username,p.created,p.source,p.score,p.risk,p.review_status,p.review_note FROM predictions p JOIN users u ON p.user_id=u.id';args=[]
    if g.user['role']!='admin':sql+=' WHERE p.user_id=?';args=[g.user['id']]
    sql+=' ORDER BY p.id DESC'
    rows=db().execute(sql,args).fetchall();buf=io.StringIO();writer=csv.writer(buf)
    writer.writerow(['id','user','created','source','score_percent','risk','review_status','review_note'])
    for row in rows:writer.writerow(tuple(row))
    return Response(buf.getvalue(),mimetype='text/csv',headers={'Content-Disposition':'attachment; filename=creditguard_report.csv','Cache-Control':'no-store'})

@app.route('/profile',methods=['GET','POST'])
@login_required
def profile():
    if request.method=='POST':
        old=request.form.get('old_password','');new=request.form.get('new_password','')
        full=db().execute('SELECT password_hash FROM users WHERE id=?',(g.user['id'],)).fetchone()
        if not check_password_hash(full['password_hash'],old):flash('Current password incorrect.','error')
        elif len(new)<8:flash('New password must be at least 8 characters.','error')
        else:
            db().execute('UPDATE users SET password_hash=? WHERE id=?',(generate_password_hash(new),g.user['id']));db().commit();audit('Changed password');flash('Password updated.','success')
    return render_template('profile.html')

@app.errorhandler(403)
def forbidden(e):return render_template('error.html',message='Access denied.'),403
@app.errorhandler(404)
def missing(e):return render_template('error.html',message='Page or record not found.'),404
@app.errorhandler(413)
def too_large(e):return render_template('error.html',message='Upload too large.'),413
@app.errorhandler(400)
def bad_request(e):return render_template('error.html',message='Bad request. Reload form and try again.'),400

if __name__=='__main__': app.run(host='127.0.0.1',port=int(os.getenv('PORT','5000')),debug=False)
