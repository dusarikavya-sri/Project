"""WaterWise AI - CPU-friendly academic smart water management prototype."""
import os,csv,io,re,secrets,sqlite3,json
from pathlib import Path
from datetime import datetime,date
from functools import wraps
from flask import Flask,render_template,request,redirect,url_for,session,flash,Response,abort
from werkzeug.security import generate_password_hash,check_password_hash
from werkzeug.utils import secure_filename
from ml import COLS,train,forecast,screen_wastage,load,prepare

ROOT=Path(__file__).resolve().parent
DB=ROOT/'instance'/'waterwise.db'
ROOT.joinpath('instance').mkdir(exist_ok=True)
app=Flask(__name__)
app.config['SECRET_KEY']=os.environ.get('WATERWISE_SECRET') or secrets.token_hex(32)
app.config['MAX_CONTENT_LENGTH']=4*1024*1024

def conn():
    c=sqlite3.connect(DB,timeout=10)
    c.row_factory=sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    return c

def init_db():
    with conn() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE NOT NULL,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('admin','user')),created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS readings(id INTEGER PRIMARY KEY,day TEXT NOT NULL,zone TEXT NOT NULL,consumption_liters REAL NOT NULL,night_flow_lph REAL NOT NULL,temperature_c REAL NOT NULL,rainfall_mm REAL NOT NULL,source TEXT NOT NULL,UNIQUE(day,zone));
        CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL,zone TEXT NOT NULL,location TEXT NOT NULL,description TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'Submitted',response_note TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL,FOREIGN KEY(user_id) REFERENCES users(id));
        CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY,zone TEXT NOT NULL,title TEXT NOT NULL,message TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'Active',created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY,code TEXT UNIQUE NOT NULL,zone TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'Active',installed_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,user_id INTEGER,action TEXT NOT NULL,created_at TEXT NOT NULL);
        ''')
        if not db.execute('SELECT 1 FROM users WHERE role=?',('admin',)).fetchone():
            db.execute('INSERT INTO users(username,email,password_hash,role,created_at) VALUES(?,?,?,?,?)',('admin','admin@waterwise.local',generate_password_hash(os.environ.get('WATERWISE_ADMIN_PASSWORD','admin')),'admin',datetime.now().isoformat(timespec='seconds')))
        if not db.execute('SELECT 1 FROM readings LIMIT 1').fetchone():
            with (ROOT/'datasets'/'sample_water_usage.csv').open(newline='',encoding='utf-8') as f:
                db.executemany('INSERT INTO readings(day,zone,consumption_liters,night_flow_lph,temperature_c,rainfall_mm,source) VALUES(?,?,?,?,?,?,?)',[(r['date'],r['zone'],float(r['consumption_liters']),float(r['night_flow_lph']),float(r['temperature_c']),float(r['rainfall_mm']),'synthetic sample') for r in csv.DictReader(f)])
        if not db.execute('SELECT 1 FROM devices LIMIT 1').fetchone():
            db.executemany('INSERT INTO devices(code,zone,status,installed_at) VALUES(?,?,?,?)',[(f'SMART-{i+1:03d}',z,'Active',date.today().isoformat()) for i,z in enumerate(['North Ward','South Ward','East Ward','West Ward'])])

def audit(action):
    with conn() as db: db.execute('INSERT INTO audit(user_id,action,created_at) VALUES(?,?,?)',(session.get('uid'),action,datetime.now().isoformat(timespec='seconds')))

def login_required(fn):
    @wraps(fn)
    def inner(*a,**kw):
        if not session.get('uid'): return redirect(url_for('login'))
        return fn(*a,**kw)
    return inner

def admin_required(fn):
    @wraps(fn)
    @login_required
    def inner(*a,**kw):
        if session.get('role')!='admin': abort(403)
        return fn(*a,**kw)
    return inner

def csrf_check():
    if request.method=='POST' and not secrets.compare_digest(str(session.get('csrf','')),str(request.form.get('csrf',''))): abort(400,'Invalid form token')

@app.before_request
def before():
    session.setdefault('csrf',secrets.token_urlsafe(32))
    csrf_check()

@app.context_processor
def globals_(): return {'current_user':session.get('username'),'current_role':session.get('role'),'csrf_token':session.get('csrf'),'year':date.today().year}

def all_readings():
    with conn() as db: return [{'date':r['day'],'zone':r['zone'],'consumption_liters':r['consumption_liters'],'night_flow_lph':r['night_flow_lph'],'temperature_c':r['temperature_c'],'rainfall_mm':r['rainfall_mm']} for r in db.execute('SELECT * FROM readings ORDER BY day,zone')]

def zones():
    with conn() as db: return [r[0] for r in db.execute('SELECT DISTINCT zone FROM readings ORDER BY zone')]

@app.route('/')
def index(): return redirect(url_for('dashboard') if session.get('uid') else url_for('login'))

@app.route('/register',methods=['GET','POST'])
def register():
    if request.method=='POST':
        username=request.form.get('username','').strip();email=request.form.get('email','').strip().lower();password=request.form.get('password','')
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{2,24}',username): flash('Username must be 3-25 letters/digits/underscores starting with a letter.','error')
        elif not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',email): flash('Enter a valid email.','error')
        elif len(password)<8: flash('Use a password of at least 8 characters.','error')
        else:
            try:
                with conn() as db: db.execute('INSERT INTO users(username,email,password_hash,role,created_at) VALUES(?,?,?,?,?)',(username,email,generate_password_hash(password),'user',datetime.now().isoformat(timespec='seconds')))
                flash('Account created. Sign in.','success');return redirect(url_for('login'))
            except sqlite3.IntegrityError: flash('Username or email already registered.','error')
    return render_template('auth.html',mode='register')

@app.route('/login',methods=['GET','POST'])
def login():
    if request.method=='POST':
        name=request.form.get('identifier','').strip();password=request.form.get('password','')
        with conn() as db: user=db.execute('SELECT * FROM users WHERE username=? OR email=?',(name,name.lower())).fetchone()
        if user and check_password_hash(user['password_hash'],password):
            session.clear();session.update({'uid':user['id'],'username':user['username'],'role':user['role'],'csrf':secrets.token_urlsafe(32)})
            audit('Login');return redirect(url_for('dashboard'))
        flash('Invalid username/email or password.','error')
    return render_template('auth.html',mode='login')

@app.route('/logout',methods=['POST'])
@login_required
def logout():
    audit('Logout');session.clear();return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    with conn() as db:
        reading_count=db.execute('SELECT COUNT(*) FROM readings').fetchone()[0]
        report_count=db.execute('SELECT COUNT(*) FROM reports').fetchone()[0]
        device_count=db.execute('SELECT COUNT(*) FROM devices').fetchone()[0]
        alerts=db.execute("SELECT * FROM alerts WHERE status='Active' ORDER BY id DESC LIMIT 5").fetchall()
        recent=db.execute('SELECT day,zone,consumption_liters FROM readings ORDER BY day DESC LIMIT 12').fetchall()
        myreports=db.execute('SELECT COUNT(*) FROM reports WHERE user_id=?',(session['uid'],)).fetchone()[0]
    flags=screen_wastage(all_readings())
    return render_template('dashboard.html',readings=reading_count,reports=report_count,devices=device_count,active_alerts=alerts,recent=recent,flags=flags[:6],flag_count=len(flags),myreports=myreports)

@app.route('/analytics')
@login_required
def analytics():
    with conn() as db:
        stats=db.execute('SELECT zone, ROUND(SUM(consumption_liters),0) liters,ROUND(AVG(consumption_liters),0) average, COUNT(*) samples FROM readings GROUP BY zone ORDER BY zone').fetchall()
        latest=db.execute('SELECT day,SUM(consumption_liters) total FROM readings GROUP BY day ORDER BY day DESC LIMIT 14').fetchall()
    return render_template('analytics.html',stats=stats,latest=list(reversed(latest)),flags=screen_wastage(all_readings())[:20])

@app.route('/forecast',methods=['GET','POST'])
@login_required
def forecasting():
    result=None;chosen=request.form.get('zone') or (zones()[0] if zones() else '')
    days=int(request.form.get('days',7)) if request.form.get('days','7') in ('7','14','30') else 7
    if request.method=='POST':
        try: result=forecast(all_readings(),chosen,days)
        except Exception as e: flash(str(e),'error')
    pack=load()
    return render_template('forecast.html',zones=zones(),chosen=chosen,days=days,result=result,metrics=pack['metrics'] if pack else None)

@app.route('/wastage')
@login_required
def wastage(): return render_template('wastage.html',flags=screen_wastage(all_readings()))

@app.route('/reports',methods=['GET','POST'])
@login_required
def reports():
    if request.method=='POST':
        zone=request.form.get('zone','').strip();loc=request.form.get('location','').strip();msg=request.form.get('description','').strip()
        if zone not in zones() or not 3<=len(loc)<=120 or not 10<=len(msg)<=1000: flash('Select a zone, provide a location and at least 10 characters of detail.','error')
        else:
            with conn() as db: db.execute('INSERT INTO reports(user_id,zone,location,description,created_at) VALUES(?,?,?,?,?)',(session['uid'],zone,loc,msg,datetime.now().isoformat(timespec='seconds')))
            audit('Created water issue report');flash('Issue submitted for human review.','success');return redirect(url_for('reports'))
    with conn() as db:
        if session['role']=='admin': items=db.execute('SELECT reports.*,users.username FROM reports JOIN users ON users.id=reports.user_id ORDER BY reports.id DESC').fetchall()
        else:items=db.execute('SELECT reports.*,users.username FROM reports JOIN users ON users.id=reports.user_id WHERE reports.user_id=? ORDER BY reports.id DESC',(session['uid'],)).fetchall()
    return render_template('reports.html',items=items,zones=zones())

@app.route('/reports/<int:item_id>/update',methods=['POST'])
@admin_required
def update_report(item_id):
    state=request.form.get('status');note=request.form.get('note','').strip()[:500]
    if state not in ('Submitted','Investigating','Resolved','Rejected'): abort(400)
    with conn() as db: db.execute('UPDATE reports SET status=?,response_note=? WHERE id=?',(state,note,item_id))
    audit(f'Updated report {item_id} to {state}');flash('Report updated.','success');return redirect(url_for('reports'))

@app.route('/alerts',methods=['GET','POST'])
@login_required
def alerts():
    if request.method=='POST':
        if session['role']!='admin':abort(403)
        zone=request.form.get('zone','').strip();title=request.form.get('title','').strip();msg=request.form.get('message','').strip()
        if zone not in zones() or not 3<=len(title)<=100 or not 10<=len(msg)<=800: flash('Complete valid zone, title and message.','error')
        else:
            with conn() as db:db.execute('INSERT INTO alerts(zone,title,message,created_at) VALUES(?,?,?,?)',(zone,title,msg,datetime.now().isoformat(timespec='seconds')))
            audit('Published in-app alert');flash('Alert published in app (not SMS).','success');return redirect(url_for('alerts'))
    with conn() as db: items=db.execute('SELECT * FROM alerts ORDER BY id DESC').fetchall()
    return render_template('alerts.html',items=items,zones=zones())

@app.route('/alerts/<int:item_id>/close',methods=['POST'])
@admin_required
def close_alert(item_id):
    with conn() as db: db.execute("UPDATE alerts SET status='Closed' WHERE id=?",(item_id,))
    audit('Closed alert '+str(item_id));return redirect(url_for('alerts'))

@app.route('/devices',methods=['GET','POST'])
@admin_required
def devices():
    if request.method=='POST':
        code=request.form.get('code','').strip().upper();zone=request.form.get('zone','')
        if not re.fullmatch(r'[A-Z0-9-]{3,32}',code) or zone not in zones(): flash('Invalid meter ID or zone','error')
        else:
            try:
                with conn() as db:db.execute('INSERT INTO devices(code,zone,installed_at) VALUES(?,?,?)',(code,zone,date.today().isoformat()))
                audit('Registered meter '+code);flash('Meter registered.','success');return redirect(url_for('devices'))
            except sqlite3.IntegrityError:flash('Meter ID already exists.','error')
    with conn() as db:items=db.execute('SELECT * FROM devices ORDER BY id DESC').fetchall()
    return render_template('devices.html',items=items,zones=zones())

@app.route('/data',methods=['GET','POST'])
@admin_required
def data_manager():
    if request.method=='POST':
        f=request.files.get('file')
        if not f or not f.filename.lower().endswith('.csv'):flash('Upload a CSV file.','error')
        else:
            try:
                raw=f.read().decode('utf-8-sig');rows=list(csv.DictReader(io.StringIO(raw)))
                if not rows or len(rows)>30000:raise ValueError('CSV must have 1-30,000 rows')
                df=prepare(rows)
                values=[(r.date.date().isoformat(),r.zone,float(r.consumption_liters),float(r.night_flow_lph),float(r.temperature_c),float(r.rainfall_mm),'admin uploaded') for r in df.itertuples()]
                with conn() as db:
                    db.executemany('INSERT INTO readings(day,zone,consumption_liters,night_flow_lph,temperature_c,rainfall_mm,source) VALUES(?,?,?,?,?,?,?) ON CONFLICT(day,zone) DO UPDATE SET consumption_liters=excluded.consumption_liters,night_flow_lph=excluded.night_flow_lph,temperature_c=excluded.temperature_c,rainfall_mm=excluded.rainfall_mm,source=excluded.source',values)
                audit('Imported '+str(len(values))+' meter records');flash(f'Imported/updated {len(values)} validated readings. Retrain the model to incorporate them.','success');return redirect(url_for('data_manager'))
            except (UnicodeError,ValueError,KeyError) as e:flash('CSV rejected: '+str(e),'error')
    with conn() as db:
        rows=db.execute('SELECT day,zone,consumption_liters,night_flow_lph,source FROM readings ORDER BY day DESC,zone LIMIT 18').fetchall()
        count=db.execute('SELECT COUNT(*) FROM readings').fetchone()[0]
    return render_template('data.html',items=rows,count=count)

@app.route('/training',methods=['GET','POST'])
@admin_required
def training():
    if request.method=='POST':
        try:
            metric=train(all_readings());audit('Trained demand forecast model');flash('CPU model trained and chronologically evaluated.','success')
        except Exception as e:flash(str(e),'error')
        return redirect(url_for('training'))
    pack=load()
    return render_template('training.html',metric=pack['metrics'] if pack else None)

@app.route('/users')
@admin_required
def users():
    with conn() as db:items=db.execute('SELECT id,username,email,role,created_at FROM users ORDER BY id DESC').fetchall()
    return render_template('users.html',items=items)

@app.route('/audit')
@admin_required
def auditing():
    with conn() as db:items=db.execute('SELECT audit.*,users.username FROM audit LEFT JOIN users ON audit.user_id=users.id ORDER BY audit.id DESC LIMIT 100').fetchall()
    return render_template('audit.html',items=items)

@app.route('/export/readings.csv')
@admin_required
def export_readings():
    out=io.StringIO();w=csv.writer(out);w.writerow(COLS)
    for r in all_readings():w.writerow([r[c] for c in COLS])
    return Response(out.getvalue(),mimetype='text/csv',headers={'Content-Disposition':'attachment; filename=water_readings.csv'})

@app.route('/profile',methods=['GET','POST'])
@login_required
def profile():
    if request.method=='POST':
        old=request.form.get('old_password','');new=request.form.get('new_password','')
        with conn() as db:u=db.execute('SELECT * FROM users WHERE id=?',(session['uid'],)).fetchone()
        if not check_password_hash(u['password_hash'],old):flash('Current password incorrect.','error')
        elif len(new)<8:flash('New password must be at least 8 characters.','error')
        else:
            with conn() as db:db.execute('UPDATE users SET password_hash=? WHERE id=?',(generate_password_hash(new),session['uid']))
            audit('Changed password');flash('Password updated.','success');return redirect(url_for('profile'))
    return render_template('profile.html')

@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(400)
def error(e):return render_template('error.html',message=str(e)),e.code

if __name__=='__main__':
    init_db();app.run(host='127.0.0.1',port=int(os.environ.get('PORT','5000')),debug=False)
