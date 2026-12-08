require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { randomUUID } = require('node:crypto');
const db = require('./db');

if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 24) {
  console.error('Set JWT_SECRET to a random string of at least 24 characters.'); process.exit(1);
}
const app = express();
app.use(cors({ origin: process.env.CORS_ORIGIN?.split(',') || true }));
app.use(express.json({ limit: '1mb' }));
app.use((req, res, next) => { res.set('X-Content-Type-Options', 'nosniff'); next(); });
const cleanUser = u => ({ id: u.id, name: u.name, email: u.email, createdAt: u.created_at,
  settings: { cameraCheckEnabled: !!u.camera_check_enabled, distractionAlertsEnabled: !!u.distraction_alerts_enabled,
    breakInterval: u.break_interval, faceCalibration: u.face_calibration ? JSON.parse(u.face_calibration) : null } });
const tokenFor = user => {
  const jti = randomUUID();
  return jwt.sign({ sub: String(user.id), jti }, process.env.JWT_SECRET, { expiresIn: '7d' });
};
function auth(req, res, next) {
  const token = req.headers.authorization?.replace(/^Bearer\s+/i, '');
  if (!token) return res.status(401).json({ error: 'Token autentikasi diperlukan.' });
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    if (db.prepare('SELECT 1 FROM revoked_tokens WHERE jti=?').get(payload.jti)) return res.status(401).json({ error: 'Sesi login sudah berakhir.' });
    req.userId = Number(payload.sub); req.token = payload; next();
  } catch { return res.status(401).json({ error: 'Token tidak valid atau sudah kedaluwarsa.' }); }
}
const asyncRoute = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);
const getSession = (id, uid) => db.prepare('SELECT * FROM sessions WHERE id=? AND user_id=?').get(id, uid);
const durationNow = s => s.elapsed_seconds + (s.status === 'running' ? Math.max(0, Math.floor((Date.now()-Date.parse(s.paused_at || s.started_at))/1000)) : 0);

app.get('/api/health', (_req,res) => res.json({ status: 'ok' }));
app.post('/api/auth/register', (req,res) => {
  const { name, email, password } = req.body || {};
  if (typeof name !== 'string' || name.trim().length < 2 || name.trim().length > 80) return res.status(400).json({error:'Nama harus 2–80 karakter.'});
  if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({error:'Email tidak valid.'});
  if (typeof password !== 'string' || password.length < 8 || password.length > 128) return res.status(400).json({error:'Password harus 8–128 karakter.'});
  try {
    const info = db.prepare('INSERT INTO users(name,email,password_hash) VALUES(?,?,?)').run(name.trim(),email.trim().toLowerCase(),bcrypt.hashSync(password,12));
    const user = db.prepare('SELECT * FROM users WHERE id=?').get(info.lastInsertRowid);
    return res.status(201).json({ user: cleanUser(user), token: tokenFor(user) });
  } catch (e) { if (e.code === 'SQLITE_CONSTRAINT_UNIQUE') return res.status(409).json({error:'Email sudah terdaftar.'}); throw e; }
});
app.post('/api/auth/login', (req,res) => {
  const { email,password } = req.body || {};
  const user = typeof email === 'string' ? db.prepare('SELECT * FROM users WHERE email=?').get(email.trim()) : null;
  if (!user || typeof password !== 'string' || !bcrypt.compareSync(password,user.password_hash)) return res.status(401).json({error:'Email atau password salah.'});
  res.json({ user: cleanUser(user), token: tokenFor(user) });
});
app.post('/api/auth/logout', auth, (req,res) => { db.prepare('INSERT OR IGNORE INTO revoked_tokens(jti,expires_at) VALUES(?,?)').run(req.token.jti,req.token.exp); res.json({message:'Berhasil logout.'}); });
app.get('/api/auth/me',auth,(req,res)=>{ const u=db.prepare('SELECT * FROM users WHERE id=?').get(req.userId); u ? res.json({user:cleanUser(u)}) : res.status(404).json({error:'Akun tidak ditemukan.'}); });

app.get('/api/profile',auth,(req,res)=>res.json({user:cleanUser(db.prepare('SELECT * FROM users WHERE id=?').get(req.userId))}));
app.patch('/api/profile',auth,(req,res)=>{
  const {name,email,password,settings}=req.body||{}; const u=db.prepare('SELECT * FROM users WHERE id=?').get(req.userId);
  if(name!==undefined && (typeof name!=='string'||name.trim().length<2||name.trim().length>80)) return res.status(400).json({error:'Nama harus 2–80 karakter.'});
  if(email!==undefined && (typeof email!=='string'||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))) return res.status(400).json({error:'Email tidak valid.'});
  if(password!==undefined && (typeof password!=='string'||password.length<8)) return res.status(400).json({error:'Password minimal 8 karakter.'});
  const s=settings||{}; if(s.breakInterval!==undefined && ![25,45,60,90].includes(Number(s.breakInterval))) return res.status(400).json({error:'breakInterval harus 25, 45, 60, atau 90.'});
  try { db.prepare(`UPDATE users SET name=?,email=?,password_hash=?,camera_check_enabled=?,distraction_alerts_enabled=?,break_interval=?,face_calibration=? WHERE id=?`)
    .run(name===undefined?u.name:name.trim(),email===undefined?u.email:email.trim().toLowerCase(),password===undefined?u.password_hash:bcrypt.hashSync(password,12),
      s.cameraCheckEnabled===undefined?u.camera_check_enabled:(s.cameraCheckEnabled?1:0),s.distractionAlertsEnabled===undefined?u.distraction_alerts_enabled:(s.distractionAlertsEnabled?1:0),s.breakInterval===undefined?u.break_interval:Number(s.breakInterval),s.faceCalibration===undefined?u.face_calibration:JSON.stringify(s.faceCalibration),req.userId);
  } catch(e) { if(e.code==='SQLITE_CONSTRAINT_UNIQUE') return res.status(409).json({error:'Email sudah dipakai akun lain.'}); throw e; }
  res.json({user:cleanUser(db.prepare('SELECT * FROM users WHERE id=?').get(req.userId))});
});

app.post('/api/sessions',auth,(req,res)=>{
  const {subject,mode='stopwatch',durationTarget}=req.body||{};
  if(typeof subject!=='string'||!subject.trim()||subject.trim().length>160) return res.status(400).json({error:'Topik belajar wajib diisi (maks. 160 karakter).'});
  if(!['timer','stopwatch'].includes(mode)) return res.status(400).json({error:'Mode harus timer atau stopwatch.'});
  if(mode==='timer'&&(!Number.isInteger(durationTarget)||durationTarget<1||durationTarget>1440)) return res.status(400).json({error:'Timer perlu durationTarget 1–1440 menit.'});
  if(db.prepare("SELECT id FROM sessions WHERE user_id=? AND status IN ('running','paused')").get(req.userId)) return res.status(409).json({error:'Selesaikan atau batalkan sesi aktif terlebih dahulu.'});
  const info=db.prepare('INSERT INTO sessions(user_id,subject,mode,started_at,duration_target) VALUES(?,?,?,?,?)').run(req.userId,subject.trim(),mode,new Date().toISOString(),mode==='timer'?durationTarget*60:null);
  const s=getSession(info.lastInsertRowid,req.userId); db.prepare("INSERT INTO session_events(session_id,type) VALUES(?,'started')").run(s.id); res.status(201).json({session:s});
});
app.get('/api/sessions/active',auth,(req,res)=>{ const s=db.prepare("SELECT * FROM sessions WHERE user_id=? AND status IN ('running','paused')").get(req.userId); res.json({session:s?{...s,currentElapsedSeconds:durationNow(s)}:null}); });
app.get('/api/sessions',auth,(req,res)=>{
  const limit=Math.min(100,Math.max(1,Number(req.query.limit)||30)), offset=Math.max(0,Number(req.query.offset)||0);
  const rows=db.prepare('SELECT * FROM sessions WHERE user_id=? ORDER BY started_at DESC LIMIT ? OFFSET ?').all(req.userId,limit,offset);
  res.json({sessions:rows,total:db.prepare('SELECT count(*) n FROM sessions WHERE user_id=?').get(req.userId).n});
});
app.get('/api/sessions/:id',auth,(req,res)=>{const s=getSession(req.params.id,req.userId); if(!s)return res.status(404).json({error:'Sesi tidak ditemukan.'}); res.json({session:{...s,currentElapsedSeconds:durationNow(s)},events:db.prepare('SELECT * FROM session_events WHERE session_id=? ORDER BY occurred_at,id').all(s.id)});});
app.post('/api/sessions/:id/pause',auth,(req,res)=>{
  const s=getSession(req.params.id,req.userId); if(!s)return res.status(404).json({error:'Sesi tidak ditemukan.'}); if(s.status!=='running')return res.status(409).json({error:'Sesi tidak sedang berjalan.'});
  const now=new Date().toISOString(), elapsed=durationNow(s); db.prepare("UPDATE sessions SET status='paused',elapsed_seconds=?,paused_at=? WHERE id=?").run(elapsed,now,s.id); db.prepare("INSERT INTO session_events(session_id,type) VALUES(?,'paused')").run(s.id); res.json({session:getSession(s.id,req.userId)});
});
app.post('/api/sessions/:id/resume',auth,(req,res)=>{
  const s=getSession(req.params.id,req.userId); if(!s)return res.status(404).json({error:'Sesi tidak ditemukan.'}); if(s.status!=='paused')return res.status(409).json({error:'Sesi tidak sedang dijeda.'});
  const now=new Date().toISOString(); db.prepare("UPDATE sessions SET status='running',started_at=?,paused_at=NULL WHERE id=?").run(now,s.id); db.prepare("INSERT INTO session_events(session_id,type) VALUES(?,'resumed')").run(s.id); res.json({session:getSession(s.id,req.userId)});
});
app.post('/api/sessions/:id/events',auth,(req,res)=>{
  const s=getSession(req.params.id,req.userId); if(!s)return res.status(404).json({error:'Sesi tidak ditemukan.'});
  const {type,note}=req.body||{}; if(!['distraction','note','break_started','break_ended'].includes(type))return res.status(400).json({error:'Jenis event tidak valid.'});
  if(note!==undefined&&(typeof note!=='string'||note.length>2000))return res.status(400).json({error:'Catatan maksimal 2000 karakter.'});
  const info=db.prepare('INSERT INTO session_events(session_id,type,note) VALUES(?,?,?)').run(s.id,type,note||null); if(type==='distraction')db.prepare('UPDATE sessions SET distraction_count=distraction_count+1 WHERE id=?').run(s.id); res.status(201).json({event:db.prepare('SELECT * FROM session_events WHERE id=?').get(info.lastInsertRowid)});
});
app.post('/api/sessions/:id/end',auth,(req,res)=>{
  const s=getSession(req.params.id,req.userId); if(!s)return res.status(404).json({error:'Sesi tidak ditemukan.'}); if(!['running','paused'].includes(s.status))return res.status(409).json({error:'Sesi sudah selesai.'});
  const elapsed=Math.min(durationNow(s),s.duration_target||Infinity), now=new Date().toISOString(); db.prepare("UPDATE sessions SET status='completed',ended_at=?,elapsed_seconds=?,focused_seconds=? WHERE id=?").run(now,elapsed,elapsed,s.id); db.prepare("INSERT INTO session_events(session_id,type) VALUES(?,'ended')").run(s.id); res.json({session:getSession(s.id,req.userId)});
});
app.post('/api/sessions/:id/cancel',auth,(req,res)=>{const s=getSession(req.params.id,req.userId);if(!s)return res.status(404).json({error:'Sesi tidak ditemukan.'});if(!['running','paused'].includes(s.status))return res.status(409).json({error:'Sesi sudah selesai.'});db.prepare("UPDATE sessions SET status='cancelled',ended_at=?,elapsed_seconds=? WHERE id=?").run(new Date().toISOString(),durationNow(s),s.id);db.prepare("INSERT INTO session_events(session_id,type) VALUES(?,'cancelled')").run(s.id);res.json({session:getSession(s.id,req.userId)});});

app.get('/api/journals',auth,(req,res)=>{
  const {from,to}=req.query; const rows=db.prepare(`SELECT j.*,s.subject AS session_subject FROM journals j LEFT JOIN sessions s ON s.id=j.session_id WHERE j.user_id=? AND (? IS NULL OR date(j.created_at)>=date(?)) AND (? IS NULL OR date(j.created_at)<=date(?)) ORDER BY j.created_at DESC`).all(req.userId,from||null,from||null,to||null,to||null);
  res.json({journals:rows.map(j=>({...j,tags:JSON.parse(j.tags)}))});
});
app.post('/api/journals',auth,(req,res)=>{
  const b=req.body||{}; if(typeof b.title!=='string'||!b.title.trim()||b.title.length>160)return res.status(400).json({error:'Judul jurnal wajib diisi (maks. 160 karakter).'});
  if(b.sessionId&&!getSession(b.sessionId,req.userId))return res.status(404).json({error:'Sesi tidak ditemukan.'});
  const tags=Array.isArray(b.tags)?b.tags.filter(x=>typeof x==='string').slice(0,20):[];
  const info=db.prepare('INSERT INTO journals(user_id,session_id,title,what_learned,mood,difficulty,tags,reflection) VALUES(?,?,?,?,?,?,?,?)').run(req.userId,b.sessionId||null,b.title.trim(),b.whatLearned||'',b.mood||null,b.difficulty||null,JSON.stringify(tags),b.reflection||'');
  res.status(201).json({journal:db.prepare('SELECT * FROM journals WHERE id=?').get(info.lastInsertRowid)});
});
app.get('/api/journals/:id',auth,(req,res)=>{const j=db.prepare('SELECT * FROM journals WHERE id=? AND user_id=?').get(req.params.id,req.userId);j?res.json({journal:{...j,tags:JSON.parse(j.tags)}}):res.status(404).json({error:'Jurnal tidak ditemukan.'});});
app.patch('/api/journals/:id',auth,(req,res)=>{
  const j=db.prepare('SELECT * FROM journals WHERE id=? AND user_id=?').get(req.params.id,req.userId);if(!j)return res.status(404).json({error:'Jurnal tidak ditemukan.'});const b=req.body||{};
  const title=b.title===undefined?j.title:b.title;if(typeof title!=='string'||!title.trim()||title.length>160)return res.status(400).json({error:'Judul wajib diisi (maks. 160 karakter).'});
  const tags=b.tags===undefined?j.tags:JSON.stringify(Array.isArray(b.tags)?b.tags.filter(x=>typeof x==='string').slice(0,20):[]);
  db.prepare('UPDATE journals SET title=?,what_learned=?,mood=?,difficulty=?,tags=?,reflection=?,updated_at=? WHERE id=? AND user_id=?').run(title.trim(),b.whatLearned===undefined?j.what_learned:b.whatLearned,b.mood===undefined?j.mood:b.mood,b.difficulty===undefined?j.difficulty:b.difficulty,tags,b.reflection===undefined?j.reflection:b.reflection,new Date().toISOString(),j.id,req.userId);
  const updated=db.prepare('SELECT * FROM journals WHERE id=?').get(j.id);res.json({journal:{...updated,tags:JSON.parse(updated.tags)}});
});
app.delete('/api/journals/:id',auth,(req,res)=>{const info=db.prepare('DELETE FROM journals WHERE id=? AND user_id=?').run(req.params.id,req.userId);info.changes?res.json({message:'Jurnal dihapus.'}):res.status(404).json({error:'Jurnal tidak ditemukan.'});});

app.get('/api/dashboard',auth,(req,res)=>{
  const day=typeof req.query.date==='string'?req.query.date:new Date().toISOString().slice(0,10);
  if(!/^\d{4}-\d{2}-\d{2}$/.test(day))return res.status(400).json({error:'Format date gunakan YYYY-MM-DD.'});
  const sessions=db.prepare("SELECT * FROM sessions WHERE user_id=? AND date(started_at)=date(?) AND status='completed' ORDER BY started_at DESC").all(req.userId,day);
  const total=sessions.reduce((n,s)=>n+s.focused_seconds,0), distractions=sessions.reduce((n,s)=>n+s.distraction_count,0);
  const journals=db.prepare('SELECT count(*) n FROM journals WHERE user_id=? AND date(created_at)=date(?)').get(req.userId,day).n;
  res.json({date:day,summary:{focusSeconds:total,focusMinutes:Math.round(total/60),sessions:sessions.length,journals,distractions,focusRate:sessions.length?Math.round(sessions.reduce((n,s)=>n+(s.duration_target?Math.min(100,s.focused_seconds/s.duration_target*100):100),0)/sessions.length):0},sessions:sessions.map(s=>({...s,events:db.prepare('SELECT * FROM session_events WHERE session_id=? ORDER BY occurred_at,id').all(s.id)}))});
});
app.get('/api/calendar',auth,(req,res)=>{
  const year=Number(req.query.year)||new Date().getFullYear(), month=Number(req.query.month)||new Date().getMonth()+1;
  if(year<2000||year>2100||month<1||month>12)return res.status(400).json({error:'Tahun atau bulan tidak valid.'});
  const from=`${year}-${String(month).padStart(2,'0')}-01`, to=`${year}-${String(month).padStart(2,'0')}-${new Date(Date.UTC(year,month,0)).getUTCDate()}`;
  res.json({year,month,days:db.prepare(`SELECT date(started_at) date, count(*) sessions, sum(focused_seconds) focus_seconds, sum(distraction_count) distractions FROM sessions WHERE user_id=? AND status='completed' AND date(started_at) BETWEEN date(?) AND date(?) GROUP BY date(started_at) ORDER BY date`).all(req.userId,from,to)});
});

app.use((err,_req,res,_next)=>{console.error(err);res.status(500).json({error:'Terjadi kesalahan pada server.'});});
const port=Number(process.env.PORT)||3000;
app.listen(port,()=>console.log(`Fokus API listening on http://localhost:${port}`));
