const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');

const app = express();
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({ origin: process.env.ALLOWED_ORIGIN ? process.env.ALLOWED_ORIGIN.split(',') : true }));
app.use(express.json({ limit: '32kb' }));
app.use('/api/', rateLimit({ windowMs: 15 * 60 * 1000, limit: 120, standardHeaders: true, legacyHeaders: false }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !process.env.DATABASE_URL.includes('localhost') ? { rejectUnauthorized: false } : false,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});
const JWT_SECRET = process.env.JWT_SECRET;
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
if (!process.env.DATABASE_URL || !JWT_SECRET || JWT_SECRET.length < 32 || !ADMIN_EMAIL || ADMIN_PASSWORD.length < 14) {
  console.error('Missing required configuration: DATABASE_URL, JWT_SECRET (32+ chars), ADMIN_EMAIL, ADMIN_PASSWORD (14+ chars).');
  process.exit(1);
}
const money = n => Math.round(Number(n) * 100) / 100;
const asyncRoute = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);

async function init() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS admins (
      id BIGSERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS applications (
      id BIGSERIAL PRIMARY KEY, reference TEXT UNIQUE NOT NULL, full_name TEXT NOT NULL, national_id TEXT NOT NULL,
      phone TEXT NOT NULL, county TEXT NOT NULL, amount NUMERIC(12,2) NOT NULL CHECK(amount BETWEEN 1000 AND 30000),
      term_months INT NOT NULL CHECK(term_months BETWEEN 1 AND 3), purpose TEXT NOT NULL, monthly_income NUMERIC(12,2) NOT NULL,
      income_source TEXT NOT NULL, statement_period TEXT NOT NULL, next_of_kin_name TEXT NOT NULL,
      next_of_kin_phone TEXT NOT NULL, extra TEXT DEFAULT '', status TEXT NOT NULL DEFAULT 'pending'
      CHECK(status IN ('pending','approved','rejected')), admin_note TEXT DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), reviewed_at TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS loans (
      id BIGSERIAL PRIMARY KEY, application_id BIGINT REFERENCES applications(id),
      borrower_name TEXT NOT NULL, national_id TEXT NOT NULL, phone TEXT NOT NULL,
      principal NUMERIC(12,2) NOT NULL, interest_rate NUMERIC(6,3) NOT NULL DEFAULT 10,
      term_months INT NOT NULL, disbursed_amount NUMERIC(12,2) NOT NULL DEFAULT 0,
      disbursement_reference TEXT, disbursed_at TIMESTAMPTZ,
      principal_paid NUMERIC(12,2) NOT NULL DEFAULT 0, interest_paid NUMERIC(12,2) NOT NULL DEFAULT 0,
      due_date DATE, status TEXT NOT NULL DEFAULT 'approved' CHECK(status IN ('approved','active','paid','defaulted')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS repayments (
      id BIGSERIAL PRIMARY KEY, loan_id BIGINT NOT NULL REFERENCES loans(id),
      amount NUMERIC(12,2) NOT NULL CHECK(amount > 0), principal_component NUMERIC(12,2) NOT NULL DEFAULT 0,
      interest_component NUMERIC(12,2) NOT NULL DEFAULT 0, mpesa_reference TEXT NOT NULL,
      paid_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), notes TEXT DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS applications_status_idx ON applications(status, created_at DESC);
    CREATE INDEX IF NOT EXISTS loans_phone_idx ON loans(phone);
    CREATE INDEX IF NOT EXISTS repayments_loan_idx ON repayments(loan_id, paid_at DESC);
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS members (
      id BIGSERIAL PRIMARY KEY, member_number TEXT UNIQUE NOT NULL, full_name TEXT NOT NULL,
      national_id TEXT UNIQUE NOT NULL, phone TEXT UNIQUE NOT NULL, email TEXT UNIQUE,
      password_hash TEXT NOT NULL, county TEXT DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), approved_at TIMESTAMPTZ, last_seen_at TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS member_deposits (
      id BIGSERIAL PRIMARY KEY, member_id BIGINT NOT NULL REFERENCES members(id),
      amount NUMERIC(12,2) NOT NULL CHECK(amount>0), deposit_month DATE NOT NULL,
      reference TEXT NOT NULL, method TEXT NOT NULL DEFAULT 'M-Pesa', notes TEXT DEFAULT '',
      recorded_by BIGINT REFERENCES admins(id), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(member_id,deposit_month,reference)
    );
    CREATE TABLE IF NOT EXISTS member_reset_codes (
      id BIGSERIAL PRIMARY KEY, member_id BIGINT NOT NULL REFERENCES members(id),
      code_hash TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL, used_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS deposits_member_idx ON member_deposits(member_id,deposit_month DESC);
  `);
  const hash = await bcrypt.hash(ADMIN_PASSWORD, 12);
  await pool.query(`INSERT INTO admins(email,password_hash) VALUES($1,$2)
    ON CONFLICT(email) DO NOTHING`, [ADMIN_EMAIL, hash]);
}
function auth(req,res,next) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i,'');
  try { req.admin = jwt.verify(token, JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'Please sign in again.' }); }
}
const loginLimiter = rateLimit({ windowMs: 15*60*1000, limit: 8, standardHeaders: true, legacyHeaders: false, message: {error:'Too many login attempts. Try again later.'} });

app.get('/health', asyncRoute(async (_req,res) => {
  await pool.query('SELECT 1');
  res.json({ ok:true, service:'ALPHA BROTHERS API', database:'connected' });
}));
app.post('/api/applications', asyncRoute(async (req,res) => {
  const b = req.body || {};
  const required = ['fullName','nationalId','phone','county','amount','months','purpose','income','work','statement','nextName','nextPhone'];
  if (required.some(k => b[k] === undefined || String(b[k]).trim() === '')) return res.status(400).json({error:'Please complete all required fields.'});
  const amount = money(b.amount), months = Number(b.months), income = money(b.income);
  if (!Number.isFinite(amount) || amount < 1000 || amount > 30000 || ![1,2,3].includes(months) || !Number.isFinite(income) || income < 0)
    return res.status(400).json({error:'Invalid loan amount, term or income.'});
  const reference = 'BP-' + new Date().toISOString().slice(0,10).replace(/-/g,'') + '-' + require('crypto').randomBytes(3).toString('hex').toUpperCase();
  const q = await pool.query(`INSERT INTO applications(reference,full_name,national_id,phone,county,amount,term_months,purpose,monthly_income,income_source,statement_period,next_of_kin_name,next_of_kin_phone,extra)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING id,reference,status,created_at`,
    [reference,String(b.fullName).trim(),String(b.nationalId).trim(),String(b.phone).trim(),String(b.county).trim(),amount,months,String(b.purpose),income,String(b.work),String(b.statement),String(b.nextName).trim(),String(b.nextPhone).trim(),String(b.extra||'').slice(0,500)]);
  res.status(201).json(q.rows[0]);
}));
app.post('/api/admin/login', loginLimiter, asyncRoute(async (req,res) => {
  const email = String(req.body.email||'').trim().toLowerCase(), password = String(req.body.password||'');
  const q = await pool.query('SELECT id,email,password_hash FROM admins WHERE email=$1',[email]);
  if (!q.rowCount || !(await bcrypt.compare(password,q.rows[0].password_hash))) return res.status(401).json({error:'Invalid email or password.'});
  res.json({token:jwt.sign({id:q.rows[0].id,email:q.rows[0].email},JWT_SECRET,{expiresIn:'8h'}),email:q.rows[0].email});
}));
app.post('/api/admin/password',auth,asyncRoute(async(req,res)=>{
  const current=String(req.body.currentPassword||''), next=String(req.body.newPassword||'');
  if(next.length<14) return res.status(400).json({error:'New password must be at least 14 characters.'});
  const q=await pool.query('SELECT password_hash FROM admins WHERE id=$1',[req.admin.id]);
  if(!q.rowCount || !(await bcrypt.compare(current,q.rows[0].password_hash))) return res.status(401).json({error:'Current password is incorrect.'});
  const hash=await bcrypt.hash(next,12);
  await pool.query('UPDATE admins SET password_hash=$1 WHERE id=$2',[hash,req.admin.id]);
  res.json({ok:true});
}));
app.get('/api/admin/summary',auth,asyncRoute(async(_req,res)=>{
  const [a,l,p] = await Promise.all([
    pool.query(`SELECT COUNT(*)::int total, COUNT(*) FILTER(WHERE status='pending')::int pending FROM applications`),
    pool.query(`SELECT COUNT(*)::int total, COALESCE(SUM(principal-principal_paid),0)::numeric(12,2) outstanding FROM loans WHERE status IN ('approved','active')`),
    pool.query('SELECT COALESCE(SUM(amount),0)::numeric(12,2) total FROM repayments')
  ]);
  res.json({applications:a.rows[0],loans:l.rows[0],repayments:p.rows[0]});
}));
app.get('/api/admin/applications',auth,asyncRoute(async(req,res)=>{
  const status = ['pending','approved','rejected'].includes(req.query.status) ? req.query.status : null;
  const q = await pool.query(`SELECT * FROM applications WHERE ($1::text IS NULL OR status=$1) ORDER BY created_at DESC LIMIT 300`,[status]);
  res.json(q.rows);
}));
app.patch('/api/admin/applications/:id',auth,asyncRoute(async(req,res)=>{
  const id=Number(req.params.id), action=req.body.action, note=String(req.body.note||'').slice(0,1000);
  if(!Number.isInteger(id)||!['approve','reject'].includes(action)) return res.status(400).json({error:'Invalid review request.'});
  const client=await pool.connect();
  try {
    await client.query('BEGIN');
    const a=await client.query('SELECT * FROM applications WHERE id=$1 FOR UPDATE',[id]);
    if(!a.rowCount) throw Object.assign(new Error('Application not found.'),{status:404});
    if(a.rows[0].status!=='pending') throw Object.assign(new Error('This application has already been reviewed.'),{status:409});
    const status=action==='approve'?'approved':'rejected';
    await client.query('UPDATE applications SET status=$1,admin_note=$2,reviewed_at=NOW() WHERE id=$3',[status,note,id]);
    let loan=null;
    if(action==='approve') {
      const x=a.rows[0];
      const created=await client.query(`INSERT INTO loans(application_id,borrower_name,national_id,phone,principal,term_months,due_date)
        VALUES($1,$2,$3,$4,$5,$6,CURRENT_DATE + (($6::text || ' months')::interval)) RETURNING *`,
        [id,x.full_name,x.national_id,x.phone,x.amount,x.term_months]);
      loan=created.rows[0];
    }
    await client.query('COMMIT');
    res.json({status,loan});
  } catch(e) { await client.query('ROLLBACK'); throw e; } finally { client.release(); }
}));
app.get('/api/admin/loans',auth,asyncRoute(async(_req,res)=>{
  const q=await pool.query(`SELECT l.*, COALESCE((SELECT SUM(amount) FROM repayments r WHERE r.loan_id=l.id),0)::numeric(12,2) total_repaid,
    (l.principal-l.principal_paid)::numeric(12,2) principal_balance,
    GREATEST(l.principal*(1+l.interest_rate/100*l.term_months/1.0)-l.principal_paid-l.interest_paid,0)::numeric(12,2) estimated_balance
    FROM loans l ORDER BY l.created_at DESC LIMIT 500`);
  res.json(q.rows);
}));
app.patch('/api/admin/loans/:id/disbursement',auth,asyncRoute(async(req,res)=>{
  const amount=money(req.body.amount), ref=String(req.body.reference||'').trim();
  if(!Number.isFinite(amount)||amount<=0||!ref) return res.status(400).json({error:'Enter the amount sent and M-Pesa transaction reference.'});
  const q=await pool.query(`UPDATE loans SET disbursed_amount=$1,disbursement_reference=$2,disbursed_at=NOW(),status='active'
    WHERE id=$3 AND status IN ('approved','active') RETURNING *`,[amount,ref,req.params.id]);
  if(!q.rowCount) return res.status(404).json({error:'Loan not found.'});
  res.json(q.rows[0]);
}));
app.post('/api/admin/loans/:id/repayments',auth,asyncRoute(async(req,res)=>{
  const amount=money(req.body.amount), principal=money(req.body.principalComponent||0), interest=money(req.body.interestComponent||0), ref=String(req.body.reference||'').trim();
  if(!Number.isFinite(amount)||amount<=0||!ref||principal<0||interest<0||Math.abs(principal+interest-amount)>0.01) return res.status(400).json({error:'Enter a valid payment and split it between principal and interest. Components must equal the payment.'});
  const client=await pool.connect();
  try{
    await client.query('BEGIN');
    const l=await client.query('SELECT * FROM loans WHERE id=$1 FOR UPDATE',[req.params.id]);
    if(!l.rowCount) throw Object.assign(new Error('Loan not found.'),{status:404});
    const loan=l.rows[0];
    if(principal>Number(loan.principal)-Number(loan.principal_paid)+0.001) throw Object.assign(new Error('Principal component exceeds the outstanding principal.'),{status:400});
    await client.query('INSERT INTO repayments(loan_id,amount,principal_component,interest_component,mpesa_reference,notes) VALUES($1,$2,$3,$4,$5,$6)',[loan.id,amount,principal,interest,ref,String(req.body.notes||'').slice(0,500)]);
    const upd=await client.query(`UPDATE loans SET principal_paid=principal_paid+$1,interest_paid=interest_paid+$2,
      status=CASE WHEN principal_paid+$1 >= principal AND interest_paid+$2 >= principal*interest_rate/100*term_months THEN 'paid' ELSE status END WHERE id=$3 RETURNING *`,[principal,interest,loan.id]);
    await client.query('COMMIT');
    res.status(201).json(upd.rows[0]);
  }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
}));
app.get('/api/admin/loans/:id/repayments',auth,asyncRoute(async(req,res)=>{
  const q=await pool.query('SELECT * FROM repayments WHERE loan_id=$1 ORDER BY paid_at DESC',[req.params.id]);
  res.json(q.rows);
}));
app.get('/api/admin/borrowers',auth,asyncRoute(async(_req,res)=>{
  const q=await pool.query(`SELECT national_id, borrower_name, phone, COUNT(*)::int loan_count,
    SUM(principal)::numeric(12,2) principal_total, SUM(principal_paid)::numeric(12,2) principal_repaid,
    MAX(created_at) last_loan FROM loans GROUP BY national_id,borrower_name,phone ORDER BY last_loan DESC`);
  res.json(q.rows);
}));
app.get('/api/admin/topup-eligibility/:phone',auth,asyncRoute(async(req,res)=>{
  const q=await pool.query(`SELECT id,borrower_name,phone,principal,principal_paid,
    ROUND((principal_paid/NULLIF(principal,0))*100,2) percent_principal_repaid,
    (principal_paid >= principal*0.5) eligible,status FROM loans WHERE phone=$1 ORDER BY created_at DESC`,[req.params.phone]);
  res.json(q.rows);
}));
app.use('/api',require('./member-routes')({pool,secret:JWT_SECRET,adminAuth:auth,money,asyncRoute,loginLimiter}));
app.use((err,_req,res,_next)=>{console.error(err);res.status(err.status||500).json({error:err.status?err.message:'Server error. Please try again.'});});
const port=process.env.PORT||10000;
init().then(()=>app.listen(port,'0.0.0.0',()=>console.log('ALPHA BROTHERS API listening on '+port))).catch(e=>{console.error('Startup failed',e);process.exit(1);});
