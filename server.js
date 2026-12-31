const express = require('express');
const fs = require('fs');
const path = require('path');
const { createClient } = require('@supabase/supabase-js');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '15mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const supabaseUrl = process.env.SUPABASE_URL;
const supabasePublishableKey = process.env.SUPABASE_PUBLISHABLE_KEY;
const supabaseSecretKey = (process.env.SUPABASE_SECRET_KEY || '').trim();

if (!supabaseUrl || !supabasePublishableKey) {
  console.error('Missing required SUPABASE_URL or SUPABASE_PUBLISHABLE_KEY environment variable.');
  process.exit(1);
}

const supabaseAuth = createClient(
  supabaseUrl,
  supabaseSecretKey || supabasePublishableKey,
  { auth: { persistSession: false, autoRefreshToken: false } }
);

function requireServiceKey(res) {
  if (!supabaseSecretKey) {
    res.status(500).json({ error: 'SUPABASE_SECRET_KEY is not configured on Render.' });
    return false;
  }
  return true;
}

app.get('/config.js', (req, res) => {
  res.type('application/javascript');
  res.send(`window.TMU_CONFIG = ${JSON.stringify({ supabaseUrl, supabaseKey: supabasePublishableKey })};`);
});

app.get('/healthz', (req, res) => res.status(200).send('ok'));

app.get('/admin', (req, res) => {
  const adminHtml = path.join(__dirname, 'public', 'admin.html');
  if (fs.existsSync(adminHtml)) return res.sendFile(adminHtml);
  return res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// --- AUTH ---
app.post('/api/admin/login', async (req, res) => {
  const username = String(req.body?.username || '').trim();
  const password = String(req.body?.password || '').trim();
  if (!username || !password) return res.status(400).json({ error: 'Username and password are required.' });

  const { data, error } = await supabaseAuth
    .from('admins')
    .select('id, username, password_hash')
    .eq('username', username)
    .maybeSingle();

  if (error) return res.status(500).json({ error: error.message });
  if (!data || data.password_hash !== password) return res.status(401).json({ error: 'Invalid credentials.' });
  return res.json({ role: 'admin', admin: { id: data.id, username: data.username } });
});

app.post('/api/student/login', async (req, res) => {
  const admissionNo = String(req.body?.admission_no || '').trim().toUpperCase();
  const password = String(req.body?.password || '').trim();
  if (!admissionNo || !password) return res.status(400).json({ error: 'Admission number and password are required.' });

  const { data, error } = await supabaseAuth
    .from('students')
    .select('*')
    .eq('admission_no', admissionNo)
    .maybeSingle();

  if (error) return res.status(500).json({ error: error.message });
  if (!data || data.password_hash !== password) return res.status(401).json({ error: 'Invalid credentials.' });
  return res.json({ role: 'student', student: data });
});

// --- STUDENTS ---
app.get('/api/students', async (req, res) => {
  const { data, error } = await supabaseAuth.from('students').select('*').order('created_at', { ascending: false });
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ students: data || [] });
});

app.get('/api/students/:admissionNo', async (req, res) => {
  const adm = decodeURIComponent(req.params.admissionNo).trim().toUpperCase();
  const { data, error } = await supabaseAuth.from('students').select('*').eq('admission_no', adm).maybeSingle();
  if (error) return res.status(400).json({ error: error.message });
  if (!data) return res.status(404).json({ error: 'Student not found.' });
  return res.json({ student: data });
});

app.post('/api/students', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const b = req.body || {};
  const admission_no = String(b.admission_no || '').trim().toUpperCase();
  const full_name = String(b.full_name || '').trim();
  if (!admission_no || !full_name) return res.status(400).json({ error: 'Admission number and full name are required.' });

  const row = {
    admission_no,
    full_name,
    password_hash: String(b.password_hash || 'password123').trim(),
    id_passport: String(b.id_passport || '').trim(),
    gender: String(b.gender || '').trim(),
    dob: String(b.dob || '').trim(),
    phone: String(b.phone || '').trim(),
    email: String(b.email || '').trim(),
    postal_address: String(b.postal_address || '').trim(),
    school_email: String(b.school_email || '').trim(),
    school_email_password: String(b.school_email_password || '').trim(),
    programme: String(b.programme || 'BACHELOR OF EDUCATION (ARTS, WITH I.T.)').trim(),
    stage: String(b.stage || 'Y1S1').trim().toUpperCase(),
    total_billed: Number(b.total_billed || 0),
    total_paid: Number(b.total_paid || 0),
    photo_url: b.photo_url || null,
  };

  const { data, error } = await supabaseAuth.from('students').upsert(row, { onConflict: 'admission_no' }).select().single();
  if (error) return res.status(400).json({ error: error.message });
  return res.status(201).json({ student: data });
});

app.patch('/api/students/:admissionNo', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const adm = decodeURIComponent(req.params.admissionNo).trim().toUpperCase();
  const allowed = [
    'full_name', 'password_hash', 'id_passport', 'gender', 'dob', 'phone',
    'email', 'postal_address', 'school_email', 'school_email_password',
    'programme', 'stage', 'total_billed', 'total_paid', 'photo_url',
  ];
  const updates = {};
  for (const k of allowed) {
    if (req.body && Object.prototype.hasOwnProperty.call(req.body, k)) updates[k] = req.body[k];
  }
  const { data, error } = await supabaseAuth.from('students').update(updates).eq('admission_no', adm).select().maybeSingle();
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ student: data });
});

app.delete('/api/students/:admissionNo', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const adm = decodeURIComponent(req.params.admissionNo).trim().toUpperCase();
  const { error } = await supabaseAuth.from('students').delete().eq('admission_no', adm);
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ ok: true });
});

app.post('/api/students/:admissionNo/photo', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const adm = decodeURIComponent(req.params.admissionNo).trim().toUpperCase();
  const { fileName, mimeType, base64Data } = req.body || {};
  if (!base64Data) return res.status(400).json({ error: 'No image data.' });
  const buffer = Buffer.from(base64Data, 'base64');
  const ext = (fileName || 'jpg').split('.').pop().replace(/[^a-zA-Z0-9]/g, '') || 'jpg';
  const storagePath = `${adm.replace(/[^a-zA-Z0-9]/g, '_')}_${Date.now()}.${ext}`;
  const { error: upErr } = await supabaseAuth.storage.from('student-photos').upload(storagePath, buffer, { contentType: mimeType || 'image/jpeg', upsert: true });
  if (upErr) return res.status(400).json({ error: upErr.message });
  const { data: pub } = supabaseAuth.storage.from('student-photos').getPublicUrl(storagePath);
  const { data: student, error: updErr } = await supabaseAuth.from('students').update({ photo_url: pub.publicUrl }).eq('admission_no', adm).select().single();
  if (updErr) return res.status(400).json({ error: updErr.message });
  return res.json({ photo_url: pub.publicUrl, student });
});

// --- UNITS & UNIT REGISTRATION ---
app.get('/api/units', async (req, res) => {
  let q = supabaseAuth.from('portal_units').select('*').order('code', { ascending: true });
  if (req.query.stage) q = q.eq('stage', String(req.query.stage).trim().toUpperCase());
  const { data, error } = await q;
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ units: data || [] });
});

app.post('/api/units', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const b = req.body || {};
  const code = String(b.code || '').trim().toUpperCase();
  const description = String(b.description || '').trim();
  if (!code || !description) return res.status(400).json({ error: 'Unit code and description are required.' });
  const row = {
    code,
    description,
    stage: String(b.stage || 'Y1S1').trim().toUpperCase(),
    semester: String(b.semester || 'SEM 1 2026/2027').trim(),
    programme: String(b.programme || '').trim(),
  };
  const { data, error } = await supabaseAuth.from('portal_units').insert(row).select().single();
  if (error) return res.status(400).json({ error: error.message });
  return res.status(201).json({ unit: data });
});

app.delete('/api/units/:id', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const { error } = await supabaseAuth.from('portal_units').delete().eq('id', req.params.id);
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ ok: true });
});

app.get('/api/unit-registrations', async (req, res) => {
  let q = supabaseAuth.from('student_unit_registrations').select('*').order('created_at', { ascending: false });
  if (req.query.admission_no) q = q.eq('admission_no', String(req.query.admission_no).trim().toUpperCase());
  const { data, error } = await q;
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ registrations: data || [] });
});

app.post('/api/unit-registrations', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const admission_no = String(req.body?.admission_no || '').trim().toUpperCase();
  const semester = String(req.body?.semester || 'SEM 1 2026/2027').trim();
  const stage = String(req.body?.stage || 'Y1S1').trim().toUpperCase();
  const units = Array.isArray(req.body?.units) ? req.body.units : [];
  if (!admission_no || !units.length) return res.status(400).json({ error: 'Select at least one unit to register.' });

  const rows = units.map((u) => ({
    admission_no,
    unit_id: u.id || null,
    code: String(u.code || '').trim().toUpperCase(),
    description: String(u.description || '').trim(),
    stage: String(u.stage || stage).trim().toUpperCase(),
    semester,
    evaluated: 'No',
  }));

  const { data, error } = await supabaseAuth
    .from('student_unit_registrations')
    .upsert(rows, { onConflict: 'admission_no,code,semester' })
    .select();
  if (error) return res.status(400).json({ error: error.message });
  return res.status(201).json({ registrations: data || [] });
});

// --- TRANSCRIPT ---
app.get('/api/transcript', async (req, res) => {
  let q = supabaseAuth.from('transcript_entries').select('*').order('created_at', { ascending: false });
  if (req.query.admission_no) q = q.eq('admission_no', String(req.query.admission_no).trim().toUpperCase());
  if (req.query.period) q = q.eq('period', String(req.query.period).trim());
  if (req.query.published_only === 'true') q = q.eq('published', true);
  const { data, error } = await q;
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ entries: data || [] });
});

app.post('/api/transcript', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const b = req.body || {};
  const row = {
    admission_no: String(b.admission_no || '').trim().toUpperCase(),
    period: String(b.period || '2025/2026').trim(),
    stage: String(b.stage || 'Y1S1').trim().toUpperCase(),
    code: String(b.code || '').trim().toUpperCase(),
    description: String(b.description || '').trim(),
    grade: String(b.grade || '').trim().toUpperCase(),
    published: b.published !== false,
  };
  if (!row.admission_no || !row.code || !row.grade) {
    return res.status(400).json({ error: 'Admission no, unit code, and grade are required.' });
  }
  const { data, error } = await supabaseAuth.from('transcript_entries').insert(row).select().single();
  if (error) return res.status(400).json({ error: error.message });
  return res.status(201).json({ entry: data });
});

app.patch('/api/transcript/:id', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const { data, error } = await supabaseAuth
    .from('transcript_entries')
    .update({ published: Boolean(req.body?.published), grade: req.body?.grade ? String(req.body.grade).toUpperCase() : undefined })
    .eq('id', req.params.id)
    .select()
    .single();
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ entry: data });
});

// --- RESIT EXAMS (Ksh. 1,000 per unit; deducts from excess paid credit if any) ---
app.get('/api/resits', async (req, res) => {
  let q = supabaseAuth.from('resit_registrations').select('*').order('created_at', { ascending: false });
  if (req.query.admission_no) q = q.eq('admission_no', String(req.query.admission_no).trim().toUpperCase());
  const { data, error } = await q;
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ resits: data || [] });
});

app.post('/api/resits', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const admission_no = String(req.body?.admission_no || '').trim().toUpperCase();
  const academic_year = String(req.body?.academic_year || '2025/2026').trim();
  const semester = String(req.body?.semester || 'SEM 1').trim();
  const stage = String(req.body?.stage || 'Y1S1').trim().toUpperCase();
  const units = Array.isArray(req.body?.units) ? req.body.units : [];
  if (!admission_no || !units.length) return res.status(400).json({ error: 'Select at least one E / ? / ! unit to resit.' });

  const { data: student, error: sErr } = await supabaseAuth.from('students').select('*').eq('admission_no', admission_no).single();
  if (sErr || !student) return res.status(404).json({ error: 'Student not found.' });

  const FEE_PER_UNIT = 1000;
  const totalFee = units.length * FEE_PER_UNIT;

  const rows = units.map((u) => ({
    admission_no,
    academic_year,
    semester,
    stage,
    code: String(u.code).toUpperCase(),
    description: String(u.description || ''),
    original_grade: String(u.grade || 'E').toUpperCase(),
    fee_charged: FEE_PER_UNIT,
    status: 'Registered (Ksh. 1,000 Billed)',
  }));

  const { data: created, error: rErr } = await supabaseAuth.from('resit_registrations').insert(rows).select();
  if (rErr) return res.status(400).json({ error: rErr.message });

  let billed = Number(student.total_billed || 0);
  let paid = Number(student.total_paid || 0);
  const excess = Math.max(0, paid - billed);
  const absorbedFromExcess = Math.min(excess, totalFee);

  billed += totalFee;
  paid = Math.max(0, paid - absorbedFromExcess);

  const { data: updatedStudent, error: uErr } = await supabaseAuth
    .from('students')
    .update({ total_billed: billed, total_paid: paid })
    .eq('admission_no', admission_no)
    .select()
    .single();
  if (uErr) return res.status(400).json({ error: uErr.message });

  return res.status(201).json({
    resits: created || [],
    fee_added: totalFee,
    absorbed_from_overpayment: absorbedFromExcess,
    student: updatedStudent,
  });
});

// --- HELP DESK ---
app.get('/api/helpdesk', async (req, res) => {
  let q = supabaseAuth.from('helpdesk_tickets').select('*').order('created_at', { ascending: false });
  if (req.query.admission_no) q = q.eq('admission_no', String(req.query.admission_no).trim().toUpperCase());
  const { data, error } = await q;
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ tickets: data || [] });
});

app.post('/api/helpdesk', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const b = req.body || {};
  const issue = String(b.issue || '').trim();
  const admission_no = String(b.admission_no || '').trim().toUpperCase();
  if (!admission_no || !issue) return res.status(400).json({ error: 'Issue description is required.' });
  const ticket_no = 'OHD-' + String(Math.floor(10000 + Math.random() * 90000));
  const { data, error } = await supabaseAuth
    .from('helpdesk_tickets')
    .insert({ ticket_no, admission_no, student_name: String(b.student_name || admission_no), issue, status: 'Open' })
    .select()
    .single();
  if (error) return res.status(400).json({ error: error.message });
  return res.status(201).json({ ticket: data });
});

app.patch('/api/helpdesk/:id', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const b = req.body || {};
  const { data, error } = await supabaseAuth
    .from('helpdesk_tickets')
    .update({
      assigned_to: b.assigned_to ?? '',
      status: b.status || 'Resolved',
      resolution: b.resolution ?? '',
      holding_reason: b.holding_reason ?? '',
    })
    .eq('id', req.params.id)
    .select()
    .single();
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ ticket: data });
});

// --- STUDENT REQUESTS (Deferment, Certificate, Course Transfer, Graduation, Gown, Attachment) ---
app.get('/api/requests', async (req, res) => {
  let q = supabaseAuth.from('student_requests').select('*').order('created_at', { ascending: false });
  if (req.query.admission_no) q = q.eq('admission_no', String(req.query.admission_no).trim().toUpperCase());
  if (req.query.type) q = q.eq('request_type', String(req.query.type).trim());
  const { data, error } = await q;
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ requests: data || [] });
});

app.post('/api/requests', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const b = req.body || {};
  const admission_no = String(b.admission_no || '').trim().toUpperCase();
  const request_type = String(b.request_type || '').trim();
  if (!admission_no || !request_type) return res.status(400).json({ error: 'Invalid request payload.' });

  const { data: student } = await supabaseAuth.from('students').select('*').eq('admission_no', admission_no).maybeSingle();
  const stage = String(student?.stage || b.stage || '').toUpperCase();
  const billed = Number(student?.total_billed || 0);
  const paid = Number(student?.total_paid || 0);
  const cleared = paid >= billed;

  if (request_type === 'graduation_clearance' || request_type === 'gown') {
    if (stage !== 'Y4S4') {
      return res.status(403).json({ error: 'Graduation Clearance and Gown applications are restricted to Y4S4 students.' });
    }
    if (!cleared) {
      return res.status(403).json({ error: 'You must clear your fee balance before applying for Graduation Clearance or Gown.' });
    }
  }

  let details = { ...(b.details || {}) };
  if (request_type === 'course_transfer' && details.base64Data) {
    const buffer = Buffer.from(details.base64Data, 'base64');
    const ext = (details.fileName || 'pdf').split('.').pop().replace(/[^a-zA-Z0-9]/g, '') || 'pdf';
    const storagePath = `transfers/${admission_no.replace(/[^a-zA-Z0-9]/g, '_')}_${Date.now()}.${ext}`;
    const { error: upErr } = await supabaseAuth.storage.from('portal-documents').upload(storagePath, buffer, { contentType: details.mimeType || 'application/pdf', upsert: true });
    if (upErr) return res.status(400).json({ error: upErr.message });
    const { data: pub } = supabaseAuth.storage.from('portal-documents').getPublicUrl(storagePath);
    details.attachment_url = pub.publicUrl;
    delete details.base64Data;
  }

  const request_no = 'REQ-' + String(Math.floor(100000 + Math.random() * 900000));
  const { data, error } = await supabaseAuth
    .from('student_requests')
    .insert({
      request_no,
      admission_no,
      student_name: student?.full_name || b.student_name || admission_no,
      programme: student?.programme || b.programme || '',
      stage,
      request_type,
      details,
      status: 'Pending',
    })
    .select()
    .single();
  if (error) return res.status(400).json({ error: error.message });
  return res.status(201).json({ request: data });
});

app.patch('/api/requests/:id', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const status = String(req.body?.status || 'Approved');
  const admin_note = String(req.body?.admin_note || '');
  const { data, error } = await supabaseAuth
    .from('student_requests')
    .update({ status, admin_note })
    .eq('id', req.params.id)
    .select()
    .single();
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ request: data });
});

// --- DOCUMENTS ---
app.get('/api/documents', async (req, res) => {
  const { data, error } = await supabaseAuth.from('portal_documents').select('*').order('created_at', { ascending: true });
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ documents: data || [] });
});

app.post('/api/documents', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const { file_name, file_url, fileName, mimeType, base64Data } = req.body || {};
  const cleanName = String(file_name || fileName || '').trim();
  if (!cleanName) return res.status(400).json({ error: 'File name is required.' });
  let finalUrl = String(file_url || '').trim();
  if (base64Data) {
    const buffer = Buffer.from(base64Data, 'base64');
    const ext = (fileName || cleanName).split('.').pop().replace(/[^a-zA-Z0-9]/g, '') || 'pdf';
    const storagePath = `docs/${Date.now()}_${cleanName.replace(/[^a-zA-Z0-9._-]/g, '_')}.${ext}`;
    const { error: upErr } = await supabaseAuth.storage.from('portal-documents').upload(storagePath, buffer, { contentType: mimeType || 'application/pdf', upsert: true });
    if (upErr) return res.status(400).json({ error: upErr.message });
    const { data: pub } = supabaseAuth.storage.from('portal-documents').getPublicUrl(storagePath);
    finalUrl = pub.publicUrl;
  }
  if (!finalUrl) return res.status(400).json({ error: 'Upload a file or enter a URL.' });
  const { data, error } = await supabaseAuth.from('portal_documents').insert({ file_name: cleanName, file_url: finalUrl }).select().single();
  if (error) return res.status(400).json({ error: error.message });
  return res.status(201).json({ document: data });
});

app.delete('/api/documents/:id', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const { error } = await supabaseAuth.from('portal_documents').delete().eq('id', req.params.id);
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ ok: true });
});

app.use((req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

app.listen(PORT, () => console.log(`TMU portal server running on port ${PORT}`));
