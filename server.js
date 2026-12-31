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

if (!supabaseSecretKey) {
  console.error('WARNING: SUPABASE_SECRET_KEY is missing. RLS will block writes.');
}

function decodeJwtRole(token) {
  try {
    const parts = String(token || '').split('.');
    if (parts.length !== 3) return 'non-jwt-key';
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    return payload.role || 'unknown';
  } catch (_) {
    return 'unreadable';
  }
}

const supabasePublic = createClient(supabaseUrl, supabasePublishableKey, {
  auth: { persistSession: false, autoRefreshToken: false },
});

const supabaseAuth = createClient(
  supabaseUrl,
  supabaseSecretKey || supabasePublishableKey,
  { auth: { persistSession: false, autoRefreshToken: false } }
);

function requireServiceKey(res) {
  if (!supabaseSecretKey) {
    res.status(500).json({
      error: 'SUPABASE_SECRET_KEY is not configured on Render. Add it in Environment and redeploy.',
    });
    return false;
  }
  return true;
}

app.get('/config.js', (req, res) => {
  res.type('application/javascript');
  res.send(
    `window.TMU_CONFIG = ${JSON.stringify({
      supabaseUrl,
      supabaseKey: supabasePublishableKey,
    })};`
  );
});

app.get('/healthz', (req, res) => {
  res.status(200).send('ok');
});

app.get('/api/diagnostics', (req, res) => {
  res.json({
    hasSecretKey: Boolean(supabaseSecretKey),
    secretKeyPrefix: supabaseSecretKey ? supabaseSecretKey.slice(0, 10) : null,
    secretKeyRole: supabaseSecretKey ? decodeJwtRole(supabaseSecretKey) : 'missing',
    publishableKeyRole: decodeJwtRole(supabasePublishableKey),
  });
});

app.get('/admin', (req, res) => {
  const adminHtml = path.join(__dirname, 'public', 'admin.html');
  if (fs.existsSync(adminHtml)) {
    return res.sendFile(adminHtml);
  }
  return res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// --- AUTH ---
app.post('/api/admin/login', async (req, res) => {
  try {
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '').trim();
    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required.' });
    }

    const { data, error } = await supabaseAuth
      .from('admins')
      .select('id, username, password_hash')
      .eq('username', username)
      .maybeSingle();

    if (error) return res.status(500).json({ error: error.message });
    if (!data || data.password_hash !== password) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }

    return res.json({ role: 'admin', admin: { id: data.id, username: data.username } });
  } catch (err) {
    return res.status(500).json({ error: 'Unexpected login error.' });
  }
});

app.post('/api/student/login', async (req, res) => {
  try {
    const admissionNo = String(req.body?.admission_no || '').trim().toUpperCase();
    const password = String(req.body?.password || '').trim();
    if (!admissionNo || !password) {
      return res.status(400).json({ error: 'Admission number and password are required.' });
    }

    const { data, error } = await supabaseAuth
      .from('students')
      .select('*')
      .eq('admission_no', admissionNo)
      .maybeSingle();

    if (error) return res.status(500).json({ error: error.message });
    if (!data || data.password_hash !== password) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }

    return res.json({ role: 'student', student: data });
  } catch (err) {
    return res.status(500).json({ error: 'Unexpected login error.' });
  }
});

// --- STUDENTS ---
app.get('/api/students', async (req, res) => {
  const { data, error } = await supabaseAuth
    .from('students')
    .select('*')
    .order('created_at', { ascending: false });
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ students: data || [] });
});

app.get('/api/students/:admissionNo', async (req, res) => {
  const adm = decodeURIComponent(req.params.admissionNo).trim().toUpperCase();
  const { data, error } = await supabaseAuth
    .from('students')
    .select('*')
    .eq('admission_no', adm)
    .maybeSingle();
  if (error) return res.status(400).json({ error: error.message });
  if (!data) return res.status(404).json({ error: 'Student not found.' });
  return res.json({ student: data });
});

app.post('/api/students', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const b = req.body || {};
  const admission_no = String(b.admission_no || '').trim().toUpperCase();
  const full_name = String(b.full_name || '').trim();
  if (!admission_no || !full_name) {
    return res.status(400).json({ error: 'Admission number and full name are required.' });
  }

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
    programme: String(b.programme || '').trim(),
    stage: String(b.stage || 'Y1S1').trim(),
    total_billed: Number(b.total_billed || 0),
    total_paid: Number(b.total_paid || 0),
    photo_url: b.photo_url || null,
  };

  const { data, error } = await supabaseAuth
    .from('students')
    .upsert(row, { onConflict: 'admission_no' })
    .select()
    .single();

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
  for (const key of allowed) {
    if (req.body && Object.prototype.hasOwnProperty.call(req.body, key)) {
      updates[key] = req.body[key];
    }
  }
  if (updates.admission_no) delete updates.admission_no;

  const { data, error } = await supabaseAuth
    .from('students')
    .update(updates)
    .eq('admission_no', adm)
    .select()
    .maybeSingle();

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

// --- PHOTO UPLOAD ---
app.post('/api/students/:admissionNo/photo', async (req, res) => {
  if (!requireServiceKey(res)) return;
  try {
    const adm = decodeURIComponent(req.params.admissionNo).trim().toUpperCase();
    const { fileName, mimeType, base64Data } = req.body || {};
    if (!base64Data) return res.status(400).json({ error: 'No image data received.' });

    const buffer = Buffer.from(base64Data, 'base64');
    const ext = (fileName || 'jpg').split('.').pop().replace(/[^a-zA-Z0-9]/g, '') || 'jpg';
    const storagePath = `${adm.replace(/[^a-zA-Z0-9]/g, '_')}_${Date.now()}.${ext}`;

    const { error: upErr } = await supabaseAuth.storage
      .from('student-photos')
      .upload(storagePath, buffer, { contentType: mimeType || 'image/jpeg', upsert: true });

    if (upErr) return res.status(400).json({ error: upErr.message });

    const { data: pub } = supabaseAuth.storage.from('student-photos').getPublicUrl(storagePath);
    const { data: student, error: updErr } = await supabaseAuth
      .from('students')
      .update({ photo_url: pub.publicUrl })
      .eq('admission_no', adm)
      .select()
      .single();

    if (updErr) return res.status(400).json({ error: updErr.message });
    return res.json({ photo_url: pub.publicUrl, student });
  } catch (err) {
    return res.status(500).json({ error: 'Photo upload failed.' });
  }
});

// --- DOCUMENTS ---
app.get('/api/documents', async (req, res) => {
  const { data, error } = await supabaseAuth
    .from('portal_documents')
    .select('*')
    .order('created_at', { ascending: false });
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ documents: data || [] });
});

app.post('/api/documents', async (req, res) => {
  if (!requireServiceKey(res)) return;
  try {
    const { file_name, file_url, fileName, mimeType, base64Data } = req.body || {};
    const cleanName = String(file_name || fileName || '').trim();
    if (!cleanName) return res.status(400).json({ error: 'File name is required.' });

    let finalUrl = String(file_url || '').trim();
    if (base64Data) {
      const buffer = Buffer.from(base64Data, 'base64');
      const ext = (fileName || cleanName).split('.').pop().replace(/[^a-zA-Z0-9]/g, '') || 'bin';
      const storagePath = `docs/${Date.now()}_${cleanName.replace(/[^a-zA-Z0-9._-]/g, '_')}.${ext}`;
      const { error: upErr } = await supabaseAuth.storage
        .from('portal-documents')
        .upload(storagePath, buffer, { contentType: mimeType || 'application/octet-stream', upsert: true });
      if (upErr) return res.status(400).json({ error: upErr.message });
      const { data: pub } = supabaseAuth.storage.from('portal-documents').getPublicUrl(storagePath);
      finalUrl = pub.publicUrl;
    }

    if (!finalUrl) return res.status(400).json({ error: 'Upload a file or provide a URL.' });

    const { data, error } = await supabaseAuth
      .from('portal_documents')
      .insert({ file_name: cleanName, file_url: finalUrl })
      .select()
      .single();

    if (error) return res.status(400).json({ error: error.message });
    return res.status(201).json({ document: data });
  } catch (err) {
    return res.status(500).json({ error: 'Failed to save document.' });
  }
});

app.delete('/api/documents/:id', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const { error } = await supabaseAuth.from('portal_documents').delete().eq('id', req.params.id);
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ ok: true });
});

// --- PORTAL RECORDS ---
app.get('/api/portal-records', async (req, res) => {
  let query = supabaseAuth.from('portal_records').select('*').order('created_at', { ascending: false });
  if (req.query.admission_no) {
    query = query.eq('student_admission_no', String(req.query.admission_no).trim().toUpperCase());
  }
  if (req.query.section) {
    query = query.eq('section', String(req.query.section).trim());
  }
  const { data, error } = await query.limit(200);
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ records: data || [] });
});

app.post('/api/portal-records', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const b = req.body || {};
  const row = {
    student_admission_no: String(b.student_admission_no || '').trim().toUpperCase(),
    section: String(b.section || 'Academics').trim(),
    sub_section: String(b.sub_section || 'Notice').trim(),
    title: String(b.title || '').trim(),
    status: String(b.status || 'Published').trim(),
  };
  if (!row.student_admission_no || !row.title) {
    return res.status(400).json({ error: 'Admission number and title are required.' });
  }
  const { data, error } = await supabaseAuth.from('portal_records').insert(row).select().single();
  if (error) return res.status(400).json({ error: error.message });
  return res.status(201).json({ record: data });
});

app.delete('/api/portal-records/:id', async (req, res) => {
  if (!requireServiceKey(res)) return;
  const { error } = await supabaseAuth.from('portal_records').delete().eq('id', req.params.id);
  if (error) return res.status(400).json({ error: error.message });
  return res.json({ ok: true });
});

app.use((req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(
    `TMU portal server running on port ${PORT} | secretRole=${
      supabaseSecretKey ? decodeJwtRole(supabaseSecretKey) : 'MISSING'
    }`
  );
});
