const express = require('express');
const fs = require('fs');
const path = require('path');
const { createClient } = require('@supabase/supabase-js');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const supabaseUrl = process.env.SUPABASE_URL;
const supabasePublishableKey = process.env.SUPABASE_PUBLISHABLE_KEY;
const supabaseSecretKey = process.env.SUPABASE_SECRET_KEY;

if (!supabaseUrl || !supabasePublishableKey) {
  console.error('Missing required SUPABASE_URL or SUPABASE_PUBLISHABLE_KEY environment variable.');
  process.exit(1);
}

const supabasePublic = createClient(supabaseUrl, supabasePublishableKey);
const supabaseAuth = createClient(supabaseUrl, supabaseSecretKey || supabasePublishableKey);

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

app.get('/admin', (req, res) => {
  const adminHtml = path.join(__dirname, 'public', 'admin.html');
  if (fs.existsSync(adminHtml)) {
    return res.sendFile(adminHtml);
  }
  return res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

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

    if (error) {
      console.error('Admin login query error:', error.message);
      return res.status(500).json({ error: 'Authentication service error.' });
    }

    if (!data || data.password_hash !== password) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }

    return res.status(200).json({
      role: 'admin',
      admin: {
        id: data.id,
        username: data.username,
      },
    });
  } catch (err) {
    console.error('Admin login exception:', err);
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
      .select('id, admission_no, full_name, password_hash')
      .eq('admission_no', admissionNo)
      .maybeSingle();

    if (error) {
      console.error('Student login query error:', error.message);
      return res.status(500).json({ error: 'Authentication service error.' });
    }

    if (!data || data.password_hash !== password) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }

    return res.status(200).json({
      role: 'student',
      student: {
        id: data.id,
        admission_no: data.admission_no,
        full_name: data.full_name,
      },
    });
  } catch (err) {
    console.error('Student login exception:', err);
    return res.status(500).json({ error: 'Unexpected login error.' });
  }
});

app.get('/api/portal-records', async (req, res) => {
  try {
    const { data, error } = await supabasePublic
      .from('portal_records')
      .select('*')
      .limit(50);

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    return res.status(200).json({ records: data || [] });
  } catch (err) {
    console.error('Portal records error:', err);
    return res.status(500).json({ error: 'Failed to load portal records.' });
  }
});

app.use((req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`TMU portal server running on port ${PORT}`);
});
