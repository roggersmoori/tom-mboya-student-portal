const express = require('express');
const path = require('path');
const { createClient } = require('@supabase/supabase-js');

const app = express();
const PORT = process.env.PORT || 3000;

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_PUBLISHABLE_KEY = process.env.SUPABASE_PUBLISHABLE_KEY;
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || SUPABASE_PUBLISHABLE_KEY;

if (!SUPABASE_URL || !SUPABASE_KEY) {
  console.error('Missing SUPABASE_URL or Supabase key environment variables.');
}

const supabase = createClient(SUPABASE_URL, SUPABASE_KEY);

app.use(express.json({ limit: '15mb' }));

// Health check for Render
app.get('/healthz', (req, res) => res.status(200).send('ok'));

// Safe public config for browser Supabase client
app.get('/config.js', (req, res) => {
  res.type('application/javascript');
  res.send(
    `window.TMU_CONFIG = { supabaseUrl: ${JSON.stringify(SUPABASE_URL || '')}, supabaseKey: ${JSON.stringify(SUPABASE_PUBLISHABLE_KEY || '')} };`
  );
});

// Student login (admission number forced to uppercase)
app.post('/api/student/login', async (req, res) => {
  const { admission_no, password } = req.body || {};
  if (!admission_no || !password) {
    return res.status(400).json({ error: 'Admission number and password are required.' });
  }

  const adm = String(admission_no).trim().toUpperCase();
  const { data, error } = await supabase
    .from('students')
    .select('*')
    .eq('admission_no', adm)
    .eq('password_hash', String(password).trim())
    .maybeSingle();

  if (error || !data) {
    return res.status(401).json({ error: 'Invalid Admission Number or password.' });
  }

  return res.json({ student: data });
});

// Admin login
app.post('/api/admin/login', async (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password are required.' });
  }

  const { data, error } = await supabase
    .from('admins')
    .select('id, username')
    .eq('username', String(username).trim())
    .eq('password_hash', String(password).trim())
    .maybeSingle();

  if (error || !data) {
    return res.status(401).json({ error: 'Invalid Admin credentials.' });
  }

  return res.json({ admin: data });
});

// Static frontend
app.use(express.static(path.join(__dirname, 'public')));

// Fallback for SPA routes
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`TMU Students Portal server running on port ${PORT}`);
});
