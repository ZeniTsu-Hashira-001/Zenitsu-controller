
'use strict';
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const { pool, initDb } = require('./db');
const { encrypt, decrypt } = require('./crypto');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || '';
if (ADMIN_TOKEN.length < 32) throw new Error('ADMIN_TOKEN doit contenir au moins 32 caractères.');
if (!/^[a-f0-9]{64}$/i.test(process.env.CONTROLLER_MASTER_KEY || '')) throw new Error('CONTROLLER_MASTER_KEY doit contenir 64 caractères hexadécimaux.');

app.disable('x-powered-by');
app.use(express.json({ limit: '32kb' }));
app.use(express.static(path.join(__dirname, '..', 'public')));
app.get('/health', (req, res) => res.json({ status: 'ok', uptimeSeconds: Math.floor(process.uptime()) }));

function safeEqual(a, b) {
  const left = Buffer.from(String(a || ''));
  const right = Buffer.from(String(b || ''));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}
function adminOnly(req, res, next) {
  if (!safeEqual(req.get('authorization'), `Bearer ${ADMIN_TOKEN}`)) return res.status(401).json({ error: 'unauthorized' });
  next();
}
function normalizeBaseUrl(value) {
  const url = new URL(String(value || ''));
  if (url.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(url.hostname)) {
    throw new Error('Les Workers distants doivent utiliser HTTPS.');
  }
  return url.origin;
}
async function workerRequest(worker, route, options = {}) {
  const secret = decrypt(worker.api_secret_enc);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const response = await fetch(`${worker.base_url}${route}`, {
      ...options,
      signal: controller.signal,
      headers: {
        ...(options.headers || {}),
        authorization: `Bearer ${secret}`,
        'content-type': 'application/json',
      },
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(body.message || body.error || `Worker HTTP ${response.status}`);
    return body;
  } finally { clearTimeout(timer); }
}

app.get('/api/workers', adminOnly, async (req, res) => {
  const { rows } = await pool.query('SELECT id,name,base_url,enabled,created_at,api_secret_enc FROM workers ORDER BY created_at ASC');
  const results = await Promise.all(rows.map(async worker => {
    try {
      const [status, connectionData] = await Promise.all([
        workerRequest(worker, '/internal/v1/status'),
        workerRequest(worker, '/internal/v1/connections'),
      ]);
      const connections = connectionData.connections || [];
      const activeNumbers = connections.filter(bot => bot.connected || bot.connecting || bot.pending).map(bot => bot.number);
      await pool.query(
        `UPDATE connection_requests SET status='disconnected',updated_at=NOW()
         WHERE worker_id=$1 AND status NOT IN ('failed','disconnected','session_expired','expired')
         AND NOT (phone_number = ANY($2::varchar[]))`,
        [worker.id, activeNumbers],
      );
      return { id: worker.id, name: worker.name, url: worker.base_url, enabled: worker.enabled, reachable: true, ...status, connections };
    } catch (error) {
      return { id: worker.id, name: worker.name, url: worker.base_url, enabled: worker.enabled, reachable: false, error: error.message };
    }
  }));
  res.json({ workers: results });
});

app.post('/api/workers', adminOnly, async (req, res) => {
  try {
    const name = String(req.body?.name || '').trim().slice(0, 80);
    const baseUrl = normalizeBaseUrl(req.body?.url);
    const apiSecret = String(req.body?.apiSecret || '');
    if (!name || apiSecret.length < 32) return res.status(400).json({ error: 'name_and_32_char_api_secret_required' });
    const probe = { base_url: baseUrl, api_secret_enc: encrypt(apiSecret) };
    await workerRequest(probe, '/internal/v1/status');
    const result = await pool.query(
      'INSERT INTO workers(name,base_url,api_secret_enc) VALUES($1,$2,$3) RETURNING id,name,base_url,enabled,created_at',
      [name, baseUrl, probe.api_secret_enc],
    );
    res.status(201).json({ worker: result.rows[0], message: 'Worker enregistré et vérifié.' });
  } catch (error) { res.status(400).json({ error: 'worker_registration_failed', message: error.message }); }
});

app.delete('/api/workers/:id', adminOnly, async (req, res) => {
  const result = await pool.query('UPDATE workers SET enabled=FALSE,updated_at=NOW() WHERE id=$1 RETURNING id,name', [req.params.id]);
  if (!result.rowCount) return res.status(404).json({ error: 'worker_not_found' });
  res.json({ removedFromRegistry: true, worker: result.rows[0], note: 'Les sessions sur le Worker ne sont pas supprimées.' });
});


app.get('/api/history', adminOnly, async (req, res) => {
  const { rows } = await pool.query('SELECT id,name,base_url,api_secret_enc FROM workers');
  const histories = await Promise.all(rows.map(async worker => {
    try {
      const result = await workerRequest(worker, '/internal/v1/history');
      return (result.history || []).map(entry => ({ ...entry, worker: worker.name }));
    } catch (_) { return []; }
  }));
  res.json({ history: histories.flat().sort((a,b) => new Date(b.date || 0) - new Date(a.date || 0)).slice(0, 50) });
});

app.delete('/api/connections/:workerId/:number', adminOnly, async (req, res) => {
  const { rows } = await pool.query('SELECT id,name,base_url,api_secret_enc FROM workers WHERE id=$1 AND enabled=TRUE', [req.params.workerId]);
  if (!rows.length) return res.status(404).json({ error: 'worker_not_found' });
  try {
    const result = await workerRequest(rows[0], `/internal/v1/connections/${encodeURIComponent(req.params.number)}`, { method: 'DELETE' });
    await pool.query(`UPDATE connection_requests SET status='disconnected',updated_at=NOW() WHERE worker_id=$1 AND phone_number=$2 AND status NOT IN ('failed','disconnected','session_expired','expired')`, [rows[0].id, String(req.params.number).replace(/\D/g,'')]);
    res.json({ ...result, worker: rows[0].name });
  } catch (error) { res.status(502).json({ error: 'worker_action_failed', message: error.message }); }
});

app.post('/api/connections/:workerId/:number/restart', adminOnly, async (req, res) => {
  const { rows } = await pool.query('SELECT id,name,base_url,api_secret_enc FROM workers WHERE id=$1 AND enabled=TRUE', [req.params.workerId]);
  if (!rows.length) return res.status(404).json({ error: 'worker_not_found' });
  try {
    const result = await workerRequest(rows[0], `/internal/v1/connections/${encodeURIComponent(req.params.number)}/restart`, { method: 'POST', body: '{}' });
    res.json({ ...result, worker: rows[0].name });
  } catch (error) { res.status(502).json({ error: 'worker_action_failed', message: error.message }); }
});

app.post('/api/connections', adminOnly, async (req, res) => {
  const number = String(req.body?.number || '').replace(/\D/g, '');
  if (number.length < 8 || number.length > 15) return res.status(400).json({ error: 'invalid_number' });
  const activeRequest = await pool.query(`SELECT id FROM connection_requests WHERE phone_number=$1 AND status NOT IN ('failed','disconnected','session_expired','expired') LIMIT 1`, [number]);
  if (activeRequest.rowCount) return res.status(409).json({ error: 'number_already_managed', message: 'Ce numéro possède déjà une demande active dans le système.' });
  const { rows: workers } = await pool.query('SELECT id,name,base_url,api_secret_enc FROM workers WHERE enabled=TRUE');
  if (!workers.length) return res.status(503).json({ error: 'no_enabled_workers' });

  const candidates = [];
  for (const worker of workers) {
    try {
      const [status, connectionData] = await Promise.all([
        workerRequest(worker, '/internal/v1/status'),
        workerRequest(worker, '/internal/v1/connections'),
      ]);
      const duplicate = (connectionData.connections || []).some(bot => bot.number === number && (bot.connected || bot.connecting || bot.pending));
      if (duplicate) return res.status(409).json({ error: 'number_already_managed', message: 'Ce numéro est déjà présent sur un Worker.' });
      if (status.available > 0) candidates.push({ worker, status, load: status.used / Math.max(1, status.capacity) });
    } catch (_) { /* Worker indisponible : on essaie les autres. */ }
  }
  candidates.sort((a, b) => a.load - b.load);
  if (!candidates.length) return res.status(503).json({ error: 'no_worker_capacity', message: 'Aucun Worker joignable avec une place disponible.' });

  const selected = candidates[0].worker;
  try {
    const remote = await workerRequest(selected, '/internal/v1/connections', {
      method: 'POST', body: JSON.stringify({ number }),
    });
    const requestId = crypto.randomUUID();
    await pool.query(
      `INSERT INTO connection_requests(id,worker_id,worker_request_id,phone_number,status)
       VALUES($1,$2,$3,$4,$5)`,
      [requestId, selected.id, remote.requestId, number, remote.status || 'queued'],
    );
    res.status(202).json({ requestId, number, worker: selected.name, status: remote.status || 'queued' });
  } catch (error) {
    if (error.code === '23505') return res.status(409).json({ error: 'number_already_managed' });
    res.status(502).json({ error: 'worker_request_failed', message: error.message });
  }
});

app.get('/api/requests/:id', adminOnly, async (req, res) => {
  const result = await pool.query(
    `SELECT r.id,r.phone_number,r.worker_request_id,r.status,r.error_message,w.name AS worker_name,w.base_url,w.api_secret_enc
     FROM connection_requests r JOIN workers w ON w.id=r.worker_id WHERE r.id=$1`,
    [req.params.id],
  );
  if (!result.rowCount) return res.status(404).json({ error: 'request_not_found' });
  const row = result.rows[0];
  try {
    const remote = await workerRequest(row, `/internal/v1/requests/${encodeURIComponent(row.worker_request_id)}`);
    await pool.query('UPDATE connection_requests SET status=$2,error_message=$3,updated_at=NOW() WHERE id=$1', [row.id, remote.status, remote.error || null]);
    // Le code est transmis uniquement à l'administrateur authentifié et n'est jamais écrit en base.
    res.json({ requestId: row.id, number: row.phone_number, worker: row.worker_name, status: remote.status, pairingCode: remote.pairingCode || null, codeExpiresAt: remote.codeExpiresAt || null, error: remote.error || null });
  } catch (error) {
    res.status(502).json({ error: 'worker_status_unavailable', message: error.message });
  }
});

app.use((error, req, res, next) => {
  console.error('[controller]', error.message);
  res.status(500).json({ error: 'internal_error' });
});

(async () => {
  await initDb();
  app.listen(PORT, () => console.log(`[MAIN] Controller prêt sur le port ${PORT}`));
})().catch(error => {
  console.error('[MAIN] Démarrage impossible:', error.message);
  process.exit(1);
});