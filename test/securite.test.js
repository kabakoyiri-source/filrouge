import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';

const cible = process.env.APP_PATH ?? '../corrige/app.js';
const { creerApp, SECRET_PAIEMENT } = await import(cible);

describe(`Tests sécurité (${cible})`, () => {
  let serveur, base, cookieAwa;

  before(async () => {
    serveur = creerApp();
    await new Promise((r) => serveur.listen(0, '127.0.0.1', r));
    base = `http://127.0.0.1:${serveur.address().port}`;
    const res = await fetch(`${base}/login`, {
      method: 'POST',
      body: JSON.stringify({ login: 'awa', motDePasse: 'Soleil-Bamako-2026' }),
    });
    cookieAwa = res.headers.get('set-cookie').split(';')[0];
  });

  after(() => serveur.close());

  // --- TP 2 ---
  it('bloque l’accès à la note d’un autre étudiant (IDOR)', async () => {
    const res = await fetch(`${base}/notes/2`, { headers: { Cookie: cookieAwa } });
    assert.equal(res.status, 403);
  });

  it('bloque une injection SQL sur /notes/:id', async () => {
    const res = await fetch(`${base}/notes/1%20OR%201=1`, { headers: { Cookie: cookieAwa } });
    assert.equal(res.status, 400);
  });

  it('échappe les balises HTML contre le XSS sur /recherche', async () => {
    const res = await fetch(`${base}/recherche?q=%3Cscript%3Ealert(1)%3C/script%3E`);
    const html = await res.text();
    assert.ok(!html.includes('<script>'));
    assert.ok(html.includes('&lt;script&gt;'));
  });

  // --- TP 3 ---
  it('rejette un cookie de session falsifié (signature HMAC)', async () => {
    const res = await fetch(`${base}/notes/1`, { headers: { Cookie: 'sid=faux.0000' } });
    assert.equal(res.status, 401);
  });

  it('révoque la session lors du /logout', async () => {
    const out = await fetch(`${base}/logout`, { method: 'POST', headers: { Cookie: cookieAwa } });
    assert.equal(out.status, 200);
    const res = await fetch(`${base}/notes/1`, { headers: { Cookie: cookieAwa } });
    assert.equal(res.status, 401);
  });

  it('vérifie la signature HMAC du webhook /paiement/notification', async () => {
    const body = JSON.stringify({ reference: 'INS-001' });
    const ko = await fetch(`${base}/paiement/notification`, { method: 'POST', body });
    assert.equal(ko.status, 401);

    const sig = createHmac('sha256', SECRET_PAIEMENT ?? 'secret').update(body).digest('hex');
    const ok = await fetch(`${base}/paiement/notification`, {
      method: 'POST',
      headers: { 'X-Signature': sig },
      body,
    });
    assert.equal(ok.status, 200);
  });

  it('limite les tentatives de connexion (/login -> 429)', async () => {
    const bad = JSON.stringify({ login: 'awa', motDePasse: 'faux' });
    for (let i = 0; i < 5; i++) {
      const r = await fetch(`${base}/login`, { method: 'POST', body: bad });
      assert.equal(r.status, 401);
    }
    const bloque = await fetch(`${base}/login`, { method: 'POST', body: bad });
    assert.equal(bloque.status, 429);
  });
});
