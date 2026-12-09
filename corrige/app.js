import http from 'node:http';
import { createHmac, pbkdf2Sync, randomBytes, timingSafeEqual } from 'node:crypto';
import { creerBase } from '../db.js';

// [TP3-1] Hachage fort PBKDF2 avec sel aléatoire (remplace MD5)
const hacherMdp = (mdp) => {
  const sel = randomBytes(16).toString('hex');
  const cle = pbkdf2Sync(mdp, sel, 100_000, 32, 'sha256').toString('hex');
  return `${sel}:${cle}`;
};
const verifierMdp = (mdp, stocke) => {
  const [sel, attendu] = (stocke ?? '').split(':');
  if (!sel || !attendu) return false;
  const calcule = pbkdf2Sync(mdp, sel, 100_000, 32, 'sha256');
  return timingSafeEqual(calcule, Buffer.from(attendu, 'hex'));
};

// [TP3-2 & 3] Signature HMAC-SHA256 + comparaison en temps constant
const signer = (val, secret) => createHmac('sha256', secret).update(val).digest('hex');
const verifierSig = (val, sig, secret) => {
  if (!sig) return false;
  const attendu = Buffer.from(signer(val, secret), 'hex');
  const recu = Buffer.from(sig, 'hex');
  return attendu.length === recu.length && timingSafeEqual(attendu, recu);
};

// [TP2-XSS] Échappement HTML pour neutraliser les balises injectées
const echapper = (s) =>
  s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

export const SECRET_PAIEMENT = process.env.WEBHOOK_SECRET ?? 'secret-mobile-money-2026';

export function creerApp() {
  const db = creerBase(hacherMdp);
  const sessions = new Map(); // sid -> { userId, expireA }
  const tentatives = new Map(); // ip -> { nb, resetA }
  const secretSession = randomBytes(32);

  const lireSession = (cookie = '') => {
    const brut = /sid=([^;]+)/.exec(cookie)?.[1];
    if (!brut || !brut.includes('.')) return null;
    const [sid, sig] = brut.split('.');
    // [TP3-2] Vérifier la signature du cookie et l'expiration
    if (!verifierSig(sid, sig, secretSession)) return null;
    const s = sessions.get(sid);
    if (!s || Date.now() > s.expireA) {
      sessions.delete(sid);
      return null;
    }
    return { sid, userId: s.userId };
  };

  return http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    let corps = '';
    for await (const c of req) corps += c;
    const json = (code, obj) => {
      res.writeHead(code, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(obj));
    };
    const session = lireSession(req.headers.cookie);
    try {
      if (req.method === 'POST' && url.pathname === '/login') {
        // [TP3-3] Limitation des tentatives (max 5 par minute et par IP)
        const ip = req.socket.remoteAddress ?? 'local';
        const now = Date.now();
        const t = tentatives.get(ip);
        if (t && now < t.resetA && t.nb >= 5) return json(429, { erreur: 'trop de tentatives' });

        const { login, motDePasse } = JSON.parse(corps);
        const u = db.prepare('SELECT * FROM etudiants WHERE login = ?').get(login);
        if (!u || !verifierMdp(motDePasse, u.mdp)) {
          const nb = t && now < t.resetA ? t.nb + 1 : 1;
          tentatives.set(ip, { nb, resetA: t && now < t.resetA ? t.resetA : now + 60_000 });
          return json(401, { erreur: 'refusé' });
        }
        tentatives.delete(ip);

        // [TP3-2] Jeton aléatoire signé HMAC + expiration 15 min + cookie HttpOnly/SameSite
        const sid = randomBytes(16).toString('hex');
        sessions.set(sid, { userId: u.id, expireA: now + 15 * 60_000 });
        const cookieVal = `${sid}.${signer(sid, secretSession)}`;
        res.setHeader('Set-Cookie', `sid=${cookieVal}; HttpOnly; SameSite=Lax; Path=/`);
        return json(200, { ok: true });
      }
      if (req.method === 'POST' && url.pathname === '/logout') {
        // [TP3-2] Révocation explicite de la session
        if (session) sessions.delete(session.sid);
        res.setHeader('Set-Cookie', 'sid=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/');
        return json(200, { ok: true });
      }
      if (url.pathname.startsWith('/notes/')) {
        if (!session) return json(401, { erreur: 'non connecté' });
        const id = decodeURIComponent(url.pathname.slice(7));
        // [TP2-SQLi] Validation stricte : id doit être un entier positif
        if (!/^\d+$/.test(id)) return json(400, { erreur: 'id invalide' });
        // [TP2-SQLi + IDOR] Requête préparée (?) + vérification du propriétaire
        const lignes = db.prepare('SELECT * FROM notes WHERE id = ? AND etudiant_id = ?')
          .all(Number(id), session.userId);
        if (lignes.length === 0) return json(403, { erreur: 'accès refusé' });
        return json(200, lignes);
      }
      if (url.pathname === '/recherche') {
        // [TP2-XSS] Échapper le paramètre q avant de l'insérer dans le HTML
        const q = echapper(url.searchParams.get('q') ?? '');
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(`<h1>Résultats pour ${q}</h1>`);
      }
      if (req.method === 'POST' && url.pathname === '/paiement/notification') {
        // [TP3-3] Vérifier la signature HMAC-SHA256 du webhook de paiement
        const sig = req.headers['x-signature'];
        if (!verifierSig(corps, sig, SECRET_PAIEMENT)) {
          return json(401, { erreur: 'signature invalide' });
        }
        const { reference } = JSON.parse(corps);
        db.prepare("UPDATE paiements SET statut='PAYE' WHERE reference=?").run(reference);
        return json(200, { ok: true });
      }
      json(404, { erreur: 'introuvable' });
    } catch {
      // [Info Disclosure] Ne pas exposer e.stack dans la réponse d'erreur
      json(500, { erreur: 'erreur interne' });
    }
  });
}
