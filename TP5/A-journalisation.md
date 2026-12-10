# Partie A — Auditer et corriger la journalisation (Mohamed Coulibaly)

## A1 — Audit (8 défauts)

| # | Ligne / Route | Risque | Principe violé |
|---|---|---|---|
| 1 | `/login` : `log.LogInformation("Tentative..." + dto.Email + " / " + dto.MotDePasse)` | Mot de passe en clair et e-mail dans les logs | Données sensibles dans les journaux |
| 2 | `/login` : concaténation `+` dans `LogInformation` | Injection de logs (log forging) | Journalisation structurée |
| 3 | `/login` : `Results.NotFound("Utilisateur inconnu : " + dto.Email)` | Énumération de comptes valides | Réponses neutres |
| 4 | `/login` : `Results.Problem("Mot de passe incorrect pour " + dto.Email)` | Énumération de comptes + fuite d'e-mail | Réponses neutres |
| 5 | `/login` : aucun log sur échec ou succès de connexion | Impossible de détecter une attaque par force brute | Événement de sécurité non journalisé |
| 6 | `/paiements/webhook` : `log.LogInformation("Webhook reçu : " + corps)` | Corps complet du paiement journalisé + concaténation | Données sensibles dans les journaux |
| 7 | `/paiements/webhook` : `if (!SignatureValide(...)) { // à traiter plus tard }` | Traitement poursuivi malgré signature invalide | Échec ouvert (fail-open) |
| 8 | `/paiements/webhook` : `catch (Exception ex) { return Results.Problem(ex.ToString()); }` | Stack trace exposée au client, non journalisée | Messages d'erreur trop bavards |

## A2 — Code corrigé (adapté en Node.js pour le fil rouge)

```js
// Journalisation structurée JSON sans données sensibles
const logSecu = (evenement, ip, userId, extra = {}) =>
  console.log(JSON.stringify({ ts: new Date().toISOString(), evenement, ip, userId, ...extra }));

// Route /login : réponses neutres + journalisation structurée
if (req.method === 'POST' && url.pathname === '/login') {
  const ip = req.socket.remoteAddress ?? 'inconnue';
  const { login, motDePasse } = JSON.parse(corps);
  const u = db.prepare('SELECT * FROM etudiants WHERE login = ?').get(login);
  if (!u || !verifierMdp(motDePasse, u.mdp)) {
    logSecu('auth.echec', ip, u?.id ?? 'inconnu');
    return json(401, { erreur: 'refusé' }); // Réponse neutre identique
  }
  logSecu('auth.succes', ip, u.id);
  // ... création session signée ...
}

// Route /paiement/notification : échec fermé + correlationId en cas d'erreur
if (req.method === 'POST' && url.pathname === '/paiement/notification') {
  const ip = req.socket.remoteAddress ?? 'inconnue';
  const sig = req.headers['x-signature'];
  if (!verifierSig(corps, sig, SECRET_PAIEMENT)) {
    logSecu('paiement.signature_invalide', ip, 'anonyme');
    return json(401, { erreur: 'signature invalide' }); // Échec fermé
  }
  // ... confirmation paiement ...
}
// Dans le catch (erreur 500) :
const correlationId = randomBytes(8).toString('hex');
logSecu('serveur.erreur', 'local', 'systeme', { correlationId, msg: err.message });
return json(500, { erreur: 'erreur interne', correlationId });
```

## A3 — Trois tests (Node.js `node:test`)

```js
it('ne journalise jamais le mot de passe lors d’un échec /login', async () => {
  // Capturer console.log, appeler POST /login avec motDePasse: 'Secret123!'
  assert.ok(!logs.some((l) => l.includes('Secret123!')));
});

it('renvoie le même statut et corps pour compte inconnu et mauvais mot de passe', async () => {
  assert.equal(resInconnu.status, resMauvaisMdp.status);
  assert.equal(await resInconnu.text(), await resMauvaisMdp.text());
});

it('renvoie 401, journalise paiement.signature_invalide et ne confirme rien', async () => {
  const res = await fetch(`${base}/paiement/notification`, { method: 'POST', body });
  assert.equal(res.status, 401);
  assert.ok(logs.some((l) => l.includes('paiement.signature_invalide')));
});
```
