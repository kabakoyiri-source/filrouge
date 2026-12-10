# Partie C — CVSS 4.0 et rapport de vulnérabilité (Mohamed Coulibaly)

## C1 — Calcul CVSS 4.0 (IDOR sur `/api/notes/{id}`)

- **AV:N** (Network) : API exposée sur le réseau.
- **AC:L** (Low) : aucune condition particulière, simple changement d'ID dans l'URL.
- **AT:N** (None) : aucun prérequis technique.
- **PR:L** (Low) : tout étudiant possède un compte légitime.
- **UI:N** (None) : aucune interaction d'un autre utilisateur requise.
- **VC:H / VI:N / VA:N** : lecture complète des notes d'autrui (confidentialité élevée), sans modification ni indisponibilité.
- **SC:N / SI:N / SA:N** : pas d'impact sur les systèmes suivants.
- **Vecteur** : `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` (**Score de base : 7.1 — High**).

## C2 — Contexte universitaire
1. **Données sensibles protégées** : les notes relèvent de la vie privée des étudiants (loi n° 2013-015) et exposent l'université à des sanctions.
2. **Période d'examens / délibérations** : risque de fraude ou de contestation massive.
- **Métrique d'environnement à ajuster** : `CR:H` (*Confidentiality Requirement: High*), ce qui augmente le score environnemental.

## C3 — Rapport de vulnérabilité (1 page)

- **Titre** : Contrôle d'accès défaillant (IDOR) sur `/api/notes/{id}`
- **Composant concerné** : API ASP.NET Core — route `GET /api/notes/{id}`
- **Description** : Tout utilisateur authentifié peut lire la note d'un autre étudiant en changeant l'identifiant `{id}` dans l'URL, faute de vérification du propriétaire.
- **Étapes de reproduction (données fictives)** :
  1. Se connecter avec le compte étudiant fictif `U01` (`POST /api/login`).
  2. Appeler `GET /api/notes/2` (appartenant à `U02`).
  3. Observer le code HTTP `200` et la note retournée.
- **Preuve (extrait du journal)** : *(à coller depuis `journal-incident.jsonl` : ligne `notes.lecture` où `utilisateur != proprietaire`)*.
- **Impact** : Divulgation de toutes les notes de tous les étudiants.
- **Score et vecteur** : `7.1 (High)` — `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N`
- **Correctif recommandé** : Filtrer par propriétaire côté serveur (`WHERE id = @id AND etudiant_id = @userId`) et retourner `403 Forbidden` si absent.
- **Test de non-régression** : Vérifier que `GET /api/notes/{autreId}` renvoie `403` pour un utilisateur authentifié non propriétaire.

## C4 — Calendrier de divulgation coordonnée
- **J0** : Signalement privé à l'équipe technique (éviter toute exploitation).
- **J+2** : Accusé de réception et confirmation du défaut.
- **J+14** : Déploiement du correctif en production (délai court car faille triviale et données personnelles).
- **J+30** : Publication de l'avis de sécurité (laisse 15 jours aux instances pour mettre à jour).
