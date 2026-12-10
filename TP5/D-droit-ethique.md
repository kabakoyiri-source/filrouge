# Partie D — Droit, Cyber Resilience Act et éthique (Mohamed Coulibaly)

## D1 — Données personnelles (Loi n° 2013-015, modifiée en 2017)
- **Informations à rassembler avant d'informer l'APDP** : nature des données exposées (notes), nombre exact d'étudiants concernés, chronologie de l'incident, mesures de confinement prises.
- **Code pénal 2024 à vérifier** : les articles exacts réprimant l'accès et le maintien frauduleux dans un système d'information (non vérifiables sans le texte officiel sous les yeux).

## D2 — Qualification (Loi n° 2019-056 sur la cybercriminalité)
- **Actes réussis** : accès/maintien frauduleux dans un système (après obtention de l'accès) et collecte/extraction illicite de données personnelles (notes d'autres étudiants).
- **Actes seulement tentés** : tentatives répétées d'authentification échouées et éventuels appels bloqués par les contrôles en place (à préciser avec les lignes exactes de `journal-incident.jsonl`).

## D3 — Cyber Resilience Act (CRA)
- Constat : **lundi 14 décembre 2026 à 09h30 UTC**.
  - **Échéance alerte précoce (24 h)** : **mardi 15 décembre 2026 à 09h30 UTC**.
  - **Échéance notification complète (72 h)** : **jeudi 17 décembre 2026 à 09h30 UTC**.
- **Qui doit les envoyer ?** : **le fabricant** (la start-up de Bamako qui vend l'application en Europe).
- **Condition « activement exploitée »** : **oui**, si le journal montre une exploitation réelle en production par un tiers non autorisé (à confirmer par les lignes `notes.lecture` sur des comptes tiers dans `journal-incident.jsonl`).

## D4 — Éthique
- **Réponse au collègue** : **Refus catégorique.** Tester un système réel sans autorisation écrite préalable est illégal et contraire à la règle du TP.
- **Message au responsable du portail (5 lignes)** :
  > Bonjour, lors d'un audit de sécurité sur notre environnement de test, nous avons identifié une vulnérabilité de contrôle d'accès (IDOR) sur la route `/api/notes/{id}`. Nous n'avons effectué aucun test sur votre portail en production. Nous vous recommandons de vérifier si ce défaut est présent de votre côté et de restreindre l'accès aux notes au seul propriétaire authentifié. Nous restons disponibles pour vous transmettre le correctif. Cordialement, Mohamed Coulibaly.
