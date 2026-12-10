# Partie B — Enquête sur le journal (Mohamed Coulibaly)

> ⚠️ Le fichier `journal-incident.jsonl` n'est pas présent dans ce dépôt.
> Dès que tu le déposes à la racine du projet, exécute la commande PowerShell ci-dessous (ou demande-moi de le faire) pour remplir automatiquement B1 à B7 :

```powershell
$logs = Get-Content journal-incident.jsonl | ConvertFrom-Json
$logs | Group-Object ip, evenement | Select-Object Count, Name | Sort-Object Count -Descending
```
