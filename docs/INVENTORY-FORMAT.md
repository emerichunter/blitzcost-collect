# Format du fichier d'inventaire manuel (`--provider manual`)

Pour une VM ou un serveur on-prem que le collecteur ne peut pas interroger : l'humain décrit
la machine dans un **CSV** (YAML : non livré en V1). Tous les chiffres saisis sont étiquetés
`DECLARE` dans le rapport : ils ne sont **jamais** présentés comme `MESURE`.

```csv
name,vcpu,ram_gb,disk_gb,monthly_cost,currency,cpu_p95_pct,ram_used_pct,engine,engine_version
vm-db-01,16,64,500,900,EUR,10,25,postgres,14.5
```

| Colonne | Obligatoire | Sens |
|---|---|---|
| `name` | oui | identifiant `[A-Za-z0-9._-]+` (pas de nom de personne, pas de secret) |
| `vcpu`, `ram_gb`, `disk_gb` | oui | nombres (cœurs, GiB, GB) |
| `monthly_cost`, `currency` | oui | prix mensuel **déclaré**, devise ISO-4217 sur 3 lettres |
| `cpu_p95_pct`, `ram_used_pct` | non | utilisation déclarée 0-100 ; vide = inconnue |
| `engine`, `engine_version` | non | texte libre (`postgres`, `14.5`) |

Contraintes : pas de guillemets ni de virgule dans les champs (séparateur `,` simple) ; la
première ligne est l'en-tête exact ci-dessus (les colonnes optionnelles peuvent être omises à
droite). Une ligne invalide est ignorée avec une ligne `WARN` (la collecte n'est alors pas « propre »).
