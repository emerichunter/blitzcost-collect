> **Positioning** : database-layer cost audit — rightsizing informed by query patterns and schema health, not just CloudWatch graphs. We recommend; the client executes. See [blitz-plan/docs/POSITIONING.md](../blitz-plan/docs/POSITIONING.md).

# blitzcost-collect (public, MIT)

Collecteur **zero-knowledge** de l'offre T4 « Cost/ROI » de la famille Blitz : il produit un
*bundle d'inventaire et de métriques agrégées* d'un parc de bases (AWS RDS/Aurora, VM décrites
à la main, noeuds Kubernetes + clusters Postgres). Le moteur qui chiffre les économies est un
dépôt privé distinct (`blitzcost-engine`) : ici on ne fait que collecter, de façon auditable.

## Ce que ce dépôt garantit

- **Aucun secret, aucune donnée** (R1) : inventaire et métriques agrégées seulement. Les tags
  AWS, les variables d'environnement, les secrets et ConfigMaps K8s ne sont jamais lus.
- **Aucune dépendance sur le client** (R2) : bash + `aws` CLI (mode AWS) ou `kubectl` (mode K8s)
  déjà présents. Ni agent, ni Python, ni installation. `jq` n'est pas requis non plus.
- **Lecture seule** : policy IAM minimale dans `docs/iam-readonly-policy.json`.
- **Bundle conforme au contrat `blitz-common`** : `manifest.json` écrit en dernier, une famille
  absente est déclarée (`_present:false` + `_reason`), `SHA256SUMS`.

## Statut de validation (R4) — lire `docs/VALIDATION.md`

| Mode | Statut |
|---|---|
| `--provider aws` | **code + fixtures** (faux `aws` rejouant des formes de réponse documentées). **Jamais live.** |
| `--provider k8s` | **code + fixtures** (faux `kubectl`). **Jamais live.** |
| `--provider manual` | code + fichier d'inventaire réel (CSV) ; chiffres étiquetés `DECLARE`. |

GCP et Azure : **cible**, non livré.

## Utilisation

```bash
bash cost_collect.sh --provider aws --region eu-west-3 [--profile P] [--days 14] --out DIR
bash cost_collect.sh --provider manual --inventory inventory.csv --out DIR
bash cost_collect.sh --provider k8s [--context C] [--namespace N] --out DIR
bash ../blitz-common/lib/battle-test.sh DIR/blitzcost_audit_<provider>_<UTC>
```

Voir `docs/INVENTORY-FORMAT.md` pour le fichier manuel.
