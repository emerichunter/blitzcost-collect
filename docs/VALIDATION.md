# VALIDATION — statut honnête (R4)

| Mode | Statut | Jamais |
|---|---|---|
| `--provider aws` | **`code + fixtures`** | `live` |
| `--provider k8s` | **`code + fixtures`** | `live` |
| `--provider manual` | code + fichier d'inventaire de test (chiffres `DECLARE`) | `live` |

**Il n'existe ni compte AWS ni cluster Kubernetes réel dans l'environnement de développement.**
`kind` et `minikube` : absents de l'hôte (vérifié : `which kind minikube` → rien) ; rien n'a été
installé. Donc Kubernetes est validé sur fixtures, comme AWS.

## Ce que « code + fixtures » prouve

- le script s'exécute de bout en bout sans WARN, produit un bundle conforme au contrat
  `blitz-common` (`battle-test` → `RESULT: PASSED`) et ÉCHOUE sur un bundle corrompu
  (`tests/run-tests.sh`, section 4) ;
- les champs sensibles présents dans les réponses brutes de test (tags, nom d'utilisateur
  maître, endpoint, clé KMS, IP, nom de clé EC2 — porteurs d'une valeur sentinelle
  `BLITZ-SECRET-987654`) n'arrivent jamais dans le bundle ;
- seuls des appels en lecture seule sont émis (journal du faux CLI).

## Ce que « code + fixtures » ne prouve PAS

1. **Les fixtures ne sont pas des sorties réelles de l'aws CLI.** Elles reproduisent la *forme*
   documentée de l'API (pages citées en tête de `tests/stubs/stub_aws.py`, lues le 2026-12-19) ;
   un compte réel peut renvoyer des champs, des ordres ou des valeurs différents.
2. **`--query` (JMESPath) est évalué par un mini-interpréteur écrit pour le test**
   (sous-ensemble : projection, filtre, hash, `==`, `avg/min/max/sum/length/starts_with`), pas par
   le vrai CLI. Les expressions de `cost_collect.sh` sont écrites pour être du JMESPath standard,
   mais ne sont **pas vérifiées contre le vrai `aws`**.
3. `EngineLifecycleSupport`, `StorageThroughput`, `IOOptimized`/`StorageType = aurora-iopt1` :
   noms de champs lus dans la documentation d'API (DBInstance, DBCluster, CreateDBInstance) ;
   leur présence dépend de la version du CLI et du moteur. Absents → `null` dans le bundle et le moteur
   l'affiche comme tel, jamais comme une valeur.
4. Le p95 est `p95_worst_hour` (max des p95 horaires) : une borne haute du p95 de la fenêtre, pas le p95 exact.
5. `kubectl` : le faux CLI ne **évalue pas** les jsonpath ; il rejoue les lignes que la liste blanche
   *devrait* produire. Un jsonpath erroné ne serait pas détecté ici.
6. `kubectl top` est un instantané unique (metrics-server), pas une fenêtre.

## Ce qui manque pour passer en `live`

- **AWS** : un compte (ou rôle) en lecture seule portant `docs/iam-readonly-policy.json`, avec au moins
  une instance RDS PostgreSQL, une MySQL et un cluster Aurora ayant ≥ 14 jours de métriques ; lancer
  `cost_collect.sh --provider aws ...` puis `battle-test.sh`, comparer les agrégats à la console CloudWatch.
- **K8s** : un cluster (kind/minikube suffit pour la forme, un cluster avec metrics-server et
  CloudNativePG pour les familles), lancer `--provider k8s` et vérifier les jsonpath.
- Ajouter la version validée dans la matrice `COVERAGE.md` **et** retirer la ligne `UNVALIDATED` du
  moteur (`VALIDATED_LIVE` dans `cost_report.py`) dans le même commit.
