# COVERAGE — ligne cost (T4)

Source de vérité de ce qui est collecté, par quel objet, et **comment c'est validé**. (La matrice
`/root/work/blitz/docs/COVERAGE.md` des lignes base de données n'est pas modifiée par le lot 4.)

| Famille | Fichier | Mode | Objet exact interrogé | Statut de validation |
|---|---|---|---|---|
| inventaire RDS/Aurora | `inventory_aws-<région>.json` | aws | `rds describe-db-instances`, `rds describe-db-clusters` (projection `--query` en liste blanche) | code + fixtures |
| métriques RDS/Aurora | `metrics_aws-<région>.json` | aws | `cloudwatch get-metric-statistics` (namespace `AWS/RDS`, période 3600 s, agrégation par le CLI : avg/min/max/sum, p95 horaire) | code + fixtures |
| EC2 (optionnel) | `ec2_instances.json` | aws `--with-ec2` | `ec2 describe-instances` (liste blanche) | code + fixtures |
| EBS (optionnel) | `ebs_volumes.json` | aws `--with-ec2` | `ec2 describe-volumes` (liste blanche) | code + fixtures |
| inventaire VM | `inventory_manual-<fichier>.json` | manual | fichier CSV humain | **DECLARE** (jamais mesuré) |
| inventaire K8s | `inventory_k8s-<contexte>.json` | k8s | `kubectl get nodes/pods/pvc` + CRD `clusters.postgresql.cnpg.io` (jsonpath en liste blanche) | code + fixtures |
| usage K8s | `metrics_k8s-<contexte>.json` | k8s | `kubectl top nodes/pods` (metrics-server) ; instantané unique | code + fixtures ; absent déclaré sans metrics-server |

Versions réellement validées en live : **aucune**. GCP et Azure : **cible**, non livré.
