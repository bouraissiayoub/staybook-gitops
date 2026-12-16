#!/bin/bash
# Rechiffre les 4 mots de passe PostgreSQL avec la clé du cluster COURANT (ce que vous avez fait
# à la main en partie 3.4 du TP 2), et sauvegarde la clé privée du contrôleur hors du dépôt.
# Usage : ./scripts/reseal-secrets.sh      (depuis la racine de staybook-gitops)
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== certificat public du contrôleur de CE cluster"
kubeseal --fetch-cert > pub-cert.pem

for env in dev prod; do
  out=overlays/$env/sealed-secrets.yaml
  : > "$out"
  for db in hotels reservations; do
    kubectl create secret generic "postgres-$db" -n "staybook-$env" --dry-run=client -o yaml \
      --from-literal=POSTGRES_DB="$db" --from-literal=POSTGRES_USER="$db" --from-literal=POSTGRES_PASSWORD="$db" \
      | kubeseal --format yaml --cert pub-cert.pem >> "$out"
  done
  echo "== $out : $(grep -c 'kind: SealedSecret' "$out") SealedSecrets"
done

backup="$HOME/sealed-secrets-cle-privee-$(date +%Y%m%d-%H%M).yaml"
kubectl -n kube-system get secret -l sealedsecrets.bitnami.com/sealed-secrets-key -o yaml > "$backup"
chmod 600 "$backup"
echo "== clé privée sauvegardée dans $backup (HORS du dépôt : ne la commitez jamais)"
