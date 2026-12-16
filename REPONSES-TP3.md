# TP 3 - StayBook sécurisé : DevSecOps avec Trivy, Kyverno et Argo CD

- Nom : Ayoub Bouraissi
- Dépôt GitOps : https://github.com/bouraissiayoub/staybook-gitops
- Dépôt sources : https://github.com/bouraissiayoub/staybook-src

---

## Partie 0 - Le cluster revient, pas les secrets

**Q1.** Après avoir recréé le cluster : état de `staybook-dev` et `staybook-prod`, message des SealedSecrets, et ce qui manque.

Réponse : `staybook-dev` et `staybook-prod` sont OutOfSync et Degraded. Chaque SealedSecret affiche « no key could decrypt secret » (SYNCED False), donc les Secrets n'existent pas et les pods postgres restent en ContainerCreating. Ce qui manque, c'est la clé privée de l'ancien cluster : le nouveau contrôleur a créé une autre paire de clés, et personne ne peut retrouver l'ancienne car elle n'existait que dans le cluster supprimé (je ne l'avais pas sauvegardée).

**Q2.** La dernière partie du script `reseal-secrets.sh` : que fait-elle, où écrit-elle le fichier, pourquoi pas dans le dépôt, et où le ranger en entreprise ?

Réponse : La dernière partie sauvegarde la clé privée du contrôleur Sealed Secrets (`kubectl get secret ... > fichier`), ce que je n'avais pas fait au TP 2. Le fichier est écrit dans mon dossier personnel (`~/sealed-secrets-cle-privee-<date>.yaml`), avec `chmod 600`, donc hors du dépôt. Il ne faut surtout pas le mettre dans Git : avec cette clé, n'importe qui qui lit le dépôt pourrait déchiffrer tous les SealedSecrets. En entreprise, on le range dans un coffre-fort de secrets (par exemple Vault ou le gestionnaire de secrets du cloud), avec un accès limité et une sauvegarde chiffrée.

**Q3.** Sur quoi la synchronisation était-elle bloquée ? Pourquoi un nouveau commit ne suffisait-il pas ? En production, combien de temps durerait une telle panne ?

Réponse : Elle était bloquée sur les bases de données : Argo CD applique les ressources par vagues et attend qu'une vague soit en bonne santé avant de passer à la suivante. Les StatefulSets postgres restaient en Progressing (pas de Secret, donc pods en ContainerCreating), et les services, Deployments et le front restaient Missing. Un nouveau commit ne suffisait pas parce que l'ancienne opération était toujours en cours : Argo CD fait une opération à la fois et elle attendait encore l'ancienne version. Il a fallu `argocd app terminate-op` pour la stopper, puis une nouvelle synchronisation a utilisé le bon commit. En production, la panne durerait le temps de comprendre le problème, pas celui de taper les commandes (qui prennent quelques secondes).

