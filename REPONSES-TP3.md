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


---

## Partie 1 - Trivy, à la main

**Q4.** Pour `staybook-front:v1` : failles par gravité, sens des colonnes, d'où elles viennent.

Réponse : Trivy trouve 238 failles : LOW 49, MEDIUM 109, HIGH 77, CRITICAL 3. Installed Version = la version du paquet dans l'image ; Fixed Version = la version qui corrige la faille ; Status = l'état (par exemple `fixed` : un correctif existe). Je n'ai écrit aucune de ces failles : elles viennent de l'image de base du `FROM nginx:1.27-alpine` (Alpine et nginx, anciens), mon Dockerfile ajoute seulement la config nginx et les pages web.

**Q5.** Que change `--ignore-unfixed` ? Pourquoi est-ce raisonnable pour un pipeline qui bloque ? Pourquoi ne pas bloquer sur MEDIUM et LOW ?

Réponse : `--ignore-unfixed` cache les failles pour lesquelles aucun correctif n'existe encore. C'est raisonnable pour un pipeline qui bloque : on ne peut pas corriger ce qui n'a pas de correctif, donc bloquer serait inutile. On ne bloque pas sur MEDIUM et LOW car elles sont très nombreuses (158 sur 238) et le pipeline serait toujours rouge, donc ignoré. Chez moi, les deux scans donnent 80 (HIGH 77, CRITICAL 3), car Alpine 3.21.3 n'est plus maintenu et Trivy le signale : il ne voit plus les failles sans correctif.

**Q6.** Pour `staybook-gateway:v1` : à quoi correspondent les cibles `alpine` et `node-pkg` ? Laquelle dépend du `package.json`, laquelle du `FROM` ?

Réponse : La cible `alpine` (alpine 3.23.4 : 20 failles HIGH) correspond aux paquets du système de l'image : elle dépend du `FROM`. La cible `node-pkg` (Node.js : 40 failles, dont 2 CRITICAL) correspond aux paquets Node trouvés dans l'image : ceux de mon application dépendent de mon `package.json`, mais npm lui-même (dossier `usr/local/lib/node_modules/npm`, visible dans la sortie) vient de l'image de base Node, donc aussi du `FROM`.

## Partie 1.3 - Scanner sans construire

**Q7.** Que reproche Trivy au Dockerfile du front (identifiant, gravité, explication) ? Pourquoi un conteneur root est-il un risque alors qu'il est « isolé » ?

Réponse : Trivy signale DS-0002 (gravité HIGH) : le Dockerfile n'a aucune instruction `USER`, donc le conteneur tourne en root. Il signale aussi DS-0026 (LOW) : pas de `HEALTHCHECK`. Un conteneur root est un risque car l'isolation n'est pas totale : le conteneur partage le noyau de la machine, donc si un attaquant sort du conteneur (faille du noyau, dossier monté, etc.), il arrive avec les droits root sur la machine. En non-root, il aurait beaucoup moins de pouvoir.

**Q8.** `trivy fs --scanners vuln .` ne trouve rien dans les sources alors que l'image du gateway a des failles Node. Quel fichier Trivy lit-il ? Existe-t-il dans `gateway/` ? Que dit-on de `npm install` sans ce fichier ?

Réponse : Pour un projet Node, Trivy lit `package-lock.json`, qui contient les versions exactes de chaque dépendance. Dans `gateway/` il n'y a que `Dockerfile`, `package.json` et `src/` : le fichier n'existe pas, donc Trivy affiche « Supported files for scanner(s) not found » et ne vérifie rien (ce n'est pas la même chose que « aucune faille »). Cela montre que sans `package-lock.json`, `npm install` choisit les versions au moment de la construction (les plages du `package.json`, comme `^4.0.0`) : deux constructions à des dates différentes peuvent donner des versions différentes, et on ne peut ni les scanner dans les sources ni les reproduire.
