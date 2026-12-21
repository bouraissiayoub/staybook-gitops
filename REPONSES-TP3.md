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

## Partie 2 - L'étage sécurité de la CI

**Q9.** Les trois jobs du workflow : que fait chacun ? Qu'est-ce qui garantit qu'une image qui échoue au scan n'atteint jamais ghcr.io ?

Réponse : `securite-code` vérifie le Dockerfile (`trivy config`) et cherche des secrets oubliés dans le dépôt. `build-scan-push` construit l'image, la scanne, la publie, produit le SBOM et la signe. `update-gitops` écrit le nouveau tag dans `overlays/dev` du dépôt GitOps. Une image qui échoue au scan n'est jamais publiée car le premier build utilise `load: true` (l'image reste sur le runner), puis le scan barrière (`--exit-code 1`) arrête le job en cas d'échec ; le `push: true` ne vient qu'après, et `needs:` empêche les jobs suivants de démarrer.

**Q10.** Tag Git et SHA, tj-actions/changed-files (mars 2025), `permissions: {}`.

Réponse : Un tag Git (comme `v4`) est une étiquette posée sur un commit : celui qui a les droits d'écriture sur le dépôt de l'action peut la déplacer vers un autre code. Un SHA désigne un commit précis qu'on ne peut pas changer. En mars 2025, le dépôt tj-actions/changed-files a été compromis et ses tags ont été déplacés vers un code malveillant qui affichait dans les logs les secrets des CI ; les dépôts qui utilisaient un SHA n'ont pas exécuté ce code. `permissions: {}` donne par défaut aucun droit au jeton du workflow : chaque job demande seulement ce dont il a besoin (moindre privilège).

**Q11.** Premier push : quel job échoue, à quelle étape, avec quel message ? Les autres ont-ils tourné ? Image publiée ? StayBook dev a-t-il changé ?

Réponse : Le job « Sécurité 1/2 - Dockerfile et secrets » échoue, à l'étape « Dockerfile - mauvaises configurations », avec `DS-0002 (HIGH): Specify at least 1 USER command in Dockerfile with non-root user as argument` puis `Process completed with exit code 1`. Les deux autres jobs n'ont pas tourné (ils sont barrés en gris), donc aucune image n'a été publiée et StayBook dev n'a pas changé. C'est la même faille que celle vue à la question 7 (le conteneur tourne en root), mais cette fois la CI la bloque toute seule.

**Q12.** Dans le `git diff` : quelle image remplace `nginx:1.27-alpine` ? Pourquoi 80 devient 8080 ? Pourquoi `USER 101` et non `USER nginx` ?

Réponse : L'image de base devient `nginxinc/nginx-unprivileged:1.27-alpine`, une variante de nginx faite pour tourner sans être root (la version de nginx ne change pas). Le port passe de 80 à 8080 car un utilisateur ordinaire ne peut pas ouvrir un port inférieur à 1024. On écrit `USER 101` (un numéro) et pas `USER nginx` (un nom) pour que Kubernetes puisse vérifier que le conteneur n'est pas root sans avoir à lire le fichier `/etc/passwd` de l'image.

**Q13.** Deuxième push : où le pipeline s'arrête-t-il ? Combien de failles ? Les problèmes « root » et « failles » étaient-ils liés ? Lequel se voit dans le Dockerfile, lequel seulement dans l'image ?

Réponse : Le premier job passe (la faille root est corrigée), mais le pipeline s'arrête dans le deuxième job, à l'étape « Scan de l'image - barrière » : Trivy trouve 78 failles (HIGH 75, CRITICAL 3) sur alpine 3.21.3, toutes avec un correctif disponible. Les deux problèmes ne sont pas liés : passer en non-root change l'utilisateur, pas les paquets de l'image, qui viennent toujours de la même vieille base Alpine. Le problème « root » se voit dans le Dockerfile (`trivy config`), alors que les failles ne se voient que dans l'image construite (`trivy image`), car elles sont dans les paquets de l'image de base.

**Q14.** Trois choses distinguent ce Dockerfile du précédent : la version, la variante `slim`, `apk upgrade`. À quoi sert chacune ? Laquelle réduira le nombre de failles futures ?

Réponse : La version (nginx 1.31 au lieu de 1.27) apporte les corrections des failles connues de l'ancienne version. La variante `slim` contient moins de paquets installés, donc moins de failles possibles. `apk upgrade` applique les correctifs publiés depuis la construction de l'image de base (il tourne en `USER root`, puis `USER 101` remet l'utilisateur non-root). C'est `slim` qui réduira le plus les failles futures : les deux autres ne corrigent que les failles déjà connues aujourd'hui.

**Q15.** Qu'est-ce qu'un SBOM ? Que contient celui téléchargé ? À quelle question répond-il le jour d'une faille critique (Log4Shell, décembre 2021) ?

Réponse : Un SBOM (Software Bill of Materials) est l'inventaire de tout ce que contient une image : la liste de ses composants avec leur version. Celui que j'ai téléchargé (`sbom-front-sha-fb3b5f7`, format CycloneDX) contient 22 composants : le système `alpine 3.24.2` et ses paquets (busybox, libcrypto3, apk-tools...) avec leurs versions (l'ancienne image en avait 68 : l'effet de `slim`). Le jour où une faille critique est annoncée dans une bibliothèque (comme Log4Shell dans log4j en décembre 2021), le SBOM de chaque image répond en quelques secondes à la question : « est-ce que cette bibliothèque est dans mes images, et dans quelle version ? », sans avoir à ouvrir chaque image.

## Partie 2.5 - L'image a changé, le manifest doit suivre

**Q16.** Deux pods front coexistent : lequel est prêt, lequel non, pourquoi ? Pourquoi le site répond-il quand même ? Que dit cela du « contrat » entre une image et son manifest ?

Réponse : Le nouveau pod (`front-87bfc5855-...`) est en 0/1 : il n'est pas prêt, car sa sonde de readiness teste le port 80 (« connection refused ») alors que la nouvelle image écoute sur 8080. L'ancien pod (`front-f97657865-...`, 4 jours) est 1/1, prêt. Le site répond quand même (code 200) parce que Kubernetes garde l'ancien pod tant que le nouveau n'est pas prêt, et le Service n'envoie le trafic qu'aux pods prêts : c'est l'ancien qui répond. Cela montre qu'une image et son manifest forment un contrat (port, utilisateur, sondes) : si l'image change, le manifest doit changer avec elle.

**Q17.** Dans `40-front.yaml`, le `port: 80` du Service n'a pas changé, seul `targetPort` passe à 8080. Pourquoi est-ce suffisant, pourquoi est-ce préférable ? Que se serait-il passé en prod si l'on avait fusionné ce manifest sans promouvoir l'image dans la même pull request ?

Réponse : C'est suffisant car seul le trajet entre le Service et le pod change : ceux qui appellent le front continuent de parler au Service sur le port 80, et le Service les redirige vers le port 8080 du pod. C'est préférable car le contrat avec l'extérieur reste le même (on change une seule ligne, rien d'autre à modifier chez ceux qui appellent le front). Si le manifest avait été fusionné sans promouvoir l'image, la prod aurait encore tourné avec l'ancienne image (v1, nginx sur le port 80) alors que le manifest vise le port 8080 : les nouveaux pods ne seraient jamais prêts (sonde sur 8080 refusée) et le Service enverrait le trafic vers un port où personne n'écoute, donc le front de la prod serait en panne. C'est pour ça que le changement de manifest et la promotion de l'image doivent aller ensemble, dans la même pull request.

## Partie 2.6 - Quand une faille ne peut pas être corrigée tout de suite

**Q18.** Quelles informations le `.trivyignore` impose-t-il ? Pourquoi une date d'expiration ? Qui peut modifier ce fichier ? Ignorer une faille ou accepter un risque ?

Réponse : Pour chaque faille ignorée, le fichier impose : qui a décidé, pourquoi elle ne nous concerne pas (ou pourquoi on ne peut pas la corriger), et une date d'expiration (`exp:`). La date d'expiration sert à ce que l'exception soit temporaire : passé cette date, Trivy signale de nouveau la faille et la CI redevient rouge, donc on ne l'oublie pas. Seule l'équipe sécurité ou le responsable du projet devrait pouvoir modifier ce fichier (comme au TP 2, avec un `CODEOWNERS` et une protection de branche), car ignorer une faille affaiblit la barrière. « Ignorer » une faille, c'est seulement faire taire l'alerte dans l'outil ; « accepter un risque » est une décision d'un responsable qui a compris la faille, qui l'écrit avec sa raison et sa date, et qui en assume les conséquences.
