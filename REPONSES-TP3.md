# TP 3 - StayBook sécurisé : DevSecOps avec Trivy, Kyverno et Argo CD

- Nom : Ayoub Bouraissi
- Dépôt GitOps : https://github.com/bouraissiayoub/staybook-gitops
- Dépôt sources : https://github.com/bouraissiayoub/staybook-src

---

## Partie 0 - Le cluster revient, pas les secrets

**Q1.** État de `staybook-dev` et `staybook-prod`, message des SealedSecrets, ce qui manque.

Réponse : staybook-dev et staybook-prod sont OutOfSync et Degraded. Les SealedSecrets disent « no key could decrypt secret » (SYNCED False), donc il n'y a pas de Secret et les pods postgres restent en ContainerCreating. Ce qui manque, c'est la clé privée de l'ancien cluster : le nouveau contrôleur a fait une autre clé, et l'ancienne était seulement dans le cluster supprimé (je ne l'avais pas sauvegardée).

**Q2.** La dernière partie du script `reseal-secrets.sh`.

Réponse : Elle sauvegarde la clé privée du contrôleur dans un fichier de mon dossier personnel (`~/sealed-secrets-cle-privee-date.yaml`), avec chmod 600, donc hors du dépôt. Il ne faut pas la mettre dans Git, car avec cette clé tout le monde pourrait déchiffrer les secrets. En entreprise, on la range dans un coffre-fort (Vault ou le gestionnaire de secrets du cloud).

**Q3.** Sur quoi la synchronisation était bloquée ? Pourquoi un nouveau commit ne suffisait pas ?

Réponse : Elle était bloquée sur les bases postgres : Argo CD applique par vagues (sync waves) et attend qu'une vague soit Healthy. Sans Secret, les StatefulSets restent Progressing, et les services et le front restent Missing. Un nouveau commit ne suffit pas car l'ancienne opération tourne encore (une seule à la fois) : il faut `argocd app terminate-op`. En production, la panne dure le temps de comprendre, pas de taper les commandes.

## Partie 1 - Trivy, à la main

**Q4.** Failles de `staybook-front:v1` par gravité, sens des colonnes, d'où elles viennent.

Réponse : 238 failles : LOW 49, MEDIUM 109, HIGH 77, CRITICAL 3. Installed Version = la version dans l'image ; Fixed Version = la version qui corrige la faille ; Status = l'état (fixed = un correctif existe). Elles viennent de l'image de base `nginx:1.27-alpine` (le FROM), pas de mon code.

**Q5.** Que change `--ignore-unfixed` ? Pourquoi ne pas bloquer sur MEDIUM et LOW ?

Réponse : `--ignore-unfixed` cache les failles sans correctif. C'est bien pour bloquer : on ne peut pas corriger ce qui n'a pas de correctif. On ne bloque pas sur MEDIUM et LOW car il y en a trop (158 sur 238) et le pipeline serait toujours rouge. Chez moi, les deux scans donnent 80, car Alpine 3.21.3 n'est plus maintenu.

**Q6.** Les cibles `alpine` et `node-pkg` du gateway.

Réponse : `alpine` (20 failles HIGH) = les paquets du système, ça dépend du FROM. `node-pkg` (40 failles) = les paquets Node : ceux de mon appli dépendent du package.json, mais npm vient de l'image Node, donc du FROM aussi.

## 1.3 - Scanner sans construire

**Q7.** Que reproche Trivy au Dockerfile du front ? Pourquoi root est un risque ?

Réponse : DS-0002 (HIGH) : pas d'instruction USER, donc le conteneur tourne en root. Il signale aussi DS-0026 (LOW) : pas de HEALTHCHECK. Root est un risque car l'isolation n'est pas totale (le noyau est partagé) : si on sort du conteneur, on est root sur la machine.

**Q8.** Pourquoi `trivy fs --scanners vuln .` ne trouve rien ?

Réponse : Trivy lit `package-lock.json` (les versions exactes). Dans gateway/ il n'existe pas (seulement Dockerfile, package.json et src), donc Trivy dit « Supported files not found » et ne vérifie rien. Sans ce fichier, `npm install` choisit les versions au moment du build : ce n'est pas reproductible et on ne peut pas scanner.

## Partie 2 - L'étage sécurité de la CI

**Q9.** Les trois jobs, et pourquoi une image qui échoue n'arrive jamais sur ghcr.io.

Réponse : `securite-code` vérifie le Dockerfile et les secrets. `build-scan-push` construit, scanne, publie, fait le SBOM et signe. `update-gitops` écrit le nouveau tag dans overlays/dev. Une image qui échoue n'est pas publiée car `load: true` la garde sur le runner, et la barrière du scan (`--exit-code 1`) arrête tout avant `push: true`.

**Q10.** Tag Git, SHA, tj-actions, `permissions: {}`.

Réponse : Un tag Git (v4) est une étiquette sur un commit, et le propriétaire du dépôt peut la déplacer. Un SHA ne change pas. En mars 2025, tj-actions/changed-files a été compromis : les tags ont été déplacés vers un code qui a fait fuiter des secrets de CI, et un SHA aurait protégé. `permissions: {}` = aucun droit par défaut, chaque job demande seulement ce qu'il lui faut.

**Q11.** Premier push : quel job échoue, quel message ?

Réponse : Le job « Sécurité 1/2 », à l'étape « Dockerfile - mauvaises configurations » : DS-0002 (HIGH), exit code 1. Les deux autres jobs n'ont pas tourné (gris), aucune image publiée, StayBook dev n'a pas changé. C'est la même faille que la question 7.

**Q12.** Dans le `git diff` : image de base, port, `USER 101`.

Réponse : La nouvelle image est `nginxinc/nginx-unprivileged:1.27-alpine`. Le port est 8080 car un utilisateur normal ne peut pas ouvrir un port plus petit que 1024. On met `USER 101` (un numéro) pour que Kubernetes vérifie que ce n'est pas root sans lire /etc/passwd.

**Q13.** Deuxième push : où ça s'arrête, et les failles ?

Réponse : Le job 1 passe, mais le pipeline s'arrête au job 2, à l'étape « Scan de l'image - barrière » : 78 failles (HIGH 75, CRITICAL 3). Les deux problèmes ne sont pas liés : non-root ne change pas les paquets. Root se voit dans le Dockerfile (trivy config), les failles seulement dans l'image (trivy image).

**Q14.** La version, `slim`, `apk upgrade`.

Réponse : La version (nginx 1.31) corrige les failles connues de l'ancienne. `slim` = moins de paquets, donc moins de failles. `apk upgrade` applique les correctifs sortis depuis la construction de l'image de base. C'est `slim` qui réduit le plus les failles futures.

**Q15.** Qu'est-ce qu'un SBOM ?

Réponse : Un SBOM est l'inventaire des composants d'une image avec leurs versions. Le mien (CycloneDX) a 22 composants (alpine 3.24.2, busybox, libcrypto3...). Le jour de Log4Shell, il répond vite à : « est-ce que log4j est dans mes images, et quelle version ? ».

## 2.5 - L'image a changé, le manifest doit suivre

**Q16.** Deux pods front : lequel est prêt, et pourquoi le site répond ?

Réponse : Le nouveau pod est 0/1 : sa sonde de readiness teste le port 80 (connection refused) alors que l'image écoute sur 8080. L'ancien pod est 1/1. Le site répond (200) car Kubernetes garde l'ancien pod tant que le nouveau n'est pas prêt. L'image et le manifest sont un contrat : si l'un change, l'autre doit suivre.

**Q17.** Pourquoi seul `targetPort` change ? Et sans promouvoir l'image en prod ?

Réponse : C'est suffisant car seul le trajet Service vers pod change : les clients parlent toujours au Service sur le port 80. C'est mieux car on change une seule ligne, rien à modifier chez les clients. Sans promouvoir l'image en prod, l'ancienne image (port 80) aurait tourné avec un manifest sur 8080 : pods pas prêts et trafic vers un port vide, donc la prod en panne.

## 2.6 - Quand une faille ne peut pas être corrigée tout de suite

**Q18.** Le fichier `.trivyignore`.

Réponse : Il impose : qui a décidé, pourquoi, et une date d'expiration. La date oblige à revoir la décision : après, Trivy signale de nouveau et la CI redevient rouge. Seule l'équipe sécurité ou le responsable devrait le modifier (CODEOWNERS et protection de branche, comme au TP 2). Ignorer = faire taire l'alerte ; accepter un risque = une décision écrite d'un responsable qui assume.

## Partie 3 - Kyverno, des règles dans Git

**Q19.** État de l'Application `kyverno`, les deux conditions, qui refuse, et pourquoi c'est une bonne nouvelle.

Réponse : L'Application kyverno est en Sync Status Unknown et Health Unknown : elle n'est pas installée. Les deux conditions (InvalidSpecError) : « application destination server ... and namespace 'kyverno' do not match any of the allowed destinations in project 'platform' » et « application repo https://kyverno.github.io/kyverno is not permitted in project 'platform' ». C'est l'AppProject `platform` qui refuse. C'est une bonne nouvelle : un outil qui aura tous les droits sur l'admission ne peut pas être ajouté en silence, il faut une modification explicite, relue dans Git.

**Q20.** Pourquoi `ServerSideApply=true` ? Combien de contrôleurs Kyverno, que fait chacun ? Que se passe-t-il si ses pods sont arrêtés ?

Réponse : `ServerSideApply=true` car les CRD de Kyverno sont trop grosses pour un apply classique (comme pour Argo CD avec `--server-side`). Kyverno installe 4 contrôleurs : admission (reçoit chaque création d'objet et applique les règles), background (applique les règles aux objets déjà existants), cleanup (supprime des objets selon des règles) et reports (écrit les rapports de conformité). Si ses pods sont arrêtés, ça dépend de `failurePolicy` : avec `Fail`, l'API refuse les créations concernées par les règles (le cluster est bloqué) ; avec `Ignore`, les objets passent sans contrôle.

## 3.3 - Mesurer avant d'interdire : le mode Audit

**Q21.** Dans une règle : objets visés, namespaces, vérification, action en cas d'échec, langage. Pourquoi `kube-system`, `argocd` et `concierge` ne sont pas concernés ?

Réponse : Dans `disallow-latest-tag` : `matchConstraints` vise les pods (CREATE et UPDATE), dans les namespaces `staybook-dev` et `staybook-prod` ; `validations` vérifie que l'image a un tag explicite et que ce tag n'est pas `latest` ; `validationActions: [Audit]` note la violation sans bloquer. Les expressions sont écrites en CEL (Common Expression Language). `kube-system`, `argocd` et `concierge` ne sont pas dans le `namespaceSelector`. C'est défendable pour kube-system et argocd (ce sont des composants système qu'on ne maîtrise pas et qu'on ne veut pas casser), mais pour `concierge` (notre appli) on pourrait aussi appliquer les règles.

**Q22.** D'après les rapports : quelles règles échouent, sur quels objets, en dev et en prod ? À quoi sert le mode Audit ? Pourquoi ne pas commencer par le mode bloquant ?

Réponse : En dev, `require-run-as-nonroot` échoue 6 fois (les 6 pods, pas de securityContext) et `require-requests-limits` 4 fois (les 2 pods postgres et les 2 StatefulSets). En prod : `require-run-as-nonroot` 10 fois (10 pods avec 2 réplicas) et `require-requests-limits` 4 fois. `disallow-latest-tag` n'échoue jamais. Le mode Audit sert à mesurer ce qui violerait les règles sans rien casser ni redémarrer. Une entreprise ne commence pas par le bloquant car cela aurait refusé des déploiements existants et créé une panne avant même de savoir ce que les règles touchent.

**Q23.** Pourquoi les rapports parlent aussi de Deployment et StatefulSet ? Intérêt de vérifier le Deployment plutôt que le pod ?

Réponse : Kyverno a une fonction « autogen » : à partir d'une règle écrite pour les pods, il génère automatiquement la même règle pour les contrôleurs qui créent des pods (Deployment, StatefulSet...). Vérifier le Deployment est mieux que d'attendre le pod : l'erreur est vue tout de suite, quand on déploie, au lieu d'avoir un Deployment qui semble correct mais dont les pods sont refusés ensuite.

## 3.4 - La plateforme durcit pour vous

**Q24.** Le nouveau pod ne démarre pas : message, qui refuse, comparaison du securityContext, le site répond-il ?

Réponse : Le message : « Error: container has runAsNonRoot and image will run as root (pod: gateway-77bb98d5b-w2s45_staybook-dev, container: gateway) » (CreateContainerConfigError). C'est le kubelet qui refuse, pas Kyverno ni Argo CD : Kyverno a ajouté `runAsNonRoot: true`, et le kubelet a vu que l'image tourne en root. Le pod a un securityContext (runAsNonRoot, seccompProfile RuntimeDefault, allowPrivilegeEscalation false) alors que le Deployment a `securityContext: {}` : c'est Kyverno qui l'a ajouté, dans le pod, à l'admission, pas dans Git. Le site répond encore (200), car l'ancien pod reste prêt tant que le nouveau ne l'est pas.

**Q25.** La plateforme peut-elle faire fonctionner votre image sans root ? À qui revient ce travail ?

Réponse : Non : la plateforme peut imposer « pas de root », mais elle ne peut pas changer le contenu de l'image (l'utilisateur, le port, les droits sur les fichiers). Ce travail revient aux développeurs : écrire des images qui tournent sans root (comme pour le front : `USER 101`, port 8080). Partage : la plateforme définit et applique les règles (Kyverno, mutation, contrôles) ; les développeurs livrent des images conformes.

## 3.5 - Des images qui tournent sans root

**Q26.** Pourquoi le push dans staybook-src n'a déclenché aucun pipeline ? Les images v2 sans scan, est-ce satisfaisant ? Que faut-il ajouter ?

Réponse : Le workflow `front.yml` ne se lance que si le push touche `front/**`, `.trivyignore` ou le workflow lui-même (bloc `on: push: paths`). Mes changements sont dans gateway/, hotels-service/, reservations-service/ et rag-service/, donc aucun pipeline. Les images v2 ont été construites sur ma machine, sans scan, sans SBOM et sans signature : ce n'est pas satisfaisant. Il faudrait ajouter pour ces 4 services le même traitement que le front : un workflow (par exemple avec une matrice de services) qui scanne le Dockerfile et l'image avec la barrière, publie, fait le SBOM et signe.

**Q27.** Dans le manifest PostgreSQL : `runAsUser: 70`, `PGDATA`, `resources`. Que sont devenues les réservations ? Que faire sur une vraie base ?

Réponse : `runAsUser: 70` (avec runAsGroup et fsGroup) fait démarrer PostgreSQL sous l'utilisateur postgres de l'image, pas en root. `PGDATA` met les données dans un sous-dossier du volume que l'utilisateur postgres peut créer lui-même. `resources` (requests et limits) est exigé par la règle `require-requests-limits`. Comme PostgreSQL repart avec un nouveau répertoire de données, les réservations créées avant ne sont plus visibles : les anciens fichiers restent dans le volume mais la base repart vide. Sur une vraie base, il faudrait faire une sauvegarde (pg_dump) avant, puis migrer ou restaurer les données dans le nouveau dossier, et tester avant de basculer.

## 3.6 - Interdire pour de bon : le mode Deny

**Q28.** Pour chacune des trois commandes : acceptée ou refusée, par quelle règle, quel message ? Pourquoi la 3e passe ? Qui a écrit les messages en français et pourquoi c'est important ?

Réponse : 1) `nginx:latest` dans staybook-dev : refusée, par 2 règles : `disallow-latest-tag` (« Le tag « latest » est interdit : donnez une version précise. ») et `require-requests-limits` (« Chaque conteneur doit déclarer resources.requests.cpu et resources.requests.memory. »). 2) `nginx:1.31` sans limites : refusée par `require-requests-limits` (le Deployment est refusé directement). 3) `nginx:latest` dans `default` : acceptée (pod created), car les règles ne ciblent que les namespaces staybook-dev et staybook-prod, `default` n'est pas sélectionné (j'ai supprimé le pod après). Les messages en français, c'est nous qui les avons écrits dans le champ `message` des règles (dans Git). C'est important pour celui qui reçoit le refus : il comprend tout de suite ce qui ne va pas et quoi faire, sans chercher dans la doc.

**Q29.** Pod Security Admission et ValidatingAdmissionPolicy : que fait chacun ? Qu'apporte Kyverno en plus (au moins 3 choses vues) ?

Réponse : Pod Security Admission est intégré à Kubernetes : on met un label sur le namespace (privileged, baseline ou restricted) et il applique une liste de règles fixe (pas de root, pas de privileged...), on ne peut pas écrire ses propres règles. ValidatingAdmissionPolicy est aussi intégré : on écrit ses propres règles en CEL, mais il sait seulement valider (pas de rapport ni de mutation). Kyverno apporte en plus, vu dans cette partie : 1) la mutation (`harden-pods` ajoute le securityContext tout seul) ; 2) le mode Audit et les policy reports, pour mesurer avant d'interdire (et scanner l'existant) ; 3) l'autogen (une règle sur Pod s'applique aussi aux Deployments) ; 4) des messages personnalisés en français ; et plus tard la vérification des signatures d'images (partie 5).

## Partie 4 - Les mêmes règles, avant le cluster

**Q30.** Les trois vérifications du workflow ? La 2e exécute Kyverno sans cluster : sur quels fichiers, produits comment ? Pourquoi les fichiers de policies/ du dépôt et pas une copie ?

Réponse : Les 3 vérifications : 1) rendre dev et prod avec `kubectl kustomize` (un YAML cassé s'arrête ici) ; 2) appliquer les règles Kyverno hors ligne avec `kyverno-cli apply` ; 3) scanner les manifests avec Trivy (`trivy config`, informatif). Pour la 2e, Kyverno prend comme règles les fichiers de `policies/` du dépôt (sauf l'ImageValidatingPolicy) et comme ressources les fichiers `rendu/dev.yaml` et `rendu/prod.yaml`, produits par Kustomize à l'étape 1 (16 objets chacun). Il faut utiliser les fichiers de `policies/` du dépôt, pas une copie, car ce sont ceux qu'Argo CD applique dans le cluster : avec une copie, les deux risquent de ne plus être pareils, et le contrôle de la PR dirait « OK » alors que le cluster refuserait (ou l'inverse). Une seule source de vérité : Git.

## 4.2 - Une mauvaise promotion

**Q31.** Quel message affiche le contrôle, pour quel objet ? À quel moment l'erreur aurait été détectée au TP 2, et en 3.6 ? Classez les trois moments, et expliquez shift left.

Réponse : Le contrôle affiche : « policy disallow-latest-tag -> resource staybook-prod/Deployment/front failed : Le tag « latest » est interdit : donnez une version précise. » (pass 11, fail 1), pour l'objet Deployment `front` du namespace staybook-prod. Au TP 2, personne ne l'aurait vu : Argo CD aurait déployé `latest` en prod sans rien dire. En 3.6, c'est le cluster qui refuse, mais après la fusion : le dépôt est déjà faux et Argo CD affiche une synchro en échec. Du plus coûteux au moins coûteux : 1) TP 2 (erreur en prod, trouvée tard) ; 2) 3.6 (refus par le cluster, après le merge) ; 3) la pull request (refusée avant le merge, le dépôt reste juste). Shift left : on déplace les contrôles le plus tôt possible dans le chemin (vers la gauche de la ligne du temps), car une erreur trouvée tôt coûte beaucoup moins cher à corriger.

**Q32.** Le contrôle est rouge mais Merge reste cliquable. Quel réglage GitHub le rend bloquant ? Que faut-il activer sur main pour qu'aucun changement n'arrive en prod sans relecture ni contrôle ?

Réponse : Le réglage est la branch protection (Settings > Branches) sur `main`, avec « Require status checks to pass before merging » et le contrôle `policy-check` choisi comme check obligatoire : le bouton Merge est alors bloqué tant qu'il est rouge. Pour qu'aucun changement n'arrive en prod sans relecture ni contrôle, il faudrait activer sur main : une pull request obligatoire (pas de push direct), au moins 1 approbation d'une autre personne (+ CODEOWNERS pour la prod), le check `policy-check` obligatoire et la branche à jour avant de fusionner, la règle aussi pour les admins (« include administrators »), l'interdiction du force-push et de la suppression de la branche, et si possible des commits signés. Ainsi Git garde aussi l'historique (qui a changé quoi, quand), ce qui sert pour un audit.

## Partie 5 - Signature et vérification

**Q33.** Que renvoient les deux commandes cosign ? Qu'est-ce qui est vérifié exactement ? Pourquoi une signature « par n'importe qui » ne vaudrait rien ?

Réponse : La 1re commande réussit : cosign vérifie les claims, la présence dans le journal de transparence et le certificat de signature, et affiche l'image avec son digest `sha256:e4e51399...`. La 2e (avec `attaquant`) échoue : « no matching attestations: failed to verify certificate identity... expected SAN value https://github.com/attaquant/... got https://github.com/bouraissiayoub/staybook-src/.github/workflows/front.yml@refs/heads/main ». Donc ce qui est vérifié, ce n'est pas seulement que l'image est signée, mais **par qui** : le certificat dit que c'est le workflow front.yml de mon dépôt, sur main. Une signature « par n'importe qui » ne vaut rien, car un attaquant peut aussi signer son image malveillante : elle serait signée, mais pas par mon pipeline.

**Q34.** `id-token: write` et `cosign sign ... @digest` : à quoi sert la permission ? Pourquoi signer le digest et pas le tag ? Où est la clé privée et qui la protège ?

Réponse : `id-token: write` (ligne 56 de front.yml) permet au workflow de demander à GitHub un jeton d'identité temporaire (OIDC), avec lequel il prouve à Sigstore « je suis ce workflow » pour obtenir un certificat de 10 minutes. On signe le digest (`sha256:...`, ligne 133) et pas le tag, car un tag peut être déplacé vers une autre image après coup, alors que le digest est l'empreinte exacte du contenu : la signature est attachée à cette image-là. Il n'y a pas de clé privée à protéger : la signature est « sans clé », la clé est créée pour la signature puis jetée, et l'identité vient de GitHub. Ce qu'il faut protéger, c'est le workflow et la branche main (qui peut modifier front.yml et pousser sur main).

## 5.2 - La règle : en prod, seulement ce que le pipeline a signé

**Q35.** La règle contient deux validations. Que vérifie chacune ? Que pourrait faire un attaquant sans la première ? Pourquoi seulement staybook-prod ?

Réponse : La 1re validation vérifie que le conteneur `front` vient bien de mon registre (`ghcr.io/bouraissiayoub/staybook-front...`). La 2e vérifie que chaque image de ce registre porte la signature du pipeline front.yml de staybook-src (sur main). Sans la 1re, un attaquant pourrait mettre une image d'un autre registre (par exemple `evil.io/front`) : la règle ne vise que mon registre, donc elle ne vérifierait jamais sa signature et l'image passerait. Elle ne vise que staybook-prod car c'est là que l'on veut la preuve d'origine : en dev on teste des images locales ou non signées. Le front signé (`sha-fb3b5f7`) a été accepté : le rollout en prod a réussi.

## 5.3 - Trois tentatives

**Q36.** Pour chaque tentative : acceptée ou refusée, par quelle validation, quel message ? Le rollback vers v1 du TP 2 est-il encore possible ? Vers quoi peut-on revenir, et pourquoi c'est une garantie ?

Réponse : 1) `staybook-front:v1` en prod : refusée par la validation 1 : « En prod, le front doit venir de ghcr.io/bouraissiayoub/staybook-front. » 2) `ghcr.io/bouraissiayoub/staybook-front:sha-185ceaf` (d'avant la signature) en prod : refusée par la validation 2 : « Image du front non signée par le pipeline front.yml de staybook-src : refusée en prod. » (détail : no signatures found). 3) `staybook-front:v2` en dev : acceptée (« image updated (server dry run) »), car la règle ne vise que staybook-prod. Le rollback vers v1 n'est plus possible en prod : v1 est une image locale non signée. On peut revenir seulement vers une version signée par le pipeline (par exemple `sha-fb3b5f7`, via un `git revert` du commit de promotion). C'est une garantie plus qu'une contrainte : quoi qu'il arrive (même un rollback à 3 h du matin), il ne peut tourner en prod que du code qui a passé la CI et porté la signature.

## Livraison de bout en bout

**Q37.** Entre mon `git push` et le nouveau titre sur localhost:8082, listez les contrôles de sécurité traversés, dans l'ordre, avec où ils s'exécutent et ce qu'ils arrêtent.

Réponse : J'ai changé le titre en « StayBook v3 — sécurisé », poussé dans staybook-src, le pipeline est passé au vert, puis j'ai promu en prod par pull request (policy-check vert) : le site affiche v3 et les pods front ont été recréés. Les contrôles, dans l'ordre :
1. **CI des sources**, job securite-code : Trivy cherche les secrets et les failles des dépendances ; il arrête un mot de passe commité ou une librairie vulnérable.
2. **CI des sources**, build puis scan de l'image (barrière) : il arrête une image avec des failles HIGH/CRITICAL avant le push.
3. **CI des sources**, push, SBOM et signature cosign : ce n'est pas une barrière, mais cela crée la preuve d'origine de l'image.
4. **CI du dépôt GitOps**, `policy-check` sur la pull request : Kustomize + règles Kyverno hors ligne + Trivy config ; il arrête un manifest qui viole une règle (latest, root, sans limites) avant le merge.
5. **Relecture** de la pull request par une personne (pas obligatoire chez moi : pas de branch protection).
6. **Cluster**, admission Kyverno : règles Deny (tag latest, requests/limits, non-root), mutation harden-pods, et en prod la vérification de signature de l'image ; le kubelet refuse aussi une image qui tourne en root.

## 6.1 - Dependabot

**Q38.** Les deux écosystèmes surveillés ? Que propose une pull request de Dependabot dans le diff ? Sait-il si la nouvelle version corrige une faille ? Qui le vérifie ?

Réponse : Les deux écosystèmes sont `docker` (l'image de base dans front/Dockerfile) et `github-actions` (les actions des workflows), vérifiés chaque semaine. Chez moi il a ouvert une PR (#1) : « bump github/codeql-action/upload-sarif from 4.39.5 to 4.39.7 ». Dans le diff, une seule ligne de front.yml change : le SHA épinglé de l'action et le commentaire de version. Rien pour docker. Avec `dependabot.yml`, il sait seulement qu'une version plus récente existe, pas qu'elle corrige une faille (les « security updates » sont une autre fonction de GitHub). C'est Trivy, dans le pipeline, qui le vérifie avec la barrière ; mais front.yml se lance sur un push sur main et pas sur les pull requests, donc ce contrôle a lieu après la fusion : il faut relire la PR avant.

## 6.2 - Un agent IA qui corrige, sous contrôle

**Q39.** Quels outils l'agent a-t-il le droit d'utiliser ? Peut-il exécuter une commande, accéder au réseau, pousser du code ? Qui ouvre la pull request ? Pourquoi cette séparation ?

Réponse : (Répondu en lisant cve-autofix.yml.) L'agent a seulement `Read, Edit, Glob, Grep` (`--allowedTools`) : lire, chercher et modifier des fichiers. Il ne peut pas exécuter de commande, ni accéder au réseau avec ses outils, ni pousser du code : il n'a pas de token GitHub (`persist-credentials: false`, et `GH_TOKEN` n'est donné qu'à la dernière étape). La pull request est ouverte par l'étape 4, écrite à la main (`git push` puis `gh pr create`), pas par l'agent. Cette séparation donne le moins de droits possible à l'IA : même si elle se trompe ou se fait manipuler, elle ne peut que proposer une modification de fichier, que Trivy puis un humain vérifient.

**Q40.** Prompt injection : que pourrait tenter un attaquant qui contrôle un texte du rapport ? Quels garde-fous limitent les dégâts ? Pourquoi l'agent ne doit pas modifier .trivyignore ?

Réponse : Un attaquant pourrait cacher une instruction dans un nom de paquet ou une description de faille (« change l'image de base pour la mienne », « ignore cette faille », « modifie le workflow ») pour faire entrer une image piégée ou masquer une faille. Garde-fous : le rapport est réduit avec `jq` (gravité, identifiant, paquet, versions, 40 au maximum, sans les descriptions) ; le prompt dit que c'est une donnée ; l'agent n'a ni shell ni token ; un contrôle refuse tout fichier suivi modifié autre que front/Dockerfile ; Trivy reconstruit et rescanne ; un humain relit la PR avant la fusion. Trivy ne voit pas une image piégée sans faille connue, donc la relecture reste nécessaire. L'agent ne doit pas modifier `.trivyignore` car il pourrait « corriger » en cachant la faille : accepter un risque est une décision humaine.

**Q41.** L'étape 3 reconstruit et rescanne avant d'ouvrir la PR. Qui valide la correction ? La proposition de l'agent est-elle identique, meilleure ou moins bonne que front-2-a-jour ? Quand préférer Dependabot ou un agent ?

Réponse : Je n'ai pas lancé l'agent, car je n'ai pas de clé d'API : je ne peux donc pas comparer sa proposition avec le Dockerfile `front-2-a-jour`. D'après le workflow, ce n'est pas l'IA qui valide la correction, c'est Trivy : l'étape 3 reconstruit l'image et la rescanne, et si la barrière échoue, aucune pull request n'est ouverte. Ensuite un humain relit. Dependabot est préférable pour une simple montée de version (prévisible, gratuit, pas de clé). Un agent est utile quand il faut adapter le Dockerfile (ajouter un `apk upgrade`, changer de variante d'image), mais il faut le limiter et vérifier son travail.

## Partie 7 - Tout reconstruire, puis nettoyer

**Q42.** Comparez avec la partie 0 : les SealedSecrets sont-ils déchiffrés ? Qu'est-ce qui a changé ? Combien de fichiers faut-il conserver hors de Git pour reconstruire la plateforme, et lesquels ?

Réponse : Oui, les SealedSecrets sont déchiffrés (`SYNCED True`), et après reconstruction les 7 applications sont Synced et Healthy. En partie 0, le nouveau cluster avait une nouvelle clé, donc « no key could decrypt » et il a fallu tout resceller. Cette fois j'ai appliqué la clé privée sauvegardée avant `root.yaml`, donc le contrôleur a pu déchiffrer les fichiers déjà dans Git. Il faut un seul fichier hors de Git : `sealed-secrets-cle-privee-*.yaml` (à garder secret). À part ce fichier, j'ai seulement retapé le token de lecture du dépôt. Les données des bases (les réservations) ne sont pas dans Git : elles sont perdues.

**Q43.** Quelques pods échouent à require-run-as-nonroot alors que les règles sont en Deny. Lesquels ? Comparez leur création avec les pods Kyverno. Comment ont-ils été admis ? Que faut-il garantir dans l'ordre de démarrage ?

Réponse : Les 4 pods PostgreSQL : `postgres-hotels-0` et `postgres-reservations-0`, en dev et en prod (PASS 2, FAIL 2 : `require-run-as-nonroot` et `harden-pods` « mutation is not applied »). Ils ont été créés à 01:14:16 UTC, avant même les pods Kyverno (créés à 01:14:22 et prêts vers 01:36, à cause du téléchargement des images). Les webhooks de Kyverno ont été enregistrés seulement à 01:36 : au moment de la création de ces pods, l'API server n'avait personne à appeler, donc ils ont été admis sans mutation ni validation (le mode Deny ne s'applique qu'à l'admission ; le scan en arrière-plan les signale après). Il faudrait garantir l'ordre : Kyverno installé et prêt, puis les règles, puis les applications (sync waves dans l'App of Apps, avec un health check des ressources Application pour qu'Argo CD attende vraiment). Les autres pods, créés après 01:36, respectent les règles.
