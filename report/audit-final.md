# Rapport d'audit : audit-finale-main

*Généré le 2026-12-04 à 16:56:58 en 726 s, agents : `GitHub Copilot · auto`.*

**44 problèmes** : 11 critiques, 26 majeurs, 7 mineurs — 20 fichiers analysés (6.4 Mo).

## Synthèse

Le dépôt présente des lacunes importantes en sécurité, accessibilité, protection de la vie privée et sobriété, avec plusieurs problèmes critiques qui nécessitent une correction rapide. Les risques les plus urgents sont l’exposition de secrets dans `.env`, l’injection SQL, l’exécution dynamique par `eval` et le XSS persistant, auxquels s’ajoutent des dépendances vulnérables et une configuration de session insuffisamment sûre. Première priorité : retirer les secrets du dépôt, les renouveler et corriger les vulnérabilités d’injection et de session. Deuxième priorité : corriger les défauts d’accessibilité bloquants et limiter l’exposition des données personnelles, notamment les téléphones et l’adresse IP transmise à la carte intégrée. Troisième priorité : réduire les coûts de performance et d’impact environnemental en optimisant les images, en supprimant le polling fréquent et en évitant les requêtes et chargements superflus.

| Axe | Score indicatif | Critiques | Majeures | Mineures |
|---|---|---|---|---|
| Accessibilité | 13/100 | 2 | 11 | 2 |
| Sécurité | 5/100 | 5 | 4 | 0 |
| Green IT | 2/100 | 4 | 7 | 3 |
| Vie privée / RGPD | 78/100 | 0 | 4 | 2 |

## Accessibilité

*Note de l'agent : Les candidats confirmés du scanner restent dans le rapport, sauf A6, écarté ; la mise à jour dynamique des places est également signalée (WCAG 4.1.3). L’exploration complémentaire n’a pas révélé d’autre problème à ajouter.*

### Critiques (2)

#### F1 · Contraste insuffisant (2.38:1)

- **Emplacement** : `public/css/style.css:45` (règle A11Y-CONTRAST)
- **Extrait** : `color: #a8a8a8;`
- **Problème** : Le texte #a8a8a8 sur le fond #ffffff a un contraste de 2.38:1, sous le minimum de 4.5:1 (WCAG 1.4.3, RGAA 3.2). Il est difficile à lire pour les personnes malvoyantes, daltoniennes, ou sur un écran au soleil.
- **Piste de correction** : Foncer le texte pour atteindre 4.5:1 sur ce fond, par ex. color: #767676 (4.54:1 sur #ffffff) : la teinte la plus proche de #a8a8a8 qui passe. Sinon, changer la couleur du fond.

#### F2 · Contraste insuffisant (2.10:1)

- **Emplacement** : `public/css/style.css:69` (règle A11Y-CONTRAST)
- **Extrait** : `color: #fff;`
- **Problème** : Le texte #ffffff sur le fond #8bc34a a un contraste de 2.10:1, sous le minimum de 4.5:1 (WCAG 1.4.3, RGAA 3.2). Il est difficile à lire pour les personnes malvoyantes, daltoniennes, ou sur un écran au soleil.
- **Piste de correction** : Foncer le texte pour atteindre 4.5:1 sur ce fond, par ex. color: #454545 (4.57:1 sur #8bc34a) : la teinte la plus proche de #ffffff qui passe. Sinon, changer la couleur du fond.

### Majeures (11)

#### F3 · Indicateur de focus supprimé

- **Emplacement** : `public/css/style.css:76` (règle A11Y-FOCUS)
- **Extrait** : `outline: 0;`
- **Problème** : « button:focus, .bouton:focus, a:focus » retire le contour de focus sans le remplacer (ni box-shadow, ni bordure). Au clavier, on ne voit plus quel lien ou bouton est actif (WCAG 2.4.7, RGAA 10.7).
- **Piste de correction** : Supprimer outline: none, ou le remplacer par un indicateur visible : :focus-visible { outline: 3px solid #1a56db; outline-offset: 2px; }

#### F4 · Mise à jour non annoncée

- **Emplacement** : `public/js/carte.js:12` (agent)
- **Extrait** : `points.forEach(function (p, i) { p.className = i < d.places ? "place libre" : "place prise"; });`
- **Problème** : Les places sont actualisées toutes les deux secondes, mais la zone `#places` (views/trajet.ejs:8) n’a ni `aria-live` ni rôle de statut. Les lecteurs d’écran ne sont donc pas informés de ce changement dynamique (WCAG 4.1.3).
- **Piste de correction** : Ajouter `aria-live="polite"` et `aria-atomic="true"` à `<div class="places" id="places" ...>`, et fournir une description textuelle de l’état actualisé.

#### F5 · Champ de formulaire sans étiquette

- **Emplacement** : `views/index.ejs:9` (règle A11Y-LABEL)
- **Extrait** : `<input type="text" name="ville" value="<%= ville %>" placeholder="Ville de départ">`
- **Problème** : Ce champ <input> n'a ni <label> associé, ni aria-label : un lecteur d'écran annonce « zone d'édition » sans dire quoi saisir (WCAG 1.3.1 / 4.1.2, RGAA 11.1). Le placeholder ne remplace pas une étiquette : il disparaît à la saisie et n'est pas toujours lu.
- **Piste de correction** : <label for="ville">Ville de départ</label>
<input id="ville" type="text" name="ville" value="<%= ville %>">

#### F6 · Champ de formulaire sans étiquette

- **Emplacement** : `views/index.ejs:10` (règle A11Y-LABEL)
- **Extrait** : `<select name="filtre">`
- **Problème** : Ce champ <select> n'a ni <label> associé, ni aria-label : un lecteur d'écran annonce « zone d'édition » sans dire quoi saisir (WCAG 1.3.1 / 4.1.2, RGAA 11.1).
- **Piste de correction** : <label for="filtre">Intitulé du champ</label>
<select id="filtre" name="filtre">

#### F7 · Image sans attribut alt

- **Emplacement** : `views/index.ejs:25` (règle A11Y-IMG-ALT)
- **Extrait** : `<img src="/public/img/avatars/<%= t.avatar %>" class="avatar">`
- **Problème** : L'image n'a pas d'attribut alt : un lecteur d'écran lit le nom du fichier ou l'ignore, et l'information qu'elle porte est perdue (WCAG 1.1.1, RGAA 1.1).
- **Piste de correction** : Décrire l'image (alt="Chaussures de course rouges") ou, si elle est purement décorative, mettre alt="".

#### F8 · Niveau de titre sauté (h1 → h3)

- **Emplacement** : `views/index.ejs:27` (règle A11Y-HEADINGS)
- **Extrait** : `<h3><%= t.depart %> → <%= t.arrivee %></h3>`
- **Problème** : Un <h3> suit directement un <h1> : la structure annoncée aux lecteurs d'écran laisse croire à des sections manquantes (WCAG 1.3.1, RGAA 9.1).
- **Piste de correction** : Utiliser <h2> ici et régler la taille en CSS si le style ne convient pas.

#### F9 · Langue de la page non déclarée

- **Emplacement** : `views/partials/entete.ejs:2` (règle A11Y-LANG)
- **Extrait** : `<html>`
- **Problème** : La balise <html> n'a pas d'attribut lang : les lecteurs d'écran ne savent pas dans quelle langue lire la page et la prononcent avec la mauvaise voix (WCAG 3.1.1, RGAA 8.3).
- **Piste de correction** : <html lang="fr">

#### F10 · Lien sans nom accessible

- **Emplacement** : `views/partials/entete.ejs:16` (règle A11Y-NAME)
- **Extrait** : `<a href="/"><i class="fa-solid fa-car"></i></a>`
- **Problème** : Ce lien n'a ni texte, ni aria-label, ni title (icône seule) : un lecteur d'écran annonce juste « lien » sans dire à quoi il sert (WCAG 2.4.4 / 4.1.2, RGAA 6.2 / 11.9).
- **Piste de correction** : Ajouter un nom : <button aria-label="Voir le panier"><i class="icon-cart" aria-hidden="true"></i></button>.

#### F11 · Lien sans nom accessible

- **Emplacement** : `views/partials/entete.ejs:17` (règle A11Y-NAME)
- **Extrait** : `<a href="/compte"><i class="fa-solid fa-user"></i></a>`
- **Problème** : Ce lien n'a ni texte, ni aria-label, ni title (icône seule) : un lecteur d'écran annonce juste « lien » sans dire à quoi il sert (WCAG 2.4.4 / 4.1.2, RGAA 6.2 / 11.9).
- **Piste de correction** : Ajouter un nom : <button aria-label="Voir le panier"><i class="icon-cart" aria-hidden="true"></i></button>.

#### F12 · Faux lien piloté en JavaScript

- **Emplacement** : `views/trajet.ejs:14` (règle A11Y-KEYBOARD)
- **Extrait** : `<a href="#" class="bouton" onclick="reserver(<%= trajet.id %>); return false;">Réserver</a>`
- **Problème** : Ce lien n'a pas de vraie destination (href absent, "#" ou javascript:) et dépend d'un onclick : il n'est pas toujours atteignable au clavier, et il est annoncé comme un lien alors qu'il déclenche une action (WCAG 2.1.1 / 4.1.2, RGAA 7.1).
- **Piste de correction** : Un vrai lien (<a href="/page">) pour naviguer, un <button type="button"> pour une action.

#### F13 · Cadre (iframe) sans titre

- **Emplacement** : `views/trajet.ejs:16` (règle A11Y-TITLE)
- **Extrait** : `<iframe src="https://www.openstreetmap.org/export/embed.html?bbox=-1.66,48.10,-1.62,48.13" width="100%" height="300"></iframe>`
- **Problème** : L'iframe n'a pas de title : le lecteur d'écran annonce un cadre sans dire ce qu'il contient (WCAG 2.4.1 / 4.1.2, RGAA 2.1).
- **Piste de correction** : <iframe title="Carte d'accès au magasin" …>

### Mineures (2)

#### F14 · Intitulé de lien vague : « Voir »

- **Emplacement** : `views/index.ejs:29` (règle A11Y-NAME)
- **Extrait** : `<a href="/trajet/<%= t.id %>">Voir</a>`
- **Problème** : « Voir » ne dit pas où mène le lien : lu hors contexte (liste des liens d'un lecteur d'écran), il est incompréhensible (WCAG 2.4.4, RGAA 6.1).
- **Piste de correction** : Un intitulé explicite, par ex. « En savoir plus sur la livraison », ou un aria-label qui reprend le texte visible et le complète.

#### F15 · Image avec alt vide (décorative ?)

- **Emplacement** : `views/trajet.ejs:4` (règle A11Y-IMG-ALT)
- **Extrait** : `<img src="/public/img/avatars/<%= trajet.avatar %>" alt="" class="avatar-grand">`
- **Problème** : alt="" signale une image décorative, ignorée par les lecteurs d'écran. C'est correct pour un ornement, mais pas pour une image produit, un lien ou une image qui porte une information (WCAG 1.1.1, RGAA 1.2).
- **Piste de correction** : Si l'image informe, décrire ce qu'elle montre dans alt ; sinon laisser alt="".


## Sécurité

*Note de l'agent : L’audit a confirmé et signalé des secrets exposés, une injection SQL, une XSS persistante, une configuration de session dangereuse et un hachage de mots de passe faible; le `eval` figurait déjà parmi les candidats du scanner. Les candidats de dépendances Express et Moment ont été vérifiés dans `package.json` et restent au rapport.*

### Critiques (5)

#### F16 · Fichier .env commité

- **Emplacement** : `.env:1` (règle SEC-SECRET)
- **Extrait** : `PORT=8080****`
- **Problème** : Le fichier .env est versionné avec 4 variable(s) (PORT, SESSION_SECRET, GEOCODAGE_CLE, GEOCODAGE_URL). Les mots de passe et clés qu'il contient sont exposés à toute personne ayant accès au dépôt, historique compris.
- **Piste de correction** : Ajouter .env au .gitignore, le retirer du dépôt (git rm --cached), changer tous les secrets qu'il contenait et fournir un .env.example avec des valeurs factices.

#### F17 · Secrets committés dans .env

- **Emplacement** : `.env:2` (agent)
- **Extrait** : `SESSION_SECRET=covoit-beaulieu-2024`
- **Problème** : Le fichier `.env` contient un secret de session (`SESSION_SECRET`) et une clé de géocodage (`GEOCODAGE_CLE`, ligne 3) qui semblent réels. Tout accès au dépôt expose ces identifiants et peut compromettre les sessions ou le service associé.
- **Piste de correction** : Révoquer et remplacer immédiatement ces valeurs, les charger depuis l’environnement de déploiement, et retirer `.env` du dépôt en l’ajoutant à `.gitignore` (un retrait du suivi Git est nécessaire).

#### F18 · Injection SQL via le paramètre ville

- **Emplacement** : `routes/trajets.js:18` (agent)
- **Extrait** : `"WHERE t.depart LIKE '%" + ville + "%' ORDER BY t.date";`
- **Problème** : La valeur de `req.query.ville` est concaténée dans la requête SQL, permettant à un client de modifier sa structure et potentiellement d’extraire ou altérer des données.
- **Piste de correction** : Utiliser un paramètre SQL : `WHERE t.depart LIKE ?` avec les paramètres `["%" + ville + "%"]` dans l’appel à `db.all`.

#### F19 · eval sur une valeur dynamique

- **Emplacement** : `routes/trajets.js:23` (règle SEC-CMDI)
- **Extrait** : `liste = lignes.filter(function (trajet) { return eval(req.query.filtre); });`
- **Problème** : La commande exécutée contient une valeur variable. Si elle vient de l'utilisateur, il peut ajouter ses propres commandes (; rm -rf …) et prendre la main sur le serveur.
- **Piste de correction** : Passer une liste d'arguments sans shell : subprocess.run(["tar", "czf", dest, name], check=True) en Python, execFile("tar", ["czf", dest, name]) en Node, et valider la valeur (liste blanche). Ne jamais utiliser eval sur une donnée externe.

#### F20 · XSS persistante dans les commentaires

- **Emplacement** : `views/trajet.ejs:22` (agent)
- **Extrait** : `<p><%- c.texte %></p>`
- **Problème** : Le contenu du commentaire soumis via `req.body.texte` est rendu avec `<%-`, qui désactive l’échappement HTML. Un utilisateur peut enregistrer du HTML ou du JavaScript exécuté dans le navigateur des visiteurs de la page.
- **Piste de correction** : Remplacer `<%- c.texte %>` par `<%= c.texte %>` afin qu’EJS échappe le contenu avant de l’insérer dans la page.

### Majeures (4)

#### F21 · express 4.17.1 vulnérable

- **Emplacement** : `package.json:13` (règle SEC-DEPS)
- **Extrait** : `"express": "4.17.1",`
- **Problème** : La version de express déclarée (4.17.1) est antérieure à 4.17.3 : CVE-2022-24999 (pollution de prototype via qs). Table de vulnérabilités hors ligne, non exhaustive.
- **Piste de correction** : Passer à express 4.17.3 ou plus récent ("express": "4.17.3") puis relancer les tests.

#### F22 · moment 2.29.3 vulnérable

- **Emplacement** : `package.json:15` (règle SEC-DEPS)
- **Extrait** : `"moment": "2.29.3",`
- **Problème** : La version de moment déclarée (2.29.3) est antérieure à 2.29.4 : CVE-2022-31129 (ReDoS) et CVE-2022-24785 (path traversal). Table de vulnérabilités hors ligne, non exhaustive.
- **Piste de correction** : Passer à moment 2.29.4 ou plus récent ("moment": "2.29.4") puis relancer les tests.

#### F23 · Hachage faible des mots de passe

- **Emplacement** : `routes/compte.js:8` (agent)
- **Extrait** : `return crypto.createHash("sha1").update(mdp).digest("hex");`
- **Problème** : Les mots de passe sont hachés avec SHA-1, un algorithme rapide qui facilite les attaques par dictionnaire en cas de fuite de la base de données.
- **Piste de correction** : Remplacer SHA-1 par Argon2id (par exemple avec `argon2.hash(mdp)`) et vérifier les mots de passe avec `argon2.verify`; migrer les anciens hachages lors de la prochaine connexion.

#### F24 · Configuration de session non sûre

- **Emplacement** : `server.js:14` (agent)
- **Extrait** : `secret: process.env.SESSION_SECRET || "covoit-beaulieu-2024",`
- **Problème** : Un secret de session de secours est codé en dur, et le cookie est configuré avec `secure: false` et `httpOnly: false` (ligne 17). En production, cela facilite le vol de session via JavaScript et permet la transmission du cookie sans HTTPS.
- **Piste de correction** : Exiger un `SESSION_SECRET` fort fourni par l’environnement, supprimer la valeur de secours, puis configurer `cookie: { secure: true, httpOnly: true, sameSite: 'lax' }` derrière HTTPS.


## Green IT

*Note de l'agent : L’audit confirme 13 anomalies écoconceptionnelles, principalement 5,1 Mo d’images surdimensionnées et un polling de 30 requêtes/minute par utilisateur. Les candidats G8 (logo dimensionné) et G11 (ejs réellement utilisé) ont été écartés.*

### Critiques (4)

#### F25 · Image trop lourde : membre-1.png (1,1 Mo)

- **Emplacement** : `public/img/avatars/membre-1.png` (règle GREEN-ASSET)
- **Extrait** : `PNG 700 × 700 px, 1,1 Mo · 2,25 o/px`
- **Problème** : public/img/avatars/membre-1.png (PNG, 700 × 700 px, 1,1 Mo) : elle pèse 1,1 Mo, plus de 1 Mo à chaque affichage ; elle est mal compressée : 2,25 octets par pixel ; en WebP/AVIF vers 0,15 octet par pixel, elle pèserait ≈ 74 Ko, soit 1,0 Mo économisés (93 %).
- **Piste de correction** : Convertir en WebP ou AVIF (cwebp -q 75, avifenc), redimensionner à la taille d'affichage réelle et servir plusieurs tailles avec srcset ; garder une extension conforme au format.

#### F26 · Image trop lourde : membre-2.png (1,3 Mo)

- **Emplacement** : `public/img/avatars/membre-2.png` (règle GREEN-ASSET)
- **Extrait** : `PNG 700 × 700 px, 1,3 Mo · 2,61 o/px`
- **Problème** : public/img/avatars/membre-2.png (PNG, 700 × 700 px, 1,3 Mo) : elle pèse 1,3 Mo, plus de 1 Mo à chaque affichage ; elle est mal compressée : 2,61 octets par pixel ; en WebP/AVIF vers 0,15 octet par pixel, elle pèserait ≈ 74 Ko, soit 1,2 Mo économisés (94 %).
- **Piste de correction** : Convertir en WebP ou AVIF (cwebp -q 75, avifenc), redimensionner à la taille d'affichage réelle et servir plusieurs tailles avec srcset ; garder une extension conforme au format.

#### F27 · Image trop lourde : campus.png (3,4 Mo)

- **Emplacement** : `public/img/campus.png` (règle GREEN-ASSET)
- **Extrait** : `PNG 1700 × 900 px, 3,4 Mo · 2,23 o/px`
- **Problème** : public/img/campus.png (PNG, 1700 × 900 px, 3,4 Mo) : elle pèse 3,4 Mo, plus de 1 Mo à chaque affichage ; elle est mal compressée : 2,23 octets par pixel ; en WebP/AVIF vers 0,15 octet par pixel, elle pèserait ≈ 230 Ko, soit 3,2 Mo économisés (93 %).
- **Piste de correction** : Convertir en WebP ou AVIF (cwebp -q 75, avifenc), redimensionner à la taille d'affichage réelle et servir plusieurs tailles avec srcset ; garder une extension conforme au format.

#### F28 · Polling réseau toutes les 2 s

- **Emplacement** : `public/js/carte.js:7` (règle GREEN-POLLING)
- **Extrait** : `setInterval(function () {`
- **Problème** : setInterval interroge le serveur toutes les 2 s : 30 requête(s) par minute et par utilisateur, soit 1 800 par heure et par onglet ouvert, même quand rien n'a changé.
- **Piste de correction** : Rafraîchir après une action de l'utilisateur, ou pousser les changements depuis le serveur ; à défaut, un intervalle de 30 s ou plus et des réponses 304 avec ETag.

### Majeures (7)

#### F29 · Image trop lourde : membre-3.png (861 Ko)

- **Emplacement** : `public/img/avatars/membre-3.png` (règle GREEN-ASSET)
- **Extrait** : `PNG 700 × 700 px, 861 Ko · 1,76 o/px`
- **Problème** : public/img/avatars/membre-3.png (PNG, 700 × 700 px, 861 Ko) : elle pèse 861 Ko (au-delà de 300 Ko) ; elle est mal compressée : 1,76 octets par pixel ; en WebP/AVIF vers 0,15 octet par pixel, elle pèserait ≈ 74 Ko, soit 787 Ko économisés (91 %).
- **Piste de correction** : Convertir en WebP ou AVIF (cwebp -q 75, avifenc), redimensionner à la taille d'affichage réelle et servir plusieurs tailles avec srcset ; garder une extension conforme au format.

#### F30 · SELECT * : colonnes inutiles

- **Emplacement** : `routes/compte.js:12` (règle GREEN-DATA)
- **Extrait** : `db.get("SELECT * FROM membres WHERE email = ? AND mot_de_passe = ?", [req.body.email, hacher(req.body.mdp)],`
- **Problème** : Surconsommation de données : SELECT * lit toutes les colonnes, même celles qui ne sont pas utilisées. La requête est dans une route exposée : le surcoût se répète à chaque appel.
- **Piste de correction** : Sélectionner seulement les colonnes affichées (SELECT id, name, price FROM …) et paginer les listes (LIMIT ? OFFSET ?, ou une pagination par curseur).

#### F31 · axios entier pour une seule fonction

- **Emplacement** : `routes/trajets.js:2` (règle GREEN-HEAVY-DEP)
- **Extrait** : `const axios = require("axios");`
- **Problème** : axios pèse ≈ 14 Ko min+gzip (approximation) ; 1 fonction(s) distincte(s) seulement : get (utilisée(s) en routes/trajets.js:9).
- **Piste de correction** : Remplacer par du natif : get → fetch(url).

#### F32 · moment entier pour une seule fonction

- **Emplacement** : `routes/trajets.js:3` (règle GREEN-HEAVY-DEP)
- **Extrait** : `const moment = require("moment");`
- **Problème** : moment pèse ≈ 70 Ko min+gzip avec les locales (≈ 20 Ko sans) (approximation) ; 1 fonction(s) distincte(s) seulement : format (utilisée(s) en routes/trajets.js:27).
- **Piste de correction** : Remplacer par du natif : format → date.toLocaleString('fr-FR', {…}) ou Intl.DateTimeFormat.

#### F33 · Géocodage répété par trajet

- **Emplacement** : `routes/trajets.js:26` (agent)
- **Extrait** : `trajet.position = await coordonnees(trajet.depart);`
- **Problème** : Chaque affichage de la page d’accueil déclenche un appel de géocodage séquentiel pour chaque trajet, soit N requêtes externes par chargement et N−1 évitables si les résultats sont mutualisés ou mis en cache. Le volume par minute dépend de la fréquence de navigation et du nombre de trajets retournés.
- **Piste de correction** : Mettre les coordonnées en cache par adresse (avec expiration) et ne géocoder que les adresses manquantes ; si l’API le permet, regrouper les recherches et éviter la boucle await séquentielle.

#### F34 · SELECT * : colonnes inutiles

- **Emplacement** : `routes/trajets.js:38` (règle GREEN-DATA)
- **Extrait** : `db.all("SELECT * FROM commentaires WHERE trajet_id = ?", [trajet.id], function (err2, commentaires) {`
- **Problème** : Surconsommation de données : SELECT * lit toutes les colonnes, même celles qui ne sont pas utilisées. La requête est dans une route exposée : le surcoût se répète à chaque appel.
- **Piste de correction** : Sélectionner seulement les colonnes affichées (SELECT id, name, price FROM …) et paginer les listes (LIMIT ? OFFSET ?, ou une pagination par curseur).

#### F35 · Script tiers bloquant : unpkg.com

- **Emplacement** : `views/partials/entete.ejs:10` (règle GREEN-THIRD-PARTY)
- **Extrait** : `<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>`
- **Problème** : Ce script externe est chargé dans le <head> sans async ni defer : le navigateur arrête l'affichage de la page le temps d'une requête de plus vers un autre domaine (résolution DNS et connexion TLS : souvent 100 à 300 ms sur mobile), du téléchargement et de l'exécution du script. La page charge 3 ressource(s) tierce(s) au total (cdnjs.cloudflare.com, unpkg.com).
- **Piste de correction** : Supprimer le script s'il n'est pas utilisé ; sinon ajouter defer et l'héberger avec le site.

### Mineures (3)

#### F36 · 1 console.log laissé(s) en production

- **Emplacement** : `server.js:29` (règle GREEN-DEBUG)
- **Extrait** : `console.log("Covoit'Campus démarré");`
- **Problème** : 1 appel(s) de debug dans ce fichier (ligne(s) 29) : chaque appel sérialise ses arguments et écrit dans la console ou les journaux à chaque passage, pour rien en production.
- **Piste de correction** : Les supprimer, ou passer par un logger avec un niveau (logging.debug / un logger front désactivé en production) ; retirer les console.* au build (esbuild --drop:console).

#### F37 · Images sans lazy-loading ni dimensions

- **Emplacement** : `views/index.ejs:4` (règle GREEN-IMG-ATTR)
- **Extrait** : `<img src="/public/img/campus.png" alt="Parking du campus de Beaulieu au petit matin">`
- **Problème** : Dans cette page : 2 image(s) sans loading="lazy" (ligne(s) 4, 25), soit 3,4 Mo téléchargés dès l'ouverture de la page ; 2 sans width/height (ligne(s) 4, 25). Sans lazy-loading, toutes les images sont téléchargées même si le visiteur ne fait pas défiler la page ; sans dimensions, la mise en page est recalculée à chaque image chargée.
- **Piste de correction** : <img src="p1.webp" width="120" height="120" loading="lazy" alt="…"> (sauf l'image principale visible au chargement, qui reste sans lazy).

#### F38 · Images sans lazy-loading ni dimensions

- **Emplacement** : `views/trajet.ejs:4` (règle GREEN-IMG-ATTR)
- **Extrait** : `<img src="/public/img/avatars/<%= trajet.avatar %>" alt="" class="avatar-grand">`
- **Problème** : Dans cette page : 1 image(s) sans loading="lazy" (ligne(s) 4) ; 1 sans width/height (ligne(s) 4). Sans lazy-loading, toutes les images sont téléchargées même si le visiteur ne fait pas défiler la page ; sans dimensions, la mise en page est recalculée à chaque image chargée.
- **Piste de correction** : <img src="p1.webp" width="120" height="120" loading="lazy" alt="…"> (sauf l'image principale visible au chargement, qui reste sans lazy).


## Vie privée / RGPD

*Note de l'agent : L’audit confirme une carte OpenStreetMap chargée sans consentement visible, des ressources CDN tierces et l’absence d’informations légales ou de politique de confidentialité. Des téléphones sont exposés publiquement et les formulaires recueillent des données sans information de confidentialité visible.*

### Majeures (4)

#### F39 · Aucune politique de confidentialité ni mentions légales

- **Emplacement** : `dépôt` (règle PRIV-POLICY)
- **Problème** : Le site collecte des données personnelles ou dépose des traceurs, mais le dépôt ne contient aucune page de politique de confidentialité, de mentions légales ni de gestion des cookies, et aucun lien vers une telle page. L'information des personnes est obligatoire (RGPD art. 12 à 14), comme les mentions légales (art. 6 de la LCEN) et l'information sur les cookies (recommandation de la CNIL).
- **Piste de correction** : Publier une page « Politique de confidentialité » (responsable, finalités, bases légales, destinataires, durées, transferts hors UE, droits et contact), une page « Mentions légales », et les lier depuis le pied de chaque page et depuis chaque formulaire.

#### F40 · Téléphone des conducteurs exposé

- **Emplacement** : `views/index.ejs:28` (agent)
- **Extrait** : `<p class="details"><%= t.dateLisible %> · <%= t.prix %> € · <%= t.prenom %> · <%= t.telephone %></p>`
- **Problème** : La page d’accueil affiche publiquement le numéro de téléphone de chaque conducteur avec les détails du trajet. Cette exposition de données personnelles nécessite une information claire et une base légale au titre des articles 5, 6 et 13 du RGPD ; le dépôt ne présente pas d’information de confidentialité visible.
- **Piste de correction** : Ne pas afficher le numéro par défaut. Le rendre accessible uniquement si nécessaire, après information des conducteurs et selon une base légale documentée ; ajouter une information de confidentialité précisant les destinataires et les modalités d’exercice des droits.

#### F41 · Formulaire sans information de confidentialité

- **Emplacement** : `views/index.ejs:36` (agent)
- **Extrait** : `<form action="/compte/connexion" method="post" class="connexion">`
- **Problème** : Le formulaire de connexion recueille l’adresse e-mail et le mot de passe sans présenter d’information sur le traitement des données ni de lien vers une politique de confidentialité. L’information des personnes au moment de la collecte est requise par l’article 13 du RGPD. Le formulaire de commentaire de views/trajet.ejs:26 recueille également un prénom et un commentaire sans information visible.
- **Piste de correction** : Ajouter avant la collecte un lien vers une politique de confidentialité et une information concise précisant le responsable, les finalités, la base légale, la durée de conservation, les destinataires et les droits des personnes.

#### F42 · Carte embarquée qui reçoit l'IP du visiteur : www.openstreetmap.org

- **Emplacement** : `views/trajet.ejs:16` (règle PRIV-THIRD-PARTY)
- **Extrait** : `<iframe src="https://www.openstreetmap.org/export/embed.html?bbox=-1.66,48.10,-1.62,48.13" width="100%" height="300"></iframe>`
- **Problème** : La carte est chargée avec la page depuis un service tiers : il reçoit l'adresse IP du visiteur, et dépose parfois des cookies, sans information ni consentement (RGPD art. 6 et 13, art. 82 loi Informatique et Libertés).
- **Piste de correction** : Afficher une image statique avec un lien « Ouvrir la carte », ou charger la carte au clic après information ; préférer un fournisseur européen ou des tuiles auto-hébergées.

### Mineures (2)

#### F43 · Ressource chargée depuis un CDN tiers : unpkg.com

- **Emplacement** : `views/partials/entete.ejs:7` (règle PRIV-THIRD-PARTY)
- **Extrait** : `<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">`
- **Problème** : Ce fichier est servi par unpkg.com : le CDN reçoit l'adresse IP et le navigateur de chaque visiteur. C'est un transfert de données personnelles à un tiers, souvent hors UE, rarement mentionné dans la politique de confidentialité (RGPD art. 13 et 44 et suivants, protection dès la conception art. 25).
- **Piste de correction** : Servir la librairie depuis le site (npm + bundler, ou copie du fichier minifié), ou mentionner ce prestataire dans la politique de confidentialité.

#### F44 · Ressource chargée depuis un CDN tiers : cdnjs.cloudflare.com

- **Emplacement** : `views/partials/entete.ejs:8` (règle PRIV-THIRD-PARTY)
- **Extrait** : `<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.css">`
- **Problème** : Ce fichier est servi par cdnjs.cloudflare.com : le CDN reçoit l'adresse IP et le navigateur de chaque visiteur. C'est un transfert de données personnelles à un tiers, souvent hors UE, rarement mentionné dans la politique de confidentialité (RGPD art. 13 et 44 et suivants, protection dès la conception art. 25).
- **Piste de correction** : Servir la librairie depuis le site (npm + bundler, ou copie du fichier minifié), ou mentionner ce prestataire dans la politique de confidentialité.

## Alertes écartées par les agents

| Alerte | Emplacement | Raison |
|---|---|---|
| Champ personnel sans autocomplete | `views/index.ejs:9` | champ de recherche de ville, pas une donnée personnelle (nom, adresse, téléphone ou e-mail) nécessitant autocomplete |
| Images sans lazy-loading ni dimensions | `views/partials/entete.ejs:14` | le logo possède déjà les attributs width="150" et height="36" ; G11: EJS est réellement utilisé comme moteur de vues dans server.js |
| Dépendance jamais importée : ejs | `package.json:12` | EJS est utilisé comme moteur de vues dans server.js |
