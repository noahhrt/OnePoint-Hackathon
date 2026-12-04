# Rapport d'audit : audit-05-piscine

*Généré le 2026-12-04 à 16:12:37 en 349 s, agents : `GitHub Copilot · auto`.*

**3 problèmes** : 0 critiques, 1 majeurs, 2 mineurs — 18 fichiers analysés (15.0 Ko).

*1 fichier(s) exclu(s) de l'audit (tests, fixtures, exemples) : `tests/` (1). Pour les auditer aussi : `--all-files`, ou `"default_exclude": false` dans auditor.json.*

## Synthèse

Le dépôt présente trois écarts ciblés, dont un problème majeur d’accessibilité et deux améliorations mineures. Le risque le plus urgent est l’image sans attribut `alt`, qui peut empêcher les personnes utilisant un lecteur d’écran d’en comprendre le contenu. Priorité : ajouter un texte alternatif pertinent à cette image. Ensuite, ajouter le chargement différé et des dimensions aux images concernées afin de limiter les transferts inutiles et les décalages de mise en page. Enfin, retirer le `console.log` du code serveur destiné à la production.

| Axe | Score indicatif | Critiques | Majeures | Mineures |
|---|---|---|---|---|
| Accessibilité | 95/100 | 0 | 1 | 0 |
| Sécurité | 100/100 | 0 | 0 | 0 |
| Green IT | 98/100 | 0 | 0 | 2 |

> **Limites de cet audit**
> - Agent Green IT interrompu : The model's reasoning step was unreadable: '{"thought":"L’audit des candidats et des emplacements principaux est suffisammen'

## Accessibilité

*Note de l'agent : L’image informative du plan reste enregistrée sous le candidat A3. Le contraste bleu sur fond blanc et l’image décorative vague sont écartés comme faux positifs ; aucun autre défaut n’a été confirmé dans les fichiers HTML ou JavaScript inspectés.*

### Majeures (1)

#### F1 · Image sans attribut alt

- **Emplacement** : `public/index.html:68` (règle A11Y-IMG-ALT)
- **Extrait** : `<img src="img/plan.svg" width="480" height="300">`
- **Problème** : L'image n'a pas d'attribut alt : un lecteur d'écran lit le nom du fichier ou l'ignore, et l'information qu'elle porte est perdue (WCAG 1.1.1, RGAA 1.1).
- **Piste de correction** : Décrire l'image (alt="Chaussures de course rouges") ou, si elle est purement décorative, mettre alt="".


## Sécurité

*Note de l'agent : Aucun problème de sécurité confirmé sur l’axe OWASP Top 10. Je n’ai identifié ni secret, ni dépendance vulnérable, ni entrée utilisateur dangereuse dans les éléments consultés.*

Aucun problème détecté.

## Green IT

### Mineures (2)

#### F2 · Images sans lazy-loading ni dimensions

- **Emplacement** : `public/index.html:14` (règle GREEN-IMG-ATTR)
- **Extrait** : `<img src="img/logo.svg" alt="Piscine des Tilleuls" width="160" height="40">`
- **Problème** : Dans cette page : 3 image(s) sans loading="lazy" (ligne(s) 14, 43, 68), soit 1,0 Ko téléchargés dès l'ouverture de la page ; 1 sans width/height (ligne(s) 43). Sans lazy-loading, toutes les images sont téléchargées même si le visiteur ne fait pas défiler la page ; sans dimensions, la mise en page est recalculée à chaque image chargée.
- **Piste de correction** : <img src="p1.webp" width="120" height="120" loading="lazy" alt="…"> (sauf l'image principale visible au chargement, qui reste sans lazy).

#### F3 · 1 console.log laissé(s) en production

- **Emplacement** : `src/server.js:40` (règle GREEN-DEBUG)
- **Extrait** : `console.log("Piscine des Tilleuls sur le port " + port);`
- **Problème** : 1 appel(s) de debug dans ce fichier (ligne(s) 40) : chaque appel sérialise ses arguments et écrit dans la console ou les journaux à chaque passage, pour rien en production.
- **Piste de correction** : Les supprimer, ou passer par un logger avec un niveau (logging.debug / un logger front désactivé en production) ; retirer les console.* au build (esbuild --drop:console).

## Alertes écartées par les agents

| Alerte | Emplacement | Raison |
|---|---|---|
| Contraste insuffisant (1.00:1) | `public/css/style.css:16` | Faux positifs : --bleu (#0b4f7c) offre un contraste suffisant sur le fond blanc ou est utilisé avec du blanc sur fond bleu, et l’image vague est décorative avec alt="". |
| Image avec alt vide (décorative ?) | `public/index.html:43` | Faux positifs : --bleu (#0b4f7c) offre un contraste suffisant sur le fond blanc ou est utilisé avec du blanc sur fond bleu, et l’image vague est décorative avec alt="". |
