# OnePoint Hackathon : Auditor

Un workflow agentique qui génère le **rapport d'audit d'un dépôt de code** sur quatre axes :
**accessibilité**, **sécurité**, **Green IT** et **vie privée / RGPD**. Une fois lancés, les agents explorent le dépôt seuls
(arborescence, pages, scripts, dépendances, configuration), repèrent les mauvaises pratiques avec le
fichier et la ligne, puis rédigent un rapport classé par axe, avec une sévérité (critique, majeure,
mineure) et une piste de correction pour chaque problème.

Deux modes, au choix de l'utilisateur :
- **Modèle en ligne** : **Claude**, **ChatGPT**, **Gemini** ou **GitHub Copilot**, avec **sa propre clé API**
  (pour Copilot : un jeton GitHub fine-grained et un abonnement Copilot). Meilleure analyse ; le code
  du dépôt est envoyé au fournisseur choisi et l'usage est facturé sur le compte de l'utilisateur.
- **Modèle local** (case « Modèle en ligne » décochée) : via [Ollama](https://ollama.com), sans clé ; le code ne
  quitte pas la machine.

Boucle ReAct maison, sans framework LLM ; un adaptateur par fournisseur derrière une interface commune.

## Fonctionnement

```
dépôt (.zip ou URL Git)
  └─ 1. Exploration     arborescence, langages, manifestes (contexte partagé)
  └─ 2. Pour chaque axe (plug-ins dans auditor/axes/) :
        a. scan()       règles déterministes optionnelles → alertes « candidates » (fichier, ligne)
        b. Agent ReAct  explore avec list_files / read_file / search_code,
                        écarte les faux positifs (dismiss_candidate),
                        signale ce qu'il trouve (report_finding)
  └─ 3. Rapport         tri par axe et sévérité, scores indicatifs, synthèse rédigée par le modèle,
                        en JSON, Markdown et page HTML autonome
```

- **Garde-fous** : un agent ne peut signaler qu'un fichier et une ligne qui existent vraiment, et il ne peut
  pas lire en dehors du dépôt. Un agent qui répète trois fois le même appel est arrêté ; sa réponse finale est
  refusée s'il annonce avoir écarté des alertes sans l'avoir fait, ou s'il veut conclure sans avoir rien vérifié.
- **Mode dégradé** : si le fournisseur est injoignable, la clé refusée ou le quota épuisé, l'audit se termine avec
  les seuls résultats des `scan()`, et le rapport le signale.
- **Clé API** : envoyée dans un en-tête (jamais dans une URL), gardée en mémoire le temps de l'audit, jamais
  enregistrée, journalisée ni renvoyée ; elle est masquée dans tous les messages d'erreur.

### Axes

Chaque axe est un module de `auditor/axes/` (`accessibility.py`, `security.py`, `green.py`, `privacy.py`) avec :

| Élément | Rôle |
|---|---|
| `LABEL` | nom affiché dans le rapport |
| `MISSION` | ce que l'agent de l'axe doit chercher (ajouté à son prompt système) |
| `scan(repo)` | vérifications déterministes optionnelles, renvoie des `Finding(..., source="scanner")` |

Les quatre axes sont implémentés : **Sécurité** (règles `SEC-*`), **Accessibilité** (règles `A11Y-*`,
WCAG 2.1 AA / RGAA 4.1), **Green IT** (règles `GREEN-*`, bonnes pratiques GreenIT.fr / RGESN, avec poids et
économies chiffrés) et **Vie privée / RGPD** (règles `PRIV-*` : traceurs sans consentement, Google Fonts et CDN
tiers, données personnelles dans les URL, les logs et le stockage du navigateur, formulaires sans information,
données sensibles, dumps de données réelles, absence de politique de confidentialité ; RGPD, ePrivacy et
recommandations de la CNIL, sans valeur d'avis juridique).
Les identifiants des alertes candidates commencent par la première lettre de l'axe (A, S, G, P) : un nouvel axe
doit avoir une initiale libre. La liste des règles est en tête de chaque module ; les helpers communs aux scanners sont
dans `auditor/axes/_common.py`.

`tests/fixtures/clean-site/` est un site sans problème connu : aucun scanner ne doit y lever d'alerte.
`tests/expected_demo_shop.json` liste ce que seul l'agent peut trouver sur la démo, pour évaluer un audit
complet avec le modèle.

## Choix techniques

| Couche | Choix | Pourquoi, en bref |
|---|---|---|
| Modèle | Claude, ChatGPT, Gemini ou Copilot avec la clé de l'utilisateur, ou un modèle local via Ollama | Aucun budget ni clé partagée ; l'utilisateur garde la main sur le coût et ses données |
| Appels aux modèles | Un adaptateur `urllib` par fournisseur, sortie structurée (schéma JSON) ; SDK officiel pour Copilot seulement | Peu de dépendances ; même comportement partout ; Copilot n'a pas d'API HTTP publique |
| Agents | Boucle ReAct maison, un agent par axe, axes en plug-ins | Lisible, débogable, garde-fous au même endroit ; un membre de l'équipe par axe |
| Détection | Hybride : règles déterministes (`scan()`) + agent qui trie et complète | Lignes exactes et fiables, puis contexte et faux positifs gérés par le modèle |
| Backend | Python 3.11+ (cœur en bibliothèque standard), FastAPI + Uvicorn, SSE, un thread par audit | Une seule commande, progression en direct sans WebSocket |
| Frontend | React 19 + Vite 8, CSS écrit à la main, sans bibliothèque d'UI | Bundle léger et accessible, cohérent avec les axes audités |
| Ingestion | Zip ou clone Git superficiel, jamais exécuté ; tests et exemples exclus par défaut | Un outil de sécurité ne doit pas être compromis par le dépôt qu'il audite |
| Rapport | Un modèle JSON rendu en Markdown et en page HTML autonome | Une seule source de vérité, un fichier à envoyer tel quel |
| Tests et CI | `pytest` + couverture, client LLM simulé, GitHub Actions | Gratuits, rapides, sans clé ni réseau |

Chaque choix est détaillé (contexte, alternatives écartées, conséquences) dans [`docs/stack/`](docs/stack/README.md).

## Construire le projet

### Prérequis

- **Python 3.11+** (minimum du SDK Copilot).
- **Node 20.19+ ou 22.12+** (exigé par Vite 8), seulement pour construire l'interface.
- Pour le mode en ligne : une clé API Anthropic, OpenAI ou Google (Gemini), ou un jeton GitHub fine-grained avec un
  abonnement Copilot.
- Pour le mode local : [Ollama](https://ollama.com), puis `ollama pull qwen2.5:7b` (laisser Ollama tourner sur
  `http://localhost:11434`).

### Backend

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt          # fastapi, uvicorn, github-copilot-sdk (le reste du cœur : bibliothèque standard)
```

La ligne de commande (`python3 -m auditor`) fonctionne dès cette étape ; seul Copilot a besoin du SDK.

### Interface web

```bash
cd frontend
npm ci                                   # ou npm install
npm run build                            # produit frontend/dist/, servi par FastAPI
cd ..
```

Vérification rapide : `uvicorn server:app --port 8000`, puis ouvrir http://localhost:8000 (interface) et
http://localhost:8000/docs (documentation OpenAPI de l'API).

## Utilisation

**Interface web** (une seule commande une fois l'interface construite) :

```bash
uvicorn server:app --port 8000           # puis http://localhost:8000
```

Case « Modèle en ligne » cochée : choisir le fournisseur, coller sa clé (« Vérifier » charge les modèles
disponibles), puis lancer l'audit. Décochée : choisir un modèle local installé dans Ollama.
Hors de `localhost`, servir l'application en HTTPS : la clé transite du navigateur au serveur.

En développement de l'interface : `uvicorn server:app --reload --port 8000` et `cd frontend && npm run dev`
(http://localhost:5173, `/api` est relayé vers le port 8000).

**Ligne de commande** : la clé est lue dans une variable d'environnement, jamais en argument.

```bash
export ANTHROPIC_API_KEY=...                                 # ou OPENAI_API_KEY, GEMINI_API_KEY, COPILOT_GITHUB_TOKEN
python3 -m auditor samples/demo-shop                         # dossier, Claude par défaut
python3 -m auditor projet.zip -o rapport.md --json rapport.json --html rapport.html
python3 -m auditor https://github.com/org/projet --provider openai --model gpt-5.4
python3 -m auditor samples/demo-shop --provider copilot              # jeton dans COPILOT_GITHUB_TOKEN
python3 -m auditor samples/demo-shop --provider ollama               # modèle local, sans clé
python3 -m auditor samples/demo-shop --no-llm                # sans agent : résultats des scan() seuls
python3 -m auditor . --exclude legacy/ --exclude "*.gen.js"   # exclure d'autres dossiers ou fichiers
python3 -m auditor . --all-files                             # auditer aussi les tests et les exemples
```

**Fichiers exclus par défaut** : les tests, fixtures et exemples (`tests/`, `test/`, `__tests__/`, `spec/`,
`fixtures/`, `__mocks__/`, `e2e/`, `samples/`, `examples/`, `test_*.py`, `*.test.*`, `*.spec.*`…). Ils sont
souvent faux exprès (une démo vulnérable, le test d'une règle) et noieraient les vrais problèmes de
l'application. Le rapport indique combien de fichiers ont été exclus et où. Un dépôt fait uniquement
d'exemples est audité en entier.

Modèles par défaut : `claude-sonnet-5-5`, `gpt-5.4-mini`, `gemini-3.5-flash`, `auto` pour Copilot, `qwen2.5:7b` en local (modifiables dans
`auditor/llm/__init__.py`).

`samples/demo-shop` est un petit site volontairement truffé de problèmes sur les quatre axes, pour la démo.

## API

| Méthode | Route | Rôle |
|---|---|---|
| POST | `/api/audits?provider=…&model=…&llm=true` | en-tête `X-Api-Key` ; corps : un `.zip` (`Content-Type: application/zip`) ou `{"git_url": "https://…"}` |
| GET | `/api/audits/{id}/events` | flux SSE : phases, étapes des agents, ajouts, puis le rapport |
| GET | `/api/audits/{id}` | statut et rapport |
| GET | `/api/audits/{id}/report.md` · `report.html` · `report.json` | téléchargements |
| GET | `/api/providers` | fournisseurs et modèles par défaut |
| POST | `/api/models` | en-tête `X-Api-Key`, corps `{"provider": "…"}` : modèles accessibles avec la clé (vérifie la clé) ; `"ollama"` : modèles locaux, sans clé |

Le dépôt envoyé n'est jamais exécuté ni installé : l'archive est extraite avec des protections (chemins
`..`/absolus refusés, liens symboliques ignorés, taille et nombre de fichiers plafonnés), le clonage est
superficiel et sans hooks, et tout est supprimé à la fin de l'audit.

## Configuration

Copier `auditor.example.json` en `auditor.json`. Clés : `provider` (`anthropic`, `openai`, `gemini`, `copilot`, `ollama`), `model`,
`ollama_host` (défaut `http://localhost:11434`), `num_ctx` (contexte du modèle local),
`timeout`, `temperature` (absente : valeur par défaut du fournisseur), `max_tokens`, `max_steps` (étapes par agent,
25 par défaut ; le nombre est rappelé à l'agent au début de sa tâche), `max_observation_chars`, `axes` (par défaut
`["accessibility", "security", "green", "privacy"]`), `llm`,
`exclude` (motifs à exclure en plus : `"legacy/"` pour un dossier, `"*.gen.js"` pour des fichiers) et
`default_exclude` (`false` pour auditer aussi les tests et les exemples).
**La clé API n'y est jamais acceptée.**

Modèle local : `num_ctx` vaut 32768 par défaut, car avec 25 étapes les observations (extraits de fichiers, résultats de
recherche) débordent un contexte de 16384 jetons. Si vous augmentez `max_steps`, augmentez `num_ctx` d'autant ; si la
machine manque de mémoire, baissez les deux ensemble. Les modèles en ligne ont des contextes bien plus grands.

## Structure

```
auditor/
  llm/               un adaptateur par fournisseur (anthropic.py, openai.py, gemini.py, copilot.py, ollama.py) derrière base.py
  react/             boucle ReAct, indépendante du fournisseur
  repo.py            récupération sûre du dépôt (zip, git), parcours, vue d'ensemble
  repo_tools.py      outils d'exploration des agents : list_files, read_file, search_code
  axes/              un module par axe : LABEL, MISSION, scan() ; helpers communs dans _common.py
  agents.py          orchestration : exploration → analyse → agents → rapport
  findings.py        modèle des problèmes, dédoublonnage, tri
  report.py          rapport JSON, rendu Markdown et page HTML autonome
  cli.py             ligne de commande
server.py            API FastAPI (upload, SSE, téléchargements, sert l'interface)
frontend/            interface React (Vite)
tests/               tests sans clé ni réseau (client et réponses simulés), fixtures (clean-site)
scripts/eval_demo.py évaluation d'un audit complet avec un vrai modèle
samples/demo-shop/   site de démo volontairement fautif sur les trois axes
reports/             exemples de rapports produits sur de vrais dépôts
docs/stack/          choix techniques (un ADR par décision)
requirements*.txt    dépendances de l'application / des tests et de la CI
.github/workflows/   CI : tests + couverture, build de l'interface, résultats commentés sur chaque PR
```

## Tests et CI

Les tests n'appellent aucun fournisseur : un client LLM simulé (`tests/fakes.py`) rejoue des étapes d'agent
prédéfinies. Pas de clé, pas de réseau, pas de coût ; toute la suite tourne en moins d'une seconde.

```bash
pip install -r requirements-dev.txt                                   # pytest, pytest-cov, httpx
pytest                                                                # toute la suite
pytest --cov=auditor --cov=server --cov-report=term-missing           # avec la couverture
pytest tests/test_security.py -k secret                              # un fichier, un filtre
python3 -m unittest discover -s tests -t .                            # sans pytest (bibliothèque standard)
```

Sans FastAPI installé, les tests de l'API (`test_server.py`) sont ignorés et le reste passe.

| Ce qui est testé | Fichiers |
|---|---|
| Ingestion sûre (zip slip, liens, tailles, URL Git, exclusions) | `test_repo.py` |
| Règles de chaque axe, sur du code fautif et sur du code propre | `test_security.py`, `test_accessibility.py`, `test_green.py`, `test_common.py` |
| Boucle ReAct, garde-fous, mode dégradé | `test_agents.py` |
| Adaptateurs des fournisseurs (réponses enregistrées, erreurs, clé masquée) | `test_llm.py`, `test_copilot.py` |
| API : upload, SSE, téléchargements, modèles | `test_server.py` |
| Rapport HTML (échappement du contenu du dépôt) | `test_report_html.py` |
| Régressions trouvées sur de vrais audits | `test_self_audit.py`, `test_report_quality.py`, `test_eval_demo.py` |

**Qualité réelle avec un modèle** : `scripts/eval_demo.py` audite `samples/demo-shop` et compare le résultat à
`tests/expected_demo_shop.json`. Les réponses d'un modèle varient : comparer des moyennes sur plusieurs runs.

```bash
python3 scripts/eval_demo.py --runs 3                                 # fournisseur et modèle de auditor.json
python3 scripts/eval_demo.py --provider ollama --model qwen2.5:7b --runs 2
```

Chaque exécution est enregistrée dans `eval_runs/` (ignoré par Git).

**Intégration continue** : sur chaque PR (et chaque push sur `main` qui touche le code),
`.github/workflows/ci.yml` lance les tests avec la couverture sous Python 3.11 et construit l'interface sous
Node 22, puis commente la PR : résultats des tests, couverture et taille du build. Le rapport HTML de couverture
et l'interface construite sont téléchargeables dans les artefacts du run.

### Jeton GitHub pour Copilot

Créer un jeton **fine-grained** (`github_pat_…`) dans GitHub → Settings → Developer settings → Personal access
tokens, sur un compte qui a un abonnement Copilot. Les jetons classiques (`ghp_…`) ne sont pas acceptés par le SDK.
Copilot passe par le SDK officiel (`github-copilot-sdk`, installé avec `requirements.txt`) : chaque étape d'agent est
une session Copilot sans outils (ni modification de fichiers, ni commandes), avec le prompt système de l'agent.

