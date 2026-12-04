# OnePoint Hackathon : Auditor

Un workflow agentique qui génère le **rapport d'audit d'un dépôt de code** sur trois axes :
**accessibilité**, **sécurité** et **Green IT**. Une fois lancés, les agents explorent le dépôt seuls
(arborescence, pages, scripts, dépendances, configuration), repèrent les mauvaises pratiques avec le
fichier et la ligne, puis rédigent un rapport classé par axe, avec une sévérité (critique, majeure,
mineure) et une piste de correction pour chaque problème.

Construit sur la base de SensAI : client HTTP Ollama et boucle ReAct maison, sans framework LLM.
Tout tourne en local : le code audité ne quitte pas la machine.

## Fonctionnement

```
dépôt (.zip ou URL Git)
  └─ 1. Exploration     arborescence, langages, manifestes (contexte partagé)
  └─ 2. Pour chaque axe (plug-ins dans auditor/axes/) :
        a. scan()       règles déterministes optionnelles → alertes « candidates » (fichier, ligne)
        b. Agent ReAct  explore avec list_files / read_file / search_code,
                        écarte les faux positifs (dismiss_candidate),
                        signale ce qu'il trouve (report_finding)
  └─ 3. Rapport         tri par axe et sévérité, scores indicatifs, synthèse rédigée par le modèle
```

- **Garde-fous** : un agent ne peut signaler qu'un fichier et une ligne qui existent vraiment, et il ne peut
  pas lire en dehors du dépôt.
- **Mode dégradé** : si Ollama est injoignable, l'audit se termine avec les seuls résultats des `scan()`, et le
  rapport le signale.

### Axes : à implémenter

Chaque axe est un module de `auditor/axes/` (`accessibility.py`, `security.py`, `green.py`) avec :

| Élément | Rôle |
|---|---|
| `LABEL` | nom affiché dans le rapport |
| `MISSION` | ce que l'agent de l'axe doit chercher (ajouté à son prompt système) |
| `scan(repo)` | vérifications déterministes optionnelles, renvoie des `Finding(..., source="scanner")` |

Les trois axes sont implémentés : **Sécurité** (règles `SEC-*`), **Accessibilité** (règles `A11Y-*`,
WCAG 2.1 AA / RGAA 4.1) et **Green IT** (règles `GREEN-*`, bonnes pratiques GreenIT.fr / RGESN, avec poids et
économies chiffrés). La liste des règles est en tête de chaque module ; les helpers communs aux scanners sont
dans `auditor/axes/_common.py`.

`tests/fixtures/clean-site/` est un site sans problème connu : aucun scanner ne doit y lever d'alerte.
`tests/expected_demo_shop.json` liste ce que seul l'agent peut trouver sur la démo, pour évaluer un audit
complet avec le modèle.

## Installation

Python 3.10+, Node 20+ et [Ollama](https://ollama.com).

```bash
ollama pull qwen2.5:7b
pip install -r requirements.txt          # fastapi + uvicorn (le cœur n'utilise que la bibliothèque standard)
cd frontend && npm install && npm run build && cd ..
```

## Utilisation

**Interface web** (une seule commande une fois l'interface construite) :

```bash
uvicorn server:app --port 8000           # puis http://localhost:8000
```

En développement de l'interface : `uvicorn server:app --reload --port 8000` et `cd frontend && npm run dev`
(http://localhost:5173, `/api` est relayé vers le port 8000).

**Ligne de commande** :

```bash
python3 -m auditor samples/demo-shop                         # dossier
python3 -m auditor projet.zip -o rapport.md --json rapport.json
python3 -m auditor https://github.com/org/projet --model llama3.1:8b
python3 -m auditor samples/demo-shop --no-llm                # sans agent : résultats des scan() seuls
```

`samples/demo-shop` est un petit site volontairement truffé de problèmes sur les trois axes, pour la démo.

## API

| Méthode | Route | Rôle |
|---|---|---|
| POST | `/api/audits?model=…&llm=true` | corps : un `.zip` (`Content-Type: application/zip`) ou `{"git_url": "https://…"}` |
| GET | `/api/audits/{id}/events` | flux SSE : phases, étapes des agents, ajouts, puis le rapport |
| GET | `/api/audits/{id}` | statut et rapport |
| GET | `/api/audits/{id}/report.md` · `report.json` | téléchargements |
| GET | `/api/models` | modèles Ollama installés |

Le dépôt envoyé n'est jamais exécuté ni installé : l'archive est extraite avec des protections (chemins
`..`/absolus refusés, liens symboliques ignorés, taille et nombre de fichiers plafonnés), le clonage est
superficiel et sans hooks, et tout est supprimé à la fin de l'audit.

## Configuration

Copier `auditor.example.json` en `auditor.json`. Clés : `model`, `host`, `timeout`, `keep_alive`,
`options` (passées à Ollama), `max_steps` (étapes par agent, 25 par défaut ; le nombre est rappelé à
l'agent au début de sa tâche), `max_observation_chars`, `axes`, `llm`.

`options.num_ctx` vaut 32768 par défaut : avec 25 étapes, les observations (extraits de fichiers, résultats de
recherche) débordent un contexte de 16384 jetons. Si vous augmentez `max_steps`, augmentez `num_ctx` d'autant ;
si la machine manque de mémoire, baissez les deux ensemble.

## Structure

```
auditor/
  ollama_client.py   client HTTP Ollama (repris de SensAI)
  react/             boucle ReAct (reprise de SensAI, rendue générique)
  repo.py            récupération sûre du dépôt (zip, git), parcours, vue d'ensemble
  repo_tools.py      outils d'exploration des agents : list_files, read_file, search_code
  axes/              un module par axe : LABEL, MISSION, scan()  ← à implémenter
  agents.py          orchestration : exploration → analyse → agents → rapport
  findings.py        modèle des problèmes, dédoublonnage, tri
  report.py          rapport JSON + Markdown
  cli.py             ligne de commande
server.py            API FastAPI (upload, SSE, téléchargements, sert l'interface)
frontend/            interface React (Vite)
tests/               tests sans Ollama (client simulé) : python3 -m unittest discover -s tests -t .
```
