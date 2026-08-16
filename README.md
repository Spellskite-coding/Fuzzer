# fuzzer.py

Un fuzzer léger en Python (bibliothèque standard uniquement, aucune dépendance
à installer) pour découvrir des dépassements de tampon (*stack buffer
overflow*) dans des binaires Linux ou Windows, et localiser automatiquement
l'offset qui contrôle le crash — le même principe que `msf-pattern_create` /
`msf-pattern_offset` de Metasploit, mais intégré directement dans la boucle
de fuzzing.

Ce projet fait partie de mon portfolio. Il me sert à auditer mes propres
binaires et à démontrer un travail concret d'outillage sécurité (exécution
de processus sans faille d'injection, détection de crash cross-platform,
génération de pattern non-ambigu, intégration GDB, isolation des tests).

## ⚠️ Usage responsable

- Ne testez que des binaires que vous avez le droit d'auditer (vos propres
  programmes, un CTF, un labo autorisé).
- Les binaires volontairement vulnérables ou d'origine inconnue doivent être
  testés **dans une machine virtuelle ou un conteneur isolé**, jamais
  directement sur la machine hôte : un crash contrôlé peut, dans le pire des
  cas, exécuter du code arbitraire si le binaire est réellement exploité.
  Voir la section [Isolation avec Docker](#isolation-avec-docker) plus bas.
- Le script ne lance jamais rien via un shell (`shell=True` a été supprimé) :
  le chemin du binaire cible et ses arguments sont passés tels quels au
  système, sans risque d'injection de commande.

## Fonctionnalités

- **Trois modes d'injection** : `stdin` (par défaut), `argv` (le payload
  devient un argument du programme) et `file` (le payload est écrit dans un
  fichier temporaire dont le chemin est passé au programme).
- **Détection de crash cross-platform** :
  - Linux/POSIX : signaux (`SIGSEGV`, `SIGABRT`, `SIGBUS`, `SIGILL`, …) lus
    directement sur le code de retour du process, sans dépendre d'un shell.
  - Windows : codes NTSTATUS connus (`STATUS_ACCESS_VIOLATION`,
    `STATUS_STACK_BUFFER_OVERRUN`, `STATUS_STACK_OVERFLOW`, etc.).
  - Rapports **AddressSanitizer / UBSan / MSan** reconnus et priorisés
    automatiquement (le plus fiable des trois signaux).
- **Pattern cyclique non-ambigu** (type `msf-pattern_create`) : contrairement
  à un simple compteur 4 octets, chaque bloc de 3 caractères est unique sur
  ~20 000 octets, donc une adresse capturée ne peut correspondre qu'à un
  seul offset.
- **Recherche d'offset robuste** : teste les largeurs 32 et 64 bits, little
  et big endian, sur toutes les adresses trouvées dans la sortie du
  programme.
- **Repli GDB (`--gdb`, Linux)** : si le binaire ne sanitize pas et ne
  produit aucune adresse en sortie (cas classique d'un `strcpy`/`gets` non
  instrumenté), le script relance une seule fois le payload sous GDB pour
  récupérer l'adresse de crash réelle (frame #0 du backtrace), sans quoi
  aucun offset n'est calculable.
- **Deux stratégies de recherche** :
  - `linear` (défaut) : teste toutes les longueurs de la plage, exhaustif.
  - `binary` : recherche dichotomique de la longueur minimale de crash —
    de l'ordre de log(n) exécutions au lieu de n, en supposant que le crash
    est monotone (une fois qu'il crashe à une longueur L, il crashe pour
    toute longueur supérieure). À réserver aux dépassements de pile
    classiques ; repasser en `linear` si le comportement n'est pas monotone.
- **Limites de ressources POSIX** (CPU, mémoire virtuelle, core dumps
  désactivés) appliquées au processus fils, pour éviter qu'un binaire
  fuzzé ne consomme les ressources de la machine qui l'exécute.
- **Rapport JSON + corpus de crash** : avec `--output-dir`, chaque payload
  provoquant un crash est sauvegardé (`crash_<longueur>.bin`, rejouable
  telle quelle) et un `report.json` résume l'intégralité de la campagne
  (commande exacte, code retour, offsets trouvés, horodatage).

## Prérequis

- Python 3.8+ (aucun paquet tiers, uniquement la bibliothèque standard).
- (Optionnel, Linux) `gdb` installé si vous utilisez `--gdb`.

## Utilisation rapide

```bash
# Fuzzing simple via stdin (mode par défaut)
python3 fuzzer.py ./mon_binaire

# Avec sauvegarde du rapport et des payloads de crash
python3 fuzzer.py ./mon_binaire --output-dir ./resultats

# Fuzzing via argument de ligne de commande (argv)
python3 fuzzer.py ./mon_binaire --mode argv --min-length 10 --max-length 500 --step 10

# Fuzzing via fichier : {} est remplacé par le chemin du fichier temporaire
python3 fuzzer.py ./mon_parseur --mode file --args "--input {}"

# Recherche dichotomique (rapide) + repli GDB pour trouver l'offset exact
python3 fuzzer.py ./mon_binaire --search binary --gdb --max-length 2000 --output-dir ./resultats
```

Le script se termine avec le code de sortie `1` si au moins un crash a été
détecté, `0` sinon — pratique pour l'intégrer dans un script ou une CI.

## Options principales

| Option | Description | Défaut |
|---|---|---|
| `target` | Chemin du binaire à tester (positionnel) | — |
| `--args` | Arguments fixes passés au binaire, `{}` = placeholder du payload/fichier | (vide) |
| `--mode` | `stdin`, `argv` ou `file` | `stdin` |
| `--min-length` / `--max-length` / `--step` | Plage de longueurs testées | `100` / `5000` / `100` |
| `--timeout` | Timeout par exécution (secondes) | `5.0` |
| `--search` | `linear` (exhaustif) ou `binary` (dichotomique, rapide) | `linear` |
| `--continue-after-crash` | Ne pas s'arrêter au premier crash (mode `linear`) | désactivé |
| `--output-dir` | Dossier pour le rapport JSON et les payloads de crash | aucun |
| `--memory-limit` | Limite mémoire virtuelle du processus fils (Mo, POSIX). **Laisser à 0 pour les binaires ASan/UBSan/MSan** | `0` (désactivé) |
| `--cpu-limit` | Limite CPU du processus fils (secondes, POSIX) | `10` |
| `--no-limits` | Désactive toutes les limites de ressources POSIX | désactivé |
| `--gdb` | Relance sous GDB en cas de crash sans adresse exploitable (Linux) | désactivé |
| `-q`, `--quiet` | Sortie minimale | désactivé |

> **Important — AddressSanitizer** : `--memory-limit` est désactivé par
> défaut précisément parce qu'ASan réserve des téraoctets d'espace
> d'adressage virtuel pour sa *shadow memory*. Une limite mémoire active
> ferait échouer l'initialisation d'ASan et produirait un crash sur *chaque*
> exécution, faussant totalement les résultats. Si vous testez un binaire
> non instrumenté et souhaitez une garde-fou mémoire, passez explicitement
> `--memory-limit 512` (ou une autre valeur).

## Isolation avec Docker

Pour tester des binaires volontairement vulnérables sans risque pour la
machine hôte, utilisez un conteneur Debian/Ubuntu jetable :

```dockerfile
FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential gdb python3 && rm -rf /var/lib/apt/lists/*
WORKDIR /work
```

```bash
docker build -t fuzzer-sandbox .
docker run --rm --network none \
    -v "$(pwd):/work" \
    -w /work fuzzer-sandbox \
    python3 fuzzer.py ./binaire_vulnerable --output-dir ./resultats
```

`--network none` coupe tout accès réseau au conteneur (le binaire fuzzé ne
peut rien exfiltrer ni contacter), et `--rm` garantit que le conteneur est
détruit après le test. Pour utiliser `--gdb`, ajoutez
`--cap-add=SYS_PTRACE --security-opt seccomp=unconfined` à la commande
`docker run` (nécessaire pour que GDB puisse désactiver l'ASLR proprement).

## Limitations connues

- La détection Windows (codes NTSTATUS) est implémentée d'après la
  documentation officielle mais n'a pas pu être validée sur une machine
  Windows réelle dans cet environnement de développement (uniquement Linux
  disponible). À valider avant un usage critique sous Windows.
- Le mode `--search binary` suppose un comportement de crash monotone
  (vrai pour la plupart des dépassements de pile simples, faux pour des
  bugs déclenchés à une longueur précise) : utilisez `linear` si un doute
  existe sur la nature du bug.
- Le repli `--gdb` est Linux uniquement et ne fonctionne que si `gdb` est
  installé sur la machine qui exécute le script.

## Exemple de rapport JSON

```json
{
  "target": "./vuln_stdin",
  "mode": "stdin",
  "search": "binary",
  "platform": "linux",
  "executions": 5,
  "elapsed_seconds": 0.32,
  "results": [
    {
      "length": 68,
      "returncode": -11,
      "is_crash": true,
      "description": "Killed by SIGSEGV (11)",
      "offsets": [
        {"address": "0x41346341", "offset": 72, "width": 4, "endianness": "little", "ambiguous": false}
      ]
    }
  ]
}
```
