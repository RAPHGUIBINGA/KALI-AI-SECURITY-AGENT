# KALI-AI-SECURITY-AGENT

**Serveur MCP d’inspection et de sécurité système basé sur le Model Context Protocol (MCP).**

KALI-AI-SECURITY-AGENT est un projet de cybersécurité qui permet
à un assistant IA compatible MCP d'interagir avec certains outils
d'administration et d'inspection d'une machine Kali Linux.

Le serveur est développé en Python avec FastMCP et communique
avec Claude Desktop via SSH.

## Objectifs

- Exposer des informations système à un assistant IA.
- Inspecter les interfaces réseau et l'espace disque.
- Identifier les ports TCP en écoute.
- Recenser les services systemd actifs.
- Encadrer les scans TCP avec des règles de validation.
- Journaliser les appels à Nmap au format JSONL.

## Architecture

Claude Desktop (Windows)
        |
        | SSH
        v
Kali Linux
        |
        v
Serveur MCP KALI-SYSTEM
        |
        +-- get_system_info
        +-- get_network_info
        +-- get_disk_info
        +-- get_listening_ports
        +-- get_running_services
        +-- nmap_scan
                 |
                 v
          Journal d'audit JSONL

## Outils disponibles

| Outil | Fonction |
|---|---|
| get_system_info | Informations générales du système |
| get_network_info | Interfaces et adresses réseau |
| get_disk_info | Utilisation de l'espace disque |
| get_listening_ports | Ports TCP en écoute |
| get_running_services | Services systemd actifs |
| nmap_scan | Scan TCP limité et contrôlé |

## Sécurité

Le scan Nmap applique plusieurs contrôles :

- Confirmation explicite d'autorisation.
- Adresses IPv4 uniquement.
- Liste blanche limitée à localhost et à une plage IPv4 privée de laboratoire configurée localement.
- Refus des adresses réseau et broadcast du laboratoire.
- Limitation à 20 ports uniques.
- Délai maximal de 70 secondes pour le processus.
- Journalisation des appels et de leurs résultats.

La présence d'une adresse dans la liste blanche technique
ne remplace jamais l'autorisation du propriétaire de la cible.

## Technologies

- Kali Linux
- Python 3.14.8 (environnement testé)
- Model Context Protocol (MCP)
- FastMCP
- psutil
- Nmap 7.991
- SSH
- Git

## Installation

Cloner le dépôt :

    git clone <URL_DU_DEPOT>
    cd KALI-AI-SECURITY-AGENT

Créer un environnement virtuel :

    python3 -m venv .venv
    source .venv/bin/activate

Installer les dépendances :

    pip install -r requirements.txt

Installer Nmap si nécessaire :

    sudo apt update
    sudo apt install nmap

Lancer le serveur :

    python servers/kali_system.py

Le serveur utilise le transport MCP standard de FastMCP.

## Tests et validation

Les vérifications réalisées sur l'environnement de développement
comprennent :

- Compilation du serveur Python.
- Import du module MCP.
- Exposition des six outils dans Claude Desktop.
- Exécution des cinq outils d'inspection.
- Scan Nmap réel de localhost sur les ports 22 et 80, réalisé avec autorisation explicite.
- Tests simulés de validation de Nmap, sans émission de paquets réseau.
- Vérification de quatre événements JSONL.

Les tests simulés ne doivent pas être confondus avec des scans
réseau réellement exécutés.

## Documentation

La documentation détaillée est disponible dans [`docs/architecture.md`](docs/architecture.md).

## Limites actuelles

- Le projet est un prototype local, pas une plateforme SaaS.
- Les outils exposés sont limités aux fonctions implémentées.
- La confirmation d'autorisation est un paramètre fourni à l'outil ;
  elle ne constitue pas une vérification indépendante de propriété.
- La liste blanche réseau est adaptée à l'environnement de laboratoire
  actuellement configuré.

## Auteur

Projet personnel de développement en cybersécurité,
automatisation et intégration IA avec MCP.
