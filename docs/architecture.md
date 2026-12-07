# Architecture du projet

## Présentation

KALI-AI-SECURITY-AGENT est un serveur MCP développé en Python. Il expose six outils d'inspection et de sécurité d'un système Kali Linux à un assistant IA compatible avec le Model Context Protocol (MCP).

Le serveur s'exécute sur Kali Linux et peut être sollicité depuis Claude Desktop au moyen d'une connexion SSH.

## Architecture générale

```text
+------------------------+
|     Claude Desktop     |
|   Assistant IA / MCP   |
+-----------+------------+
            |
            | Connexion SSH
            v
+-----------+------------+
|       Kali Linux       |
|                        |
|  +-------------------+  |
|  | Serveur MCP        |  |
|  | FastMCP / Python  |  |
|  +---------+---------+  |
|           |            |
|     +------+------+     |
|    |           |      |
|    v           v      |
| psutil        Nmap    |
|    |           |      |
|    v           v      |
| Informations    Scan TCP |
| système/réseau          |
|                 |      |
|                 v      |
|           Journal JSONL|
+------------------------+
```

## Flux de fonctionnement

1. Claude Desktop sollicite l'un des outils MCP.
2. La connexion SSH transmet la requête au système Kali Linux.
3. FastMCP reçoit la requête et identifie l'outil demandé.
4. Le serveur exécute la fonction correspondante.
5. Les résultats sont retournés à l'assistant.
6. Les appels à Nmap sont consignés dans un journal JSONL local.

## Composants

- **Python** : logique applicative du serveur.
- **FastMCP** : exposition des outils via le Model Context Protocol.
- **psutil** : inspection des informations système et réseau.
- **Nmap** : analyse TCP limitée aux cibles autorisées dans la configuration.
- **SSH** : accès distant sécurisé entre Claude Desktop et Kali Linux.
- **JSONL** : journalisation locale des appels à Nmap.

## Périmètre et limites

Ce projet est un prototype local d'intégration entre un assistant IA et des outils d'administration et d'inspection de Kali Linux. Il ne constitue pas une plateforme SaaS, un agent de supervision continue ou un système de surveillance automatique.

Les scans Nmap sont soumis à une confirmation explicite, à une liste de cibles autorisées et à des limites de ports et de durée. Le paramètre de confirmation ne vérifie toutefois pas, à lui seul, que l'utilisateur possède ou contrôle la cible : l'autorisation réelle doit être obtenue séparément.
