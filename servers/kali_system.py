import ipaddress
import json
import os
import sys
from datetime import datetime, timezone
from functools import wraps
import platform
import shutil
import socket
import subprocess
import xml.etree.ElementTree as ET
import psutil

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("KALI-SYSTEM")


@mcp.tool()
def get_system_info() -> dict:
    """Retourne les informations générales du système Kali."""
    return {
        "hostname": socket.gethostname(),
        "system": platform.system(),
        "distribution": platform.platform(),
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "python": platform.python_version(),
    }


@mcp.tool()
def get_network_info() -> dict:
    """Retourne les interfaces et adresses réseau disponibles."""
    interfaces = {}

    for name, addresses in psutil.net_if_addrs().items():
        interfaces[name] = [
            {
                "address": addr.address,
                "netmask": addr.netmask,
                "family": str(addr.family),
            }
            for addr in addresses
        ]

    return interfaces


@mcp.tool()
def get_disk_info() -> dict:
    """Retourne l'espace disque de la machine."""
    disk = shutil.disk_usage("/")

    return {
        "total_gb": round(disk.total / (1024 ** 3), 2),
        "used_gb": round(disk.used / (1024 ** 3), 2),
        "free_gb": round(disk.free / (1024 ** 3), 2),
    }


@mcp.tool()
def get_listening_ports() -> list:
    """Retourne les ports TCP en écoute sur la machine Kali."""
    listening_ports = []

    for conn in psutil.net_connections(kind="inet"):
        if conn.type == socket.SOCK_STREAM and conn.status == psutil.CONN_LISTEN:
            listening_ports.append({
                "local_address": conn.laddr.ip,
                "local_port": conn.laddr.port,
                "pid": conn.pid,
            })

    return listening_ports


@mcp.tool()
def get_running_services() -> dict:
    """Retourne la liste des services systemd actuellement actifs."""
    command = [
        "systemctl",
        "list-units",
        "--type=service",
        "--state=running",
        "--no-legend",
        "--no-pager",
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

        if result.returncode != 0:
            return {
                "status": "error",
                "message": result.stderr.strip() or "Erreur systemctl",
            }

        services = []

        for line in result.stdout.splitlines():
            parts = line.split(maxsplit=4)

            if len(parts) >= 4:
                services.append({
                    "name": parts[0],
                    "load": parts[1],
                    "active": parts[2],
                    "sub": parts[3],
                    "description": parts[4] if len(parts) > 4 else "",
                })

        return {
            "status": "success",
            "count": len(services),
            "services": services,
        }

    except subprocess.TimeoutExpired:
        return {
            "status": "error",
            "message": "Délai dépassé lors de la récupération des services.",
        }
    except FileNotFoundError:
        return {
            "status": "error",
            "message": "La commande systemctl est introuvable.",
        }




def audit_nmap(function):
    """Journalise chaque appel à Nmap dans un fichier JSONL."""

    @wraps(function)
    def wrapper(target_ip, ports, authorization_confirmed):
        result = None
        status = "error"
        reason = "Erreur non précisée"

        try:
            result = function(
                target_ip,
                ports,
                authorization_confirmed,
            )
            status = result.get("status", "unknown")
            reason = result.get("message", status)
        except Exception as exc:
            status = "error"
            reason = f"Exception : {type(exc).__name__}"
            raise
        finally:
            record = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "target": str(target_ip)[:100],
                "ports": str(ports)[:200],
                "status": status,
                "reason": str(reason)[:300],
            }

            log_dir = os.path.join(
                os.path.dirname(__file__), "..", "logs"
            )
            os.makedirs(log_dir, exist_ok=True)
            log_path = os.path.join(log_dir, "nmap_audit.log")

            fd = os.open(
                log_path,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                0o600,
            )
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as log_file:
                    fd = -1
                    log_file.write(
                        json.dumps(record, ensure_ascii=False) + "\n"
                    )
            finally:
                if fd != -1:
                    os.close(fd)

        return result

    return wrapper


@mcp.tool()
@audit_nmap
def nmap_scan(
    target_ip: str,
    ports: str,
    authorization_confirmed: bool,
) -> dict:
    """Effectue un scan TCP limité sur une IPv4 dont l'audit est autorisé.
    Une confirmation explicite de l'utilisateur est obligatoire.
    """
    if authorization_confirmed is not True:
        return {
            "status": "denied",
            "message": "Scan refusé : confirmation d'autorisation obligatoire.",
        }

    try:
        target = ipaddress.ip_address(target_ip.strip())
    except ValueError:
        return {
            "status": "error",
            "message": "Adresse IP invalide.",
        }

    if target.version != 4:
        return {
            "status": "error",
            "message": "Seules les adresses IPv4 sont acceptées.",
        }

    if target.is_multicast or target.is_unspecified:
        return {
            "status": "error",
            "message": "Cette adresse IP n'est pas une cible valide.",
        }

    # Liste blanche : Kali locale et réseau privé du laboratoire.
    allowed_loopback = ipaddress.ip_address("127.0.0.1")
    lab_network = ipaddress.ip_network("192.168.193.0/24")

    if target != allowed_loopback and target not in lab_network:
        return {
            "status": "denied",
            "message": "Cible refusée : adresse hors du périmètre autorisé.",
        }

    if target in (lab_network.network_address, lab_network.broadcast_address):
        return {
            "status": "denied",
            "message": "Cible refusée : adresse réseau ou de diffusion.",
        }

    try:
        port_list = [int(p.strip()) for p in ports.split(",")]
    except (ValueError, AttributeError):
        return {
            "status": "error",
            "message": "Format de ports invalide. Exemple : 22,80,443.",
        }

    if (
        not port_list
        or len(port_list) > 20
        or len(set(port_list)) != len(port_list)
        or any(p < 1 or p > 65535 for p in port_list)
    ):
        return {
            "status": "error",
            "message": "Indiquez entre 1 et 20 ports uniques, de 1 à 65535.",
        }

    command = [
        "nmap",
        "-sT",
        "-Pn",
        "-n",
        "-T3",
        "--reason",
        "--max-retries", "2",
        "--host-timeout", "60s",
        "-p", ",".join(map(str, port_list)),
        "-oX", "-",
        str(target),
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=70,
            check=False,
        )

        if result.returncode != 0:
            return {
                "status": "error",
                "message": result.stderr.strip() or "Erreur lors du scan Nmap.",
            }

        root = ET.fromstring(result.stdout)
        host = root.find("host")

        if host is None:
            return {
                "status": "error",
                "message": "Aucun résultat exploitable fourni par Nmap.",
            }

        status_element = host.find("status")
        host_status = (
            status_element.get("state")
            if status_element is not None
            else "unknown"
        )

        detected_ports = []

        for port in host.findall("./ports/port"):
            state_element = port.find("state")
            service_element = port.find("service")

            detected_ports.append({
                "port": int(port.get("portid")),
                "protocol": port.get("protocol"),
                "state": state_element.get("state") if state_element is not None else "unknown",
                "reason": state_element.get("reason") if state_element is not None else None,
                "service": service_element.get("name") if service_element is not None else "unknown",
            })

        return {
            "status": "success",
            "target": str(target),
            "host_status": host_status,
            "scanned_ports": len(port_list),
            "open_ports": sum(1 for p in detected_ports if p["state"] == "open"),
            "results": detected_ports,
        }

    except subprocess.TimeoutExpired:
        return {
            "status": "error",
            "message": "Le scan a dépassé le délai maximal de 70 secondes.",
        }
    except FileNotFoundError:
        return {
            "status": "error",
            "message": "Nmap est introuvable sur cette machine.",
        }
    except ET.ParseError:
        return {
            "status": "error",
            "message": "Impossible de lire le résultat XML de Nmap.",
        }


if __name__ == "__main__":
    mcp.run()
