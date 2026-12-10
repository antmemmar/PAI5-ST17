import argparse
from datetime import datetime
import json
from pathlib import Path
import sys
from urllib.error import URLError
from urllib.request import Request, urlopen
import xml.etree.ElementTree as ET

# Reglas orientativas de referencia (requieren verificación manual/técnica posterior)
REGLAS_REFERENCIA = [
    {
        "match_fn": lambda prod, ver: "apache" in prod.lower() and ver.startswith("2.4.25"),
        "titulo": "Versión antigua de Apache HTTP Server (2.4.25)",
        "referencia": "Revisar CVEs asociados a Apache 2.4.25 y verificar si el parche/configuración aplica",
        "severidad": "Media (orientativa)",
    },
]


def es_servicio_web(puerto: str, servicio: str) -> bool:
    return servicio in {"http", "https", "http-proxy"} or puerto in {
        "80/tcp",
        "443/tcp",
        "8080/tcp",
        "8443/tcp",
    }


def analizar_http_basico(ip: str, puerto_num: str, servicio: str, timeout: float = 3.0) -> dict:
    esquema = "https" if "https" in servicio or puerto_num in {"443", "8443"} else "http"
    url = f"{esquema}://{ip}:{puerto_num}/"
    req = Request(url, headers={"User-Agent": "PAI5-VulnCheck/1.0"}, method="GET")

    resultado = {
        "url": url,
        "estado": None,
        "cabeceras_faltantes": [],
        "observaciones": [],
    }
    cabeceras_seguridad = [
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Content-Security-Policy",
    ]

    try:
        with urlopen(req, timeout=timeout) as resp:
            resultado["estado"] = resp.status
            server = resp.headers.get("Server")
            if server:
                resultado["observaciones"].append(f"Cabecera Server expuesta: {server}")
            for cab in cabeceras_seguridad:
                if not resp.headers.get(cab):
                    resultado["cabeceras_faltantes"].append(cab)
    except URLError as exc:
        resultado["observaciones"].append(f"Error de conexión HTTP: {exc.reason}")
    except Exception as exc:
        resultado["observaciones"].append(f"Error inesperado en HTTP: {exc}")

    return resultado


def detectar_pistas_vulnerabilidad(producto: str, version: str, info_http: dict | None) -> list[dict]:
    pistas = []
    for regla in REGLAS_REFERENCIA:
        if regla["match_fn"](producto, version):
            pistas.append(
                {
                    "titulo": regla["titulo"],
                    "severidad": regla["severidad"],
                    "detalle": regla["referencia"],
                }
            )

    if info_http and info_http.get("cabeceras_faltantes"):
        faltantes = ", ".join(info_http["cabeceras_faltantes"])
        pistas.append(
            {
                "titulo": "Ausencia de cabeceras HTTP de seguridad en respuesta raíz",
                "severidad": "Baja / Informativa",
                "detalle": f"No presentes en {info_http['url']}: {faltantes}",
            }
        )

    return pistas


def parsear_nmap_xml(ruta_xml: Path, comprobar_vuln: bool = False) -> list[dict]:
    tree = ET.parse(ruta_xml)
    root = tree.getroot()
    hallazgos = []

    for host in root.findall("host"):
        estado = host.find("status")
        if estado is not None and estado.get("state") != "up":
            continue

        ip_elem = host.find("address[@addrtype='ipv4']")
        if ip_elem is None:
            ip_elem = host.find("address")
        ip = ip_elem.get("addr") if ip_elem is not None else "desconocida"

        hostname_elem = host.find("./hostnames/hostname")
        hostname = hostname_elem.get("name") if hostname_elem is not None else "sin-dns"

        for puerto in host.findall("./ports/port"):
            state_elem = puerto.find("state")
            if state_elem is None or state_elem.get("state") != "open":
                continue

            proto = puerto.get("protocol", "tcp")
            portid = puerto.get("portid", "?")
            puerto_fmt = f"{portid}/{proto}"
            servicio_elem = puerto.find("service")

            servicio = servicio_elem.get("name", "desconocido") if servicio_elem is not None else "desconocido"
            producto = servicio_elem.get("product", "") if servicio_elem is not None else ""
            version = servicio_elem.get("version", "") if servicio_elem is not None else ""
            info_extra = servicio_elem.get("extrainfo", "") if servicio_elem is not None else ""

            version_completa = " ".join(parte for parte in [producto, version, info_extra] if parte).strip()
            es_web = es_servicio_web(puerto_fmt, servicio)
            info_http = (
                analizar_http_basico(ip, portid, servicio) if (comprobar_vuln and es_web) else None
            )
            pistas = (
                detectar_pistas_vulnerabilidad(producto, version, info_http) if comprobar_vuln else []
            )

            hallazgos.append(
                {
                    "ip": ip,
                    "hostname": hostname,
                    "puerto": puerto_fmt,
                    "servicio": servicio,
                    "version": version_completa if version_completa else "no detallada",
                    "es_web": es_web,
                    "http": info_http,
                    "pistas_vulnerabilidad": pistas,
                }
            )

    return hallazgos


def generar_resumen(hallazgos: list[dict], origen: Path) -> str:
    fecha = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lineas = [
        "=== RESUMEN DE RECONOCIMIENTO Y ANÁLISIS PRELIMINAR ===",
        f"Fecha de procesamiento: {fecha}",
        f"Archivo de origen: {origen.name}",
        f"Puertos abiertos detectados: {len(hallazgos)}",
        "-" * 60,
    ]

    if not hallazgos:
        lineas.append("No se encontraron puertos abiertos en el archivo XML.")
    else:
        for h in hallazgos:
            etiqueta_web = " [WEB]" if h["es_web"] else ""
            lineas.append(
                f"[{h['ip']} ({h['hostname']})] {h['puerto']:<10} | {h['servicio']:<12} | {h['version']}{etiqueta_web}"
            )
            for pista in h["pistas_vulnerabilidad"]:
                lineas.append(f"    [!] ({pista['severidad']}) {pista['titulo']} -> {pista['detalle']}")

    return "\n".join(lineas) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Resume puertos/servicios de Nmap y añade pistas preliminares de vulnerabilidad."
    )
    parser.add_argument("-i", "--input", required=True, help="Ruta al archivo XML de Nmap (-oX)")
    parser.add_argument("-o", "--output", default="resumen_reconocimiento.txt", help="Archivo de salida TXT")
    parser.add_argument("--json", dest="json_output", help="Ruta opcional para exportar hallazgos en JSON")
    parser.add_argument(
        "--check-vulns",
        action="store_true",
        help="Aplica reglas de referencia y comprobación HTTP básica sobre el objetivo del lab",
    )
    args = parser.parse_args()

    ruta_xml = Path(args.input)
    if not ruta_xml.is_file():
        print(f"[-] No se encontró el archivo XML: {ruta_xml}")
        sys.exit(1)

    try:
        hallazgos = parsear_nmap_xml(ruta_xml, comprobar_vuln=args.check_vulns)
        resumen = generar_resumen(hallazgos, ruta_xml)
        print(resumen)

        ruta_salida = Path(args.output)
        ruta_salida.write_text(resumen, encoding="utf-8")
        print(f"[+] Resumen guardado en: {ruta_salida.resolve()}")

        if args.json_output:
            ruta_json = Path(args.json_output)
            ruta_json.write_text(
                json.dumps(hallazgos, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
            print(f"[+] JSON guardado en: {ruta_json.resolve()}")
    except ET.ParseError as exc:
        print(f"[-] Error al leer el XML: {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()
