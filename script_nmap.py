import argparse
from datetime import datetime
from pathlib import Path
import sys
import xml.etree.ElementTree as ET


def parsear_nmap_xml(ruta_xml: Path) -> list[dict]:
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

        for puerto in host.findall("./ports/port"):
            state_elem = puerto.find("state")
            if state_elem is None or state_elem.get("state") != "open":
                continue

            proto = puerto.get("protocol", "tcp")
            portid = puerto.get("portid", "?")
            servicio_elem = puerto.find("service")

            servicio = servicio_elem.get("name", "desconocido") if servicio_elem is not None else "desconocido"
            producto = servicio_elem.get("product", "") if servicio_elem is not None else ""
            version = servicio_elem.get("version", "") if servicio_elem is not None else ""
            info_extra = servicio_elem.get("extrainfo", "") if servicio_elem is not None else ""

            version_completa = " ".join(parte for parte in [producto, version, info_extra] if parte).strip()
            hallazgos.append({
                "ip": ip,
                "puerto": f"{portid}/{proto}",
                "servicio": servicio,
                "version": version_completa if version_completa else "no detallada",
            })

    return hallazgos


def generar_resumen(hallazgos: list[dict], origen: Path) -> str:
    fecha = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lineas = [
        "=== RESUMEN DE RECONOCIMIENTO (NMAP) ===",
        f"Fecha de procesamiento: {fecha}",
        f"Archivo de origen: {origen.name}",
        f"Puertos abiertos detectados: {len(hallazgos)}",
        "-" * 45,
    ]

    if not hallazgos:
        lineas.append("No se encontraron puertos abiertos en el archivo XML.")
    else:
        for h in hallazgos:
            lineas.append(f"[{h['ip']}] {h['puerto']:<10} | {h['servicio']:<14} | {h['version']}")

    return "\n".join(lineas) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Resume puertos abiertos y servicios desde un XML de Nmap.")
    parser.add_argument("-i", "--input", required=True, help="Ruta al archivo XML generado por Nmap (-oX)")
    parser.add_argument("-o", "--output", default="resumen_reconocimiento.txt", help="Archivo de salida del resumen")
    args = parser.parse_args()

    ruta_xml = Path(args.input)
    if not ruta_xml.is_file():
        print(f"[-] No se encontró el archivo XML: {ruta_xml}")
        sys.exit(1)

    try:
        hallazgos = parsear_nmap_xml(ruta_xml)
        resumen = generar_resumen(hallazgos, ruta_xml)
        print(resumen)

        ruta_salida = Path(args.output)
        ruta_salida.write_text(resumen, encoding="utf-8")
        print(f"[+] Resumen guardado en: {ruta_salida.resolve()}")
    except ET.ParseError as exc:
        print(f"[-] Error al leer el XML: {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()
