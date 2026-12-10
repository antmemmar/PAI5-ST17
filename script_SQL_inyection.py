import argparse
from datetime import datetime
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen


def consultar_sqli(base_url: str, cookie: str, valor_id: str, timeout: float = 4.0) -> str:
    query = urlencode({"id": valor_id, "Submit": "Submit"})
    url = f"{base_url.rstrip('/')}/?{query}"
    req = Request(
        url,
        headers={
            "Cookie": cookie,
            "User-Agent": "PAI5-SQLiCheck/1.0",
        },
        method="GET",
    )
    with urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def main() -> None:
    parser = argparse.ArgumentParser(description="Ejecuta entradas de prueba controladas en DVWA SQL Injection.")
    parser.add_argument("--url", default="http://172.18.0.3/vulnerabilities/sqli/", help="URL del módulo SQLi")
    parser.add_argument("--cookie", required=True, help="Cookies, ej: 'PHPSESSID=...; security=low'")
    parser.add_argument("--payloads", required=True, help="Archivo con valores de prueba para id (uno por línea)")
    parser.add_argument("--log", default="/root/lab/evidencia_sqli_py.log", help="Archivo de evidencias")
    args = parser.parse_args()

    entradas = [
        linea.rstrip("\r\n")
        for linea in Path(args.payloads).read_text(encoding="utf-8").splitlines()
        if linea.strip()
    ]
    log_path = Path(args.log)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    with log_path.open("a", encoding="utf-8") as log_file:
        log_file.write(f"=== Prueba SQLi ({datetime.now().strftime('%Y-%m-%d %H:%M:%S')}) ===\n")
        for idx, valor in enumerate(entradas, start=1):
            html = consultar_sqli(args.url, args.cookie, valor)
            coincidencias_pre = html.count("<pre>")
            resumen = f"[{idx}] id={valor!r} | bloques_pre={coincidencias_pre} | longitud_html={len(html)}\n"
            print(resumen.strip())
            log_file.write(resumen)
            log_file.write(html + "\n" + ("-" * 60) + "\n")


if __name__ == "__main__":
    main()
