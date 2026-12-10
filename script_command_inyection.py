import argparse
from datetime import datetime
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen


def enviar_exec(base_url: str, cookie: str, valor_ip: str, metodo: str = "POST", timeout: float = 5.0) -> str:
    datos_form = urlencode({"ip": valor_ip, "Submit": "Submit"}).encode("utf-8")
    metodo = metodo.upper()

    if metodo == "GET":
        url = f"{base_url.rstrip('/')}/?{datos_form.decode('utf-8')}"
        req = Request(
            url,
            headers={
                "Cookie": cookie,
                "User-Agent": "PAI5-ExecCheck/1.0",
            },
            method="GET",
        )
    else:
        req = Request(
            base_url,
            data=datos_form,
            headers={
                "Cookie": cookie,
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "PAI5-ExecCheck/1.0",
            },
            method="POST",
        )

    with urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def main() -> None:
    parser = argparse.ArgumentParser(description="Ejecuta comprobaciones controladas en DVWA Command Injection.")
    parser.add_argument("--url", default="http://172.18.0.3/vulnerabilities/exec/", help="URL del módulo exec")
    parser.add_argument("--cookie", required=True, help="Cookies, ej: 'PHPSESSID=...; security=low'")
    parser.add_argument("--entradas", required=True, help="Archivo con entradas para el campo ip (una por línea)")
    parser.add_argument("--metodo", default="POST", choices=["POST", "GET"], help="Método HTTP del formulario")
    parser.add_argument("--log", default="/root/lab/evidencia_exec_py.log", help="Archivo de evidencias")
    args = parser.parse_args()

    casos = [
        linea.rstrip("\r\n")
        for linea in Path(args.entradas).read_text(encoding="utf-8").splitlines()
        if linea.strip()
    ]
    log_path = Path(args.log)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    with log_path.open("a", encoding="utf-8") as log_file:
        log_file.write(f"=== Prueba Command Injection ({datetime.now().strftime('%Y-%m-%d %H:%M:%S')}) | {args.metodo} ===\n")
        for idx, entrada in enumerate(casos, start=1):
            html = enviar_exec(args.url, args.cookie, entrada, metodo=args.metodo)
            bloques_pre = html.count("<pre>")
            resumen = f"[{idx}] ip={entrada!r} | bloques_pre={bloques_pre} | longitud_html={len(html)}\n"
            print(resumen.strip())
            log_file.write(resumen)
            log_file.write(html + "\n" + ("-" * 60) + "\n")


if __name__ == "__main__":
    main()
