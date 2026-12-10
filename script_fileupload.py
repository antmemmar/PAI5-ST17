import argparse
from datetime import datetime
from pathlib import Path
from urllib.request import Request, urlopen
import uuid


def construir_multipart(campos: dict[str, str], nombre_campo_archivo: str, ruta_archivo: Path) -> tuple[bytes, str]:
    boundary = f"----LabBoundary{uuid.uuid4().hex}"
    cuerpo = bytearray()

    for clave, valor in campos.items():
        cuerpo.extend(f"--{boundary}\r\n".encode("utf-8"))
        cuerpo.extend(f'Content-Disposition: form-data; name="{clave}"\r\n\r\n'.encode("utf-8"))
        cuerpo.extend(f"{valor}\r\n".encode("utf-8"))

    contenido_archivo = ruta_archivo.read_bytes()
    cuerpo.extend(f"--{boundary}\r\n".encode("utf-8"))
    cuerpo.extend(
        f'Content-Disposition: form-data; name="{nombre_campo_archivo}"; filename="{ruta_archivo.name}"\r\n'.encode("utf-8")
    )
    cuerpo.extend(b"Content-Type: application/octet-stream\r\n\r\n")
    cuerpo.extend(contenido_archivo)
    cuerpo.extend(b"\r\n")
    cuerpo.extend(f"--{boundary}--\r\n".encode("utf-8"))

    return bytes(cuerpo), f"multipart/form-data; boundary={boundary}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Replica la subida de archivo de prueba en DVWA File Upload.")
    parser.add_argument("--url", default="http://172.18.0.3/vulnerabilities/upload/", help="URL del módulo File Upload")
    parser.add_argument("--cookie", required=True, help="Cookies, ej: 'PHPSESSID=...; security=low'")
    parser.add_argument("--file", required=True, help="Ruta del archivo a enviar")
    parser.add_argument("--max-size", default="100000", help="Valor de MAX_FILE_SIZE")
    parser.add_argument("--log", default="/root/lab/evidencia_upload_py.log", help="Archivo de salida de evidencias")
    args = parser.parse_args()

    ruta_archivo = Path(args.file)
    datos, content_type = construir_multipart(
        campos={"MAX_FILE_SIZE": args.max_size, "Upload": "Upload"},
        nombre_campo_archivo="uploaded",
        ruta_archivo=ruta_archivo,
    )

    req = Request(
        args.url,
        data=datos,
        headers={
            "Cookie": args.cookie,
            "Content-Type": content_type,
            "User-Agent": "PAI5-UploadCheck/1.0",
        },
        method="POST",
    )

    with urlopen(req, timeout=5.0) as resp:
        cuerpo_resp = resp.read().decode("utf-8", errors="replace")
        cabeceras = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
        salida = (
            f"=== Prueba Upload ({datetime.now().strftime('%Y-%m-%d %H:%M:%S')}) | archivo={ruta_archivo.name} ===\n"
            f"HTTP {resp.status} {resp.reason}\n"
            f"{cabeceras}\n\n"
            f"{cuerpo_resp}\n"
        )

    log_path = Path(args.log)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as f:
        f.write(salida)

    print(f"Completado con estado HTTP {resp.status}. Evidencia guardada en {log_path}")


if __name__ == "__main__":
    main()
