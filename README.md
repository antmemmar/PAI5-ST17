# PAI5-ST17

Para generar el XML con Nmap en la máquina atacante:
  - nmap -sS -sV -oX escaneo_objetivo.xml <IP_OBJETIVO>
  
Ejecutamos el script para obtener el listado limpio y guardarlo como evidencia:
  - python3 resumen_nmap.py -i escaneo_objetivo.xml -o evidencias_recon.txt
