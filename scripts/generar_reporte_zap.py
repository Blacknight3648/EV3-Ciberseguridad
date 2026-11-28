import html
import json
import os
import re
from datetime import datetime

# Mapeo de niveles de riesgo de ZAP (riskcode) a español y color
RIESGOS = {
    "3": ("Alto", "#dc2626", "#fee2e2"),
    "2": ("Medio", "#d97706", "#fef3c7"),
    "1": ("Bajo", "#2563eb", "#dbeafe"),
    "0": ("Informativo", "#4b5563", "#f3f4f6"),
}

# Traducción rápida de alertas frecuentes en cabeceras HTTP
ALERTAS_ES = {
    "Missing Anti-clickjacking Header": "Falta cabecera Anti-Clickjacking (X-Frame-Options)",
    "X-Content-Type-Options Header Missing": "Falta cabecera X-Content-Type-Options",
    'Server Leaks Version Information via "Server" HTTP Response Header Field': "El servidor expone su versión en la cabecera Server",
    "Content Security Policy (CSP) Header Not Set": "Política de Seguridad de Contenidos (CSP) no configurada",
    "Non-Storable Content": "Contenido no almacenable en caché (Cache-Control)",
    "Permissions Policy Header Not Set": "Cabecera Permissions-Policy no configurada",
    "Authentication Request Identified": "Petición de autenticación identificada",
    "Cross-Origin-Embedder-Policy Header Missing or Invalid": "Cabecera Cross-Origin-Embedder-Policy faltante o inválida",
}


def limpiar_html_zap(texto):
    """Elimina etiquetas HTML simples de las descripciones de ZAP y escapa el texto."""
    limpio = re.sub(r"<[^>]+>", " ", texto or "")
    limpio = re.sub(r"\s+", " ", limpio).strip()
    return html.escape(limpio)


def generar_reporte(ruta_json="reportes/zap_reporte.json", ruta_html="reportes/zap_reporte_espanol.html"):
    if not os.path.exists(ruta_json):
        print(f"No se encontró {ruta_json}; se omite el reporte en español.")
        return

    with open(ruta_json, "r", encoding="utf-8") as f:
        data = json.load(f)

    conteos = {"3": 0, "2": 0, "1": 0, "0": 0}
    filas = []

    for site in data.get("site", []):
        for alerta in site.get("alerts", []):
            code = str(alerta.get("riskcode", "0"))
            if code in conteos:
                conteos[code] += 1

            nombre_orig = alerta.get("name") or alerta.get("alert") or "Alerta sin nombre"
            nombre_es = ALERTAS_ES.get(nombre_orig, nombre_orig)
            etiqueta, color, bg = RIESGOS.get(code, RIESGOS["0"])
            cwe = alerta.get("cweid", "-")
            cantidad = alerta.get("count", len(alerta.get("instances", [])))

            urls = [inst.get("uri", "") for inst in alerta.get("instances", [])[:5]]
            urls_html = "<br>".join(html.escape(u) for u in urls) if urls else "-"

            filas.append(f"""
            <tr>
              <td><span class="badge" style="color:{color};background:{bg};">{etiqueta}</span></td>
              <td><strong>{html.escape(nombre_es)}</strong><br><small class="muted">CWE-{html.escape(str(cwe))}</small></td>
              <td class="center">{html.escape(str(cantidad))}</td>
              <td class="urls">{urls_html}</td>
              <td>{limpiar_html_zap(alerta.get("desc", ""))}</td>
            </tr>""")

    fecha = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total = sum(conteos.values())

    contenido_html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <title>Reporte de Seguridad OWASP ZAP</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #f8fafc; color: #1e293b; margin: 0; padding: 24px; }}
    .container {{ max-width: 1200px; margin: 0 auto; }}
    h1 {{ margin: 0 0 6px; font-size: 24px; }}
    .subtitle {{ color: #64748b; margin-bottom: 20px; font-size: 14px; }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 24px; }}
    .card {{ background: #fff; border-radius: 10px; padding: 16px; box-shadow: 0 1px 3px rgba(0,0,0,.08); border-left: 5px solid #cbd5e1; }}
    .card h2 {{ margin: 0; font-size: 28px; }}
    .card p {{ margin: 4px 0 0; color: #475569; font-size: 13px; font-weight: 600; }}
    table {{ width: 100%; border-collapse: collapse; background: #fff; border-radius: 10px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,.08); }}
    th, td {{ padding: 12px 14px; text-align: left; border-bottom: 1px solid #e2e8f0; vertical-align: top; font-size: 13px; }}
    th {{ background: #0f172a; color: #fff; font-weight: 600; }}
    .badge {{ padding: 4px 10px; border-radius: 999px; font-weight: 700; font-size: 12px; display: inline-block; }}
    .center {{ text-align: center; font-weight: 600; }}
    .muted {{ color: #64748b; }}
    .urls {{ font-family: monospace; font-size: 12px; word-break: break-all; }}
  </style>
</head>
<body>
  <div class="container">
    <h1>Reporte de Seguridad Dinámica (OWASP ZAP)</h1>
    <div class="subtitle">Generado el {fecha} &bull; Total de alertas detectadas: <strong>{total}</strong></div>

    <div class="cards">
      <div class="card" style="border-color:#dc2626"><h2>{conteos['3']}</h2><p>Riesgo Alto</p></div>
      <div class="card" style="border-color:#d97706"><h2>{conteos['2']}</h2><p>Riesgo Medio</p></div>
      <div class="card" style="border-color:#2563eb"><h2>{conteos['1']}</h2><p>Riesgo Bajo</p></div>
      <div class="card" style="border-color:#64748b"><h2>{conteos['0']}</h2><p>Informativo</p></div>
    </div>

    <table>
      <thead>
        <tr>
          <th>Riesgo</th>
          <th>Hallazgo</th>
          <th>Instancias</th>
          <th>URLs afectadas (máx. 5)</th>
          <th>Descripción</th>
        </tr>
      </thead>
      <tbody>
        {''.join(filas) if filas else '<tr><td colspan="5" class="center">Sin alertas registradas.</td></tr>'}
      </tbody>
    </table>
  </div>
</body>
</html>"""

    os.makedirs(os.path.dirname(ruta_html), exist_ok=True)
    with open(ruta_html, "w", encoding="utf-8") as f:
        f.write(contenido_html)
    print(f"Reporte en español generado en {ruta_html}")


if __name__ == "__main__":
    generar_reporte()
