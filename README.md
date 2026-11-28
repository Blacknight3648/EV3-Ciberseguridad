# EV3 - Ecosistema DevSecOps y Codificación Segura

Proyecto académico orientado a la mitigación de vulnerabilidades web, automatización de pruebas de seguridad en CI/CD y observabilidad en tiempo real.

## Estructura del Proyecto

```text
EV3-Ciberseguridad/
├── .github/dependabot.yml         # Monitoreo automático de dependencias pip
├── app.py                         # Aplicación Flask con mitigaciones de seguridad
├── init_db.py                     # Inicialización de base de datos SQLite (vulnerable.db)
├── requirements.txt               # Dependencias fijadas con versiones inmutables
├── Dockerfile                     # Imagen de producción de la aplicación Flask
├── docker-compose.yml             # Despliegue local de la aplicación
├── Jenkinsfile                    # Pipeline CI/CD declarativo con OWASP ZAP
├── scripts/
│   └── generar_reporte_zap.py     # Generador de resumen HTML en español desde ZAP JSON
└── test/
    └── test_seguridad.py          # Pruebas unitarias de mitigación (unittest)
```

## Mitigaciones Implementadas (`app.py`)

* **SQL Injection (CWE-89):** Reemplazo de consultas concatenadas por consultas parametrizadas (`db_query(query, params=())` con marcadores `?`).
* **Validación de Entradas (Lista Blanca):** Validación estricta de nombre de usuario (`^[a-zA-Z0-9_]{3,20}$`) y limpieza de espacios con `.strip()`.
* **Política de Contraseñas:** Mínimo 12 caracteres, incluyendo al menos 1 mayúscula, 1 minúscula y 1 carácter especial.
* **Despliegue Seguro en Contenedor:** Servidor Flask configurado en `host='0.0.0.0'`, `port=5000` y `debug=False`.

## Ejecución Local (Entorno Virtual)

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 init_db.py
python3 app.py
```

La aplicación quedará disponible en `http://localhost:5000`.

## Ejecución con Docker Compose

```bash
docker compose up -d --build
```

## Pruebas Unitarias de Seguridad

```bash
python3 -m unittest discover -s test -p "test_*.py" -v
```

## Pipeline CI/CD y Seguridad Dinámica (Jenkins + OWASP ZAP)

El archivo `Jenkinsfile` automatiza las siguientes etapas:
1. **Checkout SCM:** Descarga del código desde GitHub.
2. **Dependency Check:** Creación de `venv` e instalación de `requirements.txt`.
3. **Unit & Security Tests:** Ejecución de `test/test_seguridad.py`.
4. **Build Image:** Construcción de la imagen Docker `app-segura-eva3`.
5. **Deploy to Staging:** Despliegue del contenedor `app-segura-prod` en el puerto `5000`.
6. **Automated Security Scan (OWASP ZAP):** Escaneo DAST con `zaproxy/zap-stable` (`zap-baseline.py`) y generación de los reportes archivados en **Build Artifacts**:
   * `reportes/zap_reporte_seguridad.html` (reporte oficial de OWASP ZAP)
   * `reportes/zap_reporte_espanol.html` (resumen en español generado por `scripts/generar_reporte_zap.py`)

## Observabilidad (Prometheus, Node Exporter y Grafana)

Desde la carpeta `laboratorio-monitoreo/`:

```bash
docker compose up -d
```

* **Prometheus:** `http://localhost:9090` (sondeo cada `5s` hacia `node-exporter:9100`).
* **Grafana:** `http://localhost:3000` (usuario `admin` / contraseña `admin`), conectado a `http://prometheus:9090` con el dashboard oficial **1860** (*Node Exporter Full*).
