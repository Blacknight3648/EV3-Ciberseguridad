pipeline {
    agent any

    environment {
        APP_IMAGE = 'app-segura-eva3'
        APP_CONTAINER = 'app-segura-prod'
    }

    stages {
        stage('Checkout SCM') {
            steps {
                echo '=== Descargando codigo fuente desde GitHub ==='
                checkout scm
            }
        }

        stage('Dependency Check') {
            steps {
                echo '=== Verificacion e instalacion de dependencias fijadas ==='
                sh '''
                    python3 -m venv venv
                    . venv/bin/activate
                    pip install --upgrade pip
                    pip install -r requirements.txt
                '''
            }
        }

        stage('Unit & Security Tests') {
            steps {
                echo '=== Ejecucion de pruebas unitarias de mitigacion ==='
                sh '''
                    . venv/bin/activate
                    python3 -m unittest discover -s test -p "test_*.py" -v
                '''
            }
        }

        stage('Build Image') {
            steps {
                echo '=== Compilando imagen Docker de produccion ==='
                sh "docker build -t ${APP_IMAGE}:${BUILD_NUMBER} -t ${APP_IMAGE}:latest ."
            }
        }

        stage('Deploy to Staging') {
            steps {
                echo '=== Desplegando contenedor para pruebas dinamicas ==='
                sh """
                    docker stop ${APP_CONTAINER} || true
                    docker rm ${APP_CONTAINER} || true
                    docker run -d --name ${APP_CONTAINER} -p 5000:5000 ${APP_IMAGE}:latest
                """
            }
        }

        stage('Automated Security Scan (OWASP ZAP)') {
            steps {
                echo '=== Ejecutando escaneo dinamico DAST con OWASP ZAP ==='
                sh '''
                    mkdir -p reportes
                    docker rm -f zap-scan || true
                    docker volume create zap_wrk || true
                    docker run -u 0 --name zap-scan --network host \
                      -v zap_wrk:/zap/wrk \
                      zaproxy/zap-stable zap-baseline.py \
                      -t http://localhost:5000 \
                      -r zap_reporte_seguridad.html \
                      -J zap_reporte.json \
                      -I || true
                    docker cp zap-scan:/zap/wrk/zap_reporte_seguridad.html reportes/zap_reporte_seguridad.html || true
                    docker cp zap-scan:/zap/wrk/zap_reporte.json reportes/zap_reporte.json || true
                    docker rm -f zap-scan || true
                    python3 scripts/generar_reporte_zap.py || true
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'reportes/*.html', allowEmptyArchive: true
            echo '=== Pipeline finalizado: artefactos y reportes archivados ==='
        }
    }
}
