import os
import sys
import unittest

# Agregamos la raíz del proyecto al path para importar app e init_db
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app import app, db_query, validar_usuario, validar_password
from init_db import crear_base_de_datos


class TestSeguridadApp(unittest.TestCase):
    """Pruebas unitarias de mitigación de vulnerabilidades."""

    @classmethod
    def setUpClass(cls):
        # Regenera la base de datos de prueba con los hashes definidos en init_db.py
        if os.path.exists("vulnerable.db"):
            os.remove("vulnerable.db")
        crear_base_de_datos()

    def setUp(self):
        # Cliente de pruebas de Flask sin levantar servidor real
        self.client = app.test_client()

    def test_login_valido_politica_segura(self):
        """Verifica que un usuario válido con contraseña conforme a la política pueda iniciar sesión."""
        resp = self.client.post(
            "/login",
            data={"username": "admin", "password": "Admin1247584@"},
            follow_redirects=False,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/dashboard", resp.headers.get("Location", ""))

    def test_rechazo_credencial_debil_init_db(self):
        """Las credenciales débiles de init_db.py (<12 caracteres) deben ser rechazadas por la política."""
        resp = self.client.post(
            "/login",
            data={"username": "admin", "password": "admin123"},
        )
        self.assertEqual(resp.status_code, 401)

    def test_bloqueo_sql_injection(self):
        """Bloquea payloads clásicos de SQL Injection en el formulario de login."""
        resp = self.client.post(
            "/login",
            data={"username": "' OR '1'='1", "password": "' OR '1'='1"},
        )
        self.assertEqual(resp.status_code, 401)

    def test_rechazo_entrada_xss_en_login(self):
        """Rechaza etiquetas XSS en el campo usuario gracias a la lista blanca."""
        resp = self.client.post(
            "/login",
            data={"username": "<script>alert(1)</script>", "password": "ClaveSegura12!"},
        )
        self.assertEqual(resp.status_code, 401)

    def test_validadores_unitarios(self):
        """Comprueba directamente las funciones de lista blanca y complejidad de contraseña."""
        self.assertTrue(validar_usuario("alumno_01"))
        self.assertFalse(validar_usuario("admin'; DROP TABLE usuarios;--"))
        self.assertTrue(validar_password("Password123!"))
        self.assertFalse(validar_password("corta1!"))

    def test_bloqueo_csrf_sin_token(self):
        """Rechaza peticiones POST a /update_bio sin token CSRF válido (403)."""
        self.client.post(
            "/login",
            data={"username": "admin", "password": "Admin1247584@"},
        )
        resp = self.client.post(
            "/update_bio",
            data={"nueva_bio": "ESTA CUENTA FUE HACKEADA"},
        )
        self.assertEqual(resp.status_code, 403)

    def test_escape_xss_en_dashboard_con_csrf_valido(self):
        """Verifica que la biografía con payload XSS sea escapada al renderizarse en /dashboard."""
        self.client.post(
            "/login",
            data={"username": "admin", "password": "Admin1247584@"},
        )
        with self.client.session_transaction() as sess:
            token = sess["csrf_token"]

        resp = self.client.post(
            "/update_bio",
            data={"nueva_bio": "<script>alert(1)</script>", "csrf_token": token},
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)


if __name__ == "__main__":
    unittest.main()
