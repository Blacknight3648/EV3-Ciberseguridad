from flask import Flask, request, render_template_string, redirect, make_response
from werkzeug.security import check_password_hash
import sqlite3
import re

app = Flask(__name__)

def validar_usuario(usuario):
    """Lista blanca: caracteres alfanuméricos y guion bajo únicamente (3 a 20 caracteres)."""
    patron = r'^[a-zA-Z0-9_]{3,20}$'
    return bool(re.match(patron, usuario))

def validar_password(password):
    """Estándar de contraseña: mínimo 12 caracteres, al menos 1 mayúscula, 1 minúscula y 1 carácter especial."""
    if len(password) < 12:
        return False
    if not re.search(r'[A-Z]', password):
        return False
    if not re.search(r'[a-z]', password):
        return False
    if not re.search(r'[^a-zA-Z0-9\s]', password):
        return False
    return True

# def db_query(query):
#     """Función auxiliar para ejecutar queries (Vulnerable por diseño)"""
#     conn = sqlite3.connect('vulnerable.db')
#     conn.row_factory = sqlite3.Row
#     cursor = conn.cursor()
#     # Aquí ocurre el SQLi: ejecutamos la string tal cual viene
#     cursor.execute(query)
#     result = cursor.fetchall()
#     conn.commit()
#     conn.close()
#     return result

def db_query(query, params=()):
    """Función auxiliar para ejecutar queries parametrizadas (Mitigación SQLi)."""
    conn = sqlite3.connect('vulnerable.db')
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute(query, params)
    result = cursor.fetchall()
    conn.commit()
    conn.close()
    return result

# --- LOGIN (Mitigado contra SQL Injection) ---
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        user = (request.form.get('username') or '').strip()
        pw = (request.form.get('password') or '').strip()

        if not validar_usuario(user) or not validar_password(pw):
            return "<h3>Acceso denegado</h3><a href='/login'>Volver</a>", 401

        # El SQLi clásico: saltarse el password con ' OR '1'='1
        #query = f"SELECT * FROM usuarios WHERE username = '{user}' AND password = '{pw}'"
        #usuarios = db_query(query)

        # Legacy sin hash (comparación en texto plano):
        # query = "SELECT * FROM usuarios WHERE username = ? AND password = ?"
        # usuarios = db_query(query, (user, pw))
        # if usuarios:

        query = "SELECT * FROM usuarios WHERE username = ?"
        usuarios = db_query(query, (user,))

        if usuarios and check_password_hash(usuarios[0]['password'], pw):
            usuario = usuarios[0]
            resp = make_response(redirect('/dashboard'))
            # Vulnerable: Cookie de sesión en texto plano y sin flags de seguridad
            resp.set_cookie('user_session', usuario['username'])
            return resp
        return "<h3>Acceso denegado</h3><a href='/login'>Volver</a>", 401

    return '''
        <h2>Login del Sistema Académico</h2>
        <form method="post">
            Usuario: <input type="text" name="username"><br>
            Password: <input type="password" name="password"><br>
            <input type="submit" value="Ingresar">
        </form>
    '''

# --- DASHBOARD (Vulnerable a XSS y CSRF) ---
@app.route('/dashboard')
def dashboard():
    username = request.cookies.get('user_session')
    if not username:
        return redirect('/login')

    # Buscamos los datos del usuario logueado
    # datos = db_query(f"SELECT * FROM usuarios WHERE username = '{username}'")[0]
    datos_lista = db_query("SELECT * FROM usuarios WHERE username = ?", (username,))
    if not datos_lista:
        return redirect('/login')
    datos = datos_lista[0]

    # Vulnerabilidad XSS: render_template_string no escapa variables puestas con f-strings
    html = f"""
    <h1>Panel de {datos['username']}</h1>
    <p><b>Rol:</b> {datos['rol']}</p>
    <p><b>Biografía:</b> {datos['bio']}</p>
    <hr>
    <h3>Actualizar Biografía (Objetivo CSRF)</h3>
    <form action="/update_bio" method="POST">
        <input type="text" name="nueva_bio" placeholder="Escribe algo...">
        <input type="submit" value="Guardar Cambios">
    </form>
    <br><a href="/logout">Cerrar Sesión</a>
    """
    return render_template_string(html)

@app.route('/update_bio', methods=['POST'])
def update_bio():
    username = request.cookies.get('user_session')
    if username:
        nueva_bio = (request.form.get('nueva_bio') or '').strip()
        # Vulnerable a CSRF: No hay token de validación
        # db_query(f"UPDATE usuarios SET bio = '{nueva_bio}' WHERE username = '{username}'")
        db_query("UPDATE usuarios SET bio = ? WHERE username = ?", (nueva_bio, username))
    return redirect('/dashboard')

@app.route('/logout')
def logout():
    resp = make_response(redirect('/login'))
    resp.set_cookie('user_session', '', expires=0)
    return resp

@app.route('/')
def home():
    return redirect('/login')

if __name__ == '__main__':
    # Ejecución en modo producción accesible desde Docker
    # app.run(debug=True, port=5000)
    app.run(host='0.0.0.0', port=5000, debug=False)
