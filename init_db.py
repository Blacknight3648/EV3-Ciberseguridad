import sqlite3
from werkzeug.security import generate_password_hash


def crear_base_de_datos():
    conexion = sqlite3.connect('vulnerable.db')
    cursor = conexion.cursor()

    # --- CÓDIGO LEGACY (Inseguro: borraba la tabla y guardaba contraseñas en texto plano) ---
    # cursor.execute('DROP TABLE IF EXISTS usuarios')
    # cursor.execute('''
    #     CREATE TABLE usuarios (
    #         id INTEGER PRIMARY KEY AUTOINCREMENT,
    #         username TEXT NOT NULL,
    #         password TEXT NOT NULL,
    #         rol TEXT NOT NULL,
    #         bio TEXT
    #     )
    # ''')
    # usuarios = [
    #     ('admin', 'admin123', 'admin', 'Cuenta de administrador del sistema.'),
    #     ('alumno', '12345', 'user', 'Soy un estudiante aprendiendo hacking.')
    # ]
    # cursor.executemany('INSERT INTO usuarios (username, password, rol, bio) VALUES (?, ?, ?, ?)', usuarios)

    # --- CÓDIGO MITIGADO ---
    # Evita destruir datos existentes en producción si la tabla ya existe
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            rol TEXT NOT NULL,
            bio TEXT
        )
    ''')

    # Inserta usuarios iniciales solo si la tabla está vacía, con contraseñas hasheadas
    cursor.execute('SELECT COUNT(*) FROM usuarios')
    if cursor.fetchone()[0] == 0:
        usuarios = [
            ('admin', generate_password_hash('Admin1247584@'), 'admin', 'Cuenta de administrador del sistema.'),
            ('alumno', generate_password_hash('Alumno1247584@'), 'user', 'Soy un estudiante aprendiendo hacking.')
        ]
        cursor.executemany(
            'INSERT INTO usuarios (username, password, rol, bio) VALUES (?, ?, ?, ?)',
            usuarios
        )

    conexion.commit()
    conexion.close()
    print("Base de datos inicializada con sistema de roles y contraseñas hasheadas.")


if __name__ == "__main__":
    crear_base_de_datos()
