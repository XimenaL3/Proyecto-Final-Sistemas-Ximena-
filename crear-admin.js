
require('dotenv').config();

const bcrypt = require('bcrypt');
const pool = require('./src/config/database');

async function crearAdministrador() {
    try {
        const nombreUsuario = 'admin';

        // Comprobar si el usuario ya existe
        const [usuarios] = await pool.execute(
            'SELECT idUsuario FROM Usuarios WHERE nombreUsuario = ?',
            [nombreUsuario]
        );

        if (usuarios.length > 0) {
            console.log('El usuario administrador ya existe.');
            return;
        }

        // Buscar el rol de administrador
        const [roles] = await pool.execute(
            'SELECT idRol FROM Roles WHERE nombreRol = ? AND activo = TRUE',
            ['Administrador']
        );

        if (roles.length === 0) {
            console.log('No se encontró el rol Administrador.');
            return;
        }

        // Obtener la contraseña desde .env
        const contrasena = process.env.ADMIN_PASSWORD;

        if (!contrasena || contrasena.length < 12) {
            console.log(
                'Agrega ADMIN_PASSWORD a .env con al menos 12 caracteres.'
            );
            return;
        }

        // Generar el hash seguro de la contraseña
        const contrasenaHash = await bcrypt.hash(contrasena, 12);

        // Registrar al administrador
        await pool.execute(
            'INSERT INTO Usuarios (idRol, nombreCompleto, nombreUsuario, contrasenaHash, correo) VALUES (?, ?, ?, ?, ?)',
            [
                roles[0].idRol,
                'Administrador del sistema',
                nombreUsuario,
                contrasenaHash,
                null
            ]
        );

        console.log('Administrador creado correctamente.');
        console.log('Usuario: admin');
        console.log('La contraseña se guardó mediante bcrypt.');

    } catch (error) {
        console.error('Error al crear el administrador:', error.message);

    } finally {
        await pool.end();
    }
}

crearAdministrador();
