const pool = require('./src/config/database');

async function probarConexion() {
    try {
        const [filas] = await pool.query(
            'SELECT DATABASE() AS baseDatos, VERSION() AS versionMySQL'
        );

        console.log('¡Conexión exitosa con MySQL!');
        console.log('Base de datos:', filas[0].baseDatos);
        console.log('Versión:', filas[0].versionMySQL);
    } catch (error) {
        console.error('No se pudo conectar con MySQL.');
        console.error('Código del error:', error.code || 'DESCONOCIDO');
        console.error('Mensaje:', error.message);
    } finally {
        await pool.end();
    }
}

probarConexion();