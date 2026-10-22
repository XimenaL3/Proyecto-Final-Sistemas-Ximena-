
const express = require('express');
const path = require('path');

const app = express();

// Configuración de las vistas EJS
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// Archivos públicos: CSS, JavaScript e imágenes
app.use(express.static(path.join(__dirname, 'public')));

// Lectura de formularios
app.use(express.urlencoded({ extended: true }));

// Rutas del sistema
app.use('/', require('./routes/router'));

// Página no encontrada
app.use((req, res) => {
    res.status(404).send('Página no encontrada');
});

// Inicio del servidor
app.listen(3000, () => {
    console.log('Guardería Conejitos: http://localhost:3000');
});
