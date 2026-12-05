require('dotenv').config();

const express = require('express');
const path = require('path');
const session = require('express-session');

const app = express();

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(express.static(path.join(__dirname, 'public')));
app.use(express.urlencoded({ extended: true }));

// Configuración de sesiones
if (!process.env.SESSION_SECRET) {
    console.error('Falta SESSION_SECRET en el archivo .env');
    process.exit(1);
}

app.use(session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        sameSite: 'lax',
        secure: false,
        maxAge: 1000 * 60 * 60
    }
}));

// Compartir la sesión con las vistas EJS
app.use((req, res, next) => {
    res.locals.usuarioSesion = req.session.usuario || null;
    next();
});

// Rutas
app.use('/', require('./routes/router'));

// Página no encontrada
app.use((req, res) => {
    res.status(404).send('Página no encontrada');
});

const PUERTO = process.env.PORT || 3000;

app.listen(PUERTO, () => {
    console.log(`Guardería Conejitos: http://localhost:${PUERTO}`);
});