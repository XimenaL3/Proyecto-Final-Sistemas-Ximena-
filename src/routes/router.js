const router = require('express').Router();
const pages = {
  '/': ['login', 'Inicio de sesión'],
  '/menu': ['menu', 'Menú principal'],
  '/administracion': ['modulo', 'Administración'],
  '/administracion/menores': [
    'listado-menores',
    'Listado de menores'
],
  '/recepcion': ['modulo', 'Recepción'],
  '/enfermeria': ['modulo', 'Enfermería'],
  '/cuartos': ['modulo', 'Cuartos'],
  '/administracion/menores/nuevo': ['menores', 'Registro de menores'],
  '/administracion/tutores/nuevo': ['tutores', 'Registro de tutores']
};
for (const [url, [view, titulo]] of Object.entries(pages)) {
  router.get(url, (req, res) => res.render(view, { titulo }));
}
module.exports = router;
