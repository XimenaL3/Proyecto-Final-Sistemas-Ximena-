
const router = require('express').Router();
const bcrypt = require('bcrypt');
const pool = require('../config/database');

// ========================================
// FUNCIONES DE AUTORIZACIÓN
// ========================================

// Comprobar que haya una sesión iniciada
function requiereSesion(req, res, next) {
    if (!req.session.usuario) {
        return res.redirect('/');
    }

    next();
}

// Comprobar que el usuario tenga el rol permitido
function requiereRol(...rolesPermitidos) {
    return (req, res, next) => {
        if (!req.session.usuario) {
            return res.redirect('/');
        }

        if (!rolesPermitidos.includes(req.session.usuario.rol)) {
            return res.status(403).send(
                'No tienes permiso para acceder a esta sección.'
            );
        }

        next();
    };
}

// Enviar a cada usuario a su panel
function obtenerRutaPorRol(rol) {
    const rutas = {
        Administrador: '/menu',
        Recepcion: '/panel/recepcion',
        Enfermeria: '/panel/enfermeria',
        ResponsableCuartos: '/panel/cuartos'
    };

    return rutas[rol] || '/';
}

// ========================================
// INICIO DE SESIÓN
// ========================================

router.get('/', (req, res) => {
    if (req.session.usuario) {
        return res.redirect(
            obtenerRutaPorRol(req.session.usuario.rol)
        );
    }

    res.render('login', { titulo: 'Inicio de sesión' });
});

router.post('/login', async (req, res) => {
    const nombreUsuario = (req.body.usuario || '').trim();
    const contrasena = req.body.contrasena || '';

    if (!nombreUsuario || !contrasena) {
        return res.status(400).send(
            'Debes escribir tu usuario y contraseña.'
        );
    }

    try {
        // Buscar usuario y rol en la base de datos
        const [usuarios] = await pool.execute(
            `SELECT
                u.idUsuario,
                u.idRol,
                u.nombreCompleto,
                u.nombreUsuario,
                u.contrasenaHash,
                u.activo,
                r.nombreRol
            FROM Usuarios u
            INNER JOIN Roles r ON r.idRol = u.idRol
            WHERE u.nombreUsuario = ?
              AND r.activo = 1
            LIMIT 1`,
            [nombreUsuario]
        );

        if (usuarios.length === 0) {
            return res.status(401).send(
                'Usuario o contraseña incorrectos.'
            );
        }

        const usuario = usuarios[0];

        if (Number(usuario.activo) !== 1) {
            return res.status(403).send(
                'Esta cuenta está desactivada. Contacta al administrador.'
            );
        }

        // Comparar la contraseña con el hash almacenado
        const contrasenaValida = await bcrypt.compare(
            contrasena,
            usuario.contrasenaHash
        );

        if (!contrasenaValida) {
            return res.status(401).send(
                'Usuario o contraseña incorrectos.'
            );
        }

        // Regenerar la sesión después de autenticar
        req.session.regenerate((error) => {
            if (error) {
                console.error('Error al iniciar sesión:', error.message);
                return res.status(500).send(
                    'No fue posible iniciar la sesión.'
                );
            }

            req.session.usuario = {
                idUsuario: usuario.idUsuario,
                nombreCompleto: usuario.nombreCompleto,
                nombreUsuario: usuario.nombreUsuario,
                idRol: usuario.idRol,
                rol: usuario.nombreRol
            };

            req.session.save((errorGuardar) => {
                if (errorGuardar) {
                    console.error(
                        'Error al guardar la sesión:',
                        errorGuardar.message
                    );

                    return res.status(500).send(
                        'No fue posible guardar la sesión.'
                    );
                }

                return res.redirect(
                    obtenerRutaPorRol(usuario.nombreRol)
                );
            });
        });

    } catch (error) {
        console.error('Error al verificar el acceso:', error.message);

        return res.status(500).send(
            'Ocurrió un problema al iniciar sesión.'
        );
    }
});

// ========================================
// CERRAR SESIÓN
// ========================================

router.post('/logout', requiereSesion, (req, res) => {
    req.session.destroy((error) => {
        if (error) {
            console.error('Error al cerrar sesión:', error.message);

            return res.status(500).send(
                'No fue posible cerrar la sesión.'
            );
        }

        res.clearCookie('connect.sid');
        return res.redirect('/');
    });
});

// ========================================
// GESTIÓN DE USUARIOS
// SOLO ADMINISTRADOR
// ========================================

// Mostrar formulario y usuarios registrados
router.get(
    '/administracion/usuarios',
    requiereSesion,
    requiereRol('Administrador'),
    async (req, res) => {
        try {
            const [usuarios] = await pool.execute(`
                SELECT
                    u.idUsuario,
                    u.nombreCompleto,
                    u.nombreUsuario,
                    u.correo,
                    u.activo,
                    r.nombreRol
                FROM Usuarios u
                INNER JOIN Roles r ON r.idRol = u.idRol
                ORDER BY u.idUsuario DESC
            `);

            const [roles] = await pool.execute(`
                SELECT idRol, nombreRol
                FROM Roles
                WHERE activo = 1
                ORDER BY idRol
            `);

            // Consultar grupos disponibles para asignar
const [grupos] = await pool.execute(`
    SELECT idGrupo, nombreGrupo
    FROM Grupos
    WHERE activo = 1
    ORDER BY edadMinimaMeses ASC
`);

            let mensaje = '';

            if (req.query.registro === 'exito') {
                mensaje = 'Usuario registrado correctamente.';
            }

            res.render('usuarios', {
    titulo: 'Gestión de usuarios',
    usuarios,
    roles,
    grupos,
    mensaje
});

        } catch (error) {
            console.error('Error al consultar usuarios:', error.message);
            res.status(500).send('No fue posible cargar los usuarios.');
        }
    }
);

// Registrar una nueva cuenta

// Registrar una nueva cuenta y asignar grupos si es responsable de cuartos
router.post(
    '/administracion/usuarios',
    requiereSesion,
    requiereRol('Administrador'),
    async (req, res) => {

        const nombreCompleto = (req.body.nombreCompleto || '').trim();
        const nombreUsuario = (req.body.nombreUsuario || '').trim();
        const correo = (req.body.correo || '').trim() || null;
        const contrasena = req.body.contrasena || '';
        const confirmarContrasena = req.body.confirmarContrasena || '';
        const idRol = Number(req.body.idRol);

        // Recibir uno o varios grupos seleccionados
        const gruposRecibidos = req.body.idGrupos || [];

        const idGrupos = [
            ...new Set(
                (Array.isArray(gruposRecibidos)
                    ? gruposRecibidos
                    : [gruposRecibidos]
                )
                .map(Number)
            )
        ];

        if (
            !nombreCompleto ||
            !nombreUsuario ||
            !contrasena ||
            !confirmarContrasena ||
            !Number.isInteger(idRol)
        ) {
            return res.status(400).send(
                'Completa todos los campos obligatorios.'
            );
        }

        if (contrasena.length < 8) {
            return res.status(400).send(
                'La contraseña debe tener al menos 8 caracteres.'
            );
        }

        if (contrasena !== confirmarContrasena) {
            return res.status(400).send(
                'Las contraseñas no coinciden.'
            );
        }

        if (idGrupos.some(id => !Number.isInteger(id) || id <= 0)) {
            return res.status(400).send(
                'La selección de grupos no es válida.'
            );
        }

        let conexion;

        try {
            // Comprobar que el rol exista y esté activo
            const [roles] = await pool.execute(
                `SELECT idRol, nombreRol
                 FROM Roles
                 WHERE idRol = ? AND activo = 1`,
                [idRol]
            );

            if (roles.length === 0) {
                return res.status(400).send(
                    'El rol seleccionado no es válido.'
                );
            }

            const esResponsableCuartos =
                roles[0].nombreRol === 'ResponsableCuartos';

            // El responsable debe tener al menos un grupo
            if (esResponsableCuartos && idGrupos.length === 0) {
                return res.status(400).send(
                    'Debes asignar al menos un grupo al responsable de cuartos.'
                );
            }

            // Validar que todos los grupos existan y estén activos
            if (esResponsableCuartos) {

                const [gruposValidos] = await pool.execute(
                    `SELECT idGrupo
                     FROM Grupos
                     WHERE activo = 1
                       AND idGrupo IN (${idGrupos.map(() => '?').join(',')})`,
                    idGrupos
                );

                if (gruposValidos.length !== idGrupos.length) {
                    return res.status(400).send(
                        'Uno o más grupos seleccionados no son válidos.'
                    );
                }
            }

            const contrasenaHash = await bcrypt.hash(contrasena, 12);

            conexion = await pool.getConnection();
            await conexion.beginTransaction();

            // Registrar usuario
            const [resultado] = await conexion.execute(
                `INSERT INTO Usuarios
                    (idRol, nombreCompleto, nombreUsuario,
                     contrasenaHash, correo, activo)
                 VALUES (?, ?, ?, ?, ?, 1)`,
                [
                    idRol,
                    nombreCompleto,
                    nombreUsuario,
                    contrasenaHash,
                    correo
                ]
            );

            const idUsuarioNuevo = resultado.insertId;

            // Asignar grupos solamente a responsables de cuartos
            if (esResponsableCuartos) {

                for (const idGrupo of idGrupos) {
                    await conexion.execute(
                        `INSERT INTO ResponsablesGrupo
                            (idUsuario, idGrupo, activo)
                         VALUES (?, ?, 1)`,
                        [idUsuarioNuevo, idGrupo]
                    );
                }
            }

            await conexion.commit();

            return res.redirect(
                '/administracion/usuarios?registro=exito'
            );

        } catch (error) {

            if (conexion) {
                await conexion.rollback();
            }

            if (error.code === 'ER_DUP_ENTRY') {
                return res.status(409).send(
                    'Ese nombre de usuario ya está registrado.'
                );
            }

            console.error('Error al registrar usuario:', error);

            return res.status(500).send(
                'No fue posible registrar el usuario.'
            );

        } finally {
            if (conexion) {
                conexion.release();
            }
        }
    }
);


// ========================================
// GESTIÓN DE GRUPOS
// SOLO ADMINISTRADOR
// ========================================

// Mostrar grupos registrados
async function mostrarGrupos(res, error = '', status = 200) {
    try {
        const [grupos] = await pool.execute(`
            SELECT
                idGrupo,
                nombreGrupo,
                descripcion,
                capacidad,
                activo,
                edadMinimaMeses,
                edadMaximaMeses
            FROM Grupos
            ORDER BY edadMinimaMeses ASC
        `);

        return res.status(status).render('grupos', {
            titulo: 'Gestión de grupos',
            grupos,
            mensaje: '',
            error
        });

    } catch (consultaError) {
        console.error('Error al consultar grupos:', consultaError.message);
        return res.status(500).send('No fue posible cargar los grupos.');
    }
}

// Consultar grupos
router.get(
    '/administracion/grupos',
    requiereSesion,
    requiereRol('Administrador'),
    async (req, res) => {
        try {
            const [grupos] = await pool.execute(`
                SELECT
                    idGrupo,
                    nombreGrupo,
                    descripcion,
                    capacidad,
                    activo,
                    edadMinimaMeses,
                    edadMaximaMeses
                FROM Grupos
                ORDER BY edadMinimaMeses ASC
            `);

            res.render('grupos', {
                titulo: 'Gestión de grupos',
                grupos,
               mensaje: req.query.registro === 'exito'
    ? 'Grupo registrado correctamente.'
    : req.query.registro === 'editado'
        ? 'Los cambios del grupo se guardaron correctamente.'
        : '',
                error: ''
            });

        } catch (error) {
            console.error('Error al consultar grupos:', error.message);
            res.status(500).send('No fue posible cargar los grupos.');
        }
    }
);

// Registrar un nuevo grupo
router.post(
    '/administracion/grupos/nuevo',
    requiereSesion,
    requiereRol('Administrador'),
    async (req, res) => {

        const nombreGrupo = (req.body.nombreGrupo || '').trim();
        const descripcion = (req.body.descripcion || '').trim() || null;

        const edadMinimaMeses = Number(req.body.edadMinimaMeses);
        const edadMaximaMeses = Number(req.body.edadMaximaMeses);
        const capacidad = Number(req.body.capacidad);

        // Validar campos obligatorios
        if (
            !nombreGrupo ||
            !Number.isInteger(edadMinimaMeses) ||
            !Number.isInteger(edadMaximaMeses) ||
            !Number.isInteger(capacidad)
        ) {
            return mostrarGrupos(res, 'Completa todos los campos correctamente.', 400);
        }

        // Validar edades permitidas
        if (
            edadMinimaMeses < 0 ||
            edadMaximaMeses > 48 ||
            edadMinimaMeses > edadMaximaMeses
        ) {
            return mostrarGrupos(
                res,
                'El rango de edad debe estar entre 0 y 48 meses, y la edad mínima no puede superar la máxima.',
                400
            );
        }

        // Validar capacidad
        if (capacidad < 1) {
            return mostrarGrupos(
                res,
                'La capacidad debe ser de al menos un menor.',
                400
            );
        }

        try {
            // Comprobar que no exista otro grupo activo
            // con un rango de edad que se traslape.
            const [gruposExistentes] = await pool.execute(
                `SELECT idGrupo, nombreGrupo
                 FROM Grupos
                 WHERE activo = 1
                   AND edadMinimaMeses <= ?
                   AND edadMaximaMeses >= ?`,
                [edadMaximaMeses, edadMinimaMeses]
            );

            if (gruposExistentes.length > 0) {
                return mostrarGrupos(
                    res,
                    'Este rango de edad se traslapa con otro grupo activo. Revisa los rangos registrados.',
                    400
                );
            }

            // Registrar grupo en MySQL
            await pool.execute(
                `INSERT INTO Grupos
                    (nombreGrupo, descripcion, capacidad,
                     edadMinimaMeses, edadMaximaMeses, activo)
                 VALUES (?, ?, ?, ?, ?, 1)`,
                [
                    nombreGrupo,
                    descripcion,
                    capacidad,
                    edadMinimaMeses,
                    edadMaximaMeses
                ]
            );

            return res.redirect('/administracion/grupos?registro=exito');

        } catch (error) {

            if (error.code === 'ER_DUP_ENTRY') {
                return mostrarGrupos(
                    res,
                    'Ya existe un grupo con ese nombre.',
                    409
                );
            }

            console.error('Error al registrar grupo:', error.message);

            return mostrarGrupos(
                res,
                'No fue posible registrar el grupo.',
                500
            );
        }
    }
);

// ========================================
// EDITAR GRUPOS
// SOLO ADMINISTRADOR
// ========================================

// Mostrar formulario de edición
router.get(
    '/administracion/grupos/:id/editar',
    requiereSesion,
    requiereRol('Administrador'),
    async (req, res) => {
        const idGrupo = Number(req.params.id);

        if (!Number.isInteger(idGrupo) || idGrupo <= 0) {
            return res.status(400).send('Identificador de grupo no válido.');
        }

        try {
            const [grupos] = await pool.execute(
                `SELECT *
                 FROM Grupos
                 WHERE idGrupo = ?`,
                [idGrupo]
            );

            if (grupos.length === 0) {
                return res.status(404).send('El grupo no existe.');
            }

            res.render('editar-grupo', {
                titulo: 'Editar grupo',
                grupo: grupos[0],
                error: ''
            });

        } catch (error) {
            console.error('Error al consultar grupo:', error.message);
            res.status(500).send('No fue posible cargar el grupo.');
        }
    }
);


// Guardar cambios del grupo
router.post(
    '/administracion/grupos/:id/editar',
    requiereSesion,
    requiereRol('Administrador'),
    async (req, res) => {

        const idGrupo = Number(req.params.id);

        const nombreGrupo = (req.body.nombreGrupo || '').trim();
        const descripcion = (req.body.descripcion || '').trim() || null;

        const edadMinimaMeses = Number(req.body.edadMinimaMeses);
        const edadMaximaMeses = Number(req.body.edadMaximaMeses);
        const capacidad = Number(req.body.capacidad);

        if (!Number.isInteger(idGrupo) || idGrupo <= 0) {
            return res.status(400).send('Identificador de grupo no válido.');
        }

        try {
            const [existentes] = await pool.execute(
                'SELECT * FROM Grupos WHERE idGrupo = ?',
                [idGrupo]
            );

            if (existentes.length === 0) {
                return res.status(404).send('El grupo no existe.');
            }

            const grupo = existentes[0];

            // Validar información
            if (
                !nombreGrupo ||
                !Number.isInteger(edadMinimaMeses) ||
                !Number.isInteger(edadMaximaMeses) ||
                !Number.isInteger(capacidad)
            ) {
                return res.status(400).send('Completa correctamente todos los campos.');
            }

            if (
                edadMinimaMeses < 0 ||
                edadMaximaMeses > 48 ||
                edadMinimaMeses > edadMaximaMeses ||
                capacidad < 1
            ) {
                return res.status(400).send(
                    'Revisa las edades y la capacidad del grupo.'
                );
            }

            // Evitar traslapes con otros grupos activos
            if (Number(grupo.activo) === 1) {
                const [traslapes] = await pool.execute(
                    `SELECT idGrupo
                     FROM Grupos
                     WHERE activo = 1
                       AND idGrupo <> ?
                       AND edadMinimaMeses <= ?
                       AND edadMaximaMeses >= ?`,
                    [idGrupo, edadMaximaMeses, edadMinimaMeses]
                );

                if (traslapes.length > 0) {
                    return res.status(400).send(
                        'El rango de edad se traslapa con otro grupo activo.'
                    );
                }
            }

            // Actualizar grupo
            await pool.execute(
                `UPDATE Grupos
                 SET nombreGrupo = ?,
                     descripcion = ?,
                     edadMinimaMeses = ?,
                     edadMaximaMeses = ?,
                     capacidad = ?
                 WHERE idGrupo = ?`,
                [
                    nombreGrupo,
                    descripcion,
                    edadMinimaMeses,
                    edadMaximaMeses,
                    capacidad,
                    idGrupo
                ]
            );

            return res.redirect('/administracion/grupos?registro=editado');

        } catch (error) {
            if (error.code === 'ER_DUP_ENTRY') {
                return res.status(409).send(
                    'Ya existe un grupo con ese nombre.'
                );
            }

            console.error('Error al editar grupo:', error.message);
            res.status(500).send('No fue posible actualizar el grupo.');
        }
    }
);

// ========================================
// REGISTRO DE MENORES Y TUTORES
// SOLO ADMINISTRADOR
// ========================================


// Mostrar formulario de registro de menores
router.get(
    '/administracion/menores/nuevo',
    requiereSesion,
    requiereRol('Administrador'),
    async (req, res) => {
        try {
            const [tutores] = await pool.execute(
                `SELECT idTutor, nombre, apellidos, telefono
                 FROM Tutores
                 WHERE activo = 1
                 ORDER BY nombre, apellidos`
            );

            res.render('menores', {
                titulo: 'Registro de menores',
                error: '',
                tutores
            });

        } catch (error) {
            console.error('Error al consultar tutores:', error);

            res.status(500).send(
                'No fue posible cargar la lista de tutores.'
            );
        }
    }
);


// Registrar menor y relacionarlo con un tutor existente
router.post(
    '/administracion/menores/nuevo',
    requiereSesion,
    requiereRol('Administrador'),
    async (req, res) => {

        const {
            nombre,
            apellidos,
            fechaNacimiento,
            sexo,
            fechaIngreso,
            estado,
            observaciones,
            idTutor,
            parentesco
        } = req.body;

        if (
            !nombre?.trim() ||
            !apellidos?.trim() ||
            !fechaNacimiento ||
            !sexo ||
            !fechaIngreso ||
            !idTutor ||
            !parentesco?.trim()
        ) {
            return res.status(400).send(
                'Completa los datos obligatorios del menor y selecciona un tutor.'
            );
        }

        if (!/^\d+$/.test(String(idTutor))) {
            return res.status(400).send('El tutor seleccionado no es válido.');
        }

        if (!['Masculino', 'Femenino'].includes(sexo)) {
            return res.status(400).send('El sexo seleccionado no es válido.');
        }

        const hoy = new Date();

        const nacimiento = new Date(`${fechaNacimiento}T00:00:00`);
        const ingreso = new Date(`${fechaIngreso}T00:00:00`);

        if (
            Number.isNaN(nacimiento.getTime()) ||
            Number.isNaN(ingreso.getTime())
        ) {
            return res.status(400).send('Las fechas no son válidas.');
        }

        const hoyLocal = new Date(
            hoy.getFullYear(),
            hoy.getMonth(),
            hoy.getDate()
        );

        const diasEdad = Math.floor(
            (hoyLocal - nacimiento) / 86400000
        );

        const limiteCuatroAnios = new Date(
            nacimiento.getFullYear() + 4,
            nacimiento.getMonth(),
            nacimiento.getDate()
        );

        if (diasEdad < 30 || hoyLocal > limiteCuatroAnios) {
            return res.status(400).send(
                'El menor debe tener al menos 30 días cumplidos y no más de 4 años.'
            );
        }

        if (ingreso < nacimiento || ingreso > hoyLocal) {
            return res.status(400).send(
                'La fecha de ingreso no puede ser anterior al nacimiento ni posterior a hoy.'
            );
        }

        const conexion = await pool.getConnection();

        try {
            await conexion.beginTransaction();

            // Comprobar que el tutor exista y esté activo.
            const [tutores] = await conexion.execute(
                `SELECT idTutor
                 FROM Tutores
                 WHERE idTutor = ?
                   AND activo = 1
                 FOR UPDATE`,
                [Number(idTutor)]
            );

            if (tutores.length === 0) {
                throw new Error(
                    'El tutor seleccionado no existe o está inactivo.'
                );
            }

            // Calcular edad en meses.
            const [edades] = await conexion.execute(
                `SELECT TIMESTAMPDIFF(MONTH, ?, CURDATE()) AS edadMeses`,
                [fechaNacimiento]
            );

            const edadMeses = Number(edades[0].edadMeses);

            // Buscar grupo activo correspondiente a la edad.
            const [grupos] = await conexion.execute(
                `SELECT *
                 FROM Grupos
                 WHERE activo = 1
                   AND edadMinimaMeses <= ?
                   AND edadMaximaMeses >= ?
                 LIMIT 1
                 FOR UPDATE`,
                [edadMeses, edadMeses]
            );

            if (grupos.length === 0) {
                throw new Error(
                    'No existe un grupo activo para la edad del menor.'
                );
            }

            const grupo = grupos[0];

            // Comprobar capacidad del grupo.
            const [ocupacion] = await conexion.execute(
                `SELECT COUNT(*) AS total
                 FROM Menores
                 WHERE idGrupo = ?
                   AND estado = 'Activo'`,
                [grupo.idGrupo]
            );

            if (
                Number(ocupacion[0].total) >= Number(grupo.capacidad)
            ) {
                throw new Error(
                    'El grupo correspondiente ya no tiene lugares disponibles.'
                );
            }

            // Registrar menor.
            const [menor] = await conexion.execute(
                `INSERT INTO Menores
                    (idGrupo, nombre, apellidos, fechaNacimiento,
                     sexo, fechaIngreso, estado, observaciones)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
                [
                    grupo.idGrupo,
                    nombre.trim(),
                    apellidos.trim(),
                    fechaNacimiento,
                    sexo,
                    fechaIngreso,
                    estado === 'Baja' ? 'Baja' : 'Activo',
                    observaciones?.trim() || null
                ]
            );

            // Relacionar el menor con el tutor existente.
            await conexion.execute(
                `INSERT INTO MenorTutor
                    (idMenor, idTutor, parentesco, tutorPrincipal)
                 VALUES (?, ?, ?, 1)`,
                [
                    menor.insertId,
                    Number(idTutor),
                    parentesco.trim()
                ]
            );

            // Crear expediente documental.
            const documentosRequeridos = [
                'Acta de nacimiento',
                'CURP del menor',
                'Cartilla de vacunación',
                'Identificación oficial del tutor',
                'Comprobante de domicilio'
            ];

            for (const documento of documentosRequeridos) {
                await conexion.execute(
                    `INSERT INTO DocumentosMenor
                        (idMenor, tipoDocumento, estado)
                     VALUES (?, ?, 'Pendiente')`,
                    [menor.insertId, documento]
                );
            }

            await conexion.commit();

            return res.redirect(
                '/administracion/menores?registro=exito'
            );

        } catch (error) {
            await conexion.rollback();

            console.error(
                'Error al registrar menor:',
                error
            );

            return res.status(400).send(error.message);

        } finally {
            conexion.release();
        }
    }
);


// ========================================
// LISTADO DE MENORES
// ========================================

router.get(
    '/administracion/menores',
    requiereSesion,
    requiereRol('Administrador'),
    async (req, res) => {
        try {
            const [menores] = await pool.execute(`
                SELECT
                    m.idMenor,
                    m.nombre,
                    m.apellidos,
                    m.fechaNacimiento,
                    TIMESTAMPDIFF(
                        MONTH, m.fechaNacimiento, CURDATE()
                    ) AS edadMeses,
                    g.nombreGrupo,
                    m.estado,
                    GROUP_CONCAT(
                        DISTINCT CONCAT(t.nombre, ' ', t.apellidos)
                        SEPARATOR ', '
                    ) AS tutores
                FROM Menores m
                LEFT JOIN Grupos g ON g.idGrupo = m.idGrupo
                LEFT JOIN MenorTutor mt ON mt.idMenor = m.idMenor
                LEFT JOIN Tutores t ON t.idTutor = mt.idTutor
                GROUP BY
                    m.idMenor, m.nombre, m.apellidos,
                    m.fechaNacimiento, g.nombreGrupo, m.estado
                ORDER BY m.idMenor DESC
            `);

            const [grupos] = await pool.execute(`
                SELECT idGrupo, nombreGrupo
                FROM Grupos
                WHERE activo = 1
                ORDER BY edadMinimaMeses
            `);

            res.render('listado-menores', {
                titulo: 'Listado de menores',
                menores,
                grupos,
                mensaje: req.query.registro === 'exito'
                    ? 'El menor y su tutor se registraron correctamente.'
                    : ''
            });

        } catch (error) {
            console.error('Error al consultar menores:', error.message);
            res.status(500).send('No fue posible cargar el listado de menores.');
        }
    }
);


// ========================================
// EDITAR INFORMACIÓN DE MENORES
// SOLO ADMINISTRADOR
// ========================================

// Mostrar formulario de edición
router.get(
    '/administracion/menores/:id/editar',
    requiereSesion,
    requiereRol('Administrador'),
    async (req, res) => {
        const idMenor = Number(req.params.id);

        if (!Number.isInteger(idMenor) || idMenor <= 0) {
            return res.status(400).send('Identificador de menor no válido.');
        }

        try {
            const [menores] = await pool.execute(
                `SELECT
                    idMenor,
                    idGrupo,
                    nombre,
                    apellidos,
                    DATE_FORMAT(fechaNacimiento, '%Y-%m-%d') AS fechaNacimiento,
                    sexo,
                    DATE_FORMAT(fechaIngreso, '%Y-%m-%d') AS fechaIngreso,
                    estado,
                    observaciones
                 FROM Menores
                 WHERE idMenor = ?`,
                [idMenor]
            );

            if (menores.length === 0) {
                return res.status(404).send('El menor no existe.');
            }

            const [grupos] = await pool.execute(
                `SELECT idGrupo, nombreGrupo, capacidad,
                        edadMinimaMeses, edadMaximaMeses
                 FROM Grupos
                 WHERE activo = 1
                 ORDER BY edadMinimaMeses`
            );

            return res.render('editar-menor', {
                titulo: 'Editar información del menor',
                menor: menores[0],
                grupos,
                error: '',
                mensaje: req.query.actualizado === 'exito'
                    ? 'La información del menor se actualizó correctamente.'
                    : ''
            });

        } catch (error) {
            console.error('Error al cargar menor para edición:', error.message);
            return res.status(500).send('No fue posible cargar la información del menor.');
        }
    }
);


// Guardar cambios del menor
router.post(
    '/administracion/menores/:id/editar',
    requiereSesion,
    requiereRol('Administrador'),
    async (req, res) => {
        const idMenor = Number(req.params.id);

        const {
            nombre,
            apellidos,
            fechaNacimiento,
            sexo,
            fechaIngreso,
            idGrupo,
            estado,
            observaciones
        } = req.body;

        const nombreLimpio = (nombre || '').trim();
        const apellidosLimpios = (apellidos || '').trim();
        const grupoSeleccionado = Number(idGrupo);

        if (
            !Number.isInteger(idMenor) || idMenor <= 0 ||
            !nombreLimpio || !apellidosLimpios ||
            !fechaNacimiento || !fechaIngreso ||
            !Number.isInteger(grupoSeleccionado) ||
            !['Masculino', 'Femenino'].includes(sexo) ||
            !['Activo', 'Baja'].includes(estado)
        ) {
            return res.status(400).send('Verifica los datos del formulario.');
        }

        const nacimiento = new Date(`${fechaNacimiento}T00:00:00`);
        const ingreso = new Date(`${fechaIngreso}T00:00:00`);
        const hoy = new Date();
        const hoyLocal = new Date(
            hoy.getFullYear(),
            hoy.getMonth(),
            hoy.getDate()
        );

        if (
            Number.isNaN(nacimiento.getTime()) ||
            Number.isNaN(ingreso.getTime())
        ) {
            return res.status(400).send('Las fechas no son válidas.');
        }

        const diasEdad = Math.floor(
            (hoyLocal - nacimiento) / 86400000
        );

        const limiteCuatroAnios = new Date(
            nacimiento.getFullYear() + 4,
            nacimiento.getMonth(),
            nacimiento.getDate()
        );

        if (diasEdad < 30 || hoyLocal > limiteCuatroAnios) {
            return res.status(400).send(
                'El menor debe tener al menos 30 días cumplidos y no más de 4 años.'
            );
        }

        if (ingreso < nacimiento || ingreso > hoyLocal) {
            return res.status(400).send(
                'La fecha de ingreso debe estar entre la fecha de nacimiento y hoy.'
            );
        }

        const conexion = await pool.getConnection();

        try {
            await conexion.beginTransaction();

            const [menores] = await conexion.execute(
                'SELECT idMenor FROM Menores WHERE idMenor = ? FOR UPDATE',
                [idMenor]
            );

            if (menores.length === 0) {
                await conexion.rollback();
                return res.status(404).send('El menor no existe.');
            }

            // Obtener la edad en meses cumplidos.
            const [edades] = await conexion.execute(
                'SELECT TIMESTAMPDIFF(MONTH, ?, CURDATE()) AS edadMeses',
                [fechaNacimiento]
            );

            const edadMeses = Number(edades[0].edadMeses);

            // Verificar que el grupo exista y corresponda a su edad.
            const [grupos] = await conexion.execute(
                `SELECT *
                 FROM Grupos
                 WHERE idGrupo = ?
                   AND activo = 1
                   AND edadMinimaMeses <= ?
                   AND edadMaximaMeses >= ?
                 FOR UPDATE`,
                [grupoSeleccionado, edadMeses, edadMeses]
            );

            if (grupos.length === 0) {
                await conexion.rollback();
                return res.status(400).send(
                    'El grupo seleccionado no corresponde a la edad del menor o está inactivo.'
                );
            }

            // Revisar capacidad sin contar al propio menor.
            if (estado === 'Activo') {
                const [ocupacion] = await conexion.execute(
                    `SELECT COUNT(*) AS total
                     FROM Menores
                     WHERE idGrupo = ?
                       AND estado = 'Activo'
                       AND idMenor <> ?`,
                    [grupoSeleccionado, idMenor]
                );

                if (
                    Number(ocupacion[0].total) >=
                    Number(grupos[0].capacidad)
                ) {
                    await conexion.rollback();
                    return res.status(400).send(
                        'El grupo seleccionado ya no tiene lugares disponibles.'
                    );
                }
            }

            await conexion.execute(
                `UPDATE Menores
                 SET idGrupo = ?,
                     nombre = ?,
                     apellidos = ?,
                     fechaNacimiento = ?,
                     sexo = ?,
                     fechaIngreso = ?,
                     estado = ?,
                     observaciones = ?
                 WHERE idMenor = ?`,
                [
                    grupoSeleccionado,
                    nombreLimpio,
                    apellidosLimpios,
                    fechaNacimiento,
                    sexo,
                    fechaIngreso,
                    estado,
                    (observaciones || '').trim() || null,
                    idMenor
                ]
            );

            await conexion.commit();

            return res.redirect(
                `/administracion/menores/${idMenor}/editar?actualizado=exito`
            );

        } catch (error) {
            await conexion.rollback();
            console.error('Error al actualizar menor:', error.message);
            return res.status(500).send(
                'No fue posible actualizar la información del menor.'
            );

        } finally {
            conexion.release();
        }
    }
);



// ========================================
// EXPEDIENTE COMPLETO DE MENORES
// ========================================

router.get(
    '/administracion/menores/:id/documentos',
    requiereSesion,
    requiereRol('Administrador'),
    async (req, res) => {

        const idMenor = Number(req.params.id);

        if (!Number.isInteger(idMenor) || idMenor <= 0) {
            return res.status(400).send('Identificador no válido.');
        }

        try {
            // 1. Consultar información general del menor
            const [menores] = await pool.execute(
                `SELECT
                    m.idMenor,
                    m.nombre,
                    m.apellidos,
                    DATE_FORMAT(
                        m.fechaNacimiento, '%Y-%m-%d'
                    ) AS fechaNacimiento,
                    DATE_FORMAT(
                        m.fechaIngreso, '%Y-%m-%d'
                    ) AS fechaIngreso,
                    TIMESTAMPDIFF(
                        MONTH, m.fechaNacimiento, CURDATE()
                    ) AS edadMeses,
                    m.sexo,
                    m.estado,
                    m.observaciones,
                    g.nombreGrupo
                 FROM Menores m
                 LEFT JOIN Grupos g
                    ON g.idGrupo = m.idGrupo
                 WHERE m.idMenor = ?`,
                [idMenor]
            );

            if (menores.length === 0) {
                return res.status(404).send(
                    'El menor no existe.'
                );
            }

            // 2. Consultar todos los tutores relacionados
            const [tutores] = await pool.execute(
                `SELECT
                    t.idTutor,
                    t.nombre,
                    t.apellidos,
                    t.telefono,
                    t.correo,
                    t.domicilio,
                    t.activo,
                    totoresRelacionados,
                    mt.parentesco,
                    mt.tutorPrincipal
                 FROM MenorTutor mt
                 INNER JOIN Tutores t
                    ON t.idTutor = mt.idTutor
                 WHERE mt.idMenor = ?
                 ORDER BY mt.tutorPrincipal DESC,
                          t.nombre ASC`,
                [idMenor]
            );

            // 3. Consultar documentos del menor
            const [documentos] = await pool.execute(
                `SELECT *
                 FROM DocumentosMenor
                 WHERE idMenor = ?
                 ORDER BY idDocumento`,
                [idMenor]
            );

            // 4. Mostrar expediente completo
            return res.render('documentos-menor', {
                titulo: 'Expediente del menor',
                menor: menores[0],
                tutores,
                documentos,
                mensaje: req.query.actualizado === 'exito'
                    ? 'Documento actualizado correctamente.'
                    : ''
            });

        } catch (error) {
            console.error(
                'Error al consultar expediente:',
                error
            );

            return res.status(500).send(
                'No fue posible consultar el expediente.'
            );
        }
    }
);


 // ========================================
 // ACTUALIZAR DOCUMENTOS DEL EXPEDIENTE
 // SOLO ADMINISTRADOR
 // ========================================

router.post(
    '/administracion/menores/:id/documentos/:idDocumento',
    requiereSesion,
    requiereRol('Administrador'),
    async (req, res) => {

        const idMenor = Number(req.params.id);
        const idDocumento = Number(req.params.idDocumento);

        const estado = req.body.estado;
        const observaciones =
            (req.body.observaciones || '').trim() || null;

        const estadosPermitidos = [
            'Pendiente',
            'Entregado',
            'En revisión',
            'Aprobado',
            'Rechazado'
        ];

        if (
            !Number.isInteger(idMenor) || idMenor <= 0 ||
            !Number.isInteger(idDocumento) || idDocumento <= 0 ||
            !estadosPermitidos.includes(estado)
        ) {
            return res.status(400).send(
                'Los datos del documento no son válidos.'
            );
        }

        try {
            const [resultado] = await pool.execute(
                `UPDATE DocumentosMenor
                 SET estado = ?,
                     fechaEntrega = CASE
                         WHEN ? = 'Pendiente' THEN NULL
                         WHEN fechaEntrega IS NULL THEN CURDATE()
                         ELSE fechaEntrega
                     END,
                     fechaRevision = CASE
                         WHEN ? IN ('En revisión', 'Aprobado', 'Rechazado')
                         THEN CURDATE()
                         ELSE fechaRevision
                     END,
                     observaciones = ?
                 WHERE idDocumento = ?
                   AND idMenor = ?`,
                [
                    estado,
                    estado,
                    estado,
                    observaciones,
                    idDocumento,
                    idMenor
                ]
            );

            if (resultado.affectedRows === 0) {
                return res.status(404).send(
                    'No se encontró el documento del menor.'
                );
            }

            return res.redirect(
                `/administracion/menores/${idMenor}/documentos?actualizado=exito`
            );

        } catch (error) {
            console.error(
                'Error al actualizar documento:',
                error.message
            );

            return res.status(500).send(
                'No fue posible actualizar el documento.'
            );
        }
    }
);



// ========================================
// REGISTRO DE SÍNTOMAS - ENFERMERÍA
// ========================================


// Mostrar formulario e historial de síntomas
router.get(
    '/panel/enfermeria/salud/nuevo',
    requiereSesion,
    requiereRol('Administrador', 'Enfermeria'),
    async (req, res) => {
        try {
            // Consultar menores activos para el formulario
            const [menores] = await pool.execute(`
                SELECT idMenor, nombre, apellidos
                FROM menores
                WHERE estado = 'Activo'
                ORDER BY nombre, apellidos
            `);

            // Obtener el filtro seleccionado
            const idMenorSeleccionado =
                req.query.idMenor && /^\d+$/.test(req.query.idMenor)
                    ? Number(req.query.idMenor)
                    : null;

            // Consultar historial de síntomas
            const [registros] = await pool.execute(`
                SELECT
                    rs.idRegistroSalud,
                    rs.idMenor,
                    m.nombre,
                    m.apellidos,
                    DATE_FORMAT(
                        rs.fechaHora,
                        '%d/%m/%Y %H:%i'
                    ) AS fechaHora,
                    rs.descripcion,
                    rs.temperatura,
                    rs.accionesTomadas,
                    rs.requiereSeguimiento,
                    u.nombreCompleto AS nombreUsuario
                FROM registrossalud rs
                INNER JOIN menores m
                    ON m.idMenor = rs.idMenor
                INNER JOIN usuarios u
                    ON u.idUsuario = rs.idUsuario
                WHERE rs.tipoRegistro = 'Sintoma'
                  AND (? IS NULL OR rs.idMenor = ?)
                ORDER BY
                    rs.fechaHora DESC,
                    rs.idRegistroSalud DESC
            `, [
                idMenorSeleccionado,
                idMenorSeleccionado
            ]);

            // Mostrar formulario e historial
            res.render('registro-salud', {
                titulo: 'Registro de síntomas',
                menores,
                registros,
                idMenorSeleccionado,
                error: '',
                mensaje: req.query.registro === 'exito'
                    ? 'El registro de síntomas se guardó correctamente.'
                    : ''
            });

        } catch (error) {
            console.error(
                'Error al cargar historial de síntomas:',
                error.message
            );

            res.status(500).send(
                'No fue posible cargar el historial de síntomas.'
            );
        }
    }
);



 // ========================================
 // MÓDULO DE MEDICAMENTOS - ENFERMERÍA
 // ========================================

// Mostrar formulario e historial de medicamentos
router.get(
    '/panel/enfermeria/medicamentos',
    requiereSesion,
    requiereRol('Administrador', 'Enfermeria'),
    async (req, res) => {
        try {
            const [menores] = await pool.execute(`
                SELECT idMenor, nombre, apellidos
                FROM menores
                WHERE estado = 'Activo'
                ORDER BY nombre, apellidos
            `);

            const [medicamentos] = await pool.execute(`
                SELECT
                    ma.idMedicamento,
                    ma.idMenor,
                    m.nombre,
                    m.apellidos,
                    ma.nombreMedicamento,
                    ma.dosis,
                    ma.fechaHora,
                    ma.indicaciones,
                    ma.observaciones,
                    ma.estado
                FROM medicamentosadministrados ma
                INNER JOIN menores m ON m.idMenor = ma.idMenor
                ORDER BY ma.fechaHora DESC, ma.idMedicamento DESC
            `);

            res.render('medicamentos', {
                titulo: 'Control de medicamentos',
                menores,
                medicamentos,
                mensaje: req.query.registro === 'exito'
                    ? 'El medicamento se registró correctamente.'
                    : req.query.actualizado === 'exito'
                        ? 'El estado del medicamento se actualizó correctamente.'
                        : ''
            });

        } catch (error) {
            console.error('Error al cargar medicamentos:', error.message);
            res.status(500).send('No fue posible cargar el módulo de medicamentos.');
        }
    }
);

// Registrar medicamento
router.post(
    '/panel/enfermeria/medicamentos/nuevo',
    requiereSesion,
    requiereRol('Administrador', 'Enfermeria'),
    async (req, res) => {
        const idMenor = Number(req.body.idMenor);
        const nombreMedicamento = (req.body.nombreMedicamento || '').trim();
        const dosis = (req.body.dosis || '').trim();
        const fechaHoraTexto = (req.body.fechaHora || '').trim();
        const indicaciones = (req.body.indicaciones || '').trim() || null;
        const observaciones = (req.body.observaciones || '').trim() || null;

        if (
            !Number.isInteger(idMenor) ||
            idMenor <= 0 ||
            !nombreMedicamento ||
            !dosis ||
            !fechaHoraTexto
        ) {
            return res.status(400).send(
                'Completa el menor, medicamento, dosis y fecha y hora.'
            );
        }

        // Convertir el valor de datetime-local a formato MySQL
        const fechaHora = fechaHoraTexto.replace('T', ' ') + ':00';

        if (Number.isNaN(Date.parse(fechaHoraTexto))) {
            return res.status(400).send('La fecha y hora no son válidas.');
        }

        try {
            const [menores] = await pool.execute(
                `SELECT idMenor
                 FROM menores
                 WHERE idMenor = ? AND estado = 'Activo'`,
                [idMenor]
            );

            if (menores.length === 0) {
                return res.status(404).send(
                    'El menor seleccionado no existe o está dado de baja.'
                );
            }

            await pool.execute(
                `INSERT INTO medicamentosadministrados
                    (idMenor, idUsuario, nombreMedicamento, dosis,
                     fechaHora, indicaciones, observaciones, estado)
                 VALUES (?, ?, ?, ?, ?, ?, ?, 'Pendiente')`,
                [
                    idMenor,
                    req.session.usuario.idUsuario,
                    nombreMedicamento,
                    dosis,
                    fechaHora,
                    indicaciones,
                    observaciones
                ]
            );

            return res.redirect(
                '/panel/enfermeria/medicamentos?registro=exito'
            );

        } catch (error) {
            console.error('Error al registrar medicamento:', error.message);
            return res.status(500).send(
                'No fue posible registrar el medicamento.'
            );
        }
    }
);

// Actualizar estado del medicamento
router.post(
    '/panel/enfermeria/medicamentos/:id/estado',
    requiereSesion,
    requiereRol('Administrador', 'Enfermeria'),
    async (req, res) => {
        const idMedicamento = Number(req.params.id);
        const estado = req.body.estado;

        const estadosPermitidos = [
            'Pendiente',
            'Administrado',
            'Omitido'
        ];

        if (
            !Number.isInteger(idMedicamento) ||
            idMedicamento <= 0 ||
            !estadosPermitidos.includes(estado)
        ) {
            return res.status(400).send('Los datos del medicamento no son válidos.');
        }

        try {
            const [resultado] = await pool.execute(
                `UPDATE medicamentosadministrados
                 SET estado = ?
                 WHERE idMedicamento = ?`,
                [estado, idMedicamento]
            );

            if (resultado.affectedRows === 0) {
                return res.status(404).send('No se encontró el medicamento.');
            }

            return res.redirect(
                '/panel/enfermeria/medicamentos?actualizado=exito'
            );

        } catch (error) {
            console.error('Error al actualizar medicamento:', error.message);
            return res.status(500).send(
                'No fue posible actualizar el estado del medicamento.'
            );
        }
    }
);



// ========================================
// MÓDULO DE CRECIMIENTO - ENFERMERÍA
// ========================================

// Mostrar formulario e historial de crecimiento
router.get(
    '/panel/enfermeria/crecimiento',
    requiereSesion,
    requiereRol('Administrador', 'Enfermeria'),
    async (req, res) => {
        try {
            const [menores] = await pool.execute(`
                SELECT idMenor, nombre, apellidos
                FROM menores
                WHERE estado = 'Activo'
                ORDER BY nombre, apellidos
            `);

            // Filtro opcional por menor
            const idMenorSeleccionado =
                req.query.idMenor && /^\d+$/.test(req.query.idMenor)
                    ? Number(req.query.idMenor)
                    : null;

            const [mediciones] = await pool.execute(`
                SELECT
                    sc.idSeguimiento,
                    sc.idMenor,
                    m.nombre,
                    m.apellidos,
                    DATE_FORMAT(sc.fechaMedicion, '%Y-%m-%d') AS fechaMedicion,
                    sc.pesoKg,
                    sc.estaturaCm,
                    sc.observaciones
                FROM seguimientocrecimiento sc
                INNER JOIN menores m
                    ON m.idMenor = sc.idMenor
                WHERE (? IS NULL OR sc.idMenor = ?)
                ORDER BY
                    sc.fechaMedicion DESC,
                    sc.idSeguimiento DESC
            `, [
                idMenorSeleccionado,
                idMenorSeleccionado
            ]);

            res.render('crecimiento', {
                titulo: 'Seguimiento de crecimiento',
                menores,
                mediciones,
                idMenorSeleccionado,
                mensaje: req.query.registro === 'exito'
                    ? 'La medición se guardó correctamente.'
                    : ''
            });

        } catch (error) {
            console.error('Error al cargar crecimiento:', error.message);

            res.status(500).send(
                'No fue posible cargar el seguimiento de crecimiento.'
            );
        }
    }
);


// Guardar medición de crecimiento

router.post(
    '/panel/enfermeria/crecimiento/nuevo',
    requiereSesion,
    requiereRol('Administrador', 'Enfermeria'),
    async (req, res) => {

        const idMenor = Number(req.body.idMenor);
        const fechaMedicion = (req.body.fechaMedicion || '').trim();

        const pesoTexto = (req.body.pesoKg || '').trim();
        const estaturaMetrosTexto = (req.body.estaturaMetros || '').trim();

        const observaciones =
            (req.body.observaciones || '').trim() || null;

        const pesoKg = pesoTexto === '' ? null : Number(pesoTexto);

        // Convertir metros a centímetros para guardar en MySQL.
        const estaturaMetros = estaturaMetrosTexto === ''
            ? null
            : Number(estaturaMetrosTexto);

        const estaturaCm = estaturaMetros === null
            ? null
            : estaturaMetros * 100;

        if (
            !Number.isInteger(idMenor) ||
            idMenor <= 0 ||
            !/^\d{4}-\d{2}-\d{2}$/.test(fechaMedicion) ||
            (pesoKg === null && estaturaCm === null)
        ) {
            return res.status(400).send(
                'Selecciona un menor, una fecha válida y al menos una medición.'
            );
        }

        if (
            (pesoKg !== null &&
                (!Number.isFinite(pesoKg) || pesoKg <= 0)) ||

            (estaturaMetros !== null &&
                (!Number.isFinite(estaturaMetros) ||
                 estaturaMetros < 0.30 ||
                 estaturaMetros > 1.50))
        ) {
            return res.status(400).send(
                'El peso o la estatura no tienen un valor válido.'
            );
        }

        // Evitar fechas futuras.
        const hoy = new Date();

        const hoyLocal = [
            hoy.getFullYear(),
            String(hoy.getMonth() + 1).padStart(2, '0'),
            String(hoy.getDate()).padStart(2, '0')
        ].join('-');

        if (fechaMedicion > hoyLocal) {
            return res.status(400).send(
                'La fecha de medición no puede ser futura.'
            );
        }

        try {
            const [menores] = await pool.execute(
                `SELECT idMenor
                 FROM menores
                 WHERE idMenor = ? AND estado = 'Activo'`,
                [idMenor]
            );

            if (menores.length === 0) {
                return res.status(404).send(
                    'El menor seleccionado no existe o está dado de baja.'
                );
            }

            await pool.execute(
                `INSERT INTO seguimientocrecimiento
                    (idMenor, idUsuario, fechaMedicion,
                     pesoKg, estaturaCm, observaciones)
                 VALUES (?, ?, ?, ?, ?, ?)`,
                [
                    idMenor,
                    req.session.usuario.idUsuario,
                    fechaMedicion,
                    pesoKg,
                    estaturaCm,
                    observaciones
                ]
            );

            return res.redirect(
                '/panel/enfermeria/crecimiento?registro=exito'
            );

        } catch (error) {
            console.error('Error al guardar medición:', error.message);

            return res.status(500).send(
                'No fue posible guardar la medición.'
            );
        }
    }
);


// ========================================
// MÓDULO DE ACCIDENTES - ENFERMERÍA
// ========================================

// Mostrar formulario e historial de accidentes
router.get(
    '/panel/enfermeria/accidentes',
    requiereSesion,
    requiereRol('Administrador', 'Enfermeria'),
    async (req, res) => {
        try {
            const [menores] = await pool.execute(`
                SELECT idMenor, nombre, apellidos
                FROM menores
                WHERE estado = 'Activo'
                ORDER BY nombre, apellidos
            `);

            const [incidentes] = await pool.execute(`
                SELECT
                    i.idIncidencia,
                    i.idMenor,
                    m.nombre,
                    m.apellidos,
                    i.fechaHora,
                    i.tipo,
                    i.descripcion,
                    i.accionesTomadas,
                    i.seguimiento,
                    i.estado
                FROM incidencias i
                INNER JOIN menores m ON m.idMenor = i.idMenor
                WHERE i.modulo = 'Enfermeria'
                  AND i.tipo = 'Accidente'
                ORDER BY i.fechaHora DESC, i.idIncidencia DESC
            `);

            res.render('accidentes', {
                titulo: 'Accidentes y primeros auxilios',
                menores,
                incidentes,
                mensaje: req.query.registro === 'exito'
    ? 'El accidente se registró correctamente.'
    : req.query.actualizado === 'exito'
        ? 'El estado del accidente se actualizó correctamente.'
        : ''
            });

        } catch (error) {
            console.error('Error al cargar accidentes:', error.message);
            res.status(500).send(
                'No fue posible cargar el módulo de accidentes.'
            );
        }
    }
);

// Registrar accidente
router.post(
    '/panel/enfermeria/accidentes/nuevo',
    requiereSesion,
    requiereRol('Administrador', 'Enfermeria'),
    async (req, res) => {
        const idMenor = Number(req.body.idMenor);
        const fechaHoraTexto = (req.body.fechaHora || '').trim();
        const descripcion = (req.body.descripcion || '').trim();
        const accionesTomadas =
            (req.body.accionesTomadas || '').trim() || null;
        const seguimiento =
            (req.body.seguimiento || '').trim() || null;

        if (
            !Number.isInteger(idMenor) ||
            idMenor <= 0 ||
            !fechaHoraTexto ||
            !descripcion
        ) {
            return res.status(400).send(
                'Selecciona al menor y completa la fecha, hora y descripción del accidente.'
            );
        }

        if (Number.isNaN(Date.parse(fechaHoraTexto))) {
            return res.status(400).send('La fecha y hora no son válidas.');
        }

        const fechaHora = fechaHoraTexto.replace('T', ' ') + ':00';

        try {
            const [menores] = await pool.execute(
                `SELECT idMenor
                 FROM menores
                 WHERE idMenor = ? AND estado = 'Activo'`,
                [idMenor]
            );

            if (menores.length === 0) {
                return res.status(404).send(
                    'El menor no existe o está dado de baja.'
                );
            }

            await pool.execute(
                `INSERT INTO incidencias
                    (idMenor, idUsuario, modulo, fechaHora, tipo,
                     descripcion, accionesTomadas, seguimiento, estado)
                 VALUES (?, ?, 'Enfermeria', ?, 'Accidente',
                         ?, ?, ?, 'Abierta')`,
                [
                    idMenor,
                    req.session.usuario.idUsuario,
                    fechaHora,
                    descripcion,
                    accionesTomadas,
                    seguimiento
                ]
            );

            return res.redirect(
                '/panel/enfermeria/accidentes?registro=exito'
            );

        } catch (error) {
            console.error('Error al registrar accidente:', error.message);
            return res.status(500).send(
                'No fue posible registrar el accidente.'
            );
        }
    }
);


// Actualizar estado de un accidente
router.post(
    '/panel/enfermeria/accidentes/:id/estado',
    requiereSesion,
    requiereRol('Administrador', 'Enfermeria'),
    async (req, res) => {
        const idIncidencia = Number(req.params.id);
        const estado = req.body.estado;

        const estadosPermitidos = [
            'Abierta',
            'En seguimiento',
            'Cerrada'
        ];

        if (
            !Number.isInteger(idIncidencia) ||
            idIncidencia <= 0 ||
            !estadosPermitidos.includes(estado)
        ) {
            return res.status(400).send(
                'Los datos para actualizar el accidente no son válidos.'
            );
        }

        try {
            const [resultado] = await pool.execute(
                `UPDATE incidencias
                 SET estado = ?
                 WHERE idIncidencia = ?
                   AND modulo = 'Enfermeria'
                   AND tipo = 'Accidente'
                   AND estado <> 'Cerrada'`,
                [estado, idIncidencia]
            );

            if (resultado.affectedRows === 0) {
                return res.status(404).send(
                    'El accidente no existe o ya fue cerrado.'
                );
            }

            return res.redirect(
                '/panel/enfermeria/accidentes?actualizado=exito'
            );

        } catch (error) {
            console.error('Error al actualizar accidente:', error.message);
            return res.status(500).send(
                'No fue posible actualizar el estado del accidente.'
            );
        }
    }
);


 // ========================================
 // AVISOS MÉDICOS A TUTORES
 // ========================================

// Mostrar formulario e historial de avisos
router.get(
    '/panel/enfermeria/avisos',
    requiereSesion,
    requiereRol('Administrador', 'Enfermeria'),
    async (req, res) => {
        try {
            const [menores] = await pool.execute(`
                SELECT
                    m.idMenor,
                    m.nombre,
                    m.apellidos,
                    t.idTutor,
                    t.nombre AS nombreTutor,
                    t.apellidos AS apellidosTutor,
                    mt.parentesco
                FROM menores m
                INNER JOIN menortutor mt
                    ON m.idMenor = mt.idMenor
                INNER JOIN tutores t
                    ON mt.idTutor = t.idTutor
                WHERE m.estado = 'Activo'
                  AND mt.tutorPrincipal = 1
                  AND t.activo = 1
                ORDER BY m.nombre, m.apellidos
            `);

            console.log('MENORES PARA AVISOS:', menores);

            const [avisos] = await pool.execute(`
                SELECT
                    a.idAviso,
                    a.idMenor,
                    a.idTutor,
                    m.nombre AS nombreMenor,
                    m.apellidos AS apellidosMenor,
                    t.nombre AS nombreTutor,
                    t.apellidos AS apellidosTutor,
                    a.fechaHora,
                    a.motivo,
                    a.medioComunicacion,
                    a.estado,
                    a.observaciones,
                    a.fechaComunicacion
                FROM avisosmedicos a
                INNER JOIN menores m ON m.idMenor = a.idMenor
                INNER JOIN tutores t ON t.idTutor = a.idTutor
                ORDER BY a.fechaHora DESC, a.idAviso DESC
            `);

            res.render('avisos-medicos', {
                titulo: 'Avisos médicos',
                menores,
                avisos,
                mensaje: req.query.registro === 'exito'
                    ? 'El aviso médico se registró correctamente.'
                    : req.query.actualizado === 'exito'
                        ? 'El aviso se actualizó correctamente.'
                        : ''
            });

        } catch (error) {
            console.error('Error al cargar avisos médicos:', error.message);
            res.status(500).send(
                'No fue posible cargar los avisos médicos.'
            );
        }
    }
);

// Registrar aviso médico
router.post(
    '/panel/enfermeria/avisos/nuevo',
    requiereSesion,
    requiereRol('Administrador', 'Enfermeria'),
    async (req, res) => {
        const idMenor = Number(req.body.idMenor);
        const idTutor = Number(req.body.idTutor);
        const motivo = (req.body.motivo || '').trim();
        const medioComunicacion = req.body.medioComunicacion;
        const observaciones =
            (req.body.observaciones || '').trim() || null;

        const mediosPermitidos = [
            'Llamada',
            'Mensaje',
            'Presencial',
            'Correo'
        ];

        if (
            !Number.isInteger(idMenor) ||
            !Number.isInteger(idTutor) ||
            idMenor <= 0 ||
            idTutor <= 0 ||
            !motivo ||
            !mediosPermitidos.includes(medioComunicacion)
        ) {
            return res.status(400).send(
                'Completa los datos del aviso médico.'
            );
        }

        try {
            // Verificar que el tutor sea el principal del menor
            const [relaciones] = await pool.execute(
                `SELECT mt.idMenorTutor
                 FROM menortutor mt
                 INNER JOIN menores m ON m.idMenor = mt.idMenor
                 INNER JOIN tutores t ON t.idTutor = mt.idTutor
                 WHERE mt.idMenor = ?
                   AND mt.idTutor = ?
                   AND mt.tutorPrincipal = 1
                   AND m.estado = 'Activo'
                   AND t.activo = 1`,
                [idMenor, idTutor]
            );

            if (relaciones.length === 0) {
                return res.status(400).send(
                    'El tutor seleccionado no corresponde al menor.'
                );
            }

            await pool.execute(
                `INSERT INTO avisosmedicos
                    (idMenor, idTutor, idUsuario, motivo,
                     medioComunicacion, estado, observaciones)
                 VALUES (?, ?, ?, ?, ?, 'Pendiente', ?)`,
                [
                    idMenor,
                    idTutor,
                    req.session.usuario.idUsuario,
                    motivo,
                    medioComunicacion,
                    observaciones
                ]
            );

            return res.redirect('/panel/enfermeria/avisos?registro=exito');

        } catch (error) {
            console.error('Error al guardar aviso médico:', error.message);
            return res.status(500).send(
                'No fue posible guardar el aviso médico.'
            );
        }
    }
);

// Marcar aviso como comunicado
router.post(
    '/panel/enfermeria/avisos/:id/estado',
    requiereSesion,
    requiereRol('Administrador', 'Enfermeria'),
    async (req, res) => {
        const idAviso = Number(req.params.id);
        const estado = req.body.estado;

        if (
            !Number.isInteger(idAviso) ||
            idAviso <= 0 ||
            !['Pendiente', 'Comunicado'].includes(estado)
        ) {
            return res.status(400).send('Los datos del aviso no son válidos.');
        }

        try {
            const [resultado] = await pool.execute(
                `UPDATE avisosmedicos
                 SET estado = ?,
                     fechaComunicacion = CASE
                         WHEN ? = 'Comunicado' THEN NOW()
                         ELSE NULL
                     END
                 WHERE idAviso = ?`,
                [estado, estado, idAviso]
            );

            if (resultado.affectedRows === 0) {
                return res.status(404).send('No se encontró el aviso.');
            }

            return res.redirect(
                '/panel/enfermeria/avisos?actualizado=exito'
            );

        } catch (error) {
            console.error('Error al actualizar aviso:', error.message);
            return res.status(500).send(
                'No fue posible actualizar el aviso.'
            );
        }
    }
);


// ========================================
// REGISTRO INDEPENDIENTE DE TUTORES
// ========================================

// Guardar tutor sin necesidad de registrar un menor
router.post(
    '/administracion/tutores/nuevo',
    requiereSesion,
    requiereRol('Administrador'),
    async (req, res) => {

        const nombre = (req.body.nombre || '').trim();
        const apellidos = (req.body.apellidos || '').trim();
        const telefono = (req.body.telefono || '').trim();
        const correo = (req.body.correo || '').trim() || null;
        const domicilio = (req.body.domicilio || '').trim() || null;

        if (!nombre || !apellidos || !telefono) {
            return res.status(400).send(
                'Completa nombre, apellidos y teléfono.'
            );
        }

        try {
            await pool.execute(
                `INSERT INTO Tutores
                    (nombre, apellidos, telefono, correo, domicilio, activo)
                 VALUES (?, ?, ?, ?, ?, 1)`,
                [nombre, apellidos, telefono, correo, domicilio]
            );

            return res.redirect(
                '/administracion/tutores/nuevo?registro=exito'
            );

        } catch (error) {
            console.error('Error al registrar tutor:', error);

            return res.status(500).send(
                'No fue posible guardar el tutor.'
            );
        }
    }
);

// ========================================
// PANEL DE RECEPCIÓN Y CONTROL DE MATERIALES
// ========================================
router.get(
    '/panel/recepcion',
    requiereSesion,
    requiereRol('Administrador', 'Recepcion'),
    async (req, res) => {
        try {
            const [menores] = await pool.execute(`
                SELECT idMenor, nombre, apellidos
                FROM menores
                WHERE estado = 'Activo'
                ORDER BY apellidos, nombre
            `);

            const [materiales] = await pool.execute(`
                SELECT
                    mm.idMaterial,
                    mm.nombreMaterial,
                    mm.cantidadDisponible,
                    mm.cantidadMinima,
                    m.nombre,
                    m.apellidos
                FROM MaterialesMenor mm
                INNER JOIN menores m ON m.idMenor = mm.idMenor
                WHERE mm.activo = 1
                ORDER BY m.apellidos, m.nombre, mm.nombreMaterial
            `);

            const [avisos] = await pool.execute(`
                SELECT
                    av.idAviso,
                    av.fechaAviso,
                    av.estado,
                    mm.idMaterial,
                    mm.nombreMaterial,
                    mm.cantidadDisponible,
                    mm.cantidadMinima,
                    m.nombre,
                    m.apellidos
                FROM AvisosMateriales av
                INNER JOIN MaterialesMenor mm ON mm.idMaterial = av.idMaterial
                INNER JOIN menores m ON m.idMenor = mm.idMenor
                WHERE av.estado = 'Pendiente'
                ORDER BY av.fechaAviso DESC
            `);

            const [personasAutorizadas] = await pool.execute(`
                SELECT
                    pa.idPersonaAutorizada,
                    pa.idMenor,
                    pa.nombre,
                    pa.apellidos,
                    pa.parentesco,
                    pa.telefono,
                    pa.identificacion,
                    m.nombre AS nombreMenor,
                    m.apellidos AS apellidosMenor
                FROM personasautorizadasrecepcion pa
                INNER JOIN menores m ON m.idMenor = pa.idMenor
                WHERE pa.activo = 1
                ORDER BY m.apellidos, m.nombre, pa.apellidos, pa.nombre
            `);

                const [tutoresRelacionados] = await pool.execute(`
    SELECT
        mt.idMenor,
        t.idTutor,
        t.nombre,
        t.apellidos,
        mt.parentesco
    FROM MenorTutor mt
    INNER JOIN Tutores t
        ON t.idTutor = mt.idTutor
    INNER JOIN menores m
        ON m.idMenor = mt.idMenor
    WHERE t.activo = 1
      AND m.estado = 'Activo'
    ORDER BY t.apellidos, t.nombre
`);

            const [menoresDentro] = await pool.execute(`
                SELECT
                    r.idRegistro,
                    r.idMenor,
                    r.fechaHoraEntrada,
                    r.observacionesEntrada,
                    m.nombre,
                    m.apellidos
                FROM registroentradassalidas r
                INNER JOIN menores m ON m.idMenor = r.idMenor
                WHERE r.estado = 'Dentro'
                ORDER BY r.fechaHoraEntrada DESC
            `);

            const [registrosHoy] = await pool.execute(`
                SELECT
                    r.idRegistro,
                    r.idMenor,
                    r.fechaHoraEntrada,
                    r.fechaHoraSalida,
                    r.estado,
                    m.nombre,
                    m.apellidos,
                    pa.nombre AS nombreAutorizadoSalida,
                    pa.apellidos AS apellidosAutorizadoSalida
                FROM registroentradassalidas r
                INNER JOIN menores m ON m.idMenor = r.idMenor
                LEFT JOIN personasautorizadasrecepcion pa
                    ON pa.idPersonaAutorizada = r.idPersonaAutorizadaSalida
                WHERE DATE(r.fechaHoraEntrada) = CURDATE()
                ORDER BY r.fechaHoraEntrada DESC
            `);

            const [incidencias] = await pool.execute(`
                SELECT
                    i.idIncidencia,
                    i.idMenor,
                    i.fechaHora,
                    i.tipo,
                    i.descripcion,
                    i.accionesTomadas,
                    i.seguimiento,
                    i.estado,
                    m.nombre,
                    m.apellidos,
                    u.nombreCompleto AS nombreUsuario
                FROM incidencias i
                INNER JOIN menores m ON m.idMenor = i.idMenor
                INNER JOIN usuarios u ON u.idUsuario = i.idUsuario
                WHERE i.modulo = 'Recepcion'
                ORDER BY i.fechaHora DESC, i.idIncidencia DESC
            `);

            return res.render('panel-recepcion', {
                titulo: 'Panel de recepción',
                menores,
                materiales,
                avisos,
                personasAutorizadas,
                menoresDentro,
                registrosHoy,
                incidencias,
                tutoresRelacionados,
                nombreResponsable: req.session.usuario.nombreCompleto,
                mensaje: req.query.mensaje || ''
            });
        } catch (error) {
            console.error('Error al cargar recepción:', error);
            return res.status(500).send(
                'No fue posible cargar el panel de recepción. Revisa la consola del servidor.'
            );
        }
    }
);

// Registrar persona autorizada para recoger a un menor.

router.post(
    '/recepcion/personas-autorizadas/registrar',
    requiereSesion,
    requiereRol('Administrador', 'Recepcion'),
    async (req, res) => {

        const idMenor = Number(req.body.idMenor);
        const tipoPersona = req.body.tipoPersona;

        if (!Number.isInteger(idMenor) || idMenor <= 0) {
            return res.status(400).send('Selecciona un menor válido.');
        }

        try {
            const [menores] = await pool.execute(
                `SELECT idMenor
                 FROM menores
                 WHERE idMenor = ? AND estado = 'Activo'`,
                [idMenor]
            );

            if (menores.length === 0) {
                return res.status(404).send('El menor no existe o está dado de baja.');
            }

            if (tipoPersona === 'tutor') {

                const idTutor = Number(req.body.idTutor);

                if (!Number.isInteger(idTutor) || idTutor <= 0) {
                    return res.status(400).send('Selecciona un tutor válido.');
                }

                // Comprobar que el tutor esté relacionado con ese menor.
                const [tutores] = await pool.execute(
                    `SELECT
                        t.idTutor,
                        t.nombre,
                        t.apellidos,
                        t.telefono,
                        mt.parentesco
                     FROM MenorTutor mt
                     INNER JOIN Tutores t ON t.idTutor = mt.idTutor
                     WHERE mt.idMenor = ?
                       AND mt.idTutor = ?
                       AND t.activo = 1`,
                    [idMenor, idTutor]
                );

                if (tutores.length === 0) {
                    return res.status(400).send(
                        'El tutor no está relacionado con el menor o está inactivo.'
                    );
                }

                const tutor = tutores[0];

                // Evitar duplicar una autorización activa.
                const [existentes] = await pool.execute(
                    `SELECT idPersonaAutorizada
                     FROM personasautorizadasrecepcion
                     WHERE idMenor = ?
                       AND nombre = ?
                       AND apellidos = ?
                       AND activo = 1`,
                    [idMenor, tutor.nombre, tutor.apellidos]
                );

                if (existentes.length > 0) {
                    return res.redirect(
                        '/panel/recepcion?mensaje=persona-ya-autorizada#personas-autorizadas'
                    );
                }

                await pool.execute(
                    `INSERT INTO personasautorizadasrecepcion
                        (idMenor, nombre, apellidos, parentesco,
                         telefono, activo)
                     VALUES (?, ?, ?, ?, ?, 1)`,
                    [
                        idMenor,
                        tutor.nombre,
                        tutor.apellidos.substring(0, 100),
                        tutor.parentesco,
                        tutor.telefono
                    ]
                );

            } else if (tipoPersona === 'otra') {

                const nombre = (req.body.nombre || '').trim();
                const apellidos = (req.body.apellidos || '').trim();
                const parentesco = (req.body.parentesco || '').trim();
                const telefono = (req.body.telefono || '').trim() || null;
                const identificacion =
                    (req.body.identificacion || '').trim() || null;

                if (!nombre || !apellidos || !parentesco) {
                    return res.status(400).send(
                        'Completa los datos de la persona autorizada.'
                    );
                }

                await pool.execute(
                    `INSERT INTO personasautorizadasrecepcion
                        (idMenor, nombre, apellidos, parentesco,
                         telefono, identificacion, activo)
                     VALUES (?, ?, ?, ?, ?, ?, 1)`,
                    [
                        idMenor,
                        nombre,
                        apellidos,
                        parentesco,
                        telefono,
                        identificacion
                    ]
                );

            } else {
                return res.status(400).send('Tipo de persona no válido.');
            }

            return res.redirect(
                '/panel/recepcion?mensaje=persona-registrada#personas-autorizadas'
            );

        } catch (error) {
            console.error('Error al autorizar persona:', error);
            return res.status(500).send(
                'No fue posible registrar la autorización.'
            );
        }
    }
);

// Desactivar una autorización sin borrar su historial.
router.post(
    '/recepcion/personas-autorizadas/:id/desactivar',
    requiereSesion,
    requiereRol('Administrador', 'Recepcion'),
    async (req, res) => {
        const idPersonaAutorizada = Number(req.params.id);

        if (!Number.isInteger(idPersonaAutorizada) || idPersonaAutorizada <= 0) {
            return res.status(400).send('Identificador de autorización no válido.');
        }

        try {
            const [resultado] = await pool.execute(
                `UPDATE personasautorizadasrecepcion
                 SET activo = 0
                 WHERE idPersonaAutorizada = ? AND activo = 1`,
                [idPersonaAutorizada]
            );

            if (resultado.affectedRows === 0) {
                return res.status(404).send('La autorización no existe o ya está desactivada.');
            }

            return res.redirect('/panel/recepcion?mensaje=persona-desactivada#personas-autorizadas');
        } catch (error) {
            console.error('Error al desactivar autorización:', error);
            return res.status(500).send('No fue posible desactivar la autorización.');
        }
    }
);

// Registrar entrada de un menor. Evita que tenga dos entradas abiertas.
router.post(
    '/recepcion/entradas/registrar',
    requiereSesion,
    requiereRol('Administrador', 'Recepcion'),
    async (req, res) => {
        const idMenor = Number(req.body.idMenor);
        const observacionesEntrada = (req.body.observacionesEntrada || '').trim() || null;

        if (!Number.isInteger(idMenor) || idMenor <= 0) {
            return res.status(400).send('Selecciona un menor válido.');
        }

        let conexion;
        try {
            conexion = await pool.getConnection();
            await conexion.beginTransaction();

            const [menores] = await conexion.execute(
                `SELECT idMenor FROM menores
                 WHERE idMenor = ? AND estado = 'Activo'
                 FOR UPDATE`,
                [idMenor]
            );

            if (menores.length === 0) {
                await conexion.rollback();
                return res.status(404).send('El menor no existe o está dado de baja.');
            }

            const [abiertos] = await conexion.execute(
                `SELECT idRegistro FROM registroentradassalidas
                 WHERE idMenor = ? AND estado = 'Dentro'
                 LIMIT 1 FOR UPDATE`,
                [idMenor]
            );

            if (abiertos.length > 0) {
                await conexion.rollback();
                return res.redirect('/panel/recepcion?mensaje=ya-dentro#entradas-salidas');
            }

            await conexion.execute(
                `INSERT INTO registroentradassalidas
                    (idMenor, idUsuarioEntrada, fechaHoraEntrada,
                     observacionesEntrada, estado)
                 VALUES (?, ?, NOW(), ?, 'Dentro')`,
                [idMenor, req.session.usuario.idUsuario, observacionesEntrada]
            );

            await conexion.commit();
            return res.redirect('/panel/recepcion?mensaje=entrada-registrada#entradas-salidas');
        } catch (error) {
            if (conexion) await conexion.rollback();
            console.error('Error al registrar entrada:', error);
            return res.status(500).send('No fue posible registrar la entrada.');
        } finally {
            if (conexion) conexion.release();
        }
    }
);

// Registrar salida únicamente si la persona está autorizada para ese menor.
router.post(
    '/recepcion/salidas/registrar/:idRegistro',
    requiereSesion,
    requiereRol('Administrador', 'Recepcion'),
    async (req, res) => {
        const idRegistro = Number(req.params.idRegistro);
        const idPersonaAutorizada = Number(req.body.idPersonaAutorizada);
        const observacionesSalida = (req.body.observacionesSalida || '').trim() || null;

        if (
            !Number.isInteger(idRegistro) || idRegistro <= 0 ||
            !Number.isInteger(idPersonaAutorizada) || idPersonaAutorizada <= 0
        ) {
            return res.status(400).send('Selecciona un registro y una persona autorizada válidos.');
        }

        let conexion;
        try {
            conexion = await pool.getConnection();
            await conexion.beginTransaction();

            const [registros] = await conexion.execute(
                `SELECT idRegistro, idMenor
                 FROM registroentradassalidas
                 WHERE idRegistro = ? AND estado = 'Dentro'
                 FOR UPDATE`,
                [idRegistro]
            );

            if (registros.length === 0) {
                await conexion.rollback();
                return res.status(404).send('El registro no existe o el menor ya tiene salida registrada.');
            }

            const idMenor = registros[0].idMenor;
            const [personas] = await conexion.execute(
                `SELECT idPersonaAutorizada
                 FROM personasautorizadasrecepcion
                 WHERE idPersonaAutorizada = ?
                   AND idMenor = ?
                   AND activo = 1`,
                [idPersonaAutorizada, idMenor]
            );

            if (personas.length === 0) {
                await conexion.rollback();
                return res.status(403).send('La persona seleccionada no está autorizada para recoger a este menor.');
            }

            await conexion.execute(
                `UPDATE registroentradassalidas
                 SET idPersonaAutorizadaSalida = ?,
                     idUsuarioSalida = ?,
                     fechaHoraSalida = NOW(),
                     observacionesSalida = ?,
                     estado = 'Salida'
                 WHERE idRegistro = ?`,
                [
                    idPersonaAutorizada,
                    req.session.usuario.idUsuario,
                    observacionesSalida,
                    idRegistro
                ]
            );

            await conexion.commit();
            return res.redirect('/panel/recepcion?mensaje=salida-registrada#entradas-salidas');
        } catch (error) {
            if (conexion) await conexion.rollback();
            console.error('Error al registrar salida:', error);
            return res.status(500).send('No fue posible registrar la salida.');
        } finally {
            if (conexion) conexion.release();
        }
    }
);

// Registrar una incidencia desde recepción.
router.post(
    '/recepcion/incidencias/registrar',
    requiereSesion,
    requiereRol('Administrador', 'Recepcion'),
    async (req, res) => {
        const idMenor = Number(req.body.idMenor);
        const tipo = (req.body.tipo || '').trim();
        const descripcion = (req.body.descripcion || '').trim();
        const accionesTomadas = (req.body.accionesTomadas || '').trim() || null;
        const seguimiento = (req.body.seguimiento || '').trim() || null;

        if (
            !Number.isInteger(idMenor) || idMenor <= 0 ||
            !tipo || !descripcion
        ) {
            return res.status(400).send('Selecciona un menor y completa el tipo y la descripción de la incidencia.');
        }

        try {
            const [menores] = await pool.execute(
                `SELECT idMenor FROM menores
                 WHERE idMenor = ? AND estado = 'Activo'`,
                [idMenor]
            );

            if (menores.length === 0) {
                return res.status(404).send('El menor no existe o está dado de baja.');
            }

            await pool.execute(
                `INSERT INTO incidencias
                    (idMenor, idUsuario, modulo, fechaHora, tipo,
                     descripcion, accionesTomadas, seguimiento, estado)
                 VALUES (?, ?, 'Recepcion', NOW(), ?, ?, ?, ?, 'Abierta')`,
                [
                    idMenor,
                    req.session.usuario.idUsuario,
                    tipo,
                    descripcion,
                    accionesTomadas,
                    seguimiento
                ]
            );

            return res.redirect('/panel/recepcion?mensaje=incidencia-registrada#incidencias');
        } catch (error) {
            console.error('Error al registrar incidencia de recepción:', error);
            return res.status(500).send('No fue posible registrar la incidencia.');
        }
    }
);

// Registrar material entregado por el tutor
router.post(
    '/recepcion/materiales/registrar',
    requiereSesion,
    requiereRol('Administrador', 'Recepcion'),
    async (req, res) => {
        const idMenor = Number(req.body.idMenor);
        const nombreMaterial = (req.body.nombreMaterial || '').trim();
        const cantidad = Number(req.body.cantidad);

        if (
            !Number.isInteger(idMenor) || idMenor <= 0 ||
            !nombreMaterial ||
            !Number.isInteger(cantidad) || cantidad <= 0
        ) {
            return res.status(400).send(
                'Verifica el menor, el material y la cantidad.'
            );
        }

        try {
            const [menor] = await pool.execute(
                `SELECT idMenor FROM Menores
                 WHERE idMenor = ? AND estado = 'Activo'`,
                [idMenor]
            );

            if (menor.length === 0) {
                return res.status(404).send('No se encontró al menor activo.');
            }

            const [existente] = await pool.execute(
                `SELECT idMaterial, cantidadDisponible, cantidadMinima
                 FROM MaterialesMenor
                 WHERE idMenor = ?
                   AND LOWER(nombreMaterial) = LOWER(?)
                   AND activo = 1
                 LIMIT 1`,
                [idMenor, nombreMaterial]
            );

            let idMaterial;
            let nuevaCantidad;
            let cantidadMinima = 2;

            if (existente.length > 0) {
                idMaterial = existente[0].idMaterial;
                nuevaCantidad = Number(existente[0].cantidadDisponible) + cantidad;
                cantidadMinima = Number(existente[0].cantidadMinima);

                await pool.execute(
                    `UPDATE MaterialesMenor
                     SET cantidadDisponible = ?
                     WHERE idMaterial = ?`,
                    [nuevaCantidad, idMaterial]
                );
            } else {
                nuevaCantidad = cantidad;
                const [resultado] = await pool.execute(
                    `INSERT INTO MaterialesMenor
                        (idMenor, nombreMaterial, cantidadDisponible,
                         cantidadMinima, activo)
                     VALUES (?, ?, ?, 2, 1)`,
                    [idMenor, nombreMaterial, cantidad]
                );
                idMaterial = resultado.insertId;
            }

            if (nuevaCantidad <= cantidadMinima) {
                const [pendientes] = await pool.execute(
                    `SELECT idAviso FROM AvisosMateriales
                     WHERE idMaterial = ? AND estado = 'Pendiente'
                     LIMIT 1`,
                    [idMaterial]
                );

                if (pendientes.length === 0) {
                    await pool.execute(
                        `INSERT INTO AvisosMateriales (idMaterial)
                         VALUES (?)`,
                        [idMaterial]
                    );
                }
            } else {
                await pool.execute(
                    `UPDATE AvisosMateriales
                     SET estado = 'Atendido', fechaAtencion = NOW()
                     WHERE idMaterial = ? AND estado = 'Pendiente'`,
                    [idMaterial]
                );
            }

            return res.redirect('/panel/recepcion');
        } catch (error) {
            console.error('Error al registrar material:', error);
            return res.status(500).send(
                'No fue posible registrar el material.'
            );
        }
    }
);

// Registrar reposición de material y atender el aviso cuando supere el mínimo
router.post(
    '/recepcion/materiales/reponer/:idMaterial',
    requiereSesion,
    requiereRol('Administrador', 'Recepcion'),
    async (req, res) => {
        const idMaterial = Number(req.params.idMaterial);
        const cantidad = Number(req.body.cantidadAgregar);

        if (
            !Number.isInteger(idMaterial) || idMaterial <= 0 ||
            !Number.isInteger(cantidad) || cantidad <= 0
        ) {
            return res.status(400).send(
                'La cantidad de reposición no es válida.'
            );
        }

        try {
            const [material] = await pool.execute(
                `SELECT cantidadDisponible, cantidadMinima
                 FROM MaterialesMenor
                 WHERE idMaterial = ? AND activo = 1`,
                [idMaterial]
            );

            if (material.length === 0) {
                return res.status(404).send('No se encontró el material.');
            }

            const nuevaCantidad =
                Number(material[0].cantidadDisponible) + cantidad;

            await pool.execute(
                `UPDATE MaterialesMenor
                 SET cantidadDisponible = ?
                 WHERE idMaterial = ?`,
                [nuevaCantidad, idMaterial]
            );

            if (nuevaCantidad > Number(material[0].cantidadMinima)) {
                await pool.execute(
                    `UPDATE AvisosMateriales
                     SET estado = 'Atendido', fechaAtencion = NOW()
                     WHERE idMaterial = ? AND estado = 'Pendiente'`,
                    [idMaterial]
                );
            }

            return res.redirect('/panel/recepcion');
        } catch (error) {
            console.error('Error al reponer material:', error);
            return res.status(500).send(
                'No fue posible actualizar el material.'
            );
        }
    }
);


// ========================================
// REGISTRAR ACTIVIDADES
// RESPONSABLE DE CUARTOS
// ========================================
router.post(
    '/cuartos/actividades/registrar',
    requiereSesion,
    requiereRol('Administrador', 'ResponsableCuartos'),
    async (req, res) => {
        const idUsuario = req.session.usuario.idUsuario;
        const idGrupo = Number(req.body.idGrupo);
        const fechaActividad = req.body.fechaActividad;
        const observaciones = (req.body.observaciones || '').trim() || null;

        const actividadesProgramadas = [{'horaInicio': '08:00', 'horaFin': '08:30', 'nombreActividad': 'Bienvenida y juego libre'}, {'horaInicio': '08:30', 'horaFin': '09:00', 'nombreActividad': 'Activación física'}, {'horaInicio': '09:00', 'horaFin': '09:30', 'nombreActividad': 'Actividad de aprendizaje'}, {'horaInicio': '09:30', 'horaFin': '10:00', 'nombreActividad': 'Música y expresión artística'}, {'horaInicio': '10:00', 'horaFin': '10:30', 'nombreActividad': 'Juego recreativo'}, {'horaInicio': '10:30', 'horaFin': '11:00', 'nombreActividad': 'Lectura y cuentos'}, {'horaInicio': '11:00', 'horaFin': '11:30', 'nombreActividad': 'Actividades de motricidad'}, {'horaInicio': '11:30', 'horaFin': '12:00', 'nombreActividad': 'Orden y preparación para la comida'}];

        if (!Number.isInteger(idGrupo) || idGrupo <= 0 || !/^\d{4}-\d{2}-\d{2}$/.test(fechaActividad || '')) {
            return res.status(400).send('Selecciona un grupo y una fecha válidos.');
        }

        try {
            const [asignacion] = await pool.execute(
                `SELECT rg.idGrupo
                 FROM ResponsablesGrupo rg
                 INNER JOIN Grupos g ON g.idGrupo = rg.idGrupo
                 WHERE rg.idUsuario = ? AND rg.idGrupo = ?
                   AND rg.activo = 1 AND g.activo = 1`,
                [idUsuario, idGrupo]
            );
            if (!asignacion.length) return res.status(403).send('No tienes asignado ese grupo.');

            const connection = await pool.getConnection();
            try {
                await connection.beginTransaction();
                // Sustituye el registro previo del mismo grupo y fecha para evitar duplicados.
                await connection.execute(
                    `DELETE FROM Actividades
                     WHERE idGrupo = ? AND fechaActividad = ?
                       AND nombreActividad IN (?, ?, ?, ?, ?, ?, ?, ?)`,
                    [idGrupo, fechaActividad, ...actividadesProgramadas.map(a => a.nombreActividad)]
                );
                for (let i = 0; i < actividadesProgramadas.length; i++) {
                    const actividad = actividadesProgramadas[i];
                    const realizada = req.body[`actividad_${i}`] === '1' ? 1 : 0;
                    await connection.execute(
                        `INSERT INTO Actividades
                            (idGrupo, idUsuario, nombreActividad, descripcion, fechaActividad, horaInicio, horaFin, observaciones, realizada)
                         VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?)`,
                        [idGrupo, idUsuario, actividad.nombreActividad, fechaActividad,
                         actividad.horaInicio, actividad.horaFin, observaciones, realizada]
                    );
                }
                await connection.commit();
            } catch (error) {
                await connection.rollback();
                throw error;
            } finally {
                connection.release();
            }
            return res.redirect('/panel/cuartos?actividad=exito#apartado-actividades');
        } catch (error) {
            console.error('Error al guardar actividades del día:', error);
            return res.status(500).send('No fue posible guardar las actividades.');
        }
    }
);

router.post(
    '/cuartos/alimentacion/consumo/registrar',
    requiereSesion,
    requiereRol('ResponsableCuartos'),
    async (req, res) => {

        const idUsuario = req.session.usuario.idUsuario;
        const idMenor = Number(req.body.idMenor);
        const idDetalleMenu = Number(req.body.idDetalleMenu);

        // Checkbox marcado = 1; desmarcado = 0
        const comio = req.body.comio === '1' ? 1 : 0;

        const observaciones =
            (req.body.observaciones || '').trim() || null;

        // Validar únicamente los identificadores
        if (
            !Number.isInteger(idMenor) ||
            idMenor <= 0 ||
            !Number.isInteger(idDetalleMenu) ||
            idDetalleMenu <= 0
        ) {
            console.log('Datos recibidos:', req.body);

            return res.status(400).send(
                'Los datos del menor o del menú no son válidos.'
            );
        }

        try {

            // Verificar que el menor y el menú pertenezcan
            // al mismo grupo asignado al responsable.
            const [validacion] = await pool.execute(
                `SELECT m.idMenor
                 FROM Menores m
                 INNER JOIN DetallesMenuGrupo dm
                    ON dm.idDetalleMenu = ?
                 INNER JOIN MenusGrupo mg
                    ON mg.idMenu = dm.idMenu
                   AND mg.idGrupo = m.idGrupo
                 INNER JOIN ResponsablesGrupo rg
                    ON rg.idGrupo = m.idGrupo
                 WHERE m.idMenor = ?
                   AND m.estado = 'Activo'
                   AND rg.idUsuario = ?
                   AND rg.activo = 1`,
                [idDetalleMenu, idMenor, idUsuario]
            );

            if (validacion.length === 0) {
                return res.status(403).send(
                    'El menor o el menú no corresponden a tu grupo asignado.'
                );
            }

            // Guardar o actualizar el consumo
            await pool.execute(
                `INSERT INTO RegistrosConsumoMenu
                    (idMenor, idDetalleMenu, idUsuario, comio, observaciones)
                 VALUES (?, ?, ?, ?, ?)
                 ON DUPLICATE KEY UPDATE
                    idUsuario = VALUES(idUsuario),
                    comio = VALUES(comio),
                    observaciones = VALUES(observaciones),
                    fechaRegistro = CURRENT_TIMESTAMP`,
                [
                    idMenor,
                    idDetalleMenu,
                    idUsuario,
                    comio,
                    observaciones
                ]
            );

            return res.redirect(
                '/panel/cuartos?alimentacion=exito#apartado-alimentacion'
            );

        } catch (error) {

            console.error('Error al registrar el consumo:', error);

            return res.status(500).send(
                'No fue posible registrar el consumo del alimento.'
            );
        }
    }
);


// ========================================
// REGISTRAR CONSUMO DE MATERIALES
// RESPONSABLE DE CUARTOS
// ========================================

router.post(
    '/cuartos/materiales/consumir/:idMaterial',
    requiereSesion,
    requiereRol('Administrador', 'ResponsableCuartos'),
    async (req, res) => {

        const idUsuario = req.session.usuario.idUsuario;
        const rol = req.session.usuario.rol;
        const idMaterial = Number(req.params.idMaterial);
        const cantidadUsada = Number(req.body.cantidadUsada);

        if (
            !Number.isInteger(idMaterial) ||
            idMaterial <= 0 ||
            !Number.isInteger(cantidadUsada) ||
            cantidadUsada <= 0
        ) {
            return res.status(400).send(
                'La cantidad utilizada no es válida.'
            );
        }

        let conexion;

        try {
            conexion = await pool.getConnection();
            await conexion.beginTransaction();

            // Consultar y bloquear el material
            const [materiales] = await conexion.execute(
                `SELECT
                    mm.idMaterial,
                    mm.idMenor,
                    mm.cantidadDisponible,
                    mm.cantidadMinima
                 FROM MaterialesMenor mm
                 INNER JOIN Menores m
                    ON m.idMenor = mm.idMenor
                 INNER JOIN ResponsablesGrupo rg
                    ON rg.idGrupo = m.idGrupo
                 WHERE mm.idMaterial = ?
                   AND mm.activo = 1
                   AND m.estado = 'Activo'
                   AND rg.activo = 1
                   AND (
                       rg.idUsuario = ?
                       OR ? = 'Administrador'
                   )
                 FOR UPDATE`,
                [idMaterial, idUsuario, rol]
            );

            if (materiales.length === 0) {
                await conexion.rollback();

                return res.status(403).send(
                    'No puedes modificar este material.'
                );
            }

            const material = materiales[0];

            if (cantidadUsada > material.cantidadDisponible) {
                await conexion.rollback();

                return res.status(400).send(
                    'No puedes utilizar más material del disponible.'
                );
            }

            const nuevaCantidad =
                material.cantidadDisponible - cantidadUsada;

            // Actualizar existencias
            await conexion.execute(
                `UPDATE MaterialesMenor
                 SET cantidadDisponible = ?
                 WHERE idMaterial = ?`,
                [nuevaCantidad, idMaterial]
            );

            // Crear aviso si se alcanza el mínimo
            if (nuevaCantidad <= material.cantidadMinima) {

                const [avisos] = await conexion.execute(
                    `SELECT idAviso
                     FROM AvisosMateriales
                     WHERE idMaterial = ?
                       AND estado = 'Pendiente'
                     LIMIT 1`,
                    [idMaterial]
                );

                if (avisos.length === 0) {
                    await conexion.execute(
                        `INSERT INTO AvisosMateriales
                            (idMaterial, observaciones)
                         VALUES (?, ?)`,
                        [
                            idMaterial,
                            'Se requiere reposición por consumo de material.'
                        ]
                    );
                }
            }

            await conexion.commit();

            return res.redirect(
                '/panel/cuartos?material=consumido#apartado-materiales'
            );

        } catch (error) {

            if (conexion) {
                await conexion.rollback();
            }

            console.error('Error al registrar consumo:', error);

            return res.status(500).send(
                'No fue posible actualizar el material.'
            );

        } finally {
            if (conexion) {
                conexion.release();
            }
        }
    }
);
// ========================================
// PANEL DE CUARTOS
// MOSTRAR GRUPOS Y MENORES ASIGNADOS
// ========================================
router.get(
    '/panel/cuartos',
    requiereSesion,
    requiereRol('Administrador', 'ResponsableCuartos'),
    async (req, res) => {
        try {
            const idUsuario = req.session.usuario.idUsuario;
                console.log('ID DEL USUARIO EN SESIÓN:', idUsuario);
            // Obtener los grupos asignados al responsable
            const [grupos] = await pool.execute(
                `SELECT
                    g.idGrupo,
                    g.nombreGrupo,
                    g.capacidad,
                    g.edadMinimaMeses,
                    g.edadMaximaMeses
                 FROM ResponsablesGrupo rg
                 INNER JOIN Grupos g
                    ON g.idGrupo = rg.idGrupo
                 WHERE rg.idUsuario = ?
                   AND rg.activo = 1
                   AND g.activo = 1
                 ORDER BY g.idGrupo`,
                [idUsuario]
            );

            // Obtener los menores de esos grupos
            const [menores] = await pool.execute(
                `SELECT
                    m.idMenor,
                    m.nombre,
                    m.apellidos,
                    m.fechaNacimiento,
                    m.sexo,
                    m.observaciones,
                    m.idGrupo,
                    g.nombreGrupo
                 FROM Menores m
                 INNER JOIN Grupos g
                    ON g.idGrupo = m.idGrupo
                 INNER JOIN ResponsablesGrupo rg
                    ON rg.idGrupo = m.idGrupo
                 WHERE rg.idUsuario = ?
                   AND rg.activo = 1
                   AND g.activo = 1
                   AND m.estado = 'Activo'
                 ORDER BY g.nombreGrupo, m.apellidos, m.nombre`,
                [idUsuario]
            );
            // Obtener alergias de los menores asignados
const [alergias] = await pool.execute(
    `SELECT
        a.idAlergia,
        a.idMenor,
        a.tipoAlergia,
        a.descripcion,
        a.reaccion,
        a.gravedad,
        a.observaciones
     FROM AlergiasMenor a
     INNER JOIN Menores m
        ON m.idMenor = a.idMenor
     INNER JOIN ResponsablesGrupo rg
        ON rg.idGrupo = m.idGrupo
     WHERE rg.idUsuario = ?
       AND rg.activo = 1
       AND m.estado = 'Activo'
       AND a.activa = 1
     ORDER BY a.idMenor`,
    [idUsuario]
);

            // Consultar materiales de los menores asignados al responsable
            const [materiales] = await pool.execute(
                `SELECT
                    mm.idMaterial,
                    mm.idMenor,
                    mm.nombreMaterial,
                    mm.cantidadDisponible,
                    mm.cantidadMinima,
                    mm.observaciones,
                    m.nombre,
                    m.apellidos
                 FROM MaterialesMenor mm
                 INNER JOIN Menores m ON m.idMenor = mm.idMenor
                 INNER JOIN ResponsablesGrupo rg ON rg.idGrupo = m.idGrupo
                 WHERE rg.idUsuario = ?
                   AND rg.activo = 1
                   AND m.estado = 'Activo'
                   AND mm.activo = 1
                 ORDER BY m.apellidos, mm.nombreMaterial`,
                [idUsuario]
            );

            // Consultar actividades de los grupos asignados
const [actividades] = await pool.execute(
    `SELECT
        a.idActividad,
        a.idGrupo,
        g.nombreGrupo,
        a.nombreActividad,
        a.descripcion,
        a.fechaActividad,
        a.horaInicio,
        a.horaFin,
        a.observaciones,
        a.realizada
     FROM Actividades a
     INNER JOIN Grupos g
        ON g.idGrupo = a.idGrupo
     INNER JOIN ResponsablesGrupo rg
        ON rg.idGrupo = a.idGrupo
     WHERE rg.idUsuario = ?
       AND rg.activo = 1
       AND g.activo = 1
     ORDER BY a.fechaActividad DESC, a.horaInicio DESC`,
    [idUsuario]
);

// ========================================
// CONSULTAR REGISTROS DE ALIMENTACIÓN
// ========================================

const [registrosAlimentacion] = await pool.execute(
    `SELECT
        ra.idRegistroAlimentacion,
        ra.idMenor,
        ra.fechaHora,
        ra.tipoComida,
        ra.alimentos,
        ra.cantidadConsumida,
        ra.observaciones,
        m.nombre,
        m.apellidos,
        g.nombreGrupo
     FROM RegistrosAlimentacion ra
     INNER JOIN Menores m ON m.idMenor = ra.idMenor
     INNER JOIN Grupos g ON g.idGrupo = m.idGrupo
     INNER JOIN ResponsablesGrupo rg ON rg.idGrupo = m.idGrupo
     WHERE rg.idUsuario = ?
       AND rg.activo = 1
       AND m.estado = 'Activo'
     ORDER BY ra.fechaHora DESC`,
    [idUsuario]
);
// ========================================
// CONSULTAR PLANES INDIVIDUALES DE LACTANTES
// ========================================

const [planesLactantes] = await pool.execute(
    `SELECT
        p.idPlan,
        p.idMenor,
        p.tipoAlimentacion,
        p.descripcion,
        p.indicaciones,
        m.nombre,
        m.apellidos,
        g.nombreGrupo
     FROM PlanAlimentacionLactantes p
     INNER JOIN Menores m
        ON m.idMenor = p.idMenor
     INNER JOIN Grupos g
        ON g.idGrupo = m.idGrupo
     INNER JOIN ResponsablesGrupo rg
        ON rg.idGrupo = m.idGrupo
     WHERE rg.idUsuario = ?
       AND rg.activo = 1
       AND p.activo = 1
       AND m.estado = 'Activo'
     ORDER BY m.apellidos, m.nombre`,
    [idUsuario]
);

// ========================================
// CONSULTAR HISTORIAL DE ALIMENTACIÓN DE LACTANTES
// ========================================

const [registrosAlimentacionLactantes] = await pool.execute(
    `SELECT
        r.idRegistro,
        r.idPlan,
        r.idMenor,
        r.recibioAlimento,
        r.cantidadRecibida,
        r.observaciones,
        r.fechaRegistro,
        m.nombre,
        m.apellidos,
        u.nombreCompleto
     FROM RegistrosAlimentacionLactantes r
     INNER JOIN Menores m
        ON m.idMenor = r.idMenor
     INNER JOIN ResponsablesGrupo rg
        ON rg.idGrupo = m.idGrupo
     INNER JOIN Usuarios u
        ON u.idUsuario = r.idUsuario
     WHERE rg.idUsuario = ?
       AND rg.activo = 1
       AND m.estado = 'Activo'
     ORDER BY r.fechaRegistro DESC`,
    [idUsuario]
);

// ========================================
// CONSULTAR MENÚS PARA EL PERSONAL DE CUARTOS
// ========================================

const [menusCuartos] = await pool.execute(
    `SELECT
        mg.idMenu,
        mg.idGrupo,
        g.nombreGrupo,
        mg.fechaInicio,
        mg.fechaFin,
        dm.idDetalleMenu,
        dm.diaSemana,
        dm.tipoComida,
        dm.alimentos
     FROM MenusGrupo mg
     INNER JOIN Grupos g
        ON g.idGrupo = mg.idGrupo
     INNER JOIN DetallesMenuGrupo dm
        ON dm.idMenu = mg.idMenu
     INNER JOIN ResponsablesGrupo rg
        ON rg.idGrupo = mg.idGrupo
     WHERE rg.idUsuario = ?
       AND rg.activo = 1
       AND g.activo = 1
       AND mg.fechaFin >= CURDATE()
     ORDER BY
        mg.fechaInicio,
        g.nombreGrupo,
        FIELD(
            dm.diaSemana,
            'Lunes', 'Martes', 'Miercoles',
            'Jueves', 'Viernes', 'Sabado', 'Domingo'
        ),
        FIELD(
            dm.tipoComida,
            'Desayuno', 'Comida', 'Merienda'
        )`,
    [idUsuario]
);

const [registrosConsumoMenu] = await pool.execute(
    `SELECT
        r.idMenor,
        r.idDetalleMenu,
        r.comio,
        r.observaciones,
        r.fechaRegistro
     FROM RegistrosConsumoMenu r
     INNER JOIN Menores m
        ON m.idMenor = r.idMenor
     INNER JOIN MenusGrupo mg
        ON mg.idMenu = (
            SELECT dm.idMenu
            FROM DetallesMenuGrupo dm
            WHERE dm.idDetalleMenu = r.idDetalleMenu
        )
     INNER JOIN ResponsablesGrupo rg
        ON rg.idGrupo = m.idGrupo
     WHERE rg.idUsuario = ?
       AND rg.activo = 1
       AND mg.fechaFin >= CURDATE()`,
    [idUsuario]
);



// ========================================
// CONSULTAR INCIDENCIAS DE CUARTOS
// ========================================

const [incidencias] = await pool.execute(
    `SELECT
        i.idIncidencia,
        i.idMenor,
        i.fechaHora,
        i.tipo,
        i.descripcion,
        i.accionesTomadas,
        i.seguimiento,
        i.estado,
        m.nombre,
        m.apellidos,
        g.nombreGrupo
     FROM Incidencias i
     INNER JOIN Menores m ON m.idMenor = i.idMenor
     INNER JOIN Grupos g ON g.idGrupo = m.idGrupo
     INNER JOIN ResponsablesGrupo rg ON rg.idGrupo = m.idGrupo
     WHERE rg.idUsuario = ?
       AND rg.activo = 1
       AND m.estado = 'Activo'
       AND i.modulo = 'Cuartos'
     ORDER BY i.fechaHora DESC`,
    [idUsuario]
);

            return res.render('panel-cuartos', {
                titulo: 'Panel de Cuartos',
                grupos,
                menores,
                alergias,
                materiales,
                actividades,
                registrosAlimentacion,
                menusCuartos,

                planesLactantes,
                registrosAlimentacionLactantes,
                registrosConsumoMenu,
                incidencias,
                 queryActividad: req.query.actividad || '',
                queryAlimentacion: req.query.alimentacion || '',
                queryIncidencia: req.query.incidencia || '',
                queryMaterial: req.query.material || '',

                nombreResponsable: req.session.usuario.nombreCompleto
                    
            });

        } catch (error) {
            console.error(
                'Error al cargar el panel de cuartos:',
                error.message
            );

            return res.status(500).send(
                'No fue posible cargar el panel de cuartos.'
            );
        }
    }
);

// ========================================
// MENÚS SEMANALES - ADMINISTRACIÓN
// ========================================

// Mostrar grupos y menús registrados
router.get(
    '/administracion/menus-semanales',
    requiereSesion,
    requiereRol('Administrador'),
    async (req, res) => {
        try {
            const [grupos] = await pool.execute(
                `SELECT
                    idGrupo,
                    nombreGrupo,
                    edadMinimaMeses,
                    edadMaximaMeses
                 FROM Grupos
                 WHERE activo = 1
                 ORDER BY idGrupo`
            );

            const [menus] = await pool.execute(
                `SELECT
                    mg.idMenu,
                    mg.idGrupo,
                    g.nombreGrupo,
                    DATE_FORMAT(mg.fechaInicio, '%Y-%m-%d') AS fechaInicio,
                    DATE_FORMAT(mg.fechaFin, '%Y-%m-%d') AS fechaFin
                 FROM MenusGrupo mg
                 INNER JOIN Grupos g
                    ON g.idGrupo = mg.idGrupo
                 ORDER BY mg.fechaInicio DESC, g.nombreGrupo`
            );

            for (const menu of menus) {
                const [detalles] = await pool.execute(
                    `SELECT diaSemana, tipoComida, alimentos
                     FROM DetallesMenuGrupo
                     WHERE idMenu = ?
                     ORDER BY
                        FIELD(diaSemana,
                            'Lunes', 'Martes', 'Miercoles',
                            'Jueves', 'Viernes', 'Sabado', 'Domingo'
                        ),
                        FIELD(tipoComida, 'Desayuno', 'Comida', 'Merienda')`,
                    [menu.idMenu]
                );

                menu.detalles = detalles;
            }

            return res.render('menus-semanales', {
                titulo: 'Menús semanales',
                grupos,
                menus,
                mensaje: req.query.guardado === '1'
                    ? 'El menú semanal se guardó correctamente.'
                    : ''
            });

        } catch (error) {
            console.error(
                'Error al cargar los menús semanales:',
                error
            );

            return res.status(500).send(
                'No fue posible cargar los menús semanales.'
            );
        }
    }
);

// Guardar o actualizar menú semanal
router.post(
    '/administracion/menus-semanales/guardar',
    requiereSesion,
    requiereRol('Administrador'),
    async (req, res) => {
        let conexion;

        try {
            const idGrupo = Number(req.body.idGrupo);
            const fechaInicio = (req.body.fechaInicio || '').trim();
            const fechaFin = (req.body.fechaFin || '').trim();
            const idUsuario = req.session.usuario.idUsuario;

            const dias = [
                'Lunes', 'Martes', 'Miercoles', 'Jueves', 'Viernes'
            ];
            const tiposComida = ['Desayuno', 'Comida', 'Merienda'];

            const fechaValida = fecha => {
                if (!/^\d{4}-\d{2}-\d{2}$/.test(fecha)) return false;
                const d = new Date(`${fecha}T00:00:00Z`);
                return !Number.isNaN(d.getTime()) &&
                    d.toISOString().slice(0, 10) === fecha;
            };

            if (!Number.isInteger(idGrupo) || idGrupo <= 1) {
                return res.status(400).send('Selecciona un grupo válido.');
            }

            if (
                !fechaValida(fechaInicio) ||
                !fechaValida(fechaFin) ||
                fechaFin < fechaInicio
            ) {
                return res.status(400).send(
                    'Verifica las fechas del menú semanal.'
                );
            }

            const alimentos = [];
            for (const dia of dias) {
                for (const tipo of tiposComida) {
                    const campo = `alimentos_${dia}_${tipo}`;
                    const alimento = String(req.body[campo] || '').trim();

                    if (!alimento) {
                        return res.status(400).send(
                            `Falta registrar ${tipo} del día ${dia}.`
                        );
                    }

                    alimentos.push({ dia, tipo, alimento });
                }
            }

            conexion = await pool.getConnection();
            await conexion.beginTransaction();

            const [gruposValidos] = await conexion.execute(
                `SELECT idGrupo
                 FROM Grupos
                 WHERE idGrupo = ?
                   AND activo = 1`,
                [idGrupo]
            );

            if (gruposValidos.length === 0) {
                await conexion.rollback();
                return res.status(400).send(
                    'El grupo seleccionado no existe o está inactivo.'
                );
            }

            const [resultadoMenu] = await conexion.execute(
                `INSERT INTO MenusGrupo
                    (idGrupo, fechaInicio, fechaFin, idUsuario)
                 VALUES (?, ?, ?, ?)
                 ON DUPLICATE KEY UPDATE
                    fechaFin = VALUES(fechaFin),
                    idUsuario = VALUES(idUsuario),
                    idMenu = LAST_INSERT_ID(idMenu)`,
                [idGrupo, fechaInicio, fechaFin, idUsuario]
            );

            const idMenu = resultadoMenu.insertId;

            for (const item of alimentos) {
                await conexion.execute(
                    `INSERT INTO DetallesMenuGrupo
                        (idMenu, diaSemana, tipoComida, alimentos)
                     VALUES (?, ?, ?, ?)
                     ON DUPLICATE KEY UPDATE
                        alimentos = VALUES(alimentos)`,
                    [idMenu, item.dia, item.tipo, item.alimento]
                );
            }

            await conexion.commit();

            return res.redirect(
                '/administracion/menus-semanales?guardado=1'
            );

        } catch (error) {
            if (conexion) {
                await conexion.rollback();
            }

            console.error('Error al guardar el menú semanal:', error);

            return res.status(500).send(
                'No fue posible guardar el menú semanal.'
            );

        } finally {
            if (conexion) {
                conexion.release();
            }
        }
    }
);

// ========================================
// PLAN INDIVIDUAL DE ALIMENTACIÓN - LACTANTES
// ========================================

router.get(
    '/administracion/alimentacion-lactantes',
    requiereSesion,
    requiereRol('Administrador'),
    async (req, res) => {
        try {
            const [menores] = await pool.execute(
                `SELECT
                    m.idMenor,
                    m.nombre,
                    m.apellidos,
                    p.idPlan,
                    p.tipoAlimentacion,
                    p.descripcion,
                    p.indicaciones,
                    p.activo
                 FROM Menores m
                 LEFT JOIN PlanAlimentacionLactantes p
                    ON p.idMenor = m.idMenor
                   AND p.activo = 1
                 WHERE m.idGrupo = 1
                   AND m.estado = 'Activo'
                 ORDER BY m.nombre, m.apellidos`
            );

            return res.render('alimentacion-lactantes', {
                titulo: 'Alimentación individual de lactantes',
                menores,
                mensaje: req.query.guardado || ''
            });

        } catch (error) {
            console.error('Error al consultar planes de lactantes:', error);
            return res.status(500).send(
                'No fue posible consultar los planes de alimentación.'
            );
        }
    }
);


router.post(
    '/administracion/alimentacion-lactantes/guardar',
    requiereSesion,
    requiereRol('Administrador'),
    async (req, res) => {

        const idMenor = Number(req.body.idMenor);
        const tipoAlimentacion = req.body.tipoAlimentacion;
        const descripcion = (req.body.descripcion || '').trim();
        const indicaciones = (req.body.indicaciones || '').trim() || null;

        const tiposPermitidos = [
            'Leche materna',
            'Formula',
            'Alimento autorizado'
        ];

        if (
            !Number.isInteger(idMenor) ||
            idMenor <= 0 ||
            !tiposPermitidos.includes(tipoAlimentacion) ||
            !descripcion
        ) {
            return res.status(400).send(
                'Revisa los datos del plan de alimentación.'
            );
        }

        let conexion;

        try {
            conexion = await pool.getConnection();
            await conexion.beginTransaction();

            const [menor] = await conexion.execute(
                `SELECT idMenor
                 FROM Menores
                 WHERE idMenor = ?
                   AND idGrupo = 1
                   AND estado = 'Activo'`,
                [idMenor]
            );

            if (menor.length === 0) {
                await conexion.rollback();
                return res.status(400).send(
                    'El menor seleccionado no pertenece a Sala de lactantes.'
                );
            }

            // Desactivar el plan anterior sin borrar su historial.
            await conexion.execute(
                `UPDATE PlanAlimentacionLactantes
                 SET activo = 0
                 WHERE idMenor = ?
                   AND activo = 1`,
                [idMenor]
            );

            // Registrar el nuevo plan.
            await conexion.execute(
                `INSERT INTO PlanAlimentacionLactantes
                    (idMenor, tipoAlimentacion, descripcion, indicaciones, activo)
                 VALUES (?, ?, ?, ?, 1)`,
                [
                    idMenor,
                    tipoAlimentacion,
                    descripcion,
                    indicaciones
                ]
            );

            await conexion.commit();

            return res.redirect(
                '/administracion/alimentacion-lactantes?guardado=1'
            );

        } catch (error) {
            if (conexion) {
                await conexion.rollback();
            }

            console.error('Error al guardar plan de lactante:', error);

            return res.status(500).send(
                'No fue posible guardar el plan de alimentación.'
            );

        } finally {
            if (conexion) {
                conexion.release();
            }
        }
    }
);

// ========================================
// DEFINICIÓN DE LAS PÁGINAS Y SUS PERMISOS
// ========================================
const paginas = {
    // Administrador
    '/menu': {
        vista: 'menu',
        titulo: 'Panel del administrador',
        roles: ['Administrador']
    },

    '/administracion': {
        vista: 'modulo',
        titulo: 'Administración',
        roles: ['Administrador']
    },
    
    '/administracion/tutores/nuevo': {
        vista: 'tutores',
        titulo: 'Registro de tutores',
        roles: ['Administrador']
    },

   

    // Módulo de recepción
    '/recepcion': {
        vista: 'modulo',
        titulo: 'Recepción',
        roles: ['Administrador', 'Recepcion']
    },

    // Módulo de enfermería
    '/enfermeria': {
        vista: 'modulo',
        titulo: 'Enfermería',
        roles: ['Administrador', 'Enfermeria']
    },

    '/panel/enfermeria': {
        vista: 'panel-enfermeria',
        titulo: 'Panel de enfermería',
        roles: ['Administrador', 'Enfermeria']
    },

    // Módulo de cuartos
    '/cuartos': {
        vista: 'modulo',
        titulo: 'Cuartos',
        roles: ['Administrador', 'ResponsableCuartos']
    },

    
};

// Crear las rutas con sus permisos
for (const [url, pagina] of Object.entries(paginas)) {
    router.get(
        url,
        requiereSesion,
        requiereRol(...pagina.roles),
        (req, res) => {
            res.render(pagina.vista, {
                titulo: pagina.titulo
            });
        }
    );
}

module.exports = router;




