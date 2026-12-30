/**
 * QR Life — REV-MIG-03 — Etapa 4.2 Fase 5 (QRF10) — Autenticación del cliente con Firebase Auth.
 *
 * Compartido por login.html, panel.html, cambiar_password.html e index.html (requiere qrlife-config.js antes).
 * Reglas (plan §5.3, DP-06, DP-07):
 *  - Las credenciales NUNCA viajan en la URL ni se guardan en sessionStorage/localStorage (el SDK gestiona su sesión).
 *  - Llamadas protegidas JSON: POST, Content-Type text/plain (sin preflight CORS), cuerpo {action, idToken}.
 *  - Páginas protegidas (formulario / ver_ficha): formulario POST autoenviado con un único campo «payload».
 *  - Errores genéricos: nunca se revela si una cuenta existe.
 *
 * La normalización y el correo sintético son copia exacta de ETAPA_4_1_2_ETL_Y_ENLACES_AISLADO/comun/normalizacion.js
 * (que a su vez copia QRLifeAuth.js:21 del backend):
 *   correo = hex(SHA-256(UTF-8(normalizarUsuarioLegacy(usuario))))[0..32] + '@qrlife.invalid'
 */
(function (raiz) {
  'use strict';

  // ------------------------------------------------------------------ normalización (copia exacta, 4.1.2 A)
  var DOMINIO = 'qrlife.invalid';
  var LARGO_HEX = 32;

  function normalizarUsuarioLegacy(identificador) {
    return String(identificador).trim().toLowerCase().replace(/[^a-z0-9]/g, '_');
  }

  function validarEntrada(identificador) {
    if (typeof identificador !== 'string') return 'tipo_invalido';
    if (identificador.trim() === '') return 'vacio';
    var n = normalizarUsuarioLegacy(identificador);
    if (n.length > 128) return 'demasiado_largo';
    return null;
  }

  function hex(buffer) {
    var b = new Uint8Array(buffer), s = '';
    for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16);
    return s;
  }

  /** Devuelve {legacyDocId, correo} o {error}. */
  function correoSintetico(identificador) {
    var err = validarEntrada(identificador);
    if (err) return Promise.resolve({ error: err });
    var legacy = normalizarUsuarioLegacy(identificador);
    return raiz.crypto.subtle.digest('SHA-256', new TextEncoder().encode(legacy)).then(function (h) {
      return { legacyDocId: legacy, correo: hex(h).slice(0, LARGO_HEX) + '@' + DOMINIO };
    });
  }

  // ------------------------------------------------------------------ configuración
  var CAMPOS_REQUERIDOS = ['apiKey', 'authDomain', 'projectId', 'appId'];
  // Única versión del SDK admitida: la copia local verificada (./vendor/firebase/13.5.1/, PROCEDENCIA.json).
  // El prefijo './' es obligatorio: sin él, import() lo trata como especificador desnudo y el navegador no lo resuelve
  // (QRF10, Chrome 159 / Edge 159). Se resuelve contra la URL de qrlife-auth.js, que está en la raíz como vendor/.
  var SDK_VERSION_PERMITIDA = '13.5.1';
  var SDK_RUTA_PERMITIDA = './vendor/firebase/' + SDK_VERSION_PERMITIDA + '/';

  /** {ok:true} o {ok:false, motivo}. No arranca con configuración incompleta ni de otro proyecto. */
  function validarConfiguracion(cfg) {
    if (!cfg || typeof cfg !== 'object') return { ok: false, motivo: 'sin_configuracion' };
    if (!/^https:\/\/script\.google\.com\/macros\/s\/[A-Za-z0-9_-]+\/exec$/.test(String(cfg.WEB_APP_URL || ''))) {
      return { ok: false, motivo: 'web_app_url_invalida' };
    }
    var fc = cfg.FIREBASE_CONFIG;
    if (!fc || typeof fc !== 'object') return { ok: false, motivo: 'firebase_config_pendiente' };
    for (var i = 0; i < CAMPOS_REQUERIDOS.length; i++) {
      var v = fc[CAMPOS_REQUERIDOS[i]];
      if (typeof v !== 'string' || v.trim() === '') return { ok: false, motivo: 'firebase_config_incompleta' };
    }
    if (fc.projectId !== cfg.PROYECTO_ESPERADO) return { ok: false, motivo: 'proyecto_no_permitido' };
    if (cfg.FIREBASE_SDK_VERSION !== SDK_VERSION_PERMITIDA) return { ok: false, motivo: 'sdk_version_invalida' };
    // El SDK se sirve desde el mismo sitio: SOLO './vendor/firebase/13.5.1/' (sin './', absoluta, externa u otra versión → rechazo)
    if (typeof cfg.FIREBASE_SDK_RUTA !== 'string' || cfg.FIREBASE_SDK_RUTA.indexOf('./vendor/firebase/') !== 0 ||
        cfg.FIREBASE_SDK_RUTA !== SDK_RUTA_PERMITIDA) return { ok: false, motivo: 'sdk_ruta_invalida' };
    return { ok: true };
  }

  // ------------------------------------------------------------------ mensajes genéricos (plan §5.3.1 / §5.3.2)
  var MENSAJES = {
    credencial: 'Usuario o contraseña incorrectos',
    deshabilitada: 'Cuenta pendiente de activación o deshabilitada, contactá a soporte',
    intentos: 'Demasiados intentos, esperá unos minutos',
    red: 'Sin conexión, reintentá',
    servicio: 'Servicio no disponible. Intentá nuevamente en unos minutos.',
    sesion: 'Sesión expirada o cerrada',
    pendiente: 'Configuración pendiente: el ingreso con la nueva autenticación todavía no está habilitado en este ambiente.',
    actualIncorrecta: 'La contraseña actual es incorrecta',
    debil: 'La nueva contraseña no cumple los requisitos de seguridad',
    generico: 'No se pudo completar la operación. Intentá nuevamente.'
  };

  /** Traduce un código del SDK a un mensaje genérico. Nunca distingue «usuario inexistente» de «contraseña incorrecta». */
  function mensajeErrorAuth(codigo, contexto) {
    switch (String(codigo || '')) {
      case 'auth/invalid-credential':
      case 'auth/invalid-login-credentials':
      case 'auth/wrong-password':
      case 'auth/user-not-found':
      case 'auth/invalid-email':
        return contexto === 'reautenticar' ? MENSAJES.actualIncorrecta : MENSAJES.credencial;
      case 'auth/user-disabled': return MENSAJES.deshabilitada;
      case 'auth/too-many-requests': return MENSAJES.intentos;
      case 'auth/network-request-failed': return MENSAJES.red;
      case 'auth/weak-password':
      case 'auth/password-does-not-meet-requirements': return MENSAJES.debil;
      case 'auth/user-token-expired':
      case 'auth/invalid-user-token':
      case 'auth/requires-recent-login':
      case 'auth/user-mismatch': return MENSAJES.sesion;
      default: return MENSAJES.generico;
    }
  }

  /** Códigos del SDK que obligan a cerrar la sesión local (plan §5.3.2). */
  function exigeCerrarSesion(codigo) {
    return codigo === 'auth/user-disabled' || codigo === 'auth/user-token-expired' || codigo === 'auth/invalid-user-token';
  }

  // ------------------------------------------------------------------ carga del SDK
  /** Importador del SDK modular (copia local verificada en ./vendor/firebase/<versión>/). Reemplazable en pruebas (QRLAuth._importar). */
  var importar = function (url) { return import(url); };

  /**
   * Inicializa Firebase Auth. Devuelve {pendiente:true, motivo} si falta configuración (sin tocar la red),
   * o un adaptador {auth, usuarioActual, observar, ingresar, cerrarSesion, cambiarPassword, obtenerIdToken}.
   */
  function iniciar() {
    var cfg = raiz.QRL_CONFIG;
    var val = validarConfiguracion(cfg);
    if (!val.ok) return Promise.resolve({ pendiente: true, motivo: val.motivo });
    // Especificador relativo ('./…'): se resuelve contra qrlife-auth.js, en la raíz del sitio junto a vendor/
    var base = SDK_RUTA_PERMITIDA;   // == cfg.FIREBASE_SDK_RUTA (validada arriba); sin alternativa externa
    return Promise.all([api._importar(base + 'firebase-app.js'), api._importar(base + 'firebase-auth.js')]).then(function (m) {
      var appMod = m[0], authMod = m[1];
      var app = appMod.initializeApp(cfg.FIREBASE_CONFIG);
      var auth = authMod.getAuth(app);
      return crearAdaptador(auth, authMod);
    });
  }

  function crearAdaptador(auth, sdk) {
    var primerEstado = null;
    var ad = {
      auth: auth,
      usuarioActual: function () { return auth.currentUser || null; },
      observar: function (cb) { return sdk.onAuthStateChanged(auth, cb); },
      /** Resuelve con el usuario (o null) cuando el SDK terminó de restaurar la sesión persistida. */
      esperarEstado: function () {
        if (!primerEstado) {
          primerEstado = new Promise(function (resolver) {
            var cancelar = sdk.onAuthStateChanged(auth, function (u) { if (cancelar) cancelar(); resolver(u || null); });
          });
        }
        return primerEstado;
      },
      obtenerIdToken: function (forzar) {
        var u = auth.currentUser;
        if (!u) return Promise.reject(Object.assign(new Error('sin_sesion'), { code: 'qrl/sin-sesion' }));
        return u.getIdToken(!!forzar);
      },
      /** {ok:true} o {ok:false, mensaje}. El correo sintético se calcula aquí; nunca se muestra. */
      ingresar: function (usuario, password) {
        if (typeof password !== 'string' || password === '') return Promise.resolve({ ok: false, mensaje: MENSAJES.credencial });
        return correoSintetico(usuario).then(function (r) {
          if (r.error) return { ok: false, mensaje: MENSAJES.credencial };
          return sdk.signInWithEmailAndPassword(auth, r.correo, password).then(function () { return { ok: true }; },
            function (e) { return { ok: false, mensaje: mensajeErrorAuth(e && e.code, 'ingresar'), codigo: e && e.code }; });
        });
      },
      cerrarSesion: function () { return sdk.signOut(auth); },
      /** Reautentica con la contraseña actual y cambia la contraseña. Sin backend. */
      cambiarPassword: function (actual, nueva) {
        var u = auth.currentUser;
        if (!u || !u.email) return Promise.resolve({ ok: false, mensaje: MENSAJES.sesion, sinSesion: true });
        var cred = sdk.EmailAuthProvider.credential(u.email, actual);
        return sdk.reauthenticateWithCredential(u, cred).then(function () {
          return sdk.updatePassword(u, nueva).then(function () {
            // Firebase revoca el token anterior al cambiar la contraseña [DOC 4.1.1 N7-3]: se renueva.
            return u.getIdToken(true).then(function () { return { ok: true }; }, function () { return { ok: true }; });
          }, function (e) { return { ok: false, mensaje: mensajeErrorAuth(e && e.code, 'actualizar'), codigo: e && e.code }; });
        }, function (e) { return { ok: false, mensaje: mensajeErrorAuth(e && e.code, 'reautenticar'), codigo: e && e.code }; });
      }
    };
    return ad;
  }

  // ------------------------------------------------------------------ llamadas al backend (contrato @121)
  function postJson(cuerpo) {
    return raiz.fetch(raiz.QRL_CONFIG.WEB_APP_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain;charset=utf-8' },
      body: JSON.stringify(cuerpo),
      redirect: 'follow',
      credentials: 'omit',
      cache: 'no-store'
    }).then(function (r) {
      if (!r.ok) return { success: false, error: 'SERVICIO_NO_DISPONIBLE', _red: true };
      return r.json().catch(function () { return { success: false, error: 'SERVICIO_NO_DISPONIBLE', _red: true }; });
    }, function () { return { success: false, error: 'SERVICIO_NO_DISPONIBLE', _red: true }; });
  }

  /**
   * Llamada protegida JSON {action, idToken}. Ante SESION_INVALIDA renueva el token UNA vez (getIdToken(true)) y
   * reintenta (plan §5.3.2). Devuelve la respuesta del backend; agrega {_sesionInvalida:true} si sigue rechazada.
   */
  function llamarProtegida(adaptador, accion) {
    function intentar(forzar) {
      return adaptador.obtenerIdToken(forzar).then(function (idToken) {
        return postJson({ action: accion, idToken: idToken });
      }, function (e) {
        var c = e && e.code;
        if (c === 'auth/network-request-failed') return { success: false, error: 'SERVICIO_NO_DISPONIBLE', _red: true };
        return { success: false, error: 'SESION_INVALIDA', _sdk: c || 'qrl/sin-sesion' };
      });
    }
    return intentar(false).then(function (r) {
      if (r && r.success === false && r.error === 'SESION_INVALIDA') {
        return intentar(true).then(function (r2) {
          if (r2 && r2.success === false && r2.error === 'SESION_INVALIDA') r2._sesionInvalida = true;
          return r2;
        });
      }
      return r;
    });
  }

  var PAGINAS_PROTEGIDAS = { formulario: true, ver_ficha: true };

  // PF2-T3-C (pieza B): ventanas de ficha/formulario abiertas por ESTA pestaña, para cerrarlas al cerrar sesión.
  // Solo referencias devueltas por window.open (no se buscan ni se tocan otras ventanas).
  var ventanasProtegidas = [];

  function ventanaAbierta(v) { try { return !!v && !v.closed; } catch (e) { return false; } }

  function registrarVentanaProtegida(v) {
    ventanasProtegidas = ventanasProtegidas.filter(ventanaAbierta);
    if (ventanaAbierta(v)) ventanasProtegidas.push(v);
  }

  /** Cierra las ventanas protegidas abiertas por esta pestaña. Nunca falla. Devuelve cuántas intentó cerrar. */
  function cerrarVentanasProtegidas() {
    var lista = ventanasProtegidas;
    ventanasProtegidas = [];
    var n = 0;
    lista.forEach(function (v) {
      if (!ventanaAbierta(v)) return;
      n++;
      try { v.close(); } catch (e) { /* nada */ }
    });
    return n;
  }

  /**
   * Abre formulario / ver_ficha (DP-06): <form method=POST> con un ÚNICO campo «payload» = JSON {action, idToken}.
   * Para no perder la activación del usuario (bloqueo de ventanas emergentes) la ventana se abre en el clic,
   * vacía, ANTES de pedir el token; luego el formulario se envía a esa ventana. Si el navegador la bloquea,
   * se envía en la misma pestaña. El token viaja solo en el cuerpo del POST.
   */
  function abrirPaginaProtegida(adaptador, accion) {
    if (!PAGINAS_PROTEGIDAS[accion]) return Promise.reject(new Error('accion_no_permitida'));
    var doc = raiz.document;
    var nombre = 'qrlife_' + accion + '_' + Date.now();
    var ventana = null;
    // No se anula window.opener: hacerlo puede impedir que el formulario encuentre la ventana por su nombre
    // (riesgo documentado en el informe; el destino es la página de Apps Script).
    try { ventana = raiz.open('about:blank', nombre); } catch (e) { ventana = null; }
    if (ventana) registrarVentanaProtegida(ventana); // PF2-T3-C
    return adaptador.obtenerIdToken(false).then(function (idToken) {
      var form = doc.createElement('form');
      form.method = 'POST';
      form.action = raiz.QRL_CONFIG.WEB_APP_URL;
      form.target = ventana ? nombre : '_self';
      form.style.display = 'none';
      var campo = doc.createElement('input');
      campo.type = 'hidden';
      campo.name = 'payload';
      campo.value = JSON.stringify({ action: accion, idToken: idToken });
      form.appendChild(campo);
      doc.body.appendChild(form);
      form.submit();
      doc.body.removeChild(form);
      campo.value = '';
      return { ok: true, ventanaNueva: !!ventana };
    }, function (e) {
      if (ventana) { try { ventana.close(); } catch (x) { /* nada */ } }
      throw e;
    });
  }

  var CLAVES_HEREDADAS = ['qrlife_session_token', 'qrlife_usuario', 'qrlife_empresa', 'qrlife_token', 'qrlife_tipo', 'qrlife_modo'];

  function limpiarClavesHeredadas() {
    [raiz.sessionStorage, raiz.localStorage].forEach(function (almacen) {
      if (!almacen) return;
      CLAVES_HEREDADAS.forEach(function (k) { try { almacen.removeItem(k); } catch (e) { /* nada */ } });
    });
  }

  /**
   * Cierre de sesión (PF2-T3-C):
   *  1. cierra YA las ventanas de ficha/formulario abiertas por esta pestaña (ocultar datos antes de cualquier red);
   *  2. POST «logout» con el idToken actual para que el servidor cierre SOLO esta sesión (no bloqueante, tope 10 s);
   *     si no se puede obtener el token, el POST va sin él, como antes;
   *  3. signOut() del SDK y limpieza local, pase lo que pase en el paso 2.
   */
  function cerrarSesionCompleta(adaptador) {
    cerrarVentanasProtegidas();
    var temporizador = null;
    var token = (adaptador && typeof adaptador.obtenerIdToken === 'function')
      ? Promise.resolve().then(function () { return adaptador.obtenerIdToken(false); }).then(
          function (t) { return typeof t === 'string' ? t : ''; }, function () { return ''; })
      : Promise.resolve('');
    var aviso = Promise.race([
      token.then(function (t) { return postJson(t ? { action: 'logout', idToken: t } : { action: 'logout' }); }),
      new Promise(function (resolver) { temporizador = setTimeout(function () { resolver({ success: false, _tiempo: true }); }, 10000); })
    ]);
    return aviso.then(function () {
      clearTimeout(temporizador);
      return adaptador && adaptador.cerrarSesion ? adaptador.cerrarSesion() : null;
    }).then(function () { limpiarClavesHeredadas(); }, function () { limpiarClavesHeredadas(); });
  }

  var api = {
    normalizarUsuarioLegacy: normalizarUsuarioLegacy,
    validarEntrada: validarEntrada,
    correoSintetico: correoSintetico,
    validarConfiguracion: validarConfiguracion,
    mensajeErrorAuth: mensajeErrorAuth,
    exigeCerrarSesion: exigeCerrarSesion,
    iniciar: iniciar,
    crearAdaptador: crearAdaptador,
    postJson: postJson,
    llamarProtegida: llamarProtegida,
    abrirPaginaProtegida: abrirPaginaProtegida,
    cerrarSesionCompleta: cerrarSesionCompleta,
    cerrarVentanasProtegidas: cerrarVentanasProtegidas,
    limpiarClavesHeredadas: limpiarClavesHeredadas,
    MENSAJES: MENSAJES,
    DOMINIO: DOMINIO,
    LARGO_HEX: LARGO_HEX,
    _importar: importar
  };
  raiz.QRLAuth = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
