/**
 * QR Life — REV-MIG-03 — Etapa 4.2 Fase 5 (QRF10) — CONFIGURACIÓN DEL CLIENTE (solo STAGING).
 *
 * Único lugar donde se configura el frontend migrado. Nada de este archivo es secreto, pero sus valores
 * deben venir de fuentes verificadas:
 *
 *  - WEB_APP_URL: deployment STAGING @121 «QRF07-STAGING» (QRF08, INFORME_QRF08.md).
 *  - FIREBASE_CONFIG: configuración pública de la app web «QR Life Frontend STAGING v2» registrada en
 *    qr-life-staging (QRF10 P01, bloque 1), copiada de su configuración oficial sin modificar valores.
 *    La apiKey es pública por diseño de Firebase: está restringida a https://contacto703.github.io/* y a las APIs
 *    identitytoolkit y securetoken (M-B04). Si este valor quedara en null, las páginas muestran «Configuración
 *    pendiente» y no intentan iniciar sesión.
 *  - FIREBASE_SDK_VERSION / FIREBASE_SDK_RUTA: SDK modular de Firebase ALOJADO EN ESTE MISMO SITIO (vendor/), copiado
 *    del paquete npm firebase@<versión> verificado (integridad sha512 del registro) con herramientas/vendorizar_firebase.mjs.
 *    No se carga código de terceros en tiempo de ejecución desde gstatic ni desde otro CDN.
 */
(function (raiz) {
  'use strict';
  raiz.QRL_CONFIG = Object.freeze({
    AMBIENTE: 'STAGING',

    // Backend STAGING @121 (deployment «QRF07-STAGING»)
    WEB_APP_URL: 'https://script.google.com/macros/s/AKfycbxmLFdnYt2AawICQk79MjVQ4ddHoQ_vnRxbuYnO-dWMaYCRiQdIKZ4TTmnbD141aY5Z/exec',

    // Proyecto Firebase esperado: la página se niega a arrancar con cualquier otro (p. ej. Producción)
    PROYECTO_ESPERADO: 'qr-life-staging',

    // App web «QR Life Frontend STAGING v2» de qr-life-staging (ver encabezado)
    FIREBASE_CONFIG: {
      apiKey: 'AIzaSyCIEiHrRbUhha0K7QU1XU1_Gb1aP3He2bE',
      authDomain: 'qr-life-staging.firebaseapp.com',
      projectId: 'qr-life-staging',
      appId: '1:762284258622:web:468669012adad13b13e86f'
    },

    FIREBASE_SDK_VERSION: '13.5.1',
    FIREBASE_SDK_RUTA: './vendor/firebase/13.5.1/',

    // Navegación entre páginas: relativas, para que el mismo candidato funcione en 127.0.0.1 y en GitHub Pages
    LOGIN_URL: 'login.html',
    PANEL_URL: 'panel.html',
    COLEGIOS_URL: 'https://qrlife.com.ar/colegios'
  });
})(typeof globalThis !== 'undefined' ? globalThis : this);
