<p align="center">
  <img src="assets/banner.svg" alt="EscudoBanca BO banner" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/wiss02/escudo-banca-bo/actions/workflows/ci-build.yml">
    <img src="https://github.com/wiss02/escudo-banca-bo/actions/workflows/ci-build.yml/badge.svg" alt="CI & APK Build" />
  </a>
  <a href="https://github.com/wiss02/escudo-banca-bo/releases/latest">
    <img src="https://img.shields.io/badge/APK-Download%20v1.0.0-10B981?style=flat" alt="Download APK" />
  </a>
  <img src="https://img.shields.io/badge/Android-8.0%2B%20(No%20Root)-38BDF8?style=flat" alt="Android 8.0+" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
</p>

---

**EscudoBanca BO** es una aplicación Android **100% Open Source, gratuita, sin servidores externos y sin necesidad de Root**, creada para proteger a usuarios en **Bolivia y Latinoamérica** frente a robos a cuentas bancarias por troyanos de superposición (*Overlay*), abuso de Accesibilidad, túneles remotos **SSH/RAT**, apps clonadas y archivos `.apk` disfrazados en WhatsApp.

> **English Summary:** *EscudoBanca BO* is a lightweight (~9 MB), zero-server Android mobile banking security app built with Kotlin 2.0 & Jetpack Compose. It provides a local `VpnService` sinkhole firewall that isolates untrusted/sideloaded apps while banking, inspects and drops outgoing SSH (`22`), ADB (`5555`), and RAT/C2 packets in real time, audits active Accessibility/Overlay/SMS permissions, detects cloned financial apps, and inspects real file magic bytes (`PK\x03\x04` / `classes.dex` / `ELF`) to catch malware disguised as WhatsApp stickers, voice notes, or PDF receipts.

---

## Descarga directa del APK

Descarga **`EscudoBancaBO.apk`** listo para instalar desde la sección [**Releases (`v1.0.0`)**](https://github.com/wiss02/escudo-banca-bo/releases/latest).

---

## Qué protege (5 Módulos Reales)

### 1. Cortafuegos Local `VpnService` ("Modo Banca Segura") + Bloqueo SSH/RAT
- Actívalo con **1 toque** antes de abrir tu banco.
- Aísla localmente en un túnel cerrado (*sinkhole* sin salida a internet) a **todas las aplicaciones instaladas fuera de Play Store, herramientas de control remoto y apps en tu lista negra**, mientras **tus apps bancarias oficiales de Google Play se conectan directo sin intermediarios**.
- Analiza encabezados IPv4/IPv6 en tiempo real para detectar, cortar y registrar intentos de conexión a **SSH (puerto `22`/`2222`)**, **ADB (`5555`)** y puertos típicos de **troyanos/RATs (`4444`, `1337`, `5900`, `6667`, `7070`, `9001`)**.

### 2. Detector de Troyanos Bancarios (Accesibilidad, *Overlay* y Token SMS)
- Detecta qué apps tienen **Accesibilidad activa** (usada por troyanos como *Grandoreiro / BrasDex / SpyNote* para leer claves y transferir dinero solos).
- Detecta permisos de **Dibujar sobre otras apps (`SYSTEM_ALERT_WINDOW`)** — la técnica usada cuando una pantalla falsa bloquea tu huella para obligarte a escribir tu usuario y contraseña de Banca por Internet (`IB`).
- Detecta qué apps leen tus **SMS o Notificaciones** (robo de códigos OTP/Token) y si tienes **Depuración USB/ADB** o un **Proxy** activo.

### 3. Verificador Anti-Clones de Bancos Bolivianos y Control Remoto
- Verifica la autenticidad de origen (Google Play oficial vs APK externo) de apps financieras en Bolivia: **Banco FIE, Banco Unión (UNImóvil), Mercantil Santa Cruz, BNB, BancoSol (AppSol), BCP / Yape Bolivia, Banco Bisa, Banco Ganadero, Banco Económico, Banco Fortaleza y Tigo Money**.
- Alerta si tienes instalado **AnyDesk, TeamViewer QuickSupport, RustDesk, AirDroid o SupRemo** (muy usados en estafas de falso soporte bancario).

### 4. Verificador Binario (*Magic Bytes*) de Archivos y Stickers de WhatsApp
- Desmiente con pruebas técnicas el mito de los stickers/audios reales (`.webp` / `.opus`) y detecta la **estafa real**: instaladores `.apk` (`AndroidManifest.xml` / `classes.dex`), binarios `ELF` o scripts ocultos detrás de nombres falsos o dobles extensiones (`Comprobante_FIE.pdf.apk`, `sticker_audio.webp.apk`).

### 5. Vigilante en Tiempo Real + Protocolo de Emergencia Bolivia (ASFI / FELCC)
- Notifica al instante si se instala un nuevo APK riesgoso en el teléfono.
- Incluye guía paso a paso de respuesta inmediata ante fraude ACH/IB en Bolivia (bloqueo de Banca por Internet, preservación de evidencia forense sin formatear, **Punto de Reclamo / ASFI** y **FELCC División Cibercrimen**).

---

##Privacidad y Transparencia

- **0% Servidores Externos:** Ni siquiera solicita el permiso `INTERNET` en `AndroidManifest.xml` — es físicamente imposible que esta app envíe tus datos fuera de tu celular.
- **Ultraligera:** Calibrada para funcionar rápido incluso en teléfonos de **2–3 GB de RAM** (Android 8.0 hasta Android 15).

## Compilar desde código fuente

```bash
gradle testDebugUnitTest assembleDebug
```

## Licencia

Distribuido bajo licencia [MIT](LICENSE).

## Limitaciones y seguridad

El proyecto es un prototipo de inspección heurística, no una garantía contra fraude, malware o robo de credenciales. Las categorías de puerto son señales y no identifican por sí solas una amenaza. El inspector descarta longitudes inválidas y fragmentos IPv4 posteriores; no reensambla fragmentos ni interpreta extensiones IPv6. No reemplaza las medidas de seguridad del banco ni la validación en dispositivos.

## Maintenance

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and [CHANGELOG.md](CHANGELOG.md).
