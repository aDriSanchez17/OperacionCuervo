# Memoria Técnica — Fase 1: El rastro en los registros

**Asignatura:** Seguridad en Tecnologías de la Información (Grado en Ingeniería Informática — Universidad de Jaén)  
**Proyecto:** Operación Cuervo

---

## 1. Planteamiento del problema

Tras detectar una intrusión nocturna en uno de los servidores de la empresa, disponemos únicamente del registro de autenticación del sistema (`fase1.log`, equivalente a `/var/log/auth.log`), compuesto por **264 líneas**. En este fichero se entremezclan:

* Accesos legítimos de usuarios habituales (`Accepted password`).
* Intentos de acceso fallidos (`Failed password`) procedentes de distintas direcciones IP.
* Ruido operativo del sistema (ejecuciones programadas de `CRON`) y líneas corruptas o truncadas a mitad de escritura.

El objetivo de esta primera fase consiste en desarrollar un programa en C++ estándar y portable que analice el registro línea a línea para reconstruir el incidente, identificando la **IP del atacante**, la **hora exacta de la intrusión** (formato `HH:MM`), el **número de intentos fallidos** y el **usuario comprometido**.

---

## 2. Metodología: qué buscábamos y cómo identificamos al atacante

Para distinguir al atacante real del resto de la actividad registrada en el servidor, definimos tres perfiles de comportamiento dentro del log:

1. **Usuarios legítimos:** registran eventos `Accepted password` desde sus direcciones IP habituales sin intentos fallidos previos (`0` fallos).
2. **Ataques de fuerza bruta fallidos (ruido ofensivo):** realizan múltiples intentos `Failed password`, pero nunca logran validar credenciales (`accesoConseguido = false`). Es el caso de la IP `15.94.150.140`, que efectuó 13 intentos fallidos entre las `05:09` y las `05:57` contra los usuarios `root`, `admin` y `test` sin éxito.
3. **El atacante real (intrusión consumada):** es la única dirección IP que combina un volumen masivo de intentos fallidos consecutivos (`Failed password`) seguidos de un acceso exitoso (`Accepted password`).

### Diseño de la solución en C++

* **Lectura segura y tolerancia a corrupción:** Se emplea `std::ifstream` junto con `std::getline` para procesar el fichero secuencialmente. Antes de extraer subcadenas, el programa verifica si la línea contiene `"Failed password for "` o `"Accepted password for "`, descartando automáticamente las 7 líneas de `CRON` y las 10 líneas truncadas o con caracteres aleatorios sin provocar excepciones de rango.
* **Análisis sintáctico mediante `std::string`:** Se utiliza el delimitador `" from "` como ancla para extraer la dirección IP hacia la derecha (`find`) y el nombre de usuario hacia la izquierda (`rfind`), además de localizar el primer carácter `':'` de la marca temporal para obtener la hora en formato `HH:MM`.
* **Contenedor STL (`std::map<std::string, RegistroIP>`):** Se eligió un diccionario ordenado asociando cada IP única con una estructura que acumula sus intentos fallidos, si ha logrado entrar, la hora de acceso y el usuario comprometido. Esto permite actualizar y consultar cada IP en tiempo $O(\log N)$ sin duplicados.

---

## 3. Resultados del análisis forense en `fase1.log`

Tras ejecutar el programa sobre nuestro fichero `fase1.log`, se reconstruyó la siguiente cronología del ataque:

| Parámetro analizado | Resultado obtenido |
| :--- | :--- |
| **Líneas totales procesadas** | `264` |
| **IP del atacante** | `40.97.204.182` |
| **Número de intentos fallidos** | `190` (entre las `04:17:12` y las `04:23:02`) |
| **Hora exacta de la intrusión** | `04:23` (registro completo: `04:23:04`) |
| **Usuario comprometido** | `root` (puerto origen `44622`, protocolo `ssh2`) |

### ¿Qué hizo el atacante nada más entrar?

En el registro `fase1.log` se observa que, inmediatamente después de conseguir autenticarse como `root` a las `04:23:04` (`Nov 03 04:23:04 server sshd[1925]: Accepted password for root from 40.97.204.182 port 44622 ssh2`), cesan por completo los intentos de fuerza bruta desde esa dirección IP.

Al obtener privilegios máximos de superusuario (`root`), el atacante ya no necesitó realizar nuevas conexiones SSH: dentro del servidor accedió a la base de datos de usuarios para exfiltrar el volcado de credenciales (`fase3.dump`), creó una cuenta oculta como puerta trasera (*backdoor*) para garantizar su persistencia futura y dejó como rastro en el sistema el fichero cifrado `fase2.bin` (investigado en la Fase 2).

---

## 4. Código fuente comentado (`fase1.cpp`)

```cpp
#include <iostream>
#include <fstream>
#include <string>
#include <map>

// Estructura que agrupa toda la actividad relevante asociada a una dirección IP
struct RegistroIP {
    int intentosFallidos = 0;       // Número de eventos "Failed password"
    bool accesoConseguido = false;  // True si registró al menos un "Accepted password"
    std::string horaIntrusion = ""; // Hora en formato HH:MM requerida por la plataforma
    std::string horaCompleta = "";  // Hora completa HH:MM:SS para el informe forense
    std::string usuario = "";       // Nombre de la cuenta con la que logró entrar
};

// Extrae la marca temporal HH:MM y HH:MM:SS de una línea estándar de syslog
bool extraerHora(const std::string& linea, std::string& hhmm, std::string& hhmmss) {
    size_t posDosPuntos = linea.find(':');
    // Validamos que existan al menos 2 caracteres antes y 6 después del primer ':'
    if (posDosPuntos == std::string::npos || posDosPuntos < 2 || posDosPuntos + 6 > linea.size()) {
        return false;
    }
    hhmm = linea.substr(posDosPuntos - 2, 5);   // Ej: "04:23"
    hhmmss = linea.substr(posDosPuntos - 2, 8); // Ej: "04:23:04"
    return true;
}

// Extrae el usuario y la dirección IP tomando " from " como ancla sintáctica
bool extraerUsuarioEIP(const std::string& linea, std::string& usuario, std::string& ip) {
    size_t posFrom = linea.find(" from ");
    if (posFrom == std::string::npos || posFrom == 0) {
        return false; // Línea truncada o malformada
    }

    // La IP comienza justo después de " from " (6 caracteres) hasta el siguiente espacio
    size_t inicioIP = posFrom + 6;
    size_t finIP = linea.find(' ', inicioIP);
    if (finIP == std::string::npos || finIP <= inicioIP) {
        return false;
    }
    ip = linea.substr(inicioIP, finIP - inicioIP);

    // El usuario es la palabra situada inmediatamente antes de " from "
    size_t inicioUsuario = linea.rfind(' ', posFrom - 1);
    if (inicioUsuario == std::string::npos) {
        return false;
    }
    usuario = linea.substr(inicioUsuario + 1, posFrom - (inicioUsuario + 1));

    return true;
}

int main() {
    const std::string nombreFichero = "fase1.log";
    std::ifstream fichero(nombreFichero);

    if (!fichero.is_open()) {
        std::cerr << "Error: No se pudo abrir el fichero '" << nombreFichero << "'." << std::endl;
        return 1;
    }

    // Mapa STL que relaciona cada IP con su historial de intentos
    std::map<std::string, RegistroIP> registroPorIP;
    std::string linea;
    int lineasProcesadas = 0;

    while (std::getline(fichero, linea)) {
        lineasProcesadas++;

        bool esFallo = (linea.find("Failed password for ") != std::string::npos);
        bool esExito = (linea.find("Accepted password for ") != std::string::npos);

        // Ignoramos líneas de CRON, ruido aleatorio o entradas truncadas
        if (!esFallo && !esExito) {
            continue;
        }

        std::string usuario, ip, hhmm, hhmmss;
        if (!extraerUsuarioEIP(linea, usuario, ip) || !extraerHora(linea, hhmm, hhmmss)) {
            continue;
        }

        if (esFallo) {
            registroPorIP[ip].intentosFallidos++;
        } else if (esExito) {
            registroPorIP[ip].accesoConseguido = true;
            registroPorIP[ip].horaIntrusion = hhmm;
            registroPorIP[ip].horaCompleta = hhmmss;
            registroPorIP[ip].usuario = usuario;
        }
    }

    fichero.close();

    // Localizamos la IP que logró acceder tras realizar el mayor número de fallos
    std::string ipAtacante = "";
    RegistroIP datosAtacante;

    for (const auto& par : registroPorIP) {
        const std::string& ipActual = par.first;
        const RegistroIP& datos = par.second;

        if (datos.accesoConseguido && datos.intentosFallidos > datosAtacante.intentosFallidos) {
            ipAtacante = ipActual;
            datosAtacante = datos;
        }
    }

    // Presentación del informe forense por consola
    std::cout << "==========================================" << std::endl;
    std::cout << "   INFORME DE ANALISIS FORENSE - FASE 1   " << std::endl;
    std::cout << "==========================================" << std::endl;
    std::cout << "Lineas totales leidas : " << lineasProcesadas << std::endl;

    if (!ipAtacante.empty()) {
        std::cout << "IP del atacante       : " << ipAtacante << std::endl;
        std::cout << "Intentos fallidos     : " << datosAtacante.intentosFallidos << std::endl;
        std::cout << "Hora de la intrusion  : " << datosAtacante.horaIntrusion
                  << " (" << datosAtacante.horaCompleta << ")" << std::endl;
        std::cout << "Usuario comprometido  : " << datosAtacante.usuario << std::endl;
    } else {
        std::cout << "No se detecto ninguna intrusion tras fuerza bruta." << std::endl;
    }
    std::cout << "==========================================" << std::endl;

    return 0;
}