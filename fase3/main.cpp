#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <iomanip>
#include <sodium.h>

// Estructura para representar cada cuenta extraída de fase3.dump
struct Cuenta {
    std::string usuario;
    std::string salt;
    std::string hashObjetivo;
    std::string passwordRecuperada = "[NO ENCONTRADA]";
    bool crackeada = false;
};

// Elimina saltos de línea (\r, \n) y espacios residuales al final de una cadena
void limpiarLinea(std::string& linea) {
    while (!linea.empty() &&
           (linea.back() == '\r' || linea.back() == '\n' ||
            linea.back() == ' '  || linea.back() == '\t')) {
        linea.pop_back();
    }
}

// Calcula SHA-256(salt + password) usando libsodium y lo devuelve en hexadecimal
std::string calcularSHA256(const std::string& salt, const std::string& password) {
    std::string entrada = salt + password;

    // Buffer binario de 32 bytes (256 bits) para el resultado del hash
    unsigned char hashBinario[crypto_hash_sha256_BYTES];

    // Función criptográfica de libsodium (no implementar SHA-256 a mano)
    crypto_hash_sha256(
        hashBinario,
        reinterpret_cast<const unsigned char*>(entrada.data()),
        entrada.size()
    );

    // Convertir los 32 bytes binarios a una cadena hexadecimal de 64 caracteres
    char hashHex[crypto_hash_sha256_BYTES * 2 + 1];
    sodium_bin2hex(hashHex, sizeof(hashHex), hashBinario, crypto_hash_sha256_BYTES);

    return std::string(hashHex);
}

// Parsea el fichero fase3.dump con formato usuario:salt:hash
std::vector<Cuenta> cargarVolcado(const std::string& nombreFichero) {
    std::vector<Cuenta> cuentas;
    std::ifstream fichero(nombreFichero);

    if (!fichero.is_open()) {
        std::cerr << "Error: No se pudo abrir '" << nombreFichero << "'." << std::endl;
        return cuentas;
    }

    std::string linea;
    while (std::getline(fichero, linea)) {
        limpiarLinea(linea);
        if (linea.empty()) continue;

        size_t primerSep = linea.find(':');
        size_t segundoSep = linea.find(':', primerSep + 1);

        if (primerSep != std::string::npos && segundoSep != std::string::npos) {
            Cuenta c;
            c.usuario = linea.substr(0, primerSep);
            c.salt = linea.substr(primerSep + 1, segundoSep - primerSep - 1);
            c.hashObjetivo = linea.substr(segundoSep + 1);
            cuentas.push_back(c);
        }
    }

    fichero.close();
    return cuentas;
}

// Carga la lista de contraseñas comunes en memoria para agilizar las comparaciones
std::vector<std::string> cargarDiccionario(const std::string& nombreFichero) {
    std::vector<std::string> diccionario;
    std::ifstream fichero(nombreFichero);

    if (!fichero.is_open()) {
        std::cerr << "Error: No se pudo abrir '" << nombreFichero << "'." << std::endl;
        return diccionario;
    }

    std::string palabra;
    while (std::getline(fichero, palabra)) {
        limpiarLinea(palabra);
        if (!palabra.empty()) {
            diccionario.push_back(palabra);
        }
    }

    fichero.close();
    return diccionario;
}

int main() {
    // 1. Inicializar libsodium (obligatorio antes de llamar a sus funciones)
    if (sodium_init() < 0) {
        std::cerr << "Error critico: No se pudo inicializar libsodium." << std::endl;
        return 1;
    }

    const std::string ficheroDump = "fase3.dump";
    const std::string ficheroPasswords = "passwords_fase3.txt";

    // 2. Cargar el volcado de credenciales y el diccionario de contraseñas
    std::vector<Cuenta> cuentas = cargarVolcado(ficheroDump);
    std::vector<std::string> diccionario = cargarDiccionario(ficheroPasswords);

    if (cuentas.empty() || diccionario.empty()) {
        return 1;
    }

    // 3. Ataque de diccionario automático sobre las 20 cuentas
    int totalCrackeados = 0;
    for (auto& cuenta : cuentas) {
        for (const auto& candidata : diccionario) {
            std::string hashCalculado = calcularSHA256(cuenta.salt, candidata);

            if (hashCalculado == cuenta.hashObjetivo) {
                cuenta.passwordRecuperada = candidata;
                cuenta.crackeada = true;
                totalCrackeados++;
                break; // Pasamos a la siguiente cuenta al encontrar su contraseña
            }
        }
    }

    // 4. Informe final por consola en formato tabla
    std::cout << "======================================================================" << std::endl;
    std::cout << "              INFORME DE CRACKEO DE CREDENCIALES - FASE 3             " << std::endl;
    std::cout << "======================================================================" << std::endl;
    std::cout << "Cuentas analizadas   : " << cuentas.size() << std::endl;
    std::cout << "Cuentas comprometidas: " << totalCrackeados << std::endl;
    std::cout << "----------------------------------------------------------------------" << std::endl;
    std::cout << std::left << std::setw(18) << "USUARIO"
              << std::setw(12) << "SALT"
              << std::setw(20) << "CONTRASENA"
              << "OBSERVACIONES" << std::endl;
    std::cout << "----------------------------------------------------------------------" << std::endl;

    Cuenta cuentaAtacante;
    bool backdoorDetectada = false;

    for (const auto& c : cuentas) {
        // Identificamos la cuenta backdoor del atacante por su firma/alias ("blackbird")
        bool esAtacante = (c.usuario.find("blackbird") != std::string::npos ||
                           c.usuario.find("_bk") != std::string::npos);

        if (esAtacante) {
            cuentaAtacante = c;
            backdoorDetectada = true;
        }

        std::cout << std::left << std::setw(18) << c.usuario
                  << std::setw(12) << c.salt
                  << std::setw(20) << c.passwordRecuperada
                  << (esAtacante ? "<-- [BACKDOOR ATACANTE]" : "") << std::endl;
    }

    std::cout << "======================================================================" << std::endl;
    if (backdoorDetectada) {
        std::cout << "CUENTA BACKDOOR DETECTADA -> Usuario: " << cuentaAtacante.usuario
                  << " | Contrasena: " << cuentaAtacante.passwordRecuperada << std::endl;
    }
    std::cout << "======================================================================" << std::endl;

    return 0;
}