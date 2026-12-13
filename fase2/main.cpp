#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <cctype>
#include <algorithm>

// Aplica cifrado/descifrado XOR de palabra clave de forma cíclica
std::string aplicarXOR(const std::vector<unsigned char>& datos, const std::string& clave) {
    std::string resultado;
    resultado.resize(datos.size());

    for (size_t i = 0; i < datos.size(); ++i) {
        // Operador módulo para repetir la palabra clave sobre todo el buffer
        unsigned char byteClave = static_cast<unsigned char>(clave[i % clave.size()]);
        resultado[i] = static_cast<char>(datos[i] ^ byteClave);
    }

    return resultado;
}

// Elimina retornos de carro (\r, \n) y espacios al final de cada palabra del diccionario
void limpiarPalabra(std::string& palabra) {
    while (!palabra.empty() &&
           (palabra.back() == '\r' || palabra.back() == '\n' ||
            palabra.back() == ' '  || palabra.back() == '\t')) {
        palabra.pop_back();
    }
}

// Evalúa automáticamente la probabilidad de que un texto sea español legible
double puntuarTextoEspanol(const std::string& texto) {
    if (texto.empty()) return -10000.0;

    double puntuacion = 0.0;
    int caracteresControlInvalidos = 0;
    int espacios = 0;

    for (size_t i = 0; i < texto.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(texto[i]);

        // 1. Penalización de bytes de control no imprimibles (basura binaria)
        if ((c < 32 && c != '\n' && c != '\r' && c != '\t') || c == 127) {
            caracteresControlInvalidos++;
            continue;
        }

        // 2. Ponderación según frecuencia de letras en castellano
        char minuscula = static_cast<char>(std::tolower(c));
        if (minuscula == ' ') {
            espacios++;
            puntuacion += 3.0;
        } else if (minuscula == 'e' || minuscula == 'a' || minuscula == 'o' ||
                   minuscula == 's' || minuscula == 'r' || minuscula == 'n' ||
                   minuscula == 'i' || minuscula == 'd' || minuscula == 'l') {
            puntuacion += 2.5;
        } else if (std::isalpha(c)) {
            puntuacion += 1.5;
        } else if (std::isdigit(c) || minuscula == '.' || minuscula == ',' ||
                   minuscula == ':' || minuscula == '-' || minuscula == '!' ||
                   minuscula == '?' || minuscula == '\n') {
            puntuacion += 1.0;
        } else if (c >= 128) {
            puntuacion += 0.5;
        } else {
            // Símbolos raros en texto normal
            puntuacion -= 4.0;
        }
    }

    if (caracteresControlInvalidos > 0) {
        return -10000.0 * caracteresControlInvalidos;
    }

    // 3. Verificación de densidad de espacios (10% - 25% en español)
    double ratioEspacios = static_cast<double>(espacios) / texto.size();
    if (ratioEspacios >= 0.10 && ratioEspacios <= 0.25) {
        puntuacion += 40.0;
    }

    // 4. Detección de palabras funcionales habituales en castellano
    std::string textoMinusculas = texto;
    std::transform(textoMinusculas.begin(), textoMinusculas.end(), textoMinusculas.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });

    const std::vector<std::string> palabrasComunes = {
        " de ", " la ", " el ", " que ", " en ", " y ", " los ", " las ",
        " del ", " con ", " para ", " por ", " un ", " una ", " es "
    };

    for (const auto& token : palabrasComunes) {
        if (textoMinusculas.find(token) != std::string::npos) {
            puntuacion += 15.0;
        }
    }

    return puntuacion;
}

int main() {
    const std::string ficheroCifrado = "fase2.bin";
    const std::string ficheroDiccionario = "diccionario_fase2.txt";

    // Lectura del fichero cifrado en modo binario
    std::ifstream entradaBin(ficheroCifrado, std::ios::binary);
    if (!entradaBin.is_open()) {
        std::cerr << "Error: No se pudo abrir '" << ficheroCifrado << "'." << std::endl;
        return 1;
    }

    std::vector<unsigned char> datosCifrados(
        (std::istreambuf_iterator<char>(entradaBin)),
        std::istreambuf_iterator<char>()
    );
    entradaBin.close();

    // Apertura del diccionario en español
    std::ifstream entradaDicc(ficheroDiccionario);
    if (!entradaDicc.is_open()) {
        std::cerr << "Error: No se pudo abrir '" << ficheroDiccionario << "'." << std::endl;
        return 1;
    }

    std::string palabra;
    std::string mejorClave;
    std::string mejorMensaje;
    double mejorPuntuacion = -1e9;
    int palabrasProbadas = 0;

    // Ataque de diccionario automático
    while (std::getline(entradaDicc, palabra)) {
        limpiarPalabra(palabra);
        if (palabra.empty()) continue;

        palabrasProbadas++;
        std::string candidato = aplicarXOR(datosCifrados, palabra);
        double score = puntuarTextoEspanol(candidato);

        if (score > mejorPuntuacion) {
            mejorPuntuacion = score;
            mejorClave = palabra;
            mejorMensaje = candidato;
        }
    }
    entradaDicc.close();

    // Informe final por consola
    std::cout << "==========================================" << std::endl;
    std::cout << "   INFORME DE DESCIFRADO - FASE 2         " << std::endl;
    std::cout << "==========================================" << std::endl;
    std::cout << "Bytes leidos       : " << datosCifrados.size() << std::endl;
    std::cout << "Claves probadas    : " << palabrasProbadas << std::endl;
    std::cout << "Clave encontrada   : " << mejorClave << std::endl;
    std::cout << "Puntuacion texto   : " << mejorPuntuacion << std::endl;
    std::cout << "------------------------------------------" << std::endl;
    std::cout << "MENSAJE DESCIFRADO:" << std::endl;
    std::cout << mejorMensaje << std::endl;
    std::cout << "==========================================" << std::endl;

    return 0;
}