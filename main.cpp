#include <iostream>
#include <fstream>
#include <string>
#include <map>


struct RegistroIP {
    int intentosFallidos = 0;
    bool accesoConseguido = false;
    std::string horaIntrusion = "";
    std::string horaCompleta = "";
    std::string usuario = "";
};


bool extraerHora(const std::string &linea, std::string &hhmm, std::string &hhmmss) {
    size_t posDosPuntos = linea.find(':');
    if (posDosPuntos == std::string::npos || posDosPuntos < 2 || posDosPuntos + 6 > linea.size()) {
        return false;
    }
    hhmm = linea.substr(posDosPuntos - 2, 5);
    hhmmss = linea.substr(posDosPuntos - 2, 8);
    return true;
}


bool extraerUsuarioEIP(const std::string &linea, std::string &usuario, std::string &ip) {
    size_t posFrom = linea.find(" from ");
    if (posFrom == std::string::npos || posFrom == 0) {
        return false;
    }


    size_t inicioIP = posFrom + 6;
    size_t finIP = linea.find(' ', inicioIP);
    if (finIP == std::string::npos || finIP <= inicioIP) {
        return false;
    }
    ip = linea.substr(inicioIP, finIP - inicioIP);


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


    std::map<std::string, RegistroIP> registroPorIP;
    std::string linea;
    int lineasProcesadas = 0;


    while (std::getline(fichero, linea)) {
        lineasProcesadas++;


        bool esFallo = (linea.find("Failed password for ") != std::string::npos);
        bool esExito = (linea.find("Accepted password for ") != std::string::npos);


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


    std::string ipAtacante = "";
    RegistroIP datosAtacante;

    for (const auto &par: registroPorIP) {
        const std::string &ipActual = par.first;
        const RegistroIP &datos = par.second;


        if (datos.accesoConseguido && datos.intentosFallidos > datosAtacante.intentosFallidos) {
            ipAtacante = ipActual;
            datosAtacante = datos;
        }
    }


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
