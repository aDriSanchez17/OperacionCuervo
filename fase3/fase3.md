```markdown
# Memoria Técnica — Fase 3: Desenmascarar al atacante

**Asignatura:** Seguridad en Tecnologías de la Información (Grado en Ingeniería Informática — Universidad de Jaén)  
**Proyecto:** Operación Cuervo  

---

## 1. Fundamentos criptográficos: funciones hash y *salt*

### ¿Qué es una función hash criptográfica?
Una **función hash criptográfica** (como **SHA-256**) es un algoritmo matemático determinista que transforma una entrada de longitud arbitraria en una salida de longitud fija (en SHA-256, 256 bits representados como 64 caracteres hexadecimales). Sus propiedades clave son:

* **Unidireccionalidad (resistencia a preimagen):** es computacionalmente inviable invertir el hash para recuperar la contraseña original.
* **Efecto avalancha:** modificar un solo carácter de la entrada altera por completo el resumen resultante.
* **Resistencia a colisiones:** es prácticamente imposible encontrar dos entradas distintas que produzcan el mismo resumen.

### ¿Por qué se usa un *salt* y por qué impide crackear el hash en webs online?
Un ***salt*** es una cadena aleatoria única generada para cada usuario que se concatena a su contraseña antes de calcular el resumen: $\text{SHA-256}(\text{salt} + \text{contraseña})$.

* **Inutilidad de las *Rainbow Tables* y bases de datos online:** Las webs públicas de búsqueda inversa de hashes almacenan resúmenes precalculados de contraseñas sin *salt* ($\text{SHA-256}(\text{contraseña})$). Al anteponer un *salt* aleatorio de 8 caracteres hexadecimales distinto por cuenta, el hash almacenado no coincide con ningún resumen precalculado en Internet.
* **Ocultación de contraseñas repetidas:** En nuestro propio volcado (`fase3.dump`), los usuarios `nunez` y `quintero` utilizan exactamente la misma contraseña (`password!`), pero al tener *salts* diferentes (`b7d6b03f` y `abd5c787`), sus hashes en la base de datos son completamente distintos (`dabff6d5...` frente a `25d1036b...`), obligando a realizar el ataque cuenta por cuenta.

---

## 2. Instalación y enlazado de `libsodium`

Siguiendo la regla de oro de la criptografía (*no implementar primitivas criptográficas propias*), utilizamos la librería estándar **libsodium** y su función `crypto_hash_sha256`.

* **Hemos usado macOS, asi que desde la terminal hemos ejecutado `brew install libsodium`
**
  
* **Enlazado en compilación:**
  * En el `Makefile` se añade la bandera `-lsodium` al enlazador (`g++ -std=c++17 -Wall -Wextra -O2 -o fase3 fase3.cpp -lsodium`).
  * En CLion (`CMakeLists.txt`) se vincula mediante `target_link_libraries(fase3 PRIVATE sodium)`.

---

## 3. Programación del ataque de diccionario

El programa estructura el ataque en cuatro pasos:

1. **Inicialización:** Llama a `sodium_init()` al inicio de `main()` para preparar de forma segura la librería criptográfica.
2. **Parseo del volcado (`fase3.dump`):** Lee las **20 líneas** con `std::ifstream` y divide cada entrada por los dos delimitadores `':'` (`find(':')`) para extraer `usuario`, `salt` y `hashObjetivo`.
3. **Carga del diccionario (`passwords_fase3.txt`):** Almacena en un `std::vector<std::string>` las **209 contraseñas** candidatas en memoria para evitar lecturas repetidas de disco.
4. **Cálculo y comparación:** Para cada cuenta, concatena `cuenta.salt + candidata`, calcula los 32 bytes binarios mediante `crypto_hash_sha256`, los convierte a cadena hexadecimal minúscula con `sodium_bin2hex` y los compara con `cuenta.hashObjetivo`.

---

## 4. Tabla de contraseñas recuperadas y cuenta *backdoor*

El ataque recuperó el **100 % de las credenciales** (20 de 20 cuentas):

| # | Usuario | Salt | Contraseña recuperada | Observaciones |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `nunez` | `b7d6b03f` | `password!` | Cuenta legítima |
| 2 | `mtorres` | `cca26f78` | `1234567890` | Cuenta legítima |
| 3 | `reyes` | `d9162144` | `fortnite` | Cuenta legítima |
| 4 | `esteban` | `8c0cc3e5` | `pokemon` | Cuenta legítima |
| 5 | `vega` | `f982bd62` | `trigo1234` | Cuenta legítima |
| 6 | `moya` | `f13db630` | `trustno1` | Cuenta legítima |
| 7 | `jimenez` | `97585833` | `password1` | Cuenta legítima |
| 8 | `ndiaz` | `41a1dc05` | `pookie` | Cuenta legítima |
| 9 | `quintero` | `abd5c787` | `password!` | Cuenta legítima |
| 10 | `pardo` | `608562f4` | `espana123` | Cuenta legítima |
| 11 | `iglesias` | `88b76c7e` | `abc123` | Cuenta legítima |
| 12 | `vidal` | `8aac9fd4` | `cava1234` | Cuenta legítima |
| 13 | `truiz` | `718dc8c6` | `987654321` | Cuenta legítima |
| 14 | `canovas` | `d2c4a97f` | `fcbarcelona` | Cuenta legítima |
| 15 | **`blackbird_bk`** | **`5c079a8c`** | **`semanasanta`** | **CUENTA BACKDOOR DEL ATACANTE** |
| 16 | `soler` | `5026e01e` | `baseball1` | Cuenta legítima |
| 17 | `serrano` | `6dc824f2` | `football1` | Cuenta legítima |
| 18 | `salas` | `980b6043` | `sistemas2024` | Cuenta legítima |
| 19 | `campos22` | `2ac0cdc7` | `asdfasdf` | Cuenta legítima |
| 20 | `herrera` | `01708563` | `champinon` | Cuenta legítima |

### Identificación de la cuenta del atacante
Entre los apellidos corporativos estándar destaca el usuario **`blackbird_bk`**, que incluye el alias **`Blackbird`** con el que el intruso firmó su mensaje en la Fase 2 acompañado del sufijo `_bk` (*backdoor*). Su contraseña recuperada es **`semanasanta`**.
