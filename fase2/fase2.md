```markdown
# Memoria Técnica — Fase 2: El fichero del atacante

**Asignatura:** Seguridad en Tecnologías de la Información (Grado en Ingeniería Informática — Universidad de Jaén)  
**Proyecto:** Operación Cuervo  

---

## 1. Fundamento teórico: el cifrado XOR de palabra clave

El cifrado **XOR de palabra clave** (variante binaria del cifrado polialfabético de Vigenère) aplica la operación lógica *O exclusivo* ($\oplus$) bit a bit entre cada byte del mensaje original ($M$) y los bytes de una clave ($K$) que se repite de forma cíclica hasta cubrir toda la longitud del fichero:

$$C_i = M_i \oplus K_{i \bmod \vert{}K\vert{}}$$

Su propiedad fundamental desde el punto de vista criptográfico es la **simetría** (es su propia inversa):

$$C_i \oplus K_{i \bmod \vert{}K\vert{}} = (M_i \oplus K_{i \bmod \vert{}K\vert{}}) \oplus K_{i \bmod \vert{}K\vert{}} = M_i$$

Esto implica que exactamente el mismo algoritmo sirve tanto para cifrar como para descifrar. Sin embargo, cuando la clave es corta y pertenece a un diccionario conocido, el esquema es vulnerable a un **ataque de diccionario** automatizado.

---

## 2. Implementación del descifrado y ataque de diccionario

Para resolver el reto sin intervención manual, el programa sigue tres etapas:

1. **Lectura binaria íntegra (`std::ios::binary`):** El fichero `fase2.bin` (273 bytes) se abre en modo binario y se vuelca en un `std::vector<unsigned char>`. Abrir en modo binario es imprescindible para evitar que el sistema operativo interprete bytes cifrados como saltos de línea o marcas de fin de fichero (`EOF`).
2. **Saneamiento del diccionario (`diccionario_fase2.txt`):** Se recorren las **539 palabras** del diccionario línea a línea con `std::getline`, eliminando posibles retornos de carro (`\r`) o espacios residuales al final de cada palabra (`limpiarPalabra`) para que no corrompan la clave.
3. **Iteración y evaluación automática:** Para cada palabra candidata $K$, la función `aplicarXOR` genera un texto candidato descifrado y lo envía a una función de puntuación lingüística (`puntuarTextoEspanol`), conservando aquella clave que obtenga la puntuación más alta.

---

## 3. Cómo decide el programa cuál es el texto legible

Al probar 538 claves incorrectas frente a 1 única clave válida, el programa necesita distinguir de forma autónoma el castellano natural de la basura binaria generada por un XOR erróneo. Para ello implementamos una **heurística de puntuación en cuatro niveles**:

1. **Detección de caracteres de control no imprimibles (filtro duro):** Un texto legible en español nunca contiene bytes de control ASCII en el rango `0x00`–`0x1F` (excepto `\n`, `\r` y `\t`) ni el carácter `127` (`DEL`). Si aparece alguno, el candidato recibe una penalización masiva (`-10000.0` por carácter), descartándose al instante.
2. **Análisis de frecuencia de caracteres del español:** Se suman puntos positivos a los caracteres alfabéticos, otorgando mayor peso (`+2.5`) a las letras estadísticamente más frecuentes en castellano (`e`, `a`, `o`, `s`, `r`, `n`, `i`, `d`, `l`), y penalizando (`-4.0`) símbolos impropios de la prosa habitual (`~`, `^`, `{`, `}`, `|`, `\`, `@`, `#`).
3. **Proporción de espacios en blanco:** En textos naturales en español, los espacios suelen representar entre el **10 % y el 25 %** del total de caracteres. Si el texto descifrado cumple esa proporción, recibe una bonificación adicional (`+40.0`).
4. **Detección de palabras funcionales frecuentes:** Se buscan artículos, preposiciones y conjunciones habituales en español (`" de "`, `" la "`, `" el "`, `" que "`, `" en "`, `" y "`, `" los "`, `" las "`, `" para "`, `" por "`, etc.), sumando `+15.0` puntos por cada coincidencia.

La combinación de estos criterios garantiza que únicamente el texto en español coherente alcance una puntuación positiva elevada.

---

## 4. Clave encontrada y mensaje descifrado

Al ejecutar el programa sobre `fase2.bin` y `diccionario_fase2.txt`, se obtuvieron los siguientes resultados:

* **Bytes analizados:** `273`
* **Claves probadas:** `539`
* **Clave encontrada:** `ciudadano`
* **Código desbloqueado para la Fase 3:** `FASE3-372505`
* **Alias/firma del atacante:** `Blackbird`

### Mensaje íntegro descifrado

```text
Si estas leyendo esto es que has encontrado mi nota.
Fuiste tu quien me abrio la puerta sin darte cuenta.
Me he llevado la tabla de usuarios completa de tu servidor.
Cuando la encuentres, sabras que esto no ha terminado.
Codigo para seguir: FASE3-372505
Firmado: Blackbird