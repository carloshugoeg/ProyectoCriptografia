# Informe de Proyecto: Cifrado Asimétrico y Firma Digital

Aplicación de escritorio para el cifrado asimétrico y la generación de firmas digitales
## 1. Explicación del Funcionamiento Interno

La aplicación implementa un sistema de criptografía asimétrica basado en RSA para cumplir con los objetivos de confidencialidad, autenticidad e integridad.

### Gestión de Claves

El sistema opera sobre un par de claves RSA:

* La **Clave Privada** es el componente secreto. Se utiliza para **descifrar** datos y para **firmar** digitalmente la información, probando así la autoría.
* La **Clave Pública** es el componente distribuible. Su función es **cifrar** datos que solo el poseedor de la clave privada puede leer, y **verificar** la autenticidad de una firma digital.

### Proceso de Cifrado y Descifrado (Híbrido)

Dado que el cifrado RSA directo es ineficiente para grandes volúmenes de datos, se implementó un **esquema de cifrado híbrido** (AES-GCM + RSA-OAEP).

**Pasos para Cifrar:**
1.  Se genera una clave simétrica (AES-GCM) de un solo uso.
2.  El mensaje o archivo se cifra eficientemente con esta clave AES.
3.  La clave AES (que es pequeña) se cifra utilizando la **clave pública** del receptor.
4.  El resultado es un paquete de datos (serializado en JSON) que contiene el mensaje cifrado (con AES) y la clave de sesión cifrada (con RSA).

**Pasos para Descifrar:**
1.  El receptor utiliza su **clave privada** para descifrar la clave de sesión AES.
2.  Con la clave AES ya en claro, se descifra el mensaje principal, restaurando el texto plano.

### Proceso de Firma y Verificación

La firma digital garantiza la **autenticidad** e **integridad** de los datos, utilizando el estándar RSA-PSS.

**Pasos para Firmar:**
1.  Se calcula un hash criptográfico (SHA-256) del mensaje completo.
2.  Este hash (y no el mensaje entero) es cifrado usando la **clave privada** del firmante.
3.  El resultado es la firma digital (codificada en Base64 para su manejo).

**Pasos para Verificar:**
1.  El verificador recibe el mensaje original, la firma y la **clave pública** del firmante.
2.  Se calcula el hash SHA-256 del mensaje original de forma independiente.
3.  Se utiliza la clave pública para descifrar la firma, revelando el hash original que el firmante calculó.
4.  Se comparan ambos hashes: si coinciden, la firma se reporta como **VÁLIDA**; si no, es inválida.

## 2. Descripción de la Interfaz Gráfica

La interfaz gráfica se desarrolló con **Tkinter** y organiza las funcionalidades en tres pestañas principales, tal como solicitan los requisitos.

* **Pestaña 1: Generar / Cargar Claves**
    Permite la generación de pares de claves RSA (con tamaño de bits configurable). Incluye funciones para guardar y cargar claves desde y hacia archivos en formato `.pem`, con soporte opcional de contraseña para la clave privada.

* **Pestaña 2: Cifrar / Descifrar**
    Contiene áreas para texto de entrada y salida. El botón 'Cifrar' ejecuta el cifrado híbrido usando la clave pública cargada. 'Descifrar' revierte el proceso usando la clave privada. Esta pestaña también incluye una utilidad para calcular los hashes **FNV-1a** y SHA-256 del texto de entrada, cumpliendo un criterio de evaluación.

* **Pestaña 3: Firmar / Verificar**
    Facilita la creación de una firma digital a partir de un mensaje, usando la clave privada. La función de verificación toma un mensaje, una firma y la clave pública para determinar si la firma es válida o no, mostrando el resultado en un mensaje emergente.

## 3. Conclusiones y Mejoras Propuestas

### Conclusiones

La aplicación desarrollada cumple exitosamente con todos los requerimientos funcionales y criterios de evaluación del proyecto. Se implementó un sistema robusto que utiliza la librería `cryptography` para RSA, cifrado híbrido AES y firmas PSS. La lógica está claramente separada de la interfaz gráfica dentro del código fuente.

### Mejoras Propuestas

Aunque la aplicación es funcional, se identifican varias líneas de mejora futura:

* **Modernización de la GUI:** Reemplazar Tkinter con un framework más moderno como PyQt o aplicar un tema (ej. `ttkbootstrap`) para mejorar la experiencia de usuario y el diseño.
* **Gestión de Claves (Llavero):** Implementar un sistema de "llavero" o libreta de direcciones para guardar y gestionar claves públicas de contactos frecuentes, en lugar de cargarlas manualmente desde archivos `.pem` cada vez.
* **Manejo de Archivos Binarios:** Mejorar la lógica de carga de archivos para que, en lugar de intentar mostrar archivos binarios (imágenes, PDFs) como texto, simplemente muestre el nombre del archivo y confirme que está listo para ser procesado.
* **Funcionalidad "Drag and Drop":** Añadir la capacidad de arrastrar y soltar archivos directamente en las áreas de texto para agilizar el flujo de trabajo.